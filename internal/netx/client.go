package netx

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Factory 管理按全局代理地址复用的 http.Transport（支持 http/https/socks5/socks5h）。
type Factory struct {
	mu           sync.RWMutex
	proxyURL     string
	transportMap map[string]*http.Transport
}

// NewFactory 创建 HTTP 客户端工厂。
func NewFactory(proxyURL string) *Factory {
	return &Factory{
		proxyURL:     strings.TrimSpace(proxyURL),
		transportMap: make(map[string]*http.Transport, 4),
	}
}

// UpdateProxy 动态更新全局代理 URL。
func (f *Factory) UpdateProxy(proxyURL string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.proxyURL = strings.TrimSpace(proxyURL)
}

// ProxyURL 返回当前生效的全局代理 URL。
func (f *Factory) ProxyURL() string {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.proxyURL
}

// Client 获取带有当前代理与超时配置的 HTTP 客户端。
// 禁止自动跟随重定向，防止携带华为云临时安全令牌的请求被 307/308 转发至第三方主机。
func (f *Factory) Client(timeout time.Duration) *http.Client {
	proxyStr := f.ProxyURL()
	tr, err := f.getTransport(proxyStr)
	if err != nil {
		return &http.Client{
			Timeout: timeout,
			Transport: &errorTransport{
				err: fmt.Errorf("代理地址配置无效 (%s): %w", proxyStr, err),
			},
		}
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("refusing redirect for signed upstream request")
		},
	}
}

// ValidateProxyURL 校验用户输入的代理 URL 格式。
func ValidateProxyURL(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("代理 URL 格式无效: %w", err)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "socks5", "socks5h":
		if u.Host == "" {
			return errors.New("代理 URL 缺少主机地址")
		}
		return nil
	default:
		return fmt.Errorf("不支持的代理协议: %s（仅支持 http/https/socks5/socks5h）", u.Scheme)
	}
}

// RedactProxyURL 脱敏代理 URL 中的账号密码，防止在日志中泄露代理凭据。
func RedactProxyURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "DIRECT"
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "<invalid-proxy-url>"
	}
	if u.User != nil {
		u.User = url.User("***")
	}
	return u.String()
}

func (f *Factory) getTransport(proxyStr string) (*http.Transport, error) {
	f.mu.RLock()
	if tr, ok := f.transportMap[proxyStr]; ok {
		f.mu.RUnlock()
		return tr, nil
	}
	f.mu.RUnlock()

	tr, err := buildTransport(proxyStr)
	if err != nil {
		return nil, err
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	if existing, ok := f.transportMap[proxyStr]; ok {
		return existing, nil
	}
	f.transportMap[proxyStr] = tr
	return tr, nil
}

func buildTransport(proxyStr string) (*http.Transport, error) {
	baseDialer := &net.Dialer{
		Timeout:   20 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	tr := &http.Transport{
		DialContext:           baseDialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          128,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	if proxyStr == "" {
		tr.Proxy = http.ProxyFromEnvironment
		return tr, nil
	}
	u, err := url.Parse(proxyStr)
	if err != nil {
		return nil, err
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		tr.Proxy = http.ProxyURL(u)
		return tr, nil
	case "socks5", "socks5h":
		d, err := newSOCKS5Dialer(u)
		if err != nil {
			return nil, err
		}
		tr.Proxy = nil
		tr.DialContext = d.DialContext
		return tr, nil
	default:
		return nil, fmt.Errorf("不支持的代理协议: %s（仅支持 http/https/socks5/socks5h）", u.Scheme)
	}
}

type errorTransport struct {
	err error
}

func (e *errorTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, e.err
}
