//go:build android

package netx

import (
	"context"
	"net"
	"os"
	"strings"
	"time"
)

var androidFallbackDNS = []string{
	"8.8.8.8:53",
	"1.1.1.1:53",
	"223.5.5.5:53",
}

func init() {
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial:     dialAndroidDNS,
	}
}

func dialAndroidDNS(ctx context.Context, network, address string) (net.Conn, error) {
	candidates := collectAndroidDNSCandidates(address)
	var lastErr error
	for _, target := range candidates {
		dialer := &net.Dialer{Timeout: 2500 * time.Millisecond}
		conn, err := dialer.DialContext(ctx, network, target)
		if err == nil {
			return conn, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, lastErr
}

func collectAndroidDNSCandidates(requested string) []string {
	seen := make(map[string]struct{}, 8)
	out := make([]string, 0, 8)
	appendUnique := func(raw string) {
		addr := normalizeDNSAddr(raw)
		if addr == "" {
			return
		}
		if _, exists := seen[addr]; exists {
			return
		}
		seen[addr] = struct{}{}
		out = append(out, addr)
	}

	// 1. 优先使用 Android 宿主通过 ConnectivityManager 注入的系统 / VPN（含 Clash / v2rayNG Fake-IP）DNS
	if envList := strings.TrimSpace(os.Getenv("CODEARTS_ANDROID_DNS")); envList != "" {
		for _, item := range strings.FieldsFunc(envList, func(r rune) bool {
			return r == ',' || r == ';' || r == ' ' || r == '\n'
		}) {
			appendUnique(item)
		}
	}

	// 2. 若调用方显式指定了非回环地址（或本地存在 stub DNS 代理），优先尝试
	if req := normalizeDNSAddr(requested); req != "" {
		appendUnique(req)
	}

	// 3. 系统 / VPN DNS 不可用时，按序兜底公共 DNS
	for _, fb := range androidFallbackDNS {
		appendUnique(fb)
	}
	return out
}

func normalizeDNSAddr(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if _, _, err := net.SplitHostPort(s); err == nil {
		return s
	}
	if ip := net.ParseIP(strings.Trim(s, "[]")); ip != nil {
		return net.JoinHostPort(ip.String(), "53")
	}
	return ""
}
