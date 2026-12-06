package protocol

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// OAuthCredential 保存 CodeArts 与 OfficeAce 共用的华为云 STS 临时凭据与扩展属性。
type OAuthCredential struct {
	Channel           Channel  `json:"channel,omitempty"`
	AccessKeyID       string   `json:"access_key_id"`
	SecretAccessKey   string   `json:"secret_access_key"`
	SecurityToken     string   `json:"security_token"`
	ExpiresAt         string   `json:"expires_at,omitempty"`
	RefreshToken      string   `json:"refresh_token,omitempty"`
	CodeVerifier      string   `json:"code_verifier,omitempty"`
	DPoPPrivateKeyJWK *DPoPJWK `json:"dpop_private_key_jwk,omitempty"`
	SessionID         string   `json:"session_id,omitempty"`
	DomainID          string   `json:"domain_id,omitempty"`
	UserID            string   `json:"user_id,omitempty"`
	UserName          string   `json:"user_name,omitempty"`
	UserPhone         string   `json:"user_phone,omitempty"`
	PrincipalURN      string   `json:"principal_urn,omitempty"`
	OAuthClient       string   `json:"oauth_client,omitempty"`
	ModelAppKey       string   `json:"model_app_key,omitempty"`
	ModelAppSecret    string   `json:"model_app_secret,omitempty"`
	MaaSBaseURL       string   `json:"maas_base_url,omitempty"`
	ProjectID         string   `json:"project_id,omitempty"`
}

// EffectiveOAuthClient 返回续期时使用的 OAuth client_id。
func (c OAuthCredential) EffectiveOAuthClient() string {
	if strings.TrimSpace(c.OAuthClient) == OfficeAceClientID {
		return OfficeAceClientID
	}
	return CodeArtsClientID
}

// EffectiveMaaSBaseURL 返回 OfficeAce MaaS 接口基地址。
func (c OAuthCredential) EffectiveMaaSBaseURL() string {
	raw := strings.TrimRight(strings.TrimSpace(c.MaaSBaseURL), "/")
	if raw == "" {
		return OAMaaSMarketBase
	}
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		return raw
	}
	return "https://" + raw
}

// ExpiryTime 解析凭据过期时刻。
func (c OAuthCredential) ExpiryTime() (time.Time, bool) {
	return ParseTimestamp(c.ExpiresAt)
}

// SessionSeed 返回用于派生上游稳定会话 ID 的账号种子。
func (c OAuthCredential) SessionSeed() string {
	return Coalesce(c.SessionID, c.PrincipalURN, c.DomainID, c.UserID, c.AccessKeyID)
}

// MaaSAuth 封装 OfficeAce MaaS 接口使用的 Basic 凭据信息。
type MaaSAuth struct {
	AppKey    string
	AppSecret string
	BaseURL   string
}

// TokenClient 封装华为云 STS OAuth2 换票、续期及附属账号信息查询。
type TokenClient struct {
	HTTP *http.Client
}

// NewTokenClient 构造 OAuth/STS 令牌客户端。
func NewTokenClient(httpClient *http.Client) *TokenClient {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 45 * time.Second}
	}
	return &TokenClient{HTTP: httpClient}
}

type stsReply struct {
	Credentials *struct {
		AccessKeyID     string `json:"access_key_id"`
		SecretAccessKey string `json:"secret_access_key"`
		SecurityToken   string `json:"security_token"`
		Expiration      string `json:"expiration"`
	} `json:"credentials"`
	RefreshToken     string `json:"refresh_token"`
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
}

func (tc *TokenClient) postSTS(ctx context.Context, form url.Values, jwk DPoPJWK, channelLabel string) (*stsReply, error) {
	proof, err := jwk.SignProof(http.MethodPost, STSTokenEndpoint)
	if err != nil {
		return nil, fmt.Errorf("%s 构造 DPoP 签名证明失败: %w", channelLabel, err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, STSTokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("DPoP", proof)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := tc.HTTP.Do(req)
	if err != nil {
		return nil, &UpstreamError{
			HTTPStatus: http.StatusBadGateway,
			Kind:       ErrorKindTransient,
			Message:    fmt.Sprintf("%s 连接 STS 令牌服务异常: %v", channelLabel, err),
		}
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	text := string(raw)

	var out stsReply
	_ = json.Unmarshal(raw, &out)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || out.Credentials == nil || out.Credentials.AccessKeyID == "" {
		info := parseUpstreamPayload(resp.StatusCode, text)
		dead := out.Error == "invalid_grant" || info.isRefreshRevoked()
		kind := ErrorKindTransient
		if dead {
			kind = ErrorKindSessionDead
		}
		snippet := strings.TrimSpace(text)
		if len(snippet) > 300 {
			snippet = snippet[:300] + "..."
		}
		return nil, &UpstreamError{
			HTTPStatus: resp.StatusCode,
			Kind:       kind,
			Code:       Coalesce(out.Error, info.code()),
			Message:    fmt.Sprintf("%s STS 换票被拒（HTTP %d）: %s", channelLabel, resp.StatusCode, snippet),
			SignInDead: dead,
		}
	}
	return &out, nil
}

func assembleCredential(reply *stsReply, verifier string, jwk DPoPJWK, ch Channel) OAuthCredential {
	keyCopy := jwk
	c := OAuthCredential{
		Channel:           ch,
		AccessKeyID:       reply.Credentials.AccessKeyID,
		SecretAccessKey:   reply.Credentials.SecretAccessKey,
		SecurityToken:     reply.Credentials.SecurityToken,
		ExpiresAt:         reply.Credentials.Expiration,
		RefreshToken:      reply.RefreshToken,
		CodeVerifier:      verifier,
		DPoPPrivateKeyJWK: &keyCopy,
		SessionID:         GenHexToken(16),
		OAuthClient:       CodeArtsClientID,
	}
	if claims := DecodeTokenClaims(reply.RefreshToken); claims != nil {
		c.PrincipalURN = claims.PrincipalURN
		c.DomainID = Coalesce(claims.AccountID, claims.DomainID)
		c.UserID = Coalesce(claims.PrincipalID, claims.UserID)
		c.UserName = Coalesce(claims.UserName, claims.AccountName, claims.DomainName)
	}
	return c
}

// ExchangeCode 使用 PKCE + DPoP 将授权码兑换为临时 STS 凭据并补全附属信息。
func (tc *TokenClient) ExchangeCode(ctx context.Context, code, verifier string, port int, jwk DPoPJWK, ch Channel) (OAuthCredential, error) {
	form := url.Values{}
	form.Set("client_id", CodeArtsClientID)
	form.Set("code", strings.TrimSpace(code))
	form.Set("code_verifier", verifier)
	form.Set("grant_type", "authorization_code")
	form.Set("redirect_uri", fmt.Sprintf("http://127.0.0.1:%d%s", port, OAuthCallbackPath))

	reply, err := tc.postSTS(ctx, form, jwk, ch.DisplayName())
	if err != nil {
		return OAuthCredential{}, err
	}
	cred := assembleCredential(reply, verifier, jwk, ch)
	if phone, pErr := tc.FetchPhone(ctx, cred); pErr == nil && phone != "" {
		cred.UserPhone = phone
	}
	if ch == ChannelOfficeAce {
		if auth, mErr := tc.FetchMaaSAuth(ctx, cred); mErr == nil {
			cred.ModelAppKey = auth.AppKey
			cred.ModelAppSecret = auth.AppSecret
			cred.MaaSBaseURL = auth.BaseURL
		}
	}
	return cred, nil
}

// Renew 使用持久化的 DPoP 私钥与 refresh_token 续期 STS 临时凭据。
func (tc *TokenClient) Renew(ctx context.Context, cred OAuthCredential) (OAuthCredential, error) {
	rt := strings.TrimSpace(cred.RefreshToken)
	if rt == "" || cred.DPoPPrivateKeyJWK == nil || cred.DPoPPrivateKeyJWK.D == "" {
		return OAuthCredential{}, &UpstreamError{
			HTTPStatus: http.StatusUnauthorized,
			Kind:       ErrorKindSessionDead,
			Message:    fmt.Sprintf("%s 凭据缺少 refresh_token 或 DPoP 私钥，请重新授权登录", cred.Channel.DisplayName()),
			SignInDead: true,
		}
	}
	clientID := cred.EffectiveOAuthClient()
	form := url.Values{}
	form.Set("client_id", clientID)
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", rt)
	if clientID == CodeArtsClientID && strings.TrimSpace(cred.CodeVerifier) != "" {
		form.Set("code_verifier", cred.CodeVerifier)
	}

	reply, err := tc.postSTS(ctx, form, *cred.DPoPPrivateKeyJWK, cred.Channel.DisplayName())
	if err != nil {
		return OAuthCredential{}, err
	}
	next := assembleCredential(reply, cred.CodeVerifier, *cred.DPoPPrivateKeyJWK, cred.Channel)
	if next.RefreshToken == "" {
		next.RefreshToken = rt
	}
	next.OAuthClient = clientID

	// 继承账号级不变字段
	if cred.SessionID != "" {
		next.SessionID = cred.SessionID
	}
	if next.DomainID == "" {
		next.DomainID = cred.DomainID
	}
	if next.UserID == "" {
		next.UserID = cred.UserID
	}
	if next.UserName == "" {
		next.UserName = cred.UserName
	}
	if next.PrincipalURN == "" {
		next.PrincipalURN = cred.PrincipalURN
	}
	if cred.UserPhone != "" {
		next.UserPhone = cred.UserPhone
	} else if phone, pErr := tc.FetchPhone(ctx, next); pErr == nil && phone != "" {
		next.UserPhone = phone
	}
	next.ProjectID = cred.ProjectID
	next.ModelAppKey = cred.ModelAppKey
	next.ModelAppSecret = cred.ModelAppSecret
	next.MaaSBaseURL = cred.MaaSBaseURL

	if cred.Channel == ChannelOfficeAce {
		if auth, mErr := tc.FetchMaaSAuth(ctx, next); mErr == nil && auth.AppKey != "" {
			next.ModelAppKey = auth.AppKey
			next.ModelAppSecret = auth.AppSecret
			next.MaaSBaseURL = auth.BaseURL
		}
	}
	return next, nil
}

// FetchPhone 从华为云 IAM 读取账号绑定手机号并返回脱敏结果。
func (tc *TokenClient) FetchPhone(ctx context.Context, cred OAuthCredential) (string, error) {
	iamUID := cred.UserID
	if claims := DecodeTokenClaims(cred.RefreshToken); claims != nil {
		iamUID = Coalesce(claims.PrincipalID, claims.UserID, iamUID)
	}
	if iamUID == "" || cred.AccessKeyID == "" || cred.SecurityToken == "" {
		return "", nil
	}
	target := fmt.Sprintf("%s/v3.0/OS-USER/users/%s", IAMHost, url.PathEscape(iamUID))
	hdrs, _, err := NewHuaweiSigner(cred).SignSDK(http.MethodGet, target, nil, nil, "")
	if err != nil {
		return "", err
	}
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, target, nil)
	if err != nil {
		return "", err
	}
	req.Header = hdrs
	resp, err := tc.HTTP.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("IAM 查询返回 HTTP %d", resp.StatusCode)
	}
	var body struct {
		User struct {
			Phone string `json:"phone"`
		} `json:"user"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body); err != nil {
		return "", err
	}
	return RedactPhone(body.User.Phone), nil
}

// FetchMaaSAuth 调用 CLAW 权限校验接口提取 OfficeAce MaaS Basic 认证信息。
func (tc *TokenClient) FetchMaaSAuth(ctx context.Context, cred OAuthCredential) (MaaSAuth, error) {
	target := OAClawBase + OAPermissionPath
	hdrs, _, err := NewHuaweiSigner(cred).SignSDK(http.MethodGet, target, nil, map[string]string{"content-type": "application/json"}, "")
	if err != nil {
		return MaaSAuth{}, err
	}
	cctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, target, nil)
	if err != nil {
		return MaaSAuth{}, err
	}
	req.Header = hdrs
	resp, err := tc.HTTP.Do(req)
	if err != nil {
		return MaaSAuth{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return MaaSAuth{}, fmt.Errorf("OfficeAce 权限校验返回 HTTP %d", resp.StatusCode)
	}
	var body struct {
		Subscription struct {
			ModelInfo struct {
				ModelAPIURLBase string `json:"model_api_url_base"`
				ModelAuthInfo   struct {
					ModelAppKey    string `json:"model_app_key"`
					ModelAppSecret string `json:"model_app_secret"`
				} `json:"model_auth_info"`
			} `json:"model_info"`
		} `json:"subscription"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&body); err != nil {
		return MaaSAuth{}, err
	}
	return MaaSAuth{
		AppKey:    strings.TrimSpace(body.Subscription.ModelInfo.ModelAuthInfo.ModelAppKey),
		AppSecret: strings.TrimSpace(body.Subscription.ModelInfo.ModelAuthInfo.ModelAppSecret),
		BaseURL:   strings.TrimSpace(body.Subscription.ModelInfo.ModelAPIURLBase),
	}, nil
}

// AuthorizeURL 构造华为云国内站 OAuth 授权入口 URL。
func AuthorizeURL(port int, challenge, ticket string) string {
	return fmt.Sprintf(
		"%s/authorize?theme=%s&locale=%s&uri_scheme=%s&client_id=%s&port=%d&code_challenge=%s&code_challenge_method=SHA-256&ticket_id=%s&plugin-name=%s&plugin-version=%s",
		PortalHost, OAuthPortalTheme, PortalLocale, CodeArtsClientID, CodeArtsClientID, port,
		url.QueryEscape(challenge), url.QueryEscape(ticket), OAuthPluginName, OAuthPluginVersion,
	)
}

func portalResultURL(ok bool) string {
	return fmt.Sprintf("%s/login?login_succeed=%t&uri_scheme=%s&locale=%s", PortalHost, ok, CodeArtsClientID, PortalLocale)
}

// OAuthSession 管理一次本地回环 OAuth 登录会话（支持自动回调与手动粘贴回调 URL）。
type OAuthSession struct {
	ID        string
	Channel   Channel
	Port      int
	LoginURL  string
	CreatedAt time.Time
	ExpiresAt time.Time

	pkce      PKCEChallenge
	jwk       DPoPJWK
	tokens    *TokenClient
	srv       *http.Server
	mu        sync.Mutex
	status    string // pending | success | failed | expired
	errMsg    string
	cred      *OAuthCredential
	completed bool
	onSuccess func(OAuthCredential)
	onFailure func(string)
	doneCh    chan struct{}
	stopOnce  sync.Once
}

// OAuthSessionState 是返回给前端轮询的会话只读快照。
type OAuthSessionState struct {
	FlowID    string           `json:"flow_id"`
	Channel   Channel          `json:"channel"`
	Port      int              `json:"port"`
	LoginURL  string           `json:"login_url"`
	Status    string           `json:"status"`
	Error     string           `json:"error,omitempty"`
	ExpiresAt string           `json:"expires_at"`
	Cred      *OAuthCredential `json:"-"`
}

func bindLoopbackListener() (net.Listener, int, error) {
	if ln, err := net.Listen("tcp", "127.0.0.1:0"); err == nil {
		port := ln.Addr().(*net.TCPAddr).Port
		if port >= MinLoopbackPort {
			return ln, port, nil
		}
		_ = ln.Close()
	}
	for range 20 {
		port := MinLoopbackPort + rand.IntN(65536-MinLoopbackPort)
		if ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
			return ln, port, nil
		}
	}
	return nil, 0, errors.New("无法在 127.0.0.1 分配 10000 以上可用回调端口")
}

// OpenOAuthSession 启动本地回环回调服务并返回 OAuth 会话对象。
func OpenOAuthSession(httpClient *http.Client, ch Channel, onSuccess func(OAuthCredential)) (*OAuthSession, error) {
	ch = ParseChannel(string(ch))

	pkce, err := NewPKCEChallenge()
	if err != nil {
		return nil, err
	}
	jwk, err := NewDPoPKey()
	if err != nil {
		return nil, err
	}
	ln, port, err := bindLoopbackListener()
	if err != nil {
		return nil, err
	}

	now := time.Now()
	sess := &OAuthSession{
		ID:        "oauth_" + GenHexToken(12),
		Channel:   ch,
		Port:      port,
		LoginURL:  AuthorizeURL(port, pkce.Challenge, GenHexToken(32)),
		CreatedAt: now,
		ExpiresAt: now.Add(3 * time.Minute),
		pkce:      pkce,
		jwk:       jwk,
		tokens:    NewTokenClient(httpClient),
		status:    "pending",
		onSuccess: onSuccess,
		doneCh:    make(chan struct{}),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", sess.serveCallback)
	sess.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 15 * time.Second}
	go func() { _ = sess.srv.Serve(ln) }()

	go func() {
		timer := time.NewTimer(time.Until(sess.ExpiresAt))
		defer timer.Stop()
		select {
		case <-sess.doneCh:
		case <-timer.C:
			sess.mu.Lock()
			if sess.status == "pending" {
				sess.status = "expired"
				sess.errMsg = "OAuth 登录等待超时（已超过 3 分钟）"
			}
			sess.mu.Unlock()
			sess.Stop()
		}
	}()
	return sess, nil
}

// OnFailure 注册授权或换票失败时的回调钩子。
func (s *OAuthSession) OnFailure(fn func(string)) {
	s.mu.Lock()
	s.onFailure = fn
	s.mu.Unlock()
}

func (s *OAuthSession) serveCallback(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != OAuthCallbackPath {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "仅支持 GET 请求", http.StatusMethodNotAllowed)
		return
	}
	s.mu.Lock()
	if s.completed {
		s.mu.Unlock()
		http.Error(w, "当前登录流程已在处理中，请勿重复提交", http.StatusConflict)
		return
	}
	s.completed = true
	s.mu.Unlock()

	code := strings.TrimSpace(r.URL.Query().Get("code"))
	if code == "" {
		reason := Coalesce(r.URL.Query().Get("error_description"), r.URL.Query().Get("error"), "回调地址未携带授权码参数")
		s.markFailed(reason)
		http.Redirect(w, r, portalResultURL(false), http.StatusTemporaryRedirect)
		go s.stopAfterDelay()
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	cred, err := s.tokens.ExchangeCode(ctx, code, s.pkce.Verifier, s.Port, s.jwk, s.Channel)
	if err != nil {
		s.markFailed(err.Error())
		http.Redirect(w, r, portalResultURL(false), http.StatusTemporaryRedirect)
		go s.stopAfterDelay()
		return
	}
	s.markSuccess(cred)
	http.Redirect(w, r, portalResultURL(true), http.StatusTemporaryRedirect)
	go s.stopAfterDelay()
}

// SubmitCallback 支持手动粘贴回调链接或授权码以完成当前会话。
func (s *OAuthSession) SubmitCallback(ctx context.Context, rawInput string) (OAuthCredential, error) {
	code := strings.TrimSpace(rawInput)
	if strings.Contains(code, "://") || strings.Contains(code, "code=") {
		if u, err := url.Parse(code); err == nil {
			if c := strings.TrimSpace(u.Query().Get("code")); c != "" {
				code = c
			}
		}
	}
	if code == "" {
		return OAuthCredential{}, errors.New("未解析到有效的授权码 code")
	}

	s.mu.Lock()
	if s.completed {
		st, errMsg, cred := s.status, s.errMsg, s.cred
		s.mu.Unlock()
		if st == "success" && cred != nil {
			return *cred, nil
		}
		return OAuthCredential{}, fmt.Errorf("当前登录会话已终止: %s", errMsg)
	}
	s.completed = true
	s.mu.Unlock()

	cred, err := s.tokens.ExchangeCode(ctx, code, s.pkce.Verifier, s.Port, s.jwk, s.Channel)
	if err != nil {
		s.markFailed(err.Error())
		s.Stop()
		return OAuthCredential{}, err
	}
	s.markSuccess(cred)
	s.Stop()
	return cred, nil
}

func (s *OAuthSession) markSuccess(cred OAuthCredential) {
	s.mu.Lock()
	s.status = "success"
	cp := cred
	s.cred = &cp
	cb := s.onSuccess
	s.mu.Unlock()
	if cb != nil {
		cb(cred)
	}
}

func (s *OAuthSession) markFailed(reason string) {
	s.mu.Lock()
	s.status = "failed"
	s.errMsg = reason
	cb := s.onFailure
	s.mu.Unlock()
	if cb != nil {
		cb(reason)
	}
}

// State 返回当前会话状态只读快照。
func (s *OAuthSession) State() OAuthSessionState {
	s.mu.Lock()
	defer s.mu.Unlock()
	var cp *OAuthCredential
	if s.cred != nil {
		c := *s.cred
		cp = &c
	}
	return OAuthSessionState{
		FlowID:    s.ID,
		Channel:   s.Channel,
		Port:      s.Port,
		LoginURL:  s.LoginURL,
		Status:    s.status,
		Error:     s.errMsg,
		ExpiresAt: s.ExpiresAt.Format("2006-01-02 15:04:05"),
		Cred:      cp,
	}
}

func (s *OAuthSession) stopAfterDelay() {
	time.Sleep(1500 * time.Millisecond)
	s.Stop()
}

// Stop 关闭本地回环监听并释放端口。
func (s *OAuthSession) Stop() {
	s.stopOnce.Do(func() {
		close(s.doneCh)
		if s.srv != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			_ = s.srv.Shutdown(ctx)
		}
	})
}
