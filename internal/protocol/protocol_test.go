package protocol

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRedactPhone(t *testing.T) {
	cases := map[string]string{
		"0086-13800138000": "138****8000",
		"+86 13912345678":  "139****5678",
		"18600001111":      "186****1111",
		"12345":            "",
	}
	for in, want := range cases {
		if got := RedactPhone(in); got != want {
			t.Fatalf("RedactPhone(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDPoPProofVerification(t *testing.T) {
	jwk, err := NewDPoPKey()
	if err != nil {
		t.Fatalf("NewDPoPKey: %v", err)
	}
	jws, err := jwk.SignProof(http.MethodPost, STSTokenEndpoint)
	if err != nil {
		t.Fatalf("SignProof: %v", err)
	}
	parts := strings.Split(jws, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3 JWS segments, got %d", len(parts))
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		t.Fatalf("expected 64-byte ES256 signature, len=%d err=%v", len(sig), err)
	}
	xb, _ := base64.RawURLEncoding.DecodeString(jwk.X)
	yb, _ := base64.RawURLEncoding.DecodeString(jwk.Y)
	pub := &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(xb),
		Y:     new(big.Int).SetBytes(yb),
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(pub, digest[:], r, s) {
		t.Fatalf("DPoP ES256 signature verification failed")
	}
}

func TestHuaweiSignerSDKAndV11(t *testing.T) {
	signer := HuaweiSigner{AK: "AKTEST", SK: "SKTEST", SecurityToken: "STOKEN"}
	hdrs, _, err := signer.SignSDK(http.MethodPost, SnapHost+"/api/v2/chat/completions", []byte(`{"model":"GLM-5.2"}`), map[string]string{"maas_type": "benefit"}, "20261206T000000Z")
	if err != nil {
		t.Fatalf("SignSDK: %v", err)
	}
	auth := hdrs.Get("Authorization")
	if !strings.HasPrefix(auth, "SDK-HMAC-SHA256 Access=AKTEST,SignedHeaders=") || !strings.Contains(auth, "maas_type") {
		t.Fatalf("unexpected SDK-HMAC-SHA256 header: %s", auth)
	}

	v11, err := signer.SignV11(http.MethodGet, OASubscriptionBase+OASubscriptionPath, nil, "20261206T000000Z")
	if err != nil {
		t.Fatalf("SignV11: %v", err)
	}
	v11Auth := v11.Get("Authorization")
	if !strings.HasPrefix(v11Auth, "V11-HMAC-SHA256 Credential=AKTEST/20261206/cn-southwest-2/apic, SignedHeaders=") {
		t.Fatalf("unexpected V11-HMAC-SHA256 header: %s", v11Auth)
	}
}

func TestNormalizeChatRequestAndToolAliases(t *testing.T) {
	longName := "mcp__plugin_android-emulator_android-emulator__android_discover_project_very_long"
	req := map[string]any{
		"model":      "codearts/glm-5.3-flash",
		"stream":     false,
		"max_tokens": 120000,
		"stop":       "END",
		"messages":   []any{map[string]any{"role": "user", "content": "hi"}},
		"tools": []any{
			map[string]any{"type": "function", "function": map[string]any{"name": longName}},
		},
	}
	raw, _ := json.Marshal(req)
	client := NewCodeArtsClient(nil, OAuthCredential{Channel: ChannelCodeArts}, nil)
	norm, err := client.NormalizeChatRequest(raw, "")
	if err != nil {
		t.Fatalf("NormalizeChatRequest: %v", err)
	}
	if norm.Model != "glm-5.3-flash" {
		t.Fatalf("expected stripped model glm-5.3-flash, got %s", norm.Model)
	}
	if norm.Payload["stream"] != true || norm.Payload["tool_stream"] != true {
		t.Fatalf("expected forced stream=true & GLM tool_stream=true")
	}
	if _, hasStop := norm.Payload["stop"]; hasStop {
		t.Fatalf("expected stop removed for CodeArts")
	}
	if norm.ToolAliases.Len() != 1 {
		t.Fatalf("expected 1 shortened tool name, got %d", norm.ToolAliases.Len())
	}
	var shortName string
	for k, v := range norm.ToolAliases.Mappings() {
		shortName = k
		if len(k) > MaxToolNameLen || v != longName {
			t.Fatalf("invalid tool alias mapping: %s -> %s", k, v)
		}
	}
	line := []byte(`data: {"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"name":"` + shortName + `"}}]}}]}` + "\n")
	restored := string(norm.ToolAliases.RewriteSSELine(line))
	if !strings.Contains(restored, longName) {
		t.Fatalf("expected restored original tool name in SSE line, got: %s", restored)
	}
}

func TestInspectSSEOpeningEmbeddedError(t *testing.T) {
	errStream := "data: {\"error_code\":\"TM.00001041\",\"error_msg\":\"并发会话数已达上限(3个)\"}\n\n"
	_, code, err := inspectSSEOpening(strings.NewReader(errStream))
	if err != nil {
		t.Fatalf("inspectSSEOpening: %v", err)
	}
	if code != SessionLimitError {
		t.Fatalf("expected %s, got %q", SessionLimitError, code)
	}
}

type mockRoundTripper func(*http.Request) (*http.Response, error)

func (f mockRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func mockHTTPResponse(status int, body string, headers map[string]string) *http.Response {
	h := make(http.Header)
	for k, v := range headers {
		h.Set(k, v)
	}
	return &http.Response{
		StatusCode: status,
		Header:     h,
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func TestCodeArtsUnsignedHeadersAndWAF403(t *testing.T) {
	cred := OAuthCredential{
		Channel:         ChannelCodeArts,
		AccessKeyID:     "AK_TEST_123456",
		SecretAccessKey: "SK_TEST_SECRET",
		SecurityToken:   "ST_TEST_TOKEN",
	}

	var capturedAuth, capturedUA, capturedSess string
	httpClient := &http.Client{Transport: mockRoundTripper(func(r *http.Request) (*http.Response, error) {
		capturedAuth = r.Header.Get("Authorization")
		capturedUA = r.Header.Get("User-Agent")
		capturedSess = r.Header.Get(SessionHeader)
		return mockHTTPResponse(http.StatusForbidden, `{"error_code":"TM.00000001","error_msg":"WAF blocked"}`, nil), nil
	})}

	ca := NewCodeArtsClient(httpClient, cred, NewCodeArtsState())
	_, err := ca.Chat(context.Background(), "GLM-5.2",
		[]byte(`{"model":"GLM-5.2","messages":[{"role":"user","content":"hi"}]}`), nil)
	if err == nil {
		t.Fatalf("expected error on 403 WAF")
	}
	if capturedUA != ChatUserAgent {
		t.Fatalf("expected User-Agent %q, got %q", ChatUserAgent, capturedUA)
	}
	if capturedSess == "" {
		t.Fatalf("expected non-empty %s header", SessionHeader)
	}
	for _, unsigned := range []string{"user-agent", "x-ot-session-id", "session-id", "chat-id", "agent-type", "x-language"} {
		if strings.Contains(strings.ToLower(capturedAuth), unsigned) {
			t.Fatalf("unsigned header %q leaked into SignedHeaders: %s", unsigned, capturedAuth)
		}
	}

	var uerr *UpstreamError
	if !errors.As(err, &uerr) || uerr.SignInDead || uerr.Kind != ErrorKindTransient || uerr.Code != GatewayRefusedError {
		t.Fatalf("403 TM.00000001 must be transient & SignInDead=false, got %+v", uerr)
	}

	if _, err := ca.QueryUsage(context.Background()); err == nil {
		t.Fatalf("expected usage error on 403 WAF")
	} else if errors.As(err, &uerr) && uerr.SignInDead {
		t.Fatalf("QueryUsage 403 TM.00000001 must NOT mark SignInDead")
	}
}

func TestCodeArts429QueuePollingAndFallback(t *testing.T) {
	cred := OAuthCredential{
		Channel:         ChannelCodeArts,
		AccessKeyID:     "AK_Q_123456",
		SecretAccessKey: "SK_Q_SECRET",
		SecurityToken:   "ST_Q_TOKEN",
	}

	// 单号无备用时轮询 trace-queues 直到 promoted 后重发成功
	var chatCalls, pollCalls int32
	httpClient := &http.Client{Transport: mockRoundTripper(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/api/v1/concurrency/trace-queues/trace-abc") {
			atomic.AddInt32(&pollCalls, 1)
			return mockHTTPResponse(http.StatusOK, `{"status":"promoted"}`, nil), nil
		}
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/api/v2/chat/completions") {
			if atomic.AddInt32(&chatCalls, 1) == 1 {
				return mockHTTPResponse(http.StatusTooManyRequests, `{}`, map[string]string{
					"queue-status": "queued",
					"trace-id":     "trace-abc",
					"retry-after":  "1",
				}), nil
			}
			return mockHTTPResponse(http.StatusOK, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ok\"}}]}\n\ndata: [DONE]\n\n", nil), nil
		}
		return mockHTTPResponse(http.StatusOK, `{}`, nil), nil
	})}

	ca := NewCodeArtsClient(httpClient, cred, NewCodeArtsState())
	resp, err := ca.Chat(context.Background(), "GLM-5.2",
		[]byte(`{"model":"GLM-5.2","messages":[{"role":"user","content":"hi"}]}`), nil,
		ChatOptions{HasFallback: false, QueueBudget: 10 * time.Second})
	if err != nil {
		t.Fatalf("expected queue promotion success, got %v", err)
	}
	_ = resp.Body.Close()
	if atomic.LoadInt32(&pollCalls) != 1 || atomic.LoadInt32(&chatCalls) != 2 {
		t.Fatalf("expected 1 poll and 2 chat calls, got poll=%d chat=%d", pollCalls, chatCalls)
	}

	// 多号存在备用时立即退队 (DELETE) 并返回 429 交由网关切号
	var deleteSeen int32
	var wg sync.WaitGroup
	wg.Add(1)
	var once sync.Once
	fallbackClient := &http.Client{Transport: mockRoundTripper(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/api/v1/concurrency/trace-queues/trace-xyz") {
			atomic.AddInt32(&deleteSeen, 1)
			once.Do(wg.Done)
			return mockHTTPResponse(http.StatusOK, `{}`, nil), nil
		}
		if r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/trace-queues/") {
			t.Errorf("must NOT poll trace-queues when HasFallback=true")
		}
		return mockHTTPResponse(http.StatusTooManyRequests, `{}`, map[string]string{
			"queue-status": "queued",
			"trace-id":     "trace-xyz",
			"retry-after":  "5",
		}), nil
	})}

	_, err = NewCodeArtsClient(fallbackClient, cred, NewCodeArtsState()).Chat(context.Background(), "GLM-5.2",
		[]byte(`{"model":"GLM-5.2","messages":[{"role":"user","content":"hi"}]}`), nil,
		ChatOptions{HasFallback: true})
	var uerr *UpstreamError
	if !errors.As(err, &uerr) || uerr.Kind != ErrorKindSoftRate || uerr.HTTPStatus != http.StatusTooManyRequests {
		t.Fatalf("expected 429 SoftRate on HasFallback=true, got %v", err)
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("expected async DELETE trace-queues call")
	}
	if atomic.LoadInt32(&deleteSeen) != 1 {
		t.Fatalf("expected DELETE count=1, got %d", deleteSeen)
	}
}

func TestCodeArtsSessionCapAnd401InBandRenew(t *testing.T) {
	cred := OAuthCredential{
		Channel:         ChannelCodeArts,
		AccessKeyID:     "AK_OLD_1234",
		SecretAccessKey: "SK_OLD",
		SecurityToken:   "ST_OLD",
	}

	var calls, renewCalls int32
	httpClient := &http.Client{Transport: mockRoundTripper(func(r *http.Request) (*http.Response, error) {
		switch atomic.AddInt32(&calls, 1) {
		case 1:
			return mockHTTPResponse(http.StatusUnauthorized, `{"error_code":"APIG.0602","error_msg":"security token has expired"}`, nil), nil
		case 2:
			if !strings.Contains(r.Header.Get("Authorization"), "Access=AK_NEW_5678") {
				t.Errorf("expected renewed AK after 401, got %s", r.Header.Get("Authorization"))
			}
			return mockHTTPResponse(http.StatusOK, "data: {\"error_code\":\"TM.00001041\",\"error_msg\":\"session limit\"}\n\n", nil), nil
		default:
			return mockHTTPResponse(http.StatusOK, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"done\"}}]}\n\ndata: [DONE]\n\n", nil), nil
		}
	})}

	renewFn := func(context.Context) (OAuthCredential, error) {
		atomic.AddInt32(&renewCalls, 1)
		next := cred
		next.AccessKeyID = "AK_NEW_5678"
		return next, nil
	}

	resp, err := NewCodeArtsClient(httpClient, cred, NewCodeArtsState()).Chat(context.Background(), "GLM-5.2",
		[]byte(`{"model":"GLM-5.2","messages":[{"role":"user","content":"hi"}]}`), renewFn,
		ChatOptions{HasFallback: false, SessionDelays: []time.Duration{5 * time.Millisecond}})
	if err != nil {
		t.Fatalf("expected recovery after 401 renew + TM.00001041 retry, got %v", err)
	}
	_ = resp.Body.Close()
	if atomic.LoadInt32(&renewCalls) != 1 || atomic.LoadInt32(&calls) != 3 {
		t.Fatalf("expected 1 renew and 3 calls, got renew=%d calls=%d", renewCalls, calls)
	}
}

func TestOfficeAceTransientRenewAndUnavailableModels(t *testing.T) {
	for _, id := range []string{"deepseek-v4.1-flash-1017", "deepseek-v4.1-flash-bnt", "deepseek-v4-pro"} {
		if _, ok := OfficeAceUnavailableModels[id]; !ok {
			t.Fatalf("expected %s in OfficeAceUnavailableModels", id)
		}
	}

	cred := OAuthCredential{
		Channel:        ChannelOfficeAce,
		AccessKeyID:    "AK_OA_1234",
		ModelAppKey:    "APP_KEY_123456",
		ModelAppSecret: "APP_SEC_123456",
	}
	httpClient := &http.Client{Transport: mockRoundTripper(func(r *http.Request) (*http.Response, error) {
		return mockHTTPResponse(http.StatusUnauthorized, `{"error_code":"APIG.1009","error_msg":"invalid appkey"}`, nil), nil
	})}
	transientRenew := func(context.Context) (OAuthCredential, error) {
		return OAuthCredential{}, &UpstreamError{HTTPStatus: http.StatusBadGateway, Kind: ErrorKindTransient, Message: "STS timeout"}
	}
	_, err := NewOfficeAceClient(httpClient, cred).Chat(context.Background(), "glm-5.3",
		[]byte(`{"model":"officeace/glm-5.3","messages":[{"role":"user","content":"hi"}]}`), true, transientRenew)
	var uerr *UpstreamError
	if !errors.As(err, &uerr) || uerr.SignInDead || uerr.Kind != ErrorKindTransient {
		t.Fatalf("transient STS renew error must NOT mark OfficeAce SignInDead, got %+v", uerr)
	}
}

func TestOfficeAceQueryUsageStringNumbersAndBonusOnly(t *testing.T) {
	cred := OAuthCredential{
		Channel:         ChannelOfficeAce,
		AccessKeyID:     "AK_OA_USAGE_1",
		SecretAccessKey: "SK_OA_USAGE_1",
		SecurityToken:   "ST_OA_USAGE_1",
	}

	futureExpiry := time.Now().Add(30 * 24 * time.Hour).UTC().Format(time.RFC3339)
	subResp := `{
		"skus": [
			{
				"sku_code": "officeace.personal.trial",
				"sku_name": "个人体验版",
				"quotas": [
					{"sku_attr_code": "workspace_count", "sku_value": "2", "current_value": "0", "expired_time": ""},
					{"sku_attr_code": "storage_mb", "sku_value": "200", "current_value": "12", "expired_time": ""}
				]
			}
		],
		"bonus_skus": [
			{"activity_name": "新人体验赠送", "points": "300", "current_value": "1.2229522633744858", "expired_time": "` + futureExpiry + `"},
			{"activity_name": "每日签到有礼", "points": "50", "current_value": "0", "expired_time": "` + futureExpiry + `"}
		]
	}`

	httpClient := &http.Client{Transport: mockRoundTripper(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, OASubscriptionPath) {
			return mockHTTPResponse(http.StatusOK, subResp, nil), nil
		}
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, OABonusClaimPath) {
			return mockHTTPResponse(http.StatusOK, `{"bonus_skus":[{"activity_name":"每日签到有礼","points":"50"}]}`, nil), nil
		}
		return mockHTTPResponse(http.StatusNotFound, `{}`, nil), nil
	})}

	oa := NewOfficeAceClient(httpClient, cred)
	usage, err := oa.QueryUsage(context.Background())
	if err != nil {
		t.Fatalf("QueryUsage failed on string numeric fields: %v", err)
	}
	if usage.Plan != "个人体验版" {
		t.Fatalf("expected Plan=个人体验版, got %q", usage.Plan)
	}
	if usage.TotalCredit != 350 {
		t.Fatalf("expected TotalCredit=350, got %.2f", usage.TotalCredit)
	}
	if usage.RemainCredit != 348.78 {
		t.Fatalf("expected RemainCredit=348.78, got %.2f", usage.RemainCredit)
	}
	if len(usage.Buckets) != 2 {
		t.Fatalf("expected 2 bonus buckets, got %d", len(usage.Buckets))
	}

	// 同时验证签到响应中 points 为字符串也能正确解析
	checkin := oa.Checkin(context.Background())
	if checkin.Status != "claimed" || checkin.Credit != 50 {
		t.Fatalf("expected checkin claimed +50 for string points, got %+v", checkin)
	}

	// 兼容纯数字 JSON 响应
	numClient := &http.Client{Transport: mockRoundTripper(func(r *http.Request) (*http.Response, error) {
		return mockHTTPResponse(http.StatusOK, `{
			"skus": [{
				"sku_code": "officeace.pro",
				"sku_name": "专业版",
				"quotas": [{"sku_attr_code": "officeace_points", "sku_value": 100, "current_value": 25.5, "expired_time": "`+futureExpiry+`"}]
			}],
			"bonus_skus": [{"activity_name": "活动", "points": 50, "current_value": 10, "expired_time": "`+futureExpiry+`"}]
		}`, nil), nil
	})}
	usageNum, err := NewOfficeAceClient(numClient, cred).QueryUsage(context.Background())
	if err != nil {
		t.Fatalf("QueryUsage failed on numeric fields: %v", err)
	}
	if usageNum.Plan != "专业版" || usageNum.TotalCredit != 150 || usageNum.RemainCredit != 114.5 {
		t.Fatalf("unexpected numeric usage: %+v", usageNum)
	}

	// 403 OfficeAce.11020604 应返回套餐开通指引而非误标 SignInDead
	noPkgClient := &http.Client{Transport: mockRoundTripper(func(r *http.Request) (*http.Response, error) {
		return mockHTTPResponse(http.StatusForbidden, `{"error_code":"OfficeAce.11020604","error_msg":"未订购套餐"}`, nil), nil
	})}
	_, err = NewOfficeAceClient(noPkgClient, cred).QueryUsage(context.Background())
	if err == nil || !strings.Contains(err.Error(), "OfficeAce.11020604") {
		t.Fatalf("expected OfficeAce.11020604 hint, got %v", err)
	}
	var uerr *UpstreamError
	if errors.As(err, &uerr) && uerr.SignInDead {
		t.Fatalf("OfficeAce.11020604 must not mark SignInDead")
	}
}

func TestNormalizeChatRequestMapsDeveloperRoleToSystem(t *testing.T) {
	client := NewCodeArtsClient(nil, OAuthCredential{}, NewCodeArtsState())
	raw := []byte(`{"model":"CodeArts/GLM-5.2","messages":[` +
		`{"role":"developer","content":"你是助手"},` +
		`{"role":"user","content":"你好"},` +
		`{"role":"","content":"空角色"},` +
		`{"role":"","tool_call_id":"call_empty","content":"工具返回"},` +
		`{"role":"tool","tool_call_id":"call_1","content":"结果"}]}`)

	norm, err := client.NormalizeChatRequest(raw, "")
	if err != nil {
		t.Fatalf("NormalizeChatRequest: %v", err)
	}
	msgs, ok := norm.Payload["messages"].([]any)
	if !ok || len(msgs) != 5 {
		t.Fatalf("messages 数量异常: %#v", norm.Payload["messages"])
	}
	want := []string{"system", "user", "user", "tool", "tool"}
	for i, w := range want {
		m, ok := msgs[i].(map[string]any)
		if !ok {
			t.Fatalf("第 %d 条消息类型异常: %#v", i, msgs[i])
		}
		if got, _ := m["role"].(string); got != w {
			t.Fatalf("第 %d 条角色 = %q, 期望 %q", i, got, w)
		}
	}
}

func TestNormalizeMessageRolesKeepsKnownRoles(t *testing.T) {
	body := map[string]any{
		"messages": []any{
			map[string]any{"role": "system", "content": "a"},
			map[string]any{"role": "Assistant", "content": "b"},
			map[string]any{"role": "user", "content": "c"},
			map[string]any{"role": "tool", "tool_call_id": "x", "content": "d"},
			"非对象项",
		},
	}
	normalizeMessageRoles(body)
	msgs := body["messages"].([]any)
	if got := msgs[0].(map[string]any)["role"]; got != "system" {
		t.Fatalf("system 不应被改动: %v", got)
	}
	if got := msgs[1].(map[string]any)["role"]; got != "Assistant" {
		t.Fatalf("已知角色大小写不应被改动: %v", got)
	}
	if _, ok := msgs[4].(string); !ok {
		t.Fatalf("非对象消息不应被丢弃")
	}
}

func TestOfficeAceChatMapsDeveloperRoleToSystem(t *testing.T) {
	cred := OAuthCredential{
		Channel:        ChannelOfficeAce,
		AccessKeyID:    "AK_OA_DEV_1",
		ModelAppKey:    "APP_KEY_DEV",
		ModelAppSecret: "APP_SEC_DEV",
	}
	var forwarded map[string]any
	httpClient := &http.Client{Transport: mockRoundTripper(func(r *http.Request) (*http.Response, error) {
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &forwarded)
		return mockHTTPResponse(http.StatusOK, `{"choices":[{"message":{"role":"assistant","content":"ok"}}]}`, nil), nil
	})}

	resp, err := NewOfficeAceClient(httpClient, cred).Chat(
		context.Background(),
		"OfficeAce/glm-5.3",
		[]byte(`{"model":"OfficeAce/glm-5.3","messages":[{"role":"developer","content":"sys"},{"role":"user","content":"hi"}]}`),
		false,
		nil,
	)
	if err != nil {
		t.Fatalf("OfficeAce Chat failed: %v", err)
	}
	_ = resp.Body.Close()

	msgs, _ := forwarded["messages"].([]any)
	if len(msgs) != 2 {
		t.Fatalf("expected 2 forwarded messages, got %#v", forwarded["messages"])
	}
	if got := msgs[0].(map[string]any)["role"]; got != "system" {
		t.Fatalf("expected OfficeAce forwarded developer role mapped to system, got %#v", got)
	}
}
