package gateway

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"codearts2api/internal/accounts"
	"codearts2api/internal/banner"
	"codearts2api/internal/config"
	"codearts2api/internal/logging"
	"codearts2api/internal/netx"
	"codearts2api/internal/protocol"
	"codearts2api/internal/scheduler"
)

func newTestServer(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	cfgMgr, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	_, err = cfgMgr.Update(func(c *config.Config) error {
		c.AuthDir = filepath.Join(tmp, "auths")
		c.DataDir = filepath.Join(tmp, "data")
		return nil
	})
	if err != nil {
		t.Fatalf("cfgMgr.Update: %v", err)
	}
	logger := logging.New("debug", 200)
	httpFac := netx.NewFactory("")
	pool, err := accounts.NewPool(cfgMgr, logger)
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	router := accounts.NewRouter(cfgMgr, pool, httpFac, logger)
	sched := scheduler.New(cfgMgr, pool, router, httpFac, logger)
	srv := NewServer(cfgMgr, pool, router, httpFac, sched, logger)
	return srv, srv.Handler()
}

func TestBannerWidthUnder80(t *testing.T) {
	rendered := banner.Render(banner.Info{
		ListenAddr:     "0.0.0.0:8888",
		Port:           "8888",
		ReadyTotal:     5,
		ReadyCodeArts:  3,
		ReadyOfficeAce: 2,
		CheckinEnabled: true,
		CheckinTime:    "08:30",
		Version:        "v1.1.0",
	})
	if !strings.Contains(rendered, "双渠道多账号轮询池 (CodeArts + OfficeAce)") {
		t.Fatalf("banner missing expected mode text")
	}
	if !strings.Contains(rendered, "[ 系统状态 ] 已成功启动 | 作者: VILK | 版本: v1.1.0") {
		t.Fatalf("banner missing bottom status line")
	}
	lines := strings.Split(rendered, "\n")
	for i := 1; i <= 6 && i < len(lines); i++ {
		// Strip ANSI escapes before checking column width of ASCII logo
		clean := strings.ReplaceAll(lines[i], "\033[92m", "")
		clean = strings.ReplaceAll(clean, "\033[32m", "")
		clean = strings.ReplaceAll(clean, "\033[0m", "")
		if utf8.RuneCountInString(clean) > 80 {
			t.Fatalf("banner logo line %d exceeds 80 columns: %d", i, utf8.RuneCountInString(clean))
		}
	}
}

func TestConsoleAndAdminWorkflow(t *testing.T) {
	srv, handler := newTestServer(t)

	// 1. Embedded web console served at /
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "CodeArts / OfficeAce ProxyAPI") || !strings.Contains(rec.Body.String(), "网关运行中") {
		t.Fatalf("expected embedded index.html, got status=%d", rec.Code)
	}

	// 2. Unauthenticated admin call requires setup
	req = httptest.NewRequest(http.MethodGet, "/admin/overview", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 before setup, got %d", rec.Code)
	}

	// 3. Setup password
	setupBody := `{"password":"pixel123","confirm_password":"pixel123"}`
	req = httptest.NewRequest(http.MethodPost, "/admin/auth/setup", strings.NewReader(setupBody))
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("setup failed: %d %s", rec.Code, rec.Body.String())
	}
	var setupResp struct {
		Session string `json:"session"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &setupResp)
	if setupResp.Session == "" {
		t.Fatalf("expected session token after setup")
	}

	doAdmin := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("X-Panel-Session", setupResp.Session)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}

	// 3.5 With zero accounts, both /v1/models and /admin/models must return empty lists (no static fallback!)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/models", nil))
	var emptyV1 struct {
		Data []any `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &emptyV1)
	if rec.Code != http.StatusOK || len(emptyV1.Data) != 0 {
		t.Fatalf("expected 0 models without accounts on /v1/models, got %d %s", rec.Code, rec.Body.String())
	}
	w := doAdmin(http.MethodGet, "/admin/models", "")
	var emptyAdmin struct {
		Models []any `json:"models"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &emptyAdmin)
	if w.Code != http.StatusOK || len(emptyAdmin.Models) != 0 {
		t.Fatalf("expected 0 models without accounts on /admin/models, got %d %s", w.Code, w.Body.String())
	}

	// 4. Import a CodeArts + an OfficeAce account via batch import
	batchPayload := map[string]any{
		"on_conflict": "overwrite",
		"raw": `{"accounts":[
			{"channel":"codearts","access_key_id":"AK_CA_1","secret_access_key":"SK_CA_1","security_token":"ST_CA_1","user_phone":"0086-13800138000"},
			{"channel":"officeace","access":"AK_OA_1","secret":"SK_OA_1","securityToken":"ST_OA_1","modelAppKey":"MK1","modelAppSecret":"MS1","user_phone":"13912345678"}
		]}`,
	}
	bp, _ := json.Marshal(batchPayload)
	w = doAdmin(http.MethodPost, "/admin/accounts/import-batch", string(bp))
	if w.Code != http.StatusOK {
		t.Fatalf("import-batch failed: %d %s", w.Code, w.Body.String())
	}

	// 5. Verify accounts list and channel filtering
	w = doAdmin(http.MethodGet, "/admin/accounts?channel=codearts", "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "138****8000") {
		t.Fatalf("expected masked phone in codearts list: %d %s", w.Code, w.Body.String())
	}

	// 6. Export accounts
	w = doAdmin(http.MethodPost, "/admin/accounts/export", `{}`)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "codearts2api-accounts-v1") {
		t.Fatalf("export failed: %d %s", w.Code, w.Body.String())
	}

	// 7. Create vKey- API key & verify /v1/models enforcement + live-only model exposure
	w = doAdmin(http.MethodPost, "/admin/apikeys", `{"name":"test-key"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("create apikey failed: %d %s", w.Code, w.Body.String())
	}
	var keyResp struct {
		APIKey config.APIKeyItem `json:"api_key"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &keyResp)
	if !strings.HasPrefix(keyResp.APIKey.Key, "vKey-") {
		t.Fatalf("expected vKey- prefix, got %s", keyResp.APIKey.Key)
	}

	// /v1/models without key -> 401
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/models", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without vKey, got %d", rec.Code)
	}

	// Populate live-synced models for both channels, verify /v1/models exposes them
	srv.router.SetChannelModels(protocol.ChannelCodeArts, []protocol.ModelInfo{
		{ID: "GLM-5.2", Name: "GLM-5.2", Channel: protocol.ChannelCodeArts, RatioDisplay: "1.50x"},
	})
	srv.router.SetChannelModels(protocol.ChannelOfficeAce, []protocol.ModelInfo{
		{ID: "glm-5.3", Name: "GLM-5.3", Channel: protocol.ChannelOfficeAce, RatioDisplay: "1.00x"},
	})

	mReq := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	mReq.Header.Set("Authorization", "Bearer "+keyResp.APIKey.Key)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, mReq)
	var liveV1 struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &liveV1)
	// Default prefix_mode is "prefixed": only CodeArts/GLM-5.2 and OfficeAce/glm-5.3 (no duplicate bare names)
	if rec.Code != http.StatusOK || len(liveV1.Data) != 2 || !strings.Contains(rec.Body.String(), "CodeArts/GLM-5.2") || !strings.Contains(rec.Body.String(), "OfficeAce/glm-5.3") {
		t.Fatalf("expected exactly 2 prefixed models (CodeArts/GLM-5.2, OfficeAce/glm-5.3), got %d %s", rec.Code, rec.Body.String())
	}
	// Routing must remain case-insensitive for prefixed and bare model names
	for _, query := range []string{"CodeArts/GLM-5.2", "codearts/GLM-5.2", "GLM-5.2", "OfficeAce/glm-5.3", "officeace/glm-5.3", "glm-5.3"} {
		if targets, err := srv.router.ResolveTargets(query); err != nil || len(targets) == 0 {
			t.Fatalf("expected ResolveTargets(%q) to succeed, err=%v", query, err)
		}
	}

	// Disabling the OfficeAce account must immediately prune OfficeAce models!
	for _, acc := range srv.pool.AllAccounts() {
		if acc.Cred.Channel == protocol.ChannelOfficeAce {
			w = doAdmin(http.MethodPut, "/admin/accounts/"+acc.ID, `{"disabled":true}`)
			if w.Code != http.StatusOK {
				t.Fatalf("disable officeace failed: %d", w.Code)
			}
		}
	}
	mReq = httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	mReq.Header.Set("Authorization", "Bearer "+keyResp.APIKey.Key)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, mReq)
	if strings.Contains(strings.ToLower(rec.Body.String()), "officeace/") || strings.Contains(rec.Body.String(), "glm-5.3") {
		t.Fatalf("expected officeace models immediately pruned after disabling account, got: %s", rec.Body.String())
	}
	if _, err := srv.router.ResolveTargets("OfficeAce/glm-5.3"); err == nil {
		t.Fatalf("expected ResolveTargets to fail for disabled channel")
	}

	// 8. Update settings with optional global proxy URL
	setBody := bytes.NewBufferString(`{"proxy":"socks5://127.0.0.1:1080","concurrency":{"max_inflight_per_account":2},"checkin":{"enabled":true,"time":"09:00"}}`)
	w = doAdmin(http.MethodPut, "/admin/settings", setBody.String())
	if w.Code != http.StatusOK {
		t.Fatalf("update settings failed: %d %s", w.Code, w.Body.String())
	}

	// 9. Overview & Logs
	w = doAdmin(http.MethodGet, "/admin/overview", "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "socks5://127.0.0.1:1080") {
		t.Fatalf("overview check failed: %d %s", w.Code, w.Body.String())
	}
	w = doAdmin(http.MethodGet, "/admin/logs?level=INFO", "")
	if w.Code != http.StatusOK {
		t.Fatalf("logs check failed: %d", w.Code)
	}

	// 10. Dynamically switch log_level to debug & verify all 4 log levels (DEBUG/INFO/WARN/ERROR) filter accurately via /admin/logs
	w = doAdmin(http.MethodPut, "/admin/settings", `{"log_level":"debug"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("switch log_level to debug failed: %d %s", w.Code, w.Body.String())
	}
	srv.logger.Debug("AuditTest", "debug-marker")
	srv.logger.Info("AuditTest", "info-marker")
	srv.logger.Warn("AuditTest", "warn-marker")
	srv.logger.Error("AuditTest", "error-marker")
	for lv, marker := range map[string]string{
		"DEBUG": "debug-marker",
		"INFO":  "info-marker",
		"WARN":  "warn-marker",
		"ERROR": "error-marker",
	} {
		lw := doAdmin(http.MethodGet, "/admin/logs?level="+lv, "")
		if lw.Code != http.StatusOK {
			t.Fatalf("logs level=%s failed: %d", lv, lw.Code)
		}
		var resp struct {
			Logs []logging.Entry `json:"logs"`
		}
		_ = json.Unmarshal(lw.Body.Bytes(), &resp)
		found := false
		for _, ent := range resp.Logs {
			if ent.Level != lv {
				t.Fatalf("level=%s returned mismatched entry level=%s", lv, ent.Level)
			}
			if strings.Contains(ent.Message, marker) {
				found = true
			}
		}
		if !found {
			t.Fatalf("level=%s missing expected marker %q", lv, marker)
		}
	}
}

func TestAggregateChatCompletionStreamPreservesUsageAndTools(t *testing.T) {
	sse := strings.Join([]string{
		`data: {"id":"cmpl-1","model":"GLM-5.2","created":1700000000,"choices":[{"index":0,"delta":{"role":"assistant","reasoning_content":"think..."}}]}`,
		`data: {"id":"cmpl-1","model":"GLM-5.2","created":1700000000,"choices":[{"index":0,"delta":{"content":"hello "}}]}`,
		`data: {"id":"cmpl-1","model":"GLM-5.2","created":1700000000,"choices":[{"index":0,"delta":{"content":"world","tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"lookup","arguments":"{\"q\":"}}]}}]}`,
		`data: {"id":"cmpl-1","model":"GLM-5.2","created":1700000000,"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"go\"}"}}]},"finish_reason":"tool_calls"}]}`,
		`data: {"id":"cmpl-1","model":"GLM-5.2","created":1700000000,"choices":[],"usage":{"prompt_tokens":12,"completion_tokens":34,"total_tokens":46}}`,
		`data: [DONE]`,
		``,
	}, "\n")

	out, chunks, err := aggregateChatCompletionStream(strings.NewReader(sse), "GLM-5.2")
	if err != nil {
		t.Fatalf("aggregateChatCompletionStream: %v", err)
	}
	if chunks != 5 {
		t.Fatalf("expected 5 chunks, got %d", chunks)
	}
	var parsed map[string]any
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("unmarshal folded output: %v", err)
	}
	usage, _ := parsed["usage"].(map[string]any)
	if usage == nil || usage["total_tokens"] != float64(46) {
		t.Fatalf("expected folded usage total_tokens=46, got %#v", parsed["usage"])
	}
	choices, _ := parsed["choices"].([]any)
	ch0, _ := choices[0].(map[string]any)
	msg, _ := ch0["message"].(map[string]any)
	if msg["content"] != "hello world" || msg["reasoning_content"] != "think..." {
		t.Fatalf("unexpected folded message: %#v", msg)
	}
	tcs, _ := msg["tool_calls"].([]any)
	if len(tcs) != 1 {
		t.Fatalf("expected 1 folded tool_call, got %#v", msg["tool_calls"])
	}
	if ch0["finish_reason"] != "tool_calls" {
		t.Fatalf("expected finish_reason=tool_calls, got %#v", ch0["finish_reason"])
	}
}

func TestNoArtificialCooldownOnRateLimitOrCreditError(t *testing.T) {
	srv, _ := newTestServer(t)
	v1, err := srv.pool.SaveCredential(&accounts.Credential{
		Channel:         protocol.ChannelCodeArts,
		AccessKeyID:     "AK_NO_CD_1",
		SecretAccessKey: "SK_1",
		SecurityToken:   "ST_1",
	})
	if err != nil {
		t.Fatalf("SaveCredential 1: %v", err)
	}
	v2, err := srv.pool.SaveCredential(&accounts.Credential{
		Channel:         protocol.ChannelCodeArts,
		AccessKeyID:     "AK_NO_CD_2",
		SecretAccessKey: "SK_2",
		SecurityToken:   "ST_2",
	})
	if err != nil {
		t.Fatalf("SaveCredential 2: %v", err)
	}

	// 上报 429 / TM.00001041 / 余额不足 / 瞬态错误后，账号 1 仍保持 StatusReady（绝不进入冷却）
	for _, uerr := range []*protocol.UpstreamError{
		{HTTPStatus: http.StatusTooManyRequests, Kind: protocol.ErrorKindSoftRate, Code: protocol.SessionLimitError, Message: "3 concurrent limit"},
		{HTTPStatus: http.StatusTooManyRequests, Kind: protocol.ErrorKindHardCredit, Code: "4291", Message: "insufficient credits"},
		{HTTPStatus: http.StatusBadGateway, Kind: protocol.ErrorKindTransient, Message: "upstream 502"},
	} {
		srv.pool.ReportError(v1.ID, uerr)
		acc, _ := srv.pool.GetByID(v1.ID)
		if acc.Status != accounts.StatusReady {
			t.Fatalf("expected account to stay StatusReady after %s, got %s", uerr.Kind, acc.Status)
		}
	}

	// 本轮请求通过 triedAccounts 排除账号 1 时，应切到账号 2
	acc2, rel2, ok := srv.pool.AcquireSlot(protocol.ChannelCodeArts, "", map[string]bool{v1.ID: true})
	if !ok || acc2.ID != v2.ID {
		t.Fatalf("expected failover to account 2, got ok=%v acc=%v", ok, acc2)
	}
	rel2()

	// 下一轮新请求（不排除账号 1）仍可直接选中账号 1，不会被本地人为锁死
	acc1, rel1, ok := srv.pool.AcquireSlot(protocol.ChannelCodeArts, "", map[string]bool{v2.ID: true})
	if !ok || acc1.ID != v1.ID {
		t.Fatalf("expected account 1 immediately eligible on next request, got ok=%v acc=%v", ok, acc1)
	}
	rel1()

	// 仅在登录凭据彻底失效 (SignInDead=true) 时才标记为 StatusExpired
	srv.pool.ReportError(v1.ID, &protocol.UpstreamError{
		HTTPStatus: http.StatusUnauthorized,
		Kind:       protocol.ErrorKindSessionDead,
		Message:    "refresh token expired",
		SignInDead: true,
	})
	accDead, _ := srv.pool.GetByID(v1.ID)
	if accDead.Status != accounts.StatusExpired {
		t.Fatalf("expected StatusExpired when SignInDead=true, got %s", accDead.Status)
	}
}

func TestLegacyBothPrefixModeAutoMigratesToPrefixed(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "config.json")
	legacy := `{"listen":"127.0.0.1:0","auth_dir":"` + filepath.ToSlash(filepath.Join(tmp, "auths")) + `","data_dir":"` + filepath.ToSlash(filepath.Join(tmp, "data")) + `","routing":{"prefix_mode":"both"}}`
	if err := os.WriteFile(cfgPath, []byte(legacy), 0o600); err != nil {
		t.Fatalf("write legacy config: %v", err)
	}
	cfgMgr, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("load legacy config: %v", err)
	}
	if got := cfgMgr.Get().Routing.PrefixMode; got != "prefixed" {
		t.Fatalf("expected legacy prefix_mode 'both' auto-migrated to 'prefixed', got %q", got)
	}
	persisted, err := os.ReadFile(cfgPath)
	if err != nil || strings.Contains(string(persisted), `"both"`) {
		t.Fatalf("expected persisted config.json migrated away from 'both', err=%v content=%s", err, string(persisted))
	}

	logger := logging.New("info", 200)
	httpFac := netx.NewFactory("")
	pool, err := accounts.NewPool(cfgMgr, logger)
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	if _, err := pool.SaveCredential(&accounts.Credential{
		Channel:         protocol.ChannelCodeArts,
		AccessKeyID:     "AK_SINGLE",
		SecretAccessKey: "SK_SINGLE",
		SecurityToken:   "ST_SINGLE",
	}); err != nil {
		t.Fatalf("SaveCredential: %v", err)
	}
	router := accounts.NewRouter(cfgMgr, pool, httpFac, logger)
	router.SetChannelModels(protocol.ChannelCodeArts, []protocol.ModelInfo{
		{ID: "deepseek-v4.1-flash-1017", Name: "DeepSeek V4.1 Flash", Channel: protocol.ChannelCodeArts},
	})

	models := router.ListOpenAIModels()
	if len(models) != 1 || models[0].ID != "CodeArts/deepseek-v4.1-flash-1017" {
		t.Fatalf("expected exactly 1 model [CodeArts/deepseek-v4.1-flash-1017], got %+v", models)
	}
}
