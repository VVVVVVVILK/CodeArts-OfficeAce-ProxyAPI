package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"codearts2api/internal/accounts"
	"codearts2api/internal/config"
	"codearts2api/internal/logging"
	"codearts2api/internal/netx"
	"codearts2api/internal/protocol"
	"codearts2api/internal/scheduler"
	"codearts2api/web"
)

type trackedOAuthFlow struct {
	flow      *protocol.OAuthSession
	accountID string
	account   *accounts.AccountView
	saveErr   string
}

// Server 聚合多协议 AI 网关与像素风单页 Web 控制台。
type Server struct {
	cfgMgr    *config.Manager
	pool      *accounts.Pool
	router    *accounts.Router
	httpFac   *netx.Factory
	scheduler *scheduler.Engine
	logger    *logging.Logger
	startedAt time.Time

	oauthMu    sync.Mutex
	oauthFlows map[string]*trackedOAuthFlow

	sessionMu     sync.RWMutex
	panelSessions map[string]panelSession
}

// NewServer 构造网关服务实例。
func NewServer(
	cfgMgr *config.Manager,
	pool *accounts.Pool,
	router *accounts.Router,
	httpFac *netx.Factory,
	sched *scheduler.Engine,
	logger *logging.Logger,
) *Server {
	return &Server{
		cfgMgr:        cfgMgr,
		pool:          pool,
		router:        router,
		httpFac:       httpFac,
		scheduler:     sched,
		logger:        logger,
		startedAt:     time.Now(),
		oauthFlows:    make(map[string]*trackedOAuthFlow),
		panelSessions: make(map[string]panelSession),
	}
}

// Handler 返回挂载全部路由与中间件的根 HTTP 处理器。
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// 多协议 AI 网关端点（仅受 API Key 鉴权保护，与面板密码隔离）
	mux.HandleFunc("GET /v1/models", s.withAPIAuth(s.handleListModels))
	mux.HandleFunc("POST /v1/chat/completions", s.withAPIAuth(s.handleChatCompletions))
	mux.HandleFunc("POST /v1/responses", s.withAPIAuth(s.handleResponses))
	mux.HandleFunc("POST /v1/messages", s.withAPIAuth(s.handleAnthropicMessages))
	mux.HandleFunc("GET /health", s.handleHealth)

	// 管理控制台路由：同时挂载 /admin/* 与 /api/admin/* 双前缀
	mountAdmin := func(prefix string) {
		mux.HandleFunc("GET "+prefix+"/auth/status", s.handlePanelAuthStatus)
		mux.HandleFunc("POST "+prefix+"/auth/setup", s.handlePanelAuthSetup)
		mux.HandleFunc("POST "+prefix+"/auth/login", s.handlePanelAuthLogin)
		mux.HandleFunc("POST "+prefix+"/auth/logout", s.handlePanelAuthLogout)
		mux.HandleFunc("POST "+prefix+"/auth/password", s.withPanelAuth(s.handlePanelAuthChangePassword))

		mux.HandleFunc("GET "+prefix+"/overview", s.withPanelAuth(s.handleAdminOverview))

		// 账号管理与 OAuth 登录
		mux.HandleFunc("GET "+prefix+"/accounts", s.withPanelAuth(s.handleAdminListAccounts))
		mux.HandleFunc("POST "+prefix+"/accounts/oauth/start", s.withPanelAuth(s.handleAdminOAuthStart))
		mux.HandleFunc("GET "+prefix+"/accounts/oauth/poll", s.withPanelAuth(s.handleAdminOAuthPoll))
		mux.HandleFunc("POST "+prefix+"/accounts/oauth/callback", s.withPanelAuth(s.handleAdminOAuthCallback))
		mux.HandleFunc("POST "+prefix+"/accounts/import", s.withPanelAuth(s.handleAdminImportAccount))
		mux.HandleFunc("POST "+prefix+"/accounts/import-batch", s.withPanelAuth(s.handleAdminImportAccounts))
		mux.HandleFunc("POST "+prefix+"/accounts/export", s.withPanelAuth(s.handleAdminExportAccounts))
		mux.HandleFunc("POST "+prefix+"/accounts/refresh-balances", s.withPanelAuth(s.handleAdminRefreshAllBalances))
		mux.HandleFunc("POST "+prefix+"/accounts/batch", s.withPanelAuth(s.handleAdminBatchAccounts))
		mux.HandleFunc("PUT "+prefix+"/accounts/{id}", s.withPanelAuth(s.handleAdminUpdateAccount))
		mux.HandleFunc("DELETE "+prefix+"/accounts/{id}", s.withPanelAuth(s.handleAdminDeleteAccount))
		mux.HandleFunc("POST "+prefix+"/accounts/{id}/refresh-token", s.withPanelAuth(s.handleAdminRefreshToken))
		mux.HandleFunc("POST "+prefix+"/accounts/{id}/refresh-balance", s.withPanelAuth(s.handleAdminRefreshBalance))
		mux.HandleFunc("GET "+prefix+"/accounts/{id}/balance-history", s.withPanelAuth(s.handleAdminAccountBalanceHistory))
		mux.HandleFunc("DELETE "+prefix+"/accounts/{id}/balance-history", s.withPanelAuth(s.handleAdminClearAccountBalanceHistory))
		mux.HandleFunc("GET "+prefix+"/balance-history", s.withPanelAuth(s.handleAdminBalanceHistory))

		// 每日签到
		mux.HandleFunc("POST "+prefix+"/checkin/run", s.withPanelAuth(s.handleAdminCheckinRun))
		mux.HandleFunc("GET "+prefix+"/checkin/history", s.withPanelAuth(s.handleAdminCheckinHistory))

		// 模型目录与路由
		mux.HandleFunc("GET "+prefix+"/models", s.withPanelAuth(s.handleAdminModels))
		mux.HandleFunc("POST "+prefix+"/models/refresh", s.withPanelAuth(s.handleAdminRefreshModels))
		mux.HandleFunc("PUT "+prefix+"/models/routing", s.withPanelAuth(s.handleAdminUpdateRouting))

		// API Key 管理
		mux.HandleFunc("GET "+prefix+"/apikeys", s.withPanelAuth(s.handleAdminListAPIKeys))
		mux.HandleFunc("POST "+prefix+"/apikeys", s.withPanelAuth(s.handleAdminCreateAPIKey))
		mux.HandleFunc("PUT "+prefix+"/apikeys/{id}", s.withPanelAuth(s.handleAdminUpdateAPIKey))
		mux.HandleFunc("DELETE "+prefix+"/apikeys/{id}", s.withPanelAuth(s.handleAdminDeleteAPIKey))

		// 日志与设置
		mux.HandleFunc("GET "+prefix+"/logs", s.withPanelAuth(s.handleAdminLogs))
		mux.HandleFunc("DELETE "+prefix+"/logs", s.withPanelAuth(s.handleAdminClearLogs))
		mux.HandleFunc("GET "+prefix+"/settings", s.withPanelAuth(s.handleAdminGetSettings))
		mux.HandleFunc("PUT "+prefix+"/settings", s.withPanelAuth(s.handleAdminUpdateSettings))
	}
	mountAdmin("/admin")
	mountAdmin("/api/admin")

	// 内嵌单页像素风 Web 控制台
	mux.HandleFunc("GET /", s.handleConsoleIndex)

	return s.withRecovery(s.withCORS(mux))
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"service": "CodeArts-OfficeAce-ProxyAPI",
		"version": config.Version,
	})
}

func (s *Server) handleConsoleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && r.URL.Path != "/index.html" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(web.IndexHTML)
}

func (s *Server) withRecovery(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				if s.logger != nil {
					s.logger.Error("Gateway", "捕获未处理异常 (%s %s): %v\n%s", r.Method, r.URL.Path, rec, string(debug.Stack()))
				}
				writeJSON(w, http.StatusInternalServerError, map[string]any{
					"error": map[string]any{
						"message": fmt.Sprintf("网关内部异常: %v", rec),
						"type":    "server_error",
					},
				})
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (s *Server) withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Api-Key, x-api-key, X-Panel-Session, anthropic-version, anthropic-beta")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) withAPIAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cfg := s.cfgMgr.Get()
		provided := extractClientKey(r)
		authEnabled, valid := cfg.ValidateClientAPIKey(provided)
		if !authEnabled || valid {
			next(w, r)
			return
		}
		if provided == "" {
			writeAuthError(w, r.URL.Path, "缺少网关访问密钥（请通过 Authorization: Bearer 或 x-api-key 传入）")
			return
		}
		writeAuthError(w, r.URL.Path, "无效或已停用的网关访问 API Key")
	}
}

func extractClientKey(r *http.Request) string {
	if v := strings.TrimSpace(r.Header.Get("x-api-key")); v != "" {
		return v
	}
	if v := strings.TrimSpace(r.Header.Get("X-Api-Key")); v != "" {
		return v
	}
	h := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(h) > 7 && strings.EqualFold(h[:7], "Bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

func writeAuthError(w http.ResponseWriter, path, message string) {
	if strings.HasPrefix(path, "/v1/messages") {
		writeJSON(w, http.StatusUnauthorized, map[string]any{
			"type":  "error",
			"error": map[string]any{"type": "authentication_error", "message": message},
		})
		return
	}
	writeJSON(w, http.StatusUnauthorized, map[string]any{
		"error": map[string]any{"message": message, "type": "invalid_request_error", "code": "invalid_api_key"},
	})
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func sleepWithContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return true
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func calcBackoff(attempt int, cfg config.RetryConfig, retryAfter time.Duration) time.Duration {
	if retryAfter > 0 {
		maxD := time.Duration(cfg.MaxBackoffMs) * time.Millisecond
		if retryAfter > maxD {
			return maxD
		}
		return retryAfter
	}
	base := time.Duration(cfg.BaseBackoffMs) * time.Millisecond
	maxD := time.Duration(cfg.MaxBackoffMs) * time.Millisecond
	d := base << min(attempt, 6)
	if d > maxD {
		return maxD
	}
	return d
}
