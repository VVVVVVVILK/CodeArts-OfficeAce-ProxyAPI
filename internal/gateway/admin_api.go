package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"codearts2api/internal/accounts"
	"codearts2api/internal/config"
	"codearts2api/internal/netx"
	"codearts2api/internal/protocol"
)

func (s *Server) handleAdminOverview(w http.ResponseWriter, _ *http.Request) {
	cfg := s.cfgMgr.Get()
	stats := s.pool.Stats()
	models := s.router.ListOpenAIModels()
	recentBal := s.pool.BalanceHistory("", 15)
	split := s.pool.BalanceHistorySplit("", 50)

	writeJSON(w, http.StatusOK, map[string]any{
		"version":                config.Version,
		"uptime_sec":             int64(time.Since(s.startedAt).Seconds()),
		"started_at":             s.startedAt.Format("2006-01-02 15:04:05"),
		"listen":                 cfg.Listen,
		"port":                   cfg.ListenPort(),
		"auth_dir":               cfg.AuthDir,
		"proxy":                  cfg.Proxy,
		"api_auth_on":            len(cfg.APIKeys) > 0,
		"apikey_cnt":             len(cfg.APIKeys),
		"checkin":                cfg.Checkin,
		"concurrency":            cfg.Concurrency,
		"stats":                  stats,
		"model_count":            len(models),
		"recent_balance_changes": recentBal,
		"balance_abnormal_count": split.AbnormalCount,
	})
}

func (s *Server) handleAdminListAccounts(w http.ResponseWriter, r *http.Request) {
	_ = s.pool.SyncFromDisk()
	ch := strings.TrimSpace(r.URL.Query().Get("channel"))
	views := s.pool.ListViews(ch)
	writeJSON(w, http.StatusOK, map[string]any{
		"accounts": views,
		"stats":    s.pool.Stats(),
	})
}

// handleAdminOAuthStart 启动 CodeArts 或 OfficeAce 的本地回环 OAuth 登录并返回授权链接。
func (s *Server) handleAdminOAuthStart(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Channel string `json:"channel"`
		Alias   string `json:"alias"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)

	ch := protocol.ParseChannel(body.Channel)
	alias := strings.TrimSpace(body.Alias)

	client := s.httpFac.Client(45 * time.Second)
	var tracked *trackedOAuthFlow

	flow, err := protocol.OpenOAuthSession(client, ch, func(oc protocol.OAuthCredential) {
		cred := accounts.FromOAuthCredential(oc)
		if alias != "" {
			cred.Alias = alias
		}
		view, saveErr := s.pool.SaveCredential(cred)
		s.oauthMu.Lock()
		if tracked != nil {
			if saveErr != nil {
				tracked.saveErr = saveErr.Error()
			} else {
				tracked.accountID = view.ID
				v := view
				tracked.account = &v
			}
		}
		s.oauthMu.Unlock()

		if saveErr != nil {
			if s.logger != nil {
				s.logger.Error("OAuth", "%s OAuth 换票后保存账号失败: %v", ch.DisplayName(), saveErr)
			}
		} else {
			if s.logger != nil {
				s.logger.Info("OAuth", "%s OAuth 登录成功，账号 [%s] 已入池", ch.DisplayName(), view.Label)
			}
			go func(accID string, channel protocol.Channel) {
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				defer cancel()
				_, _ = s.scheduler.RefreshAccountBalanceWithTrigger(ctx, accID, "login")
				_ = s.router.SyncChannelModels(ctx, channel)
			}(view.ID, view.Channel)
		}
	})
	if err != nil {
		if s.logger != nil {
			s.logger.Error("OAuth", "启动 %s OAuth 本地回调服务失败: %v", ch.DisplayName(), err)
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "启动 OAuth 回调服务失败: " + err.Error()})
		return
	}
	flow.OnFailure(func(reason string) {
		if s.logger != nil {
			s.logger.Error("OAuth", "%s OAuth 回调换票失败 (flow=%s): %s", ch.DisplayName(), flow.ID, reason)
		}
	})

	tracked = &trackedOAuthFlow{flow: flow}
	s.oauthMu.Lock()
	// 清理过期的旧会话
	now := time.Now()
	for k, v := range s.oauthFlows {
		if now.After(v.flow.ExpiresAt.Add(5 * time.Minute)) {
			v.flow.Stop()
			delete(s.oauthFlows, k)
		}
	}
	s.oauthFlows[flow.ID] = tracked
	s.oauthMu.Unlock()

	if s.logger != nil {
		s.logger.Info("OAuth", "已启动 %s OAuth 登录会话 %s，本地回调端口 %d", ch.DisplayName(), flow.ID, flow.Port)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"flow_id":    flow.ID,
		"channel":    ch,
		"port":       flow.Port,
		"login_url":  flow.LoginURL,
		"expires_at": flow.ExpiresAt.Format("2006-01-02 15:04:05"),
		"message":    fmt.Sprintf("已启动本地回调监听 127.0.0.1:%d，请在浏览器打开链接完成华为云登录", flow.Port),
	})
}

// handleAdminOAuthPoll 轮询 OAuth 会话状态，登录成功后直接返回已入池账号。
func (s *Server) handleAdminOAuthPoll(w http.ResponseWriter, r *http.Request) {
	flowID := strings.TrimSpace(r.URL.Query().Get("flow_id"))
	s.oauthMu.Lock()
	tracked, ok := s.oauthFlows[flowID]
	var accCopy *accounts.AccountView
	var saveErr string
	if ok && tracked != nil {
		if tracked.account != nil {
			v := *tracked.account
			accCopy = &v
		}
		saveErr = tracked.saveErr
	}
	s.oauthMu.Unlock()

	if !ok || tracked == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "OAuth 登录会话不存在或已过期"})
		return
	}
	snap := tracked.flow.State()
	if saveErr != "" {
		snap.Status = "failed"
		snap.Error = "保存账号失败: " + saveErr
	}
	resp := map[string]any{
		"flow_id":    snap.FlowID,
		"channel":    snap.Channel,
		"status":     snap.Status,
		"error":      snap.Error,
		"expires_at": snap.ExpiresAt,
	}
	if accCopy != nil {
		resp["account"] = accCopy
	}
	writeJSON(w, http.StatusOK, resp)
}

// handleAdminOAuthCallback 支持远程部署时手动粘贴回调 URL 或授权码完成登录。
func (s *Server) handleAdminOAuthCallback(w http.ResponseWriter, r *http.Request) {
	var body struct {
		FlowID      string `json:"flow_id"`
		CallbackURL string `json:"callback_url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "参数解析失败"})
		return
	}
	s.oauthMu.Lock()
	tracked, ok := s.oauthFlows[strings.TrimSpace(body.FlowID)]
	s.oauthMu.Unlock()
	if !ok || tracked == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "OAuth 会话不存在或已过期"})
		return
	}
	if _, err := tracked.flow.SubmitCallback(r.Context(), body.CallbackURL); err != nil {
		if s.logger != nil {
			s.logger.Error("OAuth", "手动回调换票失败 (flow=%s): %v", body.FlowID, err)
		}
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.oauthMu.Lock()
	acc := tracked.account
	saveErr := tracked.saveErr
	s.oauthMu.Unlock()
	if saveErr != "" {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": saveErr})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"message": "手动回调换票成功，账号已入池",
		"account": acc,
	})
}

func (s *Server) handleAdminImportAccount(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Channel string `json:"channel"`
		Alias   string `json:"alias"`
		Note    string `json:"note"`
		Raw     string `json:"raw"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请求参数解析失败: " + err.Error()})
		return
	}
	rawBytes := []byte(strings.TrimSpace(body.Raw))
	if len(rawBytes) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请粘贴凭据 JSON 内容"})
		return
	}
	var chHint protocol.Channel
	if strings.TrimSpace(body.Channel) != "" {
		chHint = protocol.ParseChannel(body.Channel)
	}
	cred, err := accounts.ParseCredentialJSON(rawBytes, chHint)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if chHint != "" {
		cred.Channel = chHint
	}
	if strings.TrimSpace(body.Alias) != "" {
		cred.Alias = strings.TrimSpace(body.Alias)
	}
	if strings.TrimSpace(body.Note) != "" {
		cred.Note = strings.TrimSpace(body.Note)
	}

	view, err := s.pool.SaveCredential(cred)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "保存凭据失败: " + err.Error()})
		return
	}
	if s.logger != nil {
		s.logger.Info("Admin", "已导入账号 [%s]（%s）", view.Label, view.Channel.DisplayName())
	}
	go func(id string, ch protocol.Channel) {
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		_, _ = s.scheduler.RefreshAccountBalanceWithTrigger(ctx, id, "import")
		_ = s.router.SyncChannelModels(ctx, ch)
	}(view.ID, view.Channel)

	writeJSON(w, http.StatusOK, map[string]any{
		"message": "凭据导入成功",
		"account": view,
	})
}

func (s *Server) handleAdminUpdateAccount(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	var body struct {
		Alias    *string `json:"alias"`
		Note     *string `json:"note"`
		Disabled *bool   `json:"disabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "参数解析失败"})
		return
	}
	if err := s.pool.UpdateMeta(id, body.Alias, body.Note, body.Disabled); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
		return
	}
	s.router.PruneInactiveChannels()
	if body.Disabled != nil && !*body.Disabled {
		if acc, ok := s.pool.GetByID(id); ok {
			go func(ch protocol.Channel) {
				ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
				defer cancel()
				_ = s.router.SyncChannelModels(ctx, ch)
			}(acc.Cred.Channel)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"message": "账号信息已更新"})
}

func (s *Server) handleAdminDeleteAccount(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if err := s.pool.Delete(id); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
		return
	}
	s.router.PruneInactiveChannels()
	if s.logger != nil {
		s.logger.Info("Admin", "已删除账号: %s", id)
	}
	writeJSON(w, http.StatusOK, map[string]any{"message": "账号已删除"})
}

func (s *Server) handleAdminBatchAccounts(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Action string   `json:"action"` // enable | disable | delete
		IDs    []string `json:"ids"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "参数解析失败"})
		return
	}
	if len(body.IDs) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请先勾选至少一个账号"})
		return
	}
	var affected int
	switch strings.ToLower(strings.TrimSpace(body.Action)) {
	case "enable":
		affected = s.pool.BatchSetDisabled(body.IDs, false)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			_ = s.router.RefreshAllModels(ctx)
		}()
	case "disable":
		affected = s.pool.BatchSetDisabled(body.IDs, true)
		s.router.PruneInactiveChannels()
	case "delete":
		affected = s.pool.BatchDelete(body.IDs)
		s.router.PruneInactiveChannels()
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "不支持的批量动作: " + body.Action})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"message":  fmt.Sprintf("批量操作完成，共处理 %d 个账号", affected),
		"affected": affected,
	})
}

func (s *Server) handleAdminRefreshToken(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if _, err := s.scheduler.RefreshAccountToken(r.Context(), id); err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"message": "Token 续期成功并已写回磁盘"})
}

func (s *Server) handleAdminRefreshBalance(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	usage, err := s.scheduler.RefreshAccountBalanceWithTrigger(r.Context(), id, "manual")
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"message": fmt.Sprintf("余额刷新成功：剩余 %.2f / %.2f %s", usage.RemainCredit, usage.TotalCredit, usage.Unit),
		"usage":   usage,
	})
}

func (s *Server) handleAdminRefreshAllBalances(w http.ResponseWriter, r *http.Request) {
	okCount := s.scheduler.RefreshAllBalancesWithTrigger(r.Context(), "manual")
	writeJSON(w, http.StatusOK, map[string]any{
		"message": fmt.Sprintf("全池余额刷新完成，成功更新 %d 个账号", okCount),
		"updated": okCount,
		"stats":   s.pool.Stats(),
	})
}

func (s *Server) handleAdminAccountBalanceHistory(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	limit := 200
	if q := strings.TrimSpace(r.URL.Query().Get("limit")); q != "" {
		if n, err := strconv.Atoi(q); err == nil && n > 0 && n <= 300 {
			limit = n
		}
	}
	acc, ok := s.pool.GetByID(id)
	label := id
	bal := 0.0
	balKnown := false
	if ok {
		label = acc.Cred.DisplayLabel()
		bal = acc.Balance
		balKnown = acc.BalanceKnown
	}
	split := s.pool.BalanceHistorySplit(id, limit)
	writeJSON(w, http.StatusOK, map[string]any{
		"account_id":     id,
		"account_label":  label,
		"balance":        bal,
		"balance_known":  balKnown,
		"usage_history":  split.Usage,
		"event_history":  split.Events,
		"usage_count":    split.UsageCount,
		"event_count":    split.EventCount,
		"abnormal_count": split.AbnormalCount,
		"history":        s.pool.BalanceHistory(id, limit),
	})
}

func (s *Server) handleAdminClearAccountBalanceHistory(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	cleared := s.pool.ClearBalanceHistory(id)
	writeJSON(w, http.StatusOK, map[string]any{
		"message": fmt.Sprintf("已清空 %d 条积分流水", cleared),
		"cleared": cleared,
	})
}

func (s *Server) handleAdminBalanceHistory(w http.ResponseWriter, r *http.Request) {
	accountID := strings.TrimSpace(r.URL.Query().Get("account_id"))
	limit := 100
	if q := strings.TrimSpace(r.URL.Query().Get("limit")); q != "" {
		if n, err := strconv.Atoi(q); err == nil && n > 0 && n <= 300 {
			limit = n
		}
	}
	split := s.pool.BalanceHistorySplit(accountID, limit)
	writeJSON(w, http.StatusOK, map[string]any{
		"usage_history":  split.Usage,
		"event_history":  split.Events,
		"abnormal_count": split.AbnormalCount,
		"history":        s.pool.BalanceHistory(accountID, limit),
	})
}

func (s *Server) handleAdminCheckinRun(w http.ResponseWriter, r *http.Request) {
	var body struct {
		AccountID string `json:"account_id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)

	if id := strings.TrimSpace(body.AccountID); id != "" {
		rec := s.scheduler.CheckinAccount(r.Context(), id, "manual")
		writeJSON(w, http.StatusOK, map[string]any{
			"message": fmt.Sprintf("[%s] %s", rec.AccountLabel, rec.Message),
			"results": []any{rec},
		})
		return
	}
	results := s.scheduler.CheckinAll(r.Context(), "manual")
	claimed := 0
	for _, rec := range results {
		if rec.Status == "claimed" {
			claimed++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"message": fmt.Sprintf("全池签到完成：共处理 %d 个账号，新领取 %d 个", len(results), claimed),
		"results": results,
	})
}

func (s *Server) handleAdminCheckinHistory(w http.ResponseWriter, r *http.Request) {
	limit := 100
	if q := r.URL.Query().Get("limit"); q != "" {
		if n, err := strconv.Atoi(q); err == nil && n > 0 {
			limit = n
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"config":  s.cfgMgr.Get().Checkin,
		"history": s.scheduler.History(limit),
	})
}

func (s *Server) handleAdminModels(w http.ResponseWriter, _ *http.Request) {
	cfg := s.cfgMgr.Get()
	writeJSON(w, http.StatusOK, map[string]any{
		"models":      s.router.ListAllModelsForAdmin(),
		"routing":     cfg.Routing,
		"sync_status": s.router.SyncStatuses(),
	})
}

func (s *Server) handleAdminRefreshModels(w http.ResponseWriter, r *http.Request) {
	statuses := s.router.RefreshAllModels(r.Context())
	ca := statuses["codearts"]
	oa := statuses["officeace"]

	if !ca.HasAccount && !oa.HasAccount {
		writeJSON(w, http.StatusOK, map[string]any{
			"message":     "当前 CodeArts 与 OfficeAce 均无已启用的有效账号，模型目录已保持为空",
			"sync_status": statuses,
			"models":      s.router.ListAllModelsForAdmin(),
		})
		return
	}

	var errs []string
	if ca.HasAccount && ca.ErrorMessage != "" {
		errs = append(errs, "CodeArts："+ca.ErrorMessage)
	}
	if oa.HasAccount && oa.ErrorMessage != "" {
		errs = append(errs, "OfficeAce："+oa.ErrorMessage)
	}
	total := ca.ModelCount + oa.ModelCount
	if len(errs) > 0 && total == 0 {
		writeJSON(w, http.StatusBadGateway, map[string]any{
			"error":       "实时同步模型目录失败：" + strings.Join(errs, "；"),
			"sync_status": statuses,
			"models":      s.router.ListAllModelsForAdmin(),
		})
		return
	}

	msg := fmt.Sprintf("实时同步完成：CodeArts %d 个 / OfficeAce %d 个", ca.ModelCount, oa.ModelCount)
	if len(errs) > 0 {
		msg += "（部分渠道失败：" + strings.Join(errs, "；") + "）"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"message":     msg,
		"sync_status": statuses,
		"models":      s.router.ListAllModelsForAdmin(),
	})
}

func (s *Server) handleAdminUpdateRouting(w http.ResponseWriter, r *http.Request) {
	var body struct {
		PrefixMode     *string             `json:"prefix_mode"`
		DisabledModels *[]string           `json:"disabled_models"`
		Aliases        map[string][]string `json:"aliases"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "参数解析失败: " + err.Error()})
		return
	}
	updated, err := s.cfgMgr.Update(func(c *config.Config) error {
		if body.PrefixMode != nil {
			c.Routing.PrefixMode = *body.PrefixMode
		}
		if body.DisabledModels != nil {
			c.Routing.DisabledModels = *body.DisabledModels
		}
		if body.Aliases != nil {
			c.Routing.Aliases = body.Aliases
		}
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "保存模型路由失败: " + err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"message": "模型路由规则已保存并生效",
		"routing": updated.Routing,
	})
}

func (s *Server) handleAdminGetSettings(w http.ResponseWriter, _ *http.Request) {
	cfg := s.cfgMgr.Get()
	writeJSON(w, http.StatusOK, map[string]any{
		"listen":      cfg.Listen,
		"log_level":   cfg.LogLevel,
		"auth_dir":    cfg.AuthDir,
		"data_dir":    cfg.DataDir,
		"proxy":       cfg.Proxy,
		"concurrency": cfg.Concurrency,
		"retry":       cfg.Retry,
		"checkin":     cfg.Checkin,
	})
}

func (s *Server) handleAdminUpdateSettings(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Listen      *string                   `json:"listen"`
		LogLevel    *string                   `json:"log_level"`
		Proxy       *string                   `json:"proxy"`
		Concurrency *config.ConcurrencyConfig `json:"concurrency"`
		Retry       *config.RetryConfig       `json:"retry"`
		Checkin     *config.CheckinConfig     `json:"checkin"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "解析设置参数失败: " + err.Error()})
		return
	}
	if body.Proxy != nil {
		if err := netx.ValidateProxyURL(*body.Proxy); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
	}

	oldListen := s.cfgMgr.Get().Listen
	updated, err := s.cfgMgr.Update(func(c *config.Config) error {
		if body.Listen != nil {
			c.Listen = *body.Listen
		}
		if body.LogLevel != nil {
			c.LogLevel = *body.LogLevel
		}
		if body.Proxy != nil {
			c.Proxy = strings.TrimSpace(*body.Proxy)
		}
		if body.Concurrency != nil {
			c.Concurrency = *body.Concurrency
		}
		if body.Retry != nil {
			c.Retry = *body.Retry
		}
		if body.Checkin != nil {
			c.Checkin = *body.Checkin
		}
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "保存配置失败: " + err.Error()})
		return
	}

	s.httpFac.UpdateProxy(updated.Proxy)
	if s.logger != nil {
		s.logger.SetLevel(updated.LogLevel)
		s.logger.Info("Settings", "系统设置已更新（代理=%s，并发上限=%d，自动签到=%v %s）",
			netx.RedactProxyURL(updated.Proxy), updated.Concurrency.MaxInflightPerAccount,
			updated.Checkin.Enabled, updated.Checkin.Time)
	}

	msg := "配置已保存并立即生效"
	if updated.Listen != oldListen {
		msg = "配置已保存（监听地址变更将在下次重启程序后生效）"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"message":  msg,
		"settings": updated,
	})
}

func (s *Server) handleAdminLogs(w http.ResponseWriter, r *http.Request) {
	limit := 200
	if q := r.URL.Query().Get("limit"); q != "" {
		if n, err := strconv.Atoi(q); err == nil && n > 0 {
			limit = n
		}
	}
	level := strings.TrimSpace(r.URL.Query().Get("level"))
	var entries any = []any{}
	if s.logger != nil {
		entries = s.logger.Recent(limit, level)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"level": s.cfgMgr.Get().LogLevel,
		"logs":  entries,
	})
}

func (s *Server) handleAdminClearLogs(w http.ResponseWriter, _ *http.Request) {
	if s.logger != nil {
		s.logger.Clear()
	}
	writeJSON(w, http.StatusOK, map[string]any{"message": "内存日志已清空"})
}
