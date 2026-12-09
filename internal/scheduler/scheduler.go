package scheduler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"codearts2api/internal/accounts"
	"codearts2api/internal/config"
	"codearts2api/internal/logging"
	"codearts2api/internal/netx"
	"codearts2api/internal/protocol"
)

// CheckinRecord 记录单次账号每日签到的历史审计。
type CheckinRecord struct {
	Date         string  `json:"date,omitempty"` // 北京时间 YYYY-MM-DD（用于重启去重）
	Time         string  `json:"time"`
	AccountID    string  `json:"account_id"`
	AccountLabel string  `json:"account_label"`
	Channel      string  `json:"channel"`
	Status       string  `json:"status"` // claimed | done | inactive | ineligible | failed
	Credit       float64 `json:"credit,omitempty"`
	ErrorCode    string  `json:"error_code,omitempty"`
	Message      string  `json:"message"`
	Trigger      string  `json:"trigger"` // manual | schedule
}

type refreshBackoffState struct {
	failures int
	nextTry  time.Time
}

// Engine 统一管理后台定时巡检（Token 自动续期、余额刷新、模型同步、每日北京时间定时签到）。
type Engine struct {
	cfgMgr  *config.Manager
	pool    *accounts.Pool
	router  *accounts.Router
	httpFac *netx.Factory
	logger  *logging.Logger

	mu             sync.RWMutex
	history        []CheckinRecord
	lastAutoDay    string
	runningCheckin bool
	refreshBackoff map[string]refreshBackoffState

	// 可注入钩子（默认指向真实实现，便于单元测试精确验证边界逻辑）
	nowFn     func() time.Time
	staggerFn func(context.Context, time.Duration) bool
	refreshFn func(context.Context, *http.Client, protocol.OAuthCredential) (protocol.OAuthCredential, error)
}

// New 构造后台调度引擎。
func New(cfgMgr *config.Manager, pool *accounts.Pool, router *accounts.Router, httpFac *netx.Factory, logger *logging.Logger) *Engine {
	e := &Engine{
		cfgMgr:         cfgMgr,
		pool:           pool,
		router:         router,
		httpFac:        httpFac,
		logger:         logger,
		history:        make([]CheckinRecord, 0, 64),
		refreshBackoff: make(map[string]refreshBackoffState),
		nowFn:          time.Now,
		staggerFn:      sleepWithContext,
		refreshFn: func(ctx context.Context, client *http.Client, cred protocol.OAuthCredential) (protocol.OAuthCredential, error) {
			return protocol.NewTokenClient(client).Renew(ctx, cred)
		},
	}
	e.loadHistory()
	return e
}

func sleepWithContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return true
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func (e *Engine) now() time.Time {
	if e.nowFn != nil {
		return e.nowFn()
	}
	return time.Now()
}

func (e *Engine) historyPath() string {
	dataDir := "./data"
	if e.cfgMgr != nil {
		if d := strings.TrimSpace(e.cfgMgr.Get().DataDir); d != "" {
			dataDir = d
		}
	}
	return filepath.Join(dataDir, "checkin_history.json")
}

func recordBeijingDate(rec CheckinRecord) string {
	if d := strings.TrimSpace(rec.Date); len(d) >= 10 {
		return d[:10]
	}
	if t := strings.TrimSpace(rec.Time); len(t) >= 10 {
		return t[:10]
	}
	return ""
}

func (e *Engine) loadHistory() {
	raw, err := os.ReadFile(e.historyPath())
	if err != nil {
		return
	}
	var list []CheckinRecord
	if json.Unmarshal(raw, &list) == nil {
		today := protocol.FormatBeijingDate(e.now())
		lastAuto := ""
		for _, rec := range list {
			d := recordBeijingDate(rec)
			if d == today && (rec.Trigger == "schedule" || rec.Trigger == "auto") {
				lastAuto = today
				break
			}
		}
		e.mu.Lock()
		e.history = list
		if lastAuto != "" {
			e.lastAutoDay = lastAuto
		}
		e.mu.Unlock()
	}
}

func (e *Engine) saveHistoryLocked() {
	path := e.historyPath()
	_ = os.MkdirAll(filepath.Dir(path), 0o755)
	if len(e.history) > 300 {
		e.history = e.history[:300]
	}
	b, err := json.MarshalIndent(e.history, "", "  ")
	if err != nil {
		return
	}
	tmp := path + ".tmp"
	if os.WriteFile(tmp, append(b, '\n'), 0o600) == nil {
		_ = os.Rename(tmp, path)
	}
}

func (e *Engine) appendHistory(rec CheckinRecord) {
	e.mu.Lock()
	e.history = append([]CheckinRecord{rec}, e.history...)
	e.saveHistoryLocked()
	e.mu.Unlock()
}

// hasCompletedCheckinTodayLocked 检查指定账号在北京时间 today 是否已有成功/已领的签到记录。
func (e *Engine) hasCompletedCheckinTodayLocked(accountID, today string) bool {
	for _, rec := range e.history {
		if rec.AccountID != accountID {
			continue
		}
		if recordBeijingDate(rec) != today {
			continue
		}
		if rec.Status == "claimed" || rec.Status == "done" {
			return true
		}
	}
	return false
}

// History 返回最近 limit 条签到历史记录（倒序）。
func (e *Engine) History(limit int) []CheckinRecord {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if limit <= 0 || limit > len(e.history) {
		limit = len(e.history)
	}
	out := make([]CheckinRecord, limit)
	copy(out, e.history[:limit])
	return out
}

// Start 启动后台协程：启动初检 + 定时 Token 续期 + 余额巡检 + 模型目录定时同步 + 每日签到。
func (e *Engine) Start(ctx context.Context) {
	// 启动异步初始化模型目录与余额
	go func() {
		initCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
		defer cancel()
		if len(e.pool.AllAccounts()) > 0 {
			e.RefreshExpiringTokens(initCtx)
			e.RefreshAllBalancesWithTrigger(initCtx, "startup")
			if e.router != nil {
				_ = e.router.RefreshAllModels(initCtx)
			}
		}
	}()

	// 每 2 分钟检查即将过期的 Token、磁盘同步与每日自动签到时间点
	go func() {
		ticker := time.NewTicker(2 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				tctx, cancel := context.WithTimeout(ctx, 90*time.Second)
				_ = e.pool.SyncFromDisk()
				if e.router != nil {
					e.router.PruneInactiveChannels()
				}
				e.RefreshExpiringTokens(tctx)
				e.maybeRunDailyCheckin(tctx)
				cancel()
			}
		}
	}()

	// 每 15 分钟自动刷新一次全池余额
	go func() {
		ticker := time.NewTicker(15 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if len(e.pool.AllAccounts()) == 0 {
					continue
				}
				bctx, cancel := context.WithTimeout(ctx, 90*time.Second)
				e.RefreshAllBalancesWithTrigger(bctx, "auto")
				cancel()
			}
		}
	}()

	// 每 30 分钟实时刷新一次活跃渠道的模型目录
	go func() {
		ticker := time.NewTicker(30 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if e.router == nil || len(e.pool.AllAccounts()) == 0 {
					continue
				}
				mctx, cancel := context.WithTimeout(ctx, 45*time.Second)
				_ = e.router.RefreshAllModels(mctx)
				cancel()
			}
		}
	}()
}

func (e *Engine) pendingCheckinAccounts(today string) []*accounts.Account {
	accs := e.pool.AllAccounts()
	e.mu.RLock()
	defer e.mu.RUnlock()
	var pending []*accounts.Account
	for _, acc := range accs {
		if acc.Cred.Disabled || acc.Status == accounts.StatusExpired {
			continue
		}
		if e.hasCompletedCheckinTodayLocked(acc.ID, today) {
			continue
		}
		pending = append(pending, acc)
	}
	return pending
}

func (e *Engine) activeCheckinEligibleCount() int {
	count := 0
	for _, acc := range e.pool.AllAccounts() {
		if acc.Cred.Disabled || acc.Status == accounts.StatusExpired {
			continue
		}
		count++
	}
	return count
}

func (e *Engine) maybeRunDailyCheckin(ctx context.Context) {
	cfg := e.cfgMgr.Get()
	if !cfg.Checkin.Enabled {
		return
	}
	nowBJ := e.now().In(protocol.BeijingLocation)
	today := nowBJ.Format("2006-01-02")
	clockNow := nowBJ.Format("15:04")

	if clockNow < cfg.Checkin.Time {
		return
	}

	// 无可用账号时不记录也不消耗今日签到标记，避免 0 账号空转刷日志
	activeCount := e.activeCheckinEligibleCount()
	if activeCount == 0 {
		if e.logger != nil {
			e.logger.Debug("Checkin", "当前无已启用的就绪账号，跳过今日自动签到检查（北京时间 %s）", clockNow)
		}
		return
	}

	e.mu.RLock()
	already := e.lastAutoDay == today
	e.mu.RUnlock()
	if already {
		return
	}

	pending := e.pendingCheckinAccounts(today)
	if len(pending) == 0 {
		// 所有就绪账号今日均已在 checkin_history.json 中签到完成（例如服务重启后），静默记账避免重复触发
		e.mu.Lock()
		e.lastAutoDay = today
		e.mu.Unlock()
		if e.logger != nil {
			e.logger.Debug("Checkin", "全部 %d 个就绪账号今日（%s）均已签到完成，跳过自动签到", activeCount, today)
		}
		return
	}

	e.mu.Lock()
	if e.lastAutoDay == today {
		e.mu.Unlock()
		return
	}
	e.lastAutoDay = today
	e.mu.Unlock()

	if e.logger != nil {
		if isWithinCheckinWindow(clockNow, cfg.Checkin.Time, 10) {
			e.logger.Info("Checkin", "到达每日自动签到时间（北京时间 %s），开始为 %d 个账号执行自动签到…", cfg.Checkin.Time, len(pending))
		} else {
			e.logger.Info("Checkin", "当前北京时间 %s 已过设定签到时间（%s），开始为 %d 个今日未签到账号执行补签…", clockNow, cfg.Checkin.Time, len(pending))
		}
	}
	e.CheckinAll(ctx, "schedule")
}

func isWithinCheckinWindow(clockNow, targetClock string, windowMin int) bool {
	tNow, err1 := time.Parse("15:04", clockNow)
	tTarget, err2 := time.Parse("15:04", targetClock)
	if err1 != nil || err2 != nil {
		return clockNow == targetClock
	}
	diff := tNow.Sub(tTarget)
	return diff >= 0 && diff <= time.Duration(windowMin)*time.Minute
}

func nextRefreshBackoff(failures int) time.Duration {
	if failures <= 0 {
		return 15 * time.Minute
	}
	d := 15 * time.Minute
	for i := 1; i < failures; i++ {
		d *= 2
		if d >= 12*time.Hour {
			return 12 * time.Hour
		}
	}
	return d
}

// RefreshExpiringTokens 巡检所有启用账号，对临近到期的 STS 临时凭据提前无感续期（含瞬态故障指数退避）。
func (e *Engine) RefreshExpiringTokens(ctx context.Context) {
	now := e.now()
	for _, acc := range e.pool.AllAccounts() {
		if acc.Cred.Disabled || acc.Status == accounts.StatusExpired || strings.TrimSpace(acc.Cred.RefreshToken) == "" {
			continue
		}
		e.mu.RLock()
		bo, hasBO := e.refreshBackoff[acc.ID]
		e.mu.RUnlock()
		if hasBO && now.Before(bo.nextTry) {
			continue
		}

		exp, ok := acc.Cred.ExpiryTime()
		if !ok {
			continue
		}
		lead := 30 * time.Minute
		if acc.Cred.Channel == protocol.ChannelOfficeAce {
			lead = 10 * time.Minute
		}
		if exp.Sub(now) <= lead {
			if _, err := e.RefreshAccountTokenIfStale(ctx, acc.ID, acc.Cred.AccessKeyID); err != nil {
				var uerr *protocol.UpstreamError
				if errors.As(err, &uerr) && uerr.SignInDead {
					// 彻底失效：由 RefreshAccountTokenIfStale 标为 Expired 并记录 ERROR，清理退避表
					e.mu.Lock()
					delete(e.refreshBackoff, acc.ID)
					e.mu.Unlock()
					continue
				}
				// 瞬态网络/STS 不可达：指数退避（15m -> 12h），避免每 2 分钟打爆上游
				e.mu.Lock()
				st := e.refreshBackoff[acc.ID]
				st.failures++
				delay := nextRefreshBackoff(st.failures)
				st.nextTry = e.now().Add(delay)
				e.refreshBackoff[acc.ID] = st
				e.mu.Unlock()
				if e.logger != nil {
					e.logger.Warn("Refresh", "定时续期账号 [%s] 遇到瞬态异常（第 %d 次），%s 后重试: %v",
						acc.Cred.DisplayLabel(), st.failures, delay.Round(time.Minute), err)
				}
			}
		}
	}
}

// RefreshAccountToken 对单个账号执行带互斥锁的强制 STS Token 续期并写盘。
func (e *Engine) RefreshAccountToken(ctx context.Context, id string) (protocol.OAuthCredential, error) {
	return e.RefreshAccountTokenIfStale(ctx, id, "")
}

// RefreshAccountTokenIfStale 对单个账号执行带互斥锁的 STS Token 续期。
// 若传入 staleAccessKey，在获得互斥锁后发现内存凭据已被其他并发请求刷新过（AK 已变化），直接复用新凭据，绝不重复消费一次性 refresh_token。
func (e *Engine) RefreshAccountTokenIfStale(ctx context.Context, id, staleAccessKey string) (protocol.OAuthCredential, error) {
	acc, ok := e.pool.GetByID(id)
	if !ok {
		return protocol.OAuthCredential{}, fmt.Errorf("未找到账号: %s", id)
	}
	acc.RefreshMu.Lock()
	defer acc.RefreshMu.Unlock()

	// 加锁后重读最新凭据，若已被其他并发请求抢先续期过，直接复用
	latest, ok := e.pool.GetByID(id)
	if !ok {
		return protocol.OAuthCredential{}, fmt.Errorf("未找到账号: %s", id)
	}
	if staleAccessKey != "" && latest.Cred.AccessKeyID != "" && latest.Cred.AccessKeyID != staleAccessKey && latest.Status != accounts.StatusExpired {
		if e.logger != nil {
			e.logger.Debug("Refresh", "账号 [%s] 已被其他并发请求完成续期，直接复用新凭据 (ak=%s)",
				latest.Cred.DisplayLabel(), protocol.RedactSecret(latest.Cred.AccessKeyID))
		}
		return latest.Cred.ToOAuthCredential(), nil
	}

	cred := latest.Cred.ToOAuthCredential()
	client := e.httpFac.Client(45 * time.Second)
	doRefresh := e.refreshFn
	if doRefresh == nil {
		doRefresh = func(ctx context.Context, client *http.Client, cred protocol.OAuthCredential) (protocol.OAuthCredential, error) {
			return protocol.NewTokenClient(client).Renew(ctx, cred)
		}
	}
	renewed, err := doRefresh(ctx, client, cred)
	if err != nil {
		var uerr *protocol.UpstreamError
		if errors.As(err, &uerr) {
			if uerr.SignInDead {
				e.pool.ReportError(id, uerr)
				if e.logger != nil {
					e.logger.Error("Refresh", "账号 [%s] (%s) STS 续期被拒，登录已彻底失效 (code=%s, msg=%s)",
						latest.Cred.DisplayLabel(), latest.Cred.Channel.DisplayName(), uerr.Code, uerr.Message)
				}
			} else if e.logger != nil {
				e.logger.Warn("Refresh", "账号 [%s] (%s) STS 续期遇到瞬态异常，暂不标记失效 (code=%s, msg=%s)",
					latest.Cred.DisplayLabel(), latest.Cred.Channel.DisplayName(), uerr.Code, uerr.Message)
			}
		} else if e.logger != nil {
			e.logger.Warn("Refresh", "账号 [%s] (%s) 凭据续期失败: %v",
				latest.Cred.DisplayLabel(), latest.Cred.Channel.DisplayName(), err)
		}
		return protocol.OAuthCredential{}, err
	}
	if err := e.pool.UpdateCredentialAfterRefresh(id, renewed); err != nil {
		if e.logger != nil {
			e.logger.Error("Refresh", "账号 [%s] 续期后写回磁盘失败: %v", latest.Cred.DisplayLabel(), err)
		}
		return protocol.OAuthCredential{}, err
	}
	e.mu.Lock()
	delete(e.refreshBackoff, id)
	e.mu.Unlock()
	if e.logger != nil {
		e.logger.Info("Refresh", "账号 [%s] (%s) 凭据续期成功，新到期: %s", latest.Cred.DisplayLabel(), latest.Cred.Channel.DisplayName(), renewed.ExpiresAt)
	}
	return renewed, nil
}

// RefreshAccountBalanceWithTrigger 查询单账号实时积分余额并写入流水。
func (e *Engine) RefreshAccountBalanceWithTrigger(ctx context.Context, id, trigger string) (*protocol.AccountUsage, error) {
	acc, ok := e.pool.GetByID(id)
	if !ok {
		return nil, fmt.Errorf("未找到账号: %s", id)
	}
	client := e.httpFac.Client(30 * time.Second)
	cred := acc.Cred.ToOAuthCredential()

	fetch := func(c protocol.OAuthCredential) (*protocol.AccountUsage, error) {
		opts := protocol.ChatOptions{Logger: e.logger, AccountLabel: acc.Cred.DisplayLabel()}
		if c.Channel == protocol.ChannelOfficeAce {
			return protocol.NewOfficeAceClient(client, c, opts).QueryUsage(ctx)
		}
		return protocol.NewCodeArtsClient(client, c, nil, opts).QueryUsage(ctx)
	}

	usage, err := fetch(cred)
	if err != nil {
		var uerr *protocol.UpstreamError
		if errors.As(err, &uerr) && uerr.Kind == protocol.ErrorKindSessionDead && strings.TrimSpace(cred.RefreshToken) != "" {
			if e.logger != nil {
				e.logger.Warn("Balance", "账号 [%s] 查询余额触发鉴权过期，尝试带内续期后重试", acc.Cred.DisplayLabel())
			}
			if renewed, rErr := e.RefreshAccountTokenIfStale(ctx, id, cred.AccessKeyID); rErr == nil {
				usage, err = fetch(renewed)
			}
		}
	}
	if err != nil {
		if e.logger != nil {
			e.logger.Warn("Balance", "账号 [%s] (%s) 刷新余额失败 (trigger=%s): %v", acc.Cred.DisplayLabel(), acc.Cred.Channel.DisplayName(), trigger, err)
		}
		return nil, err
	}
	e.pool.UpdateBalance(id, usage, trigger)
	if e.logger != nil {
		e.logger.Debug("Balance", "账号 [%s] 余额已更新: 剩余 %.2f / %.2f %s (trigger=%s)",
			acc.Cred.DisplayLabel(), usage.RemainCredit, usage.TotalCredit, usage.Unit, trigger)
	}
	return usage, nil
}

// RefreshAllBalancesWithTrigger 并发刷新全池已启用账号的实时积分余额。
func (e *Engine) RefreshAllBalancesWithTrigger(ctx context.Context, trigger string) int {
	accs := e.pool.AllAccounts()
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	var mu sync.Mutex
	okCount := 0

	for _, acc := range accs {
		if acc.Cred.Disabled || acc.Status == accounts.StatusExpired {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(id string) {
			defer wg.Done()
			defer func() { <-sem }()
			cctx, cancel := context.WithTimeout(ctx, 25*time.Second)
			defer cancel()
			if _, err := e.RefreshAccountBalanceWithTrigger(cctx, id, trigger); err == nil {
				mu.Lock()
				okCount++
				mu.Unlock()
			}
		}(acc.ID)
	}
	wg.Wait()
	return okCount
}

// CheckinAccount 对单个账号执行每日签到，签到成功后自动刷新余额。
func (e *Engine) CheckinAccount(ctx context.Context, id, trigger string) CheckinRecord {
	now := e.now()
	today := protocol.FormatBeijingDate(now)
	acc, ok := e.pool.GetByID(id)
	if !ok {
		return CheckinRecord{
			Date:      today,
			Time:      now.Format("2006-01-02 15:04:05"),
			AccountID: id,
			Status:    "failed",
			Message:   "账号不存在",
			Trigger:   trigger,
		}
	}
	// 签到前若凭据临期先自动续期
	if exp, okExp := acc.Cred.ExpiryTime(); okExp && exp.Sub(now) < 15*time.Minute && strings.TrimSpace(acc.Cred.RefreshToken) != "" {
		_, _ = e.RefreshAccountTokenIfStale(ctx, id, acc.Cred.AccessKeyID)
		acc, _ = e.pool.GetByID(id)
	}

	client := e.httpFac.Client(30 * time.Second)
	doCheckin := func(c protocol.OAuthCredential) protocol.CheckinOutcome {
		opts := protocol.ChatOptions{Logger: e.logger, AccountLabel: acc.Cred.DisplayLabel()}
		if c.Channel == protocol.ChannelOfficeAce {
			return protocol.NewOfficeAceClient(client, c, opts).Checkin(ctx)
		}
		return protocol.NewCodeArtsClient(client, c, nil, opts).Checkin(ctx)
	}

	cred := acc.Cred.ToOAuthCredential()
	outcome := doCheckin(cred)
	if outcome.Status == "failed" && outcome.AuthExpired && strings.TrimSpace(cred.RefreshToken) != "" {
		if e.logger != nil {
			e.logger.Warn("Checkin", "账号 [%s] 签到返回鉴权过期 (code=%s)，尝试带内续期后重试…", acc.Cred.DisplayLabel(), outcome.ErrorCode)
		}
		if renewed, rErr := e.RefreshAccountTokenIfStale(ctx, id, cred.AccessKeyID); rErr == nil {
			outcome = doCheckin(renewed)
		}
	}

	e.pool.MarkCheckinResult(id, outcome)
	rec := CheckinRecord{
		Date:         today,
		Time:         e.now().Format("2006-01-02 15:04:05"),
		AccountID:    acc.ID,
		AccountLabel: acc.Cred.DisplayLabel(),
		Channel:      string(acc.Cred.Channel),
		Status:       outcome.Status,
		Credit:       outcome.Credit,
		ErrorCode:    outcome.ErrorCode,
		Message:      outcome.Message,
		Trigger:      trigger,
	}
	e.appendHistory(rec)

	if e.logger != nil {
		switch rec.Status {
		case "failed":
			if rec.ErrorCode != "" {
				e.logger.Error("Checkin", "[%s] (%s) 签到失败 (code=%s): %s", rec.AccountLabel, acc.Cred.Channel.DisplayName(), rec.ErrorCode, rec.Message)
			} else {
				e.logger.Error("Checkin", "[%s] (%s) 签到失败: %s", rec.AccountLabel, acc.Cred.Channel.DisplayName(), rec.Message)
			}
		case "ineligible":
			e.logger.Warn("Checkin", "[%s] (%s) 签到无资格: %s", rec.AccountLabel, acc.Cred.Channel.DisplayName(), rec.Message)
		default:
			e.logger.Info("Checkin", "[%s] (%s) 签到结果: %s - %s", rec.AccountLabel, acc.Cred.Channel.DisplayName(), rec.Status, rec.Message)
		}
	}
	if outcome.Status == "claimed" || outcome.Status == "done" {
		bctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		_, _ = e.RefreshAccountBalanceWithTrigger(bctx, id, "checkin")
		cancel()
	}
	return rec
}

// CheckinAll 对全池已启用账号执行每日签到（自动防并发重入，定时任务自动跳过今日已完成账号并错峰执行）。
func (e *Engine) CheckinAll(ctx context.Context, trigger string) []CheckinRecord {
	e.mu.Lock()
	if e.runningCheckin {
		e.mu.Unlock()
		if e.logger != nil {
			e.logger.Warn("Checkin", "已有全池签到任务正在执行，跳过本次重复触发 (trigger=%s)", trigger)
		}
		return nil
	}
	e.runningCheckin = true
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		e.runningCheckin = false
		e.mu.Unlock()
	}()

	today := protocol.FormatBeijingDate(e.now())
	accs := e.pool.AllAccounts()
	var targets []*accounts.Account
	e.mu.RLock()
	for _, acc := range accs {
		if acc.Cred.Disabled || acc.Status == accounts.StatusExpired {
			continue
		}
		if trigger == "schedule" && e.hasCompletedCheckinTodayLocked(acc.ID, today) {
			continue
		}
		targets = append(targets, acc)
	}
	e.mu.RUnlock()

	if len(targets) == 0 {
		return nil
	}

	var results []CheckinRecord
	if trigger == "schedule" {
		// 定时任务错峰顺序执行（每个账号间隔 3~8 秒），降低风控触发率
		for i, acc := range targets {
			if i > 0 && e.staggerFn != nil {
				gap := time.Duration(3+rand.IntN(6)) * time.Second
				if !e.staggerFn(ctx, gap) {
					break
				}
			}
			cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			rec := e.CheckinAccount(cctx, acc.ID, trigger)
			cancel()
			results = append(results, rec)
		}
		return results
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 3)
	for _, acc := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func(id string) {
			defer wg.Done()
			defer func() { <-sem }()
			cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			rec := e.CheckinAccount(cctx, id, trigger)
			mu.Lock()
			results = append(results, rec)
			mu.Unlock()
		}(acc.ID)
	}
	wg.Wait()
	return results
}
