package accounts

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"codearts2api/internal/config"
	"codearts2api/internal/logging"
	"codearts2api/internal/protocol"
)

const stickyTTL = 10 * time.Minute

// AccountStatus 表示账号当前运行状态。
type AccountStatus string

const (
	StatusReady    AccountStatus = "ready"
	StatusExpired  AccountStatus = "expired"
	StatusDisabled AccountStatus = "disabled"
)

// Account 表示内存中受管的一个 CodeArts 或 OfficeAce 账号实例。
type Account struct {
	ID       string
	FilePath string
	Cred     Credential

	Status   AccountStatus
	Inflight int

	Balance           float64
	BalanceTotal      float64
	BalanceUnit       string
	PlanName          string
	BalanceKnown      bool
	BalanceAt         time.Time
	LastBalanceReqs   int64
	LastCheckinAt     time.Time
	LastCheckinPoints float64
	LastCheckinMsg    string
	TotalRequests     int64
	ErrorCount        int64
	LastError         string

	ProtoState *protocol.CodeArtsState
	RefreshMu  sync.Mutex
}

// AccountView 是面向 Web 控制台返回的账号视图对象。
type AccountView struct {
	ID              string           `json:"id"`
	Label           string           `json:"label"`
	Phone           string           `json:"phone"`
	Channel         protocol.Channel `json:"channel"`
	Alias           string           `json:"alias"`
	Note            string           `json:"note"`
	Disabled        bool             `json:"disabled"`
	Status          AccountStatus    `json:"status"`
	Inflight        int              `json:"inflight"`
	MaxInflight     int              `json:"max_inflight"`
	TokenExpiresAt  string           `json:"token_expires_at,omitempty"`
	TokenRemainSec  int64            `json:"token_remain_sec"`
	TokenExpiring   bool             `json:"token_expiring"`
	TokenPct        int              `json:"token_pct"`
	Balance         float64          `json:"balance"`
	BalanceTotal    float64          `json:"balance_total"`
	BalanceRemainPct int             `json:"balance_remain_pct"`
	BalanceUnit     string           `json:"balance_unit"`
	BalanceKnown    bool             `json:"balance_known"`
	BalanceAt       string           `json:"balance_at,omitempty"`
	PlanName        string           `json:"plan_name,omitempty"`
	HasRefreshToken bool             `json:"has_refresh_token"`
	HasMaaSKey      bool             `json:"has_maas_key"`
	TotalRequests   int64            `json:"total_requests"`
	ErrorCount      int64            `json:"error_count"`
	LastError       string           `json:"last_error,omitempty"`
	LastCheckinMsg  string           `json:"last_checkin_msg,omitempty"`
}

// ChannelStats 汇总单个渠道的账号与积分统计。
type ChannelStats struct {
	Total         int     `json:"total"`
	Ready         int     `json:"ready"`
	Expired       int     `json:"expired"`
	Disabled      int     `json:"disabled"`
	Inflight      int     `json:"inflight"`
	MaxInflight   int     `json:"max_inflight"`
	TotalBalance  float64 `json:"total_balance"`
	TotalCapacity float64 `json:"total_capacity"`
}

// PoolStats 汇总全池统计指标。
type PoolStats struct {
	Total         int          `json:"total"`
	ReadyTotal    int          `json:"ready_total"`
	ExpiredTotal  int          `json:"expired_total"`
	DisabledTotal int          `json:"disabled_total"`
	TodayRequests int64        `json:"today_requests"`
	TotalRequests int64        `json:"total_requests"`
	CodeArts      ChannelStats `json:"codearts"`
	OfficeAce     ChannelStats `json:"officeace"`
}

type stickyEntry struct {
	AccountID string
	Channel   protocol.Channel
	ExpiresAt time.Time
}

// Pool 管理多渠道多账号池、单账号并发槽位、会话粘性与今日请求计数。
type Pool struct {
	cfgMgr *config.Manager
	logger *logging.Logger

	mu      sync.RWMutex
	items   map[string]*Account
	order   []string
	rrIndex map[protocol.Channel]int
	sticky  map[string]stickyEntry

	todayDay      string
	todayRequests int64
	totalRequests int64

	balanceSeq       int64
	balanceSnapshots map[string]BalanceSnapshot
	balanceUsage     map[string][]BalanceChangeRecord
	balanceEvents    map[string][]BalanceChangeRecord
}

// NewPool 创建账号池并从 auth_dir 加载全部持久化凭据。
func NewPool(cfgMgr *config.Manager, logger *logging.Logger) (*Pool, error) {
	p := &Pool{
		cfgMgr:           cfgMgr,
		logger:           logger,
		items:            make(map[string]*Account),
		rrIndex:          make(map[protocol.Channel]int),
		sticky:           make(map[string]stickyEntry),
		todayDay:         protocol.FormatBeijingDate(time.Now()),
		balanceSnapshots: make(map[string]BalanceSnapshot),
		balanceUsage:     make(map[string][]BalanceChangeRecord),
		balanceEvents:    make(map[string][]BalanceChangeRecord),
	}
	if err := p.SyncFromDisk(); err != nil {
		return nil, err
	}
	p.mu.Lock()
	p.loadBalanceHistoryLocked()
	p.mu.Unlock()
	return p, nil
}

func (p *Pool) maxInflight() int {
	if p.cfgMgr == nil {
		return protocol.AccountMaxInflight
	}
	n := p.cfgMgr.Get().Concurrency.MaxInflightPerAccount
	if n <= 0 || n > protocol.AccountMaxInflight {
		return protocol.AccountMaxInflight
	}
	return n
}

func (p *Pool) authDir() string {
	if p.cfgMgr != nil {
		if d := strings.TrimSpace(p.cfgMgr.Get().AuthDir); d != "" {
			return d
		}
	}
	return "./auths"
}

// SyncFromDisk 从 auth_dir 扫描 JSON 凭据文件并与内存池同步。
func (p *Pool) SyncFromDisk() error {
	dir := p.authDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("创建凭据目录失败: %w", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("读取凭据目录失败: %w", err)
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	seen := make(map[string]bool)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(strings.ToLower(entry.Name()), ".json") {
			continue
		}
		fullPath := filepath.Join(dir, entry.Name())
		raw, err := os.ReadFile(fullPath)
		if err != nil {
			continue
		}
		var hintCh protocol.Channel
		lowerName := strings.ToLower(entry.Name())
		if strings.HasPrefix(lowerName, "officeace") {
			hintCh = protocol.ChannelOfficeAce
		} else if strings.HasPrefix(lowerName, "codearts") {
			hintCh = protocol.ChannelCodeArts
		}
		cred, err := ParseCredentialJSON(raw, hintCh)
		if err != nil {
			continue
		}
		id := strings.TrimSuffix(entry.Name(), filepath.Ext(entry.Name()))
		seen[id] = true

		if existing, ok := p.items[id]; ok {
			existing.Cred = *cred
			existing.FilePath = fullPath
			if existing.Cred.Disabled {
				existing.Status = StatusDisabled
			} else if existing.Status == StatusDisabled {
				existing.Status = StatusReady
			}
			continue
		}

		st := StatusReady
		if cred.Disabled {
			st = StatusDisabled
		}
		p.items[id] = &Account{
			ID:         id,
			FilePath:   fullPath,
			Cred:       *cred,
			Status:     st,
			ProtoState: protocol.NewCodeArtsState(),
		}
	}

	for id := range p.items {
		if !seen[id] {
			delete(p.items, id)
		}
	}
	p.rebuildOrderLocked()
	return nil
}

func (p *Pool) rebuildOrderLocked() {
	ids := make([]string, 0, len(p.items))
	for id := range p.items {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	p.order = ids
}

// SaveCredential 将凭据写入磁盘并更新内存账号池（同渠道同身份自动去重覆盖）。
func (p *Pool) SaveCredential(cred *Credential) (AccountView, error) {
	if cred == nil {
		return AccountView{}, errors.New("凭据不能为空")
	}
	cred.Channel = protocol.ParseChannel(string(cred.Channel))
	cred.FillIdentityFromRefresh()

	dir := p.authDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return AccountView{}, err
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	id := fmt.Sprintf("%s-%s", cred.Channel, cred.StableIdentity())
	// 若已有同身份账号，复用其 ID 与本地元信息
	for existingID, acc := range p.items {
		if acc.Cred.Channel == cred.Channel && acc.Cred.StableIdentity() == cred.StableIdentity() {
			id = existingID
			if cred.Alias == "" {
				cred.Alias = acc.Cred.Alias
			}
			if cred.Note == "" {
				cred.Note = acc.Cred.Note
			}
			break
		}
	}

	filePath := filepath.Join(dir, id+".json")
	if err := writeCredentialFile(filePath, *cred); err != nil {
		return AccountView{}, err
	}

	acc, exists := p.items[id]
	if !exists {
		acc = &Account{
			ID:         id,
			FilePath:   filePath,
			ProtoState: protocol.NewCodeArtsState(),
		}
		p.items[id] = acc
	}
	acc.Cred = *cred
	acc.FilePath = filePath
	if cred.Disabled {
		acc.Status = StatusDisabled
	} else {
		acc.Status = StatusReady
		acc.LastError = ""
	}
	p.rebuildOrderLocked()
	return p.buildViewLocked(acc, time.Now()), nil
}

func writeCredentialFile(path string, cred Credential) error {
	b, err := json.MarshalIndent(cred, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// UpdateCredentialAfterRefresh 在 Token 续期后原子写回磁盘并恢复就绪状态。
func (p *Pool) UpdateCredentialAfterRefresh(id string, renewed protocol.OAuthCredential) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	acc, ok := p.items[id]
	if !ok {
		return fmt.Errorf("未找到账号: %s", id)
	}
	next := FromOAuthCredential(renewed)
	next.Alias = acc.Cred.Alias
	next.Note = acc.Cred.Note
	next.Disabled = acc.Cred.Disabled
	if err := writeCredentialFile(acc.FilePath, *next); err != nil {
		return err
	}
	acc.Cred = *next
	if !acc.Cred.Disabled {
		acc.Status = StatusReady
	}
	return nil
}

// UpdateMeta 更新账号的备注、别名或启用/停用状态。
func (p *Pool) UpdateMeta(id string, alias, note *string, disabled *bool) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	acc, ok := p.items[id]
	if !ok {
		return fmt.Errorf("未找到账号: %s", id)
	}
	if alias != nil {
		acc.Cred.Alias = strings.TrimSpace(*alias)
	}
	if note != nil {
		acc.Cred.Note = strings.TrimSpace(*note)
	}
	if disabled != nil {
		acc.Cred.Disabled = *disabled
		if *disabled {
			acc.Status = StatusDisabled
		} else {
			acc.Status = StatusReady
		}
	}
	return writeCredentialFile(acc.FilePath, acc.Cred)
}

// Delete 删除指定账号的磁盘凭证与内存状态。
func (p *Pool) Delete(id string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	acc, ok := p.items[id]
	if !ok {
		return fmt.Errorf("未找到账号: %s", id)
	}
	_ = os.Remove(acc.FilePath)
	delete(p.items, id)
	p.deleteBalanceHistoryLocked(id)
	p.rebuildOrderLocked()
	return nil
}

// BatchSetDisabled 批量启用/停用账号。
func (p *Pool) BatchSetDisabled(ids []string, disabled bool) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	count := 0
	for _, id := range ids {
		acc, ok := p.items[strings.TrimSpace(id)]
		if !ok {
			continue
		}
		acc.Cred.Disabled = disabled
		if disabled {
			acc.Status = StatusDisabled
		} else {
			acc.Status = StatusReady
		}
		if writeCredentialFile(acc.FilePath, acc.Cred) == nil {
			count++
		}
	}
	return count
}

// BatchDelete 批量删除账号。
func (p *Pool) BatchDelete(ids []string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	count := 0
	for _, id := range ids {
		key := strings.TrimSpace(id)
		acc, ok := p.items[key]
		if !ok {
			continue
		}
		_ = os.Remove(acc.FilePath)
		delete(p.items, key)
		p.deleteBalanceHistoryLocked(key)
		count++
	}
	if count > 0 {
		p.rebuildOrderLocked()
	}
	return count
}

// GetByID 获取单个账号指针。
func (p *Pool) GetByID(id string) (*Account, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	acc, ok := p.items[strings.TrimSpace(id)]
	return acc, ok
}

// AllAccounts 返回所有账号切片（稳定排序）。
func (p *Pool) AllAccounts() []*Account {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]*Account, 0, len(p.order))
	for _, id := range p.order {
		if acc, ok := p.items[id]; ok {
			out = append(out, acc)
		}
	}
	return out
}

// ActiveAccountsByChannel 返回指定渠道中未停用且未彻底失效的账号。
func (p *Pool) ActiveAccountsByChannel(ch protocol.Channel) []*Account {
	p.mu.RLock()
	defer p.mu.RUnlock()
	var out []*Account
	for _, id := range p.order {
		acc := p.items[id]
		if acc == nil || acc.Cred.Channel != ch || acc.Cred.Disabled || acc.Status == StatusExpired {
			continue
		}
		out = append(out, acc)
	}
	return out
}

// HasActiveChannel 报告指定渠道是否存在至少一个可用账号。
func (p *Pool) HasActiveChannel(ch protocol.Channel) bool {
	return len(p.ActiveAccountsByChannel(ch)) > 0
}

// AcquireSlot 为指定渠道挑选一个就绪且有空闲并发槽位的账号，返回账号与释放槽位回调。
func (p *Pool) AcquireSlot(ch protocol.Channel, stickyKey string, exclude map[string]bool) (*Account, func(), bool) {
	p.mu.Lock()
	defer p.mu.Unlock()

	now := time.Now()
	maxSlot := p.maxInflight()

	isEligible := func(acc *Account) bool {
		if acc == nil || acc.Cred.Channel != ch || acc.Cred.Disabled {
			return false
		}
		if exclude != nil && exclude[acc.ID] {
			return false
		}
		if acc.Status == StatusExpired {
			return false
		}
		if acc.Inflight >= maxSlot {
			return false
		}
		return true
	}

	grant := func(acc *Account) (*Account, func(), bool) {
		acc.Inflight++
		if stickyKey != "" {
			p.sticky[stickyKey] = stickyEntry{
				AccountID: acc.ID,
				Channel:   ch,
				ExpiresAt: now.Add(stickyTTL),
			}
		}
		var once sync.Once
		release := func() {
			once.Do(func() {
				p.mu.Lock()
				if acc.Inflight > 0 {
					acc.Inflight--
				}
				p.mu.Unlock()
			})
		}
		return acc, release, true
	}

	// 1. 优先命中短时会话粘性
	if stickyKey != "" {
		if ent, ok := p.sticky[stickyKey]; ok {
			if now.Before(ent.ExpiresAt) && ent.Channel == ch {
				if acc, exists := p.items[ent.AccountID]; exists && isEligible(acc) {
					return grant(acc)
				}
			} else if !now.Before(ent.ExpiresAt) {
				delete(p.sticky, stickyKey)
			}
		}
	}

	// 2. 在该渠道候选账号中按轮询游标挑选（优先选择当前并发最少者）
	var candidates []*Account
	for _, id := range p.order {
		if acc := p.items[id]; isEligible(acc) {
			candidates = append(candidates, acc)
		}
	}
	if len(candidates) == 0 {
		return nil, nil, false
	}
	start := p.rrIndex[ch] % len(candidates)
	best := candidates[start]
	for i := 1; i < len(candidates); i++ {
		cand := candidates[(start+i)%len(candidates)]
		if cand.Inflight < best.Inflight {
			best = cand
		}
	}
	p.rrIndex[ch] = (start + 1) % len(candidates)
	return grant(best)
}

// StickyAccountChannel 查询会话粘性绑定的渠道。
func (p *Pool) StickyAccountChannel(stickyKey string, exclude map[string]bool) (protocol.Channel, bool) {
	if stickyKey == "" {
		return "", false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	ent, ok := p.sticky[stickyKey]
	if !ok || time.Now().After(ent.ExpiresAt) {
		return "", false
	}
	if exclude != nil && exclude[ent.AccountID] {
		return "", false
	}
	return ent.Channel, true
}

// StickyAccountID 查询当前会话粘性绑定的账号 ID（未过期且未被排除时返回）。
func (p *Pool) StickyAccountID(stickyKey string, exclude map[string]bool) (string, bool) {
	if stickyKey == "" {
		return "", false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	ent, ok := p.sticky[stickyKey]
	if !ok || time.Now().After(ent.ExpiresAt) {
		return "", false
	}
	if exclude != nil && exclude[ent.AccountID] {
		return "", false
	}
	return ent.AccountID, true
}

// HasEligibleAccount 检查指定渠道是否还有未排除的可用空闲账号（用于判断是否应立即切号或原地排队等待）。
func (p *Pool) HasEligibleAccount(ch protocol.Channel, exclude map[string]bool) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	maxSlot := p.maxInflight()
	for _, id := range p.order {
		acc := p.items[id]
		if acc == nil || acc.Cred.Channel != ch || acc.Cred.Disabled || acc.Status == StatusExpired {
			continue
		}
		if exclude != nil && exclude[acc.ID] {
			continue
		}
		if acc.Inflight >= maxSlot {
			continue
		}
		return true
	}
	return false
}

// ReportSuccess 记录一次成功网关请求。
func (p *Pool) ReportSuccess(id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	today := protocol.FormatBeijingDate(time.Now())
	if p.todayDay != today {
		p.todayDay = today
		p.todayRequests = 0
	}
	p.todayRequests++
	p.totalRequests++
	if acc, ok := p.items[id]; ok {
		acc.TotalRequests++
		acc.LastError = ""
	}
}

// ReportError 记录上游错误，仅在登录凭据确认彻底失效时标记为 StatusExpired，其余错误交由当次请求切号重试。
func (p *Pool) ReportError(id string, uerr *protocol.UpstreamError) {
	if uerr == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	acc, ok := p.items[id]
	if !ok {
		return
	}
	if uerr.Kind == protocol.ErrorKindClient || uerr.Kind == protocol.ErrorKindContentFilter {
		return
	}
	acc.ErrorCount++
	acc.LastError = uerr.Message
	if uerr.Kind == protocol.ErrorKindSessionDead && uerr.SignInDead {
		acc.Status = StatusExpired
	}
}

// UpdateBalance 写入账号实时额度并记录积分异动流水。
func (p *Pool) UpdateBalance(id string, usage *protocol.AccountUsage, trigger string) {
	if usage == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	acc, ok := p.items[id]
	if !ok {
		return
	}
	p.applyBalanceUpdateLocked(acc, usage.RemainCredit, usage.TotalCredit, usage.Plan, usage.Unit, trigger)
}

// MarkCheckinResult 记录账号最近一次签到结果（用于后续余额对比归因）。
func (p *Pool) MarkCheckinResult(id string, outcome protocol.CheckinOutcome) {
	p.mu.Lock()
	defer p.mu.Unlock()
	acc, ok := p.items[id]
	if !ok {
		return
	}
	acc.LastCheckinMsg = outcome.Message
	if outcome.Status == "claimed" {
		acc.LastCheckinAt = time.Now()
		acc.LastCheckinPoints = outcome.Credit
	}
}

// ListViews 返回全部账号的控制台视图列表（支持按渠道过滤）。
func (p *Pool) ListViews(channelFilter string) []AccountView {
	p.mu.RLock()
	defer p.mu.RUnlock()
	now := time.Now()
	filter := strings.ToLower(strings.TrimSpace(channelFilter))
	out := make([]AccountView, 0, len(p.order))
	for _, id := range p.order {
		acc := p.items[id]
		if acc == nil {
			continue
		}
		if filter != "" && filter != "all" && string(acc.Cred.Channel) != filter {
			continue
		}
		out = append(out, p.buildViewLocked(acc, now))
	}
	return out
}

func (p *Pool) buildViewLocked(acc *Account, now time.Time) AccountView {
	status := acc.Status
	if acc.Cred.Disabled {
		status = StatusDisabled
	}

	var tokenExpStr string
	var tokenRemainSec int64
	tokenExpiring := false
	tokenPct := 100
	if exp, ok := acc.Cred.ExpiryTime(); ok {
		tokenExpStr = exp.In(protocol.BeijingLocation).Format("2006-01-02 15:04:05")
		diff := exp.Sub(now)
		tokenRemainSec = int64(diff.Seconds())
		if tokenRemainSec < 0 {
			tokenRemainSec = 0
		}
		// 临期（< 30 分钟）标黄
		if diff < 30*time.Minute {
			tokenExpiring = true
		}
		// 华为云 STS 临时凭据标准生命周期约 24 小时
		const fullLife = 24 * time.Hour
		pct := int(math.Round(float64(diff) / float64(fullLife) * 100))
		if pct < 0 {
			pct = 0
		}
		if pct > 100 {
			pct = 100
		}
		tokenPct = pct
	}

	balPct := 0
	if acc.BalanceKnown {
		if acc.BalanceTotal > 0 {
			balPct = int(math.Round(acc.Balance / acc.BalanceTotal * 100))
			if balPct < 0 {
				balPct = 0
			}
			if balPct > 100 {
				balPct = 100
			}
		} else if acc.Balance > 0 {
			balPct = 100
		}
	}

	balAt := ""
	if !acc.BalanceAt.IsZero() {
		balAt = acc.BalanceAt.Format("2006-01-02 15:04:05")
	}

	return AccountView{
		ID:               acc.ID,
		Label:            acc.Cred.DisplayLabel(),
		Phone:            acc.Cred.DisplayPhone(),
		Channel:          acc.Cred.Channel,
		Alias:            acc.Cred.Alias,
		Note:             acc.Cred.Note,
		Disabled:         acc.Cred.Disabled,
		Status:           status,
		Inflight:         acc.Inflight,
		MaxInflight:      p.maxInflight(),
		TokenExpiresAt:   tokenExpStr,
		TokenRemainSec:   tokenRemainSec,
		TokenExpiring:    tokenExpiring,
		TokenPct:         tokenPct,
		Balance:          acc.Balance,
		BalanceTotal:     acc.BalanceTotal,
		BalanceRemainPct: balPct,
		BalanceUnit:      protocol.Coalesce(acc.BalanceUnit, "credits"),
		BalanceKnown:     acc.BalanceKnown,
		BalanceAt:        balAt,
		PlanName:         acc.PlanName,
		HasRefreshToken:  strings.TrimSpace(acc.Cred.RefreshToken) != "",
		HasMaaSKey:       strings.TrimSpace(acc.Cred.ModelAppKey) != "",
		TotalRequests:    acc.TotalRequests,
		ErrorCount:       acc.ErrorCount,
		LastError:        acc.LastError,
		LastCheckinMsg:   acc.LastCheckinMsg,
	}
}

// Stats 返回当前双渠道全池统计快照。
func (p *Pool) Stats() PoolStats {
	p.mu.RLock()
	defer p.mu.RUnlock()

	now := time.Now()
	today := protocol.FormatBeijingDate(now)
	todayReqs := p.todayRequests
	if p.todayDay != today {
		todayReqs = 0
	}
	maxSlot := p.maxInflight()
	s := PoolStats{
		TodayRequests: todayReqs,
		TotalRequests: p.totalRequests,
	}

	for _, id := range p.order {
		acc := p.items[id]
		if acc == nil {
			continue
		}
		var cs *ChannelStats
		if acc.Cred.Channel == protocol.ChannelOfficeAce {
			cs = &s.OfficeAce
		} else {
			cs = &s.CodeArts
		}
		s.Total++
		cs.Total++
		cs.Inflight += acc.Inflight
		if !acc.Cred.Disabled && acc.Status != StatusExpired {
			cs.MaxInflight += maxSlot
		}
		if acc.BalanceKnown {
			cs.TotalBalance = roundBalance2(cs.TotalBalance + acc.Balance)
			cs.TotalCapacity = roundBalance2(cs.TotalCapacity + acc.BalanceTotal)
		}

		st := acc.Status
		if acc.Cred.Disabled {
			st = StatusDisabled
		}
		switch st {
		case StatusReady:
			s.ReadyTotal++
			cs.Ready++
		case StatusExpired:
			s.ExpiredTotal++
			cs.Expired++
		case StatusDisabled:
			s.DisabledTotal++
			cs.Disabled++
		}
	}
	return s
}
