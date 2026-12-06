package accounts

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"codearts2api/internal/config"
	"codearts2api/internal/logging"
	"codearts2api/internal/netx"
	"codearts2api/internal/protocol"
)

// ErrNoActiveAccount 表示当前没有任何已启用的有效账号。
var ErrNoActiveAccount = errors.New("当前无已启用的有效账号，请先在账号管理中登录并启用 CodeArts 或 OfficeAce 账号")

// RouteTarget 描述一个可路由到的上游渠道及实际模型名。
type RouteTarget struct {
	Channel       protocol.Channel
	UpstreamModel string
}

// ChannelSyncStatus 描述单个渠道最近一次实时模型目录同步状态。
type ChannelSyncStatus struct {
	Channel      protocol.Channel `json:"channel"`
	HasAccount   bool             `json:"has_account"`
	ModelCount   int              `json:"model_count"`
	SyncedAt     string           `json:"synced_at,omitempty"`
	UsingLive    bool             `json:"using_live"`
	ErrorMessage string           `json:"error_message,omitempty"`
}

// AdminModelView 是面向 Web 控制台展示的实时模型条目。
type AdminModelView struct {
	ID            string           `json:"id"`
	PrefixedID    string           `json:"prefixed_id"`
	Name          string           `json:"name"`
	Channel       protocol.Channel `json:"channel"`
	ContextWindow int              `json:"context_window"`
	MaxOutput     int              `json:"max_output"`
	Rate          float64          `json:"rate"`
	RatioDisplay  string           `json:"ratio_display"`
	Free          bool             `json:"free"`
	Reasoning     bool             `json:"reasoning"`
	Multimodal    bool             `json:"multimodal"`
	Disabled      bool             `json:"disabled"`
}

// OpenAIModelEntry 是 /v1/models 暴露的模型对象。
type OpenAIModelEntry struct {
	ID      string
	Channel string
}

// Router 管理双渠道纯实时同步的模型目录、别名路由、前缀模式与启停过滤。
// 原则：不做任何静态默认模型兜底；无有效账号的渠道立即清空缓存且不暴露任何模型。
type Router struct {
	cfgMgr  *config.Manager
	pool    *Pool
	httpFac *netx.Factory
	logger  *logging.Logger

	mu       sync.RWMutex
	models   map[protocol.Channel][]protocol.ModelInfo
	statuses map[protocol.Channel]ChannelSyncStatus
}

// NewRouter 构造模型路由器（初始模型缓存为空，不注入静态假数据）。
func NewRouter(cfgMgr *config.Manager, pool *Pool, httpFac *netx.Factory, logger *logging.Logger) *Router {
	return &Router{
		cfgMgr:  cfgMgr,
		pool:    pool,
		httpFac: httpFac,
		logger:  logger,
		models:  make(map[protocol.Channel][]protocol.ModelInfo),
		statuses: map[protocol.Channel]ChannelSyncStatus{
			protocol.ChannelCodeArts:  {Channel: protocol.ChannelCodeArts},
			protocol.ChannelOfficeAce: {Channel: protocol.ChannelOfficeAce},
		},
	}
}

// PruneInactiveChannels 立即清空所有已无活跃有效账号的渠道模型缓存。
func (r *Router) PruneInactiveChannels() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, ch := range []protocol.Channel{protocol.ChannelCodeArts, protocol.ChannelOfficeAce} {
		if !r.pool.HasActiveChannel(ch) {
			delete(r.models, ch)
			r.statuses[ch] = ChannelSyncStatus{
				Channel:    ch,
				HasAccount: false,
				ModelCount: 0,
				UsingLive:  false,
			}
		}
	}
}

// SetChannelModels 写入某个渠道的实时同步模型列表（供同步逻辑或单元测试使用）。
func (r *Router) SetChannelModels(ch protocol.Channel, list []protocol.ModelInfo) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.pool.HasActiveChannel(ch) || len(list) == 0 {
		delete(r.models, ch)
		r.statuses[ch] = ChannelSyncStatus{
			Channel:    ch,
			HasAccount: r.pool.HasActiveChannel(ch),
			ModelCount: 0,
			UsingLive:  false,
		}
		return
	}
	cp := append([]protocol.ModelInfo(nil), list...)
	sort.SliceStable(cp, func(i, j int) bool {
		return strings.ToLower(cp[i].ID) < strings.ToLower(cp[j].ID)
	})
	r.models[ch] = cp
	r.statuses[ch] = ChannelSyncStatus{
		Channel:    ch,
		HasAccount: true,
		ModelCount: len(cp),
		SyncedAt:   time.Now().Format("2006-01-02 15:04:05"),
		UsingLive:  true,
	}
}

// SyncChannelModels 使用指定渠道的已启用有效账号向上游实时拉取模型列表与积分倍率。
// 若该渠道已无有效账号，立即清空缓存；若存在有效账号但本次瞬时探测失败，保留上一次真实同步成功的缓存。
func (r *Router) SyncChannelModels(ctx context.Context, ch protocol.Channel) ChannelSyncStatus {
	accs := r.pool.ActiveAccountsByChannel(ch)
	if len(accs) == 0 {
		st := ChannelSyncStatus{
			Channel:    ch,
			HasAccount: false,
			ModelCount: 0,
			UsingLive:  false,
		}
		r.mu.Lock()
		delete(r.models, ch)
		r.statuses[ch] = st
		r.mu.Unlock()
		return st
	}

	client := r.httpFac.Client(30 * time.Second)
	var lastErr error
	for _, acc := range accs {
		cred := acc.Cred.ToOAuthCredential()
		var list []protocol.ModelInfo
		var err error
		if ch == protocol.ChannelOfficeAce {
			list, err = protocol.NewOfficeAceClient(client, cred).SyncModels(ctx)
		} else {
			list, err = protocol.NewCodeArtsClient(client, cred, acc.ProtoState).SyncModels(ctx)
		}
		if err != nil {
			lastErr = err
			continue
		}
		if len(list) > 0 {
			sort.SliceStable(list, func(i, j int) bool {
				return strings.ToLower(list[i].ID) < strings.ToLower(list[j].ID)
			})
			st := ChannelSyncStatus{
				Channel:    ch,
				HasAccount: true,
				ModelCount: len(list),
				SyncedAt:   time.Now().Format("2006-01-02 15:04:05"),
				UsingLive:  true,
			}
			r.mu.Lock()
			r.models[ch] = list
			r.statuses[ch] = st
			r.mu.Unlock()
			if r.logger != nil {
				r.logger.Info("Models", "%s 实时同步模型成功，共 %d 个模型", ch.DisplayName(), len(list))
			}
			return st
		}
	}

	errMsg := "上游返回空模型列表"
	if lastErr != nil {
		errMsg = lastErr.Error()
	}

	r.mu.Lock()
	prevList := r.models[ch]
	prevSyncedAt := r.statuses[ch].SyncedAt
	st := ChannelSyncStatus{
		Channel:      ch,
		HasAccount:   true,
		ModelCount:   len(prevList),
		SyncedAt:     prevSyncedAt,
		UsingLive:    len(prevList) > 0,
		ErrorMessage: errMsg,
	}
	r.statuses[ch] = st
	r.mu.Unlock()

	if r.logger != nil {
		if len(prevList) > 0 {
			r.logger.Warn("Models", "%s 实时同步模型失败，保留上次真实同步缓存（%d 个）：%s", ch.DisplayName(), len(prevList), errMsg)
		} else {
			r.logger.Warn("Models", "%s 实时同步模型失败，当前模型目录为空：%s", ch.DisplayName(), errMsg)
		}
	}
	return st
}

// RefreshAllModels 并发同步 CodeArts 与 OfficeAce 双渠道实时模型目录。
func (r *Router) RefreshAllModels(ctx context.Context) map[string]ChannelSyncStatus {
	var wg sync.WaitGroup
	res := make(map[string]ChannelSyncStatus, 2)
	var mu sync.Mutex
	for _, ch := range []protocol.Channel{protocol.ChannelCodeArts, protocol.ChannelOfficeAce} {
		wg.Add(1)
		go func(c protocol.Channel) {
			defer wg.Done()
			st := r.SyncChannelModels(ctx, c)
			mu.Lock()
			res[string(c)] = st
			mu.Unlock()
		}(ch)
	}
	wg.Wait()
	return res
}

// SyncStatuses 返回双渠道最新同步状态（先清理无有效账号渠道的缓存）。
func (r *Router) SyncStatuses() map[string]ChannelSyncStatus {
	r.PruneInactiveChannels()
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make(map[string]ChannelSyncStatus, 2)
	for _, ch := range []protocol.Channel{protocol.ChannelCodeArts, protocol.ChannelOfficeAce} {
		st := r.statuses[ch]
		st.HasAccount = r.pool.HasActiveChannel(ch)
		st.ModelCount = len(r.models[ch])
		out[string(ch)] = st
	}
	return out
}

// ListAllModelsForAdmin 返回面向控制台展示的实时模型目录（无有效账号渠道严格不返回任何模型）。
func (r *Router) ListAllModelsForAdmin() []AdminModelView {
	r.PruneInactiveChannels()
	cfg := r.cfgMgr.Get()
	disabledSet := make(map[string]bool, len(cfg.Routing.DisabledModels))
	for _, m := range cfg.Routing.DisabledModels {
		disabledSet[strings.ToLower(strings.TrimSpace(m))] = true
	}

	r.mu.RLock()
	defer r.mu.RUnlock()

	out := make([]AdminModelView, 0)
	for _, ch := range []protocol.Channel{protocol.ChannelCodeArts, protocol.ChannelOfficeAce} {
		if !r.pool.HasActiveChannel(ch) {
			continue
		}
		for _, m := range r.models[ch] {
			prefixed := ch.DisplayName() + "/" + m.ID
			ratioDisp := m.RatioDisplay
			if ratioDisp == "" {
				if m.Free {
					ratioDisp = "FREE"
				} else if m.Rate > 0 {
					ratioDisp = fmt.Sprintf("%.2fx", m.Rate)
				} else {
					ratioDisp = "1.00x"
				}
			}
			disabled := disabledSet[strings.ToLower(prefixed)] || disabledSet[strings.ToLower(m.ID)]
			out = append(out, AdminModelView{
				ID:            m.ID,
				PrefixedID:    prefixed,
				Name:          m.Name,
				Channel:       ch,
				ContextWindow: m.ContextWindow,
				MaxOutput:     m.MaxOutput,
				Rate:          m.Rate,
				RatioDisplay:  ratioDisp,
				Free:          m.Free,
				Reasoning:     m.Reasoning,
				Multimodal:    m.Multimodal,
				Disabled:      disabled,
			})
		}
	}
	return out
}

// ListOpenAIModels 返回对外 /v1/models 暴露的实时模型列表（无有效账号或未同步模型时返回空列表）。
func (r *Router) ListOpenAIModels() []OpenAIModelEntry {
	r.PruneInactiveChannels()
	cfg := r.cfgMgr.Get()
	disabledSet := make(map[string]bool, len(cfg.Routing.DisabledModels))
	for _, m := range cfg.Routing.DisabledModels {
		disabledSet[strings.ToLower(strings.TrimSpace(m))] = true
	}

	r.mu.RLock()
	defer r.mu.RUnlock()

	seen := make(map[string]bool)
	out := make([]OpenAIModelEntry, 0)
	add := func(id, ch string) {
		key := strings.ToLower(id)
		if id == "" || seen[key] || disabledSet[key] {
			return
		}
		seen[key] = true
		out = append(out, OpenAIModelEntry{ID: id, Channel: ch})
	}

	hasAnyLiveModel := false
	for _, ch := range []protocol.Channel{protocol.ChannelCodeArts, protocol.ChannelOfficeAce} {
		if !r.pool.HasActiveChannel(ch) {
			continue
		}
		for _, m := range r.models[ch] {
			prefixed := ch.DisplayName() + "/" + m.ID
			if disabledSet[strings.ToLower(prefixed)] || disabledSet[strings.ToLower(m.ID)] {
				continue
			}
			hasAnyLiveModel = true
			switch cfg.Routing.PrefixMode {
			case "bare":
				add(m.ID, string(ch))
			default: // prefixed（严格只暴露带渠道前缀的模型，避免客户端拆成两组）
				add(prefixed, string(ch))
			}
		}
	}

	// 仅当存在至少一个可路由的实时模型时，才暴露指向有效目标的别名
	if hasAnyLiveModel {
		aliasKeys := make([]string, 0, len(cfg.Routing.Aliases))
		for a := range cfg.Routing.Aliases {
			aliasKeys = append(aliasKeys, a)
		}
		sort.Strings(aliasKeys)
		for _, a := range aliasKeys {
			if r.aliasHasLiveTargetLocked(cfg.Routing.Aliases[a], disabledSet) {
				add(a, "alias")
			}
		}
	}
	return out
}

func (r *Router) aliasHasLiveTargetLocked(targets []string, disabledSet map[string]bool) bool {
	findIn := func(list []protocol.ModelInfo, name string) bool {
		for _, m := range list {
			if strings.EqualFold(m.ID, name) {
				return true
			}
		}
		return false
	}
	for _, t := range targets {
		lower := strings.ToLower(strings.TrimSpace(t))
		if disabledSet[lower] {
			continue
		}
		switch {
		case strings.HasPrefix(lower, "codearts/"):
			bare := t[len("codearts/"):]
			if r.pool.HasActiveChannel(protocol.ChannelCodeArts) && findIn(r.models[protocol.ChannelCodeArts], bare) {
				return true
			}
		case strings.HasPrefix(lower, "officeace/"):
			bare := t[len("officeace/"):]
			if r.pool.HasActiveChannel(protocol.ChannelOfficeAce) && findIn(r.models[protocol.ChannelOfficeAce], bare) {
				return true
			}
		default:
			if r.pool.HasActiveChannel(protocol.ChannelCodeArts) && findIn(r.models[protocol.ChannelCodeArts], t) {
				return true
			}
			if r.pool.HasActiveChannel(protocol.ChannelOfficeAce) && findIn(r.models[protocol.ChannelOfficeAce], t) {
				return true
			}
		}
	}
	return false
}

// ResolveTargets 将客户端请求的模型名解析为有序候选上游路由目标列表。
// 严格校验：渠道必须存在已启用有效账号且目标模型存在于该渠道实时同步的模型列表中。
func (r *Router) ResolveTargets(requestedModel string) ([]RouteTarget, error) {
	r.PruneInactiveChannels()
	req := strings.TrimSpace(requestedModel)
	if req == "" {
		return nil, errors.New("缺少模型名称")
	}
	cfg := r.cfgMgr.Get()
	disabledSet := make(map[string]bool, len(cfg.Routing.DisabledModels))
	for _, m := range cfg.Routing.DisabledModels {
		disabledSet[strings.ToLower(strings.TrimSpace(m))] = true
	}
	if disabledSet[strings.ToLower(req)] {
		return nil, fmt.Errorf("模型 %s 已被管理员禁用", req)
	}

	hasCA := r.pool.HasActiveChannel(protocol.ChannelCodeArts)
	hasOA := r.pool.HasActiveChannel(protocol.ChannelOfficeAce)
	if !hasCA && !hasOA {
		return nil, ErrNoActiveAccount
	}

	candidates := []string{req}
	for alias, targets := range cfg.Routing.Aliases {
		if strings.EqualFold(alias, req) && len(targets) > 0 {
			candidates = targets
			break
		}
	}

	r.mu.RLock()
	caModels := r.models[protocol.ChannelCodeArts]
	oaModels := r.models[protocol.ChannelOfficeAce]
	r.mu.RUnlock()

	findIn := func(list []protocol.ModelInfo, name string) (string, bool) {
		for _, m := range list {
			if strings.EqualFold(m.ID, name) {
				return m.ID, true
			}
		}
		return "", false
	}

	var out []RouteTarget
	seen := make(map[string]bool)
	addTarget := func(ch protocol.Channel, model string) {
		if disabledSet[strings.ToLower(string(ch)+"/"+model)] || disabledSet[strings.ToLower(model)] {
			return
		}
		k := string(ch) + "/" + strings.ToLower(model)
		if seen[k] {
			return
		}
		seen[k] = true
		out = append(out, RouteTarget{Channel: ch, UpstreamModel: model})
	}

	for _, cand := range candidates {
		lower := strings.ToLower(cand)
		switch {
		case strings.HasPrefix(lower, "codearts/"):
			if !hasCA {
				continue
			}
			bare := cand[len("codearts/"):]
			if exact, ok := findIn(caModels, bare); ok {
				addTarget(protocol.ChannelCodeArts, exact)
			}
		case strings.HasPrefix(lower, "officeace/"):
			if !hasOA {
				continue
			}
			bare := cand[len("officeace/"):]
			if exact, ok := findIn(oaModels, bare); ok {
				addTarget(protocol.ChannelOfficeAce, exact)
			}
		default:
			if hasCA {
				if exact, ok := findIn(caModels, cand); ok {
					addTarget(protocol.ChannelCodeArts, exact)
				}
			}
			if hasOA {
				if exact, ok := findIn(oaModels, cand); ok {
					addTarget(protocol.ChannelOfficeAce, exact)
				}
			}
		}
	}

	if len(out) == 0 {
		lowerReq := strings.ToLower(req)
		if strings.HasPrefix(lowerReq, "codearts/") && !hasCA {
			return nil, errors.New("CodeArts 渠道当前无已启用的有效账号")
		}
		if strings.HasPrefix(lowerReq, "officeace/") && !hasOA {
			return nil, errors.New("OfficeAce 渠道当前无已启用的有效账号")
		}
		if len(caModels) == 0 && len(oaModels) == 0 {
			return nil, fmt.Errorf("模型 %s 暂不可用：当前活跃渠道尚未同步到实时模型列表，请先刷新模型目录", req)
		}
		return nil, fmt.Errorf("模型 %s 不在当前实时模型目录中（或已被禁用）", req)
	}
	return out, nil
}
