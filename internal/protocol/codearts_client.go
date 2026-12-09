package protocol

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"math"
	"math/rand/v2"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// CodeArtsState 保存单个 CodeArts 账号运行期动态同步的免费/常规模型集合与主 Agent ID。
type CodeArtsState struct {
	mu           sync.Mutex
	benefitSet   map[string]bool
	regularSet   map[string]bool
	benefitBlock map[string]bool
	claimDate    string
	claimReady   bool
	claimChecked time.Time
	mainAgentID  string
}

// NewCodeArtsState 初始化账号协议态。
func NewCodeArtsState() *CodeArtsState {
	return &CodeArtsState{
		benefitBlock: make(map[string]bool),
	}
}

func (s *CodeArtsState) usesBenefit(model string) bool {
	if s == nil {
		return false
	}
	id := TrimChannelPrefix(model, ChannelCodeArts)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.benefitBlock[id] {
		return false
	}
	return s.benefitSet[id]
}

func (s *CodeArtsState) allowsRegular(model string) bool {
	if s == nil {
		return true
	}
	id := TrimChannelPrefix(model, ChannelCodeArts)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.regularSet == nil {
		return true
	}
	return s.regularSet[id]
}

func (s *CodeArtsState) disableBenefit(model string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.benefitBlock[TrimChannelPrefix(model, ChannelCodeArts)] = true
	s.mu.Unlock()
}

func (s *CodeArtsState) updateCatalogSets(benefitIDs, regularIDs []string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	bMap := make(map[string]bool, len(benefitIDs))
	for _, id := range benefitIDs {
		bMap[id] = true
	}
	s.benefitSet = bMap

	rMap := make(map[string]bool, len(regularIDs))
	for _, id := range regularIDs {
		rMap[id] = true
	}
	s.regularSet = rMap
}

// ToolAliasTable 维护超长工具名（>64 字符）在请求侧截断与 SSE 响应侧还原的双向映射。
type ToolAliasTable struct {
	shortToOrig map[string]string
}

type fieldRef struct {
	holder map[string]any
	field  string
}

// ShortenBody 原地将请求体内超 64 字符的工具名称缩短为 `前缀(48)_FNV短哈希(8)` 形式，按遍历顺序直接去重。
func ShortenToolBody(body map[string]any) *ToolAliasTable {
	refs := scanToolRefs(body)
	used := make(map[string]bool, len(refs))
	var overflow bool
	for _, r := range refs {
		name, _ := r.holder[r.field].(string)
		if len(name) > MaxToolNameLen {
			overflow = true
		} else {
			used[name] = true
		}
	}
	if !overflow {
		return nil
	}

	origToShort := make(map[string]string)
	shortToOrig := make(map[string]string)
	for _, r := range refs {
		name, _ := r.holder[r.field].(string)
		if len(name) <= MaxToolNameLen {
			continue
		}
		short, ok := origToShort[name]
		if !ok {
			short = buildShortAlias(name, used)
			used[short] = true
			origToShort[name] = short
			shortToOrig[short] = name
		}
		r.holder[r.field] = short
	}
	return &ToolAliasTable{shortToOrig: shortToOrig}
}

func buildShortAlias(orig string, used map[string]bool) string {
	h := fnv.New32a()
	_, _ = h.Write([]byte(orig))
	suffix := fmt.Sprintf("%08x", h.Sum32())
	prefix := truncateRunes(orig, ToolNamePrefixKeep)
	candidate := prefix + "_" + suffix
	for seq := 2; used[candidate]; seq++ {
		tag := fmt.Sprintf("_%s_%d", suffix, seq)
		maxPrefix := MaxToolNameLen - len(tag)
		candidate = truncateRunes(orig, maxPrefix) + tag
	}
	return candidate
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	count := 0
	for i := range s {
		if count == maxRunes {
			return s[:i]
		}
		count++
	}
	return s
}

func scanToolRefs(body map[string]any) []fieldRef {
	var out []fieldRef
	push := func(v any, key string) {
		if m, ok := v.(map[string]any); ok {
			if _, okStr := m[key].(string); okStr {
				out = append(out, fieldRef{holder: m, field: key})
			}
		}
	}
	if tools, ok := body["tools"].([]any); ok {
		for _, item := range tools {
			if m, ok := item.(map[string]any); ok {
				push(m["function"], "name")
			}
		}
	}
	if funcs, ok := body["functions"].([]any); ok {
		for _, item := range funcs {
			push(item, "name")
		}
	}
	if tc, ok := body["tool_choice"].(map[string]any); ok {
		push(tc["function"], "name")
	}
	if fc, ok := body["function_call"].(map[string]any); ok {
		push(fc, "name")
	}
	if msgs, ok := body["messages"].([]any); ok {
		for _, item := range msgs {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if tcs, ok := m["tool_calls"].([]any); ok {
				for _, c := range tcs {
					if cm, ok := c.(map[string]any); ok {
						push(cm["function"], "name")
					}
				}
			}
			push(m["function_call"], "name")
			role, _ := m["role"].(string)
			if role == "tool" || role == "function" {
				push(m, "name")
			}
		}
	}
	return out
}

// Len 返回当前映射表中的截断工具名数量。
func (t *ToolAliasTable) Len() int {
	if t == nil {
		return 0
	}
	return len(t.shortToOrig)
}

// Mappings 返回 short -> original 的只读副本。
func (t *ToolAliasTable) Mappings() map[string]string {
	if t == nil || len(t.shortToOrig) == 0 {
		return nil
	}
	cp := make(map[string]string, len(t.shortToOrig))
	for k, v := range t.shortToOrig {
		cp[k] = v
	}
	return cp
}

// RewriteSSELine 将单行 OpenAI SSE 数据帧中被截断的工具名还原为原始名称。
func (t *ToolAliasTable) RewriteSSELine(line []byte) []byte {
	if t == nil || len(t.shortToOrig) == 0 {
		return line
	}
	trimmed := bytes.TrimSpace(line)
	if !bytes.HasPrefix(trimmed, []byte("data:")) {
		return line
	}
	payload := bytes.TrimSpace(trimmed[5:])
	if len(payload) == 0 || bytes.Equal(payload, []byte("[DONE]")) {
		return line
	}
	if !bytes.Contains(payload, []byte("tool_calls")) && !bytes.Contains(payload, []byte("function_call")) {
		return line
	}
	var ev map[string]any
	if json.Unmarshal(payload, &ev) != nil {
		return line
	}
	choices, ok := ev["choices"].([]any)
	if !ok {
		return line
	}
	dirty := false
	for _, item := range choices {
		cm, ok := item.(map[string]any)
		if !ok {
			continue
		}
		delta, ok := cm["delta"].(map[string]any)
		if !ok {
			continue
		}
		if tcs, ok := delta["tool_calls"].([]any); ok {
			for _, tc := range tcs {
				tcm, ok := tc.(map[string]any)
				if !ok {
					continue
				}
				if fn, ok := tcm["function"].(map[string]any); ok {
					if nm, ok := fn["name"].(string); ok {
						if orig, hit := t.shortToOrig[nm]; hit {
							fn["name"] = orig
							dirty = true
						}
					}
				}
			}
		}
		if fc, ok := delta["function_call"].(map[string]any); ok {
			if nm, ok := fc["name"].(string); ok {
				if orig, hit := t.shortToOrig[nm]; hit {
					fc["name"] = orig
					dirty = true
				}
			}
		}
	}
	if !dirty {
		return line
	}
	encoded, err := json.Marshal(ev)
	if err != nil {
		return line
	}
	if bytes.HasSuffix(line, []byte("\r\n")) {
		return append(append([]byte("data: "), encoded...), '\r', '\n')
	}
	return append(append([]byte("data: "), encoded...), '\n')
}

type sseAliasReader struct {
	src   *bufio.Reader
	table *ToolAliasTable
	buf   []byte
	eof   bool
}

func (r *sseAliasReader) Read(p []byte) (int, error) {
	for len(r.buf) == 0 {
		if r.eof {
			return 0, io.EOF
		}
		line, err := r.src.ReadBytes('\n')
		if len(line) > 0 {
			r.buf = r.table.RewriteSSELine(line)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				r.eof = true
				if len(r.buf) == 0 {
					return 0, io.EOF
				}
				break
			}
			return 0, err
		}
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

// WrapReader 在需要时包装 SSE 流以实时还原截断的工具名。
func (t *ToolAliasTable) WrapReader(r io.Reader) io.Reader {
	if t == nil || len(t.shortToOrig) == 0 {
		return r
	}
	return &sseAliasReader{src: bufio.NewReaderSize(r, 32*1024), table: t}
}

type compositeReadCloser struct {
	io.Reader
	io.Closer
}

// NormalizedRequest 描述完成协议规整后的 CodeArts 对话请求体。
type NormalizedRequest struct {
	RawBytes          []byte
	Payload           map[string]any
	Model             string
	AutoThinking      bool
	AutoToolStream    bool
	AutoStreamOptions bool
	ToolAliases       *ToolAliasTable
}

// CodeArtsClient 封装 CodeArts（国内站）全部上游交互：对话、实时模型同步、额度查询与每日签到。
type CodeArtsClient struct {
	HTTP         *http.Client
	Cred         OAuthCredential
	State        *CodeArtsState
	Logger       LogSink
	AccountLabel string
}

// NewCodeArtsClient 构造面向单个 CodeArts 账号的协议客户端。
func NewCodeArtsClient(httpClient *http.Client, cred OAuthCredential, state *CodeArtsState, opts ...ChatOptions) *CodeArtsClient {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	opt := resolveChatOptions(opts...)
	return &CodeArtsClient{
		HTTP:         httpClient,
		Cred:         cred,
		State:        state,
		Logger:       opt.Logger,
		AccountLabel: Coalesce(opt.AccountLabel, RedactSecret(cred.AccessKeyID)),
	}
}

var (
	rxVLModel       = regexp.MustCompile(`(?i)-vl(-|$)`)
	rxDailyActivity = regexp.MustCompile(`签到|每日`)
	rxSSEEndLine    = regexp.MustCompile(`(?m)^data:\s*\[DONE\]\s*$`)
)

// NormalizeChatRequest 将 OpenAI Chat Completions JSON 规整为 CodeArts 网关兼容格式。
func (c *CodeArtsClient) NormalizeChatRequest(rawBody []byte, modelOverride string) (*NormalizedRequest, error) {
	var body map[string]any
	if err := json.Unmarshal(rawBody, &body); err != nil {
		return nil, fmt.Errorf("对话请求 JSON 解析失败: %w", err)
	}
	model := modelOverride
	if model == "" {
		model, _ = body["model"].(string)
	}
	model = TrimChannelPrefix(model, ChannelCodeArts)
	body["model"] = model

	aliases := ShortenToolBody(body)

	normalizeMessageRoles(body)

	// 规整 reasoning_effort 与 thinking
	effort := ""
	if rawEffort, ok := body["reasoning_effort"].(string); ok {
		effort = strings.ToLower(strings.TrimSpace(rawEffort))
	}
	switch effort {
	case "":
	case "none", "off", "disabled":
		delete(body, "reasoning_effort")
		if _, hasThink := body["thinking"]; !hasThink {
			body["thinking"] = map[string]any{"type": "disabled"}
		}
	case "low", "medium", "high", "xhigh", "max":
		body["reasoning_effort"] = effort
	default:
		delete(body, "reasoning_effort")
		effort = ""
	}

	autoThink := false
	if effort == "" {
		if _, hasThink := body["thinking"]; !hasThink {
			body["thinking"] = map[string]any{"type": "enabled"}
			autoThink = true
		}
	}

	// GLM 系列携带工具调用时开启 tool_stream 避免长时思考空闲断流
	autoToolStream := false
	if strings.HasPrefix(strings.ToLower(model), "glm-") {
		if tools, ok := body["tools"].([]any); ok && len(tools) > 0 {
			if _, has := body["tool_stream"]; !has {
				body["tool_stream"] = true
				autoToolStream = true
			}
		}
	}

	// 截顶最大输出长度至 65536
	for _, field := range []string{"max_tokens", "max_completion_tokens"} {
		if v, ok := body[field].(float64); ok && v > MaxOutputTokens {
			body[field] = MaxOutputTokens
		}
	}

	// CodeArts 国内站网关不支持 stop 参数，直接移除
	delete(body, "stop")

	body["stream"] = true
	autoStreamOpts := false
	if _, has := body["stream_options"]; !has {
		body["stream_options"] = map[string]any{"include_usage": true}
		autoStreamOpts = true
	}

	encoded, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	return &NormalizedRequest{
		RawBytes:          encoded,
		Payload:           body,
		Model:             model,
		AutoThinking:      autoThink,
		AutoToolStream:    autoToolStream,
		AutoStreamOptions: autoStreamOpts,
		ToolAliases:       aliases,
	}, nil
}

// normalizeMessageRoles 规范化 messages 中的角色名，兼容 OpenAI 新规范。
// 上游仅识别 system / user / assistant / tool，将 developer 降级为 system，
// 并对空角色按是否携带 tool_call_id 补齐为 tool 或 user。
func normalizeMessageRoles(body map[string]any) {
	msgs, ok := body["messages"].([]any)
	if !ok || len(msgs) == 0 {
		return
	}
	for _, raw := range msgs {
		msg, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		role, _ := msg["role"].(string)
		switch strings.ToLower(strings.TrimSpace(role)) {
		case "developer":
			msg["role"] = "system"
		case "":
			if _, hasToolCall := msg["tool_call_id"]; hasToolCall {
				msg["role"] = "tool"
			} else {
				msg["role"] = "user"
			}
		}
	}
}

// Chat 发起签名后的 CodeArts 流式对话请求，处理带内续期、429 排队轮询/切号、并发上限与 SSE 首帧预检。
func (c *CodeArtsClient) Chat(
	ctx context.Context,
	model string,
	rawBody []byte,
	renewFn func(context.Context) (OAuthCredential, error),
	opts ...ChatOptions,
) (*http.Response, error) {
	opt := resolveChatOptions(opts...)
	logger := opt.Logger
	if logger == nil {
		logger = c.Logger
	}
	label := Coalesce(opt.AccountLabel, c.AccountLabel, RedactSecret(c.Cred.AccessKeyID))

	norm, err := c.NormalizeChatRequest(rawBody, model)
	if err != nil {
		return nil, &UpstreamError{HTTPStatus: http.StatusBadRequest, Kind: ErrorKindClient, Message: err.Error()}
	}
	if len(norm.RawBytes) > MaxSignedPayloadSize {
		return nil, &UpstreamError{
			HTTPStatus: http.StatusRequestEntityTooLarge,
			Kind:       ErrorKindClient,
			Message:    fmt.Sprintf("请求体 %.1f MB 超出 CodeArts 网关 12 MB 上限", float64(len(norm.RawBytes))/(1024*1024)),
		}
	}

	targetURL := SnapHost + "/api/v2/chat/completions"
	sessionID, chatID := deriveSessionPair(c.Cred.SessionSeed())
	useBenefit := c.State.usesBenefit(norm.Model)

	active := c.Cred
	renewed := false
	claimTried := false
	capRetries := 0
	var queueStart time.Time

	for turn := 0; turn < 12; turn++ {
		var extraSigned map[string]string
		if useBenefit {
			extraSigned = map[string]string{"maas_type": "benefit"}
		}
		signedHdrs, bodyHash, err := NewHuaweiSigner(active).SignSDK(http.MethodPost, targetURL, norm.RawBytes, extraSigned, "")
		if err != nil {
			emitError(logger, "CodeArts", "账号 [%s] 构造签名失败: %v", label, err)
			return nil, &UpstreamError{HTTPStatus: http.StatusInternalServerError, Kind: ErrorKindTransient, Message: "请求签名失败: " + err.Error()}
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(norm.RawBytes))
		if err != nil {
			return nil, err
		}
		req.Header = signedHdrs
		// 非签名请求头全部在签名后追加
		req.Header.Set("Chat-Id", chatID)
		req.Header.Set("Session-Id", sessionID)
		req.Header.Set(SessionHeader, sessionID)
		req.Header.Set("user-session-id", sessionID)
		req.Header.Set("x-ot-parent-session-id", "")
		req.Header.Set("x-ot-trace-id", GenHexToken(16))
		req.Header.Set("x-ot-span-id", GenHexToken(8))
		req.Header.Set("x-snap-traceid", GenHexToken(16))
		req.Header.Set("lang", "en")
		req.Header.Set("User-Agent", ChatUserAgent)

		hashShort := bodyHash
		if len(hashShort) > 12 {
			hashShort = hashShort[:12]
		}
		emitDebug(logger, "CodeArts", "发送对话 [%s] POST %s (model=%s, benefit=%v, ak=%s, digest=%s, turn=%d)",
			label, targetURL, norm.Model, useBenefit, RedactSecret(active.AccessKeyID), hashShort, turn+1)

		t0 := time.Now()
		resp, err := c.HTTP.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			emitError(logger, "CodeArts", "账号 [%s] 上游网络异常 (cost=%dms): %v", label, time.Since(t0).Milliseconds(), err)
			return nil, &UpstreamError{HTTPStatus: http.StatusBadGateway, Kind: ErrorKindTransient, Message: "CodeArts 网络连接异常: " + err.Error()}
		}
		emitDebug(logger, "CodeArts", "收到响应 [%s] HTTP %d (model=%s, cost=%dms)", label, resp.StatusCode, norm.Model, time.Since(t0).Milliseconds())

		// 429 网关排队：多号时立即退队切号，单号时使用 Ticker+Context 轮询等待放行
		if resp.StatusCode == http.StatusTooManyRequests && strings.EqualFold(resp.Header.Get("queue-status"), "queued") {
			traceID := strings.TrimSpace(resp.Header.Get("trace-id"))
			waitSec, _ := strconv.Atoi(strings.TrimSpace(resp.Header.Get("retry-after")))
			if waitSec <= 0 {
				waitSec = 3
			}
			_ = resp.Body.Close()
			if opt.HasFallback || traceID == "" {
				emitWarn(logger, "CodeArts", "账号 [%s] 遇到 429 网关排队 (trace=%s, retry=%ds)，存在备用账号立即退队切号", label, traceID, waitSec)
				if traceID != "" {
					go c.cancelQueueTicket(active, traceID, sessionID)
				}
				return nil, &UpstreamError{
					HTTPStatus: http.StatusTooManyRequests,
					Kind:       ErrorKindSoftRate,
					Code:       "QUEUED",
					Message:    fmt.Sprintf("CodeArts 网关排队中（建议 %ds 后重试）", waitSec),
					RetryAfter: time.Duration(waitSec) * time.Second,
				}
			}
			if queueStart.IsZero() {
				queueStart = time.Now()
			}
			remainBudget := opt.QueueBudget - time.Since(queueStart)
			emitWarn(logger, "CodeArts", "账号 [%s] 遇到 429 网关排队 (trace=%s, retry=%ds)，无备用账号开始轮询等待…", label, traceID, waitSec)
			promoted, qErr := c.awaitQueuePromotion(ctx, active, traceID, sessionID, time.Duration(waitSec)*time.Second, remainBudget, logger, label)
			if qErr != nil {
				return nil, qErr
			}
			if promoted {
				emitDebug(logger, "CodeArts", "账号 [%s] 排队放行 (trace=%s)，重发对话请求", label, traceID)
				continue
			}
			return nil, &UpstreamError{
				HTTPStatus: http.StatusTooManyRequests,
				Kind:       ErrorKindSoftRate,
				Code:       "QUEUE_TIMEOUT",
				Message:    "CodeArts 排队超时或队列已失效，请稍后重试",
				RetryAfter: time.Duration(waitSec) * time.Second,
			}
		}

		var info upstreamPayload
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			headBytes, embCode, inspectErr := inspectSSEOpening(resp.Body)
			if inspectErr != nil && embCode == "" && len(headBytes) == 0 {
				_ = resp.Body.Close()
				emitError(logger, "CodeArts", "账号 [%s] 读取 SSE 首帧失败: %v", label, inspectErr)
				return nil, &UpstreamError{HTTPStatus: http.StatusBadGateway, Kind: ErrorKindTransient, Message: "读取 CodeArts 响应流异常: " + inspectErr.Error()}
			}
			if embCode == "" {
				emitDebug(logger, "CodeArts", "账号 [%s] SSE 首帧校验通过 (bytes=%d)", label, len(headBytes))
				merged := io.MultiReader(bytes.NewReader(headBytes), resp.Body)
				resp.Body = &compositeReadCloser{Reader: norm.ToolAliases.WrapReader(merged), Closer: resp.Body}
				resp.Header.Del("Content-Length")
				resp.Header.Del("Content-Encoding")
				return resp, nil
			}
			_ = resp.Body.Close()
			info = parseUpstreamPayload(resp.StatusCode, string(headBytes))
			if info.errCod == "" {
				info.errCod = embCode
			}
			emitWarn(logger, "CodeArts", "账号 [%s] 200 SSE 首帧携带业务错误 (code=%s, msg=%s)", label, info.code(), Coalesce(info.msg(), "unknown"))
		} else {
			rawErr, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
			_ = resp.Body.Close()
			info = parseUpstreamPayload(resp.StatusCode, string(rawErr))
		}

		if tooLarge, limitMB := info.isPayloadTooLarge(len(norm.RawBytes)); tooLarge {
			return nil, &UpstreamError{
				HTTPStatus: http.StatusRequestEntityTooLarge,
				Kind:       ErrorKindClient,
				Code:       info.code(),
				Message:    fmt.Sprintf("请求体积超出上游 %d MB 限制", limitMB),
			}
		}
		if info.isContentBlocked() {
			emitWarn(logger, "CodeArts", "账号 [%s] 内容审核拒答 (code=%s)", label, Coalesce(info.code(), "InferHub.ModelArts.81011.403"))
			return nil, &UpstreamError{
				HTTPStatus: http.StatusBadRequest,
				Kind:       ErrorKindContentFilter,
				Code:       Coalesce(info.code(), "InferHub.ModelArts.81011.403"),
				Message:    Coalesce(info.msg(), "上游内容安全策略拒绝本次请求"),
			}
		}

		// 401 / 临时凭据过期：单次加锁带内续期并重签
		if info.isTokenExpired() {
			if !renewed && renewFn != nil {
				renewed = true
				emitWarn(logger, "CodeArts", "账号 [%s] 临时凭据已失效 (%s)，触发带内续期重试…", label, info.summary())
				nextCred, rErr := renewFn(ctx)
				if rErr == nil {
					active = nextCred
					continue
				}
				var uerr *UpstreamError
				if errors.As(rErr, &uerr) && uerr.SignInDead {
					emitError(logger, "CodeArts", "账号 [%s] 带内续期被拒，账号登录已彻底失效 (code=%s)", label, uerr.Code)
					return nil, uerr
				}
				emitWarn(logger, "CodeArts", "账号 [%s] 带内续期遇到网络瞬态故障: %v", label, rErr)
				return nil, &UpstreamError{
					HTTPStatus: http.StatusServiceUnavailable,
					Kind:       ErrorKindTransient,
					Code:       info.code(),
					Message:    "凭据带内续期暂时失败: " + rErr.Error(),
				}
			}
			emitError(logger, "CodeArts", "账号 [%s] 鉴权已失效且无法继续续期 (%s)", label, info.summary())
			return nil, &UpstreamError{
				HTTPStatus: http.StatusUnauthorized,
				Kind:       ErrorKindSessionDead,
				Code:       info.code(),
				Message:    Coalesce(info.msg(), "CodeArts 凭据已过期，请重新登录"),
				SignInDead: true,
			}
		}

		if resp.StatusCode == http.StatusForbidden {
			if info.isWAFBlocked() {
				emitWarn(logger, "CodeArts", "账号 [%s] 命中 WAF 防护拦截 (403 %s)，不标记账号失效", label, info.code())
				return nil, &UpstreamError{
					HTTPStatus: http.StatusServiceUnavailable,
					Kind:       ErrorKindTransient,
					Code:       info.code(),
					Message:    Coalesce(info.msg(), "CodeArts 上游 WAF 临时拦截，请稍后重试"),
				}
			}
			emitError(logger, "CodeArts", "账号 [%s] 鉴权拒绝 (%s)", label, info.summary())
			return nil, &UpstreamError{
				HTTPStatus: http.StatusForbidden,
				Kind:       ErrorKindSessionDead,
				Code:       info.code(),
				Message:    Coalesce(info.msg(), "CodeArts 拒绝访问该账号"),
				SignInDead: true,
			}
		}

		// 网关自动注入的可选字段若被单模型拒绝，剥离后重发
		if resp.StatusCode == http.StatusBadRequest {
			lowerBody := strings.ToLower(info.raw)
			if norm.AutoThinking && strings.Contains(lowerBody, "thinking") {
				emitDebug(logger, "CodeArts", "账号 [%s] 模型 %s 不接受 thinking 参数，移除后重发", label, norm.Model)
				norm.AutoThinking = false
				delete(norm.Payload, "thinking")
				norm.RawBytes, _ = json.Marshal(norm.Payload)
				continue
			}
			if norm.AutoToolStream && strings.Contains(lowerBody, "tool_stream") {
				emitDebug(logger, "CodeArts", "账号 [%s] 模型 %s 不接受 tool_stream 参数，移除后重发", label, norm.Model)
				norm.AutoToolStream = false
				delete(norm.Payload, "tool_stream")
				norm.RawBytes, _ = json.Marshal(norm.Payload)
				continue
			}
			if norm.AutoStreamOptions && strings.Contains(lowerBody, "stream_options") {
				emitDebug(logger, "CodeArts", "账号 [%s] 模型 %s 不接受 stream_options 参数，移除后重发", label, norm.Model)
				norm.AutoStreamOptions = false
				delete(norm.Payload, "stream_options")
				norm.RawBytes, _ = json.Marshal(norm.Payload)
				continue
			}
		}

		// 免费频道异常 -> 尝试领取免费额度或回退普通通道
		if useBenefit && info.isNoFreeChannel() {
			emitWarn(logger, "CodeArts", "账号 [%s] 无免费模型通道 (%s)，回退常规积分通道 %s", label, info.code(), norm.Model)
			c.State.disableBenefit(norm.Model)
			useBenefit = false
			continue
		}
		if useBenefit && info.isBenefitMissing() {
			if !claimTried && c.State != nil {
				claimTried = true
				if c.claimDailyBenefit(ctx, active) {
					emitInfo(logger, "CodeArts", "账号 [%s] 领取当日免费额度成功，重发请求", label)
					continue
				}
			}
			if c.State.allowsRegular(norm.Model) {
				emitWarn(logger, "CodeArts", "账号 [%s] 免费额度不可用 (%s)，回退常规积分通道 %s", label, info.code(), norm.Model)
				c.State.disableBenefit(norm.Model)
				useBenefit = false
				continue
			}
		}

		// 单账号 3 并发会话上限 (TM.00001041)
		if info.isSessionCapped() {
			if !opt.HasFallback && capRetries < len(opt.SessionDelays) {
				base := opt.SessionDelays[capRetries]
				capRetries++
				wait := time.Duration(float64(base) * (0.8 + rand.Float64()*0.4))
				emitWarn(logger, "CodeArts", "账号 [%s] 触发 3 并发上限 (%s)，无备用账号将在 %dms 后第 %d 次重试", label, SessionLimitError, wait.Milliseconds(), capRetries)
				timer := time.NewTimer(wait)
				select {
				case <-ctx.Done():
					timer.Stop()
					return nil, ctx.Err()
				case <-timer.C:
					continue
				}
			}
			emitWarn(logger, "CodeArts", "账号 [%s] 触发 3 并发上限 (%s)，交由网关切号重试", label, SessionLimitError)
			return nil, &UpstreamError{
				HTTPStatus: http.StatusTooManyRequests,
				Kind:       ErrorKindSoftRate,
				Code:       SessionLimitError,
				Message:    Coalesce(info.msg(), "当前账号已达 3 个并发会话上限"),
			}
		}

		if info.isUnsupportedImage() {
			return nil, &UpstreamError{
				HTTPStatus: http.StatusBadRequest,
				Kind:       ErrorKindClient,
				Code:       info.code(),
				Message:    Coalesce(info.msg(), "目标模型不支持图片输入"),
			}
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			uerr := info.toEmbeddedError()
			if uerr.HTTPStatus >= 500 {
				emitError(logger, "CodeArts", "账号 [%s] SSE 流内返回服务端错误 (code=%s, msg=%s)", label, uerr.Code, uerr.Message)
			}
			return nil, uerr
		}

		kind := ErrorKindTransient
		switch {
		case resp.StatusCode == http.StatusTooManyRequests:
			kind = ErrorKindSoftRate
			emitWarn(logger, "CodeArts", "账号 [%s] 上游限流 (%s)", label, info.summary())
		case resp.StatusCode >= 400 && resp.StatusCode < 500:
			kind = ErrorKindClient
		default:
			emitError(logger, "CodeArts", "账号 [%s] 上游服务端错误 (%s)", label, info.summary())
		}
		return nil, &UpstreamError{
			HTTPStatus: resp.StatusCode,
			Kind:       kind,
			Code:       info.code(),
			Message:    Coalesce(info.msg(), info.summary()),
		}
	}

	return nil, &UpstreamError{
		HTTPStatus: http.StatusTooManyRequests,
		Kind:       ErrorKindSoftRate,
		Message:    "CodeArts 内部重试已达上限，请稍后再试",
	}
}

// awaitQueuePromotion 使用 context.WithTimeout + time.NewTicker 简洁轮询网关排队状态。
func (c *CodeArtsClient) awaitQueuePromotion(
	ctx context.Context,
	cred OAuthCredential,
	traceID, sessionID string,
	interval, budget time.Duration,
	logger LogSink,
	label string,
) (bool, error) {
	if budget <= 0 {
		go c.cancelQueueTicket(cred, traceID, sessionID)
		return false, nil
	}
	if interval <= 0 {
		interval = 3 * time.Second
	}
	qctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()

	target := SnapHost + "/api/v1/concurrency/trace-queues/" + url.PathEscape(traceID)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-qctx.Done():
			go c.cancelQueueTicket(cred, traceID, sessionID)
			if ctx.Err() != nil {
				return false, ctx.Err()
			}
			emitWarn(logger, "CodeArts", "账号 [%s] 排队轮询超时 (trace=%s)，已退出队列", label, traceID)
			return false, nil
		case <-ticker.C:
			hdrs, _, err := NewHuaweiSigner(cred).SignSDK(http.MethodGet, target, nil, nil, "")
			if err != nil {
				go c.cancelQueueTicket(cred, traceID, sessionID)
				return false, nil
			}
			req, err := http.NewRequestWithContext(qctx, http.MethodGet, target, nil)
			if err != nil {
				go c.cancelQueueTicket(cred, traceID, sessionID)
				return false, nil
			}
			req.Header = hdrs
			req.Header.Set(SessionHeader, sessionID)

			resp, err := c.HTTP.Do(req)
			if err != nil {
				if ctx.Err() != nil {
					go c.cancelQueueTicket(cred, traceID, sessionID)
					return false, ctx.Err()
				}
				continue
			}
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
			_ = resp.Body.Close()

			var body struct {
				Status     string  `json:"status"`
				RetryAfter float64 `json:"retry_after"`
			}
			_ = json.Unmarshal(raw, &body)
			switch strings.ToLower(strings.TrimSpace(body.Status)) {
			case "promoted":
				return true, nil
			case "not_found", "error":
				emitWarn(logger, "CodeArts", "账号 [%s] 排队记录状态异常 (%s, trace=%s)", label, body.Status, traceID)
				return false, nil
			}
			if body.RetryAfter > 0 {
				next := time.Duration(body.RetryAfter) * time.Second
				if next != interval {
					interval = next
					ticker.Reset(interval)
				}
			}
		}
	}
}

func (c *CodeArtsClient) cancelQueueTicket(cred OAuthCredential, traceID, sessionID string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	target := SnapHost + "/api/v1/concurrency/trace-queues/" + url.PathEscape(traceID)
	hdrs, _, err := NewHuaweiSigner(cred).SignSDK(http.MethodDelete, target, nil, nil, "")
	if err != nil {
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, target, nil)
	if err != nil {
		return
	}
	req.Header = hdrs
	req.Header.Set(SessionHeader, sessionID)
	if resp, err := c.HTTP.Do(req); err == nil {
		_ = resp.Body.Close()
	}
}

// inspectSSEOpening 预读 HTTP 200 SSE 流开头最多 16KB，识别嵌套在 200 响应体中的华为云错误码。
func inspectSSEOpening(r io.Reader) (head []byte, embeddedCode string, err error) {
	var buf bytes.Buffer
	chunk := make([]byte, 2048)
	eof := false
	for {
		text := buf.String()
		if hasValidSSEFrame(text, eof) {
			return buf.Bytes(), "", nil
		}
		if code := parseUpstreamPayload(http.StatusOK, text).code(); code != "" {
			if idx := strings.Index(text, code); eof || (idx >= 0 && strings.Contains(text[idx:], "\n")) {
				return buf.Bytes(), code, nil
			}
		}
		if eof || rxSSEEndLine.MatchString(text) || buf.Len() >= SSEHeadInspectBytes {
			return buf.Bytes(), "", nil
		}
		n, rErr := r.Read(chunk)
		if n > 0 {
			buf.Write(chunk[:n])
		}
		if rErr != nil {
			if errors.Is(rErr, io.EOF) {
				eof = true
				continue
			}
			return buf.Bytes(), "", rErr
		}
	}
}

func hasValidSSEFrame(text string, eof bool) bool {
	for _, line := range strings.Split(text, "\n") {
		s := strings.TrimSpace(line)
		if !strings.HasPrefix(s, "data:") {
			continue
		}
		payload := strings.TrimSpace(s[5:])
		if payload == "" || payload == "[DONE]" {
			continue
		}
		var ev struct {
			Choices []struct {
				FinishReason any            `json:"finish_reason"`
				Message      any            `json:"message"`
				Delta        map[string]any `json:"delta"`
			} `json:"choices"`
		}
		if json.Unmarshal([]byte(payload), &ev) != nil || len(ev.Choices) == 0 {
			continue
		}
		ch := ev.Choices[0]
		if ch.FinishReason != nil || ch.Message != nil {
			return true
		}
		if c, _ := ch.Delta["content"].(string); c != "" {
			return true
		}
		if rc, _ := ch.Delta["reasoning_content"].(string); rc != "" {
			return true
		}
		if tcs, ok := ch.Delta["tool_calls"].([]any); ok && len(tcs) > 0 {
			return true
		}
	}
	if eof {
		var whole map[string]any
		if json.Unmarshal([]byte(text), &whole) == nil {
			if _, ok := whole["choices"].([]any); ok {
				return true
			}
		}
	}
	return false
}

func (c *CodeArtsClient) sendSigned(ctx context.Context, cred OAuthCredential, method, rawURL string, body []byte, extraUnsigned map[string]string) (int, string, error) {
	hdrs, _, err := NewHuaweiSigner(cred).SignSDK(method, rawURL, body, nil, "")
	if err != nil {
		return 0, "", err
	}
	var reader io.Reader
	if len(body) > 0 {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, reader)
	if err != nil {
		return 0, "", err
	}
	req.Header = hdrs
	for k, v := range extraUnsigned {
		req.Header.Set(k, v)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return resp.StatusCode, string(raw), err
}

func (c *CodeArtsClient) claimDailyBenefit(ctx context.Context, cred OAuthCredential) bool {
	today := FormatBeijingDate(time.Now())
	if c.State != nil {
		c.State.mu.Lock()
		if c.State.claimDate == today && (c.State.claimReady || time.Since(c.State.claimChecked) < time.Hour) {
			ready := c.State.claimReady
			c.State.mu.Unlock()
			return ready
		}
		c.State.mu.Unlock()
	}
	st, text, err := c.sendSigned(ctx, cred, http.MethodPost, OpenGWHost+"/api/v1/benefit/claim", []byte("{}"), map[string]string{"x-snap-traceid": GenHexToken(16)})
	if err != nil {
		return false
	}
	info := parseUpstreamPayload(st, text)
	ok := st >= 200 && st < 300 && info.code() == BenefitClaimOKCode
	if c.State != nil {
		c.State.mu.Lock()
		c.State.claimDate = today
		c.State.claimReady = ok
		c.State.claimChecked = time.Now()
		if ok {
			c.State.benefitBlock = make(map[string]bool)
		}
		c.State.mu.Unlock()
	}
	return ok
}

// SyncModels 实时拉取 CodeArts 模型目录（opengw 免费模型 + snap 内置模型 + AgentCenter 积分倍率）。
func (c *CodeArtsClient) SyncModels(ctx context.Context) ([]ModelInfo, error) {
	indexByID := make(map[string]int)
	var models []ModelInfo
	var benefitIDs, regularIDs []string
	anyOK := false

	// 1. opengw 免费通道
	st, text, err := c.sendSigned(ctx, c.Cred, http.MethodGet, OpenGWHost+"/api/v1/gateway/config", nil, nil)
	if err == nil && st >= 200 && st < 300 && !parseUpstreamPayload(st, text).isNoBenefitGroup() {
		anyOK = true
		var root struct {
			Result struct {
				Models []map[string]any `json:"models"`
			} `json:"result"`
		}
		if json.Unmarshal([]byte(text), &root) == nil && len(root.Result.Models) > 0 && c.claimDailyBenefit(ctx, c.Cred) {
			for _, item := range root.Result.Models {
				mi, ok := decodeCatalogItem(item)
				if !ok {
					continue
				}
				if _, exists := indexByID[mi.ID]; exists {
					continue
				}
				mi.Free = true
				mi.RatioDisplay = "FREE"
				indexByID[mi.ID] = len(models)
				benefitIDs = append(benefitIDs, mi.ID)
				models = append(models, mi)
			}
		}
	}

	// 2. snap 内置模型目录
	snapUnsigned := map[string]string{
		"Content-Type": "application/json",
		"Agent-Type":   "PromptCenter",
		"X-Language":   "zh-cn",
	}
	st, snapText, err := c.sendSigned(ctx, c.Cred, http.MethodGet, SnapHost+"/v1/model/builtin", nil, snapUnsigned)
	if err == nil && st >= 200 && st < 300 {
		anyOK = true
		var root struct {
			BuiltinModels []map[string]any `json:"builtinModels"`
		}
		if json.Unmarshal([]byte(snapText), &root) == nil {
			for _, item := range root.BuiltinModels {
				if id := asTrimmedString(item["model_id"]); id != "" {
					regularIDs = append(regularIDs, id)
				}
				mi, ok := decodeCatalogItem(item)
				if !ok {
					continue
				}
				if _, exists := indexByID[mi.ID]; exists {
					continue
				}
				indexByID[mi.ID] = len(models)
				models = append(models, mi)
			}
		}
	} else if err == nil && (st == http.StatusUnauthorized || st == http.StatusForbidden) {
		info := parseUpstreamPayload(st, snapText)
		if info.isWAFBlocked() {
			return nil, &UpstreamError{HTTPStatus: http.StatusServiceUnavailable, Kind: ErrorKindTransient, Code: info.code(), Message: info.summary()}
		}
		return nil, &UpstreamError{HTTPStatus: st, Kind: ErrorKindSessionDead, Code: info.code(), Message: info.summary(), SignInDead: true}
	}

	// 3. AgentCenter 主 Agent 详情（补全实时积分倍率、上下文与推理能力）
	for _, am := range c.queryAgentModels(ctx) {
		anyOK = true
		if idx, exists := indexByID[am.ID]; exists {
			if am.Rate > 0 && !models[idx].Free {
				models[idx].Rate = am.Rate
				models[idx].RatioDisplay = am.RatioDisplay
			}
			if am.Reasoning {
				models[idx].Reasoning = true
			}
			if am.ContextWindow > 0 {
				models[idx].ContextWindow = am.ContextWindow
			}
			if am.MaxOutput > 0 {
				models[idx].MaxOutput = am.MaxOutput
			}
		} else if !am.isCustom && !am.isHidden && !rxVLModel.MatchString(stripDateSuffix(am.ID)) {
			mi := am.ModelInfo
			if mi.Name == "" {
				mi.Name = formatModelTitle(mi.ID)
			}
			indexByID[mi.ID] = len(models)
			regularIDs = append(regularIDs, mi.ID)
			models = append(models, mi)
		}
	}

	if c.State != nil {
		c.State.updateCatalogSets(benefitIDs, regularIDs)
	}
	if !anyOK {
		return nil, errors.New("CodeArts 上游模型目录接口均不可达")
	}
	return models, nil
}

type agentCatalogEntry struct {
	ModelInfo
	isCustom bool
	isHidden bool
}

func (c *CodeArtsClient) queryAgentModels(ctx context.Context) []agentCatalogEntry {
	hdrs := map[string]string{
		"Content-Type": "application/json",
		"Agent-Type":   "AgentCenter",
		"X-Language":   "zh-cn",
	}
	loadDetail := func(agentID string) []agentCatalogEntry {
		u := fmt.Sprintf("%s/v1/agent-center/agents/detail?agent_id=%s", SnapHost, url.QueryEscape(agentID))
		st, text, err := c.sendSigned(ctx, c.Cred, http.MethodGet, u, nil, hdrs)
		if err != nil || st < 200 || st >= 300 {
			return nil
		}
		var root map[string]any
		if json.Unmarshal([]byte(text), &root) != nil {
			return nil
		}
		rawList := extractNestedModels(root)
		out := make([]agentCatalogEntry, 0, len(rawList))
		for _, item := range rawList {
			if row, ok := decodeAgentEntry(item); ok {
				out = append(out, row)
			}
		}
		return out
	}

	if c.State != nil {
		c.State.mu.Lock()
		cached := c.State.mainAgentID
		c.State.mu.Unlock()
		if cached != "" {
			if rows := loadDetail(cached); len(rows) > 0 {
				return rows
			}
		}
	}

	var agentIDs []string
	if st, text, err := c.sendSigned(ctx, c.Cred, http.MethodGet, SnapHost+"/v1/agent-center/agents/useragents?offset=0&limit=100", nil, hdrs); err == nil && st >= 200 && st < 300 {
		var root map[string]any
		if json.Unmarshal([]byte(text), &root) == nil {
			var rawAgents []map[string]any
			collectAgents := func(m map[string]any) {
				if arr, ok := m["agents"].([]any); ok {
					for _, a := range arr {
						if am, ok := a.(map[string]any); ok {
							rawAgents = append(rawAgents, am)
						}
					}
				}
			}
			collectAgents(root)
			if len(rawAgents) == 0 {
				if data, ok := root["data"].(map[string]any); ok {
					collectAgents(data)
				}
			}
			priority := func(a map[string]any) int {
				switch Coalesce(asTrimmedString(a["original_id"]), asTrimmedString(a["agent_id"])) {
				case "build":
					return 0
				case "CodeAgent":
					return 1
				default:
					return 2
				}
			}
			sort.SliceStable(rawAgents, func(i, j int) bool { return priority(rawAgents[i]) < priority(rawAgents[j]) })
			for _, a := range rawAgents {
				if id := asTrimmedString(a["agent_id"]); id != "" {
					agentIDs = append(agentIDs, id)
				}
			}
		}
	}
	agentIDs = append(agentIDs, DefaultMainAgentID)

	visited := make(map[string]bool)
	for _, id := range agentIDs {
		if visited[id] {
			continue
		}
		visited[id] = true
		if len(visited) > 3 {
			break
		}
		if rows := loadDetail(id); len(rows) > 0 {
			if c.State != nil {
				c.State.mu.Lock()
				c.State.mainAgentID = id
				c.State.mu.Unlock()
			}
			return rows
		}
	}
	return nil
}

func decodeCatalogItem(m map[string]any) (ModelInfo, bool) {
	id := asTrimmedString(m["model_id"])
	if id == "" || rxVLModel.MatchString(stripDateSuffix(id)) {
		return ModelInfo{}, false
	}
	name := Coalesce(asTrimmedString(m["model_name"]), formatModelTitle(id))
	maxOut := int(asFloat64(m["max_tokens"]))
	if maxOut <= 0 || maxOut > MaxOutputTokens {
		maxOut = MaxOutputTokens
	}
	return ModelInfo{
		ID:            id,
		Name:          name,
		Channel:       ChannelCodeArts,
		ContextWindow: int(asFloat64(m["context_window"])),
		MaxOutput:     maxOut,
		Reasoning:     m["thinking_type"] != nil || inferModelReasoning(id),
		Multimodal:    inferModelMultimodal(m),
	}, true
}

func decodeAgentEntry(m map[string]any) (agentCatalogEntry, bool) {
	params, _ := m["model_parameters"].(map[string]any)
	id := Coalesce(asTrimmedString(params["model_id"]), asTrimmedString(m["model_id"]))
	if id == "" {
		return agentCatalogEntry{}, false
	}
	rate, disp := extractRatio(m["credit"])
	if rate == 0 && params != nil {
		rate, disp = extractRatio(params["credit"])
	}
	maxOut := int(asFloat64(params["max_tokens"]))
	if maxOut > MaxOutputTokens {
		maxOut = MaxOutputTokens
	}
	mType := asTrimmedString(m["model_type"])
	customFlag, _ := m["is_custom_model"].(bool)
	hidden := false
	if v, ok := m["display_enabled"].(bool); ok && !v {
		hidden = true
	}
	if v, ok := params["display_enabled"].(bool); ok && !v {
		hidden = true
	}
	return agentCatalogEntry{
		ModelInfo: ModelInfo{
			ID:            id,
			Name:          Coalesce(asTrimmedString(m["display_name"]), asTrimmedString(m["model_name"])),
			Channel:       ChannelCodeArts,
			ContextWindow: int(asFloat64(params["context_window"])),
			MaxOutput:     maxOut,
			Rate:          rate,
			RatioDisplay:  disp,
			Reasoning:     params["thinking_type"] != nil || inferModelReasoning(id),
			Multimodal:    inferModelMultimodal(m) || inferModelMultimodal(params),
		},
		isCustom: mType == "third" || mType == "custom" || customFlag,
		isHidden: hidden,
	}, true
}

func inferModelReasoning(id string) bool {
	lower := strings.ToLower(id)
	return strings.HasPrefix(lower, "glm-") || strings.HasPrefix(lower, "deepseek-") ||
		strings.HasPrefix(lower, "kimi-") || strings.HasPrefix(lower, "openpangu-")
}

func inferModelMultimodal(m map[string]any) bool {
	if m == nil {
		return false
	}
	if v, ok := m["support_image"].(bool); ok && v {
		return true
	}
	if v, ok := m["multimodal"].(bool); ok && v {
		return true
	}
	return false
}

func extractNestedModels(root map[string]any) []map[string]any {
	readFrom := func(m map[string]any) []map[string]any {
		gpts, ok := m["gpts"].(map[string]any)
		if !ok {
			return nil
		}
		arr, ok := gpts["models"].([]any)
		if !ok {
			return nil
		}
		out := make([]map[string]any, 0, len(arr))
		for _, item := range arr {
			if mm, ok := item.(map[string]any); ok {
				out = append(out, mm)
			}
		}
		return out
	}
	if list := readFrom(root); len(list) > 0 {
		return list
	}
	if data, ok := root["data"].(map[string]any); ok {
		return readFrom(data)
	}
	return nil
}

func extractRatio(raw any) (float64, string) {
	var tier map[string]any
	switch x := raw.(type) {
	case []any:
		if len(x) > 0 {
			tier, _ = x[0].(map[string]any)
		}
	case map[string]any:
		tier = x
	}
	if tier == nil {
		return 0, ""
	}
	disp := Coalesce(asTrimmedString(tier["ratio_display"]), asTrimmedString(tier["ratioDisplay"]))
	if disp == "" {
		return 0, ""
	}
	clean := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSpace(disp), "x"), "X")
	n, err := strconv.ParseFloat(clean, 64)
	if err != nil || n <= 0 || math.IsNaN(n) || math.IsInf(n, 0) {
		return 0, disp
	}
	if !strings.HasSuffix(strings.ToLower(disp), "x") {
		disp = fmt.Sprintf("%.2fx", n)
	}
	return n, disp
}

func stripDateSuffix(id string) string {
	if len(id) > 5 && id[len(id)-5] == '-' {
		tail := id[len(id)-4:]
		if tail[0] >= '0' && tail[0] <= '9' && tail[1] >= '0' && tail[1] <= '9' &&
			tail[2] >= '0' && tail[2] <= '9' && tail[3] >= '0' && tail[3] <= '9' {
			return id[:len(id)-5]
		}
	}
	return id
}

func formatModelTitle(id string) string {
	parts := strings.FieldsFunc(id, func(r rune) bool { return r == '-' || r == '_' })
	for i, p := range parts {
		if len(p) > 0 {
			parts[i] = strings.ToUpper(p[:1]) + p[1:]
		}
	}
	return strings.Join(parts, " ")
}

// QueryUsage 实时查询 CodeArts 账号积分或 Token 套餐剩余额度。
func (c *CodeArtsClient) QueryUsage(ctx context.Context) (*AccountUsage, error) {
	hdrs := map[string]string{"Agent-Type": "PromptCenter", "X-Language": "zh-cn"}
	st, text, err := c.sendSigned(ctx, c.Cred, http.MethodGet, SnapHost+"/snap-manager/v1/statistics/plugin", nil, hdrs)
	if err != nil {
		return nil, err
	}
	if st == http.StatusUnauthorized || st == http.StatusForbidden {
		info := parseUpstreamPayload(st, text)
		if info.isWAFBlocked() {
			return nil, &UpstreamError{HTTPStatus: http.StatusServiceUnavailable, Kind: ErrorKindTransient, Code: info.code(), Message: info.summary()}
		}
		return nil, &UpstreamError{HTTPStatus: st, Kind: ErrorKindSessionDead, Code: info.code(), Message: info.summary(), SignInDead: true}
	}
	if st < 200 || st >= 300 {
		return nil, errors.New(parseUpstreamPayload(st, text).summary())
	}

	var root map[string]any
	if err := json.Unmarshal([]byte(text), &root); err != nil {
		return nil, fmt.Errorf("额度接口返回非法 JSON: %w", err)
	}
	data := root
	if codeNum, ok := root["code"].(float64); ok {
		if int(codeNum) != 0 {
			return nil, errors.New(Coalesce(asTrimmedString(root["message"]), asTrimmedString(root["msg"]), fmt.Sprintf("业务错误码 %.0f", codeNum)))
		}
		if d, ok := root["data"].(map[string]any); ok {
			data = d
		}
	}

	pkg, _ := data["package"].(map[string]any)
	plan := Coalesce(asTrimmedString(pkg["package_name_cn"]), asTrimmedString(pkg["package_name_en"]), asTrimmedString(pkg["spec_code"]))
	isTokenPkg, _ := pkg["is_token_package"].(bool)
	metrics, _ := data["metrics"].([]any)

	creditLabels := map[string]string{
		"usageTotalPackageCredit":    "总积分",
		"usageBasicPackageCredit":    "基础积分包",
		"usageOnDemandPackageCredit": "按需积分包",
		"usageBonusPackageCredit":    "赠送积分包",
	}

	usage := &AccountUsage{Plan: plan, Unit: "credits"}
	hasTotal := false
	for _, item := range metrics {
		rec, ok := item.(map[string]any)
		if !ok {
			continue
		}
		mName := asTrimmedString(rec["name"])
		if label, matched := creditLabels[mName]; matched {
			limit := asFloat64(rec["package_credit_amount"])
			remain := asFloat64(rec["package_credit_remain"])
			if limit <= 0 && remain <= 0 {
				continue
			}
			used := math.Max(0, limit-remain)
			pct := 0.0
			if limit > 0 {
				pct = math.Min(100, math.Max(0, used/limit*100))
			}
			usage.Buckets = append(usage.Buckets, UsageBucket{
				Name:        label,
				Total:       limit,
				Remain:      remain,
				UsedPercent: math.Round(pct*10) / 10,
				Unit:        "credits",
			})
			if mName == "usageTotalPackageCredit" {
				usage.TotalCredit = limit
				usage.RemainCredit = remain
				usage.UsedPercent = math.Round(pct*10) / 10
				hasTotal = true
			}
		}
	}

	if !hasTotal && isTokenPkg {
		usage.Unit = "tokens"
		for _, item := range metrics {
			rec, ok := item.(map[string]any)
			if !ok {
				continue
			}
			limit := asFloat64(rec["package_token_amount"])
			if limit <= 0 {
				continue
			}
			used := math.Max(0, asFloat64(rec["usage_token_num"]))
			remain := math.Max(0, limit-used)
			pct := math.Min(100, math.Max(0, used/limit*100))
			usage.Buckets = append(usage.Buckets, UsageBucket{
				Name:        "Tokens",
				Total:       limit,
				Remain:      remain,
				UsedPercent: math.Round(pct*10) / 10,
				Unit:        "tokens",
			})
			if !hasTotal {
				usage.TotalCredit = limit
				usage.RemainCredit = remain
				usage.UsedPercent = math.Round(pct*10) / 10
				hasTotal = true
			}
		}
	}

	if bst, btext, berr := c.sendSigned(ctx, c.Cred, http.MethodGet, OpenGWHost+"/api/v1/user/tokens/balance", nil, nil); berr == nil && bst >= 200 && bst < 300 {
		var broot map[string]any
		if json.Unmarshal([]byte(btext), &broot) == nil {
			rec, _ := broot["result"].(map[string]any)
			if rec == nil {
				rec, _ = broot["data"].(map[string]any)
			}
			if rec == nil {
				rec = broot
			}
			if limit := asFloat64(rec["daily_token_limit"]); limit > 0 {
				used := math.Min(limit, math.Max(0, asFloat64(rec["daily_tokens_used"])))
				pct := math.Min(100, math.Max(0, used/limit*100))
				usage.Buckets = append(usage.Buckets, UsageBucket{
					Name:        "每日免费额度",
					Total:       limit,
					Remain:      limit - used,
					UsedPercent: math.Round(pct*10) / 10,
					Unit:        "tokens",
				})
			}
		}
	}
	return usage, nil
}

func (c *CodeArtsClient) callOpsAPI(ctx context.Context, method, rawURL string, payload any) (any, int, string, error) {
	var body []byte
	if payload != nil {
		body, _ = json.Marshal(payload)
	}
	hdrs := map[string]string{"Agent-Type": "PromptCenter", "X-Language": "zh-cn"}
	st, text, err := c.sendSigned(ctx, c.Cred, method, rawURL, body, hdrs)
	if err != nil {
		return nil, 0, "", err
	}
	info := parseUpstreamPayload(st, text)
	if st < 200 || st >= 300 {
		return nil, st, info.code(), errors.New(info.summary())
	}
	var root map[string]any
	if json.Unmarshal([]byte(text), &root) != nil {
		return nil, st, "", errors.New("签到接口返回非 JSON 响应")
	}
	if codeNum, ok := root["code"].(float64); ok && int(codeNum) != 0 {
		return nil, st, fmt.Sprintf("%.0f", codeNum), errors.New(Coalesce(asTrimmedString(root["message"]), asTrimmedString(root["msg"]), fmt.Sprintf("错误码 %.0f", codeNum)))
	}
	if data, exists := root["data"]; exists {
		return data, st, "", nil
	}
	return root, st, "", nil
}

func (c *CodeArtsClient) listDailyActivities(ctx context.Context) ([]map[string]any, int, string, error) {
	data, st, code, err := c.callOpsAPI(ctx, http.MethodGet, SnapHost+"/v1/ops/delivery?channel=IDE", nil)
	if err != nil {
		return nil, st, code, err
	}
	dm, _ := data.(map[string]any)
	rawItems, _ := dm["items"].([]any)
	var list []map[string]any
	for _, it := range rawItems {
		m, ok := it.(map[string]any)
		if !ok {
			continue
		}
		if asTrimmedString(m["type"]) == OpsDailyActivityType && rxDailyActivity.MatchString(asTrimmedString(m["title"])) {
			list = append(list, m)
		}
	}
	return list, st, code, nil
}

func isActivityAlreadyDone(item map[string]any) bool {
	if item == nil {
		return false
	}
	claimable, _ := item["claimable"].(bool)
	st := asTrimmedString(item["status"])
	return !claimable && (st == "CLAIMED" || st == "CONFIRMED" || st == "CONSUMED")
}

// Checkin 执行 CodeArts 每日签到（/v1/ops/delivery -> /claim -> /confirm）。
func (c *CodeArtsClient) Checkin(ctx context.Context) CheckinOutcome {
	items, st, errCode, err := c.listDailyActivities(ctx)
	if err != nil {
		authExp := st == http.StatusUnauthorized || (st == http.StatusForbidden && errCode != GatewayRefusedError)
		return CheckinOutcome{Status: "failed", ErrorCode: errCode, AuthExpired: authExp, Message: "读取每日签到活动失败: " + err.Error()}
	}
	if len(items) == 0 {
		return CheckinOutcome{Status: "inactive", Message: "当前暂无可参与的每日签到活动"}
	}

	var claimedCnt, doneCnt int
	var totalCredit float64
	var failReason, failCode string
	var failAuth bool
	var ineligReason string

	findByID := func(list []map[string]any, cid any) map[string]any {
		want := asTrimmedString(cid)
		for _, it := range list {
			if want != "" && asTrimmedString(it["campaignId"]) == want {
				return it
			}
		}
		return nil
	}

	for _, item := range items {
		if isActivityAlreadyDone(item) {
			doneCnt++
			continue
		}
		claimable, _ := item["claimable"].(bool)
		if !claimable {
			if ineligReason == "" {
				ineligReason = fmt.Sprintf("活动当前不可领取（状态=%s）", asTrimmedString(item["status"]))
			}
			continue
		}
		cid := item["campaignId"]
		if cid == nil || asTrimmedString(cid) == "" {
			if failReason == "" {
				failReason = "签到活动返回数据异常：缺少活动编号"
			}
			continue
		}
		claimData, cSt, cCode, err := c.callOpsAPI(ctx, http.MethodPost, SnapHost+"/v1/ops/claim", map[string]any{
			"campaignId": cid,
			"channel":    OpsIDEChannel,
		})
		if err != nil {
			if again, _, _, aErr := c.listDailyActivities(ctx); aErr == nil {
				if isActivityAlreadyDone(findByID(again, cid)) {
					doneCnt++
					continue
				}
			}
			if strings.Contains(err.Error(), "未参与") || strings.Contains(err.Error(), "无资格") || strings.Contains(err.Error(), "未报名") {
				if ineligReason == "" {
					ineligReason = err.Error()
				}
			} else if failReason == "" {
				failReason = "提交签到领取失败: " + err.Error()
				failCode = cCode
				failAuth = cSt == http.StatusUnauthorized || (cSt == http.StatusForbidden && cCode != GatewayRefusedError)
			}
			continue
		}
		benefit, _ := claimData.(map[string]any)
		if benefit != nil && benefit["id"] != nil {
			if _, cfSt, cfCode, cErr := c.callOpsAPI(ctx, http.MethodPost, SnapHost+"/v1/ops/confirm", map[string]any{"campaignId": cid}); cErr != nil {
				if again, _, _, aErr := c.listDailyActivities(ctx); aErr == nil {
					if seen := findByID(again, cid); isActivityAlreadyDone(seen) && asTrimmedString(seen["status"]) != "CLAIMED" {
						doneCnt++
						continue
					}
				}
				if failReason == "" {
					failReason = "确认签到奖励失败: " + cErr.Error()
					failCode = cfCode
					failAuth = cfSt == http.StatusUnauthorized || (cfSt == http.StatusForbidden && cfCode != GatewayRefusedError)
				}
				continue
			}
		}
		got := asFloat64(benefit["benefitAmount"])
		if got == 0 {
			got = asFloat64(item["benefitAmount"])
		}
		totalCredit += got
		claimedCnt++
	}

	if failReason != "" {
		return CheckinOutcome{Status: "failed", ErrorCode: failCode, AuthExpired: failAuth, Message: failReason}
	}
	if claimedCnt > 0 {
		msg := "每日签到领取成功"
		if totalCredit > 0 {
			msg = fmt.Sprintf("已领取 +%.0f 积分", totalCredit)
		}
		return CheckinOutcome{Status: "claimed", Credit: totalCredit, Message: msg}
	}
	if doneCnt > 0 {
		return CheckinOutcome{Status: "done", Message: "今日已完成签到"}
	}
	if ineligReason != "" {
		return CheckinOutcome{Status: "ineligible", Message: ineligReason}
	}
	return CheckinOutcome{Status: "inactive", Message: "当前暂无可领取奖励"}
}
