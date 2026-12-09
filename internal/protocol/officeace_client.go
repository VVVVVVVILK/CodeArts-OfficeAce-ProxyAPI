package protocol

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"time"
)

// OfficeAceClient 封装 OfficeAce（华为云 MaaS）对话、模型同步、订阅额度查询与每日签到。
type OfficeAceClient struct {
	HTTP         *http.Client
	Cred         OAuthCredential
	Logger       LogSink
	AccountLabel string
}

// NewOfficeAceClient 构造面向单个 OfficeAce 账号的协议客户端。
func NewOfficeAceClient(httpClient *http.Client, cred OAuthCredential, opts ...ChatOptions) *OfficeAceClient {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	opt := resolveChatOptions(opts...)
	return &OfficeAceClient{
		HTTP:         httpClient,
		Cred:         cred,
		Logger:       opt.Logger,
		AccountLabel: Coalesce(opt.AccountLabel, RedactSecret(cred.AccessKeyID)),
	}
}

func formatBasicAuth(cred OAuthCredential) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(cred.ModelAppKey+":"+cred.ModelAppSecret))
}

func (c *OfficeAceClient) doV11(ctx context.Context, method, rawURL string, body []byte) (int, string, error) {
	hdrs, err := NewHuaweiSigner(c.Cred).SignV11(method, rawURL, body, "")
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
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return resp.StatusCode, string(raw), err
}

// Chat 发起 OfficeAce MaaS 对话请求，支持 stream_options 自动注入与 Basic 凭据带内续期。
func (c *OfficeAceClient) Chat(
	ctx context.Context,
	model string,
	rawBody []byte,
	stream bool,
	renewFn func(context.Context) (OAuthCredential, error),
	opts ...ChatOptions,
) (*http.Response, error) {
	opt := resolveChatOptions(opts...)
	logger := opt.Logger
	if logger == nil {
		logger = c.Logger
	}
	label := Coalesce(opt.AccountLabel, c.AccountLabel, RedactSecret(c.Cred.AccessKeyID))

	active := c.Cred
	if active.ModelAppKey == "" && renewFn != nil {
		emitWarn(logger, "OfficeAce", "账号 [%s] 缺少 MaaS Basic 凭据，尝试续期拉取…", label)
		if healed, err := renewFn(ctx); err == nil && healed.ModelAppKey != "" {
			active = healed
		}
	}
	if active.ModelAppKey == "" {
		emitError(logger, "OfficeAce", "账号 [%s] 未接入华为云 MaaS（缺少 model_app_key）", label)
		return nil, &UpstreamError{
			HTTPStatus: http.StatusBadRequest,
			Kind:       ErrorKindSessionDead,
			Code:       "MaaSNotLinked",
			Message:    "该 OfficeAce 账号尚未开通华为云 MaaS 接入（缺少 model_app_key）",
		}
	}

	var payload map[string]any
	if err := json.Unmarshal(rawBody, &payload); err != nil {
		return nil, &UpstreamError{HTTPStatus: http.StatusBadRequest, Kind: ErrorKindClient, Message: "对话请求 JSON 解析失败: " + err.Error()}
	}
	normalizeMessageRoles(payload)
	resolvedModel := ""
	if model != "" {
		resolvedModel = TrimChannelPrefix(model, ChannelOfficeAce)
		payload["model"] = resolvedModel
	} else if m, ok := payload["model"].(string); ok {
		resolvedModel = TrimChannelPrefix(m, ChannelOfficeAce)
		payload["model"] = resolvedModel
	}
	payload["stream"] = stream
	autoStreamOpts := false
	if stream {
		if _, has := payload["stream_options"]; !has {
			payload["stream_options"] = map[string]any{"include_usage": true}
			autoStreamOpts = true
		}
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	postChat := func(cred OAuthCredential, body []byte) (*http.Response, error) {
		target := cred.EffectiveMaaSBaseURL() + OAChatPath
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", formatBasicAuth(cred))
		emitDebug(logger, "OfficeAce", "发送对话 [%s] POST %s (model=%s, stream=%v, appKey=%s)",
			label, target, resolvedModel, stream, RedactSecret(cred.ModelAppKey))
		t0 := time.Now()
		resp, err := c.HTTP.Do(req)
		if err == nil {
			emitDebug(logger, "OfficeAce", "收到响应 [%s] HTTP %d (model=%s, cost=%dms)",
				label, resp.StatusCode, resolvedModel, time.Since(t0).Milliseconds())
		}
		return resp, err
	}

	resp, err := postChat(active, encoded)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		emitError(logger, "OfficeAce", "账号 [%s] MaaS 网络异常: %v", label, err)
		return nil, &UpstreamError{HTTPStatus: http.StatusBadGateway, Kind: ErrorKindTransient, Message: "OfficeAce 网络连接异常: " + err.Error()}
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return resp, nil
	}

	rawErr, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	_ = resp.Body.Close()
	info := parseUpstreamPayload(resp.StatusCode, string(rawErr))

	if info.status == http.StatusBadRequest && autoStreamOpts && strings.Contains(strings.ToLower(info.raw), "stream_options") {
		emitDebug(logger, "OfficeAce", "账号 [%s] 模型 %s 不接受 stream_options，移除后重发", label, resolvedModel)
		delete(payload, "stream_options")
		if stripped, mErr := json.Marshal(payload); mErr == nil {
			encoded = stripped
			if retryResp, err2 := postChat(active, encoded); err2 == nil {
				if retryResp.StatusCode >= 200 && retryResp.StatusCode < 300 {
					return retryResp, nil
				}
				raw2, _ := io.ReadAll(io.LimitReader(retryResp.Body, 512*1024))
				_ = retryResp.Body.Close()
				info = parseUpstreamPayload(retryResp.StatusCode, string(raw2))
			}
		}
	}

	// Basic 凭据被拒时尝试带内续期（严格区分 STS 瞬态失败 vs 真正失效）
	var transientRenewErr error
	if renewFn != nil && info.isBasicDenied() {
		emitWarn(logger, "OfficeAce", "账号 [%s] MaaS Basic 认证被拒 (%s)，执行带内续期重试…", label, info.summary())
		prevFP := active.ModelAppKey + ":" + active.ModelAppSecret + ":" + active.MaaSBaseURL
		nextCred, rErr := renewFn(ctx)
		if rErr != nil {
			var uerr *UpstreamError
			if errors.As(rErr, &uerr) && uerr.SignInDead {
				emitError(logger, "OfficeAce", "账号 [%s] 带内 STS 续期被拒，登录已失效 (code=%s)", label, uerr.Code)
				return nil, uerr
			}
			transientRenewErr = rErr
			emitWarn(logger, "OfficeAce", "账号 [%s] 带内 STS 续期遇到瞬态异常: %v", label, rErr)
		} else if nextCred.ModelAppKey != "" {
			nextFP := nextCred.ModelAppKey + ":" + nextCred.ModelAppSecret + ":" + nextCred.MaaSBaseURL
			if nextFP != prevFP {
				retryResp, err2 := postChat(nextCred, encoded)
				if err2 == nil && retryResp.StatusCode >= 200 && retryResp.StatusCode < 300 {
					return retryResp, nil
				}
				if err2 != nil {
					if ctx.Err() != nil {
						return nil, ctx.Err()
					}
					return nil, &UpstreamError{HTTPStatus: http.StatusBadGateway, Kind: ErrorKindTransient, Message: "OfficeAce 续期后重试网络异常: " + err2.Error()}
				}
				raw2, _ := io.ReadAll(io.LimitReader(retryResp.Body, 512*1024))
				_ = retryResp.Body.Close()
				info = parseUpstreamPayload(retryResp.StatusCode, string(raw2))
			}
		}
	}

	if transientRenewErr != nil {
		return nil, &UpstreamError{
			HTTPStatus: http.StatusServiceUnavailable,
			Kind:       ErrorKindTransient,
			Code:       info.code(),
			Message:    fmt.Sprintf("OfficeAce 凭据带内续期暂时失败: %v", transientRenewErr),
		}
	}
	if info.isWAFBlocked() {
		emitWarn(logger, "OfficeAce", "账号 [%s] 命中 WAF 拦截 (403 %s)", label, info.code())
		return nil, &UpstreamError{
			HTTPStatus: http.StatusServiceUnavailable,
			Kind:       ErrorKindTransient,
			Code:       info.code(),
			Message:    Coalesce(info.msg(), "OfficeAce 上游 WAF 临时拦截，请稍后重试"),
		}
	}

	kind := ErrorKindTransient
	dead := false
	switch {
	case info.isBasicDenied():
		kind = ErrorKindSessionDead
		dead = true
		emitError(logger, "OfficeAce", "账号 [%s] MaaS 凭据认证失效 (%s)", label, info.summary())
	case info.status == http.StatusTooManyRequests:
		kind = ErrorKindSoftRate
		emitWarn(logger, "OfficeAce", "账号 [%s] MaaS 上游限流 (%s)", label, info.summary())
	case info.status >= 400 && info.status < 500:
		kind = ErrorKindClient
	default:
		emitError(logger, "OfficeAce", "账号 [%s] MaaS 上游服务端错误 (%s)", label, info.summary())
	}
	return nil, &UpstreamError{
		HTTPStatus: info.status,
		Kind:       kind,
		Code:       info.code(),
		Message:    fmt.Sprintf("OfficeAce 上游异常: %s", info.summary()),
		SignInDead: dead,
	}
}

const officeAceNoPackageHint = "账号未开通体验或正式套餐（OfficeAce.11020604）：请先打开果办（OfficeAce）客户端登录当前账号，在套餐页免费开通「个人体验版」（¥0），开通后回到本面板点击「刷新余额」与「立即签到」即可使用。"

func clipBodySnippet(raw string, maxLen int) string {
	s := strings.TrimSpace(raw)
	if len(s) > maxLen {
		return s[:maxLen] + "..."
	}
	return s
}

func (c *OfficeAceClient) queryTokenRates(ctx context.Context) (map[string]float64, error) {
	st, text, err := c.doV11(ctx, http.MethodGet, OASubscriptionBase+OATokenRatesPath, nil)
	if err != nil {
		return nil, err
	}
	if st < 200 || st >= 300 {
		emitWarn(c.Logger, "OfficeAce", "账号 [%s] 查询计费倍率表异常 HTTP %d，上游响应: %s", c.AccountLabel, st, clipBodySnippet(text, 500))
		info := parseUpstreamPayload(st, text)
		if info.isPackageMissing() {
			return nil, errors.New(officeAceNoPackageHint)
		}
		return nil, errors.New(info.summary())
	}
	var raw any
	if err := json.Unmarshal([]byte(text), &raw); err != nil {
		return nil, err
	}
	var rows []any
	switch v := raw.(type) {
	case []any:
		rows = v
	case map[string]any:
		for _, k := range []string{"models", "data", "rates"} {
			if arr, ok := v[k].([]any); ok {
				rows = arr
				break
			}
		}
	}
	rates := make(map[string]float64, len(rows))
	for _, item := range rows {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		name := Coalesce(asTrimmedString(m["model_name"]), asTrimmedString(m["modelName"]), asTrimmedString(m["model"]), asTrimmedString(m["name"]))
		rate := asFloat64(m["cost_coefficient"])
		if rate == 0 {
			rate = asFloat64(m["costCoefficient"])
		}
		if rate == 0 {
			rate = asFloat64(m["rate"])
		}
		if name != "" && rate > 0 {
			rates[name] = rate
		}
	}
	return rates, nil
}

// SyncModels 实时拉取 OfficeAce 模型目录并与计费倍率表求交集，排除不可用模型（无静态兜底）。
func (c *OfficeAceClient) SyncModels(ctx context.Context) ([]ModelInfo, error) {
	cred := c.Cred
	if cred.ModelAppKey == "" {
		if auth, err := NewTokenClient(c.HTTP).FetchMaaSAuth(ctx, cred); err == nil && auth.AppKey != "" {
			cred.ModelAppKey = auth.AppKey
			cred.ModelAppSecret = auth.AppSecret
			cred.MaaSBaseURL = auth.BaseURL
		}
	}
	if cred.ModelAppKey == "" {
		return nil, errors.New("OfficeAce 账号尚未接入 MaaS（缺少 model_app_key），无法同步模型目录")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, cred.EffectiveMaaSBaseURL()+OAModelsPath, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", formatBasicAuth(cred))
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("读取 OfficeAce 模型目录失败: HTTP %d", resp.StatusCode)
	}

	var parsed any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, err
	}
	var rows []any
	switch v := parsed.(type) {
	case []any:
		rows = v
	case map[string]any:
		if arr, ok := v["data"].([]any); ok {
			rows = arr
		}
	}
	if len(rows) == 0 {
		return nil, errors.New("OfficeAce 上游返回空模型目录")
	}

	rates, err := c.queryTokenRates(ctx)
	if err != nil {
		return nil, fmt.Errorf("读取 OfficeAce 计费倍率表失败: %w", err)
	}
	if len(rates) == 0 {
		return nil, errors.New("OfficeAce 计费倍率表为空")
	}

	models := make([]ModelInfo, 0, len(rows))
	seen := make(map[string]bool)
	for _, item := range rows {
		var id, name string
		switch r := item.(type) {
		case string:
			id = strings.TrimSpace(r)
		case map[string]any:
			id = asTrimmedString(r["id"])
			name = asTrimmedString(r["name"])
		}
		if _, blocked := OfficeAceUnavailableModels[id]; blocked || id == "" || seen[id] {
			continue
		}
		rate, billable := rates[id]
		if !billable {
			continue
		}
		seen[id] = true
		if name == "" {
			name = id
		}
		models = append(models, ModelInfo{
			ID:            id,
			Name:          name,
			Channel:       ChannelOfficeAce,
			ContextWindow: 1000000,
			MaxOutput:     128000,
			Rate:          rate,
			RatioDisplay:  fmt.Sprintf("%.2fx", rate),
			Reasoning:     true,
		})
	}
	if len(models) == 0 {
		return nil, errors.New("OfficeAce 模型列表与倍率表无可用交集")
	}
	return models, nil
}

// QueryUsage 实时查询 OfficeAce 订阅积分余额。
func (c *OfficeAceClient) QueryUsage(ctx context.Context) (*AccountUsage, error) {
	st, text, err := c.doV11(ctx, http.MethodGet, OASubscriptionBase+OASubscriptionPath, nil)
	if err != nil {
		return nil, err
	}
	if st < 200 || st >= 300 {
		emitWarn(c.Logger, "OfficeAce", "账号 [%s] 查询订阅余额异常 HTTP %d，上游响应: %s", c.AccountLabel, st, clipBodySnippet(text, 500))
		info := parseUpstreamPayload(st, text)
		if info.isPackageMissing() {
			return nil, errors.New(officeAceNoPackageHint)
		}
		if st == http.StatusUnauthorized || st == http.StatusForbidden {
			if info.isWAFBlocked() {
				return nil, &UpstreamError{HTTPStatus: http.StatusServiceUnavailable, Kind: ErrorKindTransient, Code: info.code(), Message: info.summary()}
			}
			return nil, &UpstreamError{HTTPStatus: st, Kind: ErrorKindSessionDead, Code: info.code(), Message: info.summary(), SignInDead: true}
		}
		return nil, errors.New("订阅余额查询失败: " + info.summary())
	}

	var root struct {
		SKUs []struct {
			SKUCode string `json:"sku_code"`
			SKUName string `json:"sku_name"`
			Quotas  []struct {
				SKUAttrCode  string `json:"sku_attr_code"`
				SKUValue     any    `json:"sku_value"`
				CurrentValue any    `json:"current_value"`
				ExpiredTime  any    `json:"expired_time"`
			} `json:"quotas"`
		} `json:"skus"`
		BonusSKUs []struct {
			ActivityName string `json:"activity_name"`
			Points       any    `json:"points"`
			CurrentValue any    `json:"current_value"`
			ExpiredTime  any    `json:"expired_time"`
		} `json:"bonus_skus"`
	}
	if err := json.Unmarshal([]byte(text), &root); err != nil {
		snippet := clipBodySnippet(text, 300)
		emitError(c.Logger, "OfficeAce", "账号 [%s] 解析订阅余额 JSON 失败: %v（响应片段: %s）", c.AccountLabel, err, snippet)
		return nil, fmt.Errorf("解析订阅接口响应失败: %w", err)
	}

	now := time.Now()
	usage := &AccountUsage{Unit: "credits"}
	var totalCap, totalUsed float64

	for _, sku := range root.SKUs {
		skuName := strings.TrimSpace(sku.SKUName)
		if usage.Plan == "" && skuName != "" {
			usage.Plan = skuName
		}
		isTrial := strings.HasSuffix(sku.SKUCode, ".trial")
		for _, q := range sku.Quotas {
			skuVal := asFloat64(q.SKUValue)
			if q.SKUAttrCode != "officeace_points" || skuVal <= 0 {
				continue
			}
			expired := false
			resetsAt := ""
			if !isTrial && q.ExpiredTime != nil {
				if t, ok := ParseTimestamp(q.ExpiredTime); ok {
					resetsAt = t.Format(time.RFC3339)
					expired = !t.After(now)
				}
			}
			if expired {
				continue
			}
			used := math.Min(skuVal, math.Max(0, asFloat64(q.CurrentValue)))
			remain := math.Max(0, skuVal-used)
			totalCap += skuVal
			totalUsed += used
			usage.Buckets = append(usage.Buckets, UsageBucket{
				Name:        Coalesce(skuName, "订阅套餐"),
				Total:       roundTwo(skuVal),
				Remain:      roundTwo(remain),
				UsedPercent: math.Round(used/skuVal*1000) / 10,
				Unit:        "credits",
				ResetsAt:    resetsAt,
			})
		}
	}

	for _, bonus := range root.BonusSKUs {
		pts := asFloat64(bonus.Points)
		if pts <= 0 {
			continue
		}
		expired := false
		resetsAt := ""
		if bonus.ExpiredTime != nil {
			if t, ok := ParseTimestamp(bonus.ExpiredTime); ok {
				resetsAt = t.Format(time.RFC3339)
				expired = !t.After(now)
			}
		}
		if expired {
			continue
		}
		used := math.Min(pts, math.Max(0, asFloat64(bonus.CurrentValue)))
		remain := math.Max(0, pts-used)
		totalCap += pts
		totalUsed += used
		usage.Buckets = append(usage.Buckets, UsageBucket{
			Name:        Coalesce(bonus.ActivityName, "活动赠送"),
			Total:       roundTwo(pts),
			Remain:      roundTwo(remain),
			UsedPercent: math.Round(used/pts*1000) / 10,
			Unit:        "credits",
			ResetsAt:    resetsAt,
		})
	}

	usage.TotalCredit = roundTwo(totalCap)
	usage.RemainCredit = roundTwo(math.Max(0, totalCap-totalUsed))
	if totalCap > 0 {
		usage.UsedPercent = math.Round(totalUsed/totalCap*1000) / 10
	}
	if usage.Plan == "" {
		usage.Plan = "OfficeAce"
	}
	return usage, nil
}

// Checkin 执行 OfficeAce 每日奖励领取。
func (c *OfficeAceClient) Checkin(ctx context.Context) CheckinOutcome {
	if c.Cred.AccessKeyID == "" || c.Cred.SecurityToken == "" {
		return CheckinOutcome{Status: "failed", Message: "账号缺少临时访问凭据，无法发起签到"}
	}
	st, text, err := c.doV11(ctx, http.MethodPost, OASubscriptionBase+OABonusClaimPath, nil)
	if err != nil {
		return CheckinOutcome{Status: "failed", Message: "签到请求网络异常: " + err.Error()}
	}
	info := parseUpstreamPayload(st, text)
	if st < 200 || st >= 300 {
		emitWarn(c.Logger, "OfficeAce", "账号 [%s] 每日签到异常 HTTP %d，上游响应: %s", c.AccountLabel, st, clipBodySnippet(text, 500))
		if info.isPackageMissing() {
			return CheckinOutcome{
				Status:    "ineligible",
				ErrorCode: OfficeAceNoPkgCode,
				Message:   officeAceNoPackageHint,
			}
		}
		authExp := st == http.StatusUnauthorized || (st == http.StatusForbidden && !info.isWAFBlocked())
		return CheckinOutcome{Status: "failed", ErrorCode: info.code(), AuthExpired: authExp, Message: info.summary()}
	}
	if strings.TrimSpace(text) == "" {
		return CheckinOutcome{Status: "claimed", Message: "每日签到领取成功"}
	}
	var reply struct {
		BonusSKUs []struct {
			ActivityName string `json:"activity_name"`
			Points       any    `json:"points"`
		} `json:"bonus_skus"`
	}
	if json.Unmarshal([]byte(text), &reply) != nil {
		return CheckinOutcome{Status: "done", Message: "今日已完成签到"}
	}
	if len(reply.BonusSKUs) == 0 {
		return CheckinOutcome{Status: "done", Message: "今日暂无新增奖励可领"}
	}
	var sum float64
	parts := make([]string, 0, len(reply.BonusSKUs))
	for _, s := range reply.BonusSKUs {
		pts := asFloat64(s.Points)
		sum += pts
		parts = append(parts, fmt.Sprintf("%s +%.0f", Coalesce(s.ActivityName, "活动奖励"), pts))
	}
	return CheckinOutcome{
		Status:  "claimed",
		Credit:  sum,
		Message: strings.Join(parts, "；"),
	}
}
