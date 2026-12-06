package protocol

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Channel 标识上游服务渠道类型。
type Channel string

const (
	ChannelCodeArts  Channel = "codearts"
	ChannelOfficeAce Channel = "officeace"
)

// ParseChannel 将输入文本规整为受支持的渠道常量。
func ParseChannel(raw string) Channel {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "officeace", "oa", "agentarts", "maas":
		return ChannelOfficeAce
	default:
		return ChannelCodeArts
	}
}

// DisplayName 返回渠道展示名称。
func (c Channel) DisplayName() string {
	if c == ChannelOfficeAce {
		return "OfficeAce"
	}
	return "CodeArts"
}

// 华为云国内站上游协议常量（域名、接口路径、固定头及错误码）。
const (
	SnapHost             = "https://snap-access.cn-north-4.myhuaweicloud.com"
	OpenGWHost           = "https://opengw.developer.huaweicloud.com"
	PortalHost           = "https://codearts.huaweicloud.com/portal"
	PortalLocale         = "zh-cn"
	IAMHost              = "https://iam.cn-north-4.myhuaweicloud.com"
	STSTokenEndpoint     = "https://sts.cn-north-4.myhuaweicloud.com/v1/oauth2/tokens"

	CodeArtsClientID     = "codearts-agent"
	OfficeAceClientID    = "pdp5_for_agentarts"
	OAuthCallbackPath    = "/oauth/callback"
	OAuthPluginName      = "snap_AIIDE"
	OAuthPluginVersion   = "5.2.0"
	OAuthPortalTheme     = "2"
	MinLoopbackPort      = 10000
	DefaultMainAgentID   = "a8bcb36232554267a5142361cc25a393"
	MaxOutputTokens      = 65536
	MaxSignedPayloadSize = 12 * 1024 * 1024
	MaxInferHubBodySize  = 10 * 1000 * 1000
	SSEHeadInspectBytes  = 16 * 1024
	AccountMaxInflight   = 3
	ChatUserAgent        = "ai-sdk/provider-utils/4.0.21 runtime/bun/1.4.4"
	SessionHeader        = "x-ot-session-id"
	SessionLimitError    = "TM.00001041"
	GatewayRefusedError  = "TM.00000001"
	BenefitClaimOKCode   = "0000"
	OfficeAceNoPkgCode   = "OfficeAce.11020604"
	OpsIDEChannel        = "IDE"
	OpsDailyActivityType = "USER_LOGIN"
	MaxToolNameLen       = 64
	ToolNamePrefixKeep   = 48
	DefaultQueueBudget   = 300 * time.Second

	OAClawBase         = "https://agentarts.cn-southwest-2.myhuaweicloud.com"
	OAPermissionPath   = "/v1/claw/client-permission-validate"
	OASubscriptionBase = "https://officeace.cn-southwest-2.huaweicloud-agentarts.com"
	OASubscriptionPath = "/v1/subscription"
	OATokenRatesPath   = "/v1/model-token-rates"
	OABonusClaimPath   = "/v1/subscription/bonus/claim"
	OAMaaSMarketBase   = "https://api.modelarts-maas.com"
	OAModelsPath       = "/v2/models"
	OAChatPath         = "/v2/chat/completions"
	OARegion           = "cn-southwest-2"
	OAService          = "apic"
)

// OfficeAceUnavailableModels 列出 OfficeAce 上游已知不可调用的模型 ID。
var OfficeAceUnavailableModels = map[string]struct{}{
	"deepseek-v4.1-flash-1017": {},
	"deepseek-v4.1-flash-bnt":  {},
	"deepseek-v4-pro":          {},
}

// ModelInfo 描述实时同步到的单个上游模型元数据。
type ModelInfo struct {
	ID            string  `json:"id"`
	Name          string  `json:"name"`
	Channel       Channel `json:"channel"`
	ContextWindow int     `json:"context_window,omitempty"`
	MaxOutput     int     `json:"max_output,omitempty"`
	Rate          float64 `json:"rate,omitempty"`
	RatioDisplay  string  `json:"ratio_display,omitempty"`
	Free          bool    `json:"free,omitempty"`
	Reasoning     bool    `json:"reasoning,omitempty"`
	Multimodal    bool    `json:"multimodal,omitempty"`
}

// AccountUsage 表示账号实时查询的积分或 Token 余额。
type AccountUsage struct {
	Plan         string        `json:"plan,omitempty"`
	TotalCredit  float64       `json:"total_credit"`
	RemainCredit float64       `json:"remain_credit"`
	UsedPercent  float64       `json:"used_percent"`
	Unit         string        `json:"unit"`
	Buckets      []UsageBucket `json:"buckets,omitempty"`
}

// UsageBucket 描述单个额度子项。
type UsageBucket struct {
	Name        string  `json:"name"`
	Total       float64 `json:"total"`
	Remain      float64 `json:"remain"`
	UsedPercent float64 `json:"used_percent"`
	Unit        string  `json:"unit"`
	ResetsAt    string  `json:"resets_at,omitempty"`
}

// CheckinOutcome 表示单次每日签到执行结果。
type CheckinOutcome struct {
	Status      string  `json:"status"` // claimed | done | inactive | ineligible | failed
	Credit      float64 `json:"credit,omitempty"`
	Message     string  `json:"message"`
	ErrorCode   string  `json:"error_code,omitempty"`
	AuthExpired bool    `json:"-"`
}

// LogSink 是协议客户端可选的结构化日志输出接口。
type LogSink interface {
	Debug(module, format string, args ...any)
	Info(module, format string, args ...any)
	Warn(module, format string, args ...any)
	Error(module, format string, args ...any)
}

// ChatOptions 控制对话调用时的切号策略、队列预算及日志上下文。
type ChatOptions struct {
	HasFallback   bool
	QueueBudget   time.Duration
	SessionDelays []time.Duration
	Logger        LogSink
	AccountLabel  string
}

func resolveChatOptions(opts ...ChatOptions) ChatOptions {
	var cfg ChatOptions
	for _, o := range opts {
		if o.HasFallback {
			cfg.HasFallback = true
		}
		if o.QueueBudget > 0 {
			cfg.QueueBudget = o.QueueBudget
		}
		if len(o.SessionDelays) > 0 {
			cfg.SessionDelays = o.SessionDelays
		}
		if o.Logger != nil {
			cfg.Logger = o.Logger
		}
		if s := strings.TrimSpace(o.AccountLabel); s != "" {
			cfg.AccountLabel = s
		}
	}
	if cfg.QueueBudget <= 0 {
		cfg.QueueBudget = DefaultQueueBudget
	}
	if len(cfg.SessionDelays) == 0 {
		cfg.SessionDelays = []time.Duration{
			2 * time.Second,
			4 * time.Second,
			6 * time.Second,
			8 * time.Second,
			10 * time.Second,
		}
	}
	return cfg
}

// BeijingLocation 是固定东八区时区（不依赖宿主机 tzdata）。
var BeijingLocation = time.FixedZone("CST", 8*3600)

// FormatBeijingDate 返回指定时刻对应的北京时间日期（YYYY-MM-DD）。
func FormatBeijingDate(t time.Time) string {
	return t.In(BeijingLocation).Format("2006-01-02")
}

// Coalesce 返回首个非空白字符串。
func Coalesce(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

// TrimChannelPrefix 剥离模型名前的 `codearts/` 或 `officeace/` 渠道前缀。
func TrimChannelPrefix(model string, ch Channel) string {
	s := strings.TrimSpace(model)
	prefix := string(ch) + "/"
	if len(s) > len(prefix) && strings.EqualFold(s[:len(prefix)], prefix) {
		return s[len(prefix):]
	}
	return s
}

// GenHexToken 生成 n 字节随机十六进制字符串。
func GenHexToken(n int) string {
	buf := make([]byte, n)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}

// RedactSecret 脱敏密钥/令牌，仅保留安全前后缀。
func RedactSecret(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "<empty>"
	}
	if len(s) <= 8 {
		return "***"
	}
	return s[:4] + "***" + s[len(s)-2:]
}

var phoneNonDigitRe = regexp.MustCompile(`\D`)

// RedactPhone 将手机号规范并脱敏为 `138****8000` 形式。
func RedactPhone(raw string) string {
	digits := phoneNonDigitRe.ReplaceAllString(strings.TrimSpace(raw), "")
	if len(digits) > 11 && strings.HasPrefix(digits, "0086") {
		digits = digits[4:]
	} else if len(digits) > 11 && strings.HasPrefix(digits, "86") {
		digits = digits[2:]
	}
	if len(digits) < 11 {
		return ""
	}
	return digits[:3] + "****" + digits[len(digits)-4:]
}

// ParseTimestamp 解析上游返回的多种时间形态（秒/毫秒时间戳、RFC3339、北京时间文本）。
func ParseTimestamp(v any) (time.Time, bool) {
	switch x := v.(type) {
	case float64:
		if x <= 0 || math.IsNaN(x) || math.IsInf(x, 0) {
			return time.Time{}, false
		}
		if x < 1e11 {
			return time.Unix(int64(x), 0), true
		}
		return time.UnixMilli(int64(x)), true
	case int64:
		if x <= 0 {
			return time.Time{}, false
		}
		if x < 1e11 {
			return time.Unix(x, 0), true
		}
		return time.UnixMilli(x), true
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return time.Time{}, false
		}
		if n, err := strconv.ParseInt(s, 10, 64); err == nil && n > 0 {
			return ParseTimestamp(n)
		}
		utcLayouts := []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05.000Z"}
		for _, layout := range utcLayouts {
			if t, err := time.Parse(layout, s); err == nil {
				return t, true
			}
		}
		bjLayouts := []string{"2006-01-02 15:04:05", "2006-01-02T15:04:05", "2006-01-02 15:04", "2006-01-02"}
		for _, layout := range bjLayouts {
			if t, err := time.ParseInLocation(layout, s, BeijingLocation); err == nil {
				return t, true
			}
		}
	}
	return time.Time{}, false
}

func asTrimmedString(v any) string {
	if v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case float64:
		return strconv.FormatFloat(x, 'f', 0, 64)
	default:
		return strings.TrimSpace(fmt.Sprint(x))
	}
}

func asFloat64(v any) float64 {
	switch x := v.(type) {
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return 0
		}
		return x
	case int:
		return float64(x)
	case int64:
		return float64(x)
	case string:
		n, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
		if err != nil || math.IsNaN(n) || math.IsInf(n, 0) {
			return 0
		}
		return n
	default:
		return 0
	}
}

func roundTwo(v float64) float64 {
	return math.Round(v*100) / 100
}

func emitDebug(l LogSink, mod, format string, args ...any) {
	if l != nil {
		l.Debug(mod, format, args...)
	}
}

func emitInfo(l LogSink, mod, format string, args ...any) {
	if l != nil {
		l.Info(mod, format, args...)
	}
}

func emitWarn(l LogSink, mod, format string, args ...any) {
	if l != nil {
		l.Warn(mod, format, args...)
	}
}

func emitError(l LogSink, mod, format string, args ...any) {
	if l != nil {
		l.Error(mod, format, args...)
	}
}
