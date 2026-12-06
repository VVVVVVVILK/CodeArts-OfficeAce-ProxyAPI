package protocol

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// ErrorKind 表示上游错误的归类，决定网关如何切号与重试。
type ErrorKind string

const (
	ErrorKindTransient     ErrorKind = "transient"      // 网络超时、5xx、WAF 拦截、排队超时
	ErrorKindSoftRate      ErrorKind = "soft_rate"      // 限流或单账号 3 并发上限
	ErrorKindHardCredit    ErrorKind = "hard_credit"    // 积分或额度耗尽
	ErrorKindSessionDead   ErrorKind = "session_dead"   // 凭据或 refresh_token 彻底失效
	ErrorKindClient        ErrorKind = "client"         // 4xx 客户端请求参数/体积/多模态错误
	ErrorKindContentFilter ErrorKind = "content_filter" // 内容审核拒答（不惩罚账号）
)

// UpstreamError 封装结构化的上游调用异常。
type UpstreamError struct {
	HTTPStatus int
	Kind       ErrorKind
	Code       string
	Message    string
	RetryAfter time.Duration
	SignInDead bool
}

func (e *UpstreamError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("[%s] %s (%s)", e.Kind, e.Message, e.Code)
	}
	return fmt.Sprintf("[%s] %s", e.Kind, e.Message)
}

// ShouldFailover 指示网关是否应对该错误切换至下一个候选账号重试。
func (e *UpstreamError) ShouldFailover() bool {
	switch e.Kind {
	case ErrorKindTransient, ErrorKindSoftRate, ErrorKindHardCredit, ErrorKindSessionDead:
		return true
	default:
		return false
	}
}

// upstreamPayload 聚合对上游响应体（HTTP 错误或 200 SSE 嵌套 JSON）的解析与判定方法。
type upstreamPayload struct {
	status int
	raw    string
	parsed map[string]any
	errCod string
	errMsg string
}

var (
	rxJSONErrCode     = regexp.MustCompile(`"(?:error_code|code)"\s*:\s*"((?:[A-Za-z]+\.)*[A-Za-z]*[0-9][0-9A-Za-z.]*)"`)
	rxJSONErrMsg      = regexp.MustCompile(`"(?:error_msg|message)"\s*:\s*"((?:[^"\\]|\\.)*)"`)
	rxExpiredToken    = regexp.MustCompile(`(?i)APIG\.0(301|307|602)|security token has expired|verify ak sk signature fail`)
	rxRevokedRefresh  = regexp.MustCompile(`(?i)ExpiredRefreshToken|STS5\.1806|invalid refresh token|refresh token has been used|invalid_grant`)
	rxRateLimit       = regexp.MustCompile(`4291|8111\d|(^|\.)429(\.|$)`)
	rxEmbedded4xx     = regexp.MustCompile(`(^|\.)40[0-4](\.|$)|InferHub\.400[0-9]\.`)
	rxUnsupportedImg  = regexp.MustCompile(`(?i)InferHub\.001001020\.406|not multimodal`)
	rxSafetyBlocked   = regexp.MustCompile(`InferHub\.ModelArts\.81011\b`)
	rxInferHubParam   = regexp.MustCompile(`InferHub\.001001005\b`)
	rxOABasicRejected = regexp.MustCompile(`(?i)APIG\.1009|invalid.*(app|key|secret)|appkey|app_key`)
	rxNoFreeGroup     = regexp.MustCompile(`(?i)group not found`)
	rxBenefitMissing  = regexp.MustCompile(`(?i)InferHub\.400[45]\.200|benefit not found`)
	rxNoFreeChannel   = regexp.MustCompile(`(?i)InferHub\.APIG\.0101\.404`)
)

func parseUpstreamPayload(status int, text string) upstreamPayload {
	p := upstreamPayload{status: status, raw: text}
	var obj map[string]any
	if json.Unmarshal([]byte(text), &obj) == nil {
		p.parsed = obj
		p.errCod = Coalesce(asTrimmedString(obj["error_code"]), asTrimmedString(obj["code"]))
		p.errMsg = Coalesce(asTrimmedString(obj["error_msg"]), asTrimmedString(obj["message"]), asTrimmedString(obj["msg"]))
	}
	if p.errCod == "" {
		if m := rxJSONErrCode.FindStringSubmatch(text); len(m) >= 2 {
			p.errCod = m[1]
		}
	}
	if p.errMsg == "" {
		if m := rxJSONErrMsg.FindStringSubmatch(text); len(m) >= 2 {
			var decoded string
			if json.Unmarshal([]byte(`"`+m[1]+`"`), &decoded) == nil {
				p.errMsg = decoded
			} else {
				p.errMsg = m[1]
			}
		}
	}
	return p
}

func (p upstreamPayload) code() string { return p.errCod }
func (p upstreamPayload) msg() string  { return p.errMsg }

func (p upstreamPayload) summary() string {
	detail := strings.TrimSpace(p.errCod + " " + p.errMsg)
	if detail != "" {
		return fmt.Sprintf("HTTP %d (%s)", p.status, detail)
	}
	trimmed := strings.TrimSpace(p.raw)
	if len(trimmed) > 200 {
		trimmed = trimmed[:200] + "..."
	}
	if trimmed != "" {
		return fmt.Sprintf("HTTP %d: %s", p.status, trimmed)
	}
	return fmt.Sprintf("HTTP %d", p.status)
}

func (p upstreamPayload) isWAFBlocked() bool {
	return p.status == http.StatusForbidden && p.errCod == GatewayRefusedError
}

func (p upstreamPayload) isTokenExpired() bool {
	return p.status == http.StatusUnauthorized || rxExpiredToken.MatchString(p.raw)
}

func (p upstreamPayload) isRefreshRevoked() bool {
	return rxRevokedRefresh.MatchString(p.raw)
}

func (p upstreamPayload) isPayloadTooLarge(bodyBytes int) (bool, int) {
	if strings.Contains(strings.ToLower(p.raw), "body too large") {
		return true, 12
	}
	if bodyBytes > MaxInferHubBodySize && rxInferHubParam.MatchString(p.errCod+" "+p.raw) {
		return true, 10
	}
	return false, 0
}

func (p upstreamPayload) isContentBlocked() bool {
	return rxSafetyBlocked.MatchString(p.errCod) || rxSafetyBlocked.MatchString(p.raw)
}

func (p upstreamPayload) isUnsupportedImage() bool {
	return rxUnsupportedImg.MatchString(p.errCod) || rxUnsupportedImg.MatchString(p.raw)
}

func (p upstreamPayload) isSessionCapped() bool {
	return p.errCod == SessionLimitError || strings.Contains(p.raw, SessionLimitError)
}

func (p upstreamPayload) isBasicDenied() bool {
	if p.status == http.StatusUnauthorized || p.status == http.StatusForbidden {
		return true
	}
	return p.status >= 400 && p.status < 500 && rxOABasicRejected.MatchString(p.raw)
}

func (p upstreamPayload) isPackageMissing() bool {
	if p.status < 400 || p.status >= 500 || p.parsed == nil {
		return false
	}
	return p.errCod == OfficeAceNoPkgCode || p.errMsg == "未订购套餐"
}

func (p upstreamPayload) isNoBenefitGroup() bool {
	if p.parsed == nil {
		return false
	}
	return p.errCod == "4000" || rxNoFreeGroup.MatchString(p.errMsg)
}

func (p upstreamPayload) isNoFreeChannel() bool {
	return rxNoFreeChannel.MatchString(p.errCod + " " + p.raw)
}

func (p upstreamPayload) isBenefitMissing() bool {
	return rxBenefitMissing.MatchString(p.errCod + " " + p.raw)
}

func (p upstreamPayload) toEmbeddedError() *UpstreamError {
	msg := Coalesce(p.errMsg, "上游流式响应返回业务错误")
	if p.isContentBlocked() {
		return &UpstreamError{
			HTTPStatus: http.StatusBadRequest,
			Kind:       ErrorKindContentFilter,
			Code:       Coalesce(p.errCod, "InferHub.ModelArts.81011.403"),
			Message:    msg,
		}
	}
	if p.isUnsupportedImage() {
		return &UpstreamError{
			HTTPStatus: http.StatusBadRequest,
			Kind:       ErrorKindClient,
			Code:       p.errCod,
			Message:    msg,
		}
	}
	if rxRateLimit.MatchString(p.errCod) {
		kind := ErrorKindSoftRate
		lower := strings.ToLower(msg)
		if strings.Contains(lower, "credit") || strings.Contains(msg, "积分") || strings.Contains(msg, "额度") {
			kind = ErrorKindHardCredit
		}
		return &UpstreamError{
			HTTPStatus: http.StatusTooManyRequests,
			Kind:       kind,
			Code:       p.errCod,
			Message:    msg,
		}
	}
	if rxEmbedded4xx.MatchString(p.errCod) {
		return &UpstreamError{
			HTTPStatus: http.StatusBadRequest,
			Kind:       ErrorKindClient,
			Code:       p.errCod,
			Message:    msg,
		}
	}
	return &UpstreamError{
		HTTPStatus: http.StatusBadGateway,
		Kind:       ErrorKindTransient,
		Code:       p.errCod,
		Message:    msg,
	}
}
