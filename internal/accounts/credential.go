package accounts

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"codearts2api/internal/protocol"
)

// Credential 表示持久化在磁盘上的统一账号凭据（同时兼容 CodeArts 与 OfficeAce 格式）。
type Credential struct {
	Channel           protocol.Channel  `json:"channel"`
	AccessKeyID       string            `json:"access_key_id"`
	SecretAccessKey   string            `json:"secret_access_key"`
	SecurityToken     string            `json:"security_token"`
	ExpiresAt         string            `json:"expires_at,omitempty"`
	RefreshToken      string            `json:"refresh_token,omitempty"`
	CodeVerifier      string            `json:"code_verifier,omitempty"`
	DPoPPrivateKeyJWK *protocol.DPoPJWK `json:"dpop_private_key_jwk,omitempty"`
	SessionID         string            `json:"session_id,omitempty"`
	DomainID          string            `json:"domain_id,omitempty"`
	UserID            string            `json:"user_id,omitempty"`
	UserName          string            `json:"user_name,omitempty"`
	UserPhone         string            `json:"user_phone,omitempty"`
	PrincipalURN      string            `json:"principal_urn,omitempty"`
	OAuthClient       string            `json:"oauth_client,omitempty"`
	ModelAppKey       string            `json:"model_app_key,omitempty"`
	ModelAppSecret    string            `json:"model_app_secret,omitempty"`
	MaaSBaseURL       string            `json:"maas_base_url,omitempty"`
	ProjectID         string            `json:"project_id,omitempty"`

	// 本地管理元信息
	Alias    string `json:"alias,omitempty"`
	Note     string `json:"note,omitempty"`
	Disabled bool   `json:"disabled,omitempty"`
}

// ToOAuthCredential 转换为 protocol.OAuthCredential 供上游协议层调用。
func (c Credential) ToOAuthCredential() protocol.OAuthCredential {
	var jwkCopy *protocol.DPoPJWK
	if c.DPoPPrivateKeyJWK != nil {
		cp := *c.DPoPPrivateKeyJWK
		jwkCopy = &cp
	}
	return protocol.OAuthCredential{
		Channel:           protocol.ParseChannel(string(c.Channel)),
		AccessKeyID:       c.AccessKeyID,
		SecretAccessKey:   c.SecretAccessKey,
		SecurityToken:     c.SecurityToken,
		ExpiresAt:         c.ExpiresAt,
		RefreshToken:      c.RefreshToken,
		CodeVerifier:      c.CodeVerifier,
		DPoPPrivateKeyJWK: jwkCopy,
		SessionID:         c.SessionID,
		DomainID:          c.DomainID,
		UserID:            c.UserID,
		UserName:          c.UserName,
		UserPhone:         c.UserPhone,
		PrincipalURN:      c.PrincipalURN,
		OAuthClient:       c.OAuthClient,
		ModelAppKey:       c.ModelAppKey,
		ModelAppSecret:    c.ModelAppSecret,
		MaaSBaseURL:       c.MaaSBaseURL,
		ProjectID:         c.ProjectID,
	}
}

// FromOAuthCredential 由 protocol.OAuthCredential 构造 Credential。
func FromOAuthCredential(oc protocol.OAuthCredential) *Credential {
	var jwkCopy *protocol.DPoPJWK
	if oc.DPoPPrivateKeyJWK != nil {
		cp := *oc.DPoPPrivateKeyJWK
		jwkCopy = &cp
	}
	c := &Credential{
		Channel:           protocol.ParseChannel(string(oc.Channel)),
		AccessKeyID:       oc.AccessKeyID,
		SecretAccessKey:   oc.SecretAccessKey,
		SecurityToken:     oc.SecurityToken,
		ExpiresAt:         oc.ExpiresAt,
		RefreshToken:      oc.RefreshToken,
		CodeVerifier:      oc.CodeVerifier,
		DPoPPrivateKeyJWK: jwkCopy,
		SessionID:         oc.SessionID,
		DomainID:          oc.DomainID,
		UserID:            oc.UserID,
		UserName:          oc.UserName,
		UserPhone:         oc.UserPhone,
		PrincipalURN:      oc.PrincipalURN,
		OAuthClient:       oc.OAuthClient,
		ModelAppKey:       oc.ModelAppKey,
		ModelAppSecret:    oc.ModelAppSecret,
		MaaSBaseURL:       oc.MaaSBaseURL,
		ProjectID:         oc.ProjectID,
	}
	c.FillIdentityFromRefresh()
	return c
}

// FillIdentityFromRefresh 从 refresh_token JWT 补齐缺失的身份标识字段。
func (c *Credential) FillIdentityFromRefresh() {
	if c == nil {
		return
	}
	if c.SessionID == "" {
		c.SessionID = protocol.GenHexToken(16)
	}
	if prof := protocol.DecodeTokenClaims(c.RefreshToken); prof != nil {
		if c.PrincipalURN == "" {
			c.PrincipalURN = prof.PrincipalURN
		}
		if c.DomainID == "" {
			c.DomainID = protocol.Coalesce(prof.AccountID, prof.DomainID)
		}
		if c.UserID == "" {
			c.UserID = protocol.Coalesce(prof.PrincipalID, prof.UserID)
		}
		if c.UserName == "" {
			c.UserName = protocol.Coalesce(prof.UserName, prof.AccountName, prof.DomainName)
		}
	}
	if c.UserPhone != "" && !strings.Contains(c.UserPhone, "****") {
		if masked := protocol.RedactPhone(c.UserPhone); masked != "" {
			c.UserPhone = masked
		}
	}
}

// StableIdentity 返回账号跨刷新不变的唯一身份标识（用于去重与文件命名）。
func (c Credential) StableIdentity() string {
	id := protocol.Coalesce(c.PrincipalURN, c.DomainID, c.UserID, c.UserPhone, c.UserName, c.AccessKeyID)
	sum := sha256.Sum256([]byte(string(c.Channel) + "|" + id))
	return hex.EncodeToString(sum[:])[:12]
}

// DisplayPhone 返回脱敏手机号（无手机号时返回 "--"）。
func (c Credential) DisplayPhone() string {
	if p := strings.TrimSpace(c.UserPhone); p != "" {
		if strings.Contains(p, "****") {
			return p
		}
		if masked := protocol.RedactPhone(p); masked != "" {
			return masked
		}
		return p
	}
	return "--"
}

var internalIDRe = regexp.MustCompile(`(?i)::|^(urn:|hw[0-9a-f]{6,}|[0-9a-f]{8}-[0-9a-f]{4}-|[0-9a-f]{16,}$)`)

// DisplayLabel 返回面向控制台与日志展示的账号名称。
func (c Credential) DisplayLabel() string {
	if a := strings.TrimSpace(c.Alias); a != "" {
		return a
	}
	if p := strings.TrimSpace(c.UserPhone); p != "" {
		return c.DisplayPhone()
	}
	if u := strings.TrimSpace(c.UserName); u != "" && !internalIDRe.MatchString(u) {
		return u
	}
	if d := strings.TrimSpace(c.DomainID); d != "" {
		if len(d) > 10 {
			return d[:6] + ".." + d[len(d)-4:]
		}
		return d
	}
	if ak := strings.TrimSpace(c.AccessKeyID); len(ak) > 8 {
		return ak[:8] + "..."
	}
	return c.Channel.DisplayName() + "-" + c.StableIdentity()[:6]
}

// ExpiryTime 解析临时凭据的过期时间。
func (c Credential) ExpiryTime() (time.Time, bool) {
	return protocol.ParseTimestamp(c.ExpiresAt)
}

// ParseCredentialJSON 宽容解析多种凭据 JSON 形态：
// 1. 本网关原生格式 (`access_key_id`, `secret_access_key`, `security_token`, ...)
// 2. OAuth 封装格式 (`{ type:"oauth", access:"{...}", refresh:"..." }`)
// 3. 驼峰字段格式 (`access`, `secret`, `securityToken`, `modelAppKey`, `dpopPrivateJwk`, ...)
func ParseCredentialJSON(raw []byte, channelHint protocol.Channel) (*Credential, error) {
	var top map[string]any
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil, fmt.Errorf("JSON 格式错误: %w", err)
	}
	// 如果外层是 `{ type: "oauth", access: "<json string>" }` 封装结构，展开内层字段
	flat := top
	var outerRefresh, outerPhone, outerChannel, outerAlias, outerNote string
	var outerDisabled bool
	outerRefresh = strField(top, "refresh", "refresh_token", "refreshToken")
	outerPhone = strField(top, "user_phone", "phone")
	outerChannel = strField(top, "channel", "provider", "vendor")
	outerAlias = strField(top, "alias", "label", "name")
	outerNote = strField(top, "note")
	if b, ok := top["disabled"].(bool); ok {
		outerDisabled = b
	}

	if accStr, ok := top["access"].(string); ok && strings.HasPrefix(strings.TrimSpace(accStr), "{") {
		var inner map[string]any
		if json.Unmarshal([]byte(accStr), &inner) == nil {
			flat = inner
		}
	} else if accObj, ok := top["access"].(map[string]any); ok {
		flat = accObj
	}

	ak := strField(flat, "access_key_id", "accessKey", "access")
	sk := strField(flat, "secret_access_key", "secretKey", "secret")
	st := strField(flat, "security_token", "securityToken")
	if ak == "" || sk == "" || st == "" {
		return nil, errors.New("凭据缺少必需的华为云 STS 三元组（access_key_id / secret_access_key / security_token）")
	}

	chStr := protocol.Coalesce(strField(flat, "channel", "provider", "vendor"), outerChannel, string(channelHint))
	// 自动推断：若包含 modelAppKey / model_app_key 且未显式指定 codearts，则归入 OfficeAce
	modelAppKey := strField(flat, "model_app_key", "modelAppKey")
	modelAppSecret := strField(flat, "model_app_secret", "modelAppSecret")
	maasBaseURL := strField(flat, "maas_base_url", "maasBaseUrl")
	if chStr == "" {
		if modelAppKey != "" || strField(flat, "oauth_client", "oauthClient") == protocol.OfficeAceClientID {
			chStr = string(protocol.ChannelOfficeAce)
		} else {
			chStr = string(protocol.ChannelCodeArts)
		}
	}
	ch := protocol.ParseChannel(chStr)

	expiresAt := strField(flat, "expires_at", "expiresAt", "expiration")
	if expiresAt == "" {
		if expVal, ok := top["expires"]; ok {
			if t, okT := protocol.ParseTimestamp(expVal); okT {
				expiresAt = t.UTC().Format(time.RFC3339)
			}
		} else if expVal, ok := flat["expiresAt"]; ok {
			if t, okT := protocol.ParseTimestamp(expVal); okT {
				expiresAt = t.UTC().Format(time.RFC3339)
			}
		}
	}

	var jwk *protocol.DPoPJWK
	for _, key := range []string{"dpop_private_key_jwk", "dpopPrivateJwk"} {
		if rawJWK, ok := flat[key]; ok && rawJWK != nil {
			b, _ := json.Marshal(rawJWK)
			var parsed protocol.DPoPJWK
			if json.Unmarshal(b, &parsed) == nil && parsed.D != "" {
				jwk = &parsed
				break
			}
		}
	}

	oauthClient := strField(flat, "oauth_client", "oauthClient")
	if oauthClient == "" {
		if _, hasCodeArtsShape := flat["access_key_id"]; hasCodeArtsShape {
			oauthClient = protocol.CodeArtsClientID
		} else if ch == protocol.ChannelOfficeAce {
			oauthClient = protocol.OfficeAceClientID
		} else {
			oauthClient = protocol.CodeArtsClientID
		}
	}

	disabled := outerDisabled
	if b, ok := flat["disabled"].(bool); ok {
		disabled = b
	}

	cred := &Credential{
		Channel:           ch,
		AccessKeyID:       ak,
		SecretAccessKey:   sk,
		SecurityToken:     st,
		ExpiresAt:         expiresAt,
		RefreshToken:      protocol.Coalesce(strField(flat, "refresh_token", "refreshToken"), outerRefresh),
		CodeVerifier:      strField(flat, "code_verifier", "codeVerifier"),
		DPoPPrivateKeyJWK: jwk,
		SessionID:         strField(flat, "session_id", "sessionId"),
		DomainID:          strField(flat, "domain_id", "domainId", "accountId"),
		UserID:            strField(flat, "user_id", "userId"),
		UserName:          strField(flat, "user_name", "userName"),
		UserPhone:         protocol.Coalesce(strField(flat, "user_phone", "phone"), outerPhone),
		PrincipalURN:      strField(flat, "principal_urn", "uid"),
		OAuthClient:       oauthClient,
		ModelAppKey:       modelAppKey,
		ModelAppSecret:    modelAppSecret,
		MaaSBaseURL:       maasBaseURL,
		ProjectID:         strField(flat, "project_id", "projectId"),
		Alias:             protocol.Coalesce(strField(flat, "alias"), outerAlias),
		Note:              protocol.Coalesce(strField(flat, "note"), outerNote),
		Disabled:          disabled,
	}
	cred.FillIdentityFromRefresh()
	return cred, nil
}

func strField(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			if s, okStr := v.(string); okStr {
				if t := strings.TrimSpace(s); t != "" {
					return t
				}
			}
		}
	}
	return ""
}
