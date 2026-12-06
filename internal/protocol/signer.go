package protocol

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// DPoPJWK 表示 P-256 ECDSA DPoP 密钥对的 JWK 持久化格式。
type DPoPJWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
	D   string `json:"d,omitempty"`
}

// Public 返回去除私钥分量的公钥 JWK。
func (j DPoPJWK) Public() DPoPJWK {
	return DPoPJWK{Kty: j.Kty, Crv: j.Crv, X: j.X, Y: j.Y}
}

// SignProof 使用当前 P-256 私钥签发 RFC 9449 dpop+jwt 证明（ES256 原始 r||s）。
func (j DPoPJWK) SignProof(method, targetURL string) (string, error) {
	priv, err := j.toECDSA()
	if err != nil {
		return "", err
	}
	hdrJSON, err := json.Marshal(map[string]any{
		"alg": "ES256",
		"typ": "dpop+jwt",
		"jwk": j.Public(),
	})
	if err != nil {
		return "", err
	}
	bodyJSON, err := json.Marshal(map[string]any{
		"htm": strings.ToUpper(method),
		"htu": targetURL,
		"iat": time.Now().Unix(),
		"jti": GenHexToken(32),
	})
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." + base64.RawURLEncoding.EncodeToString(bodyJSON)
	sum := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, priv, sum[:])
	if err != nil {
		return "", err
	}
	rawSig := make([]byte, 64)
	copy(rawSig[0:32], leftPad32(r.Bytes()))
	copy(rawSig[32:64], leftPad32(s.Bytes()))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(rawSig), nil
}

func (j DPoPJWK) toECDSA() (*ecdsa.PrivateKey, error) {
	if j.X == "" || j.Y == "" || j.D == "" {
		return nil, errors.New("DPoP 密钥缺少必要坐标分量")
	}
	xb, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(j.X, "="))
	if err != nil {
		return nil, fmt.Errorf("解码 DPoP 公钥 X 失败: %w", err)
	}
	yb, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(j.Y, "="))
	if err != nil {
		return nil, fmt.Errorf("解码 DPoP 公钥 Y 失败: %w", err)
	}
	db, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(j.D, "="))
	if err != nil {
		return nil, fmt.Errorf("解码 DPoP 私钥 D 失败: %w", err)
	}
	return &ecdsa.PrivateKey{
		PublicKey: ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     new(big.Int).SetBytes(xb),
			Y:     new(big.Int).SetBytes(yb),
		},
		D: new(big.Int).SetBytes(db),
	}, nil
}

// NewDPoPKey 生成新的 P-256 DPoP 密钥对。
func NewDPoPKey() (DPoPJWK, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return DPoPJWK{}, err
	}
	return DPoPJWK{
		Kty: "EC",
		Crv: "P-256",
		X:   base64.RawURLEncoding.EncodeToString(leftPad32(priv.X.Bytes())),
		Y:   base64.RawURLEncoding.EncodeToString(leftPad32(priv.Y.Bytes())),
		D:   base64.RawURLEncoding.EncodeToString(leftPad32(priv.D.Bytes())),
	}, nil
}

// PKCEChallenge 保存 OAuth 2.0 PKCE 校验对。
type PKCEChallenge struct {
	Verifier  string
	Challenge string
}

// NewPKCEChallenge 生成 48 字节随机 Verifier 及其 S256 Challenge。
func NewPKCEChallenge() (PKCEChallenge, error) {
	buf := make([]byte, 48)
	if _, err := rand.Read(buf); err != nil {
		return PKCEChallenge{}, err
	}
	verifier := base64.RawURLEncoding.EncodeToString(buf)
	sum := sha256.Sum256([]byte(verifier))
	return PKCEChallenge{
		Verifier:  verifier,
		Challenge: base64.RawURLEncoding.EncodeToString(sum[:]),
	}, nil
}

// HuaweiSigner 封装华为云 SDK-HMAC-SHA256 与 V11-HMAC-SHA256 两种请求签名算法。
type HuaweiSigner struct {
	AK            string
	SK            string
	SecurityToken string
	ProjectID     string
}

// NewHuaweiSigner 由临时 STS 凭据构造请求签名器。
func NewHuaweiSigner(cred OAuthCredential) HuaweiSigner {
	return HuaweiSigner{
		AK:            cred.AccessKeyID,
		SK:            cred.SecretAccessKey,
		SecurityToken: cred.SecurityToken,
		ProjectID:     cred.ProjectID,
	}
}

// SignSDK 计算华为云 SDK-HMAC-SHA256 签名并返回需写入 HTTP 请求的签名头（不含 host）。
func (s HuaweiSigner) SignSDK(method, rawURL string, body []byte, extraSigned map[string]string, stampOverride string) (http.Header, string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, "", err
	}
	uri := u.Path
	if uri == "" {
		uri = "/"
	}
	if !strings.HasSuffix(uri, "/") {
		uri += "/"
	}
	stamp := strings.TrimSpace(stampOverride)
	if stamp == "" {
		stamp = formatUTCStamp(time.Now())
	}
	bodyDigest := digestSHA256(body)
	upperMethod := strings.ToUpper(method)

	canonMap := map[string]string{
		"host":                 u.Host,
		"x-sdk-date":           stamp,
		"x-sdk-content-sha256": bodyDigest,
		"x-security-token":     s.SecurityToken,
	}
	for k, v := range extraSigned {
		canonMap[strings.ToLower(k)] = v
	}
	if upperMethod != http.MethodGet {
		canonMap["content-type"] = "application/json"
	}

	keys := make([]string, 0, len(canonMap))
	for k := range canonMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var headerBlock strings.Builder
	for _, k := range keys {
		headerBlock.WriteString(k)
		headerBlock.WriteByte(':')
		headerBlock.WriteString(canonMap[k])
		headerBlock.WriteByte('\n')
	}
	signedList := strings.Join(keys, ";")

	canonical := strings.Join([]string{
		upperMethod,
		uri,
		encodeSortedQuery(u),
		headerBlock.String(),
		signedList,
		bodyDigest,
	}, "\n")

	stringToSign := "SDK-HMAC-SHA256\n" + stamp + "\n" + digestSHA256([]byte(canonical))
	sig := computeHMAC256([]byte(s.SK), []byte(stringToSign))

	out := make(http.Header, len(canonMap))
	for k, v := range canonMap {
		if k != "host" {
			out.Set(k, v)
		}
	}
	out.Set("Authorization", fmt.Sprintf("SDK-HMAC-SHA256 Access=%s,SignedHeaders=%s,Signature=%s", s.AK, signedList, sig))
	return out, bodyDigest, nil
}

var collapseSpacesRe = regexp.MustCompile(`\s+`)

// SignV11 计算 OfficeAce 订阅与签到接口使用的 V11-HMAC-SHA256 签名头（不含 Host）。
func (s HuaweiSigner) SignV11(method, rawURL string, body []byte, stampOverride string) (http.Header, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	stamp := strings.TrimSpace(stampOverride)
	if stamp == "" {
		stamp = formatUTCStamp(time.Now())
	}
	upperMethod := strings.ToUpper(method)

	segs := strings.Split(u.Path, "/")
	for i, seg := range segs {
		if dec, uErr := url.PathUnescape(seg); uErr == nil {
			segs[i] = encodeRFC3986(dec)
		} else {
			segs[i] = encodeRFC3986(seg)
		}
	}
	canonURI := strings.Join(segs, "/")
	if !strings.HasSuffix(canonURI, "/") {
		canonURI += "/"
	}

	rawHeaders := map[string]string{
		"x-subscription-type": "v2",
		"X-Sdk-Date":          stamp,
		"X-Security-Token":    strings.TrimSpace(s.SecurityToken),
		"Host":                u.Host,
	}
	if upperMethod == http.MethodPost {
		rawHeaders["Content-Type"] = "application/json;charset=utf8"
	}
	if pid := strings.TrimSpace(s.ProjectID); pid != "" {
		rawHeaders["X-Project-ID"] = pid
	}

	lowerMap := make(map[string]string, len(rawHeaders))
	keys := make([]string, 0, len(rawHeaders))
	for k, v := range rawHeaders {
		lk := strings.ToLower(k)
		lowerMap[lk] = collapseSpacesRe.ReplaceAllString(strings.TrimSpace(v), " ")
		keys = append(keys, lk)
	}
	sort.Strings(keys)

	var headerBlock strings.Builder
	for _, k := range keys {
		headerBlock.WriteString(k)
		headerBlock.WriteByte(':')
		headerBlock.WriteString(lowerMap[k])
		headerBlock.WriteByte('\n')
	}
	signedList := strings.Join(keys, ";")

	canonical := strings.Join([]string{
		upperMethod,
		canonURI,
		encodeSortedQuery(u),
		headerBlock.String(),
		signedList,
		digestSHA256(body),
	}, "\n")

	scope := stamp[:8] + "/" + OARegion + "/" + OAService
	stringToSign := strings.Join([]string{
		"V11-HMAC-SHA256",
		stamp,
		scope,
		digestSHA256([]byte(canonical)),
	}, "\n")

	// V11 派生密钥: hex(HMAC(HMAC(ak, sk), scope || 0x01))
	inner := hmac.New(sha256.New, []byte(s.AK))
	_, _ = inner.Write([]byte(s.SK))
	outer := hmac.New(sha256.New, inner.Sum(nil))
	_, _ = outer.Write(append([]byte(scope), 0x01))
	derivedHex := hex.EncodeToString(outer.Sum(nil))

	sig := computeHMAC256([]byte(derivedHex), []byte(stringToSign))

	out := make(http.Header, len(rawHeaders))
	for k, v := range rawHeaders {
		if !strings.EqualFold(k, "host") {
			out.Set(k, v)
		}
	}
	out.Set("Authorization", fmt.Sprintf("V11-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s", s.AK, scope, signedList, sig))
	return out, nil
}

// IdentityClaims 表示华为云 STS refresh_token JWT 载荷中的用户身份声明。
type IdentityClaims struct {
	PrincipalURN string `json:"principal_urn"`
	PrincipalID  string `json:"principal_id"`
	AccountID    string `json:"account_id"`
	AccountName  string `json:"account_name"`
	DomainID     string `json:"domain_id"`
	DomainName   string `json:"domain_name"`
	UserID       string `json:"user_id"`
	UserName     string `json:"user_name"`
}

// DecodeTokenClaims 从 refresh_token JWT 解析 user_profile 身份声明。
func DecodeTokenClaims(refreshToken string) *IdentityClaims {
	parts := strings.Split(strings.TrimSpace(refreshToken), ".")
	if len(parts) != 3 {
		return nil
	}
	payloadRaw, err := decodeFlexibleBase64(parts[1])
	if err != nil {
		return nil
	}
	var claims map[string]any
	if json.Unmarshal(payloadRaw, &claims) != nil {
		return nil
	}
	rawProf, ok := claims["user_profile"]
	if !ok || rawProf == nil {
		return nil
	}
	var profJSON []byte
	switch v := rawProf.(type) {
	case string:
		trimmed := strings.TrimSpace(v)
		if strings.HasPrefix(trimmed, "{") {
			profJSON = []byte(trimmed)
		} else if dec, dErr := decodeFlexibleBase64(trimmed); dErr == nil {
			profJSON = dec
		}
	default:
		profJSON, _ = json.Marshal(v)
	}
	if len(profJSON) == 0 {
		return nil
	}
	var ic IdentityClaims
	if json.Unmarshal(profJSON, &ic) != nil {
		return nil
	}
	return &ic
}

func decodeFlexibleBase64(s string) ([]byte, error) {
	s = strings.NewReplacer("-", "+", "_", "/").Replace(strings.TrimSpace(s))
	if rem := len(s) % 4; rem != 0 {
		s += strings.Repeat("=", 4-rem)
	}
	return base64.StdEncoding.DecodeString(s)
}

func leftPad32(b []byte) []byte {
	if len(b) >= 32 {
		return b[len(b)-32:]
	}
	out := make([]byte, 32)
	copy(out[32-len(b):], b)
	return out
}

func digestSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func computeHMAC256(key, data []byte) string {
	m := hmac.New(sha256.New, key)
	_, _ = m.Write(data)
	return hex.EncodeToString(m.Sum(nil))
}

func formatUTCStamp(t time.Time) string {
	return t.UTC().Format("20060102T150405Z")
}

func encodeRFC3986(s string) string {
	var b strings.Builder
	b.Grow(len(s) * 3)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func encodeSortedQuery(u *url.URL) string {
	if u == nil || u.RawQuery == "" {
		return ""
	}
	type kv struct{ k, v string }
	q := u.Query()
	list := make([]kv, 0, len(q))
	for k, vals := range q {
		for _, v := range vals {
			list = append(list, kv{k: k, v: v})
		}
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].k != list[j].k {
			return list[i].k < list[j].k
		}
		return list[i].v < list[j].v
	})
	parts := make([]string, len(list))
	for i, item := range list {
		parts[i] = encodeRFC3986(item.k) + "=" + encodeRFC3986(item.v)
	}
	return strings.Join(parts, "&")
}

func deriveSessionPair(seed string) (sessionID, chatID string) {
	h := digestSHA256([]byte("proxyapi-session:" + seed))
	return h[:32], h[32:64]
}
