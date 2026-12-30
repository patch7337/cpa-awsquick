package auth

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/google/uuid"
)

const (
	ProviderID       = "awsquick"
	QuickProviderVal = "social"
)

// Credential is the persisted StorageJSON structure for an AWS Quick account.
// Note that "type" stays "awsquick" so CPA routes requests back to this plugin,
// while "provider" identifies Quick's transport mode ("social", "enterprise", "gateway", "social_gateway").
type Credential struct {
	Type                  string    `json:"type"`
	Provider              string    `json:"provider"`
	BuildStage            string    `json:"build_stage,omitempty"`
	Region                string    `json:"region,omitempty"`
	ClientID              string    `json:"client_id"`
	ClientSecret          string    `json:"client_secret,omitempty"`
	ClientSecretExpiresAt int64     `json:"client_secret_expires_at,omitempty"`
	IDCRegion             string    `json:"idc_region,omitempty"`
	IssuerURL             string    `json:"issuer_url,omitempty"`
	OIDCEndpoint          string    `json:"oidc_endpoint,omitempty"`
	AuthEndpoint          string    `json:"auth_endpoint,omitempty"`
	TokenEndpoint         string    `json:"token_endpoint,omitempty"`
	TenantURL             string    `json:"tenant_url"`
	WSHost                string    `json:"ws_host,omitempty"`
	WSPath                string    `json:"ws_path,omitempty"`
	AccessToken           string    `json:"access_token"`
	RefreshToken          string    `json:"refresh_token"`
	IDToken               string    `json:"id_token,omitempty"`
	ExpiresAt             time.Time `json:"expires_at,omitempty"`
	OutpostID             string    `json:"outpost_id,omitempty"`
	ClientInstanceID      string    `json:"client_instance_id"`
	ActorARN              string    `json:"actor_arn,omitempty"`
	UserAccountID         string    `json:"user_account_id,omitempty"`
	AWSAccountID          string    `json:"aws_account_id,omitempty"`
	AccountName           string    `json:"account_name,omitempty"`
	IdentityID            string    `json:"identity_id,omitempty"`
	Email                 string    `json:"email,omitempty"`
	Name                  string    `json:"name,omitempty"`
	UserRole              string    `json:"user_role,omitempty"`
	AccountID             string    `json:"account_id,omitempty"`
	ChatAgentID           string    `json:"chat_agent_id,omitempty"`
	ChatAgentName         string    `json:"chat_agent_name,omitempty"`
	ProxyURL              string    `json:"proxy_url,omitempty"`
	CreatedAt             time.Time `json:"created_at,omitempty"`
	LastRefresh           time.Time `json:"last_refresh,omitempty"`
}

func (c Credential) NormalizedProvider() string {
	return config.NormalizeOAuthProvider(c.Provider)
}

func (c Credential) NormalizedStage() string {
	return config.NormalizeBuildStage(c.BuildStage)
}

func (c Credential) IsEnterpriseDiscovery() bool {
	p := c.NormalizedProvider()
	return p == "enterprise" || p == "gateway"
}

func (c Credential) IsGateway() bool {
	p := c.NormalizedProvider()
	return p == "gateway" || p == "social_gateway"
}

// Normalize fills defaults, extracts JWT claims if absent, and keeps tenant_url/ws_host/ws_path consistent.
func (c *Credential) Normalize(cfg config.Config) {
	c.Type = ProviderID
	c.Provider = config.NormalizeOAuthProvider(c.Provider)
	if strings.TrimSpace(c.BuildStage) != "" {
		c.BuildStage = config.NormalizeBuildStage(c.BuildStage)
	} else if strings.TrimSpace(cfg.BuildStage) != "" {
		c.BuildStage = config.NormalizeBuildStage(cfg.BuildStage)
	} else {
		c.BuildStage = config.DefaultBuildStage
	}
	if strings.TrimSpace(c.Region) == "" && strings.TrimSpace(cfg.Region) != "" {
		c.Region = strings.TrimSpace(cfg.Region)
	}

	c.TenantURL = strings.TrimRight(strings.TrimSpace(c.TenantURL), "/")
	if c.TenantURL == "" && !c.IsEnterpriseDiscovery() && !c.IsGateway() {
		c.TenantURL = config.SocialDataPlaneURL(c.BuildStage)
	}
	c.WSHost = config.NormalizeHost(c.WSHost)
	if c.WSHost == "" {
		if parsed := config.NormalizeHost(c.TenantURL); parsed != "" {
			c.WSHost = parsed
		}
	}
	c.WSPath = strings.TrimSpace(c.WSPath)
	if c.WSPath == "" && c.IsGateway() {
		c.WSPath = config.DefaultGatewayWSPath
	}
	if !c.IsEnterpriseDiscovery() && strings.TrimSpace(c.OIDCEndpoint) == "" && strings.TrimSpace(c.IDCRegion) != "" {
		c.OIDCEndpoint = fmt.Sprintf("https://oidc.%s.amazonaws.com", strings.TrimSpace(c.IDCRegion))
	}
	if strings.TrimSpace(c.ClientInstanceID) == "" {
		c.ClientInstanceID = uuid.NewString()
	}
	if strings.TrimSpace(c.AWSAccountID) == "" {
		c.AWSAccountID = firstNonEmpty(c.UserAccountID, c.AccountID)
	}

	if claims, ok := DecodeJWTClaims(c.PreferredAIDPToken()); ok {
		if c.Email == "" {
			c.Email = stringClaim(claims, "email")
		}
		if c.Name == "" {
			c.Name = stringClaim(claims, "name")
		}
		if c.Region == "" {
			c.Region = stringClaim(claims, "region")
		}
		if c.ActorARN == "" {
			if sub := stringClaim(claims, "sub"); strings.HasPrefix(sub, "arn:") {
				c.ActorARN = sub
			}
		}
		if c.AWSAccountID == "" {
			c.AWSAccountID = stringClaim(claims, "aws_account_id")
		}
		if c.ExpiresAt.IsZero() {
			if exp := int64Claim(claims, "exp"); exp > 0 {
				c.ExpiresAt = time.Unix(exp, 0).UTC()
			}
		}
	}
}

// PreferredAIDPToken returns id_token first (required by Quick WS), falling back to access_token.
func (c Credential) PreferredAIDPToken() string {
	if t := strings.TrimSpace(c.IDToken); t != "" {
		return t
	}
	return strings.TrimSpace(c.AccessToken)
}

// EffectiveOutpostID applies the plugin's anti-hijack Outpost policy consistently across
// executor, quota, agent discovery/publish, and background cleaners.
func (c Credential) EffectiveOutpostID(cfg config.Config) string {
	if id := strings.TrimSpace(cfg.OutpostIDOverride); id != "" {
		return id
	}
	if cfg.UseStoredOutpostID || strings.TrimSpace(cfg.OutpostRegistrationURL) != "" {
		return strings.TrimSpace(c.OutpostID)
	}
	return ""
}

// EffectiveTenantURL applies config.TenantURL override on top of stored Credential.TenantURL.
func (c Credential) EffectiveTenantURL(cfg config.Config) string {
	if u := strings.TrimRight(strings.TrimSpace(cfg.TenantURL), "/"); u != "" {
		return u
	}
	if u := strings.TrimRight(strings.TrimSpace(c.TenantURL), "/"); u != "" {
		return u
	}
	if ws := strings.TrimSpace(cfg.WSHost); ws != "" {
		if config.HasInsecureWSOverride(ws, cfg.AllowInsecureLocalTLS) {
			return "http://" + config.NormalizeHost(ws)
		}
		if h := config.NormalizeHost(ws); h != "" {
			return "https://" + h
		}
	}
	if ws := strings.TrimSpace(c.WSHost); ws != "" {
		if config.HasInsecureWSOverride(ws, cfg.AllowInsecureLocalTLS) {
			return "http://" + config.NormalizeHost(ws)
		}
		if h := config.NormalizeHost(ws); h != "" {
			return "https://" + h
		}
	}
	if !c.IsEnterpriseDiscovery() && !c.IsGateway() {
		return config.SocialDataPlaneURL(c.NormalizedStage())
	}
	return ""
}

// EffectiveWSHost applies config.WSHost / config.TenantURL overrides on top of stored Credential.WSHost / TenantURL,
// preserving explicit ws:// (or http://) scheme when AllowInsecureLocalTLS permits insecure local WS.
func (c Credential) EffectiveWSHost(cfg config.Config) string {
	pick := func(src string) string {
		h := config.NormalizeHost(src)
		if h == "" {
			return ""
		}
		if config.HasInsecureWSOverride(src, cfg.AllowInsecureLocalTLS) {
			return "ws://" + h
		}
		return h
	}
	if h := pick(cfg.WSHost); h != "" {
		return h
	}
	if h := pick(cfg.TenantURL); h != "" {
		return h
	}
	if h := pick(c.WSHost); h != "" {
		return h
	}
	if h := pick(c.EffectiveTenantURL(cfg)); h != "" {
		return h
	}
	if !c.IsEnterpriseDiscovery() && !c.IsGateway() {
		return config.NormalizeHost(config.SocialDataPlaneURL(c.NormalizedStage()))
	}
	return ""
}

// EffectiveWSPath resolves the WS path for the credential's provider mode.
func (c Credential) EffectiveWSPath(cfg config.Config) string {
	if p := strings.TrimSpace(cfg.WSPath); p != "" {
		return p
	}
	if p := strings.TrimSpace(c.WSPath); p != "" {
		return p
	}
	if c.IsGateway() {
		return config.DefaultGatewayWSPath
	}
	return config.DefaultAIDPWSPath
}

// EffectiveAWSAccountID returns the 12-digit AWS account ID if known.
func (c Credential) EffectiveAWSAccountID() string {
	if id := strings.TrimSpace(c.AWSAccountID); id != "" {
		return id
	}
	if id := strings.TrimSpace(c.UserAccountID); id != "" {
		return id
	}
	if id := strings.TrimSpace(c.AccountID); id != "" {
		return id
	}
	if _, acctID, ok := ExtractAWSARNMeta(c.ActorARN); ok && acctID != "" {
		return acctID
	}
	if claims, ok := DecodeJWTClaims(c.PreferredAIDPToken()); ok {
		return stringClaim(claims, "aws_account_id")
	}
	return ""
}

// EffectiveAgentRegion returns the AWS region used to construct QuickSight Agent ARNs.
func (c Credential) EffectiveAgentRegion() string {
	if reg, _, ok := ExtractAWSARNMeta(c.ActorARN); ok && reg != "" {
		return reg
	}
	if reg := strings.TrimSpace(c.Region); reg != "" && !strings.EqualFold(reg, "dynamic") {
		return reg
	}
	if reg := strings.TrimSpace(c.IDCRegion); reg != "" {
		return reg
	}
	return config.DefaultSocialIDCRegion
}

// ExtractAWSARNMeta extracts region and account ID from a standard AWS ARN
// (`arn:<partition>:<service>:<region>:<account-id>:<resource>`).
func ExtractAWSARNMeta(raw string) (region, accountID string, ok bool) {
	parts := strings.SplitN(strings.TrimSpace(raw), ":", 6)
	if len(parts) != 6 || !strings.EqualFold(parts[0], "arn") {
		return "", "", false
	}
	return strings.TrimSpace(parts[3]), strings.TrimSpace(parts[4]), true
}

// ExtractQuickSightAgentARNParts parses a QuickSight Agent ARN of the form
// `arn:<partition>:quicksight:<region>:<account-id>:agent/<agent-uuid>`.
func ExtractQuickSightAgentARNParts(raw string) (region, accountID, agentUUID string, ok bool) {
	parts := strings.SplitN(strings.TrimSpace(raw), ":", 6)
	if len(parts) != 6 || !strings.EqualFold(parts[0], "arn") || !strings.EqualFold(parts[2], "quicksight") {
		return "", "", "", false
	}
	res := strings.TrimSpace(parts[5])
	if !strings.HasPrefix(strings.ToLower(res), "agent/") {
		return "", "", "", false
	}
	uid := strings.TrimSpace(res[len("agent/"):])
	if uid == "" || strings.Contains(uid, "/") {
		return "", "", "", false
	}
	return strings.TrimSpace(parts[3]), strings.TrimSpace(parts[4]), uid, true
}

// BareAgentID strips an ARN prefix (`.../agent/<id>`) and returns the bare agent UUID/ID.
func BareAgentID(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.LastIndex(s, "/"); idx >= 0 && idx+1 < len(s) {
		return strings.TrimSpace(s[idx+1:])
	}
	return s
}

// BuildQuickSightAgentARN ensures a canonical full QuickSight Agent ARN when accountID is known.
func BuildQuickSightAgentARN(region, accountID, agentIDOrARN string) string {
	s := strings.TrimSpace(agentIDOrARN)
	if s == "" {
		return ""
	}
	if _, _, _, ok := ExtractQuickSightAgentARNParts(s); ok {
		return s
	}
	acct := strings.TrimSpace(accountID)
	bare := BareAgentID(s)
	if acct == "" || bare == "" {
		return s
	}
	reg := strings.TrimSpace(region)
	if reg == "" || strings.EqualFold(reg, "dynamic") {
		reg = config.DefaultSocialIDCRegion
	}
	return fmt.Sprintf("arn:aws:quicksight:%s:%s:agent/%s", reg, acct, bare)
}

// ChatAgentMatchesAccount reports whether agentIDOrARN is safe to send for accountID.
// When agentIDOrARN is a QuickSight Agent ARN containing a different AWS account ID,
// it returns false to prevent cross-account ACL failures.
func ChatAgentMatchesAccount(agentIDOrARN, accountID string) bool {
	s := strings.TrimSpace(agentIDOrARN)
	if s == "" {
		return false
	}
	if _, arnAcct, _, ok := ExtractQuickSightAgentARNParts(s); ok {
		acct := strings.TrimSpace(accountID)
		if arnAcct != "" && acct != "" && !strings.EqualFold(arnAcct, acct) {
			return false
		}
	}
	return true
}

// EffectiveChatAgentID resolves the active chat_agent_id for this credential with
// cross-account ownership protection:
//  1. Explicit global cfg.ChatAgentID when it belongs to this account (or is non-ARN).
//  2. Per-credential cred.ChatAgentID when it belongs to this account and either:
//     - was manually pinned (cred.ChatAgentName == ""), or
//     - matches the active cfg.ChatAgentName.
//  3. Empty string otherwise (caller may run discovery/auto-provisioning).
func (c Credential) EffectiveChatAgentID(cfg config.Config) (agentID string, source string, globalMismatch bool) {
	acctID := c.EffectiveAWSAccountID()
	if globalID := strings.TrimSpace(cfg.ChatAgentID); globalID != "" {
		if ChatAgentMatchesAccount(globalID, acctID) {
			return globalID, "config", false
		}
		globalMismatch = true
	}
	if credID := strings.TrimSpace(c.ChatAgentID); credID != "" {
		if ChatAgentMatchesAccount(credID, acctID) {
			storedName := strings.TrimSpace(c.ChatAgentName)
			targetName := strings.TrimSpace(cfg.ChatAgentName)
			if storedName == "" || (targetName != "" && strings.EqualFold(storedName, targetName)) {
				return credID, "credential", globalMismatch
			}
		}
	}
	return "", "", globalMismatch
}

// EffectiveOIDCBaseURL returns configured override or stored OIDC endpoint.
func (c Credential) EffectiveOIDCBaseURL(cfg config.Config) string {
	if u := strings.TrimRight(strings.TrimSpace(cfg.OAuthOIDCBaseURL), "/"); u != "" {
		return u
	}
	if u := strings.TrimRight(strings.TrimSpace(c.OIDCEndpoint), "/"); u != "" {
		return u
	}
	if r := strings.TrimSpace(c.IDCRegion); r != "" {
		return fmt.Sprintf("https://oidc.%s.amazonaws.com", r)
	}
	return ""
}

// EffectiveTokenEndpoint resolves the OAuth token refresh endpoint.
// Persisted Enterprise/explicit TokenEndpoint takes precedence over global OAuthOIDCBaseURL
// so mixed Social + Enterprise/Gateway deployments never send Enterprise secrets to Social OIDC.
func (c Credential) EffectiveTokenEndpoint(cfg config.Config) string {
	if u := strings.TrimSpace(c.TokenEndpoint); u != "" {
		return u
	}
	if c.IsEnterpriseDiscovery() {
		if u := strings.TrimRight(strings.TrimSpace(c.OIDCEndpoint), "/"); u != "" {
			return u + "/token"
		}
		return ""
	}
	if u := strings.TrimRight(strings.TrimSpace(cfg.OAuthOIDCBaseURL), "/"); u != "" {
		return u + "/token"
	}
	if base := c.EffectiveOIDCBaseURL(cfg); base != "" {
		return base + "/token"
	}
	return ""
}

// AccountLineageKey returns a deterministic non-secret fingerprint representing the
// underlying AWS Quick account/tenant identity so background jobs (cloud cleanup, janitor)
// can verify they still operate on the same account lineage.
func (c Credential) AccountLineageKey() string {
	normURL := func(s string) string {
		return strings.ToLower(strings.TrimRight(strings.TrimSpace(s), "/"))
	}
	parts := []string{
		c.NormalizedProvider(),
		normURL(c.TenantURL),
		normURL(c.IssuerURL),
		strings.TrimSpace(c.ClientID),
		strings.ToLower(strings.TrimSpace(c.EffectiveAWSAccountID())),
		strings.ToLower(strings.TrimSpace(c.ActorARN)),
		strings.ToLower(strings.TrimSpace(c.Email)),
		strings.ToLower(strings.TrimSpace(c.IdentityID)),
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(sum[:8])
}

// AccountProxyMode encodes the tri-state account proxy resolution semantics so callers
// distinguish an unset account proxy (inherit global cfg.ProxyURL) from an explicit
// "direct" override (force direct even when cfg.ProxyURL is configured).
type AccountProxyMode int

const (
	AccountProxyUnset AccountProxyMode = iota
	AccountProxyDirect
	AccountProxyCustom
)

// AccountProxyResolution holds the resolved tri-state account proxy setting.
type AccountProxyResolution struct {
	Mode AccountProxyMode
	URL  string
}

// EffectiveProxy resolves the outbound proxy URL against ordered fallbacks (e.g.
// req.Host.ProxyURL, cfg.ProxyURL). AccountProxyDirect returns the explicit "direct"
// sentinel so downstream transport helpers (DoQuickREST, transport.Dial, doHTTPPost)
// never fall back to global cfg.ProxyURL when an account forces direct connections.
func (r AccountProxyResolution) EffectiveProxy(fallbacks ...string) string {
	switch r.Mode {
	case AccountProxyDirect:
		return "direct"
	case AccountProxyCustom:
		return r.URL
	default:
		for _, fb := range fallbacks {
			t := strings.TrimSpace(fb)
			if t == "" {
				continue
			}
			if strings.EqualFold(t, "direct") {
				return "direct"
			}
			return t
		}
		return ""
	}
}

// StorageValue returns the string persisted in Credential.ProxyURL / StorageJSON["proxy_url"]
// ("direct" for AccountProxyDirect, URL for AccountProxyCustom, "" for AccountProxyUnset).
func (r AccountProxyResolution) StorageValue() string {
	switch r.Mode {
	case AccountProxyDirect:
		return "direct"
	case AccountProxyCustom:
		return r.URL
	default:
		return ""
	}
}

func evalProxyCandidate(raw string, configuredFlag bool) (AccountProxyResolution, bool) {
	v := strings.TrimSpace(raw)
	if v == "" {
		if configuredFlag {
			// Credentialed proxy redacted from Attributes/Metadata: keep looking at StorageJSON.
			return AccountProxyResolution{}, false
		}
		// Explicit empty string clears any older StorageJSON["proxy_url"] instead of resurrecting it.
		return AccountProxyResolution{Mode: AccountProxyUnset}, true
	}
	if strings.EqualFold(v, "direct") {
		return AccountProxyResolution{Mode: AccountProxyDirect}, true
	}
	if config.ValidateProxyURL(v) != nil {
		return AccountProxyResolution{Mode: AccountProxyUnset}, true
	}
	return AccountProxyResolution{Mode: AccountProxyCustom, URL: v}, true
}

// ResolveAccountProxyState is the single source of truth for tri-state account-scoped proxy
// resolution across host Attributes, AuthMetadata, request Metadata, and disk StorageJSON.
func ResolveAccountProxyState(attrs map[string]string, authMeta map[string]any, reqMeta map[string]any, diskProxy string) AccountProxyResolution {
	if attrs != nil {
		if raw, exists := attrs["proxy_url"]; exists {
			if res, done := evalProxyCandidate(raw, strings.EqualFold(strings.TrimSpace(attrs["proxy_url_configured"]), "true")); done {
				return res
			}
		}
	}
	for _, m := range []map[string]any{authMeta, reqMeta} {
		if m == nil {
			continue
		}
		if rawAny, exists := m["proxy_url"]; exists {
			rawStr, _ := rawAny.(string)
			cfgFlag, _ := m["proxy_url_configured"].(bool)
			if res, done := evalProxyCandidate(rawStr, cfgFlag); done {
				return res
			}
		}
	}
	if disk := strings.TrimSpace(diskProxy); disk != "" {
		if strings.EqualFold(disk, "direct") {
			return AccountProxyResolution{Mode: AccountProxyDirect}
		}
		if config.ValidateProxyURL(disk) == nil {
			return AccountProxyResolution{Mode: AccountProxyCustom, URL: disk}
		}
	}
	return AccountProxyResolution{Mode: AccountProxyUnset}
}

// ResolveEffectiveProxy is the canonical proxy resolver enforcing:
// account proxy (or explicit "direct") > plugin cfg.ProxyURL > host ProxyURL.
func ResolveEffectiveProxy(attrs map[string]string, authMeta, reqMeta map[string]any, diskProxy, pluginProxy, hostProxy string) (AccountProxyResolution, string) {
	state := ResolveAccountProxyState(attrs, authMeta, reqMeta, diskProxy)
	return state, state.EffectiveProxy(pluginProxy, hostProxy)
}

// ResolveAccountProxy returns the custom account-scoped proxy URL, or "" when unset or "direct".
// Callers needing to distinguish "direct" from unset should use ResolveAccountProxyState.
func ResolveAccountProxy(attrs map[string]string, authMeta map[string]any, reqMeta map[string]any, diskProxy string) string {
	res := ResolveAccountProxyState(attrs, authMeta, reqMeta, diskProxy)
	if res.Mode == AccountProxyCustom {
		return res.URL
	}
	return ""
}

// SameAccountLineage reports whether two credentials stored under the same host AuthID
// belong to the same underlying AWS Quick account/tenant/client identity.
// When false (e.g. an auth file was replaced in-place with another account or tenant),
// in-memory cached tokens/metadata from the previous account MUST NOT be merged or
// persisted over the new disk credential.
func SameAccountLineage(a, b Credential) bool {
	pa, pb := a.NormalizedProvider(), b.NormalizedProvider()
	if pa != "" && pb != "" && pa != pb {
		return false
	}
	normURL := func(s string) string {
		return strings.ToLower(strings.TrimRight(strings.TrimSpace(s), "/"))
	}
	if ta, tb := normURL(a.TenantURL), normURL(b.TenantURL); ta != "" && tb != "" && ta != tb {
		return false
	}
	if ia, ib := normURL(a.IssuerURL), normURL(b.IssuerURL); ia != "" && ib != "" && ia != ib {
		return false
	}
	if ca, cb := strings.TrimSpace(a.ClientID), strings.TrimSpace(b.ClientID); ca != "" && cb != "" && ca != cb {
		return false
	}
	// Compare explicit AWS account IDs (or ARN-derived IDs when both carry explicit IDs);
	// avoid false conflicts when one side only has a QuickSight shadow userAccountId.
	if aa, ab := a.EffectiveAWSAccountID(), b.EffectiveAWSAccountID(); aa != "" && ab != "" && !strings.EqualFold(aa, ab) {
		return false
	}
	if ra, rb := strings.TrimSpace(a.ActorARN), strings.TrimSpace(b.ActorARN); ra != "" && rb != "" && !strings.EqualFold(ra, rb) {
		return false
	}
	if ea, eb := strings.TrimSpace(a.Email), strings.TrimSpace(b.Email); ea != "" && eb != "" && !strings.EqualFold(ea, eb) {
		return false
	}
	if ida, idb := strings.TrimSpace(a.IdentityID), strings.TrimSpace(b.IdentityID); ida != "" && idb != "" && !strings.EqualFold(ida, idb) {
		return false
	}
	// Same refresh_token proves continuity across minor cross-host clock skew on CreatedAt.
	if rta, rtb := strings.TrimSpace(a.RefreshToken), strings.TrimSpace(b.RefreshToken); rta != "" && rtb != "" && rta == rtb {
		return true
	}
	// Distinct non-zero CreatedAt values (with different refresh tokens) indicate an in-place
	// re-login/replacement regardless of argument order (a, b) vs (b, a).
	if !a.CreatedAt.IsZero() && !b.CreatedAt.IsZero() && !a.CreatedAt.Equal(b.CreatedAt) {
		return false
	}
	// If either credential was freshly created strictly after the other's refresh timestamp
	// with a different CreatedAt, treat it as an explicit in-place re-login/replacement.
	if !b.CreatedAt.IsZero() && !a.LastRefresh.IsZero() && b.CreatedAt.After(a.LastRefresh) && !b.CreatedAt.Equal(a.CreatedAt) {
		return false
	}
	if !a.CreatedAt.IsZero() && !b.LastRefresh.IsZero() && a.CreatedAt.After(b.LastRefresh) && !a.CreatedAt.Equal(b.CreatedAt) {
		return false
	}
	return true
}

// NeedsRefresh reports whether token is empty or expires within skew.
func (c Credential) NeedsRefresh(now time.Time, skew time.Duration) bool {
	if strings.TrimSpace(c.PreferredAIDPToken()) == "" {
		return true
	}
	if c.ExpiresAt.IsZero() {
		return false
	}
	return !c.ExpiresAt.After(now.Add(skew))
}

func (c Credential) MarshalStorage() ([]byte, error) {
	return json.MarshalIndent(c, "", "  ")
}

// ParseRawCredential parses StorageJSON (snake_case or camelCase fields).
// returns looksLikeAWSQuick=false when a foreign provider type is present or no Quick fields exist.
func ParseRawCredential(raw []byte, fileName string, cfg config.Config) (Credential, bool, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || !strings.HasPrefix(trimmed, "{") {
		return Credential{}, false, nil
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return Credential{}, false, err
	}

	rawType := strings.ToLower(strings.TrimSpace(firstString(m, "type")))
	if rawType != "" && rawType != ProviderID && rawType != "quickwork" && rawType != "aws-quick" {
		return Credential{}, false, nil
	}

	rawProv := strings.ToLower(strings.TrimSpace(firstString(m, "provider")))
	cred := Credential{
		Type:                  ProviderID,
		Provider:              rawProv,
		BuildStage:            firstString(m, "build_stage", "buildStage"),
		Region:                firstString(m, "region"),
		ClientID:              firstString(m, "client_id", "clientId"),
		ClientSecret:          firstString(m, "client_secret", "clientSecret"),
		ClientSecretExpiresAt: firstInt64(m, "client_secret_expires_at", "clientSecretExpiresAt"),
		IDCRegion:             firstString(m, "idc_region", "idcRegion"),
		IssuerURL:             firstString(m, "issuer_url", "issuerUrl", "issuer"),
		OIDCEndpoint:          firstString(m, "oidc_endpoint", "oidcEndpoint"),
		AuthEndpoint:          firstString(m, "auth_endpoint", "authEndpoint"),
		TokenEndpoint:         firstString(m, "token_endpoint", "tokenEndpoint"),
		TenantURL:             firstString(m, "tenant_url", "tenantUrl"),
		WSHost:                firstString(m, "ws_host", "wsHost"),
		WSPath:                firstString(m, "ws_path", "wsPath"),
		AccessToken:           firstString(m, "access_token", "accessToken"),
		RefreshToken:          firstString(m, "refresh_token", "refreshToken"),
		IDToken:               firstString(m, "id_token", "idToken"),
		OutpostID:             firstString(m, "outpost_id", "outpostId"),
		ClientInstanceID:      firstString(m, "client_instance_id", "clientInstanceId"),
		ActorARN:              firstString(m, "actor_arn", "actorArn"),
		UserAccountID:         firstString(m, "user_account_id", "userAccountId"),
		AWSAccountID:          firstString(m, "aws_account_id", "awsAccountId"),
		AccountName:           firstString(m, "account_name", "accountName"),
		IdentityID:            firstString(m, "identity_id", "identityId"),
		Email:                 firstString(m, "email"),
		Name:                  firstString(m, "name", "display_name", "displayName"),
		UserRole:              firstString(m, "user_role", "userRole"),
		AccountID:             firstString(m, "account_id", "accountId"),
		ChatAgentID:           firstString(m, "chat_agent_id", "chatAgentId"),
		ChatAgentName:         firstString(m, "chat_agent_name", "chatAgentName"),
		ProxyURL:              firstString(m, "proxy_url", "proxyUrl"),
	}
	if t, ok := firstTime(m, "expires_at", "expiresAt", "expired"); ok {
		cred.ExpiresAt = t
	}
	if t, ok := firstTime(m, "created_at", "createdAt"); ok {
		cred.CreatedAt = t
	}
	if t, ok := firstTime(m, "last_refresh", "lastRefresh"); ok {
		cred.LastRefresh = t
	}

	isQuickType := rawType == ProviderID || rawType == "quickwork" || rawType == "aws-quick"
	isQuickEndpoint := strings.Contains(strings.ToLower(cred.IssuerURL+"|"+cred.OIDCEndpoint+"|"+cred.TokenEndpoint+"|"+cred.AuthEndpoint), "quick")
	isQuickOnlyProvider := rawProv == config.OAuthProviderSocial ||
		rawProv == config.OAuthProviderGateway ||
		rawProv == config.OAuthProviderSocialGateway
	hasQuickMarker := isQuickType ||
		cred.TenantURL != "" ||
		cred.WSHost != "" ||
		cred.WSPath != "" ||
		cred.OutpostID != "" ||
		cred.ChatAgentID != "" ||
		cred.BuildStage != "" ||
		strings.Contains(strings.ToLower(fileName), ProviderID) ||
		isQuickOnlyProvider ||
		(rawProv == config.OAuthProviderEnterprise && (isQuickEndpoint || cred.AWSAccountID != ""))
	hasAnyToken := cred.AccessToken != "" || cred.RefreshToken != "" || cred.IDToken != ""
	if !hasQuickMarker || !hasAnyToken {
		return Credential{}, false, nil
	}

	if strings.TrimSpace(cred.ClientInstanceID) == "" {
		cred.ClientInstanceID = deterministicClientInstanceID(cred, fileName)
	}
	cred.Normalize(cfg)
	if cred.ProxyURL != "" && config.ValidateProxyURL(cred.ProxyURL) != nil {
		cred.ProxyURL = ""
	}
	return cred, true, nil
}

func deterministicClientInstanceID(cred Credential, fileName string) string {
	seed := firstNonEmpty(
		cred.AWSAccountID,
		cred.UserAccountID,
		cred.AccountID,
		cred.ActorARN,
		cred.Email,
		cred.ClientID,
		cred.RefreshToken,
		fileName,
	)
	return uuid.NewSHA1(uuid.NameSpaceOID, []byte(ProviderID+"|"+seed)).String()
}

// PatchAuthData surgically merges updated tokens/identity into an existing host-managed
// AuthData record (preserving unknown StorageJSON keys, disk-edited non-token fields, and
// host-owned Attributes/Metadata without baking global config defaults into disk JSON).
func PatchAuthData(
	existingID string,
	origStorage []byte,
	origAttrs map[string]string,
	origMeta map[string]any,
	cred Credential,
	tokensUpdated bool,
) (abi.AuthData, error) {
	ad, err := cred.ToAuthData(existingID, "")
	if err != nil {
		return abi.AuthData{}, err
	}
	var rawMap map[string]any
	hasOrigStorage := len(origStorage) > 0 && json.Unmarshal(origStorage, &rawMap) == nil && rawMap != nil
	if hasOrigStorage {
		if tokensUpdated {
			if cred.AccessToken != "" {
				rawMap["access_token"] = cred.AccessToken
				if _, hasCamel := rawMap["accessToken"]; hasCamel {
					rawMap["accessToken"] = cred.AccessToken
				}
			}
			if cred.RefreshToken != "" {
				rawMap["refresh_token"] = cred.RefreshToken
				if _, hasCamel := rawMap["refreshToken"]; hasCamel {
					rawMap["refreshToken"] = cred.RefreshToken
				}
			}
			if cred.IDToken != "" {
				rawMap["id_token"] = cred.IDToken
				if _, hasCamel := rawMap["idToken"]; hasCamel {
					rawMap["idToken"] = cred.IDToken
				}
			} else {
				// Delete BOTH snake_case and camelCase keys so a cleared stale id_token
				// can never be resurrected on reload from legacy camelCase imports.
				delete(rawMap, "id_token")
				delete(rawMap, "idToken")
			}
			if !cred.ExpiresAt.IsZero() {
				expStr := cred.ExpiresAt.UTC().Format(time.RFC3339Nano)
				rawMap["expires_at"] = expStr
				if _, hasCamel := rawMap["expiresAt"]; hasCamel {
					rawMap["expiresAt"] = expStr
				}
				if _, hasLegacy := rawMap["expired"]; hasLegacy {
					rawMap["expired"] = expStr
				}
			}
			if !cred.LastRefresh.IsZero() {
				lrStr := cred.LastRefresh.UTC().Format(time.RFC3339Nano)
				rawMap["last_refresh"] = lrStr
				if _, hasCamel := rawMap["lastRefresh"]; hasCamel {
					rawMap["lastRefresh"] = lrStr
				}
			}
		}
		patchOptionalStringField := func(snakeKey, camelKey, val string) {
			trimmed := strings.TrimSpace(val)
			if trimmed != "" {
				_, hasSnake := rawMap[snakeKey]
				_, hasCamel := rawMap[camelKey]
				if hasCamel && !hasSnake {
					rawMap[camelKey] = trimmed
				} else {
					rawMap[snakeKey] = trimmed
					if hasCamel {
						rawMap[camelKey] = trimmed
					}
				}
				return
			}
			delete(rawMap, snakeKey)
			delete(rawMap, camelKey)
		}
		patchOptionalStringField("chat_agent_id", "chatAgentId", cred.ChatAgentID)
		patchOptionalStringField("chat_agent_name", "chatAgentName", cred.ChatAgentName)
		if cred.Email != "" {
			rawMap["email"] = cred.Email
		}
		if cred.ActorARN != "" {
			rawMap["actor_arn"] = cred.ActorARN
		}
		if cred.AWSAccountID != "" {
			rawMap["aws_account_id"] = cred.AWSAccountID
		}
		patchOptionalStringField("outpost_id", "outpostId", cred.OutpostID)
		if cred.ClientInstanceID != "" {
			_, hasSnakeCI := rawMap["client_instance_id"]
			_, hasCamelCI := rawMap["clientInstanceId"]
			switch {
			case hasSnakeCI:
				rawMap["client_instance_id"] = cred.ClientInstanceID
				if hasCamelCI {
					rawMap["clientInstanceId"] = cred.ClientInstanceID
				}
			case hasCamelCI:
				rawMap["clientInstanceId"] = cred.ClientInstanceID
			default:
				if cred.ClientInstanceID != deterministicClientInstanceID(cred, existingID) &&
					cred.ClientInstanceID != deterministicClientInstanceID(cred, "") {
					rawMap["client_instance_id"] = cred.ClientInstanceID
				}
			}
		}
		if cred.ProxyURL != "" {
			_, hasSnakeProxy := rawMap["proxy_url"]
			_, hasCamelProxy := rawMap["proxyUrl"]
			if hasCamelProxy && !hasSnakeProxy {
				rawMap["proxyUrl"] = cred.ProxyURL
			} else {
				rawMap["proxy_url"] = cred.ProxyURL
				if hasCamelProxy {
					rawMap["proxyUrl"] = cred.ProxyURL
				}
			}
		} else {
			delete(rawMap, "proxy_url")
			delete(rawMap, "proxyUrl")
		}
		if patched, mErr := json.Marshal(rawMap); mErr == nil {
			ad.StorageJSON = patched
		}
	}

	rawHasAny := func(keys ...string) bool {
		if !hasOrigStorage {
			return true
		}
		for _, k := range keys {
			if v, ok := rawMap[k]; ok && v != nil {
				if s, okStr := v.(string); !okStr || strings.TrimSpace(s) != "" {
					return true
				}
			}
		}
		return false
	}
	shouldSkipGlobalDefault := func(key string) bool {
		switch key {
		case "tenant_url":
			return !rawHasAny("tenant_url", "tenantUrl")
		case "ws_host":
			return !rawHasAny("ws_host", "wsHost")
		case "ws_path":
			return !rawHasAny("ws_path", "wsPath")
		case "build_stage":
			return !rawHasAny("build_stage", "buildStage")
		case "region":
			return !rawHasAny("region")
		default:
			return false
		}
	}

	if len(origAttrs) > 0 || hasOrigStorage {
		mergedAttrs := make(map[string]string, len(origAttrs)+len(ad.Attributes))
		for k, v := range origAttrs {
			mergedAttrs[k] = v
		}
		// Reset proxy keys and camelCase aliases before applying current cred state so clearing,
		// switching, or updating optional fields never leaves stale dual snake/camel keys.
		delete(mergedAttrs, "proxy_url")
		delete(mergedAttrs, "proxyUrl")
		delete(mergedAttrs, "proxy_url_configured")
		delete(mergedAttrs, "outpostId")
		delete(mergedAttrs, "chatAgentId")
		delete(mergedAttrs, "chatAgentName")
		if strings.TrimSpace(cred.OutpostID) == "" && (!hasOrigStorage || !rawHasAny("outpost_id", "outpostId")) {
			delete(mergedAttrs, "outpost_id")
		}
		if strings.TrimSpace(cred.ChatAgentID) == "" && (!hasOrigStorage || !rawHasAny("chat_agent_id", "chatAgentId")) {
			delete(mergedAttrs, "chat_agent_id")
		}
		if strings.TrimSpace(cred.ChatAgentName) == "" && (!hasOrigStorage || !rawHasAny("chat_agent_name", "chatAgentName")) {
			delete(mergedAttrs, "chat_agent_name")
		}
		for k, v := range ad.Attributes {
			if k == "tenant_url" || k == "ws_host" || k == "ws_path" || k == "build_stage" {
				if _, exists := mergedAttrs[k]; exists || shouldSkipGlobalDefault(k) {
					continue
				}
			}
			if v != "" {
				mergedAttrs[k] = v
			}
		}
		ad.Attributes = mergedAttrs
	}
	if len(origMeta) > 0 || hasOrigStorage {
		mergedMeta := make(map[string]any, len(origMeta)+len(ad.Metadata))
		for k, v := range origMeta {
			mergedMeta[k] = v
		}
		delete(mergedMeta, "proxy_url")
		delete(mergedMeta, "proxyUrl")
		delete(mergedMeta, "proxy_url_configured")
		delete(mergedMeta, "outpostId")
		delete(mergedMeta, "chatAgentId")
		delete(mergedMeta, "chatAgentName")
		if strings.TrimSpace(cred.OutpostID) == "" && (!hasOrigStorage || !rawHasAny("outpost_id", "outpostId")) {
			delete(mergedMeta, "outpost_id")
		}
		if strings.TrimSpace(cred.ChatAgentID) == "" && (!hasOrigStorage || !rawHasAny("chat_agent_id", "chatAgentId")) {
			delete(mergedMeta, "chat_agent_id")
		}
		if strings.TrimSpace(cred.ChatAgentName) == "" && (!hasOrigStorage || !rawHasAny("chat_agent_name", "chatAgentName")) {
			delete(mergedMeta, "chat_agent_name")
		}
		for k, v := range ad.Metadata {
			if k == "tenant_url" || k == "ws_host" || k == "ws_path" || k == "build_stage" {
				if _, exists := mergedMeta[k]; exists || shouldSkipGlobalDefault(k) {
					continue
				}
			}
			if k == "outpost_id" || k == "chat_agent_id" || k == "chat_agent_name" {
				if s, okStr := v.(string); okStr && strings.TrimSpace(s) == "" {
					if !hasOrigStorage ||
						(k == "outpost_id" && !rawHasAny("outpost_id", "outpostId")) ||
						(k == "chat_agent_id" && !rawHasAny("chat_agent_id", "chatAgentId")) ||
						(k == "chat_agent_name" && !rawHasAny("chat_agent_name", "chatAgentName")) {
						continue
					}
				}
			}
			mergedMeta[k] = v
		}
		ad.Metadata = mergedMeta
	}
	if hasOrigStorage {
		// Avoid fabricating a mismatched FileName when updating an existing host-managed auth record.
		ad.FileName = ""
	}
	return ad, nil
}

// ToAuthData builds a sanitized AuthData entry for CPA (no raw tokens inside Metadata/Attributes).
func (c Credential) ToAuthData(existingID, fileName string) (abi.AuthData, error) {
	raw, err := c.MarshalStorage()
	if err != nil {
		return abi.AuthData{}, err
	}
	id := strings.TrimSpace(existingID)
	if id == "" {
		id = strings.TrimSpace(fileName)
	}
	if id == "" {
		id = sanitizeFilenamePart(c.Email)
		if id != "" {
			prov := c.NormalizedProvider()
			if prov != "" && prov != config.OAuthProviderSocial {
				if acct := sanitizeFilenamePart(c.EffectiveAWSAccountID()); acct != "" {
					id = ProviderID + "-" + prov + "-" + acct + "-" + id + ".json"
				} else {
					id = ProviderID + "-" + prov + "-" + id + ".json"
				}
			} else {
				id = ProviderID + "-" + id + ".json"
			}
		}
	}
	if id == "" {
		sum := sha256.Sum256([]byte(c.ClientInstanceID + "|" + c.RefreshToken + "|" + c.TenantURL + "|" + c.NormalizedProvider()))
		id = ProviderID + "-" + hex.EncodeToString(sum[:4]) + ".json"
	}

	if strings.TrimSpace(fileName) == "" {
		fileName = id
		if !strings.HasSuffix(strings.ToLower(fileName), ".json") {
			fileName += ".json"
		}
	}

	label := firstNonEmpty(c.Email, c.Name, c.ActorARN, "Amazon Quick ("+c.NormalizedProvider()+")")

	meta := map[string]any{
		"provider":           c.NormalizedProvider(),
		"build_stage":        c.NormalizedStage(),
		"region":             c.Region,
		"email":              c.Email,
		"name":               c.Name,
		"actor_arn":          c.ActorARN,
		"tenant_url":         c.TenantURL,
		"ws_host":            c.WSHost,
		"ws_path":            c.WSPath,
		"idc_region":         c.IDCRegion,
		"outpost_id":         c.OutpostID,
		"client_instance_id": c.ClientInstanceID,
		"user_role":          c.UserRole,
		"user_account_id":    c.UserAccountID,
		"aws_account_id":     c.EffectiveAWSAccountID(),
		"identity_id":        c.IdentityID,
	}
	if c.ChatAgentID != "" {
		meta["chat_agent_id"] = c.ChatAgentID
	}
	if c.ChatAgentName != "" {
		meta["chat_agent_name"] = c.ChatAgentName
	}
	if c.ProxyURL != "" {
		if pu, err := url.Parse(c.ProxyURL); err == nil && pu.User != nil {
			meta["proxy_url_configured"] = true
		}
	}
	if !c.ExpiresAt.IsZero() {
		meta["expired"] = c.ExpiresAt.UTC().Format(time.RFC3339)
	}

	attrs := map[string]string{
		"provider":           c.NormalizedProvider(),
		"build_stage":        c.NormalizedStage(),
		"idc_region":         c.IDCRegion,
		"tenant_url":         c.TenantURL,
		"ws_host":            c.WSHost,
		"ws_path":            c.WSPath,
		"client_instance_id": c.ClientInstanceID,
	}
	if c.Region != "" {
		attrs["region"] = c.Region
	}
	if acct := c.EffectiveAWSAccountID(); acct != "" {
		attrs["aws_account_id"] = acct
	}
	if c.OutpostID != "" {
		attrs["outpost_id"] = c.OutpostID
	}
	if c.ChatAgentID != "" {
		attrs["chat_agent_id"] = c.ChatAgentID
	}
	if c.ChatAgentName != "" {
		attrs["chat_agent_name"] = c.ChatAgentName
	}
	if c.ProxyURL != "" {
		if strings.EqualFold(strings.TrimSpace(c.ProxyURL), "direct") {
			attrs["proxy_url"] = "direct"
		} else if pu, err := url.Parse(c.ProxyURL); err == nil && pu.User != nil {
			attrs["proxy_url_configured"] = "true"
		} else {
			attrs["proxy_url"] = c.ProxyURL
		}
	}

	nextRefresh := time.Time{}
	if c.RefreshToken != "" {
		minNext := time.Now().UTC().Add(30 * time.Second)
		if c.ExpiresAt.IsZero() {
			// Ensure credentials imported without expires_at / opaque access_token still trigger
			// CPA host's auth.refresh scheduler so rotated refresh_tokens persist to disk.
			nextRefresh = minNext
		} else {
			nextRefresh = c.ExpiresAt.Add(-5 * time.Minute)
			if nextRefresh.Before(minNext) {
				nextRefresh = minNext
			}
		}
	}

	adProxy := c.ProxyURL
	if strings.EqualFold(strings.TrimSpace(adProxy), "direct") {
		adProxy = ""
	}
	return abi.AuthData{
		Provider:         ProviderID,
		ID:               id,
		FileName:         fileName,
		Label:            label,
		ProxyURL:         adProxy,
		StorageJSON:      raw,
		Metadata:         meta,
		Attributes:       attrs,
		NextRefreshAfter: nextRefresh,
	}, nil
}

// DecodeJWTClaims parses the unverified payload section of a JWT.
func DecodeJWTClaims(token string) (map[string]any, bool) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) < 2 {
		return nil, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		// Tolerate padded base64url segments as well.
		padded := parts[1] + strings.Repeat("=", (4-len(parts[1])%4)%4)
		raw, err = base64.URLEncoding.DecodeString(padded)
		if err != nil {
			return nil, false
		}
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		return nil, false
	}
	return claims, true
}

func firstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func firstInt64(m map[string]any, keys ...string) int64 {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			switch n := v.(type) {
			case float64:
				return int64(n)
			case int64:
				return n
			case int:
				return int64(n)
			}
		}
	}
	return 0
}

func firstTime(m map[string]any, keys ...string) (time.Time, bool) {
	for _, k := range keys {
		v, ok := m[k]
		if !ok || v == nil {
			continue
		}
		switch t := v.(type) {
		case string:
			t = strings.TrimSpace(t)
			if t == "" {
				continue
			}
			for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05Z"} {
				if parsed, err := time.Parse(layout, t); err == nil {
					return parsed.UTC(), true
				}
			}
		case float64:
			if t > 0 {
				return time.Unix(int64(t), 0).UTC(), true
			}
		}
	}
	return time.Time{}, false
}

func stringClaim(m map[string]any, key string) string {
	if s, ok := m[key].(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func int64Claim(m map[string]any, key string) int64 {
	if f, ok := m[key].(float64); ok {
		return int64(f)
	}
	return 0
}

func sanitizeFilenamePart(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		case r == '@':
			b.WriteByte('_')
		default:
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-._")
}

// CanInheritCachedChatAgent reports whether cached's ChatAgentID/ChatAgentName may safely be
// inherited onto a credential whose ChatAgentID is empty and whose ChatAgentName is dstChatAgentName.
func CanInheritCachedChatAgent(dstChatAgentName string, cached Credential, targetAWSAccountID string) bool {
	if strings.TrimSpace(cached.ChatAgentID) == "" || strings.TrimSpace(cached.ChatAgentName) == "" {
		return false
	}
	if !ChatAgentMatchesAccount(cached.ChatAgentID, targetAWSAccountID) {
		return false
	}
	dstName := strings.TrimSpace(dstChatAgentName)
	return dstName == "" || strings.EqualFold(dstName, strings.TrimSpace(cached.ChatAgentName))
}

// ReconcileChatAgentFromAuthoritative applies authoritative disk/caller ChatAgent fields onto dst.
// Non-empty authCred.ChatAgentID overwrites dst; empty authCred.ChatAgentID clears dst.ChatAgentID
// when dst.ChatAgentName is empty OR when authCred.ChatAgentName specifies a different non-empty name.
func ReconcileChatAgentFromAuthoritative(dst *Credential, authCred Credential) bool {
	if dst == nil {
		return false
	}
	if strings.TrimSpace(authCred.ChatAgentID) != "" {
		if dst.ChatAgentID != authCred.ChatAgentID || dst.ChatAgentName != authCred.ChatAgentName {
			dst.ChatAgentID = authCred.ChatAgentID
			dst.ChatAgentName = authCred.ChatAgentName
			return true
		}
		return false
	}
	authName := strings.TrimSpace(authCred.ChatAgentName)
	dstName := strings.TrimSpace(dst.ChatAgentName)
	if authName != "" {
		if !strings.EqualFold(authName, dstName) {
			changed := dst.ChatAgentID != "" || dst.ChatAgentName != authCred.ChatAgentName
			dst.ChatAgentID = ""
			dst.ChatAgentName = authCred.ChatAgentName
			return changed
		}
		if dst.ChatAgentName != authCred.ChatAgentName {
			dst.ChatAgentName = authCred.ChatAgentName
			return true
		}
		return false
	}
	if dstName == "" && dst.ChatAgentID != "" {
		dst.ChatAgentID = ""
		return true
	}
	return false
}
