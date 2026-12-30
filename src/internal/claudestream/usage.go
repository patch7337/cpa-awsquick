package claudestream

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
)

// UsageSnapshot captures one deduplicated upstream usage frame across all 24 known
// AWS Quick / AIDP / Gateway snake_case and camelCase token field variants plus cost.
type UsageSnapshot struct {
	InputTokens          int
	OutputTokens         int
	CacheReadTokens      int
	CacheWriteTokens     int
	CostUSD              float64
	ResolvedModel        string
	SkippedDuplicateStep bool
}

// UsageAccumulator tracks per-step usage snapshots across multi-substep turns,
// deduplicates frames sharing the same (step/substep/message_id or __anon__, token tuple),
// and distinguishes per-step cost_usd (additive) from cumulative total_cost_usd (max).
type UsageAccumulator struct {
	seen            map[string]float64 // tokenTupleKey -> highest cost already applied
	ResolvedModel   string
	InputTokens     int
	OutputTokens    int
	CacheRead       int
	CacheWrite      int
	stepCostSum     float64
	maxTotalCostUSD float64
	TotalCostUSD    float64
}

func NewUsageAccumulator() *UsageAccumulator {
	return &UsageAccumulator{seen: make(map[string]float64)}
}

type rawUsagePayload struct {
	MessageID            string  `json:"message_id"`
	MessageIDCamel       string  `json:"messageId"`
	StepID               string  `json:"step_id"`
	StepIDCamel          string  `json:"stepId"`
	SubstepID            string  `json:"substep_id"`
	SubstepIDCamel       string  `json:"substepId"`
	Model                string  `json:"model"`
	ModelID              string  `json:"model_id"`
	ModelIDCamel         string  `json:"modelId"`
	ResolvedModelID      string  `json:"resolved_model_id"`
	ResolvedModelCamel   string  `json:"resolvedModelId"`
	ServedModelID        string  `json:"served_model_id"`
	ServedModelCamel     string  `json:"servedModelId"`
	InputTokens          int     `json:"input_tokens"`
	OutputTokens         int     `json:"output_tokens"`
	CacheReadTokens      int     `json:"cache_read_input_tokens"`
	CacheReadShort       int     `json:"cache_read_tokens"`
	CacheReadAltSnake    int     `json:"cache_read"`
	CacheWriteInput      int     `json:"cache_creation_input_tokens"`
	CacheWriteInputSnake int     `json:"cache_write_input_tokens"`
	CacheWriteShort      int     `json:"cache_write_tokens"`
	CacheWriteAltSnake   int     `json:"cache_write"`
	Input                int     `json:"inputTokens"`
	Output               int     `json:"outputTokens"`
	CacheRead            int     `json:"cacheReadInputTokens"`
	CacheReadAlt         int     `json:"cacheReadTokens"`
	CacheWrite           int     `json:"cacheWriteInputTokens"`
	CacheWriteAlt        int     `json:"cacheWriteTokens"`
	PromptTokens         int     `json:"prompt_tokens"`
	CompletionTokens     int     `json:"completion_tokens"`
	CostUSD              float64 `json:"cost_usd"`
	CostUSDCamel         float64 `json:"costUsd"`
	TotalCostUSD         float64 `json:"total_cost_usd"`
	TotalCostCamel       float64 `json:"totalCostUsd"`
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func firstPositive(vals ...int) int {
	for _, v := range vals {
		if v > 0 {
			return v
		}
	}
	return 0
}

func firstPositiveFloat(vals ...float64) float64 {
	for _, v := range vals {
		if v > 0 {
			return v
		}
	}
	return 0
}

// Absorb parses a raw usage frame payload and returns a deduplicated UsageSnapshot.
func (u *UsageAccumulator) Absorb(payload json.RawMessage, fallbackMessageID, fallbackModel string) UsageSnapshot {
	if u == nil {
		return UsageSnapshot{}
	}
	if u.seen == nil {
		u.seen = make(map[string]float64)
	}
	var raw rawUsagePayload
	if json.Unmarshal(payload, &raw) != nil {
		if rm := strings.TrimSpace(fallbackModel); rm != "" {
			u.ResolvedModel = rm
		}
		return UsageSnapshot{ResolvedModel: u.ResolvedModel}
	}
	rm := firstNonEmpty(
		raw.ResolvedModelID, raw.ResolvedModelCamel,
		raw.ServedModelID, raw.ServedModelCamel,
		raw.ModelID, raw.ModelIDCamel,
		raw.Model, fallbackModel,
	)
	if rm != "" {
		u.ResolvedModel = rm
	}
	inT := firstPositive(raw.InputTokens, raw.Input, raw.PromptTokens)
	outT := firstPositive(raw.OutputTokens, raw.Output, raw.CompletionTokens)
	crT := firstPositive(raw.CacheReadTokens, raw.CacheReadShort, raw.CacheReadAltSnake, raw.CacheRead, raw.CacheReadAlt)
	cwT := firstPositive(raw.CacheWriteInput, raw.CacheWriteInputSnake, raw.CacheWriteShort, raw.CacheWriteAltSnake, raw.CacheWrite, raw.CacheWriteAlt)
	stepCost := firstPositiveFloat(raw.CostUSD, raw.CostUSDCamel)
	cumCost := firstPositiveFloat(raw.TotalCostUSD, raw.TotalCostCamel)
	reportedCost := firstPositiveFloat(cumCost, stepCost)

	if cumCost > u.maxTotalCostUSD {
		u.maxTotalCostUSD = cumCost
	}

	dedupeKey := firstNonEmpty(raw.SubstepID, raw.SubstepIDCamel, raw.StepID, raw.StepIDCamel, raw.MessageID, raw.MessageIDCamel, fallbackMessageID)
	if dedupeKey == "" {
		dedupeKey = "__anon__"
	}
	sig := fmt.Sprintf("%s:%d:%d:%d:%d", dedupeKey, inT, outT, crT, cwT)
	if prevStepCost, dup := u.seen[sig]; dup {
		// Same token tuple already counted: only absorb any incremental per-step cost.
		if stepCost > prevStepCost {
			u.stepCostSum += stepCost - prevStepCost
			u.seen[sig] = stepCost
		}
		u.refreshTotalCost()
		return UsageSnapshot{
			InputTokens:          inT,
			OutputTokens:         outT,
			CacheReadTokens:      crT,
			CacheWriteTokens:     cwT,
			CostUSD:              reportedCost,
			ResolvedModel:        rm,
			SkippedDuplicateStep: true,
		}
	}
	u.seen[sig] = stepCost
	if inT > u.InputTokens {
		u.InputTokens = inT
	}
	u.OutputTokens += outT
	if crT > u.CacheRead {
		u.CacheRead = crT
	}
	if cwT > u.CacheWrite {
		u.CacheWrite = cwT
	}
	if stepCost > 0 {
		u.stepCostSum += stepCost
	}
	u.refreshTotalCost()
	return UsageSnapshot{
		InputTokens:      inT,
		OutputTokens:     outT,
		CacheReadTokens:  crT,
		CacheWriteTokens: cwT,
		CostUSD:          reportedCost,
		ResolvedModel:    rm,
	}
}

func (u *UsageAccumulator) refreshTotalCost() {
	if u.maxTotalCostUSD > u.stepCostSum {
		u.TotalCostUSD = u.maxTotalCostUSD
	} else {
		u.TotalCostUSD = u.stepCostSum
	}
}

// UsageMeasurements returns CPA host-compatible billing measurements when cost data is known.
func (u *UsageAccumulator) UsageMeasurements() []abi.UsageMeasurement {
	if u == nil || u.TotalCostUSD <= 0 {
		return nil
	}
	v := u.TotalCostUSD
	return []abi.UsageMeasurement{
		{
			Name:  "cost_usd",
			Value: &v,
			Unit:  "usd",
		},
	}
}

// ExtractUpstreamStopReason normalizes upstream stop_reason / finish_reason / reason values
// to canonical Anthropic stop reasons ("max_tokens", "refusal", "stop_sequence", "pause_turn", or "").
func ExtractUpstreamStopReason(payload map[string]any) string {
	sr, _ := ExtractUpstreamStopReasonExplicit(payload)
	return sr
}

// ExtractUpstreamStopReasonExplicit returns both the canonical Anthropic stop reason and
// whether payload explicitly carried a recognized stop reason (so explicit "end_turn"/"stop"
// resets prior sub-step stop reasons, while unknown lifecycle labels like "completed"/"ok"
// do not silently wipe a prior "max_tokens" or "refusal").
func ExtractUpstreamStopReasonExplicit(payload map[string]any) (canonical string, hasExplicit bool) {
	if len(payload) == 0 {
		return "", false
	}
	var rawOrig string
	for _, k := range []string{"stop_reason", "stopReason", "finish_reason", "finishReason", "reason"} {
		if s, ok := payload[k].(string); ok && strings.TrimSpace(s) != "" {
			rawOrig = strings.TrimSpace(s)
			break
		}
	}
	if rawOrig == "" {
		return "", false
	}
	raw := strings.ToLower(rawOrig)
	switch raw {
	case "end_turn", "endturn", "stop", "tool_use", "tooluse":
		return "", true
	case "max_tokens", "max_output_tokens", "length", "model_context_window_exceeded", "context_length_exceeded":
		return "max_tokens", true
	case "refusal", "guardrail_intervened", "guardrail_blocked", "content_filtered", "content_filter":
		return "refusal", true
	case "stop_sequence":
		return "stop_sequence", true
	case "pause_turn":
		return "pause_turn", true
	default:
		if IsGuardrailRefusal(rawOrig) {
			return "refusal", true
		}
		if strings.Contains(raw, "max_token") || strings.Contains(raw, "context_window") {
			return "max_tokens", true
		}
		return "", false
	}
}

// NormalizeSafetyCode splits s across separators and camelCase boundaries into lowercase
// snake_case and compact (separator-free) forms shared across safety/auth/forbidden classifiers.
func NormalizeSafetyCode(s string) (snake string, compact string) {
	toks := SplitCodeTokens(s)
	if len(toks) == 0 {
		return "", ""
	}
	return strings.Join(toks, "_"), strings.Join(toks, "")
}

// HasStandaloneDLPToken reports whether a normalized snake_case code contains an explicit
// word-bounded `dlp` token (avoiding substring false positives such as `addlp`).
func HasStandaloneDLPToken(snake string) bool {
	return hasStandaloneWordToken(snake, "dlp")
}

// HasExplicitDLPMarker reports whether a normalized (snake, compact) pair carries either a
// standalone `dlp` token or a compact DLP policy compound (`dlppolicy`, `dlpblocked`,
// `dlpdenied`, `dlpviolation`).
func HasExplicitDLPMarker(snake, compact string) bool {
	if HasStandaloneDLPToken(snake) {
		return true
	}
	for _, pat := range []string{"dlppolicy", "dlpblocked", "dlpdenied", "dlpviolation"} {
		if strings.Contains(compact, pat) {
			return true
		}
	}
	return false
}

func hasStandaloneWordToken(snake, word string) bool {
	return snake == word || strings.HasPrefix(snake, word+"_") || strings.HasSuffix(snake, "_"+word) || strings.Contains(snake, "_"+word+"_")
}

func hasStrongContentSafetyForForbidden(snake, compact string) bool {
	if HasExplicitDLPMarker(snake, compact) {
		return true
	}
	for _, anchor := range []string{"guardrail", "content_filter", "content_policy_violation", "built_in"} {
		if strings.Contains(snake, anchor) {
			return true
		}
	}
	for _, anchor := range []string{"contentfilter", "contentpolicyviolation", "builtin"} {
		if strings.Contains(compact, anchor) {
			return true
		}
	}
	return false
}

func hasExplicitForbiddenPolicyExclusion(snake, compact string) bool {
	// IAM/RBAC denials (`access_denied`, `permission_denied`, `iam_*`, `authz_*`) take
	// precedence over DLP (locked by v0930 `permission denied: dlp_policy` -> 403), while bare
	// `forbidden` defers to explicit DLP/guardrail/content_filter/built_in markers.
	for _, pat := range []string{
		"access_denied", "permission_denied",
		"access_policy_denied", "access_policy_blocked", "access_policy_violation",
		"permission_policy_denied", "permission_policy_blocked", "permission_policy_violation",
		"iam_policy_denied", "iam_policy_blocked", "iam_policy_violation",
		"authz_policy_denied", "authz_policy_blocked", "authz_policy_violation",
	} {
		if strings.Contains(snake, pat) {
			return true
		}
	}
	for _, pat := range []string{
		"accessdenied", "permissiondenied",
		"accesspolicydenied", "accesspolicyblocked", "accesspolicyviolation",
		"permissionpolicydenied", "permissionpolicyblocked", "permissionpolicyviolation",
		"iampolicydenied", "iampolicyblocked", "iampolicyviolation",
		"authzpolicydenied", "authzpolicyblocked", "authzpolicyviolation",
	} {
		if strings.Contains(compact, pat) {
			return true
		}
	}
	if strings.HasPrefix(snake, "iam_") || strings.HasPrefix(snake, "authz_") {
		return true
	}
	return hasStandaloneWordToken(snake, "forbidden") && !hasStrongContentSafetyForForbidden(snake, compact)
}

func hasContentSafetyAnchor(raw string) bool {
	snake, compact := NormalizeSafetyCode(raw)
	if snake == "" {
		return false
	}
	if hasExplicitForbiddenPolicyExclusion(snake, compact) {
		return false
	}
	// Only suppress safety anchors on explicit authentication-failure phrase prefixes
	// (never bare `token_` / `auth_` / `cred_` / `credential` which collide with DLP codes
	// such as `token_dlp_policy` or `credential_leak_dlp_policy`).
	for _, pfx := range []string{
		"expired_token", "invalid_token", "token_expired", "token_invalid", "token_validation",
		"expired_jwt", "invalid_jwt", "jwt_expired", "jwt_invalid", "jwt_validation",
		"auth_exception", "auth_failed", "auth_error", "authn_",
		"authentication_failed", "authentication_error",
		"oauth_", "oidc_", "sso_",
		"invalid_signature", "expired_signature", "signature_invalid", "signature_expired",
		"signature_does_not_match", "bad_signature",
		"cred_expired", "cred_invalid", "credential_expired", "credential_invalid",
		"credentials_expired", "credentials_invalid", "invalid_credential", "expired_credential",
		"unauthorized", "unauthenticated",
	} {
		if strings.HasPrefix(snake, pfx) {
			return false
		}
	}
	for _, pfx := range []string{
		"expiredtoken", "invalidtoken", "tokenexpired", "tokeninvalid", "tokenvalidation",
		"expiredjwt", "invalidjwt", "jwtexpired", "jwtinvalid", "jwtvalidation",
		"authexception", "authfailed", "autherror", "authenticationfailed", "authenticationerror",
		"invalidsignature", "expiredsignature", "signatureinvalid", "signatureexpired",
		"signaturedoesnotmatch", "badsignature",
		"credexpired", "credinvalid", "credentialexpired", "credentialinvalid",
		"credentialsexpired", "credentialsinvalid", "invalidcredential", "expiredcredential",
	} {
		if strings.HasPrefix(compact, pfx) {
			return false
		}
	}
	// Explicit DLP markers win over bare token_/auth_/cred_/credential prefixes and
	// namespaced auth phrases so `token_dlp_policy`, `auth_token_dlp_blocked`,
	// `credential_leak_dlp_policy`, `dlp_policy_token_leak`, and `token_dlpblocked`
	// stay DLP/guardrail refusals.
	if HasExplicitDLPMarker(snake, compact) {
		return true
	}
	// Namespaced multi-token authentication-failure phrases (e.g. `gateway_invalid_token_policy_denied`,
	// `org_expired_token_guardrail`, `org_token_policy_denied`) suppress non-DLP safety anchors
	// without colliding with `policy_violation_token_leak`.
	for _, phrase := range []string{
		"expired_token", "invalid_token", "token_expired", "token_invalid", "token_validation",
		"expired_jwt", "invalid_jwt", "jwt_expired", "jwt_invalid", "jwt_validation",
		"auth_exception", "auth_failed", "auth_error",
		"authentication_failed", "authentication_error",
		"invalid_signature", "expired_signature", "signature_invalid", "signature_expired",
		"signature_does_not_match", "bad_signature",
		"cred_expired", "cred_invalid", "credential_expired", "credential_invalid",
		"credentials_expired", "credentials_invalid", "invalid_credential", "expired_credential",
		"unauthorized", "unauthenticated",
		"token_policy_denied", "token_content_filter",
	} {
		if strings.Contains(snake, phrase) {
			return false
		}
	}
	for _, phrase := range []string{
		"expiredtoken", "invalidtoken", "tokenexpired", "tokeninvalid", "tokenvalidation",
		"expiredjwt", "invalidjwt", "jwtexpired", "jwtinvalid", "jwtvalidation",
		"authexception", "authfailed", "autherror", "authenticationfailed", "authenticationerror",
		"invalidsignature", "expiredsignature", "signatureinvalid", "signatureexpired",
		"signaturedoesnotmatch", "badsignature",
		"credexpired", "credinvalid", "credentialexpired", "credentialinvalid",
		"credentialsexpired", "credentialsinvalid", "invalidcredential", "expiredcredential",
		"tokenpolicydenied", "tokencontentfilter",
	} {
		if strings.Contains(compact, phrase) {
			return false
		}
	}
	// Bare token/auth prefixes suppress non-DLP safety words so `token_policy_denied` and
	// `token_content_filter` remain 401 auth errors.
	for _, bare := range []string{"token_", "auth_", "cred_", "credential"} {
		if strings.HasPrefix(snake, bare) {
			return false
		}
	}
	for _, anchor := range []string{
		"guardrail",
		"content_filter",
		"content_policy_violation",
		"policy_violation", "policy_denied", "policy_blocked",
		"safety_block", "moderation",
	} {
		if strings.Contains(snake, anchor) {
			return true
		}
	}
	return false
}

// SplitCodeTokens splits an identifier/code across non-alphanumeric separators and
// camelCase boundaries into lowercase tokens for exact word-level classification.
func SplitCodeTokens(s string) []string {
	var tokens []string
	var cur []byte
	flush := func() {
		if len(cur) > 0 {
			tokens = append(tokens, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isUpper := c >= 'A' && c <= 'Z'
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if !isUpper && !isLower && !isDigit {
			flush()
			continue
		}
		if isUpper && len(cur) > 0 {
			prev := cur[len(cur)-1]
			prevLowerOrDigit := (prev >= 'a' && prev <= 'z') || (prev >= '0' && prev <= '9')
			nextLower := i+1 < len(s) && s[i+1] >= 'a' && s[i+1] <= 'z'
			if prevLowerOrDigit || nextLower {
				flush()
			}
		}
		cur = append(cur, c)
	}
	flush()
	return tokens
}

// IsExplicitServiceNonRefusalCode reports service/availability/throttle/quota codes that
// must never be classified as guardrail refusals, 403s, or client 400 request errors.
func IsExplicitServiceNonRefusalCode(codeOrReason string) bool {
	snake, compact := NormalizeSafetyCode(codeOrReason)
	if snake == "" {
		return false
	}
	for _, pat := range []string{
		"unavailable", "timeout", "timed_out",
		"rate_limit", "throttl", "too_many_requests",
		"quota", "limit_reached", "usage_limit",
		"insufficient_quota", "subscription_expired",
	} {
		if strings.Contains(snake, pat) {
			return true
		}
	}
	for _, pat := range []string{
		"timedout", "ratelimit", "toomanyrequests",
		"limitreached", "usagelimit", "insufficientquota", "subscriptionexpired",
	} {
		if strings.Contains(compact, pat) {
			return true
		}
	}
	return false
}

// IsExplicitForbiddenCode reports IAM / access / permission denial codes that belong to
// HTTP 403 ErrorCodeForbidden (and must never be swallowed as guardrail refusals or 400s).
func IsExplicitForbiddenCode(codeOrReason string) bool {
	if strings.TrimSpace(codeOrReason) == "" || IsExplicitServiceNonRefusalCode(codeOrReason) || hasContentSafetyAnchor(codeOrReason) {
		return false
	}
	snake, compact := NormalizeSafetyCode(codeOrReason)
	return hasExplicitForbiddenPolicyExclusion(snake, compact)
}

// IsExplicitAuthnFailurePhrase matches explicit multi-token authentication-failure phrases
// suitable for free-form message text without falsely rejecting prose that happens to mention
// words like "token", "credential", "signature", or "auth".
func IsExplicitAuthnFailurePhrase(text string) bool {
	if strings.TrimSpace(text) == "" {
		return false
	}
	snake, compact := NormalizeSafetyCode(text)
	// Explicit DLP markers take precedence over auth-failure phrases (e.g. `dlp_policy: unauthorized`
	// or `dlp_policy_unauthorized`) so DLP blocks never trigger 401 credential refresh/rotation.
	if HasExplicitDLPMarker(snake, compact) {
		return false
	}
	for _, pat := range []string{
		"unauthorized", "unauthenticated",
		"signature_invalid", "invalid_signature", "signature_expired", "expired_signature",
		"signature_does_not_match", "bad_signature",
	} {
		if strings.Contains(snake, pat) {
			return true
		}
	}
	for _, pat := range []string{
		"invalidsignature", "signatureinvalid", "expiredsignature", "signatureexpired",
		"signaturedoesnotmatch", "badsignature",
	} {
		if strings.Contains(compact, pat) {
			return true
		}
	}
	if hasContentSafetyAnchor(text) {
		return false
	}
	for _, pat := range []string{
		"token_validation", "jwt_validation",
		"expired_token", "invalid_token", "token_expired", "token_invalid",
		"invalid_jwt", "jwt_invalid", "jwt_expired", "expired_jwt",
		"auth_exception", "auth_error", "authentication_failed", "authentication_error", "auth_failed",
		"credential_expired", "credential_invalid", "credentials_expired", "credentials_invalid",
		"invalid_credential", "expired_credential",
		"cred_expired", "cred_invalid",
		"token_policy_denied", "token_content_filter",
	} {
		if strings.Contains(snake, pat) {
			return true
		}
	}
	for _, pat := range []string{
		"tokenvalidation", "jwtvalidation",
		"expiredtoken", "invalidtoken", "tokenexpired", "tokeninvalid",
		"invalidjwt", "jwtinvalid", "jwtexpired", "expiredjwt",
		"authexception", "autherror", "authenticationfailed", "authenticationerror", "authfailed",
		"credentialexpired", "credentialinvalid", "credentialsexpired", "credentialsinvalid",
		"invalidcredential", "expiredcredential",
		"tokenpolicydenied", "tokencontentfilter",
	} {
		if strings.Contains(compact, pat) {
			return true
		}
	}
	return false
}

// IsExplicitAuthnCode reports token/auth/JWT/credential/signature validation codes that
// belong to HTTP 401 ErrorCodeUnauthorized without over-matching DLP codes such as
// `dlp_policy_token_leak` / `org_dlp_policy_token_leak` or prose words such as `author`.
func IsExplicitAuthnCode(codeOrReason string) bool {
	trimmed := strings.TrimSpace(codeOrReason)
	if trimmed == "" {
		return false
	}
	if IsExplicitAuthnFailurePhrase(trimmed) {
		return true
	}
	if hasContentSafetyAnchor(trimmed) {
		return false
	}
	for _, tok := range SplitCodeTokens(trimmed) {
		switch tok {
		case "token", "auth", "authn", "authentication", "oauth", "oidc", "sso", "jwt", "cred", "credential", "credentials", "signature":
			return true
		}
	}
	return false
}

// IsGuardrailRefusal reports whether a terminal error code/reason represents a guardrail or
// content-filter refusal that should map to Anthropic stop_reason="refusal".
func IsGuardrailRefusal(codeOrReason string) bool {
	lc := strings.ToLower(strings.TrimSpace(codeOrReason))
	if lc == "" {
		return false
	}
	if lc == "refusal" {
		return true
	}
	if IsExplicitServiceNonRefusalCode(lc) || IsExplicitForbiddenCode(lc) || IsExplicitAuthnCode(codeOrReason) {
		return false
	}
	snake, compact := NormalizeSafetyCode(codeOrReason)
	if HasExplicitDLPMarker(snake, compact) {
		return true
	}
	for _, pat := range []string{
		"guardrail", "content_filter", "content_policy_violation",
		"dlp_policy", "dlp_blocked", "dlp_denied", "dlp_violation",
		"policy_violation", "policy_denied", "policy_blocked",
		"safety_block", "moderation",
	} {
		if strings.Contains(snake, pat) {
			return true
		}
	}
	for _, pat := range []string{
		"contentfilter", "contentpolicyviolation",
		"dlppolicy", "dlpblocked", "dlpdenied", "dlpviolation",
		"policyviolation", "policydenied", "policyblocked",
		"safetyblock",
	} {
		if strings.Contains(compact, pat) {
			return true
		}
	}
	return false
}
