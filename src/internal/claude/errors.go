package claude

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/claudestream"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
)

func isNonRefusalHTTPStatus(status int) bool {
	return status == http.StatusUnauthorized ||
		status == http.StatusPaymentRequired ||
		status == http.StatusForbidden ||
		status == http.StatusTooManyRequests ||
		status >= 500
}

func isExplicitNonRefusalCode(code string) bool {
	return claudestream.IsExplicitServiceNonRefusalCode(code) ||
		claudestream.IsExplicitForbiddenCode(code) ||
		claudestream.IsExplicitAuthnCode(code)
}

func isExplicitNonRefusalMsg(msg string) bool {
	trimmed := strings.TrimSpace(msg)
	if trimmed == "" {
		return false
	}
	return claudestream.IsExplicitServiceNonRefusalCode(trimmed) ||
		claudestream.IsExplicitForbiddenCode(trimmed) ||
		claudestream.IsExplicitAuthnFailurePhrase(trimmed)
}

func hasStandaloneForbiddenToken(snake string) bool {
	return snake == "forbidden" || strings.HasPrefix(snake, "forbidden_") || strings.HasSuffix(snake, "_forbidden") || strings.Contains(snake, "_forbidden_")
}

func resolveNonRefusalEffCode(code, ft, msg string) string {
	if isPlaceholderErrorCode(code) && isExplicitNonRefusalMsg(msg) {
		if id := errorFieldIdentifier(msg); id != "" {
			return id
		}
		return ""
	}
	return firstNonEmptyStr(code, ft)
}

func shouldTreatAsNonRefusalMsg(code, msg string, st int) bool {
	if !isPlaceholderErrorCode(code) || !isExplicitNonRefusalMsg(msg) {
		return false
	}
	return st != http.StatusBadRequest || errorFieldIdentifier(msg) != ""
}

func parseHTTPStatusField(v any) int {
	n := intAny(v, 0)
	if n == 0 {
		if s := strAny(v); s != "" {
			if parsed, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
				n = parsed
			}
		}
	}
	if n >= 400 && n <= 599 {
		return n
	}
	return 0
}

func hasSafetyAnchorBlockingFuzzyForbidden(snake, compact string) bool {
	if claudestream.HasExplicitDLPMarker(snake, compact) {
		return true
	}
	for _, pat := range []string{"guardrail", "content_filter", "content_policy_violation", "built_in"} {
		if strings.Contains(snake, pat) {
			return true
		}
	}
	for _, pat := range []string{"contentfilter", "contentpolicyviolation", "builtin"} {
		if strings.Contains(compact, pat) {
			return true
		}
	}
	return false
}

func classifyExplicitServiceCode(code, msg string, retryAfter int) *abi.Error {
	snake, compact := claudestream.NormalizeSafetyCode(code)
	switch {
	case strings.Contains(snake, "quota") ||
		strings.Contains(snake, "limit_reached") ||
		strings.Contains(compact, "limitreached") ||
		strings.Contains(snake, "usage_limit") ||
		strings.Contains(compact, "usagelimit") ||
		strings.Contains(snake, "insufficient_quota") ||
		strings.Contains(compact, "insufficientquota") ||
		strings.Contains(snake, "subscription_expired") ||
		strings.Contains(compact, "subscriptionexpired"):
		return abi.NewError(abi.ErrorCodeCredentialQuota, abi.RedactText(firstNonEmptyStr(msg, code, "credential quota exhausted")), http.StatusPaymentRequired)
	case strings.Contains(snake, "rate_limit") ||
		strings.Contains(compact, "ratelimit") ||
		strings.Contains(snake, "throttl") ||
		strings.Contains(snake, "too_many_requests") ||
		strings.Contains(compact, "toomanyrequests"):
		err := abi.NewError(abi.ErrorCodeTransientRateLimit, abi.RedactText(firstNonEmptyStr(msg, code, "rate limited")), http.StatusTooManyRequests)
		if retryAfter > 0 {
			err.RetryAfterSeconds = retryAfter
		}
		return err
	default:
		return abi.NewError(abi.ErrorCodeTransientTransport, abi.RedactText(firstNonEmptyStr(msg, code, "upstream transport error")), http.StatusBadGateway)
	}
}

func classifyUpstreamError(code, msg string, status int, retryAfter int, emitted bool) *abi.Error {
	if emitted {
		clean := abi.RedactText(strings.TrimSpace(firstNonEmptyStr(msg, code, "upstream stream terminated before completion")))
		return abi.NewError(abi.ErrorCodeStreamTruncated, clean, http.StatusBadGateway)
	}

	lcCode := strings.ToLower(strings.TrimSpace(code))
	lcMsg := strings.ToLower(strings.TrimSpace(msg))
	combined := lcCode + " " + lcMsg

	// Explicit HTTP status codes take precedence before fuzzy message substring matching so
	// an HTTP 400 validation error mentioning words like "quota" or "unauthorized" is not
	// misclassified as a credential-level 401/402 failure.
	switch status {
	case http.StatusUnauthorized:
		return abi.NewError(abi.ErrorCodeUnauthorized, abi.RedactText(firstNonEmptyStr(msg, code, "unauthorized")), http.StatusUnauthorized)
	case http.StatusForbidden:
		return abi.NewError(abi.ErrorCodeForbidden, abi.RedactText(firstNonEmptyStr(msg, code, "forbidden")), http.StatusForbidden)
	case http.StatusPaymentRequired:
		return abi.NewError(abi.ErrorCodeCredentialQuota, abi.RedactText(firstNonEmptyStr(msg, code, "credential quota exhausted")), http.StatusPaymentRequired)
	case http.StatusTooManyRequests:
		err := abi.NewError(abi.ErrorCodeTransientRateLimit, abi.RedactText(firstNonEmptyStr(msg, code, "rate limited")), http.StatusTooManyRequests)
		if retryAfter > 0 {
			err.RetryAfterSeconds = retryAfter
		}
		return err
	case http.StatusBadRequest:
		// Explicit non-refusal error codes (not fuzzy message text and not guardrail_blocked)
		// still supersede HTTP 400 so e.g. {code:"access_denied",status:400} classifies as 403.
		if claudestream.IsExplicitServiceNonRefusalCode(code) {
			return classifyExplicitServiceCode(code, msg, retryAfter)
		}
		if claudestream.IsExplicitForbiddenCode(code) {
			return abi.NewError(abi.ErrorCodeForbidden, abi.RedactText(firstNonEmptyStr(msg, code, "forbidden")), http.StatusForbidden)
		}
		if claudestream.IsExplicitAuthnCode(code) {
			return abi.NewError(abi.ErrorCodeUnauthorized, abi.RedactText(firstNonEmptyStr(msg, code, "unauthorized")), http.StatusUnauthorized)
		}
		return abi.NewError(abi.ErrorCodeRequestScoped, abi.RedactText(firstNonEmptyStr(msg, code, "request rejected by upstream")), http.StatusBadRequest)
	}
	if status >= 500 && status <= 599 {
		return abi.NewError(abi.ErrorCodeTransientTransport, abi.RedactText(firstNonEmptyStr(msg, code, "upstream server error")), status)
	}

	// Explicit error codes take precedence over fuzzy message text even when status == 0
	// (WS error frames), preventing words like "unauthorized" or "limit" inside a message
	// from misclassifying explicit service/403/401/request-scoped codes.
	if claudestream.IsExplicitServiceNonRefusalCode(code) {
		return classifyExplicitServiceCode(code, msg, retryAfter)
	}
	if claudestream.IsExplicitForbiddenCode(code) {
		return abi.NewError(abi.ErrorCodeForbidden, abi.RedactText(firstNonEmptyStr(msg, code, "forbidden")), http.StatusForbidden)
	}
	if claudestream.IsExplicitAuthnCode(code) {
		return abi.NewError(abi.ErrorCodeUnauthorized, abi.RedactText(firstNonEmptyStr(msg, code, "unauthorized")), http.StatusUnauthorized)
	}
	if isExplicitRequestScopedCode(code) {
		return abi.NewError(abi.ErrorCodeRequestScoped, abi.RedactText(firstNonEmptyStr(msg, code, "request rejected by upstream")), http.StatusBadRequest)
	}

	snakeCombined, compactCombined := claudestream.NormalizeSafetyCode(combined)
	switch {
	case !claudestream.HasExplicitDLPMarker(snakeCombined, compactCombined) && (strings.Contains(snakeCombined, "unauthorized") ||
		strings.Contains(snakeCombined, "unauthenticated") ||
		strings.Contains(snakeCombined, "invalid_token") ||
		strings.Contains(compactCombined, "invalidtoken") ||
		strings.Contains(snakeCombined, "token_invalid") ||
		strings.Contains(compactCombined, "tokeninvalid") ||
		strings.Contains(compactCombined, "tokenvalidation") ||
		strings.Contains(snakeCombined, "token_validation") ||
		strings.Contains(compactCombined, "jwtvalidation") ||
		strings.Contains(snakeCombined, "jwt_validation") ||
		strings.Contains(snakeCombined, "invalid_jwt") ||
		strings.Contains(compactCombined, "invalidjwt") ||
		strings.Contains(snakeCombined, "jwt_invalid") ||
		strings.Contains(compactCombined, "jwtinvalid") ||
		strings.Contains(snakeCombined, "jwt_expired") ||
		strings.Contains(compactCombined, "jwtexpired") ||
		strings.Contains(snakeCombined, "expired_jwt") ||
		strings.Contains(compactCombined, "expiredjwt") ||
		strings.Contains(snakeCombined, "token_expired") ||
		strings.Contains(compactCombined, "tokenexpired") ||
		strings.Contains(snakeCombined, "expired_token") ||
		strings.Contains(compactCombined, "expiredtoken") ||
		strings.Contains(snakeCombined, "token_policy_denied") ||
		strings.Contains(compactCombined, "tokenpolicydenied") ||
		strings.Contains(snakeCombined, "token_content_filter") ||
		strings.Contains(compactCombined, "tokencontentfilter") ||
		strings.Contains(compactCombined, "authexception") ||
		strings.Contains(snakeCombined, "auth_exception") ||
		strings.Contains(snakeCombined, "auth_error") ||
		strings.Contains(compactCombined, "autherror") ||
		strings.Contains(snakeCombined, "auth_failed") ||
		strings.Contains(compactCombined, "authfailed") ||
		strings.Contains(snakeCombined, "authentication_failed") ||
		strings.Contains(compactCombined, "authenticationfailed") ||
		strings.Contains(snakeCombined, "authentication_error") ||
		strings.Contains(compactCombined, "authenticationerror") ||
		strings.Contains(snakeCombined, "cred_expired") ||
		strings.Contains(compactCombined, "credexpired") ||
		strings.Contains(snakeCombined, "cred_invalid") ||
		strings.Contains(compactCombined, "credinvalid") ||
		strings.Contains(snakeCombined, "credential_expired") ||
		strings.Contains(compactCombined, "credentialexpired") ||
		strings.Contains(snakeCombined, "credential_invalid") ||
		strings.Contains(compactCombined, "credentialinvalid") ||
		strings.Contains(snakeCombined, "credentials_expired") ||
		strings.Contains(compactCombined, "credentialsexpired") ||
		strings.Contains(snakeCombined, "credentials_invalid") ||
		strings.Contains(compactCombined, "credentialsinvalid") ||
		strings.Contains(snakeCombined, "invalid_credential") ||
		strings.Contains(compactCombined, "invalidcredential") ||
		strings.Contains(snakeCombined, "expired_credential") ||
		strings.Contains(compactCombined, "expiredcredential") ||
		strings.Contains(compactCombined, "signaturedoesnotmatch") ||
		strings.Contains(snakeCombined, "invalid_signature") ||
		strings.Contains(compactCombined, "invalidsignature") ||
		strings.Contains(snakeCombined, "signature_invalid") ||
		strings.Contains(compactCombined, "signatureinvalid") ||
		strings.Contains(snakeCombined, "expired_signature") ||
		strings.Contains(compactCombined, "expiredsignature") ||
		strings.Contains(snakeCombined, "signature_expired") ||
		strings.Contains(compactCombined, "signatureexpired") ||
		strings.Contains(snakeCombined, "bad_signature") ||
		strings.Contains(compactCombined, "badsignature")):
		return abi.NewError(abi.ErrorCodeUnauthorized, abi.RedactText(firstNonEmptyStr(msg, code, "unauthorized")), http.StatusUnauthorized)

	case strings.Contains(snakeCombined, "quota") ||
		strings.Contains(snakeCombined, "limit_reached") ||
		strings.Contains(compactCombined, "limitreached") ||
		strings.Contains(snakeCombined, "usage_limit") ||
		strings.Contains(compactCombined, "usagelimit") ||
		strings.Contains(snakeCombined, "insufficient_quota") ||
		strings.Contains(compactCombined, "insufficientquota") ||
		strings.Contains(snakeCombined, "subscription_expired") ||
		strings.Contains(compactCombined, "subscriptionexpired"):
		return abi.NewError(abi.ErrorCodeCredentialQuota, abi.RedactText(firstNonEmptyStr(msg, code, "credential quota exhausted")), http.StatusPaymentRequired)

	case strings.Contains(snakeCombined, "rate_limit") ||
		strings.Contains(compactCombined, "ratelimit") ||
		strings.Contains(snakeCombined, "throttl") ||
		strings.Contains(snakeCombined, "too_many_requests") ||
		strings.Contains(compactCombined, "toomanyrequests"):
		err := abi.NewError(abi.ErrorCodeTransientRateLimit, abi.RedactText(firstNonEmptyStr(msg, code, "rate limited")), http.StatusTooManyRequests)
		if retryAfter > 0 {
			err.RetryAfterSeconds = retryAfter
		}
		return err

	case strings.Contains(snakeCombined, "timeout") ||
		strings.Contains(snakeCombined, "timed_out") ||
		strings.Contains(compactCombined, "timedout") ||
		strings.Contains(snakeCombined, "unavailable"):
		return abi.NewError(abi.ErrorCodeTransientTransport, abi.RedactText(firstNonEmptyStr(msg, code, "upstream transport error")), http.StatusBadGateway)

	case (hasStandaloneForbiddenToken(snakeCombined) && !hasSafetyAnchorBlockingFuzzyForbidden(snakeCombined, compactCombined)) ||
		strings.Contains(snakeCombined, "access_denied") ||
		strings.Contains(compactCombined, "accessdenied") ||
		strings.Contains(snakeCombined, "access_policy_denied") ||
		strings.Contains(compactCombined, "accesspolicydenied") ||
		strings.Contains(snakeCombined, "access_policy_blocked") ||
		strings.Contains(compactCombined, "accesspolicyblocked") ||
		strings.Contains(snakeCombined, "access_policy_violation") ||
		strings.Contains(compactCombined, "accesspolicyviolation") ||
		strings.Contains(snakeCombined, "permission_denied") ||
		strings.Contains(compactCombined, "permissiondenied") ||
		strings.Contains(snakeCombined, "permission_policy_denied") ||
		strings.Contains(compactCombined, "permissionpolicydenied") ||
		strings.Contains(snakeCombined, "permission_policy_blocked") ||
		strings.Contains(compactCombined, "permissionpolicyblocked") ||
		strings.Contains(snakeCombined, "permission_policy_violation") ||
		strings.Contains(compactCombined, "permissionpolicyviolation") ||
		strings.Contains(snakeCombined, "iam_policy_denied") ||
		strings.Contains(compactCombined, "iampolicydenied") ||
		strings.Contains(snakeCombined, "iam_policy_blocked") ||
		strings.Contains(compactCombined, "iampolicyblocked") ||
		strings.Contains(snakeCombined, "iam_policy_violation") ||
		strings.Contains(compactCombined, "iampolicyviolation") ||
		strings.Contains(snakeCombined, "authz_policy_denied") ||
		strings.Contains(compactCombined, "authzpolicydenied") ||
		strings.Contains(snakeCombined, "authz_policy_blocked") ||
		strings.Contains(compactCombined, "authzpolicyblocked") ||
		strings.Contains(snakeCombined, "authz_policy_violation") ||
		strings.Contains(compactCombined, "authzpolicyviolation"):
		return abi.NewError(abi.ErrorCodeForbidden, abi.RedactText(firstNonEmptyStr(msg, code, "forbidden")), http.StatusForbidden)

	case strings.Contains(snakeCombined, "guardrail") ||
		strings.Contains(snakeCombined, "content_filter") ||
		strings.Contains(compactCombined, "contentfilter") ||
		strings.Contains(snakeCombined, "content_policy_violation") ||
		strings.Contains(compactCombined, "contentpolicyviolation") ||
		strings.Contains(snakeCombined, "dlp_policy") ||
		strings.Contains(compactCombined, "dlppolicy") ||
		strings.Contains(snakeCombined, "dlp_blocked") ||
		strings.Contains(compactCombined, "dlpblocked") ||
		strings.Contains(snakeCombined, "dlp_denied") ||
		strings.Contains(compactCombined, "dlpdenied") ||
		strings.Contains(snakeCombined, "dlp_violation") ||
		strings.Contains(compactCombined, "dlpviolation") ||
		strings.Contains(snakeCombined, "policy_violation") ||
		strings.Contains(compactCombined, "policyviolation") ||
		strings.Contains(snakeCombined, "policy_denied") ||
		strings.Contains(compactCombined, "policydenied") ||
		strings.Contains(snakeCombined, "policy_blocked") ||
		strings.Contains(compactCombined, "policyblocked") ||
		strings.Contains(snakeCombined, "safety_block") ||
		strings.Contains(compactCombined, "safetyblock") ||
		strings.Contains(snakeCombined, "moderation") ||
		strings.Contains(snakeCombined, "invalid_request") ||
		strings.Contains(snakeCombined, "validation") ||
		strings.Contains(snakeCombined, "context_length") ||
		strings.Contains(snakeCombined, "bad_request"):
		return abi.NewError(abi.ErrorCodeRequestScoped, abi.RedactText(firstNonEmptyStr(msg, code, "request rejected by upstream")), http.StatusBadRequest)

	default:
		st := status
		if st <= 0 {
			st = http.StatusBadGateway
		}
		return abi.NewError(abi.ErrorCodeTransientTransport, abi.RedactText(firstNonEmptyStr(msg, code, "upstream transport error")), st)
	}
}

func classifyTransportErr(err error, emitted bool) *abi.Error {
	if err == nil {
		return nil
	}
	var abiErr *abi.Error
	if errors.As(err, &abiErr) {
		if emitted && abiErr.Code != abi.ErrorCodeStreamTruncated {
			return abi.NewError(abi.ErrorCodeStreamTruncated, abiErr.Message, http.StatusBadGateway)
		}
		return abiErr
	}
	if !emitted && transport.IsConnectionLimitError(err) {
		abiErr := abi.NewError(abi.ErrorCodeTransientRateLimit, abi.RedactText(err.Error()), http.StatusTooManyRequests)
		abiErr.RetryAfterSeconds = 2
		return abiErr
	}
	var hsErr *transport.HandshakeError
	if errors.As(err, &hsErr) {
		return classifyUpstreamError("handshake_error", hsErr.Message, hsErr.StatusCode, 0, emitted)
	}
	if emitted {
		return abi.NewError(abi.ErrorCodeStreamTruncated, "stream interrupted: "+abi.RedactText(err.Error()), http.StatusBadGateway)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return abi.NewError(abi.ErrorCodeTransientTransport, abi.RedactText(err.Error()), http.StatusGatewayTimeout)
	}
	return abi.NewError(abi.ErrorCodeTransientTransport, abi.RedactText(err.Error()), http.StatusBadGateway)
}

func parseWSErrorPayload(raw json.RawMessage) (code, msg string, status int, retryAfter int) {
	return parseWSErrorFrame(transport.Frame{Payload: raw})
}

func parseWSErrorFrame(f transport.Frame) (code, msg string, status int, retryAfter int) {
	merged := make(map[string]any)
	mergeJSONObject(merged, f.Raw, "payload")
	mergeJSONObject(merged, f.Payload, "")

	code, msg, status, retryAfter = extractErrorFieldsRecursive(merged, 0)
	if status == 0 && code != "" {
		if n := parseHTTPStatusField(code); n > 0 {
			status = n
		}
	}
	if code == "" && msg == "" {
		snippet := strings.TrimSpace(string(f.Payload))
		if snippet == "" || snippet == "null" || snippet == "{}" {
			snippet = strings.TrimSpace(string(f.Raw))
		}
		snippet = strings.Join(strings.Fields(abi.RedactText(snippet)), " ")
		if len(snippet) > 240 {
			snippet = abi.TruncateUTF8(snippet, 240) + "..."
		}
		ft := strings.TrimSpace(f.Type)
		if ft == "" {
			ft = "error"
		}
		if snippet != "" {
			msg = ft + ": " + snippet
		} else {
			msg = "empty upstream " + ft + " frame"
		}
	}
	return code, msg, status, retryAfter
}

func mergeJSONObject(dst map[string]any, raw json.RawMessage, skipKey string) {
	if len(raw) == 0 {
		return
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return
	}
	mergeJSONMapNonEmpty(dst, m, skipKey)
}

func isEmptyErrorMergeValue(v any) bool {
	switch tv := v.(type) {
	case nil:
		return true
	case string:
		return strings.TrimSpace(tv) == ""
	case map[string]any:
		for _, sv := range tv {
			if !isEmptyErrorMergeValue(sv) {
				return false
			}
		}
		return true
	default:
		return false
	}
}

func isPlaceholderErrorCode(code string) bool {
	lc := strings.ToLower(strings.TrimSpace(code))
	return lc == "" || isGenericFrameType(lc) || lc == "turn_aborted" || isGuardrailBlockedFrame(lc)
}

func shouldPreferErrorCode(candidate, current string) bool {
	cand := strings.TrimSpace(candidate)
	cur := strings.TrimSpace(current)
	if cand == "" {
		return false
	}
	if isExplicitNonRefusalCode(cand) && !isExplicitNonRefusalCode(cur) {
		return true
	}
	if isPlaceholderErrorCode(cur) && !isPlaceholderErrorCode(cand) {
		return true
	}
	return false
}

func bestErrorCode(vals ...string) string {
	best := ""
	for _, v := range vals {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if best == "" || shouldPreferErrorCode(v, best) {
			best = v
		}
	}
	return best
}

func errorFieldIdentifier(rawErrField string) string {
	s := strings.TrimSpace(rawErrField)
	if s != "" && len(s) <= 64 && !strings.Contains(s, " ") {
		return s
	}
	return ""
}

func nonGenericTypeCode(m map[string]any, excludeGuardrail bool) string {
	t := strAny(m["type"])
	if t == "" || isGenericFrameType(t) {
		return ""
	}
	if excludeGuardrail && isGuardrailBlockedFrame(strings.ToLower(strings.TrimSpace(t))) {
		return ""
	}
	return t
}

func preserveNumericStatusFromValue(m map[string]any, v any) {
	if m == nil || v == nil {
		return
	}
	curSt := intAny(m["statusCode"], intAny(m["status_code"], intAny(m["status"], intAny(m["httpStatus"], intAny(m["http_status"], 0)))))
	if curSt != 0 {
		return
	}
	if n := parseHTTPStatusField(v); n > 0 {
		m["statusCode"] = n
	}
}

func preserveNumericStatusFromKeys(m map[string]any) {
	for _, ck := range []string{"error_code", "code", "errorCode"} {
		preserveNumericStatusFromValue(m, m[ck])
	}
}

func mergeJSONMapNonEmpty(dst, src map[string]any, skipKey string) {
	for k, v := range src {
		if skipKey != "" && k == skipKey {
			continue
		}
		if existing, exists := dst[k]; exists && !isEmptyErrorMergeValue(existing) {
			if dstSub, okD := existing.(map[string]any); okD {
				if srcSub, okS := v.(map[string]any); okS {
					mergeJSONMapNonEmpty(dstSub, srcSub, "")
				} else if vStr, okVS := v.(string); okVS {
					trimVS := strings.TrimSpace(vStr)
					if trimVS != "" && len(trimVS) <= 64 && !strings.Contains(trimVS, " ") {
						curCode := bestErrorCode(strAny(dstSub["error_code"]), strAny(dstSub["code"]), strAny(dstSub["errorCode"]), nonGenericTypeCode(dstSub, false))
						if shouldPreferErrorCode(trimVS, curCode) {
							preserveNumericStatusFromKeys(dstSub)
							dstSub["code"] = trimVS
							delete(dstSub, "error_code")
							delete(dstSub, "errorCode")
						}
					} else if trimVS != "" && isEmptyErrorMergeValue(dstSub["detail"]) {
						dstSub["detail"] = trimVS
					}
				}
				continue
			}
			if existingStr, okES := existing.(string); okES {
				if srcSub, okS := v.(map[string]any); okS {
					cloned := make(map[string]any, len(srcSub)+1)
					mergeJSONMapNonEmpty(cloned, srcSub, "")
					trimES := strings.TrimSpace(existingStr)
					curCode := bestErrorCode(strAny(cloned["error_code"]), strAny(cloned["code"]), strAny(cloned["errorCode"]), nonGenericTypeCode(cloned, false))
					if trimES != "" && len(trimES) <= 64 && !strings.Contains(trimES, " ") && shouldPreferErrorCode(trimES, curCode) {
						preserveNumericStatusFromKeys(cloned)
						cloned["code"] = trimES
						delete(cloned, "error_code")
						delete(cloned, "errorCode")
					} else if trimES != "" && isEmptyErrorMergeValue(cloned["detail"]) {
						cloned["detail"] = trimES
					}
					dst[k] = cloned
					continue
				}
			}
			if k == "code" || k == "error_code" || k == "errorCode" {
				if n := parseHTTPStatusField(existing); n > 0 {
					preserveNumericStatusFromValue(dst, existing)
					vStr, okVS := v.(string)
					if !okVS || isPlaceholderErrorCode(vStr) {
						continue
					}
				} else if existingStr, okES := existing.(string); okES {
					vStr, okVS := v.(string)
					if !okVS || !shouldPreferErrorCode(vStr, existingStr) {
						continue
					}
				}
			}
			if isEmptyErrorMergeValue(v) {
				continue
			}
		}
		if srcSub, okS := v.(map[string]any); okS {
			cloned := make(map[string]any, len(srcSub))
			mergeJSONMapNonEmpty(cloned, srcSub, "")
			dst[k] = cloned
			continue
		}
		dst[k] = v
	}
}

func extractErrorFieldsRecursive(m map[string]any, depth int) (code, msg string, status int, retryAfter int) {
	if m == nil || depth > 3 {
		return "", "", 0, 0
	}
	rawErrField := strAny(m["error"])
	code = bestErrorCode(strAny(m["error_code"]), strAny(m["code"]), strAny(m["errorCode"]), errorFieldIdentifier(rawErrField), nonGenericTypeCode(m, false))
	msg = firstNonEmptyStr(
		strAny(m["message"]),
		strAny(m["errorMessage"]),
		strAny(m["error_message"]),
		strAny(m["detail"]),
		strAny(m["reason"]),
		rawErrField,
	)
	status = intAny(m["statusCode"], intAny(m["status_code"], intAny(m["status"], intAny(m["httpStatus"], intAny(m["http_status"], 0)))))
	if status == 0 {
		for _, ck := range []string{"error_code", "code", "errorCode"} {
			if n := parseHTTPStatusField(m[ck]); n > 0 {
				status = n
				break
			}
		}
	}
	retryAfter = intAny(m["retry_after_seconds"], intAny(m["retryAfterSeconds"], intAny(m["retry_after"], intAny(m["retryAfter"], 0))))

	for _, nestedKey := range []string{"error", "detail", "data", "payload"} {
		if sub, ok := m[nestedKey].(map[string]any); ok {
			sc, sm, sst, sra := extractErrorFieldsRecursive(sub, depth+1)
			if shouldPreferErrorCode(sc, code) {
				code = sc
			} else {
				code = firstNonEmptyStr(code, sc)
			}
			msg = firstNonEmptyStr(msg, sm)
			if status == 0 {
				status = sst
			}
			if retryAfter == 0 {
				retryAfter = sra
			}
		}
	}
	if msg == "" && code != "" {
		msg = code
	}
	return code, msg, status, retryAfter
}

func isExplicitRequestScopedCode(rawCode string) bool {
	trimmed := strings.TrimSpace(rawCode)
	if trimmed == "" {
		return false
	}
	if isExplicitNonRefusalCode(trimmed) {
		return false
	}
	snake, compact := claudestream.NormalizeSafetyCode(trimmed)
	if claudestream.HasStandaloneDLPToken(snake) {
		return true
	}
	switch snake {
	case "content_filter", "content_filtered", "guardrail", "guardrail_blocked", "guardrail_intervention",
		"guardrail_policy",
		"dlp_policy", "dlp_blocked", "dlp_denied", "dlp_violation",
		"policy_violation", "policy_denied", "policy_blocked", "content_policy_violation",
		"safety_block", "safety_blocked",
		"moderation", "invalid_request", "invalid_request_error",
		"validation", "validation_error", "validation_exception", "request_validation_error",
		"context_length", "context_length_exceeded", "bad_request",
		"invalid_image", "invalid_image_url", "ssrf_blocked":
		return true
	}
	for _, pat := range []string{
		"content_filter", "content_policy_violation", "guardrail",
		"dlp_policy", "dlp_blocked", "dlp_denied", "dlp_violation",
		"policy_violation", "policy_denied", "policy_blocked",
		"safety_block", "invalid_request",
	} {
		if strings.Contains(snake, pat) {
			return true
		}
	}
	for _, pat := range []string{
		"contentfilter", "contentpolicyviolation",
		"dlppolicy", "dlpblocked", "dlpdenied", "dlpviolation",
		"policyviolation", "policydenied", "policyblocked",
		"safetyblock", "invalidrequest", "validationexception", "validationerror",
	} {
		if strings.Contains(compact, pat) {
			return true
		}
	}
	return false
}

func extractExplicitGuardrailRefusalFields(m map[string]any, depth int) (code, msg string) {
	if m == nil || depth > 3 {
		return "", ""
	}
	rawErrField := strAny(m["error"])
	code = bestErrorCode(strAny(m["error_code"]), strAny(m["code"]), strAny(m["errorCode"]), errorFieldIdentifier(rawErrField), nonGenericTypeCode(m, true))
	msg = firstNonEmptyStr(
		strAny(m["message"]),
		strAny(m["errorMessage"]),
		strAny(m["error_message"]),
		strAny(m["detail"]),
		strAny(m["reason"]),
		rawErrField,
	)
	for _, nestedKey := range []string{"error", "detail", "data", "payload"} {
		if sub, ok := m[nestedKey].(map[string]any); ok {
			sc, sm := extractExplicitGuardrailRefusalFields(sub, depth+1)
			if shouldPreferErrorCode(sc, code) {
				code = sc
			} else {
				code = firstNonEmptyStr(code, sc)
			}
			msg = firstNonEmptyStr(msg, sm)
		}
	}
	return code, msg
}

func isHardDeterministicGuardrailBlock(f transport.Frame) bool {
	merged := make(map[string]any)
	mergeJSONObject(merged, f.Raw, "payload")
	mergeJSONObject(merged, f.Payload, "")
	explicitCode, explicitMsg := extractExplicitGuardrailRefusalFields(merged, 0)
	_, _, st, _ := extractErrorFieldsRecursive(merged, 0)
	if st == 0 && explicitCode != "" {
		if n := parseHTTPStatusField(explicitCode); n > 0 {
			st = n
		}
	}
	if st == http.StatusBadRequest {
		return true
	}
	codeSnake, codeCompact := claudestream.NormalizeSafetyCode(explicitCode)
	msgSnake, msgCompact := claudestream.NormalizeSafetyCode(explicitMsg)
	if codeSnake == "guardrail_blocked" || codeCompact == "guardrailblocked" ||
		claudestream.HasExplicitDLPMarker(codeSnake, codeCompact) ||
		claudestream.HasExplicitDLPMarker(msgSnake, msgCompact) {
		return true
	}
	for _, pat := range []string{
		"dlp_policy", "dlp_blocked", "dlp_denied", "dlp_violation",
		"content_policy_violation",
		"policy_violation", "policy_denied", "policy_blocked",
		"safety_block",
	} {
		if strings.Contains(codeSnake, pat) || strings.Contains(msgSnake, pat) {
			return true
		}
	}
	for _, pat := range []string{
		"dlppolicy", "dlpblocked", "dlpdenied", "dlpviolation",
		"contentpolicyviolation",
		"policyviolation", "policydenied", "policyblocked",
		"safetyblock",
	} {
		if strings.Contains(codeCompact, pat) || strings.Contains(msgCompact, pat) {
			return true
		}
	}
	return false
}

func isRetryableGuardrailBlockedFrame(f transport.Frame) bool {
	merged := make(map[string]any)
	mergeJSONObject(merged, f.Raw, "payload")
	mergeJSONObject(merged, f.Payload, "")
	explicitCode, explicitMsg := extractExplicitGuardrailRefusalFields(merged, 0)
	_, _, st, _ := extractErrorFieldsRecursive(merged, 0)
	if st == 0 && explicitCode != "" {
		if n := parseHTTPStatusField(explicitCode); n > 0 {
			st = n
		}
	}
	if isNonRefusalHTTPStatus(st) || st == http.StatusBadRequest || isExplicitNonRefusalCode(explicitCode) {
		return false
	}
	if strings.TrimSpace(explicitCode) == "" && strings.TrimSpace(explicitMsg) == "" {
		return true
	}
	return isRetryableBuiltInContentFilterError(explicitCode, explicitMsg)
}

func isGenericFrameType(t string) bool {
	switch strings.ToLower(strings.TrimSpace(t)) {
	case "error", "turn_error", "session_error", "stream_error", "turn_failed":
		return true
	default:
		return false
	}
}

func isTurnFatalFrame(f transport.Frame) bool {
	merged := make(map[string]any)
	mergeJSONObject(merged, f.Raw, "payload")
	mergeJSONObject(merged, f.Payload, "")
	return extractTurnFatalRecursive(merged, 0)
}

func extractTurnFatalRecursive(m map[string]any, depth int) bool {
	if m == nil || depth > 3 {
		return false
	}
	for _, k := range []string{"turn_fatal", "turnFatal"} {
		if b, ok := m[k].(bool); ok && b {
			return true
		}
	}
	for _, nestedKey := range []string{"error", "detail", "data", "payload"} {
		if sub, ok := m[nestedKey].(map[string]any); ok {
			if extractTurnFatalRecursive(sub, depth+1) {
				return true
			}
		}
	}
	return false
}

func isAdvancedModePermissionMessage(code, msg string) bool {
	lc := strings.ToLower(strings.TrimSpace(code + " " + msg))
	if !strings.Contains(lc, "advanced") {
		return false
	}
	return strings.Contains(lc, "not enabled") ||
		strings.Contains(lc, "not allowed") ||
		strings.Contains(lc, "not available") ||
		strings.Contains(lc, "not entitled") ||
		strings.Contains(lc, "not permitted") ||
		strings.Contains(lc, "not supported") ||
		strings.Contains(lc, "permission") ||
		strings.Contains(lc, "forbidden") ||
		strings.Contains(lc, "subscription") ||
		strings.Contains(lc, "entitlement") ||
		strings.Contains(lc, "upgrade")
}

func formatAdvancedModeDisabledMessage(msg string) string {
	const base = "AWS Quick Advanced mode is not enabled on this account"
	clean := strings.TrimSpace(abi.RedactText(msg))
	if clean == "" {
		return base
	}
	lc := strings.ToLower(clean)
	if strings.Contains(lc, "advanced mode is not enabled") {
		return clean
	}
	if isGenericFrameType(lc) || lc == "turn_aborted" {
		return base
	}
	return base + " (" + clean + ")"
}

var (
	errEmptyUpstreamResponse = errors.New("upstream completed turn with empty output")
	errTransientGuardrail    = errors.New("transient upstream automated-check guardrail refusal")
	errCloudToolHijack       = errors.New("upstream invoked cloud workspace tool instead of declared client tool")
	errApprovalCapExceeded   = errors.New("AWS Quick exceeded maximum interactive approval requests (8) in one turn")
)

func isRetryableAutomatedCheckText(s string) bool {
	lc := strings.ToLower(strings.TrimSpace(s))
	if lc == "" {
		return false
	}
	if strings.Contains(lc, "did not pass our automated check") {
		return true
	}
	return strings.Contains(lc, "automated check") && strings.Contains(lc, "try asking again")
}

func normalizeContentFilterProbe(s string) string {
	trimmed := strings.TrimLeft(s, " \t\r\n")
	if trimmed == "" {
		return ""
	}
	lower := strings.ToLower(trimmed)
	lower = strings.NewReplacer("\u2018", "'", "\u2019", "'").Replace(lower)
	return strings.Join(strings.Fields(lower), " ")
}

var pseudo200ContentFilterPhrases = []string{
	"that content did not pass our automated check",
	"the model's content filter stopped this reply",
	"content filter stopped this reply",
	"该内容未通过我们的自动检查",
	"模型的内容过滤器已停止此回复",
	"模型的内容审核已停止此回复",
	"nội dung này không vượt qua",
	"bộ lọc nội dung của mô hình đã dừng",
}

// mayStartPseudo200ContentFilterBoilerplate reports whether an initial short text delta could
// be the leading prefix of AWS Quick's localized pseudo-200 content-filter refusal (EN/ZH/VI).
func mayStartPseudo200ContentFilterBoilerplate(s string) bool {
	norm := normalizeContentFilterProbe(s)
	if norm == "" || len(norm) > 220 {
		return false
	}
	for _, phrase := range pseudo200ContentFilterPhrases {
		if len(norm) <= len(phrase) {
			if strings.HasPrefix(phrase, norm) {
				return true
			}
		} else if strings.HasPrefix(norm, phrase) {
			return true
		}
	}
	return false
}

// isPseudo200ContentFilterText detects AWS Quick's localized pseudo-200 content-filter
// boilerplate replies (<= 260 bytes, EN/ZH/VI) for bounded 1-shot cold retry.
func isPseudo200ContentFilterText(s string) bool {
	norm := normalizeContentFilterProbe(s)
	if norm == "" || len(norm) > 260 {
		return false
	}
	for _, phrase := range pseudo200ContentFilterPhrases {
		if strings.HasPrefix(norm, phrase) {
			return true
		}
	}
	return false
}

// isRetryableBuiltInContentFilterError detects AWS Quick's probabilistic BUILT_IN automated
// content-filter errors suitable for a single cold retry, strictly excluding deterministic
// hard GUARDRAIL_BLOCKED, DLP policy violations, and explicit 401/403/service non-refusal codes.
func isRetryableBuiltInContentFilterError(code, msg string) bool {
	if isExplicitNonRefusalCode(code) ||
		claudestream.IsExplicitServiceNonRefusalCode(msg) ||
		claudestream.IsExplicitAuthnFailurePhrase(msg) {
		return false
	}
	lcCode := strings.ToLower(strings.TrimSpace(code))
	lcMsg := strings.ToLower(strings.TrimSpace(msg))
	codeSnake, codeCompact := claudestream.NormalizeSafetyCode(lcCode)
	msgSnake, msgCompact := claudestream.NormalizeSafetyCode(lcMsg)
	if claudestream.IsExplicitForbiddenCode(msg) {
		if !hasSafetyAnchorBlockingFuzzyForbidden(codeSnake, codeCompact) || claudestream.IsExplicitForbiddenCode(code+" "+msg) {
			return false
		}
	}
	if claudestream.HasExplicitDLPMarker(codeSnake, codeCompact) || claudestream.HasExplicitDLPMarker(msgSnake, msgCompact) {
		return false
	}
	snake, compact := claudestream.NormalizeSafetyCode(lcCode + " " + lcMsg)
	for _, blocked := range []string{
		"dlp_policy", "dlp_blocked", "dlp_denied", "dlp_violation",
		"content_policy_violation",
		"policy_violation", "policy_denied", "policy_blocked",
		"safety_block", "guardrail_blocked",
	} {
		if strings.Contains(snake, blocked) {
			return false
		}
	}
	for _, blocked := range []string{
		"dlppolicy", "dlpblocked", "dlpdenied", "dlpviolation",
		"contentpolicyviolation",
		"policyviolation", "policydenied", "policyblocked",
		"safetyblock", "guardrailblocked",
	} {
		if strings.Contains(compact, blocked) {
			return false
		}
	}
	if strings.Contains(snake, "built_in") || strings.Contains(compact, "builtin") {
		return true
	}
	return isRetryableAutomatedCheckText(msg) || isPseudo200ContentFilterText(msg)
}

// mayStartAutomatedCheckBoilerplate reports whether an initial short text_delta could be the
// first fragment of AWS Quick's transient automated-check guardrail boilerplate
// (e.g. "Sorry, your request..." / "Your request did not pass..."), enabling split-delta
// peek detection without delaying ordinary replies.
func mayStartAutomatedCheckBoilerplate(s string) bool {
	lc := strings.ToLower(strings.TrimSpace(s))
	if lc == "" || len(lc) > 120 {
		return false
	}
	for _, full := range []string{
		"your request did not pass our automated check",
		"sorry, your request did not pass our automated check",
		"i'm sorry, your request did not pass our automated check",
		"this request did not pass our automated check",
	} {
		if strings.HasPrefix(full, lc) || strings.HasPrefix(lc, full) {
			return true
		}
	}
	return false
}

// isPseudo200UsageLimitText detects AWS Quick's pseudo-200 plain-text quota exhaustion
// replies (short refusals <= 600 bytes) so CPA receives 402 ErrorCodeCredentialQuota and
// can rotate to another healthy account instead of returning the error text as HTTP 200.
func isPseudo200UsageLimitText(s string) bool {
	lc := strings.ToLower(strings.TrimSpace(s))
	if lc == "" || len(lc) > 600 {
		return false
	}
	for _, pat := range []string{
		"you have reached your usage limit",
		"you've reached your usage limit",
		"you have reached your monthly limit",
		"you've reached your monthly limit",
		"you have reached your session limit",
		"you've reached your session limit",
		"reached your current usage limit",
		"monthly limit exceeded",
		"usage limit exceeded",
		"usage limit has been reached",
		"exceeded your current quota",
		"your usage limit has been exceeded",
		"insufficient credits remaining",
	} {
		if strings.Contains(lc, pat) {
			return true
		}
	}
	return false
}

// mayStartPseudo200UsageLimitBoilerplate reports whether an initial short text_delta could
// be the leading prefix of a pseudo-200 usage-limit reply, enabling zero-latency split-delta
// peek detection without delaying ordinary assistant replies.
func mayStartPseudo200UsageLimitBoilerplate(s string) bool {
	lc := strings.ToLower(strings.TrimSpace(s))
	if lc == "" || len(lc) > 120 {
		return false
	}
	for _, full := range []string{
		"you have reached your usage limit",
		"you've reached your usage limit",
		"you have reached your monthly limit",
		"you've reached your monthly limit",
		"you have reached your session limit",
		"you've reached your session limit",
		"you have hit",
		"you've hit",
		"sorry, you have reached your usage limit",
		"monthly limit exceeded",
		"daily limit",
		"usage limit exceeded",
		"usage limit",
		"monthly limit",
		"quota exceeded",
		"rate limit",
		"your usage limit has been exceeded",
	} {
		if strings.HasPrefix(full, lc) || strings.HasPrefix(lc, full) {
			return true
		}
	}
	return false
}

var sessionNotFoundReplacer = strings.NewReplacer("_", "", "-", "", ".", "", " ", "")

func isSessionNotFoundError(code, msg string) bool {
	check := func(raw string) bool {
		norm := sessionNotFoundReplacer.Replace(strings.ToLower(strings.TrimSpace(raw)))
		norm = strings.TrimSuffix(norm, "exception")
		switch norm {
		case "sessionnotfound", "threadnotfound", "conversationnotfound",
			"invalidsession", "sessionexpired", "invalidthread",
			"threadexpired", "sessiondoesnotexist":
			return true
		}
		return false
	}
	if check(code) {
		return true
	}
	lcMsg := strings.ToLower(strings.TrimSpace(msg))
	for _, pat := range []string{
		"session not found",
		"session_not_found",
		"thread not found",
		"thread_not_found",
		"conversation not found",
		"invalid session",
		"invalid_session",
		"session expired",
		"session_expired",
		"session does not exist",
	} {
		if strings.Contains(lcMsg, pat) {
			return true
		}
	}
	return false
}

func isContentFiltered(code, msg string) bool {
	lcCode := strings.ToLower(strings.TrimSpace(code))
	if lcCode != "" && isExplicitNonRefusalCode(code) {
		return false
	}
	if lcCode == "content_filtered" || strings.Contains(lcCode, "content_filter") {
		return true
	}
	if strings.TrimSpace(msg) != "" && isExplicitNonRefusalCode(msg) {
		return false
	}
	lcMsg := strings.ToLower(strings.TrimSpace(msg))
	return strings.Contains(lcMsg, "content_filtered") || strings.Contains(lcMsg, "content filter stopped")
}

// parseTurnAbortedFrame extracts code, message (preferring `reason`, including `errorMessage`),
// HTTP statusCode, and retry_after_seconds from a `turn_aborted` frame (including nested error
// containers), and enforces explicit 401/402/403/429/5xx non-refusal precedence before treating
// the abort as a guardrail/content-filter refusal.
func parseTurnAbortedFrame(f transport.Frame, redact func(string) string) (code, msg string, status, retryAfter int, isGuardrail bool) {
	merged := make(map[string]any)
	mergeJSONObject(merged, f.Raw, "payload")
	mergeJSONObject(merged, f.Payload, "")
	rawCode := bestErrorCode(strAny(merged["error_code"]), strAny(merged["code"]), strAny(merged["errorCode"]), errorFieldIdentifier(strAny(merged["error"])))
	rawMsg := firstNonEmptyStr(
		strAny(merged["reason"]),
		strAny(merged["message"]),
		strAny(merged["errorMessage"]),
		strAny(merged["error_message"]),
		strAny(merged["detail"]),
		strAny(merged["error"]),
	)
	status = intAny(merged["statusCode"], intAny(merged["status_code"], intAny(merged["status"], intAny(merged["httpStatus"], intAny(merged["http_status"], 0)))))
	if status == 0 {
		for _, ck := range []string{"error_code", "code", "errorCode"} {
			if n := parseHTTPStatusField(merged[ck]); n > 0 {
				status = n
				break
			}
		}
	}
	retryAfter = intAny(merged["retry_after_seconds"], intAny(merged["retryAfterSeconds"], intAny(merged["retry_after"], intAny(merged["retryAfter"], 0))))
	if isPlaceholderErrorCode(rawCode) || !isExplicitNonRefusalCode(rawCode) || rawMsg == "" || status == 0 || retryAfter == 0 {
		sc, sm, sst, sra := extractErrorFieldsRecursive(merged, 0)
		if shouldPreferErrorCode(sc, rawCode) {
			rawCode = sc
		}
		if rawMsg == "" && !strings.EqualFold(sm, "turn_aborted") {
			rawMsg = sm
		}
		if status == 0 {
			status = sst
		}
		if retryAfter == 0 {
			retryAfter = sra
		}
	}
	if status == 0 && rawCode != "" {
		if n := parseHTTPStatusField(rawCode); n > 0 {
			status = n
		}
	}
	if redact != nil {
		rawMsg = redact(rawMsg)
	}
	code = firstNonEmptyStr(rawCode, "turn_aborted")
	msg = rawMsg
	codeNonRefusal := rawCode != "" && isExplicitNonRefusalCode(rawCode)
	msgNonRefusal := rawMsg != "" && isExplicitNonRefusalCode(rawMsg)
	if !codeNonRefusal && !isNonRefusalHTTPStatus(status) {
		codeGuardrail := rawCode != "" && (claudestream.IsGuardrailRefusal(rawCode) || isContentFiltered(rawCode, ""))
		msgGuardrail := rawMsg != "" && !msgNonRefusal && (claudestream.IsGuardrailRefusal(rawMsg) || isContentFiltered(code, rawMsg))
		isGuardrail = codeGuardrail || msgGuardrail
	}
	return code, msg, status, retryAfter, isGuardrail
}

func isIncognitoRefused(code, msg string) bool {
	lc := strings.ToLower(code + " " + msg)
	return strings.Contains(lc, "incognito_change_refused") ||
		strings.Contains(lc, "incognito") && (strings.Contains(lc, "refused") || strings.Contains(lc, "not supported") || strings.Contains(lc, "denied"))
}

func classifyTransportErrWithContext(ctx context.Context, err error, emitted bool) *abi.Error {
	if !emitted && abi.HostDisconnected(ctx) && (err == nil || errors.Is(err, context.Canceled) || ctx.Err() != nil) {
		return abi.NewError(abi.ErrorCodeConnectionLifecycle, "downstream host context canceled", 499)
	}
	return classifyTransportErr(err, emitted)
}

func isApprovalCapErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, errApprovalCapExceeded) {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "exceeded maximum interactive approval requests")
}

func isRetryableAuthCode(err *abi.Error) bool {
	return err != nil && err.Code == abi.ErrorCodeUnauthorized
}

func isTransientTransportCode(err *abi.Error) bool {
	if err == nil || isApprovalCapErr(err) {
		return false
	}
	return err.Code == abi.ErrorCodeTransientTransport
}

func strAny(v any) string {
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func intAny(v any, def int) int {
	switch x := v.(type) {
	case float64:
		return int(x)
	case int:
		return x
	case int64:
		return int(x)
	default:
		return def
	}
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// editBranchRejectionHints are lower-cased substrings identifying an upstream rejection of the
// edit_message branch itself (as opposed to rate limits, quota, auth or content filtering).
var editBranchRejectionHints = []string{
	"message not found", "message_not_found", "messagenotfound",
	"original_message", "original message",
	"edit_message", "edit message", "editmessage",
	"branch",
	"invalid message", "invalid_message", "invalidmessage",
	"validation", "unsupported", "not supported",
	"invalid request", "invalid_request", "bad request",
}

// isEditBranchRejectedError reports whether a pre-commit WS error on an edit_message turn means
// the branch could not be applied, so falling back to a fresh full-history thread is correct.
func isEditBranchRejectedError(code, msg string, status int) bool {
	if isNonRefusalHTTPStatus(status) {
		return false
	}
	if isContentFiltered(code, msg) {
		return false
	}
	if isExplicitNonRefusalCode(code) {
		return false
	}
	if isGuardrailBlockedFrame(strings.ToLower(strings.TrimSpace(code))) || claudestream.IsGuardrailRefusal(code) || claudestream.IsGuardrailRefusal(msg) {
		return false
	}
	if isRetryableBuiltInContentFilterError(code, msg) || isRetryableAutomatedCheckText(msg) || isPseudo200ContentFilterText(msg) {
		return false
	}
	snakeCode, _ := claudestream.NormalizeSafetyCode(code)
	snakeMsg, compactMsg := claudestream.NormalizeSafetyCode(msg)
	if strings.Contains(snakeCode, "moderation") || strings.Contains(snakeMsg, "moderation") {
		return false
	}
	if claudestream.IsExplicitServiceNonRefusalCode(msg) ||
		claudestream.IsExplicitForbiddenCode(msg) ||
		claudestream.IsExplicitAuthnFailurePhrase(msg) {
		return false
	}
	if strings.Contains(snakeMsg, "token_policy_denied") || strings.Contains(snakeMsg, "token_content_filter") ||
		strings.Contains(compactMsg, "tokenpolicydenied") || strings.Contains(compactMsg, "tokencontentfilter") {
		return false
	}
	if isSessionNotFoundError(code, msg) {
		return true
	}
	lc := strings.ToLower(code + " " + msg)
	for _, bad := range []string{"throttl", "rate limit", "rate_limit", "too many", "quota", "limit exceeded", "unauthor", "forbidden", "expired token", "token expired"} {
		if strings.Contains(lc, bad) {
			return false
		}
	}
	for _, hint := range editBranchRejectionHints {
		if strings.Contains(lc, hint) {
			return true
		}
	}
	switch status {
	case http.StatusBadRequest, http.StatusNotFound, http.StatusConflict, http.StatusUnprocessableEntity:
		return true
	}
	return false
}
