package claude

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/claudestream"
	"github.com/cpa-awsquick/cpa-awsquick/internal/nativeoutpost"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
)

func TestV0930Round30TrackerClaudeStreamAndErrors(t *testing.T) {
	// [Auditor 2 P1-1] consumeUnkeyedApprovedForName("") must prefer wildcard-dependent named
	// approvals over unkeyedApproved[""].
	tr1 := nativeoutpost.NewToolStepTracker()
	tr1.AnnounceToolStart("k1", "bash")
	tr1.AnnounceToolStart("k2", "")
	tr1.MarkApproved("", "read")
	tr1.MarkApproved("", "")
	tr1.RecordDispatched(tools.ParsedToolCall{ID: "k2", Name: ""})
	tr1.RecordDispatched(tools.ParsedToolCall{ID: "k1", Name: "bash"})
	tr1.MarkGenerationDone()
	if tr1.HasUnfulfilledApproval() || !tr1.IsStepComplete() {
		t.Fatalf("P1-1 ghost approval remained: unfulfilled=%v complete=%v", tr1.HasUnfulfilledApproval(), tr1.IsStepComplete())
	}

	// [Auditor 2 P1-2] freeCompatibleNamedSlots must consume exactFree before wildFree for "".
	tr2 := nativeoutpost.NewToolStepTracker()
	tr2.AnnounceToolStart("k1", "bash")
	tr2.AnnounceToolStart("k2", "")
	tr2.MarkApproved("", "")
	tr2.MarkApproved("", "read")
	tr2.AnnounceWithName("k2", "read")
	tr2.RecordDispatched(tools.ParsedToolCall{ID: "k2", Name: "read"})
	tr2.RecordDispatched(tools.ParsedToolCall{ID: "k1", Name: "bash"})
	tr2.MarkGenerationDone()
	if tr2.HasUnfulfilledApproval() || !tr2.IsStepComplete() {
		t.Fatalf("P1-2 ghost approval remained: unfulfilled=%v complete=%v", tr2.HasUnfulfilledApproval(), tr2.IsStepComplete())
	}

	// Exhaustive 2-tool count sweep (0..2) verifying zero reachable ghost approvals.
	for bSlot := 0; bSlot <= 2; bSlot++ {
		for wSlot := 0; wSlot <= 2; wSlot++ {
			if bSlot+wSlot == 0 || bSlot+wSlot > 3 {
				continue
			}
			for aRead := 0; aRead <= wSlot; aRead++ {
				for aWild := 0; aWild <= bSlot+wSlot-aRead; aWild++ {
					if aRead == 0 && aWild == 0 {
						continue
					}
					tr := nativeoutpost.NewToolStepTracker()
					id := 0
					var bIDs, wIDs []string
					for i := 0; i < bSlot; i++ {
						id++
						k := string(rune('a' + id))
						bIDs = append(bIDs, k)
						tr.AnnounceToolStart(k, "bash")
					}
					for i := 0; i < wSlot; i++ {
						id++
						k := string(rune('a' + id))
						wIDs = append(wIDs, k)
						tr.AnnounceToolStart(k, "")
					}
					for i := 0; i < aWild; i++ {
						tr.MarkApproved("", "")
					}
					for i := 0; i < aRead; i++ {
						tr.MarkApproved("", "read")
					}
					// Dispatch wildcards first (aRead as "read", rest as "bash"), then bash slots.
					for i, k := range wIDs {
						name := "bash"
						if i < aRead {
							name = "read"
						}
						tr.AnnounceWithName(k, name)
						tr.RecordDispatched(tools.ParsedToolCall{ID: k, Name: name})
					}
					for _, k := range bIDs {
						tr.RecordDispatched(tools.ParsedToolCall{ID: k, Name: "bash"})
					}
					tr.MarkGenerationDone()
					if tr.HasUnfulfilledApproval() || !tr.IsStepComplete() {
						t.Fatalf("exhaustive mismatch b=%d w=%d aRead=%d aWild=%d: unfulfilled=%v complete=%v",
							bSlot, wSlot, aRead, aWild, tr.HasUnfulfilledApproval(), tr.IsStepComplete())
					}
				}
			}
		}
	}

	// [Auditor 2 P1-3] classifyUpstreamError explicit service/authn precedence, status==400 code override, and camelCase variants.
	p13Cases := []struct {
		code, msg string
		status    int
		wantHTTP  int
	}{
		{"rate_limit", "unauthorized burst", 0, http.StatusTooManyRequests},
		{"service_unavailable", "unauthorized", 0, http.StatusBadGateway},
		{"quota_exceeded", "token expired", 0, http.StatusPaymentRequired},
		{"timeout", "expired token", 0, http.StatusBadGateway},
		{"jwt_expired", "jwt expired", 0, http.StatusUnauthorized},
		{"invalid_jwt", "invalid_jwt", 0, http.StatusUnauthorized},
		{"AuthException", "authentication failed", 0, http.StatusUnauthorized},
		{"cred_expired", "credential expired", 0, http.StatusUnauthorized},
		{"InvalidToken", "token invalid", 0, http.StatusUnauthorized},
		{"TokenExpired", "TokenExpired", 0, http.StatusUnauthorized},
		{"SignatureDoesNotMatch", "bad signature", 0, http.StatusUnauthorized},
		{"auth_failed", "validation failed", 0, http.StatusUnauthorized},
		{"jwt_expired", "rate_limit", 0, http.StatusUnauthorized},
		{"cred_invalid", "forbidden", 0, http.StatusUnauthorized},
		{"access_denied", "content_filtered", http.StatusBadRequest, http.StatusForbidden},
		{"expired_token", "content_filtered", http.StatusBadRequest, http.StatusUnauthorized},
		{"guardrail_blocked", "blocked", http.StatusBadRequest, http.StatusBadRequest},
		{"invalid_request", "unauthorized field", http.StatusBadRequest, http.StatusBadRequest},
		{"LimitReached", "", 0, http.StatusPaymentRequired},
		{"UsageLimitExceeded", "", 0, http.StatusPaymentRequired},
		{"SubscriptionExpired", "", 0, http.StatusPaymentRequired},
		{"TooManyRequestsException", "", 0, http.StatusTooManyRequests},
	}
	for _, tc := range p13Cases {
		got := classifyUpstreamError(tc.code, tc.msg, tc.status, 0, false).HTTPStatus
		if got != tc.wantHTTP {
			t.Fatalf("P1-3 (%q,%q,st=%d) got %d, want %d", tc.code, tc.msg, tc.status, got, tc.wantHTTP)
		}
	}

	// [Auditor 2 P1-4] isRetryableGuardrailBlockedFrame & isRetryableBuiltInContentFilterError non-refusal checks.
	for _, raw := range []string{
		`{"statusCode":401}`,
		`{"statusCode":403,"message":"built_in check"}`,
		`{"code":"built_in_filter","statusCode":401}`,
	} {
		if isRetryableGuardrailBlockedFrame(transport.Frame{Type: "guardrail_blocked", Payload: json.RawMessage(raw)}) {
			t.Fatalf("P1-4 guardrail_blocked %s must not retry", raw)
		}
	}
	if isRetryableBuiltInContentFilterError("built_in_guardrail", "unauthorized") {
		t.Fatal("P1-4 built_in_guardrail + unauthorized msg must not retry")
	}
	if isRetryableBuiltInContentFilterError("built_in", "invalid_token") {
		t.Fatal("P1-4 built_in + invalid_token msg must not retry")
	}

	// [Auditor 2 P1-5] Nested status_code/httpStatus/retryAfter, numeric code string, turn_aborted recursion,
	// and mergeJSONMapNonEmpty string-vs-map preservation.
	for _, tc := range []struct {
		name      string
		raw       string
		payload   string
		wantCode  string
		wantStat  int
		wantRetry int
		wantGuard bool
	}{
		{"nested_status_code_401", "", `{"error":{"status_code":401,"message":"content_filtered"}}`, "turn_aborted", 401, 0, false},
		{"nested_httpStatus_403", "", `{"detail":{"httpStatus":403,"reason":"policy_blocked"}}`, "turn_aborted", 403, 0, false},
		{"nested_429_retryAfter", "", `{"error":{"status_code":429,"retryAfter":30,"message":"rate limited"}}`, "turn_aborted", 429, 30, false},
		{"numeric_code_401", "", `{"code":"401","reason":"content_filtered"}`, "401", 401, 0, false},
		{"turn_aborted_inner_access_denied", "", `{"code":"turn_aborted","reason":"content_filtered","error":{"code":"access_denied"}}`, "access_denied", 0, 0, false},
		{"raw_str_error_plus_payload_map", `{"error":"access_denied"}`, `{"error":{"message":"content_filtered"}}`, "access_denied", 0, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := transport.Frame{Type: "turn_aborted", Payload: json.RawMessage(tc.payload)}
			if tc.raw != "" {
				f.Raw = json.RawMessage(tc.raw)
			}
			code, _, st, ra, guard := parseTurnAbortedFrame(f, nil)
			if code != tc.wantCode || st != tc.wantStat || ra != tc.wantRetry || guard != tc.wantGuard {
				t.Fatalf("P1-5 %s got (code=%q st=%d ra=%d guard=%v), want (%q %d %d %v)",
					tc.name, code, st, ra, guard, tc.wantCode, tc.wantStat, tc.wantRetry, tc.wantGuard)
			}
		})
	}
	if _, _, st, _ := parseWSErrorFrame(transport.Frame{Type: "error", Payload: json.RawMessage(`{"status_code":401,"message":"bad"}`)}); st != 401 {
		t.Fatalf("P1-5 parseWSErrorFrame status_code got %d, want 401", st)
	}
	if _, _, st, _ := parseWSErrorFrame(transport.Frame{Type: "error", Payload: json.RawMessage(`{"httpStatus":403,"message":"denied"}`)}); st != 403 {
		t.Fatalf("P1-5 parseWSErrorFrame httpStatus got %d, want 403", st)
	}

	// [Auditor 2 P2-1] claudestream/usage.go normalization, prefixes, and policy_violation anchor.
	for _, s := range []string{
		"expired token: content_filter",
		"invalid token: content_filter",
		"invalid-token: content_filter",
		"expired_jwt: content_filter",
		"invalid jwt: content_filter",
		"authentication_failed: content_filter",
		"invalid_signature: content_filter",
	} {
		if !claudestream.IsExplicitAuthnCode(s) || claudestream.IsGuardrailRefusal(s) {
			t.Fatalf("P2-1 authn mismatch for %q: auth=%v gr=%v", s, claudestream.IsExplicitAuthnCode(s), claudestream.IsGuardrailRefusal(s))
		}
	}
	for _, s := range []string{
		"access denied: content_filter",
		"permission denied: dlp_policy",
		"access-denied: content_filter",
		"iam-denied: content_filter",
		"authz-denied: content_filter",
		"authz denied: content_filter",
		"AccessPolicyDenied",
		"PermissionPolicyViolation",
	} {
		if !claudestream.IsExplicitForbiddenCode(s) || claudestream.IsGuardrailRefusal(s) {
			t.Fatalf("P2-1 forbidden mismatch for %q: forb=%v gr=%v", s, claudestream.IsExplicitForbiddenCode(s), claudestream.IsGuardrailRefusal(s))
		}
	}
	for _, s := range []string{
		"rate-limit: content_filter",
		"LimitReached: policy_violation",
		"TooManyRequestsException: guardrail",
		"SubscriptionExpired: guardrail",
		"UsageLimitExceeded: guardrail",
		"timed-out: content_filter",
	} {
		if !claudestream.IsExplicitServiceNonRefusalCode(s) || claudestream.IsGuardrailRefusal(s) {
			t.Fatalf("P2-1 service mismatch for %q: svc=%v gr=%v", s, claudestream.IsExplicitServiceNonRefusalCode(s), claudestream.IsGuardrailRefusal(s))
		}
	}
	if claudestream.IsExplicitAuthnCode("policy_violation_token_leak") || !claudestream.IsGuardrailRefusal("policy_violation_token_leak") {
		t.Fatal("P2-1 policy_violation_token_leak must stay guardrail refusal, not authn")
	}
	if claudestream.IsExplicitAuthnCode("dlp_policy_token_leak") || !claudestream.IsGuardrailRefusal("dlp_policy_token_leak") {
		t.Fatal("P2-1 dlp_policy_token_leak regression")
	}

	// [Auditor 2 P2-3] isContentFiltered checks msg non-refusal for non-content_filter codes.
	if isContentFiltered("upstream_error", "access_denied: content_filtered") {
		t.Fatal("P2-3 upstream_error + access_denied msg must not match content_filtered")
	}
	if isContentFiltered("abort", "expired_token: content filter stopped") {
		t.Fatal("P2-3 abort + expired_token msg must not match content_filtered")
	}
	if isContentFiltered("guardrail_blocked", "blocked") {
		t.Fatal("P2-3 locked contract: isContentFiltered must never expand to guardrail_blocked")
	}

	// [Auditor 2 P2-4] isEditBranchRejectedError excludes explicit 401/403/429/502 codes.
	for _, tc := range [][2]string{
		{"access_denied", "edit_message branch not supported"},
		{"jwt_expired", "invalid message"},
		{"ratelimit", "validation failed"},
	} {
		if isEditBranchRejectedError(tc[0], tc[1], 0) {
			t.Fatalf("P2-4 isEditBranchRejectedError(%q,%q) must be false", tc[0], tc[1])
		}
	}
	if got := classifyUpstreamError("guardrail_blocked", "blocked", http.StatusBadRequest, 0, false); got.HTTPStatus != http.StatusBadRequest || got.Code != abi.ErrorCodeRequestScoped {
		t.Fatalf("locked guardrail_blocked 400 broken: %+v", got)
	}
}
