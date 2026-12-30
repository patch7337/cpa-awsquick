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

func TestV0929Round29TurnAbortedAuthPrefixesGuardrailAndTracker(t *testing.T) {
	// [Auditor 2 P1-1 & P2-3] parseTurnAbortedFrame honors explicit code/status/retryAfter/errorMessage
	// before fuzzy guardrail/content_filter phrasing.
	cases := []struct {
		name      string
		payload   string
		wantCode  string
		wantStat  int
		wantRetry int
		wantGuard bool
		wantHTTP  int
		wantErr   string
	}{
		{
			name:      "access_denied_over_content_filtered",
			payload:   `{"code":"access_denied","reason":"content_filtered"}`,
			wantCode:  "access_denied",
			wantGuard: false,
			wantHTTP:  http.StatusForbidden,
			wantErr:   abi.ErrorCodeForbidden,
		},
		{
			name:      "expired_token_over_dlp_violation",
			payload:   `{"code":"expired_token","reason":"dlp_violation"}`,
			wantCode:  "expired_token",
			wantGuard: false,
			wantHTTP:  http.StatusUnauthorized,
			wantErr:   abi.ErrorCodeUnauthorized,
		},
		{
			name:      "rate_limit_over_policy_violation",
			payload:   `{"code":"rate_limit_exceeded","reason":"policy_violation"}`,
			wantCode:  "rate_limit_exceeded",
			wantGuard: false,
			wantHTTP:  http.StatusTooManyRequests,
			wantErr:   abi.ErrorCodeTransientRateLimit,
		},
		{
			name:      "status_429_retry_after",
			payload:   `{"statusCode":429,"retry_after_seconds":30,"reason":"aborted"}`,
			wantCode:  "turn_aborted",
			wantStat:  429,
			wantRetry: 30,
			wantGuard: false,
			wantHTTP:  http.StatusTooManyRequests,
			wantErr:   abi.ErrorCodeTransientRateLimit,
		},
		{
			name:      "status_403_aborted",
			payload:   `{"statusCode":403,"reason":"aborted"}`,
			wantCode:  "turn_aborted",
			wantStat:  403,
			wantGuard: false,
			wantHTTP:  http.StatusForbidden,
			wantErr:   abi.ErrorCodeForbidden,
		},
		{
			name:      "permission_denied_code",
			payload:   `{"code":"permission_denied","reason":"aborted"}`,
			wantCode:  "permission_denied",
			wantGuard: false,
			wantHTTP:  http.StatusForbidden,
			wantErr:   abi.ErrorCodeForbidden,
		},
		{
			name:      "camel_token_validation_code",
			payload:   `{"code":"TokenValidation","reason":"failed"}`,
			wantCode:  "TokenValidation",
			wantGuard: false,
			wantHTTP:  http.StatusUnauthorized,
			wantErr:   abi.ErrorCodeUnauthorized,
		},
		{
			name:      "content_filtered_code",
			payload:   `{"code":"content_filtered","reason":"stopped"}`,
			wantCode:  "content_filtered",
			wantGuard: true,
			wantHTTP:  http.StatusBadRequest,
			wantErr:   abi.ErrorCodeRequestScoped,
		},
		{
			name:      "errorMessage_rate_limit",
			payload:   `{"errorMessage":"rate limit exceeded"}`,
			wantCode:  "turn_aborted",
			wantGuard: false,
			wantHTTP:  http.StatusTooManyRequests,
			wantErr:   abi.ErrorCodeTransientRateLimit,
		},
		{
			name:      "errorMessage_content_filtered",
			payload:   `{"errorMessage":"content_filtered"}`,
			wantCode:  "turn_aborted",
			wantGuard: true,
			wantHTTP:  http.StatusBadRequest,
			wantErr:   abi.ErrorCodeRequestScoped,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := transport.Frame{Type: "turn_aborted", Payload: json.RawMessage(tc.payload)}
			code, msg, st, retryAfter, isGuard := parseTurnAbortedFrame(f, nil)
			if code != tc.wantCode || st != tc.wantStat || retryAfter != tc.wantRetry || isGuard != tc.wantGuard {
				t.Fatalf("got (code=%q st=%d retry=%d guard=%v), want (%q %d %d %v)",
					code, st, retryAfter, isGuard, tc.wantCode, tc.wantStat, tc.wantRetry, tc.wantGuard)
			}
			err := classifyUpstreamError(code, msg, st, retryAfter, false)
			if err.HTTPStatus != tc.wantHTTP || err.Code != tc.wantErr {
				t.Fatalf("classifyUpstreamError got (%d %s), want (%d %s)", err.HTTPStatus, err.Code, tc.wantHTTP, tc.wantErr)
			}
			if tc.wantRetry > 0 && err.RetryAfterSeconds != tc.wantRetry {
				t.Fatalf("RetryAfterSeconds got %d, want %d", err.RetryAfterSeconds, tc.wantRetry)
			}
		})
	}

	// [Auditor 2 P1-2] hasContentSafetyAnchor auth/forbidden prefixes must prevent 401/403 hijack to 400/refusal.
	if err := classifyUpstreamError("expired_token_guardrail", "token expired", 0, 0, false); err.HTTPStatus != http.StatusUnauthorized {
		t.Fatalf("P1-2 expired_token_guardrail got %d, want 401", err.HTTPStatus)
	}
	if claudestream.IsGuardrailRefusal("expired_token_guardrail") {
		t.Fatal("P1-2 IsGuardrailRefusal must be false for expired_token_guardrail")
	}
	if err := classifyUpstreamError("invalid_token_content_filter", "invalid token", 0, 0, false); err.HTTPStatus != http.StatusUnauthorized {
		t.Fatalf("P1-2 invalid_token_content_filter got %d, want 401", err.HTTPStatus)
	}
	if isContentFiltered("invalid_token_content_filter", "content filter stopped") {
		t.Fatal("P1-2 isContentFiltered must be false for invalid_token_content_filter")
	}
	if err := classifyUpstreamError("TokenExpired_guardrail", "token expired", 0, 0, false); err.HTTPStatus != http.StatusUnauthorized {
		t.Fatalf("P1-2 TokenExpired_guardrail got %d, want 401", err.HTTPStatus)
	}
	if sr, ok := claudestream.ExtractUpstreamStopReasonExplicit(map[string]any{"reason": "TokenExpired_guardrail"}); ok || sr != "" {
		t.Fatalf("P1-2 ExtractUpstreamStopReasonExplicit got (%q, %v), want (\"\", false)", sr, ok)
	}
	for _, c := range []string{"accessdenied_content_filter", "permissiondenied_guardrail"} {
		if err := classifyUpstreamError(c, "denied", 0, 0, false); err.HTTPStatus != http.StatusForbidden {
			t.Fatalf("P1-2 %s got %d, want 403", c, err.HTTPStatus)
		}
	}

	// [Auditor 2 P2-1] Verify guardrail_blocked non-override condition preserves TokenValidation/access_denied/rate_limit_exceeded
	// while keeping locked contract {"code":"guardrail_blocked","statusCode":400} -> 400.
	for _, tc := range []struct {
		code string
		want int
	}{
		{"TokenValidation", http.StatusUnauthorized},
		{"access_denied", http.StatusForbidden},
		{"rate_limit_exceeded", http.StatusTooManyRequests},
	} {
		eff := tc.code
		if !isExplicitRequestScopedCode(eff) &&
			!claudestream.IsExplicitServiceNonRefusalCode(eff) &&
			!claudestream.IsExplicitForbiddenCode(eff) &&
			!claudestream.IsExplicitAuthnCode(eff) {
			eff = "guardrail_blocked"
		}
		if eff != tc.code {
			t.Fatalf("P2-1 effCode wrongly overwritten from %s to %s", tc.code, eff)
		}
		if got := classifyUpstreamError(eff, "msg", 0, 0, false).HTTPStatus; got != tc.want {
			t.Fatalf("P2-1 %s got %d, want %d", tc.code, got, tc.want)
		}
	}
	if got := classifyUpstreamError("guardrail_blocked", "blocked", http.StatusBadRequest, 0, false); got.HTTPStatus != http.StatusBadRequest || got.Code != abi.ErrorCodeRequestScoped {
		t.Fatalf("P2-1 locked guardrail_blocked 400 contract broken: %+v", got)
	}

	// [Auditor 2 P2-2] classifyUpstreamError service non-refusal precedence & message-side forbidden patterns.
	p22Cases := []struct {
		code, msg string
		wantHTTP  int
	}{
		{"access_denied_timeout", "request timed out", http.StatusBadGateway},
		{"forbidden_unavailable", "service unavailable", http.StatusBadGateway},
		{"access_denied_too_many_requests", "too_many_requests", http.StatusTooManyRequests},
		{"forbidden_ratelimit", "ratelimit exceeded", http.StatusTooManyRequests},
		{"access_denied_usage_limit", "usage_limit reached", http.StatusPaymentRequired},
		{"turn_aborted", "permission_denied", http.StatusForbidden},
		{"turn_aborted", "access_policy_violation", http.StatusForbidden},
	}
	for _, tc := range p22Cases {
		if got := classifyUpstreamError(tc.code, tc.msg, 0, 0, false).HTTPStatus; got != tc.wantHTTP {
			t.Fatalf("P2-2 (%q,%q) got %d, want %d", tc.code, tc.msg, got, tc.wantHTTP)
		}
	}

	// [Auditor 2 P2-4] isRetryableBuiltInContentFilterError & isContentFiltered generic-code msg checks.
	if isRetryableBuiltInContentFilterError("access_denied", "built_in policy") {
		t.Fatal("P2-4 access_denied must not be retryable built-in content filter")
	}
	if isRetryableBuiltInContentFilterError("expired_token", "that content did not pass our automated check") {
		t.Fatal("P2-4 expired_token must not be retryable built-in content filter")
	}
	if isRetryableBuiltInContentFilterError("built_in_timeout", "upstream timed out") {
		t.Fatal("P2-4 built_in_timeout must not be retryable built-in content filter")
	}
	if isContentFiltered("error", "access_denied: content_filtered") {
		t.Fatal("P2-4 generic error with access_denied must not match content_filtered")
	}
	if isContentFiltered("turn_error", "expired_token: content filter stopped") {
		t.Fatal("P2-4 generic turn_error with expired_token must not match content_filtered")
	}
	if isContentFiltered("error", "rate_limit: content_filtered") {
		t.Fatal("P2-4 generic error with rate_limit must not match content_filtered")
	}

	// [Auditor 2 P2-5] consumeUnkeyedApprovedForName("") prefers wildcard-dependent named approval
	// over an exact-slot-covered approval (preventing ghost __anon_approved_read).
	tr := nativeoutpost.NewToolStepTracker()
	tr.AnnounceToolStart("k1", "bash")
	tr.AnnounceToolStart("k2", "")
	tr.MarkApproved("", "bash")
	tr.MarkApproved("", "read")
	tr.RecordDispatched(tools.ParsedToolCall{ID: "k2", Name: ""})
	tr.RecordDispatched(tools.ParsedToolCall{ID: "k1", Name: "bash"})
	if tr.HasUnfulfilledApproval() {
		t.Fatal("P2-5 ghost approval remained after dispatching wildcard k2 and exact k1")
	}

	tr2 := nativeoutpost.NewToolStepTracker()
	tr2.AnnounceToolStart("k1", "bash")
	tr2.AnnounceToolStart("k2", "")
	tr2.MarkApproved("", "bash")
	tr2.MarkApproved("", "read")
	tr2.UnannounceWithName("", "")
	tr2.RecordDispatched(tools.ParsedToolCall{ID: "k1", Name: "bash"})
	tr2.RecordDispatched(tools.ParsedToolCall{ID: "k2", Name: "bash"})
	if tr2.HasUnfulfilledApproval() {
		t.Fatal("P2-5 ghost approval remained after anonymous tool_error unannounce")
	}
}
