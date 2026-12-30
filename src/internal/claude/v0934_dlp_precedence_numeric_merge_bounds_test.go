package claude

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/claudestream"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
)

func TestV0934Round34DLPPrecedenceNumericMergeAndBounds(t *testing.T) {
	// [R34-2 P1-1 & P2-3] DLP takes precedence over unauthorized/invalid_signature/bare forbidden,
	// while explicit IAM/RBAC denials (access_denied/permission_denied/iam_/authz_) win over DLP
	// per the locked v0930 contract (`permission denied: dlp_policy` -> 403).
	for _, tc := range []struct {
		code string
		msg  string
		want int
	}{
		{"dlp_policy_unauthorized", "", http.StatusBadRequest},
		{"error", "dlp_policy: unauthorized", http.StatusBadRequest},
		{"error", "dlp_policy: forbidden keyword detected", http.StatusBadRequest},
		{"access_denied_dlp_policy", "", http.StatusForbidden},
		{"iam_policy_dlp", "", http.StatusForbidden},
		{"permission_denied_dlp_policy", "", http.StatusForbidden},
		// [R34-2 P1-4] built_in + forbidden stays non-403 consistently.
		{"built_in_forbidden", "", http.StatusBadGateway},
		{"built_in", "response contains forbidden topic", http.StatusBadGateway},
	} {
		got := classifyUpstreamError(tc.code, tc.msg, 0, 0, false)
		if got.HTTPStatus != tc.want {
			t.Fatalf("classifyUpstreamError(%q, %q) = HTTP %d (%v), want %d", tc.code, tc.msg, got.HTTPStatus, got.Code, tc.want)
		}
	}
	if claudestream.IsExplicitAuthnFailurePhrase("dlp_policy: unauthorized") {
		t.Fatal("P1-1 IsExplicitAuthnFailurePhrase must return false when DLP marker is present")
	}
	if !claudestream.IsGuardrailRefusal("dlp_policy_unauthorized") || claudestream.IsGuardrailRefusal("access_denied_dlp_policy") {
		t.Fatal("P1-1/P2-3 mismatch: dlp_policy_unauthorized must be guardrail; access_denied_dlp_policy must stay IAM 403")
	}
	if !isRetryableBuiltInContentFilterError("built_in", "response contains forbidden topic") {
		t.Fatal("P1-4 built_in with forbidden topic prose must remain retryable built_in error")
	}

	// [R34-2 P1-1 & P1-2] chunk.go guardrail_blocked with free-form message + statusCode 400 or DLP must stay HTTP 400.
	for _, tc := range []struct {
		name string
		pl   map[string]any
		want int
	}{
		{"dlp_unauthorized", map[string]any{"message": "dlp_policy: unauthorized"}, http.StatusBadRequest},
		{"400_quota_prose", map[string]any{"statusCode": 400, "message": "Cannot discuss quota evasion techniques"}, http.StatusBadRequest},
		{"400_forbidden_prose", map[string]any{"statusCode": 400, "message": "Prompt contained the word forbidden"}, http.StatusBadRequest},
		{"400_token_policy_prose", map[string]any{"statusCode": 400, "message": "Prompt pasted token_policy_denied log output"}, http.StatusBadRequest},
		// [R34-2 P2-2] Placeholder code="error" with single identifier message="access_denied" -> 403.
		{"placeholder_access_denied", map[string]any{"code": "error", "message": "access_denied"}, http.StatusForbidden},
	} {
		fc := newFakeFrameConn(4)
		att := newTestTurnAttemptWithFakeConn(fc, false)
		fc.pushFrame("guardrail_blocked", tc.pl)
		rk, err := att.runIntermediateChunk(context.Background(), "chunk-"+tc.name)
		if rk != retryNone || abi.AsError(err).HTTPStatus != tc.want {
			t.Fatalf("P1-1/P1-2/P2-2 %s expected retryNone HTTP %d, got rk=%v err=%v", tc.name, tc.want, rk, err)
		}
	}
	// First attempt on built_in+forbidden retries (never 403); second attempt returns HTTP 400.
	fcBuiltIn1 := newFakeFrameConn(4)
	attBuiltIn1 := newTestTurnAttemptWithFakeConn(fcBuiltIn1, false)
	fcBuiltIn1.pushFrame("guardrail_blocked", map[string]any{"message": "built_in: response contains forbidden topic"})
	if rk1, err1 := attBuiltIn1.runIntermediateChunk(context.Background(), "chunk-built-in-1"); rk1 != retryGuardrailTransient {
		t.Fatalf("P1-4 attempt 1 built_in+forbidden expected retryGuardrailTransient, got rk=%v err=%v", rk1, err1)
	}
	fcBuiltIn2 := newFakeFrameConn(4)
	attBuiltIn2 := newTestTurnAttemptWithFakeConn(fcBuiltIn2, false)
	attBuiltIn2.retriedGuardrail = true
	fcBuiltIn2.pushFrame("guardrail_blocked", map[string]any{"message": "built_in: response contains forbidden topic"})
	if rk2, err2 := attBuiltIn2.runIntermediateChunk(context.Background(), "chunk-built-in-2"); rk2 != retryNone || abi.AsError(err2).HTTPStatus != http.StatusBadRequest {
		t.Fatalf("P1-4 attempt 2 built_in+forbidden expected retryNone HTTP 400, got rk=%v err=%v", rk2, err2)
	}

	// [R34-2 P1-3] mergeJSONMapNonEmpty must preserve numeric HTTP code (429/401/400) across all 3 merge directions.
	_, _, stDir1, _, _ := parseTurnAbortedFrame(transport.Frame{
		Type:    "turn_aborted",
		Raw:     json.RawMessage(`{"error":{"code":429,"message":"slow down"}}`),
		Payload: json.RawMessage(`{"error":"access_denied"}`),
	}, nil)
	if stDir1 != http.StatusTooManyRequests {
		t.Fatalf("P1-3 dir1 expected preserved 429, got %d", stDir1)
	}
	_, _, stDir2, _, _ := parseTurnAbortedFrame(transport.Frame{
		Type:    "turn_aborted",
		Raw:     json.RawMessage(`{"error":"access_denied"}`),
		Payload: json.RawMessage(`{"error":{"code":401,"message":"expired"}}`),
	}, nil)
	if stDir2 != http.StatusUnauthorized {
		t.Fatalf("P1-3 dir2 expected preserved 401, got %d", stDir2)
	}
	codeDir3, _, stDir3, _ := parseWSErrorFrame(transport.Frame{
		Type:    "error",
		Raw:     json.RawMessage(`{"code":429}`),
		Payload: json.RawMessage(`{"code":"error"}`),
	})
	if stDir3 != http.StatusTooManyRequests || codeDir3 == "error" {
		t.Fatalf("P1-3 dir3 expected preserved 429 (not placeholder error), got code=%q st=%d", codeDir3, stDir3)
	}
	_, _, stDir3Hard, _ := parseWSErrorFrame(transport.Frame{
		Type:    "error",
		Raw:     json.RawMessage(`{"code":400}`),
		Payload: json.RawMessage(`{"code":"built_in","message":"content filter stopped"}`),
	})
	if stDir3Hard != http.StatusBadRequest {
		t.Fatalf("P1-3 dir3 hard 400 must be preserved, got %d", stDir3Hard)
	}

	// [R34-2 P2-1] Numeric error_code:400 must be caught, and codes >= 600 must NOT leak illegal HTTP status.
	fErrCode400 := transport.Frame{Type: "guardrail_blocked", Payload: json.RawMessage(`{"error_code":400,"message":"blocked"}`)}
	if !isHardDeterministicGuardrailBlock(fErrCode400) || isRetryableGuardrailBlockedFrame(fErrCode400) {
		t.Fatal("P2-1 numeric error_code:400 must be non-retryable hard block")
	}
	_, _, st4001, _ := parseWSErrorFrame(transport.Frame{Type: "guardrail_blocked", Payload: json.RawMessage(`{"code":4001,"message":"blocked"}`)})
	if st4001 != 0 {
		t.Fatalf("P2-1 code 4001 must not become HTTP status, got %d", st4001)
	}

	// [R34-2 P2-4] Message-side moderation must block edit-branch retry and match IsGuardrailRefusal.
	if !claudestream.IsGuardrailRefusal("moderation") {
		t.Fatal("P2-4 expected IsGuardrailRefusal(moderation) == true")
	}
	if isEditBranchRejectedError("error", "moderation: edit_message rejected", http.StatusBadRequest) {
		t.Fatal("P2-4 message-side moderation must not trigger edit-branch retry")
	}
}
