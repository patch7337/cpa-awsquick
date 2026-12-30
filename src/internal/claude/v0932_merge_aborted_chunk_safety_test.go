package claude

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/claudestream"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
)

func TestV0932Round32MergeAbortedChunkAndSafetyCodes(t *testing.T) {
	// [R32-2 P1-1] mergeJSONMapNonEmpty dirs 1/2/3, non-string code overwrite, and sibling error string.
	mergeFrames := []transport.Frame{
		{
			Type:    "turn_aborted",
			Raw:     json.RawMessage(`{"error":{"error_code":"turn_aborted","message":"content_filtered"}}`),
			Payload: json.RawMessage(`{"error":"access_denied"}`),
		},
		{
			Type:    "turn_aborted",
			Raw:     json.RawMessage(`{"error":"access_denied"}`),
			Payload: json.RawMessage(`{"error":{"error_code":"turn_aborted","message":"content_filtered"}}`),
		},
		{
			Type:    "turn_aborted",
			Raw:     json.RawMessage(`{"code":"access_denied"}`),
			Payload: json.RawMessage(`{"error_code":"error","message":"content_filtered"}`),
		},
		{
			Type:    "turn_aborted",
			Raw:     json.RawMessage(`{"code":"access_denied"}`),
			Payload: json.RawMessage(`{"code":400}`),
		},
		{
			Type:    "turn_aborted",
			Payload: json.RawMessage(`{"code":"guardrail_blocked","message":"blocked","error":"access_denied"}`),
		},
		// [R32-2 P1-2] parseTurnAbortedFrame nested error code merging.
		{
			Type:    "turn_aborted",
			Payload: json.RawMessage(`{"code":"guardrail_blocked","error":{"code":"access_denied"}}`),
		},
		{
			Type:    "turn_aborted",
			Payload: json.RawMessage(`{"code":"error","statusCode":200,"reason":"content filter stopped","error":{"code":"access_denied"}}`),
		},
	}
	for i, f := range mergeFrames {
		code, _, _, _, isGR := parseTurnAbortedFrame(f, nil)
		if code != "access_denied" || isGR {
			t.Fatalf("P1-1/P1-2 case %d expected code=access_denied isGuardrail=false, got code=%q isGuardrail=%t", i, code, isGR)
		}
	}

	// [R32-2 P1-3] Intermediate chunk WS error built_in retries via retryGuardrailTransient even with allowContentFilterCommit=false.
	fcChunk := newFakeFrameConn(4)
	attChunk := newTestTurnAttemptWithFakeConn(fcChunk, false)
	fcChunk.pushFrame("error", map[string]any{"code": "built_in", "message": "content filter stopped"})
	rk, err := attChunk.runIntermediateChunk(context.Background(), "chunk-built-in")
	if rk != retryGuardrailTransient {
		t.Fatalf("P1-3 expected retryGuardrailTransient on chunk built_in WS error, got rk=%v err=%v", rk, err)
	}
	fcChunk2 := newFakeFrameConn(4)
	attChunk2 := newTestTurnAttemptWithFakeConn(fcChunk2, false)
	fcChunk2.pushFrame("error", map[string]any{"code": "built_in", "message": "That content did not pass our automated check."})
	rk2, err2 := attChunk2.runIntermediateChunk(context.Background(), "chunk-built-in-2")
	if rk2 != retryGuardrailTransient || !errors.Is(err2, errTransientGuardrail) && (err2 == nil || err2.Error() == "") {
		t.Fatalf("P1-3 case 2 expected retryGuardrailTransient, got rk=%v err=%v", rk2, err2)
	}

	// [R32-2 P1-4] isRetryableGuardrailBlockedFrame & isHardDeterministicGuardrailBlock parity on 400 / "400" / custom_policy_block.
	f400 := transport.Frame{Type: "guardrail_blocked", Payload: json.RawMessage(`{"statusCode":400}`)}
	if isRetryableGuardrailBlockedFrame(f400) || !isHardDeterministicGuardrailBlock(f400) {
		t.Fatal("P1-4 statusCode:400 guardrail_blocked must be non-retryable hard block")
	}
	fCode400 := transport.Frame{Type: "guardrail_blocked", Payload: json.RawMessage(`{"code":"400","message":"that content did not pass our automated check"}`)}
	if isRetryableGuardrailBlockedFrame(fCode400) || !isHardDeterministicGuardrailBlock(fCode400) {
		t.Fatal("P1-4 code:\"400\" guardrail_blocked must be non-retryable hard block")
	}
	fcCustom := newFakeFrameConn(4)
	attCustom := newTestTurnAttemptWithFakeConn(fcCustom, false)
	fcCustom.pushFrame("guardrail_blocked", map[string]any{"code": "custom_policy_block", "message": "blocked by org rule"})
	rkCustom, errCustom := attCustom.runIntermediateChunk(context.Background(), "chunk-custom-policy")
	if rkCustom != retryNone || abi.AsError(errCustom).HTTPStatus != http.StatusBadRequest {
		t.Fatalf("P1-4 chunk custom_policy_block must not retry, got rk=%v err=%v", rkCustom, errCustom)
	}
	fcAbort400 := newFakeFrameConn(4)
	attAbort400 := newTestTurnAttemptWithFakeConn(fcAbort400, false)
	fcAbort400.pushFrame("turn_aborted", map[string]any{"code": "built_in", "statusCode": 400, "reason": "content filter stopped"})
	rkAb, _ := attAbort400.runIntermediateChunk(context.Background(), "chunk-abort-400")
	if rkAb != retryNone {
		t.Fatalf("P1-4 turn_aborted statusCode=400 must not retry, got rk=%v", rkAb)
	}

	// [R32-2 P1-5 & P2-7] Namespaced 403/401 codes, credential_invalid, authenticationerror, and locked DLP contracts.
	for _, tc := range []struct {
		code   string
		msg    string
		status int
		want   int
	}{
		{"org_forbidden_policy_violation", "", 0, http.StatusForbidden},
		{"api_forbidden_policy_denied", "", 0, http.StatusForbidden},
		{"gateway_invalid_token_policy_denied", "", 0, http.StatusUnauthorized},
		{"org_expired_token_guardrail", "", 0, http.StatusUnauthorized},
		{"aws_expired_jwt_policy_blocked", "", 0, http.StatusUnauthorized},
		{"org_token_policy_denied", "", 0, http.StatusUnauthorized},
		// [R32-2 P1-6] authz_policy_*, dotted service codes, compact 401 exceptions.
		{"error", "authz_policy_denied", 0, http.StatusForbidden},
		{"service.rate.limit", "", 0, http.StatusTooManyRequests},
		{"billing.usage.limit", "", 0, http.StatusPaymentRequired},
		{"upstream_error", "CredentialExpiredException", 0, http.StatusUnauthorized},
		{"upstream_error", "credentials_invalid", 0, http.StatusUnauthorized},
		{"upstream_error", "authenticationerror", 0, http.StatusUnauthorized},
		{"upstream_error", "jwt.validation", 0, http.StatusUnauthorized},
		// [R32-2 P2-9] standalone dlp token on code side only.
		{"org_dlp_match", "unauthorized burst", 0, http.StatusBadRequest},
		// Fuzzy 401 must not swallow explicit DLP message when code is generic.
		{"error", "dlp_policy: invalid_token detected", 0, http.StatusBadRequest},
		// Locked contracts preserved.
		{"token_policy_denied", "", 0, http.StatusUnauthorized},
		{"token_content_filter", "", 0, http.StatusUnauthorized},
		{"token_dlp_policy", "", 0, http.StatusBadRequest},
		{"auth_token_dlp_blocked", "", 0, http.StatusBadRequest},
		{"credential_leak_dlp_policy", "", 0, http.StatusBadRequest},
		{"guardrail_blocked", "blocked", http.StatusBadRequest, http.StatusBadRequest},
	} {
		got := classifyUpstreamError(tc.code, tc.msg, tc.status, 0, false)
		if got.HTTPStatus != tc.want {
			t.Fatalf("classifyUpstreamError(%q, %q, %d) = HTTP %d (%v), want %d", tc.code, tc.msg, tc.status, got.HTTPStatus, got.Code, tc.want)
		}
	}
	if claudestream.HasStandaloneDLPToken("addlp") {
		t.Fatal("addlp must not match standalone dlp token")
	}
	if !claudestream.IsExplicitAuthnFailurePhrase("credential_invalid") || !claudestream.IsExplicitAuthnFailurePhrase("credentials_invalid") {
		t.Fatal("P2-7 credential_invalid/credentials_invalid must match IsExplicitAuthnFailurePhrase")
	}
	if isRetryableBuiltInContentFilterError("built_in", "credential_invalid") {
		t.Fatal("P2-7 credential_invalid must block built_in guardrail retry")
	}
	if isRetryableBuiltInContentFilterError("dlp_scan_failed", "That content did not pass our automated check") {
		t.Fatal("P2-9 standalone dlp code must block built_in guardrail retry")
	}

	// [R32-2 P2-8] isEditBranchRejectedError must reject guardrail/DLP/policy/token_policy_denied messages.
	for _, tc := range []struct {
		code string
		msg  string
		st   int
	}{
		{"error", "dlp_policy blocked original_message", http.StatusBadRequest},
		{"error", "blocked by guardrail: edit_message not supported", 0},
		{"error", "token_policy_denied: edit_message", 0},
		{"error", "credentials_invalid: edit_message", 0},
	} {
		if isEditBranchRejectedError(tc.code, tc.msg, tc.st) {
			t.Fatalf("P2-8 isEditBranchRejectedError(%q, %q, %d) must be false", tc.code, tc.msg, tc.st)
		}
	}
}
