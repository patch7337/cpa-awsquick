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

func TestV0933Round33GuardrailForbiddenDetailAndStatusPreservation(t *testing.T) {
	// [R33-2 P1-2] Strong content-safety markers beat bare `forbidden` and token boundary avoids `unforbidden`.
	for _, tc := range []struct {
		code   string
		msg    string
		status int
		want   int
	}{
		{"dlp_policy_forbidden", "", 0, http.StatusBadRequest},
		{"guardrail_forbidden_content", "", 0, http.StatusBadRequest},
		{"content_filter_forbidden", "", 0, http.StatusBadRequest},
		{"error", "dlp_policy: forbidden keyword detected", 0, http.StatusBadRequest},
		{"built_in", "response contains forbidden topic", 0, http.StatusBadGateway},
		{"unforbidden_content", "", 0, http.StatusBadGateway},
		{"org_forbidden_policy_violation", "", 0, http.StatusForbidden},
		{"api_forbidden_policy_denied", "", 0, http.StatusForbidden},
		// [R33-2 P2-6] auth_error/autherror, token_policy_denied/token_content_filter, and compact DLP markers.
		{"autherror_guardrail", "", 0, http.StatusUnauthorized},
		{"error", "auth_error: policy_violation", 0, http.StatusUnauthorized},
		{"upstream_error", "AuthErrorException", 0, http.StatusUnauthorized},
		{"error", "token_policy_denied", 0, http.StatusUnauthorized},
		{"error", "token_content_filter", 0, http.StatusUnauthorized},
		{"token_dlpblocked", "", 0, http.StatusBadRequest},
		{"error", "dlppolicy: invalid_token", 0, http.StatusBadRequest},
	} {
		got := classifyUpstreamError(tc.code, tc.msg, tc.status, 0, false)
		if got.HTTPStatus != tc.want {
			t.Fatalf("classifyUpstreamError(%q, %q, %d) = HTTP %d (%v), want %d", tc.code, tc.msg, tc.status, got.HTTPStatus, got.Code, tc.want)
		}
	}
	if !claudestream.IsGuardrailRefusal("dlppolicy_token_leak") {
		t.Fatal("P2-6 expected IsGuardrailRefusal(dlppolicy_token_leak) == true")
	}
	if !claudestream.IsGuardrailRefusal("dlp_policy_forbidden") {
		t.Fatal("P1-2 expected IsGuardrailRefusal(dlp_policy_forbidden) == true")
	}

	// [R33-2 P1-3] Nested `detail` map must NOT be overwritten by string fallback.
	detailFrames := []transport.Frame{
		{
			Type:    "turn_aborted",
			Raw:     json.RawMessage(`{"error":{"detail":{"code":"access_denied","message":"IAM denied"}}}`),
			Payload: json.RawMessage(`{"error":"content filter stopped this reply"}`),
		},
		{
			Type:    "turn_aborted",
			Raw:     json.RawMessage(`{"error":"content filter stopped this reply"}`),
			Payload: json.RawMessage(`{"error":{"detail":{"code":"access_denied","message":"IAM denied"}}}`),
		},
	}
	for i, f := range detailFrames {
		code, _, _, _, isGR := parseTurnAbortedFrame(f, nil)
		if code != "access_denied" || isGR {
			t.Fatalf("P1-3 case %d expected access_denied isGuardrail=false, got code=%q isGR=%t", i, code, isGR)
		}
	}

	// [R33-2 P1-4] Non-generic `type` field must win over placeholder/safety `code`.
	typeFrames := []transport.Frame{
		{
			Type:    "turn_aborted",
			Raw:     json.RawMessage(`{"error":{"type":"access_denied","message":"denied"}}`),
			Payload: json.RawMessage(`{"error":"content_filtered"}`),
		},
		{
			Type:    "turn_aborted",
			Raw:     json.RawMessage(`{"error":"content_filtered"}`),
			Payload: json.RawMessage(`{"error":{"type":"access_denied","message":"denied"}}`),
		},
		{
			Type:    "turn_aborted",
			Payload: json.RawMessage(`{"code":"guardrail_blocked","type":"access_denied","reason":"blocked"}`),
		},
		{
			Type:    "turn_aborted",
			Payload: json.RawMessage(`{"code":"error","type":"expired_token","message":"content filter stopped"}`),
		},
	}
	for i, f := range typeFrames {
		code, _, _, _, isGR := parseTurnAbortedFrame(f, nil)
		if isGR || (code != "access_denied" && code != "expired_token") {
			t.Fatalf("P1-4 case %d expected 403/401 non-guardrail, got code=%q isGR=%t", i, code, isGR)
		}
	}

	// [R33-2 P1-5] chunk.go guardrail_blocked with empty code must still honor msg non-refusal, dlp, and numeric code:400.
	for _, tc := range []struct {
		name string
		pl   map[string]any
		want int
	}{
		{"msg_access_denied", map[string]any{"message": "access_denied"}, http.StatusForbidden},
		{"msg_expired_token", map[string]any{"message": "expired_token"}, http.StatusUnauthorized},
		{"msg_rate_limit", map[string]any{"message": "rate_limit_exceeded"}, http.StatusTooManyRequests},
		{"msg_dlp", map[string]any{"message": "blocked by dlp"}, http.StatusBadRequest},
		{"numeric_code_400", map[string]any{"code": 400, "message": "blocked"}, http.StatusBadRequest},
	} {
		fc := newFakeFrameConn(4)
		att := newTestTurnAttemptWithFakeConn(fc, false)
		fc.pushFrame("guardrail_blocked", tc.pl)
		rk, err := att.runIntermediateChunk(context.Background(), "chunk-"+tc.name)
		if rk != retryNone || abi.AsError(err).HTTPStatus != tc.want {
			t.Fatalf("P1-5 %s expected retryNone HTTP %d, got rk=%v err=%v", tc.name, tc.want, rk, err)
		}
	}

	// [R33-2 P2-7] Message-side standalone dlp & edit-branch moderation/built_in/automated-check exclusions.
	if isRetryableBuiltInContentFilterError("built_in", "blocked by dlp") {
		t.Fatal("P2-7 message-side standalone dlp must block built_in retry")
	}
	for _, tc := range []struct {
		code string
		msg  string
		st   int
	}{
		{"moderation", "edit_message rejected", http.StatusBadRequest},
		{"built_in", "That content did not pass our automated check.", http.StatusBadRequest},
		{"built_in", "auth_error: edit_message", 0},
		{"built_in", "token_content_filter", 0},
	} {
		if isEditBranchRejectedError(tc.code, tc.msg, tc.st) {
			t.Fatalf("P2-7 isEditBranchRejectedError(%q, %q, %d) must be false", tc.code, tc.msg, tc.st)
		}
	}

	// [R33-2 P2-8] Numeric HTTP status code strings must be preserved when overwritten by a preferred error code.
	_, _, st1, _ := parseWSErrorFrame(transport.Frame{Type: "error", Payload: json.RawMessage(`{"code":"429","error":{"code":"access_denied"}}`)})
	if st1 != http.StatusTooManyRequests {
		t.Fatalf("P2-8 expected preserved status 429, got %d", st1)
	}
	_, _, st2, _, _ := parseTurnAbortedFrame(transport.Frame{
		Type:    "turn_aborted",
		Raw:     json.RawMessage(`{"error":{"error_code":"401"}}`),
		Payload: json.RawMessage(`{"error":"access_denied"}`),
	}, nil)
	if st2 != http.StatusUnauthorized {
		t.Fatalf("P2-8 expected preserved status 401, got %d", st2)
	}
}
