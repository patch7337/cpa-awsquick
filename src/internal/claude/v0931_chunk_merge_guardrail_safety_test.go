package claude

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/claudestream"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickclean"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
)

func TestV0931Round31ChunkMergeGuardrailAndNormalizedSafetyCodes(t *testing.T) {
	cfg := config.Default()
	exec := NewExecutor(config.NewStore(cfg), nil, nil, nil, nil, session.NewManager(), nil)
	defer exec.Shutdown()

	// [Auditor 2 P1-1] chunk.go: hard DLP/policy guardrail_blocked and turn_aborted must NOT retry,
	// 503 WS error must retryTransientConn, and XML turn_aborted built_in must retry.
	fcDLP := newFakeFrameConn(2)
	fcDLP.pushFrame("guardrail_blocked", map[string]any{"code": "dlp_policy", "message": "DLP policy blocked sensitive data"})
	attDLP := &turnAttempt{conn: fcDLP, ts: &turnSession{cfg: cfg, exec: exec}, plan: session.AcquirePlan{ThreadID: "th-dlp-31"}}
	rk, err := attDLP.runIntermediateChunk(context.Background(), "part")
	if rk != retryNone || abi.AsError(err).HTTPStatus != http.StatusBadRequest {
		t.Fatalf("P1-1 chunk dlp_policy guardrail_blocked must return non-retryable 400, got rk=%v err=%v", rk, err)
	}

	fcHard := newFakeFrameConn(2)
	fcHard.pushFrame("guardrail_blocked", map[string]any{"code": "guardrail_blocked", "statusCode": 400})
	attHard := &turnAttempt{conn: fcHard, ts: &turnSession{cfg: cfg, exec: exec}, plan: session.AcquirePlan{ThreadID: "th-hard-31"}}
	rk, err = attHard.runIntermediateChunk(context.Background(), "part")
	if rk != retryNone || abi.AsError(err).HTTPStatus != http.StatusBadRequest {
		t.Fatalf("P1-1 chunk hard guardrail_blocked 400 must return non-retryable 400, got rk=%v err=%v", rk, err)
	}

	fcPolAb := newFakeFrameConn(2)
	fcPolAb.pushFrame("turn_aborted", map[string]any{"code": "policy_violation", "reason": "policy violation"})
	attPolAb := &turnAttempt{conn: fcPolAb, ts: &turnSession{cfg: cfg, exec: exec}, plan: session.AcquirePlan{ThreadID: "th-polab-31"}}
	rk, err = attPolAb.runIntermediateChunk(context.Background(), "part")
	if rk != retryNone || abi.AsError(err).HTTPStatus != http.StatusBadRequest {
		t.Fatalf("P1-1 chunk policy_violation turn_aborted must return non-retryable 400, got rk=%v err=%v", rk, err)
	}

	fc503 := newFakeFrameConn(2)
	fc503.pushFrame("error", map[string]any{"statusCode": 503, "message": "service unavailable"})
	att503 := &turnAttempt{conn: fc503, ts: &turnSession{cfg: cfg, exec: exec}, plan: session.AcquirePlan{ThreadID: "th-503-31"}}
	rk, _ = att503.runIntermediateChunk(context.Background(), "part")
	if rk != retryTransientConn {
		t.Fatalf("P1-1 chunk 503 error must return retryTransientConn, got %v", rk)
	}

	attXML := &turnAttempt{conn: newFakeFrameConn(2), ts: &turnSession{cfg: cfg, exec: exec}, plan: session.AcquirePlan{ThreadID: "th-xml-31"}}
	out, handled := attXML.dispatchFirstBusinessFrame(
		context.Background(),
		transport.InboundEvent{Frame: transport.Frame{Type: "turn_aborted", Payload: json.RawMessage(`{"code":"built_in","reason":"content filter stopped"}`)}},
		"turn_aborted", &graceTimer{}, nil, 0,
	)
	if !handled || out.retry != retryGuardrailTransient || !errors.Is(out.err, errTransientGuardrail) {
		t.Fatalf("P1-1 XML turn_aborted built_in must trigger retryGuardrailTransient, got handled=%v out=%+v", handled, out)
	}

	// [Auditor 2 P1-2 & P1-3] mergeJSONMapNonEmpty 3 directions + extractErrorFieldsRecursive / extractExplicitGuardrailRefusalFields.
	p12Cases := []struct {
		name     string
		fType    string
		raw      string
		payload  string
		wantCode string
		wantGr   bool
	}{
		{"map_raw_str_payload", "turn_aborted", `{"error":{"message":"content_filtered"}}`, `{"error":"access_denied"}`, "access_denied", false},
		{"str_raw_placeholder_payload", "turn_aborted", `{"error":"access_denied"}`, `{"error":{"code":"turn_aborted","message":"content_filtered"}}`, "access_denied", false},
		{"top_code_placeholder_override", "turn_aborted", `{"code":"access_denied"}`, `{"code":"error","message":"content_filtered"}`, "access_denied", false},
	}
	for _, tc := range p12Cases {
		t.Run(tc.name, func(t *testing.T) {
			f := transport.Frame{Type: tc.fType, Raw: json.RawMessage(tc.raw), Payload: json.RawMessage(tc.payload)}
			code, _, _, _, gr := parseTurnAbortedFrame(f, nil)
			if code != tc.wantCode || gr != tc.wantGr {
				t.Fatalf("P1-2 %s got (code=%q gr=%v), want (%q %v)", tc.name, code, gr, tc.wantCode, tc.wantGr)
			}
		})
	}
	for _, pl := range []string{
		`{"code":"guardrail_blocked","error":{"code":"access_denied"}}`,
		`{"type":"guardrail_intervention","error":{"code":"expired_token"}}`,
	} {
		code, _, _, _ := parseWSErrorFrame(transport.Frame{Type: "guardrail_blocked", Payload: json.RawMessage(pl)})
		if code != "access_denied" && code != "expired_token" {
			t.Fatalf("P1-3 parseWSErrorFrame kept placeholder %q for %s", code, pl)
		}
	}
	if isRetryableGuardrailBlockedFrame(transport.Frame{Type: "guardrail_blocked", Payload: json.RawMessage(`{"code":"built_in","error":{"code":"access_denied"}}`)}) {
		t.Fatal("P1-3 built_in wrapping access_denied must NOT be retryable")
	}

	// [Auditor 2 P1-4] Non-prefix IAM/access policies -> 403; token_/auth_/credential_ DLP -> refusal/400 (not 401).
	for _, c := range []string{
		"org_access_policy_violation",
		"aws_access_policy_violation",
		"scp_permission_policy_denied",
		"vpc_access_policy_blocked",
		"org_iam_policy_violation",
	} {
		if !claudestream.IsExplicitForbiddenCode(c) || claudestream.IsGuardrailRefusal(c) {
			t.Fatalf("P1-4 %s must be forbidden (not guardrail)", c)
		}
		if got := classifyUpstreamError(c, "denied", 0, 0, false).HTTPStatus; got != http.StatusForbidden {
			t.Fatalf("P1-4 %s got HTTP %d, want 403", c, got)
		}
	}
	for _, c := range []string{"token_dlp_policy", "auth_token_dlp_blocked", "credential_leak_dlp_policy"} {
		if claudestream.IsExplicitAuthnCode(c) || !claudestream.IsGuardrailRefusal(c) {
			t.Fatalf("P1-4 %s must be guardrail refusal (not 401 authn)", c)
		}
	}

	// [Auditor 2 P1-5] Hyphenated and camelCase safety/DLP/policy codes normalized everywhere.
	for _, c := range []string{"dlp-policy-token-leak", "policy-violation", "PolicyViolation", "DlpPolicyViolation", "SafetyBlock"} {
		if !claudestream.IsGuardrailRefusal(c) {
			t.Fatalf("P1-5 IsGuardrailRefusal(%q) must be true", c)
		}
	}
	for _, tc := range [][2]string{
		{"policy-violation", "blocked"},
		{"dlp-policy", "unauthorized burst"},
		{"PolicyViolation", "token expired"},
	} {
		if got := classifyUpstreamError(tc[0], tc[1], 0, 0, false).HTTPStatus; got != http.StatusBadRequest {
			t.Fatalf("P1-5 classifyUpstreamError(%q,%q) got %d, want 400", tc[0], tc[1], got)
		}
	}
	for _, msg := range []string{"dlp-policy", "policy-violation", "PolicyViolation", "content-policy-violation"} {
		if isRetryableBuiltInContentFilterError("built_in", msg) {
			t.Fatalf("P1-5 built_in + %q must not retry", msg)
		}
	}

	// [Auditor 2 P2-1] Prose mentioning "token" / "signature" must NOT disable BUILT_IN cold retry.
	if !isRetryableBuiltInContentFilterError("BUILT_IN_CONTENT_FILTER", "Your request involving token counting did not pass our automated check. Please try asking again.") {
		t.Fatal("P2-1 prose mentioning 'token' wrongly disabled BUILT_IN retry")
	}
	if isRetryableBuiltInContentFilterError("built_in_guardrail", "unauthorized") {
		t.Fatal("P2-1 explicit unauthorized must still disable retry")
	}
	if isRetryableBuiltInContentFilterError("built_in", "invalid_token") {
		t.Fatal("P2-1 explicit invalid_token must still disable retry")
	}

	// [Auditor 2 P2-2] Fuzzy 401 additions + validation_error.
	for _, msg := range []string{"expired_signature", "credential_expired", "credentials expired", "jwt_invalid"} {
		if got := classifyUpstreamError("upstream_error", msg, 0, 0, false).HTTPStatus; got != http.StatusUnauthorized {
			t.Fatalf("P2-2 %q got %d, want 401", msg, got)
		}
	}
	if got := classifyUpstreamError("validation_error", "unauthorized", 0, 0, false).HTTPStatus; got != http.StatusBadRequest {
		t.Fatalf("P2-2 validation_error got %d, want 400", got)
	}

	// [Auditor 2 P2-3] XML first-event turn_aborted redacts account PII in reason.
	red := quickclean.NewAccountPIIRedactor(true, quickclean.AccountIdentity{Email: "alice@example.com", ActorARN: "arn:aws:iam::123456789012:user/alice", AWSAccountID: "123456789012"})
	attPII := &turnAttempt{conn: newFakeFrameConn(2), piiRedactor: red, ts: &turnSession{cfg: cfg, exec: exec}, plan: session.AcquirePlan{ThreadID: "th-pii-31"}}
	outPII, _ := attPII.dispatchFirstBusinessFrame(
		context.Background(),
		transport.InboundEvent{Frame: transport.Frame{Type: "turn_aborted", Payload: json.RawMessage(`{"code":"access_denied","reason":"Account 123456789012 user alice@example.com denied"}`)}},
		"turn_aborted", &graceTimer{}, nil, 0,
	)
	if outPII.err == nil || strings.Contains(outPII.err.Error(), "alice@example.com") || strings.Contains(outPII.err.Error(), "123456789012") {
		t.Fatalf("P2-3 account PII leaked in turn_aborted error: %v", outPII.err)
	}

	// [Auditor 2 P2-4] isEditBranchRejectedError blocks 5xx, guardrail_blocked 400, and msg 403/401.
	if isEditBranchRejectedError("internal_error", "edit_message failed", http.StatusServiceUnavailable) {
		t.Fatal("P2-4 status 503 must not trigger edit-branch retry")
	}
	if isEditBranchRejectedError("error", "access_denied: edit_message branch not supported", 0) {
		t.Fatal("P2-4 msg access_denied must not trigger edit-branch retry")
	}
	if isEditBranchRejectedError("guardrail_blocked", "blocked", http.StatusBadRequest) {
		t.Fatal("P2-4 guardrail_blocked 400 must not trigger edit-branch retry")
	}
}
