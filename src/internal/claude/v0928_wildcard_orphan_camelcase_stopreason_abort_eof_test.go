package claude

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/claudestream"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/nativeoutpost"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
)

func TestV0928WildcardOrphanCamelCaseStopReasonAbortAndEOF(t *testing.T) {
	// [Auditor 2 P1-1A] Removing wildcard slot with unrelated named sibling and orphaned named approval.
	trA := nativeoutpost.NewToolStepTracker()
	trA.AnnounceToolStart("k1", "")
	trA.AnnounceToolStart("k2", "bash")
	trA.MarkApproved("", "read")
	if !trA.UnannounceExactKeyed("k1") {
		t.Fatal("P1-1A expected k1 removed")
	}
	if trA.HasUnfulfilledApproval() || trA.AnnouncedCount() != 1 {
		t.Fatalf("P1-1A ghost approval revived: hasUnfulfilled=%v announced=%d", trA.HasUnfulfilledApproval(), trA.AnnouncedCount())
	}

	// [Auditor 2 P1-1B] Removing wildcard slot when unkeyedApproved[""]==0 must drop orphaned "read", NOT real "bash".
	trB := nativeoutpost.NewToolStepTracker()
	trB.AnnounceToolStart("k1", "")
	trB.AnnounceToolStart("k2", "bash")
	trB.MarkApproved("", "read")
	trB.MarkApproved("", "bash")
	if !trB.UnannounceExactKeyed("k1") {
		t.Fatal("P1-1B expected k1 removed")
	}
	if !trB.RecordDispatched(tools.ParsedToolCall{ID: "k2", Name: "bash"}) {
		t.Fatal("P1-1B expected k2 dispatch recorded")
	}
	if trB.HasUnfulfilledApproval() {
		t.Fatalf("P1-1B real bash approval dropped and orphaned read turned into ghost approval")
	}

	// [Auditor 2 P2-2] CamelCase and concatenated lowercase authn codes stay 401/excluded.
	for _, code := range []string{"TokenValidation_invalid_request", "ExpiredToken_policy_violation", "tokenvalidation_invalid_request"} {
		err := classifyUpstreamError(code, "token expired", 0, 0, false)
		if err == nil || err.HTTPStatus != http.StatusUnauthorized || err.Code != abi.ErrorCodeUnauthorized {
			t.Fatalf("P2-2 code=%q expected HTTP 401 Unauthorized, got %+v", code, err)
		}
	}
	if sr, has := claudestream.ExtractUpstreamStopReasonExplicit(map[string]any{"reason": "TokenValidation_policy_violation"}); has || sr != "" {
		t.Fatalf("P2-2 TokenValidation_policy_violation must not become refusal: sr=%q has=%v", sr, has)
	}
	if isContentFiltered("expiredtoken", "content filter stopped") || isContentFiltered("tokenvalidation", "content_filtered") {
		t.Fatal("P2-2 concatenated authn code matched isContentFiltered")
	}
	if claudestream.IsGuardrailRefusal("expiredtoken_guardrail") {
		t.Fatal("P2-2 expiredtoken_guardrail matched IsGuardrailRefusal")
	}

	// [Auditor 2 P2-3] Unknown lifecycle reason values return ("", false) instead of wiping prior max_tokens/refusal.
	for _, unk := range []string{"completed", "normal", "finished", "done", "ok", "success", "stream_closed"} {
		if sr, has := claudestream.ExtractUpstreamStopReasonExplicit(map[string]any{"reason": unk}); has || sr != "" {
			t.Fatalf("P2-3 unknown reason=%q returned (%q, %v), expected ('', false)", unk, sr, has)
		}
	}
	if sr, has := claudestream.ExtractUpstreamStopReasonExplicit(map[string]any{"stop_reason": "end_turn"}); !has || sr != "" {
		t.Fatalf("P2-3 explicit end_turn must reset: got (%q, %v)", sr, has)
	}

	// [Auditor 2 P2-4A/B/C] Service priority over 403, org_dlp_* anchor, and access_policy_violation -> 403.
	if err := classifyUpstreamError("iam_throttled", "rate limit exceeded", 0, 0, false); err == nil || err.HTTPStatus != http.StatusTooManyRequests {
		t.Fatalf("P2-4A expected 429 for iam_throttled, got %+v", err)
	}
	if err := classifyUpstreamError("access_denied_rate_limit", "too many requests", 0, 0, false); err == nil || err.HTTPStatus != http.StatusTooManyRequests {
		t.Fatalf("P2-4A expected 429 for access_denied_rate_limit, got %+v", err)
	}
	if err := classifyUpstreamError("permission_denied_quota_exceeded", "quota exceeded", 0, 0, false); err == nil || err.HTTPStatus != http.StatusPaymentRequired {
		t.Fatalf("P2-4A expected 402 for permission_denied_quota_exceeded, got %+v", err)
	}
	if !claudestream.IsGuardrailRefusal("org_dlp_policy_token_leak") {
		t.Fatal("P2-4B expected org_dlp_policy_token_leak to stay guardrail refusal")
	}
	if err := classifyUpstreamError("org_dlp_policy_token_leak", "unauthorized token pattern in prompt", 0, 0, false); err == nil || err.HTTPStatus != http.StatusBadRequest {
		t.Fatalf("P2-4B expected 400 for org_dlp_policy_token_leak, got %+v", err)
	}
	if err := classifyUpstreamError("error", "dlp_violation: blocked", 0, 0, false); err == nil || err.HTTPStatus != http.StatusBadRequest {
		t.Fatalf("P2-4B expected 400 for dlp_violation message, got %+v", err)
	}
	if err := classifyUpstreamError("access_policy_violation", "unauthorized", 0, 0, false); err == nil || err.HTTPStatus != http.StatusForbidden {
		t.Fatalf("P2-4C expected 403 for access_policy_violation, got %+v", err)
	}

	// [Auditor 2 P2-5] Native precommit/chunk turn_aborted recognizes dlp_violation as 400 and does not hardcode 502.
	cfg := config.Default()
	exec := NewExecutor(config.NewStore(cfg), nil, nil, nil, nil, session.NewManager(), nil)
	defer exec.Shutdown()
	fc := newFakeFrameConn(2)
	fc.pushFrame("turn_aborted", map[string]any{"reason": "access_denied: content_filtered"})
	att := &turnAttempt{conn: fc, retriedGuardrail: true, ts: &turnSession{cfg: cfg, exec: exec}, plan: session.AcquirePlan{ThreadID: "th-ab-28"}}
	rk, rawErr := att.runIntermediateChunk(context.Background(), "part")
	if pe := abi.AsError(rawErr); rk != retryNone || pe == nil || pe.HTTPStatus != http.StatusForbidden {
		t.Fatalf("P2-5 expected access_denied: content_filtered turn_aborted -> 403 (not refusal/502), got rk=%v err=%+v", rk, rawErr)
	}

	// [Auditor 2 P2-6] verifyDuplicateKeyToolCallExactCallID rejects trailing JSON tokens after closing `}`.
	trailing := transport.Frame{
		Type:    "tool_call",
		Payload: json.RawMessage(`{"thread_id":"th-own","outpost_id":"op-own","tool_call_id":"k1","arguments":{}}{"outpost_id":"op-foreign"}`),
	}
	if cid, ok := verifyDuplicateKeyToolCallExactCallID(trailing, map[string]struct{}{"th-own": {}}, "op-own"); ok {
		t.Fatalf("P2-6 trailing foreign JSON object bypassed verifyDuplicateKeyToolCallExactCallID: cid=%q", cid)
	}
}
