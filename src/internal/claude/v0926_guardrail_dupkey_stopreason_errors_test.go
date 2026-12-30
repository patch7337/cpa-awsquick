package claude

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/claudestream"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/nativeoutpost"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
)

func TestV0926GuardrailDupKeyStopReasonAndErrorPrecedence(t *testing.T) {
	// [Auditor 2 P1-1] access_policy_denied MUST NOT match IsGuardrailRefusal or ExtractUpstreamStopReason.
	for _, nonRef := range []string{
		"access_policy_denied",
		"Access policy denied",
		"access_denied",
		"forbidden",
		"unauthorized_policy_denied",
		"token_policy_denied",
		"iam_policy_denied",
		"permission_policy_denied",
	} {
		if claudestream.IsGuardrailRefusal(nonRef) {
			t.Fatalf("P1-1 IsGuardrailRefusal(%q) must be false", nonRef)
		}
		if sr := claudestream.ExtractUpstreamStopReason(map[string]any{"stop_reason": nonRef}); sr == "refusal" {
			t.Fatalf("P1-1 ExtractUpstreamStopReason(%q) returned refusal", nonRef)
		}
	}

	// [Auditor 2 P2-2] dlp_violation / content_policy_violation / policy_blocked align across refusal & non-retryable checks.
	for _, hardCode := range []string{"DLP_VIOLATION", "dlp violation", "CONTENT_POLICY_VIOLATION", "POLICY_BLOCKED"} {
		if !claudestream.IsGuardrailRefusal(hardCode) {
			t.Fatalf("P2-2 expected IsGuardrailRefusal(%q)=true", hardCode)
		}
		f := transport.Frame{
			Type:    "guardrail_blocked",
			Payload: json.RawMessage(`{"code":"` + hardCode + `","message":"That content did not pass our automated check"}`),
		}
		if isRetryableGuardrailBlockedFrame(f) {
			t.Fatalf("P2-2 expected code=%q NOT retryable", hardCode)
		}
	}

	// [Auditor 2 P2-3] isContentFiltered runs nonRefusal exclusions BEFORE content_filter match and includes access/forbidden/permission/signature.
	for _, tc := range []struct {
		code string
		msg  string
	}{
		{"access_policy_denied", "Access denied due to content_filtered policy rule"},
		{"forbidden", "content filter stopped"},
		{"access_denied", "content_filtered"},
		{"signature_invalid", "content_filtered"},
		{"token_content_filter", "expired"},
		{"permission_denied", "content_filtered"},
	} {
		if isContentFiltered(tc.code, tc.msg) {
			t.Fatalf("P2-3 isContentFiltered(%q, %q) must be false", tc.code, tc.msg)
		}
	}
	if !isContentFiltered("content_filtered", "blocked") {
		t.Fatal("P2-3 genuine content_filtered must remain true")
	}
	// Preserve locked pre-commit guardrail_blocked 400 contract (must stay false here).
	if isContentFiltered("guardrail_blocked", "blocked") {
		t.Fatal("P2-3 guardrail_blocked must NOT match isContentFiltered (preserves HTTP 400 contract)")
	}

	// [Auditor 2 P2-4] Explicit forbidden / access_denied / access_policy_denied wins over fuzzy "unauthorized" message text.
	for _, code := range []string{"forbidden", "access_denied", "accessdenied", "access_policy_denied"} {
		err := classifyUpstreamError(code, "Access policy denied: unauthorized resource", 0, 0, false)
		if err == nil || err.HTTPStatus != http.StatusForbidden || err.Code != abi.ErrorCodeForbidden {
			t.Fatalf("P2-4 code=%q expected HTTP 403 ErrorCodeForbidden, got %+v", code, err)
		}
	}

	// [Auditor 2 P1-2] Duplicate-key tool_call with foreign outpost or bogus/empty callID must NOT consume unrelated anonymous slots/approvals.
	tr := nativeoutpost.NewToolStepTracker()
	tr.AnnounceAnonymous("read")
	dupForeign := transport.Frame{
		Type:    "tool_call",
		Payload: json.RawMessage(`{"thread_id":"th-own","outpost_id":"op-foreign","outpost_id":"op-own","tool_call_id":"bogus-id","tool_name":"read","arguments":{"x":1}}`),
	}
	if cid, ok := verifyDuplicateKeyToolCallExactCallID(dupForeign, map[string]struct{}{"th-own": {}}, "op-own"); ok {
		t.Fatalf("P1-2 expected foreign duplicate outpost rejected, got cid=%q", cid)
	}
	dupOwnedUnknown := transport.Frame{
		Type:    "tool_call",
		Payload: json.RawMessage(`{"thread_id":"th-own","outpost_id":"op-own","tool_call_id":"bogus-id","tool_name":"read","arguments":{"x":1},"arguments":{"x":2}}`),
	}
	if cid, ok := verifyDuplicateKeyToolCallExactCallID(dupOwnedUnknown, map[string]struct{}{"th-own": {}}, "op-own"); !ok || cid != "bogus-id" {
		t.Fatalf("P1-2 expected valid owned cid extracted, got ok=%v cid=%q", ok, cid)
	}
	if tr.UnannounceExactKeyed("bogus-id") || tr.AnnouncedCount() != 1 {
		t.Fatalf("P1-2 UnannounceExactKeyed must NOT consume anonymous slot for unknown id; announced=%d", tr.AnnouncedCount())
	}
	// Exact registered keyed callID on owned duplicate-key frame IS removed cleanly without touching unrelated anonymous slot.
	tr.AnnounceToolStart("keyed-dup", "read")
	if tr.AnnouncedCount() != 2 {
		t.Fatalf("P1-2 expected 2 slots (anon + keyed-dup), got %d", tr.AnnouncedCount())
	}
	if !tr.UnannounceExactKeyed("keyed-dup") || tr.HasExactKeyedPending("keyed-dup") || tr.AnnouncedCount() != 1 {
		t.Fatalf("P1-2 expected exact keyed-dup removed while preserving anonymous slot; announced=%d", tr.AnnouncedCount())
	}

	// [Auditor 2 P1-1 & P2-1 end-to-end] Native stream:
	// (a) access_policy_denied error pre-commit returns HTTP 403 ErrorCodeForbidden (not 200 refusal).
	// (b) intermediate tool_error reason="max_tokens" does NOT poison final turn_completed stop_reason="end_turn".
	cfg := config.Default()
	cfg.ToolBridgeMode = config.ToolBridgeModeNativeOutpost
	cfg.NativeOutpostToolSettleMS = 40
	cfg.FirstEventTimeoutSeconds = 2
	cfg.StreamIdleTimeoutSeconds = 2
	exec := NewExecutor(config.NewStore(cfg), nil, nil, nil, nil, session.NewManager(), nil)
	defer exec.Shutdown()
	api := &testNativeAPI{}
	exec.nativeAPI = api
	exec.nativePool = nativeoutpost.NewSessionPool(nil, nativeoutpost.WithPoolAPI(api))

	authJSON := json.RawMessage(`{"type":"awsquick","provider":"social","tenant_url":"https://tenant.example.aws.dev","access_token":"tok-placeholder","client_id":"c1"}`)
	reqPayload := []byte(`{"model":"claude-sonnet-4-6","max_tokens":64,"tools":[{"name":"read_file","input_schema":{"type":"object","properties":{"path":{"type":"string"}}}}],"messages":[{"role":"user","content":"hi"}]}`)

	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, _ string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
				c.push("error", map[string]any{"thread_id": tid, "code": "access_policy_denied", "message": "IAM access policy denied"})
			}
		}), nil
	}
	_, err403 := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID: "acct-v0926-403", AuthProvider: "awsquick", Model: "claude-sonnet-4-6",
		StorageJSON: authJSON, Payload: reqPayload,
	})
	if pe := abi.AsError(err403); pe == nil || pe.HTTPStatus != http.StatusForbidden || pe.Code != abi.ErrorCodeForbidden {
		t.Fatalf("P1-1 expected HTTP 403 ErrorCodeForbidden for access_policy_denied, got %+v", err403)
	}

	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, _ string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
				c.push("status", map[string]any{"thread_id": tid, "reason": "max_tokens", "message": "transient sub-step"})
				c.push("text_delta", map[string]any{"thread_id": tid, "delta": "Done."})
				c.push("turn_completed", map[string]any{"thread_id": tid, "stop_reason": "end_turn"})
			}
		}), nil
	}
	respEnd, errEnd := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID: "acct-v0926-sr", AuthProvider: "awsquick", Model: "claude-sonnet-4-6",
		StorageJSON: authJSON, Payload: reqPayload,
	})
	if errEnd != nil {
		t.Fatalf("P2-1 Execute failed: %v", errEnd)
	}
	if !strings.Contains(string(respEnd.Payload), `"stop_reason":"end_turn"`) {
		t.Fatalf("P2-1 expected stop_reason=end_turn unaffected by intermediate status reason, got %s", respEnd.Payload)
	}
	_ = tools.ToolDecl{}
}
