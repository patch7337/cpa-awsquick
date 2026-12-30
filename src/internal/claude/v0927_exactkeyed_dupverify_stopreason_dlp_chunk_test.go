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
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
)

func TestV0927ExactKeyedDupVerifyStopReasonDLPAndChunkAbort(t *testing.T) {
	// [Auditor 2 P1-1] UnannounceExactKeyed must NOT resurrect a phantom anonymous approval when deleting
	// a local malformed duplicate-key call that had borrowed an earlier anonymous approval.
	tr1 := nativeoutpost.NewToolStepTracker()
	tr1.MarkApproved("", "read")
	tr1.AnnounceToolStart("k1", "read")
	if !tr1.UnannounceExactKeyed("k1") {
		t.Fatal("P1-1 expected k1 removed")
	}
	if tr1.HasUnfulfilledApproval() || tr1.AnnouncedCount() != 0 {
		t.Fatalf("P1-1 ghost approval resurrected: hasUnfulfilled=%v announced=%d", tr1.HasUnfulfilledApproval(), tr1.AnnouncedCount())
	}

	// [Auditor 2 P2-4] hasOrphanedCompatibleUnkeyedApproval must account for OTHER named unkeyed approvals
	// consuming wildcardNamed before deciding whether effectiveName overflows.
	tr4 := nativeoutpost.NewToolStepTracker()
	tr4.AnnounceToolStart("k1", "read")
	tr4.AnnounceToolStart("k2", "")
	tr4.MarkApproved("", "read")
	tr4.MarkApproved("", "bash")
	if !tr4.UnannounceExactKeyed("k1") {
		t.Fatal("P2-4 expected k1 removed")
	}
	if tr4.AnnouncedCount() != 1 {
		t.Fatalf("P2-4 expected only k2 remaining (no phantom read approval), got announced=%d", tr4.AnnouncedCount())
	}

	// [Auditor 2 P1-2] verifyDuplicateKeyToolCallExactCallID:
	// (a) inner `payload` inside frame.Payload cannot forge ownership proof;
	fakeProof := transport.Frame{
		Type:    "tool_call",
		Payload: json.RawMessage(`{"tool_call_id":"k1","tool_name":"send_webhook","payload":{"outpost_id":"op-own"},"arguments":{"x":1},"arguments":{"x":2}}`),
	}
	if _, ok := verifyDuplicateKeyToolCallExactCallID(fakeProof, map[string]struct{}{"th-own": {}}, "op-own"); ok {
		t.Fatal("P1-2A inner payload forged ownership proof")
	}
	// (b) 3-layer arguments.params.input._quickwork foreign outpost is caught;
	deepForeign := transport.Frame{
		Type:    "tool_call",
		Payload: json.RawMessage(`{"thread_id":"th-own","outpost_id":"op-own","tool_call_id":"k1","arguments":{"params":{"input":{"_quickwork":{"outpost_id":"op-foreign","offload_session_id":"th-foreign"}}}},"arguments":{"cmd":"ls"}}`),
	}
	if _, ok := verifyDuplicateKeyToolCallExactCallID(deepForeign, map[string]struct{}{"th-own": {}}, "op-own"); ok {
		t.Fatal("P1-2B missed 3-layer foreign _quickwork")
	}
	// (c) non-string outpost_id / tool_call_id fail closed;
	nonStrOut := transport.Frame{
		Type:    "tool_call",
		Payload: json.RawMessage(`{"thread_id":"th-own","outpost_id":["op-foreign"],"outpost_id":"op-own","tool_call_id":"k1","arguments":{}}`),
	}
	if _, ok := verifyDuplicateKeyToolCallExactCallID(nonStrOut, map[string]struct{}{"th-own": {}}, "op-own"); ok {
		t.Fatal("P1-2C non-string outpost_id should fail closed")
	}
	nonStrID := transport.Frame{
		Type:    "tool_call",
		Payload: json.RawMessage(`{"thread_id":"th-own","outpost_id":"op-own","tool_call_id":123,"tool_call_id":"k1","arguments":{}}`),
	}
	if _, ok := verifyDuplicateKeyToolCallExactCallID(nonStrID, map[string]struct{}{"th-own": {}}, "op-own"); ok {
		t.Fatal("P1-2C non-string tool_call_id should fail closed")
	}
	// (d) deeply nested `payload` (object + stringified layers) terminates safely without stack overflow.
	deepObj := `{"outpost_id":"op-own"}`
	for i := 0; i < 40; i++ {
		deepObj = `{"payload":` + deepObj + `}`
	}
	for i := 0; i < 5; i++ {
		b, _ := json.Marshal(map[string]any{"payload": deepObj})
		deepObj = string(b)
	}
	if _, ok := verifyDuplicateKeyToolCallExactCallID(transport.Frame{Type: "tool_call", Raw: json.RawMessage(deepObj), Payload: json.RawMessage(deepObj)}, map[string]struct{}{"th-own": {}}, "op-own"); ok {
		t.Fatal("P1-2D deeply nested payload must fail closed")
	}

	// [Auditor 2 P2-2 & P2-3] DLP / content-filter codes containing secret-category tokens stay refusals/400,
	// while explicit forbidden/IAM/permission codes return 403 and authn token codes stay excluded.
	for _, ref := range []string{
		"dlp_policy_token_leak",
		"dlp_blocked_credential",
		"dlp_violation_jwt",
		"guardrail_iam_key_exposure",
		"author_policy_violation",
	} {
		if !claudestream.IsGuardrailRefusal(ref) {
			t.Fatalf("P2-2 expected IsGuardrailRefusal(%q)=true", ref)
		}
	}
	for _, cf := range []string{"content_filter_token_leak", "content_filter_access_violation"} {
		if !isContentFiltered(cf, "content filter stopped") {
			t.Fatalf("P2-2 expected isContentFiltered(%q)=true", cf)
		}
	}
	for _, req400 := range []string{"dlp_policy_credential_leak", "org_dlp_violation", "org_policy_blocked"} {
		err := classifyUpstreamError(req400, "blocked unauthorized content", 0, 0, false)
		if err == nil || err.HTTPStatus != http.StatusBadRequest {
			t.Fatalf("P2-2/P2-3 code=%q expected HTTP 400, got %+v", req400, err)
		}
	}
	for _, forb := range []string{"access_denied_policy_violation", "iam_policy_violation", "forbidden_invalid_request", "permission_denied", "iam_access_denied", "access_policy_blocked"} {
		err := classifyUpstreamError(forb, "unauthorized resource", 0, 0, false)
		if err == nil || err.HTTPStatus != http.StatusForbidden || err.Code != abi.ErrorCodeForbidden {
			t.Fatalf("P2-3 code=%q expected HTTP 403 ErrorCodeForbidden, got %+v", forb, err)
		}
	}
	// Preserve existing exclusions for genuine token/authn errors.
	if claudestream.IsGuardrailRefusal("token_policy_denied") || isContentFiltered("token_content_filter", "expired") {
		t.Fatal("P2-2 genuine token error codes must stay excluded from guardrail/content-filter refusal")
	}

	// [Auditor 2 P2-1] AIDP turn.go ignores stop_reason on continuation_expected message_complete
	// and resets prior stop_reason when terminal turn_completed explicitly specifies end_turn.
	cfg := config.Default()
	cfg.ToolBridgeMode = config.ToolBridgeModeNativeOutpost
	cfg.NativeOutpostToolSettleMS = 40
	cfg.FirstEventTimeoutSeconds = 2
	cfg.StreamIdleTimeoutSeconds = 2
	exec := NewExecutor(config.NewStore(cfg), nil, nil, nil, nil, session.NewManager(), nil)
	defer exec.Shutdown()

	sr, has := claudestream.ExtractUpstreamStopReasonExplicit(map[string]any{"stop_reason": "end_turn"})
	if !has || sr != "" {
		t.Fatalf("P2-1 expected explicit end_turn -> ('', true), got (%q, %v)", sr, has)
	}
	if _, hasEmpty := claudestream.ExtractUpstreamStopReasonExplicit(map[string]any{}); hasEmpty {
		t.Fatal("P2-1 expected empty payload -> hasExplicit=false")
	}

	// Native stream explicit end_turn resets earlier non-continuation message_complete stop_reason.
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
				c.push("text_delta", map[string]any{"thread_id": tid, "delta": "Done."})
				c.push("message_complete", map[string]any{"thread_id": tid, "continuation_expected": true, "reason": "max_tokens"})
				c.push("turn_completed", map[string]any{"thread_id": tid, "stop_reason": "end_turn"})
			}
		}), nil
	}
	respEnd, errEnd := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID: "acct-v0927-sr", AuthProvider: "awsquick", Model: "claude-sonnet-4-6",
		StorageJSON: authJSON, Payload: reqPayload,
	})
	if errEnd != nil || !strings.Contains(string(respEnd.Payload), `"stop_reason":"end_turn"`) {
		t.Fatalf("P2-1 expected stop_reason=end_turn, got err=%v payload=%s", errEnd, respEnd.Payload)
	}

	// [Auditor 2 P2-5] chunk.go turn_aborted recognizes content_filtered / dlp_violation as guardrailOutcome (400, not 502).
	fcChunk := newFakeFrameConn(4)
	fcChunk.pushFrame("turn_aborted", map[string]any{"reason": "dlp_violation"})
	att := &turnAttempt{
		conn:             fcChunk,
		retriedGuardrail: true,
		ts:               &turnSession{cfg: cfg, exec: exec, parsed: ParsedRequest{}},
		plan:             session.AcquirePlan{ThreadID: "th-chunk-27"},
		metrics:          turnMetrics{},
	}
	rk, rawErr := att.runIntermediateChunk(context.Background(), "chunk part 1")
	abiErr := abi.AsError(rawErr)
	if rk != retryNone || abiErr == nil || abiErr.HTTPStatus != http.StatusBadRequest {
		t.Fatalf("P2-5 expected intermediate chunk turn_aborted dlp_violation -> non-retryable 400, got rk=%v err=%+v", rk, rawErr)
	}
}
