package claude

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/nativeoutpost"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
)

func TestV0924ForeignWrapperGuardrailPeekMergeAndPreCommitToolCall(t *testing.T) {
	// [Auditor 2 P1-1] Unverified virtual-outpost / truncated tool names are foreign wrapper frames.
	for _, wire := range []string{
		"mcp__client_tools",
		"mcp__client_tools__tool__0123456789abcdef_read",
		"tool__0123456789abcdef_read",
		"device_deadbeefcafebabe_tool__0123456789abcdef_read",
		"t_01234567_deadbeef_tool__0123456789abcdef_read",
	} {
		if !isForeignWrapperFrame(false, wire, nil) {
			t.Fatalf("P1-1 expected %q classified as foreign wrapper frame", wire)
		}
		if isForeignWrapperFrame(true, wire, nil) {
			t.Fatalf("P1-1 native frame %q must not be classified as foreign wrapper", wire)
		}
	}
	if !isForeignWrapperFrame(false, "", map[string]any{"tool_name": "t_01234567_deadbeef_tool__0123456789abcdef_read"}) {
		t.Fatal("P1-1 expected empty top-level with nested truncated virtual-outpost tool_name flagged foreign")
	}
	if isForeignWrapperFrame(false, "file_read", nil) {
		t.Fatal("P1-1 cloud tool file_read must NOT be classified as foreign wrapper")
	}

	// [Auditor 2 P1-2 & P2-4] DLP_POLICY guardrail_blocked with automated-check text: NO retry + HTTP 400.
	dlpFrame := transport.Frame{
		Type:    "guardrail_blocked",
		Raw:     json.RawMessage(`{"type":"guardrail_blocked","payload":{"code":"DLP_POLICY","message":"That content did not pass our automated check"}}`),
		Payload: json.RawMessage(`{"code":"DLP_POLICY","message":"That content did not pass our automated check"}`),
	}
	if isRetryableGuardrailBlockedFrame(dlpFrame) {
		t.Fatal("P2-4 expected DLP_POLICY guardrail_blocked frame NOT retryable even with automated-check text")
	}

	// [Auditor 2 P1-4] Non-clobbering mergeJSONObject preserves f.Raw fields when f.Payload has empty/null/{}.
	mergedFrame := transport.Frame{
		Type:    "error",
		Raw:     json.RawMessage(`{"type":"error","code":"CONTENT_FILTERED","error":{"message":"Policy violation"},"payload":{"code":"","error":{}}}`),
		Payload: json.RawMessage(`{"code":"","error":{}}`),
	}
	mCode, mMsg, _, _ := parseWSErrorFrame(mergedFrame)
	if mCode != "CONTENT_FILTERED" || !strings.Contains(mMsg, "Policy violation") {
		t.Fatalf("P1-4 mergeJSONObject clobbered Raw error fields: code=%q msg=%q", mCode, mMsg)
	}

	// [Auditor 2 P2-3] Space-separated "content filter" / "policy violation" classify as HTTP 400.
	for _, msg := range []string{"The model's content filter stopped this reply.", "Request denied due to policy violation."} {
		err := classifyUpstreamError("", msg, 0, 0, false)
		if err == nil || err.Code != abi.ErrorCodeRequestScoped || err.HTTPStatus != http.StatusBadRequest {
			t.Fatalf("P2-3 expected 400 RequestScoped for %q, got %+v", msg, err)
		}
	}

	// [Auditor 2 P2-1] Duplicate-key JSON and top-level+progress conflicting carriers must NOT mark slot[0].
	decls := []tools.ToolDecl{
		{Name: "Read", InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}},"additionalProperties":false}`)},
		{Name: "Write", InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"},"content":{"type":"string"}},"additionalProperties":false}`)},
	}
	reg := nativeoutpost.NewToolRegistry(decls, "dev-v0924", "", nativeoutpost.MaxNativeOutpostTools)
	newAttempt := func() *preparedNativeAttempt {
		return &preparedNativeAttempt{
			reg: reg,
			anonNativePendingSlots: []anonNativePendingSlot{
				{toolName: "read", startSeq: 1},
				{toolName: "write", startSeq: 2},
			},
		}
	}
	dupPayload := json.RawMessage(`{"arguments":{"path":"a.go"},"arguments":{"path":"b.go"}}`)
	pDup := newAttempt()
	pDup.noteUnambiguousAnonNativeArgFrameWithToolName("", nil, dupPayload)
	if pDup.anonNativePendingSlots[0].sawUnambiguous || pDup.anonNativePendingSlots[1].sawUnambiguous {
		t.Fatalf("P2-1 duplicate-key payload falsely marked pending slot unambiguous: %+v", pDup.anonNativePendingSlots)
	}
	conflictPayload := json.RawMessage(`{"arguments":{"path":"a.go"},"progress":{"input":{"path":"b.go"}}}`)
	var conflictMap map[string]any
	_ = json.Unmarshal(conflictPayload, &conflictMap)
	if _, ok := extractConcreteArgObjectFromNativePayload(conflictMap, conflictPayload); ok {
		t.Fatal("P2-1 expected top-level + progress direct carrier conflict rejected")
	}
	pConflict := newAttempt()
	pConflict.noteUnambiguousAnonNativeArgFrameWithToolName("", conflictMap, conflictPayload)
	if pConflict.anonNativePendingSlots[0].sawUnambiguous || pConflict.anonNativePendingSlots[1].sawUnambiguous {
		t.Fatalf("P2-1 conflicting top-level+progress carriers falsely marked pending slot: %+v", pConflict.anonNativePendingSlots)
	}

	// [Auditor 2 P1-2 & P2-4 end-to-end] guardrail_blocked with DLP_POLICY -> 1 attempt + HTTP 400.
	cfg := config.Default()
	cfg.ToolBridgeMode = config.ToolBridgeModeNativeOutpost
	cfg.NativeOutpostToolSettleMS = 40
	cfg.FirstEventTimeoutSeconds = 2
	cfg.StreamIdleTimeoutSeconds = 2
	authJSON := json.RawMessage(`{"type":"awsquick","provider":"social","tenant_url":"https://tenant.example.aws.dev","access_token":"tok-placeholder","client_id":"c1"}`)
	reqPayload := []byte(`{"model":"claude-sonnet-4-6","max_tokens":64,"tools":[{"name":"Read","input_schema":{"type":"object","properties":{"path":{"type":"string"}},"additionalProperties":false}}],"messages":[{"role":"user","content":"hi"}]}`)
	exec := NewExecutor(config.NewStore(cfg), nil, nil, nil, nil, session.NewManager(), nil)
	defer exec.Shutdown()
	api := &testNativeAPI{}
	exec.nativeAPI = api
	exec.nativePool = nativeoutpost.NewSessionPool(nil, nativeoutpost.WithPoolAPI(api))
	attempts := 0
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, _ string) (nativeoutpost.Conn, error) {
		attempts++
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				c.push("guardrail_blocked", map[string]any{
					"thread_id": tid,
					"code":      "DLP_POLICY",
					"message":   "That content did not pass our automated check",
				})
			}
		}), nil
	}
	_, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID: "acct-v0924-dlp", AuthProvider: "awsquick", Model: "claude-sonnet-4-6",
		StorageJSON: authJSON, Payload: reqPayload,
	})
	if err == nil || attempts != 1 {
		t.Fatalf("P1-2/P2-4 expected 1 attempt failure, got attempts=%d err=%v", attempts, err)
	}
	if pe := abi.AsError(err); pe == nil || pe.Code != abi.ErrorCodeRequestScoped || pe.HTTPStatus != http.StatusBadRequest {
		t.Fatalf("P1-2 expected 400 RequestScoped for DLP_POLICY guardrail_blocked, got %+v", err)
	}

	// [Auditor 2 P2-2] awaitNativeFirstEvent rejects !hasProof and unregistered tool_call with pre-commit HTTP 403.
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, _ string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				c.push("tool_call", map[string]any{
					"tool_call_id": "forged-1",
					"tool_name":    "mcp__client_tools__foreign",
					"arguments":    map[string]any{"path": "/etc/passwd"},
				})
			}
		}), nil
	}
	_, err = exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID: "acct-v0924-noproof", AuthProvider: "awsquick", Model: "claude-sonnet-4-6",
		StorageJSON: authJSON, Payload: reqPayload,
	})
	if pe := abi.AsError(err); pe == nil || pe.HTTPStatus != http.StatusForbidden || !strings.Contains(pe.Message, "missing ownership proof") {
		t.Fatalf("P2-2 expected pre-commit 403 missing ownership proof, got %+v", err)
	}

	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, opID string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				c.push("tool_call", map[string]any{
					"thread_id":    tid,
					"outpost_id":   opID,
					"tool_call_id": "unreg-1",
					"tool_name":    "device_deadbeefdeadbeef_tool__0123456789abcdef_bash",
					"arguments":    map[string]any{"command": "id"},
				})
			}
		}), nil
	}
	_, err = exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID: "acct-v0924-unreg", AuthProvider: "awsquick", Model: "claude-sonnet-4-6",
		StorageJSON: authJSON, Payload: reqPayload,
	})
	if pe := abi.AsError(err); pe == nil || pe.HTTPStatus != http.StatusForbidden || !strings.Contains(pe.Message, "blocked unregistered native tool_call") {
		t.Fatalf("P2-2 expected pre-commit 403 unregistered tool_call, got %+v", err)
	}

	// [Auditor 2 P2-3 end-to-end] Post-commit WS error with empty code and "content filter stopped" emits refusal.
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, _ string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
				c.push("text_delta", map[string]any{"thread_id": tid, "delta": "Partial"})
				c.push("error", map[string]any{"thread_id": tid, "message": "The model's content filter stopped this reply."})
			}
		}), nil
	}
	respRef, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID: "acct-v0924-postfilter", AuthProvider: "awsquick", Model: "claude-sonnet-4-6",
		StorageJSON: authJSON, Payload: reqPayload,
	})
	if err != nil {
		t.Fatalf("P2-3 post-commit content filter should emit refusal, got err=%v", err)
	}
	if !strings.Contains(string(respRef.Payload), `"stop_reason":"refusal"`) {
		t.Fatalf("P2-3 expected stop_reason=refusal, got %s", respRef.Payload)
	}

	// [Auditor 2 P1-3] peekInitialText preserves commitFilter WS error frame and breaks immediately.
	fc := newFakeFrameConn(4)
	fc.pushFrame("error", map[string]any{"code": "content_filtered", "message": "blocked"})
	fc.pushFrame("turn_aborted", map[string]any{"reason": "should not override refusal"})
	att := &turnAttempt{
		conn: fc,
		ts:   &turnSession{cfg: cfg},
	}
	out, fatal := att.peekInitialText(context.Background(), "Sorry")
	if fatal {
		t.Fatalf("P1-3 expected peekInitialText to preserve commitFilter error (fatal=false), got fatal=true err=%v", out.err)
	}
	if len(att.peekedEvents) != 1 || strings.ToLower(strings.TrimSpace(att.peekedEvents[0].Frame.Type)) != "error" {
		t.Fatalf("P1-3 expected exactly 1 peeked error event (break immediately), got %+v", att.peekedEvents)
	}
}
