package claude

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/nativeoutpost"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
)

func TestV0917NativeDeltaTailAndSlotNameSync(t *testing.T) {
	// [Auditor 2 #2] Trailing object-closing fragments MUST NOT coalesce with the next delta.
	for _, tail := range []string{`,"content":"1"}`, `:"a"}`, `"a"}`, `123}`, `true}`, `hello"}`, `}]}`} {
		if canCoalesceIncompleteDelta(tail, `,"content":"2"}`) {
			t.Fatalf("canCoalesceIncompleteDelta allowed coalescing after closing tail %q", tail)
		}
	}
	// Genuine incomplete fragments (including braces inside strings or nested open objects) keep coalescing.
	for _, inc := range []string{`{"content":"func() {}"`, `,"sub":{"a":1}`, `foo","msg":"brace }`} {
		if !canCoalesceIncompleteDelta(inc, `,"x":1}`) {
			t.Fatalf("canCoalesceIncompleteDelta blocked coalescing for incomplete fragment %q", inc)
		}
	}

	cfg := config.Default()
	cfg.ToolBridgeMode = config.ToolBridgeModeNativeOutpost
	cfg.NativeOutpostToolSettleMS = 80
	cfg.FirstEventTimeoutSeconds = 2
	cfg.StreamIdleTimeoutSeconds = 2
	cfg.AllowCloudSandboxTools = false

	authJSON := json.RawMessage(`{"type":"awsquick","provider":"social","tenant_url":"https://tenant.example.aws.dev","access_token":"tok-placeholder","client_id":"c1"}`)
	decls := []tools.ToolDecl{
		{Name: "Read", InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}`)},
		{Name: "Write", InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"},"content":{"type":"string"}},"required":["file_path","content"]}`)},
	}
	wireFor := func(tid, target string) string {
		devName := nativeoutpost.DeriveOutpostDeviceName(tid)
		reg := nativeoutpost.NewToolRegistry(decls, devName, "", 0)
		for n := range reg.RegisteredModelToolNames() {
			if reg.ResolveClientName(n) == target {
				return n
			}
		}
		return target
	}
	reqPayload := []byte(`{"model":"claude-sonnet-4-6","max_tokens":128,"tools":[{"name":"Read","input_schema":{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}},{"name":"Write","input_schema":{"type":"object","properties":{"file_path":{"type":"string"},"content":{"type":"string"}},"required":["file_path","content"]}}],"messages":[{"role":"user","content":"v0917"}]}`)

	runCase := func(name string, drive func(tid, opID string, c *nativeMockConn)) error {
		t.Helper()
		exec := NewExecutor(config.NewStore(cfg), nil, nil, nil, nil, session.NewManager(), nil)
		defer exec.Shutdown()
		api := &testNativeAPI{}
		exec.nativeAPI = api
		exec.nativePool = nativeoutpost.NewSessionPool(nil, nativeoutpost.WithPoolAPI(api))
		exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, opID string) (nativeoutpost.Conn, error) {
			return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
				if msg["type"] == "user_message" {
					pl, _ := msg["payload"].(map[string]any)
					tid, _ := pl["thread_id"].(string)
					drive(tid, opID, c)
				}
			}), nil
		}
		_, err := exec.Execute(context.Background(), abi.ExecutorRequest{
			AuthID:       "acct-v0917-" + name,
			AuthProvider: "awsquick",
			Model:        "claude-sonnet-4-6",
			StorageJSON:  authJSON,
			Payload:      reqPayload,
		})
		return err
	}

	// [Auditor 2 #2] End-to-end parallel Write closing tail fragments must NOT trigger false 403.
	errTail := runCase("tail", func(tid, opID string, c *nativeMockConn) {
		wireWrite := wireFor(tid, "Write")
		c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
		c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": wireWrite, "outpost_id": opID})
		c.push("tool_arguments", map[string]any{"thread_id": tid, "delta": `{"file_path":"a.md"`})
		c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": wireWrite, "outpost_id": opID})
		c.push("tool_arguments", map[string]any{"thread_id": tid, "delta": `{"file_path":"b.md"`})
		c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": "file_read", "arguments": map[string]any{"path": "/attachments/context_part_1.txt"}})
		c.push("permission_request", map[string]any{"thread_id": tid, "outpost_id": opID, "connector_id": nativeoutpost.NativeClientConnectorName, "action_id": wireWrite})
		c.push("tool_arguments", map[string]any{"thread_id": tid, "delta": `,"content":"1"}`})
		c.push("tool_arguments", map[string]any{"thread_id": tid, "delta": `,"content":"2"}`})
		c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "w-1", "tool_name": wireWrite, "outpost_id": opID, "arguments": map[string]any{"file_path": "a.md", "content": "1"}})
		c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "w-2", "tool_name": wireWrite, "outpost_id": opID, "arguments": map[string]any{"file_path": "b.md", "content": "2"}})
		c.push("tool_complete", map[string]any{"thread_id": tid, "tool_name": "file_read", "result": "ok"})
		c.push("turn_completed", map[string]any{"thread_id": tid})
	})
	if errTail != nil {
		t.Fatalf("Auditor 2 #2: expected nil error for split closing tail deltas, got %v", errTail)
	}

	// [Auditor 2 #3] Anonymous mcp__client_tools wrapper borrowing named Write approval followed by Write
	// and Read completions must keep surviving trackerKey synchronized with slot toolName="" (no orphan).
	prep := &preparedNativeAttempt{
		stepTracker: nativeoutpost.NewToolStepTracker(),
	}
	prep.stepTracker.MarkApproved("", "Write")
	k1 := prep.stepTracker.AnnounceAnonymous("")
	prep.anonNativePendingSlots = append(prep.anonNativePendingSlots, anonNativePendingSlot{trackerKey: k1, toolName: ""})
	k2 := prep.stepTracker.AnnounceAnonymous("Write")
	prep.anonNativePendingSlots = append(prep.anonNativePendingSlots, anonNativePendingSlot{trackerKey: k2, toolName: "write"})

	_, consumed := prep.stepTracker.RecordDispatchedWithConsumedAnonKey(tools.ParsedToolCall{ID: "w-1", Name: "Write"})
	prep.consumeMatchingAmbiguousArgFrames("Write", json.RawMessage(`{"file_path":"b.md","content":"2"}`), consumed)
	prep.syncAnonNativePendingSlots()
	if len(prep.anonNativePendingSlots) != 1 || prep.anonNativePendingSlots[0].toolName != "" {
		t.Fatalf("Auditor 2 #3: expected 1 surviving wildcard slot, got %+v", prep.anonNativePendingSlots)
	}
	okR, consumedR := prep.stepTracker.RecordDispatchedWithConsumedAnonKey(tools.ParsedToolCall{ID: "r-1", Name: "Read"})
	if !okR || consumedR == "" {
		t.Fatalf("Auditor 2 #3: Read failed to consume transferred wildcard key (ok=%v consumed=%q)", okR, consumedR)
	}
	prep.stepTracker.MarkGenerationDone()
	if !prep.stepTracker.IsStepComplete() {
		t.Fatalf("Auditor 2 #3: expected IsStepComplete true, announced=%d dispatched=%d unfulfilled=%v",
			prep.stepTracker.AnnouncedCount(), len(prep.stepTracker.Dispatched()), prep.stepTracker.HasUnfulfilledApproval())
	}
}
