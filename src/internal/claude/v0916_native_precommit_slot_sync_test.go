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

func TestV0916NativePrecommitSlotSyncAndProgressDelta(t *testing.T) {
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
	reqPayload := []byte(`{"model":"claude-sonnet-4-6","max_tokens":128,"tools":[{"name":"Read","input_schema":{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}},{"name":"Write","input_schema":{"type":"object","properties":{"file_path":{"type":"string"},"content":{"type":"string"}},"required":["file_path","content"]}}],"messages":[{"role":"user","content":"v0916"}]}`)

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
			AuthID:       "acct-v0916-" + name,
			AuthProvider: "awsquick",
			Model:        "claude-sonnet-4-6",
			StorageJSON:  authJSON,
			Payload:      reqPayload,
		})
		return err
	}

	// [Auditor 2 P2-4] extractStrictSingleArgObjectFromRawFrame supports all delta carriers
	// under progress and rejects non-scalar progress telemetry fields.
	for _, key := range []string{"delta", "partial_json", "arguments_delta", "argumentsDelta", "input_delta", "inputDelta"} {
		raw := `{"thread_id":"t1","progress":{"status":"streaming","` + key + `":"{\"path\":\"src/a.go\"}"}}`
		obj, ok := extractStrictSingleArgObjectFromRawFrame(json.RawMessage(raw))
		if !ok || obj["path"] != "src/a.go" {
			t.Fatalf("P2-4: failed to extract progress.%s: ok=%v obj=%+v", key, ok, obj)
		}
	}
	if obj, ok := extractStrictSingleArgObjectFromRawFrame(json.RawMessage(`{"thread_id":"t1","progress":{"status":{"evil":1},"delta":"{\"path\":\"src/a.go\"}"}}`)); ok {
		t.Fatalf("P2-4: accepted non-scalar progress.status: %+v", obj)
	}
	if obj, ok := extractStrictSingleArgObjectFromRawFrame(json.RawMessage(`{"thread_id":"t1","progress":{"message":"--pre=cat","delta":"{\"path\":\"src/a.go\"}"}}`)); ok {
		t.Fatalf("P2-4: accepted dangerous progress.message: %+v", obj)
	}

	// [Auditor 2 P2-1] restoreAnonymousApproval upgrade preserves trackerKey link so ambiguous
	// frame is consumed and subsequent cloud ripgrep is not falsely aborted.
	errP21 := runCase("p21", func(tid, opID string, c *nativeMockConn) {
		wireRead := wireFor(tid, "Read")
		c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
		c.push("permission_request", map[string]any{"thread_id": tid, "outpost_id": opID, "connector_id": nativeoutpost.NativeClientConnectorName, "action_id": wireRead})
		c.push("tool_start", map[string]any{"thread_id": tid, "tool_id": "named-r", "tool_name": wireRead, "outpost_id": opID, "arguments": map[string]any{"path": "named.go"}})
		c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": "ripgrep", "arguments": map[string]any{"path": "/attachments/context_part_1.txt", "pattern": "hi"}})
		c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": wireRead, "outpost_id": opID})
		c.push("tool_arguments", map[string]any{"thread_id": tid, "arguments": map[string]any{"path": "anon.go"}})
		// Restore anonymous approval onto the anonymous read start slot via named approval of named-r.
		c.push("permission_request", map[string]any{"thread_id": tid, "outpost_id": opID, "connector_id": nativeoutpost.NativeClientConnectorName, "action_id": wireRead, "tool_use_id": "named-r"})
		// Complete named-r first so syncAnonNativePendingSlots checks upgradedAnonKeys on surviving anon slot.
		c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "named-r", "tool_name": wireRead, "outpost_id": opID, "arguments": map[string]any{"path": "named.go"}})
		c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "r-anon", "tool_name": wireRead, "outpost_id": opID, "arguments": map[string]any{"path": "anon.go"}})
		c.push("tool_complete", map[string]any{"thread_id": tid, "tool_name": "ripgrep", "result": "ok"})
		c.push("turn_completed", map[string]any{"thread_id": tid})
	})
	if errP21 != nil {
		t.Fatalf("P2-1: expected nil error after restoreAnonymousApproval upgrade, got %v", errP21)
	}

	// [Auditor 2 P2-2] Two anonymous Read slots where slot 1 is upgraded deterministically via approval:
	// r-2 arrives first so RecordDispatched consumes slot 1's approved key while consumeMatchingAmbiguousArgFrames
	// pops slot 2 and transfers slot 2's live trackerKey onto surviving slot 1 until r-1 arrives.
	errP22 := runCase("p22", func(tid, opID string, c *nativeMockConn) {
		wireRead := wireFor(tid, "Read")
		c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
		c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": "ripgrep", "arguments": map[string]any{"path": "/attachments/context_part_1.txt", "pattern": "hi"}})
		c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": wireRead, "outpost_id": opID})
		c.push("tool_arguments", map[string]any{"thread_id": tid, "arguments": map[string]any{"path": "a.go"}})
		c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": wireRead, "outpost_id": opID})
		c.push("tool_arguments", map[string]any{"thread_id": tid, "arguments": map[string]any{"path": "b.go"}})
		c.push("permission_request", map[string]any{"thread_id": tid, "outpost_id": opID, "connector_id": nativeoutpost.NativeClientConnectorName, "action_id": wireRead})
		c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "r-2", "tool_name": wireRead, "outpost_id": opID, "arguments": map[string]any{"path": "b.go"}})
		c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "r-1", "tool_name": wireRead, "outpost_id": opID, "arguments": map[string]any{"path": "a.go"}})
		c.push("tool_complete", map[string]any{"thread_id": tid, "tool_name": "ripgrep", "result": "ok"})
		c.push("turn_completed", map[string]any{"thread_id": tid})
	})
	if errP22 != nil {
		t.Fatalf("P2-2: expected nil error for mixed approved/unapproved anon Read slots, got %v", errP22)
	}

	// [Auditor 2 P2-3] Two anonymous Write slots: slot 1 has inline args (sawUnambiguous=true),
	// slot 2 streams ambiguous args (b.md). Out-of-order w-2 arriving before w-1 must pop slot 2,
	// consume b.md's frame, and transfer slot 2's live trackerKey onto surviving slot 1.
	errP23 := runCase("p23", func(tid, opID string, c *nativeMockConn) {
		wireWrite := wireFor(tid, "Write")
		c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
		c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": "ripgrep", "arguments": map[string]any{"path": "/attachments/context_part_1.txt", "pattern": "hi"}})
		c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": wireWrite, "outpost_id": opID, "arguments": map[string]any{"file_path": "a.md", "content": "1"}})
		c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": wireWrite, "outpost_id": opID})
		c.push("tool_arguments", map[string]any{"thread_id": tid, "arguments": map[string]any{"file_path": "b.md", "content": "2"}})
		// Out-of-order: w-2 (streaming) finishes before w-1 (inline).
		c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "w-2", "tool_name": wireWrite, "outpost_id": opID, "arguments": map[string]any{"file_path": "b.md", "content": "2"}})
		c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "w-1", "tool_name": wireWrite, "outpost_id": opID, "arguments": map[string]any{"file_path": "a.md", "content": "1"}})
		c.push("tool_complete", map[string]any{"thread_id": tid, "tool_name": "ripgrep", "result": "ok"})
		c.push("turn_completed", map[string]any{"thread_id": tid})
	})
	if errP23 != nil {
		t.Fatalf("P2-3: expected nil error for out-of-order Write completions, got %v", errP23)
	}
}
