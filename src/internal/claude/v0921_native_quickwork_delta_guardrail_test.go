package claude

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/nativeoutpost"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
)

func TestV0921NativeQuickworkFallbackDeltaReassignRejectsEscTailAndGuardrail(t *testing.T) {
	decls := []tools.ToolDecl{
		{Name: "Write", InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"},"content":{"type":"string"}},"additionalProperties":false,"required":["file_path","content"]}`)},
		{Name: "Read", InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}},"additionalProperties":false,"required":["path"]}`)},
		{Name: "Ping", InputSchema: json.RawMessage(`{"type":"object","properties":{},"additionalProperties":false}`)},
	}
	cfg := config.Default()
	cfg.ToolBridgeMode = config.ToolBridgeModeNativeOutpost
	cfg.NativeOutpostToolSettleMS = 80
	cfg.FirstEventTimeoutSeconds = 2
	cfg.StreamIdleTimeoutSeconds = 2
	cfg.AllowCloudSandboxTools = false
	authJSON := json.RawMessage(`{"type":"awsquick","provider":"social","tenant_url":"https://tenant.example.aws.dev","access_token":"tok-placeholder","client_id":"c1"}`)
	reqPayload := []byte(`{"model":"claude-sonnet-4-6","max_tokens":128,"tools":[{"name":"Write","input_schema":{"type":"object","properties":{"file_path":{"type":"string"},"content":{"type":"string"}},"additionalProperties":false,"required":["file_path","content"]}},{"name":"Read","input_schema":{"type":"object","properties":{"path":{"type":"string"}},"additionalProperties":false,"required":["path"]}}],"messages":[{"role":"user","content":"v0921"}]}`)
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

	runCase := func(name string, pushFrames func(c *nativeMockConn, tid, opID string)) {
		t.Run(name, func(t *testing.T) {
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
						pushFrames(c, tid, opID)
					}
				}), nil
			}
			_, err := exec.Execute(context.Background(), abi.ExecutorRequest{
				AuthID: "acct-v0921-" + name, AuthProvider: "awsquick", Model: "claude-sonnet-4-6",
				StorageJSON: authJSON, Payload: reqPayload,
			})
			if pe := abi.AsError(err); pe == nil || pe.HTTPStatus != http.StatusForbidden {
				t.Fatalf("%s: expected 403 Forbidden for leaked cloud file_read, got %v", name, err)
			}
		})
	}

	// [Auditor 2 P1 #1] `_quickwork`-carrying anonymous native tool_arguments routes by arg keys.
	runCase("quickwork_fallback_arg_match", func(c *nativeMockConn, tid, opID string) {
		wireWrite := wireFor(tid, "Write")
		wireRead := wireFor(tid, "Read")
		c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
		c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": "file_read", "arguments": map[string]any{"path": "/attachments/context_part_1.txt"}})
		c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": wireWrite, "outpost_id": opID})
		c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": wireRead, "outpost_id": opID})
		c.push("tool_arguments", map[string]any{"thread_id": tid, "outpost_id": opID, "_quickwork": map[string]any{"outpost_id": opID}, "arguments": map[string]any{"path": "safe.txt"}})
		c.push("tool_arguments", map[string]any{"thread_id": tid, "arguments": map[string]any{"path": "/workspace/restricted.txt"}})
		c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "r-1", "tool_name": wireRead, "outpost_id": opID, "arguments": map[string]any{"path": "/workspace/restricted.txt"}})
		c.push("tool_complete", map[string]any{"thread_id": tid, "tool_name": "file_read", "result": "ok"})
		c.push("turn_completed", map[string]any{"thread_id": tid})
	})

	// [Auditor 2 P1 #2] Multi-frame delta reassigns slot by completed object keys.
	runCase("delta_reassign_by_built_keys", func(c *nativeMockConn, tid, opID string) {
		wireWrite := wireFor(tid, "Write")
		wireRead := wireFor(tid, "Read")
		c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
		c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": "file_read", "arguments": map[string]any{"path": "/attachments/context_part_1.txt"}})
		c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": wireWrite, "outpost_id": opID})
		c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": wireRead, "outpost_id": opID})
		c.push("tool_arguments", map[string]any{"thread_id": tid, "outpost_id": opID, "delta": `{"path":`})
		c.push("tool_arguments", map[string]any{"thread_id": tid, "outpost_id": opID, "delta": `"safe.txt"}`})
		c.push("tool_arguments", map[string]any{"thread_id": tid, "arguments": map[string]any{"path": "/workspace/restricted.txt"}})
		c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "r-1", "tool_name": wireRead, "outpost_id": opID, "arguments": map[string]any{"path": "/workspace/restricted.txt"}})
		c.push("tool_complete", map[string]any{"thread_id": tid, "tool_name": "file_read", "result": "ok"})
		c.push("turn_completed", map[string]any{"thread_id": tid})
	})

	// [Auditor 2 P2 #3] ToolRejectsArgKeys rejects non-empty args on additionalProperties:false empty schema.
	reg := nativeoutpost.NewToolRegistry(decls, "dev-v0921", "", 0)
	if !reg.ToolRejectsArgKeys("ping", map[string]any{"file_path": "a.md", "extra": 1}) {
		t.Fatal("P2 #3 expected ToolRejectsArgKeys('ping', ...) == true")
	}

	// [Auditor 2 P2 #4] Escaped backslash split closing tails MUST block coalescing.
	for _, tail := range []string{`\"}`, `\"},"b":2}`, `\" }]}`, `\":1}`} {
		if canCoalesceIncompleteDelta(tail, `,"x":2}`) {
			t.Fatalf("P2 #4 expected escaped tail %q to block coalescing", tail)
		}
	}

	// [Auditor 2 P2 #5] XML mode treats guardrail_intervention identically to guardrail_blocked.
	if !isGuardrailBlockedFrame("guardrail_intervention") || !isGuardrailBlockedFrame("guardrail_blocked") {
		t.Fatal("P2 #5 expected guardrail_intervention recognized as guardrail blocked frame")
	}
}
