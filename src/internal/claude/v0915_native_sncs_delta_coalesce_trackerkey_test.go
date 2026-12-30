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

func TestV0915NativeSNCSDeltaCoalesceAndTrackerKey(t *testing.T) {
	cfg := config.Default()
	cfg.ToolBridgeMode = config.ToolBridgeModeNativeOutpost
	cfg.NativeOutpostToolSettleMS = 80
	cfg.FirstEventTimeoutSeconds = 2
	cfg.StreamIdleTimeoutSeconds = 2
	cfg.AllowCloudSandboxTools = false

	authJSON := json.RawMessage(`{"type":"awsquick","provider":"social","tenant_url":"https://tenant.example.aws.dev","access_token":"tok-placeholder","client_id":"c1"}`)
	decls := []tools.ToolDecl{
		{Name: "Bash", InputSchema: json.RawMessage(`{"type":"object","properties":{"command":{"type":"string"}},"required":["command"]}`)},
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
	reqPayload := []byte(`{"model":"claude-sonnet-4-6","max_tokens":128,"tools":[{"name":"Bash","input_schema":{"type":"object","properties":{"command":{"type":"string"}},"required":["command"]}},{"name":"Read","input_schema":{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}},{"name":"Write","input_schema":{"type":"object","properties":{"file_path":{"type":"string"},"content":{"type":"string"}},"required":["file_path","content"]}}],"messages":[{"role":"user","content":"v0915"}]}`)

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
			AuthID:       "acct-v0915-" + name,
			AuthProvider: "awsquick",
			Model:        "claude-sonnet-4-6",
			StorageJSON:  authJSON,
			Payload:      reqPayload,
		})
		return err
	}

	// [Auditor 2 P1-1] _sncs and unsafe telemetry keys MUST NOT be ignored in extractStrictSingleArgObjectFromRawFrame.
	for _, raw := range []string{
		`{"thread_id":"t1","arguments":{"path":"src/a.go"},"_sncs":{"path":"/etc/passwd"}}`,
		`{"thread_id":"t1","arguments":{"path":"src/a.go"},"_quickwork":{"x":1}}`,
		`{"thread_id":"t1","arguments":{"path":"src/a.go"},"timestamp":"--pre=cat"}`,
	} {
		if obj, ok := extractStrictSingleArgObjectFromRawFrame(json.RawMessage(raw)); ok {
			t.Fatalf("P1-1: accepted unsafe meta frame %s -> %+v", raw, obj)
		}
	}

	// [Auditor 2 P2-2] All 6 top-level delta carriers work in extractPureAmbiguousDelta and end-to-end split delta.
	for _, key := range []string{"delta", "partial_json", "arguments_delta", "argumentsDelta", "input_delta", "inputDelta"} {
		if d, ok := extractPureAmbiguousDelta(json.RawMessage(`{"thread_id":"t1","` + key + `":"{"}`)); !ok || d != "{" {
			t.Fatalf("P2-2: extractPureAmbiguousDelta missed %s: ok=%v d=%q", key, ok, d)
		}
	}
	errP22 := runCase("p22", func(tid, opID string, c *nativeMockConn) {
		wireRead := wireFor(tid, "Read")
		wireWrite := wireFor(tid, "Write")
		c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
		c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": wireRead, "outpost_id": opID})
		c.push("tool_arguments", map[string]any{"thread_id": tid, "partial_json": "{"})
		c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": "file_read", "arguments": map[string]any{"path": "/attachments/context_part_1.txt"}})
		c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": wireWrite, "outpost_id": opID})
		c.push("tool_arguments", map[string]any{"thread_id": tid, "partial_json": `"path":"a.go"}`})
		c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "r-ok", "tool_name": wireRead, "outpost_id": opID, "arguments": map[string]any{"path": "a.go"}})
		c.push("tool_complete", map[string]any{"thread_id": tid, "tool_name": "file_read", "result": "ok"})
		c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "w-ok", "tool_name": wireWrite, "outpost_id": opID, "arguments": map[string]any{"file_path": "b.md", "content": "ok"}})
		c.push("turn_completed", map[string]any{"thread_id": tid})
	})
	if errP22 != nil {
		t.Fatalf("P2-2: expected nil error for split partial_json delta, got %v", errP22)
	}

	// [Auditor 2 P2-3] recordAmbiguousAnonArgFrame MUST NOT coalesce a new '{'-starting object
	// onto an incomplete tail delta frame.
	if canCoalesceIncompleteDelta(`"path":"a.go"}`, `{"file_path":"b.md"`) {
		t.Fatal("P2-3: canCoalesceIncompleteDelta allowed coalescing new '{' object onto tail fragment")
	}
	errP23 := runCase("p23", func(tid, opID string, c *nativeMockConn) {
		wireRead := wireFor(tid, "Read")
		wireWrite := wireFor(tid, "Write")
		c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
		c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": wireRead, "outpost_id": opID})
		c.push("tool_arguments", map[string]any{"thread_id": tid, "delta": "{"})
		c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": "file_read", "arguments": map[string]any{"path": "/attachments/context_part_1.txt"}})
		c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": wireWrite, "outpost_id": opID})
		c.push("tool_arguments", map[string]any{"thread_id": tid, "delta": `"path":"a.go"}`})
		c.push("tool_arguments", map[string]any{"thread_id": tid, "delta": `{"file_path":"b.md"`})
		c.push("tool_arguments", map[string]any{"thread_id": tid, "delta": `,"content":"hi"}`})
		c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "r-1", "tool_name": wireRead, "outpost_id": opID, "arguments": map[string]any{"path": "a.go"}})
		c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "w-1", "tool_name": wireWrite, "outpost_id": opID, "arguments": map[string]any{"file_path": "b.md", "content": "hi"}})
		c.push("tool_complete", map[string]any{"thread_id": tid, "tool_name": "file_read", "result": "ok"})
		c.push("turn_completed", map[string]any{"thread_id": tid})
	})
	if errP23 != nil {
		t.Fatalf("P2-3: expected nil error when concurrent tail and new '{' frame stay split, got %v", errP23)
	}

	// [Auditor 2 P2-4] Anonymous nameless tool_error stays synchronized with ToolStepTracker via trackerKey.
	errP24 := runCase("p24", func(tid, opID string, c *nativeMockConn) {
		wireBash := wireFor(tid, "Bash")
		wireWrite := wireFor(tid, "Write")
		c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
		c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": wireBash, "outpost_id": opID, "arguments": map[string]any{"command": "ls"}})
		c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": wireWrite, "outpost_id": opID})
		c.push("tool_error", map[string]any{"thread_id": tid, "outpost_id": opID, "error": "aborted"})
		c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": "file_read", "arguments": map[string]any{"path": "/attachments/context_part_1.txt"}})
		c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": wireWrite, "outpost_id": opID})
		c.push("tool_arguments", map[string]any{"thread_id": tid, "arguments": map[string]any{"file_path": "ok.md", "content": "hi"}})
		c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "w-1", "tool_name": wireWrite, "outpost_id": opID, "arguments": map[string]any{"file_path": "ok.md", "content": "hi"}})
		c.push("tool_complete", map[string]any{"thread_id": tid, "tool_name": "file_read", "result": "ok"})
		c.push("turn_completed", map[string]any{"thread_id": tid})
	})
	if pe, ok := errP24.(*abi.Error); ok && pe.HTTPStatus == http.StatusForbidden {
		t.Fatalf("P2-4: trackerKey desync caused false 403 Forbidden: %v", errP24)
	}
}
