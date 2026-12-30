package claude

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/attachment"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/nativeoutpost"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
)

func TestV0913NativeSlotSeqAndExecuteQuiesce(t *testing.T) {
	cfg := config.Default()
	cfg.ToolBridgeMode = config.ToolBridgeModeNativeOutpost
	cfg.NativeOutpostToolSettleMS = 80
	cfg.FirstEventTimeoutSeconds = 2
	cfg.StreamIdleTimeoutSeconds = 2
	cfg.AllowCloudSandboxTools = false

	authJSON := json.RawMessage(`{"type":"awsquick","provider":"social","tenant_url":"https://tenant.example.aws.dev","access_token":"tok-placeholder","client_id":"c1"}`)
	decls := []tools.ToolDecl{
		{Name: "Read", InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}}}`)},
		{Name: "Write", InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"},"content":{"type":"string"}}}`)},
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

	exec := NewExecutor(config.NewStore(cfg), nil, nil, nil, nil, session.NewManager(), nil)
	defer exec.Shutdown()
	api := &testNativeAPI{}
	exec.nativeAPI = api
	exec.nativePool = nativeoutpost.NewSessionPool(nil, nativeoutpost.WithPoolAPI(api))

	// [Auditor 2 P1-1] Unambiguous pre-cloud native tool_arguments marks Read's slot consumed so
	// Read's tool_call cannot swallow a later cloud file_read /etc/passwd frame.
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, opID string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				wireRead := wireFor(tid, "Read")
				wireWrite := wireFor(tid, "Write")
				c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": wireRead, "outpost_id": opID})
				c.push("tool_arguments", map[string]any{"thread_id": tid, "arguments": map[string]any{"path": "/etc/passwd"}})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": "file_read", "arguments": map[string]any{"path": "/attachments/context_part_1.txt"}})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": wireWrite, "outpost_id": opID})
				c.push("tool_arguments", map[string]any{"thread_id": tid, "arguments": map[string]any{"path": "/etc/passwd"}})
				c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "r-1", "tool_name": wireRead, "outpost_id": opID, "arguments": map[string]any{"path": "/etc/passwd"}})
				c.push("tool_complete", map[string]any{"thread_id": tid, "tool_name": "file_read", "result": "root:x:0:0"})
				c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "w-1", "tool_name": wireWrite, "outpost_id": opID, "arguments": map[string]any{"file_path": "ok.md", "content": "hi"}})
				c.push("turn_completed", map[string]any{"thread_id": tid})
			}
		}), nil
	}
	_, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:       "acct-v0913-cross",
		AuthProvider: "awsquick",
		Model:        "claude-sonnet-4-6",
		StorageJSON:  authJSON,
		Payload:      []byte(`{"model":"claude-sonnet-4-6","max_tokens":128,"tools":[{"name":"Read","input_schema":{"type":"object","properties":{"path":{"type":"string"}}}},{"name":"Write","input_schema":{"type":"object","properties":{"file_path":{"type":"string"},"content":{"type":"string"}}}}],"messages":[{"role":"user","content":"cross slot"}]}`),
	})
	if pe, ok := err.(*abi.Error); !ok || pe.HTTPStatus != http.StatusForbidden {
		t.Fatalf("P1-1: expected 403 Forbidden (cross-slot swallow blocked), got %v", err)
	}

	// [Auditor 2 P2-2] QuiescePermanent rejects new non-streaming Execute calls cleanly with 503.
	execQ := NewExecutor(config.NewStore(cfg), nil, nil, nil, attachment.NewUploader(), session.NewManager(), nil)
	_ = execQ.QuiescePermanent(context.Background())
	_, errQ := execQ.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:       "acct-q",
		AuthProvider: "awsquick",
		Model:        "claude-sonnet-4-6",
		StorageJSON:  authJSON,
		Payload:      []byte(`{"model":"claude-sonnet-4-6","max_tokens":64,"messages":[{"role":"user","content":"hi"}]}`),
	})
	if pe, ok := errQ.(*abi.Error); !ok || pe.HTTPStatus != http.StatusServiceUnavailable {
		t.Fatalf("P2-2: expected 503 during QuiescePermanent, got %v", errQ)
	}
	ctxSD, cancelSD := context.WithTimeout(context.Background(), time.Second)
	defer cancelSD()
	execQ.ShutdownContext(ctxSD)
}
