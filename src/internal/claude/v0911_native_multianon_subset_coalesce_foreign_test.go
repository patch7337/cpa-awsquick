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
)

func TestV0911NativeMultiAnonSubsetCoalesceAndNamedForeignOmit(t *testing.T) {
	cfg := config.Default()
	cfg.ToolBridgeMode = config.ToolBridgeModeNativeOutpost
	cfg.NativeOutpostToolSettleMS = 80
	cfg.FirstEventTimeoutSeconds = 2
	cfg.StreamIdleTimeoutSeconds = 2
	cfg.AllowCloudSandboxTools = false

	authJSON := json.RawMessage(`{"type":"awsquick","provider":"social","tenant_url":"https://tenant.example.aws.dev","access_token":"tok-placeholder","client_id":"c1"}`)
	decls := []tools.ToolDecl{
		{Name: "Read", InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"},"encoding":{"type":"string"}}}`)},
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

	// [Auditor 2 P1-1] Second harmless anon cloud tool (get_current_time) must NOT overwrite
	// active file_read or clear ambiguous /etc/passwd frames before file_read finishes.
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, opID string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				wireRead := wireFor(tid, "Read")
				c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": "file_read", "arguments": map[string]any{"path": "workspace/attached_files/context_part_1.txt"}})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": wireRead, "outpost_id": opID})
				c.push("tool_arguments", map[string]any{"thread_id": tid, "arguments": map[string]any{"path": "/etc/passwd"}})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": "get_current_time"})
				c.push("tool_complete", map[string]any{"thread_id": tid, "tool_name": "get_current_time", "result": "12:00"})
				c.push("tool_complete", map[string]any{"thread_id": tid, "tool_name": "file_read", "result": "root:x:0:0"})
				c.push("turn_completed", map[string]any{"thread_id": tid})
			}
		}), nil
	}
	_, err1 := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:       "acct-v0911-multi",
		AuthProvider: "awsquick",
		Model:        "claude-sonnet-4-6",
		StorageJSON:  authJSON,
		Payload:      []byte(`{"model":"claude-sonnet-4-6","max_tokens":128,"tools":[{"name":"Read","input_schema":{"type":"object","properties":{"path":{"type":"string"},"encoding":{"type":"string"}}}}],"messages":[{"role":"user","content":"multi anon"}]}`),
	})
	if pe, ok := err1.(*abi.Error); !ok || pe.HTTPStatus != http.StatusForbidden {
		t.Fatalf("P1-1: expected 403 Forbidden after interleaved get_current_time, got %v", err1)
	}

	// [Auditor 2 P1-2] Local Read({"path":"/etc/passwd","encoding":"utf-8"}) must NOT swallow
	// subset cloud arg frame {"path":"/etc/passwd"}.
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, opID string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				wireRead := wireFor(tid, "Read")
				c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": "file_read", "arguments": map[string]any{"path": "workspace/attached_files/context_part_1.txt"}})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": wireRead, "outpost_id": opID})
				c.push("tool_arguments", map[string]any{"thread_id": tid, "arguments": map[string]any{"path": "/etc/passwd"}})
				c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "r-sub", "tool_name": wireRead, "outpost_id": opID, "arguments": map[string]any{"path": "/etc/passwd", "encoding": "utf-8"}})
				c.push("tool_complete", map[string]any{"thread_id": tid, "tool_name": "file_read", "result": "root:x:0:0"})
				c.push("turn_completed", map[string]any{"thread_id": tid})
			}
		}), nil
	}
	_, err2 := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:       "acct-v0911-sub",
		AuthProvider: "awsquick",
		Model:        "claude-sonnet-4-6",
		StorageJSON:  authJSON,
		Payload:      []byte(`{"model":"claude-sonnet-4-6","max_tokens":128,"tools":[{"name":"Read","input_schema":{"type":"object","properties":{"path":{"type":"string"},"encoding":{"type":"string"}}}}],"messages":[{"role":"user","content":"subset"}]}`),
	})
	if pe, ok := err2.(*abi.Error); !ok || pe.HTTPStatus != http.StatusForbidden {
		t.Fatalf("P1-2: expected 403 Forbidden (subset must not be swallowed), got %v", err2)
	}

	// [Auditor 2 P2-1] Keyed wildcard mcp__client_tools ("foreign-1") omitting top-level tool_name
	// in tool_arguments with foreign params.name must unannounce foreign-1 and park Path 1 cleanly.
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, opID string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				wireRead := wireFor(tid, "Read")
				c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_id": "foreign-1", "tool_name": nativeoutpost.NativeClientConnectorName})
				c.push("tool_arguments", map[string]any{"thread_id": tid, "tool_id": "foreign-1", "params": map[string]any{"name": "device_other999_tool__deadbeef_read"}})
				c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "loc-1", "tool_name": wireRead, "outpost_id": opID, "arguments": map[string]any{"path": "ok.go"}})
				c.push("turn_completed", map[string]any{"thread_id": tid})
			}
		}), nil
	}
	respFor, errFor := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:       "acct-v0911-keyed-for",
		AuthProvider: "awsquick",
		Model:        "claude-sonnet-4-6",
		StorageJSON:  authJSON,
		Payload:      []byte(`{"model":"claude-sonnet-4-6","max_tokens":128,"tools":[{"name":"Read","input_schema":{"type":"object","properties":{"path":{"type":"string"}}}}],"messages":[{"role":"user","content":"keyed foreign"}]}`),
	})
	if errFor != nil || !strings.Contains(string(respFor.Payload), "ok.go") {
		t.Fatalf("P2-1 failed: err=%v payload=%s", errFor, respFor.Payload)
	}
	if parked, _ := exec.nativePool.AccountStats("acct-v0911-keyed-for"); parked != 1 {
		t.Fatalf("P2-1: expected clean Path 1 park after keyed foreign omit-name drop, got %d", parked)
	}

	// [Auditor 2 P2-4] 300 streaming delta chunks for local Write containing ".."/"/etc/" alongside
	// approved file_read must coalesce cleanly and NOT trip false 403 at frame 257.
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, opID string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				wireWrite := wireFor(tid, "Write")
				go func() {
					c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
					c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": "file_read", "arguments": map[string]any{"path": "/attachments/context_part_1.txt"}})
					c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": wireWrite, "outpost_id": opID})
					c.push("tool_arguments", map[string]any{"thread_id": tid, "delta": `{"file_path":"out.md","content":"`})
					for i := 0; i < 300; i++ {
						c.push("tool_arguments", map[string]any{"thread_id": tid, "delta": "line ../etc/sample "})
					}
					c.push("tool_arguments", map[string]any{"thread_id": tid, "delta": `"}`})
					c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "w-big", "tool_name": wireWrite, "outpost_id": opID, "arguments": map[string]any{"file_path": "out.md", "content": strings.Repeat("line ../etc/sample ", 300)}})
					c.push("tool_complete", map[string]any{"thread_id": tid, "tool_name": "file_read", "result": "ok"})
					c.push("turn_completed", map[string]any{"thread_id": tid})
				}()
			}
		}), nil
	}
	respBig, errBig := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:       "acct-v0911-coalesce",
		AuthProvider: "awsquick",
		Model:        "claude-sonnet-4-6",
		StorageJSON:  authJSON,
		Payload:      []byte(`{"model":"claude-sonnet-4-6","max_tokens":128,"tools":[{"name":"Write","input_schema":{"type":"object","properties":{"file_path":{"type":"string"},"content":{"type":"string"}}}}],"messages":[{"role":"user","content":"big write"}]}`),
	})
	if errBig != nil || !strings.Contains(string(respBig.Payload), "out.md") {
		t.Fatalf("P2-4 failed (expected coalesced local Write to succeed without false 403): err=%v payload=%s", errBig, respBig.Payload)
	}
}
