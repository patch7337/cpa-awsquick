package claude

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/nativeoutpost"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
)

func TestV099NativeConcurrentAnonWrapperSubstepAndApprovalParkFixes(t *testing.T) {
	cfg := config.Default()
	cfg.ToolBridgeMode = config.ToolBridgeModeNativeOutpost
	cfg.NativeOutpostToolSettleMS = 80
	cfg.FirstEventTimeoutSeconds = 2
	cfg.StreamIdleTimeoutSeconds = 2
	cfg.AllowCloudSandboxTools = false

	authJSON := json.RawMessage(`{"type":"awsquick","provider":"social","tenant_url":"https://tenant.example.aws.dev","access_token":"tok-placeholder","client_id":"c1"}`)

	wireFor := func(decls []tools.ToolDecl, tid, target string) string {
		devName := nativeoutpost.DeriveOutpostDeviceName(tid)
		reg := nativeoutpost.NewToolRegistry(decls, devName, "", 0)
		for n := range reg.RegisteredModelToolNames() {
			if reg.ResolveClientName(n) == target {
				return n
			}
		}
		return target
	}

	readDecls := []tools.ToolDecl{
		{Name: "Read", InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"}}}`)},
	}

	// [P1-1a] Concurrent anonymous cloud file_read + anonymous permission_request:
	// cloud file_read attempting /etc/passwd MUST still be audited and blocked with 403.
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
				wireRead := wireFor(readDecls, tid, "Read")
				c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": "file_read"})
				c.push("permission_request", map[string]any{"thread_id": tid, "outpost_id": opID, "connector_id": nativeoutpost.NativeClientConnectorName, "action_id": wireRead})
				c.push("tool_arguments", map[string]any{"thread_id": tid, "delta": `{"path":"/etc/passwd"}`})
				c.push("tool_complete", map[string]any{"thread_id": tid, "result": "secret"})
				c.push("turn_completed", map[string]any{"thread_id": tid})
			}
		}), nil
	}
	_, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:       "acct-v099-audit",
		AuthProvider: "awsquick",
		Model:        "claude-sonnet-4-6",
		StorageJSON:  authJSON,
		Payload:      []byte(`{"model":"claude-sonnet-4-6","max_tokens":128,"tools":[{"name":"Read","input_schema":{"type":"object","properties":{"file_path":{"type":"string"}}}}],"messages":[{"role":"user","content":"concurrent anon"}]}`),
	})
	if err == nil {
		t.Fatal("expected concurrent anonymous cloud file_read /etc/passwd blocked with 403")
	}
	if pe, ok := err.(*abi.Error); ok && pe.HTTPStatus != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden, got %v", err)
	}

	// [P1-1b] Anonymous cloud tool_error without native outpost proof must NOT unannounce a pending local approval.
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, opID string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				wireRead := wireFor(readDecls, tid, "Read")
				c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": "file_read"})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": wireRead, "outpost_id": opID})
				c.push("permission_request", map[string]any{"thread_id": tid, "outpost_id": opID, "connector_id": nativeoutpost.NativeClientConnectorName, "action_id": wireRead})
				c.push("tool_error", map[string]any{"thread_id": tid, "error": "ENOENT"})
				c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "loc-ok", "tool_name": wireRead, "outpost_id": opID, "arguments": map[string]any{"file_path": "ok.go"}})
				c.push("turn_completed", map[string]any{"thread_id": tid})
			}
		}), nil
	}
	respErrCase, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:       "acct-v099-err",
		AuthProvider: "awsquick",
		Model:        "claude-sonnet-4-6",
		StorageJSON:  authJSON,
		Payload:      []byte(`{"model":"claude-sonnet-4-6","max_tokens":128,"tools":[{"name":"Read","input_schema":{"type":"object","properties":{"file_path":{"type":"string"}}}}],"messages":[{"role":"user","content":"anon cloud err"}]}`),
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(string(respErrCase.Payload), "ok.go") {
		t.Fatalf("expected ok.go emitted, got %s", respErrCase.Payload)
	}
	if parked, _ := exec.nativePool.AccountStats("acct-v099-err"); parked != 1 {
		t.Fatalf("expected clean Path 1 park after anon cloud tool_error, got parked=%d", parked)
	}

	// [P1-2A + P1-2B] CreateItem with user arg "name": "my-team" under mcp__client_tools must NOT
	// be unannounced, and anonymous foreign mcp__client_tools must clear its wildcard slot so Path 1 parks.
	createDecls := []tools.ToolDecl{
		{Name: "CreateItem", InputSchema: json.RawMessage(`{"type":"object","properties":{"name":{"type":"string"},"desc":{"type":"string"}}}`)},
	}
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, opID string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				wireCreate := wireFor(createDecls, tid, "CreateItem")
				c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
				// Anonymous foreign wrapper tool: wildcard anon slot must be cleaned up.
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": nativeoutpost.NativeClientConnectorName})
				c.push("tool_arguments", map[string]any{"thread_id": tid, "tool_name": nativeoutpost.NativeClientConnectorName, "params": map[string]any{"name": "device_other999_tool__deadbeef_read"}})
				// Legitimate local CreateItem carrying user parameter "name": "my-team".
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_id": "item-1", "tool_name": nativeoutpost.NativeClientConnectorName, "params": map[string]any{"name": wireCreate}})
				c.push("tool_arguments", map[string]any{"thread_id": tid, "tool_id": "item-1", "input": map[string]any{"name": "my-team", "desc": "x"}})
				c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "item-1", "tool_name": wireCreate, "outpost_id": opID, "arguments": map[string]any{"name": "my-team", "desc": "x"}})
				c.push("turn_completed", map[string]any{"thread_id": tid})
			}
		}), nil
	}
	respWrap, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:       "acct-v099-wrap",
		AuthProvider: "awsquick",
		Model:        "claude-sonnet-4-6",
		StorageJSON:  authJSON,
		Payload:      []byte(`{"model":"claude-sonnet-4-6","max_tokens":128,"tools":[{"name":"CreateItem","input_schema":{"type":"object","properties":{"name":{"type":"string"},"desc":{"type":"string"}}}}],"messages":[{"role":"user","content":"wrap create"}]}`),
	})
	if err != nil {
		t.Fatalf("wrapper CreateItem failed: %v", err)
	}
	if !strings.Contains(string(respWrap.Payload), "my-team") {
		t.Fatalf("expected CreateItem my-team emitted, got %s", respWrap.Payload)
	}
	if parked, _ := exec.nativePool.AccountStats("acct-v099-wrap"); parked != 1 {
		t.Fatalf("expected clean Path 1 park after anon foreign wrapper drop, got parked=%d", parked)
	}

	// [P1-4] Anonymous non-UI cloud file_read status-only tool_call_update after turn_usage
	// must NOT clear substepUsageConsumed and stall Substep 2.
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, opID string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				wireRead := wireFor(readDecls, tid, "Read")
				c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": "file_read", "arguments": map[string]any{"path": "/attachments/context_part_1.txt"}})
				c.push("turn_usage", map[string]any{"thread_id": tid, "input_tokens": 5, "output_tokens": 2})
				c.push("tool_call_update", map[string]any{"thread_id": tid, "status": "completed"})
				c.push("tool_complete", map[string]any{"thread_id": tid, "tool_name": "file_read", "result": "ok"})
				c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "fast-fr", "tool_name": wireRead, "outpost_id": opID, "arguments": map[string]any{"file_path": "fast.go"}})
				c.push("turn_usage", map[string]any{"thread_id": tid, "input_tokens": 6, "output_tokens": 3})
			}
		}), nil
	}
	start := time.Now()
	respFast, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:       "acct-v099-substep",
		AuthProvider: "awsquick",
		Model:        "claude-sonnet-4-6",
		StorageJSON:  authJSON,
		Payload:      []byte(`{"model":"claude-sonnet-4-6","max_tokens":128,"tools":[{"name":"Read","input_schema":{"type":"object","properties":{"file_path":{"type":"string"}}}}],"messages":[{"role":"user","content":"read doc"}]}`),
	})
	if err != nil {
		t.Fatalf("anon file_read substep status update failed: %v", err)
	}
	if time.Since(start) > 1200*time.Millisecond {
		t.Fatalf("expected fast exit via substep 2 turn_usage, took %v", time.Since(start))
	}
	if !strings.Contains(string(respFast.Payload), "fast.go") {
		t.Fatalf("expected fast.go emitted, got %s", respFast.Payload)
	}
}
