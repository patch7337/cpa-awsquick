package claude

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/models"
	"github.com/cpa-awsquick/cpa-awsquick/internal/nativeoutpost"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
)

func TestV098NativeWrapperAnonAuditorSubstepUpdateAndModelsForAuthPinDelete(t *testing.T) {
	cfg := config.Default()
	cfg.ToolBridgeMode = config.ToolBridgeModeNativeOutpost
	cfg.NativeOutpostToolSettleMS = 100
	cfg.FirstEventTimeoutSeconds = 2
	cfg.StreamIdleTimeoutSeconds = 2
	cfg.AllowCloudSandboxTools = false

	decls := []tools.ToolDecl{
		{Name: "Read", InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"}}}`)},
	}
	wireReadFor := func(tid string) string {
		devName := nativeoutpost.DeriveOutpostDeviceName(tid)
		reg := nativeoutpost.NewToolRegistry(decls, devName, "", 0)
		for n := range reg.RegisteredModelToolNames() {
			if reg.ResolveClientName(n) == "Read" {
				return n
			}
		}
		return "Read"
	}

	exec := NewExecutor(config.NewStore(cfg), nil, nil, nil, nil, session.NewManager(), nil)
	defer exec.Shutdown()
	api := &testNativeAPI{}
	exec.nativeAPI = api
	exec.nativePool = nativeoutpost.NewSessionPool(nil, nativeoutpost.WithPoolAPI(api))
	authJSON := json.RawMessage(`{"type":"awsquick","provider":"social","tenant_url":"https://tenant.example.aws.dev","access_token":"tok-placeholder","client_id":"c1"}`)

	// [2.2] mcp__client_tools wrapper resolves client name and drops foreign-device tool_arguments.
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, opID string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				wireRead := wireReadFor(tid)
				c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
				// Foreign device wrapper frame must be unannounced once nested name reveals foreign device.
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_id": "for-1", "tool_name": nativeoutpost.NativeClientConnectorName})
				c.push("tool_arguments", map[string]any{"thread_id": tid, "tool_id": "for-1", "tool_name": nativeoutpost.NativeClientConnectorName, "params": map[string]any{"name": "device_other999_tool__deadbeef_read"}})
				// Real local call via wrapper + anonymous permission_request.
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_id": "wrap-1", "tool_name": nativeoutpost.NativeClientConnectorName, "params": map[string]any{"name": wireRead}})
				c.push("permission_request", map[string]any{"thread_id": tid, "outpost_id": opID, "connector_id": nativeoutpost.NativeClientConnectorName, "action_id": wireRead})
				c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "wrap-1", "tool_name": wireRead, "outpost_id": opID, "arguments": map[string]any{"file_path": "wrap.go"}})
				c.push("turn_completed", map[string]any{"thread_id": tid})
			}
		}), nil
	}
	respWrap, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:       "acct-v098-wrap",
		AuthProvider: "awsquick",
		Model:        "claude-sonnet-4-6",
		StorageJSON:  authJSON,
		Payload:      []byte(`{"model":"claude-sonnet-4-6","max_tokens":128,"tool_choice":{"type":"auto","disable_parallel_tool_use":true},"tools":[{"name":"Read","input_schema":{"type":"object","properties":{"file_path":{"type":"string"}}}}],"messages":[{"role":"user","content":"wrap test"}]}`),
	})
	if err != nil {
		t.Fatalf("wrapper execution failed: %v", err)
	}
	if !strings.Contains(string(respWrap.Payload), "wrap.go") {
		t.Fatalf("expected wrap.go tool_call emitted, got %s", respWrap.Payload)
	}
	if parked, _ := exec.nativePool.AccountStats("acct-v098-wrap"); parked != 1 {
		t.Fatalf("expected clean Path 1 park after foreign wrapper drop and client-name resolution, got parked=%d", parked)
	}

	// [2.3] Anonymous local native tool_arguments must NOT inherit unclosed cloud file_read name.
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, opID string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				wireRead := wireReadFor(tid)
				c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": "file_read"})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": wireRead, "outpost_id": opID})
				c.push("tool_arguments", map[string]any{"thread_id": tid, "delta": `{"file_path":"/Users/alice/repo/main.go"}`})
				c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "loc-1", "tool_name": wireRead, "outpost_id": opID, "arguments": map[string]any{"file_path": "/Users/alice/repo/main.go"}})
				c.push("turn_completed", map[string]any{"thread_id": tid})
			}
		}), nil
	}
	respAnon, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:       "acct-v098-anon",
		AuthProvider: "awsquick",
		Model:        "claude-sonnet-4-6",
		StorageJSON:  authJSON,
		Payload:      []byte(`{"model":"claude-sonnet-4-6","max_tokens":128,"tools":[{"name":"Read","input_schema":{"type":"object","properties":{"file_path":{"type":"string"}}}}],"messages":[{"role":"user","content":"read attached and local"}]}`),
	})
	if err != nil {
		t.Fatalf("anonymous native tool_arguments falsely audited as cloud file_read: %v", err)
	}
	if !strings.Contains(string(respAnon.Payload), "main.go") {
		t.Fatalf("expected main.go emitted, got %s", respAnon.Payload)
	}

	// [2.4] Status-only tool_call_update on Substep 1 cloud tool after turn_usage must NOT wipe
	// substepUsageConsumed and hang Substep 2's sole turn_usage.
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, opID string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				wireRead := wireReadFor(tid)
				c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_id": "ui-1", "tool_name": "todo_write"})
				c.push("turn_usage", map[string]any{"thread_id": tid, "input_tokens": 5, "output_tokens": 2})
				c.push("tool_call_update", map[string]any{"thread_id": tid, "tool_id": "ui-1", "status": "completed"})
				c.push("tool_complete", map[string]any{"thread_id": tid, "tool_id": "ui-1", "tool_name": "todo_write", "result": "ok"})
				c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "fast-2", "tool_name": wireRead, "outpost_id": opID, "arguments": map[string]any{"file_path": "fast2.go"}})
				c.push("turn_usage", map[string]any{"thread_id": tid, "input_tokens": 6, "output_tokens": 3})
			}
		}), nil
	}
	start := time.Now()
	respFast, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:       "acct-v098-status",
		AuthProvider: "awsquick",
		Model:        "claude-sonnet-4-6",
		StorageJSON:  authJSON,
		Payload:      []byte(`{"model":"claude-sonnet-4-6","max_tokens":128,"tools":[{"name":"Read","input_schema":{"type":"object","properties":{"file_path":{"type":"string"}}}}],"messages":[{"role":"user","content":"status update"}]}`),
	})
	if err != nil {
		t.Fatalf("status-only tool_call_update substep test failed: %v", err)
	}
	if time.Since(start) > 1500*time.Millisecond {
		t.Fatalf("expected fast exit via substep 2 turn_usage, took %v", time.Since(start))
	}
	if !strings.Contains(string(respFast.Payload), "fast2.go") {
		t.Fatalf("expected fast2.go emitted, got %s", respFast.Payload)
	}

	// [3.1] ModelsForAuth must NOT resurrect deleted manually pinned chat_agent_id (ChatAgentName=="").
	mStore := config.NewStore(cfg)
	mAuth := auth.NewManager(mStore, nil)
	defer mAuth.Shutdown()
	diskWithPin := []byte(`{"type":"awsquick","provider":"social","access_token":"tok-1","refresh_token":"rt-1","chat_agent_id":"arn:aws:quick:us-east-1:000000000000:agent/manual-pin","email":"pin@example.com"}`)
	credPin, _, _ := auth.ParseRawCredential(diskWithPin, "pin-1", cfg)
	mAuth.RememberCredential("pin-1", credPin)

	diskDeletedPin := []byte(`{"type":"awsquick","provider":"social","access_token":"tok-1","refresh_token":"rt-1","email":"pin@example.com"}`)
	mp := models.NewProviderWithAuth(mStore, mAuth)
	mResp, err := mp.ModelsForAuth(context.Background(), abi.AuthModelRequest{
		AuthID:       "pin-1",
		AuthProvider: auth.ProviderID,
		StorageJSON:  diskDeletedPin,
	})
	if err != nil {
		t.Fatalf("ModelsForAuth err: %v", err)
	}
	if strings.Contains(string(mResp.AuthUpdate.StorageJSON), "manual-pin") {
		t.Fatalf("ModelsForAuth resurrected deleted manual chat_agent_id: %s", mResp.AuthUpdate.StorageJSON)
	}
}
