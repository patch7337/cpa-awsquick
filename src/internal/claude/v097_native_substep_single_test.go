package claude

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/nativeoutpost"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
)

func TestV097SingleToolAnonPermUpgradeAndPriorUsageSubstep(t *testing.T) {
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

	// [Item 10] singleToolOnly with anonymous permission_request upgraded by named tool_start
	// and nameless tool_arguments follow-up must keep skippedExtraForSingle=false and park WS.
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, opID string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				wireRead := wireReadFor(tid)
				c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
				c.push("permission_request", map[string]any{"thread_id": tid, "outpost_id": opID, "connector_id": nativeoutpost.NativeClientConnectorName, "action_id": wireRead})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_id": "up-1", "tool_name": wireRead, "outpost_id": opID})
				c.push("tool_arguments", map[string]any{"thread_id": tid, "tool_name": wireRead, "outpost_id": opID, "delta": `{"file_path":"ok.go"}`})
				c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "up-1", "tool_name": wireRead, "outpost_id": opID, "arguments": map[string]any{"file_path": "ok.go"}})
				c.push("turn_completed", map[string]any{"thread_id": tid})
			}
		}), nil
	}
	resp, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:       "acct-v097-single",
		AuthProvider: "awsquick",
		Model:        "claude-sonnet-4-6",
		StorageJSON:  authJSON,
		Payload:      []byte(`{"model":"claude-sonnet-4-6","max_tokens":128,"tool_choice":{"type":"auto","disable_parallel_tool_use":true},"tools":[{"name":"Read","input_schema":{"type":"object","properties":{"file_path":{"type":"string"}}}}],"messages":[{"role":"user","content":"single upgrade"}]}`),
	})
	if err != nil {
		t.Fatalf("singleToolOnly anon perm upgrade failed: %v", err)
	}
	if !strings.Contains(string(resp.Payload), "up-1") {
		t.Fatalf("expected up-1 emitted, got %s", resp.Payload)
	}
	if parked, _ := exec.nativePool.AccountStats("acct-v097-single"); parked != 1 {
		t.Fatalf("expected session parked for Path 1 reuse after anon perm upgrade, got parked=%d", parked)
	}

	// [Item 8] Cloud substep 1 emits turn_usage BEFORE tool_complete, then substep 2 emits native
	// tool_call and its sole turn_usage (without turn_completed) -> must complete promptly without hanging.
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, opID string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				wireRead := wireReadFor(tid)
				c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_id": "ui-1", "tool_name": "todo_write"})
				c.push("turn_usage", map[string]any{"thread_id": tid, "input_tokens": 5, "output_tokens": 2})
				c.push("tool_complete", map[string]any{"thread_id": tid, "tool_id": "ui-1", "tool_name": "todo_write", "result": "ok"})
				c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "nat-after-usage", "tool_name": wireRead, "outpost_id": opID, "arguments": map[string]any{"file_path": "fast.go"}})
				c.push("turn_usage", map[string]any{"thread_id": tid, "input_tokens": 8, "output_tokens": 4})
			}
		}), nil
	}
	start := time.Now()
	respFast, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:       "acct-v097-fastusage",
		AuthProvider: "awsquick",
		Model:        "claude-sonnet-4-6",
		StorageJSON:  authJSON,
		Payload:      []byte(`{"model":"claude-sonnet-4-6","max_tokens":128,"tools":[{"name":"Read","input_schema":{"type":"object","properties":{"file_path":{"type":"string"}}}}],"messages":[{"role":"user","content":"fast usage"}]}`),
	})
	if err != nil {
		t.Fatalf("substep usage-before-complete failed: %v", err)
	}
	if time.Since(start) > 1500*time.Millisecond {
		t.Fatalf("expected prompt completion via substep 2 turn_usage, took %v", time.Since(start))
	}
	if !strings.Contains(string(respFast.Payload), "fast.go") {
		t.Fatalf("expected nat-after-usage tool_call emitted, got %s", respFast.Payload)
	}
}
