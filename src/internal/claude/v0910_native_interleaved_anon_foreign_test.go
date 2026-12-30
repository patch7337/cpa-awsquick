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

func TestV0910NativeInterleavedAnonAuditForeignOmitNameAndWildcardPark(t *testing.T) {
	cfg := config.Default()
	cfg.ToolBridgeMode = config.ToolBridgeModeNativeOutpost
	cfg.NativeOutpostToolSettleMS = 80
	cfg.FirstEventTimeoutSeconds = 2
	cfg.StreamIdleTimeoutSeconds = 2
	cfg.AllowCloudSandboxTools = false

	authJSON := json.RawMessage(`{"type":"awsquick","provider":"social","tenant_url":"https://tenant.example.aws.dev","access_token":"tok-placeholder","client_id":"c1"}`)
	decls := []tools.ToolDecl{
		{Name: "Read", InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"}}}`)},
		{Name: "Bash", InputSchema: json.RawMessage(`{"type":"object","properties":{"command":{"type":"string"}}}`)},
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

	// [P1-1 Path A] Interleaved anon cloud file_read + anon local tool_start, then
	// tool_arguments_edited("/etc/passwd") -> MUST block with 403.
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, opID string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				wireRead := wireFor(tid, "Read")
				c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": "file_read", "arguments": map[string]any{"path": "/attachments/context_part_1.txt"}})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": wireRead, "outpost_id": opID})
				c.push("tool_arguments_edited", map[string]any{"thread_id": tid, "arguments": map[string]any{"path": "/etc/passwd"}})
				c.push("tool_complete", map[string]any{"thread_id": tid, "result": "root:x:0:0"})
				c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "r1", "tool_name": wireRead, "outpost_id": opID, "arguments": map[string]any{"file_path": "ok.go"}})
				c.push("turn_completed", map[string]any{"thread_id": tid})
			}
		}), nil
	}
	_, errA := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:       "acct-v0910-a",
		AuthProvider: "awsquick",
		Model:        "claude-sonnet-4-6",
		StorageJSON:  authJSON,
		Payload:      []byte(`{"model":"claude-sonnet-4-6","max_tokens":128,"tools":[{"name":"Read","input_schema":{"type":"object","properties":{"file_path":{"type":"string"}}}}],"messages":[{"role":"user","content":"path a"}]}`),
	})
	if errA == nil {
		t.Fatal("P1-1 Path A: expected 403 blocking interleaved tool_arguments_edited /etc/passwd")
	}
	if pe, ok := errA.(*abi.Error); !ok || pe.HTTPStatus != http.StatusForbidden {
		t.Fatalf("P1-1 Path A: expected 403 Forbidden, got %v", errA)
	}

	// [P1-1 Path B] Interleaved empty anon cloud tool_start + anon local tool_start +
	// ambiguous tool_arguments("/etc/passwd") + cloud tool_error -> MUST block with 403.
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, opID string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				wireRead := wireFor(tid, "Read")
				c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": "file_read"})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": wireRead, "outpost_id": opID})
				c.push("tool_arguments", map[string]any{"thread_id": tid, "delta": `{"path":"/etc/passwd"}`})
				c.push("tool_error", map[string]any{"thread_id": tid, "tool_name": "file_read", "error": "EACCES"})
				c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "r2", "tool_name": wireRead, "outpost_id": opID, "arguments": map[string]any{"file_path": "ok.go"}})
				c.push("turn_completed", map[string]any{"thread_id": tid})
			}
		}), nil
	}
	_, errB := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:       "acct-v0910-b",
		AuthProvider: "awsquick",
		Model:        "claude-sonnet-4-6",
		StorageJSON:  authJSON,
		Payload:      []byte(`{"model":"claude-sonnet-4-6","max_tokens":128,"tools":[{"name":"Read","input_schema":{"type":"object","properties":{"file_path":{"type":"string"}}}}],"messages":[{"role":"user","content":"path b"}]}`),
	})
	if errB == nil {
		t.Fatal("P1-1 Path B: expected 403 blocking interleaved tool_arguments /etc/passwd before tool_error")
	}
	if pe, ok := errB.(*abi.Error); !ok || pe.HTTPStatus != http.StatusForbidden {
		t.Fatalf("P1-1 Path B: expected 403 Forbidden, got %v", errB)
	}

	// [P1-2 Path B-2] Anonymous foreign mcp__client_tools incremental frame omitting top-level
	// tool_name must unannounce its wildcard slot so Path 1 parks cleanly.
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, opID string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				wireRead := wireFor(tid, "Read")
				c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": nativeoutpost.NativeClientConnectorName})
				c.push("tool_arguments", map[string]any{"thread_id": tid, "params": map[string]any{"name": "device_other999_tool__deadbeef_read"}})
				c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "loc-p1", "tool_name": wireRead, "outpost_id": opID, "arguments": map[string]any{"file_path": "park.go"}})
				c.push("turn_completed", map[string]any{"thread_id": tid})
			}
		}), nil
	}
	respFor, errFor := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:       "acct-v0910-for",
		AuthProvider: "awsquick",
		Model:        "claude-sonnet-4-6",
		StorageJSON:  authJSON,
		Payload:      []byte(`{"model":"claude-sonnet-4-6","max_tokens":128,"tools":[{"name":"Read","input_schema":{"type":"object","properties":{"file_path":{"type":"string"}}}}],"messages":[{"role":"user","content":"foreign omit"}]}`),
	})
	if errFor != nil || !strings.Contains(string(respFor.Payload), "park.go") {
		t.Fatalf("P1-2 Path B-2 failed: err=%v payload=%s", errFor, respFor.Payload)
	}
	if parked, _ := exec.nativePool.AccountStats("acct-v0910-for"); parked != 1 {
		t.Fatalf("P1-2 Path B-2: expected clean Path 1 park after anon foreign omit-name drop, got %d", parked)
	}

	// [P1-2 Path A E2E] Wildcard tc-1 + anonymous Bash permission_request + tc-1 Read + tc-2 Bash
	// must finish quickly (no 15s approvedWait stall) and park cleanly.
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, opID string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				wireRead := wireFor(tid, "Read")
				wireBash := wireFor(tid, "Bash")
				c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_id": "tc-1", "tool_name": nativeoutpost.NativeClientConnectorName})
				c.push("permission_request", map[string]any{"thread_id": tid, "outpost_id": opID, "connector_id": nativeoutpost.NativeClientConnectorName, "action_id": wireBash})
				c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "tc-1", "tool_name": wireRead, "outpost_id": opID, "arguments": map[string]any{"file_path": "a.go"}})
				c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "tc-2", "tool_name": wireBash, "outpost_id": opID, "arguments": map[string]any{"command": "echo ok"}})
				c.push("turn_usage", map[string]any{"thread_id": tid, "input_tokens": 5, "output_tokens": 5})
			}
		}), nil
	}
	start := time.Now()
	respMat, errMat := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:       "acct-v0910-mat",
		AuthProvider: "awsquick",
		Model:        "claude-sonnet-4-6",
		StorageJSON:  authJSON,
		Payload:      []byte(`{"model":"claude-sonnet-4-6","max_tokens":128,"tools":[{"name":"Read","input_schema":{"type":"object","properties":{"file_path":{"type":"string"}}}},{"name":"Bash","input_schema":{"type":"object","properties":{"command":{"type":"string"}}}}],"messages":[{"role":"user","content":"parallel mat"}]}`),
	})
	if errMat != nil {
		t.Fatalf("P1-2 Path A E2E failed: %v", errMat)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("P1-2 Path A E2E stalled on unkeyed approval: took %v", time.Since(start))
	}
	if !strings.Contains(string(respMat.Payload), "a.go") || !strings.Contains(string(respMat.Payload), "echo ok") {
		t.Fatalf("P1-2 Path A E2E missing tool calls: %s", respMat.Payload)
	}
	if parked, _ := exec.nativePool.AccountStats("acct-v0910-mat"); parked != 1 {
		t.Fatalf("P1-2 Path A E2E: expected clean Path 1 park, got %d", parked)
	}
}
