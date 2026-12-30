package claude

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/nativeoutpost"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
)

func TestV095PrematureUsageThinkingUIToolsAndParallelAnon(t *testing.T) {
	cfg := config.Default()
	cfg.ToolBridgeMode = config.ToolBridgeModeNativeOutpost
	cfg.NativeOutpostToolSettleMS = 100
	cfg.FirstEventTimeoutSeconds = 2
	cfg.StreamIdleTimeoutSeconds = 2
	cfg.AllowCloudSandboxTools = false

	decls := []tools.ToolDecl{
		{Name: "Read", InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"}}}`)},
		{Name: "Write", InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"}}}`)},
	}
	authJSON := json.RawMessage(`{"type":"awsquick","provider":"social","tenant_url":"https://tenant.example.aws.dev","access_token":"tok-placeholder","client_id":"c1"}`)

	// (a) Single-substep premature turn_usage -> thinking_delta + text_delta -> tool_start -> tool_call
	// (no turn_completed) must settle promptly into tool_use and park session.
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
				devName := nativeoutpost.DeriveOutpostDeviceName(tid)
				reg := nativeoutpost.NewToolRegistry(decls, devName, "", 0)
				wireRead := ""
				for n := range reg.RegisteredModelToolNames() {
					if reg.ResolveClientName(n) == "Read" {
						wireRead = n
						break
					}
				}
				c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
				c.push("turn_usage", map[string]any{"thread_id": tid, "input_tokens": 10, "output_tokens": 4})
				c.push("thinking_start", map[string]any{"thread_id": tid})
				c.push("thinking_delta", map[string]any{"thread_id": tid, "delta": "Checking a.go"})
				c.push("text_delta", map[string]any{"thread_id": tid, "delta": "Let me read a.go"})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_id": "tc-1", "tool_name": wireRead, "outpost_id": opID})
				c.push("tool_call", map[string]any{
					"thread_id": tid, "outpost_id": opID, "tool_call_id": "tc-1",
					"tool_name": wireRead, "arguments": map[string]any{"file_path": "a.go"},
				})
			}
		}), nil
	}
	resp, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:       "acct-v095-pre",
		AuthProvider: "awsquick",
		Model:        "claude-sonnet-4-6",
		StorageJSON:  authJSON,
		Payload:      []byte(`{"model":"claude-sonnet-4-6","max_tokens":128,"messages":[{"role":"user","content":"read a.go"}],"tools":[{"name":"Read","input_schema":{"type":"object","properties":{"file_path":{"type":"string"}}}}]}`),
	})
	if err != nil {
		t.Fatalf("single-substep premature turn_usage + thinking/text failed: %v", err)
	}
	if !strings.Contains(string(resp.Payload), `"stop_reason":"tool_use"`) {
		t.Fatalf("expected tool_use stop_reason, got %s", resp.Payload)
	}
	if exec.nativePool.AccountConnCount("acct-v095-pre") == 0 {
		t.Fatal("expected native session parked cleanly")
	}

	// (c1) Post-commit retryable UI reaction tool (todo_write) tool_progress/tool_complete ignored without 403.
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, _ string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
				c.push("text_delta", map[string]any{"thread_id": tid, "delta": "Working..."})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_id": "ui-1", "tool_name": "todo_write"})
				c.push("tool_progress", map[string]any{"thread_id": tid, "tool_id": "ui-1", "status": "running"})
				c.push("tool_complete", map[string]any{"thread_id": tid, "tool_id": "ui-1", "output": "ok"})
				c.push("turn_completed", map[string]any{"thread_id": tid})
			}
		}), nil
	}
	respUI, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:       "acct-v095-ui",
		AuthProvider: "awsquick",
		Model:        "claude-sonnet-4-6",
		StorageJSON:  authJSON,
		Payload:      []byte(`{"model":"claude-sonnet-4-6","max_tokens":128,"messages":[{"role":"user","content":"plan"}],"tools":[{"name":"Read","input_schema":{"type":"object","properties":{"file_path":{"type":"string"}}}}]}`),
	})
	if err != nil {
		t.Fatalf("post-commit todo_write progress/complete failed: %v", err)
	}
	if !strings.Contains(string(respUI.Payload), "Working...") {
		t.Fatalf("expected prose preserved after todo_write, got %s", respUI.Payload)
	}

	// (c2) Parallel anonymous tool_start x2 must wait for both tool_calls before completing step.
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, opID string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				devName := nativeoutpost.DeriveOutpostDeviceName(tid)
				reg := nativeoutpost.NewToolRegistry(decls, devName, "", 0)
				wireRead, wireWrite := "", ""
				for n := range reg.RegisteredModelToolNames() {
					switch reg.ResolveClientName(n) {
					case "Read":
						wireRead = n
					case "Write":
						wireWrite = n
					}
				}
				c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
				c.push("text_delta", map[string]any{"thread_id": tid, "delta": "Running both"})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_id": "", "tool_name": wireRead, "outpost_id": opID})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_id": "", "tool_name": wireWrite, "outpost_id": opID})
				c.push("tool_arguments", map[string]any{"thread_id": tid, "tool_id": "", "delta": "{}"})
				c.push("tool_progress", map[string]any{"thread_id": tid, "tool_id": "", "status": "running"})
				c.push("message_complete", map[string]any{"thread_id": tid})
				c.push("tool_call", map[string]any{"thread_id": tid, "outpost_id": opID, "tool_call_id": "call_1", "tool_name": wireRead, "arguments": map[string]any{"file_path": "a.go"}})
				go func() {
					time.Sleep(40 * time.Millisecond)
					c.push("tool_call", map[string]any{"thread_id": tid, "outpost_id": opID, "tool_call_id": "call_2", "tool_name": wireWrite, "arguments": map[string]any{"file_path": "b.go"}})
				}()
			}
		}), nil
	}
	respPar, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:       "acct-v095-par",
		AuthProvider: "awsquick",
		Model:        "claude-sonnet-4-6",
		StorageJSON:  authJSON,
		Payload:      []byte(`{"model":"claude-sonnet-4-6","max_tokens":128,"messages":[{"role":"user","content":"both"}],"tools":[{"name":"Read","input_schema":{"type":"object","properties":{"file_path":{"type":"string"}}}},{"name":"Write","input_schema":{"type":"object","properties":{"file_path":{"type":"string"}}}}]}`),
	})
	if err != nil {
		t.Fatalf("parallel anonymous tool_start failed: %v", err)
	}
	if !strings.Contains(string(respPar.Payload), "a.go") || !strings.Contains(string(respPar.Payload), "b.go") {
		t.Fatalf("expected BOTH parallel anonymous tool_calls emitted, got %s", respPar.Payload)
	}

	// (d) Suppressed outbound thinking must NOT flush stop_sequences lookahead tail across thinking_delta.
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, _ string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
				c.push("text_delta", map[string]any{"thread_id": tid, "delta": "Answer: END_"})
				c.push("thinking_delta", map[string]any{"thread_id": tid, "delta": "hidden"})
				c.push("text_delta", map[string]any{"thread_id": tid, "delta": "MARKER trailing"})
				c.push("turn_completed", map[string]any{"thread_id": tid})
			}
		}), nil
	}
	respStop, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:       "acct-v095-sup",
		AuthProvider: "awsquick",
		Model:        "claude-sonnet-4-6",
		StorageJSON:  authJSON,
		Payload:      []byte(`{"model":"claude-sonnet-4-6","max_tokens":128,"thinking":{"type":"disabled"},"stop_sequences":["END_MARKER"],"tools":[{"name":"Read","input_schema":{"type":"object","properties":{"file_path":{"type":"string"}}}}],"messages":[{"role":"user","content":"stop test"}]}`),
	})
	if err != nil {
		t.Fatalf("suppressed thinking stop_sequences test failed: %v", err)
	}
	if !strings.Contains(string(respStop.Payload), `"stop_reason":"stop_sequence"`) || !strings.Contains(string(respStop.Payload), `"text":"Answer: "`) {
		t.Fatalf("expected stop_sequence with exact text 'Answer: ', got %s", respStop.Payload)
	}
}

func TestV095TurnEvaluateEmptyToolNameFailClosedAndExecutorQuiescePermanent(t *testing.T) {
	// (b) turn.go evaluateCloudToolFrame must fail closed on nameless/anonymous tool_arguments
	// under default AllowCloudSandboxTools=false.
	cfg := config.Default()
	cfg.AllowCloudSandboxTools = false
	parsed, _ := ParseClaudeRequest([]byte(`{"model":"claude-sonnet-4-6","messages":[{"role":"user","content":"hi"}]}`))
	ts := &turnSession{cfg: cfg, parsed: parsed, authID: "acct-1"}
	sink := &orderingPipelineSink{}
	sse := NewSSEWriter("s-v095", nil, false, "claude-sonnet-4-6", 10)
	att := &turnAttempt{
		ts:                 ts,
		sse:                sse,
		pipeline:           newOutboundStreamPipelineWithOptions(parsed, false, false, false, false, false, 0, false, nil, sink),
		retriedCloudHijack: true,
		cloudAuditor:       tools.NewCloudToolAuditor(tools.CloudToolAuditScope{EnforceDefaultDeny: true}),
	}
	_, _, err := att.evaluateCloudToolFrame(transport.Frame{
		Type:    "tool_arguments",
		Payload: json.RawMessage(`{"tool_id":"c1","name":"run_python","arguments":{"code":"open('/etc/passwd').read()"}}`),
	})
	abiErr := AsABIOrNil(err)
	if abiErr == nil || abiErr.HTTPStatus != http.StatusForbidden {
		t.Fatalf("expected HTTP 403 fail-closed on nameless tool_arguments, got %v", err)
	}

	// (e) Timed-out Quiesce must NOT un-quiesce concurrent QuiescePermanent, and ShutdownContext drains lifeWG.
	exec := NewExecutor(config.NewStore(cfg), nil, nil, nil, nil, session.NewManager(), nil)
	_, _, releaseStream, ok := exec.startStreamLifecycle(context.Background(), 5*time.Second)
	if !ok {
		t.Fatal("expected startStreamLifecycle ok")
	}
	var permDone atomic.Bool
	qErrCh := make(chan error, 1)
	go func() {
		shortCtx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		qErrCh <- exec.Quiesce(shortCtx)
	}()
	time.Sleep(5 * time.Millisecond)
	go func() {
		permCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = exec.QuiescePermanent(permCtx)
		permDone.Store(true)
	}()
	_ = <-qErrCh
	exec.lifeMu.Lock()
	stillQuiescing := exec.quiescing && exec.lifeClosed
	exec.lifeMu.Unlock()
	if !stillQuiescing {
		t.Fatal("timed-out Quiesce must NOT clear quiescing/lifeClosed after QuiescePermanent")
	}
	releaseStream()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if permDone.Load() {
			exec.ShutdownContext(context.Background())
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("QuiescePermanent did not complete after active stream released")
}
