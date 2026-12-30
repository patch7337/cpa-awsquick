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
)

func TestV0914NativeAnonSlotsStrictExtractAndCancelClassify(t *testing.T) {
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
	reqPayload := []byte(`{"model":"claude-sonnet-4-6","max_tokens":128,"tools":[{"name":"Read","input_schema":{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}},{"name":"Write","input_schema":{"type":"object","properties":{"file_path":{"type":"string"},"content":{"type":"string"}},"required":["file_path","content"]}}],"messages":[{"role":"user","content":"anon slots"}]}`)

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
			AuthID:       "acct-v0914-" + name,
			AuthProvider: "awsquick",
			Model:        "claude-sonnet-4-6",
			StorageJSON:  authJSON,
			Payload:      reqPayload,
		})
		return err
	}

	// [Auditor 2 P1-1] Anonymous native tool_arguments carrying outpost_id: sess.OutpostID
	// marks sawUnambiguous=true even while anonymous cloud file_read is active.
	errP11 := runCase("p11", func(tid, opID string, c *nativeMockConn) {
		wireRead := wireFor(tid, "Read")
		c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
		c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": "file_read", "arguments": map[string]any{"path": "/attachments/context_part_1.txt"}})
		c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": wireRead, "outpost_id": opID})
		c.push("tool_arguments", map[string]any{"thread_id": tid, "outpost_id": opID, "arguments": map[string]any{"path": "/etc/passwd"}})
		c.push("tool_arguments", map[string]any{"thread_id": tid, "arguments": map[string]any{"path": "/etc/passwd"}})
		c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "r-1", "tool_name": wireRead, "outpost_id": opID, "arguments": map[string]any{"path": "/etc/passwd"}})
		c.push("tool_complete", map[string]any{"thread_id": tid, "tool_name": "file_read", "result": "ok"})
		c.push("turn_completed", map[string]any{"thread_id": tid})
	})
	if pe, ok := errP11.(*abi.Error); !ok || pe.HTTPStatus != http.StatusForbidden {
		t.Fatalf("P1-1: expected 403 Forbidden when outpost_id proof marked slot unambiguous, got %v", errP11)
	}

	// [Auditor 2 P1-2] 1-to-1 slot tracking across tool_start (no args) -> file_read ->
	// tool_start (inline args) -> tool_error (first Read) -> ambiguous /etc/passwd -> Read tool_call.
	errP12 := runCase("p12", func(tid, opID string, c *nativeMockConn) {
		wireRead := wireFor(tid, "Read")
		c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
		c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": wireRead, "outpost_id": opID})
		c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": "file_read", "arguments": map[string]any{"path": "/attachments/context_part_1.txt"}})
		c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": wireRead, "outpost_id": opID, "arguments": map[string]any{"path": "/etc/passwd"}})
		c.push("tool_error", map[string]any{"thread_id": tid, "tool_name": wireRead, "outpost_id": opID, "error": "aborted"})
		c.push("tool_arguments", map[string]any{"thread_id": tid, "arguments": map[string]any{"path": "/etc/passwd"}})
		c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "r-2", "tool_name": wireRead, "outpost_id": opID, "arguments": map[string]any{"path": "/etc/passwd"}})
		c.push("tool_complete", map[string]any{"thread_id": tid, "tool_name": "file_read", "result": "ok"})
		c.push("turn_completed", map[string]any{"thread_id": tid})
	})
	if pe, ok := errP12.(*abi.Error); !ok || pe.HTTPStatus != http.StatusForbidden {
		t.Fatalf("P1-2: expected 403 Forbidden after tool_error popped first slot, got %v", errP12)
	}

	// [Auditor 2 P1-3a] Two open native slots (Read, Write) + complete Read args before file_read
	// marks Read's slot (slot0) unambiguous via schema match, blocking file_read /etc/passwd.
	errP13a := runCase("p13a", func(tid, opID string, c *nativeMockConn) {
		wireRead := wireFor(tid, "Read")
		wireWrite := wireFor(tid, "Write")
		c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
		c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": wireRead, "outpost_id": opID})
		c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": wireWrite, "outpost_id": opID})
		c.push("tool_arguments", map[string]any{"thread_id": tid, "arguments": map[string]any{"path": "/etc/passwd"}})
		c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": "file_read", "arguments": map[string]any{"path": "/attachments/context_part_1.txt"}})
		c.push("tool_arguments", map[string]any{"thread_id": tid, "arguments": map[string]any{"path": "/etc/passwd"}})
		c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "r-3", "tool_name": wireRead, "outpost_id": opID, "arguments": map[string]any{"path": "/etc/passwd"}})
		c.push("tool_complete", map[string]any{"thread_id": tid, "tool_name": "file_read", "result": "ok"})
		c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "w-3", "tool_name": wireWrite, "outpost_id": opID, "arguments": map[string]any{"file_path": "ok.md", "content": "hi"}})
		c.push("turn_completed", map[string]any{"thread_id": tid})
	})
	if pe, ok := errP13a.(*abi.Error); !ok || pe.HTTPStatus != http.StatusForbidden {
		t.Fatalf("P1-3a: expected 403 Forbidden (schema matched Read slot0), got %v", errP13a)
	}

	// [Auditor 2 P1-3b] Partial delta "{" before file_read + tail delta "\"path\":\"a.go\"}" after
	// file_read (while a sibling anonymous native tool makes the tail ambiguous) MUST join via
	// unambiguousDelta and allow Read tool_call cleanly (no false 403).
	errP13b := runCase("p13b", func(tid, opID string, c *nativeMockConn) {
		wireRead := wireFor(tid, "Read")
		wireWrite := wireFor(tid, "Write")
		c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
		c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": wireRead, "outpost_id": opID})
		c.push("tool_arguments", map[string]any{"thread_id": tid, "delta": "{"})
		c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": "file_read", "arguments": map[string]any{"path": "/attachments/context_part_1.txt"}})
		c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": wireWrite, "outpost_id": opID})
		c.push("tool_arguments", map[string]any{"thread_id": tid, "delta": `"path":"a.go"}`})
		c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "r-ok", "tool_name": wireRead, "outpost_id": opID, "arguments": map[string]any{"path": "a.go"}})
		c.push("tool_complete", map[string]any{"thread_id": tid, "tool_name": "file_read", "result": "ok"})
		c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "w-ok", "tool_name": wireWrite, "outpost_id": opID, "arguments": map[string]any{"file_path": "b.md", "content": "ok"}})
		c.push("turn_completed", map[string]any{"thread_id": tid})
	})
	if errP13b != nil {
		t.Fatalf("P1-3b: expected nil error (joined split native delta), got %v", errP13b)
	}

	// [Auditor 2 P1-4] extractStrictSingleArgObjectFromRawFrame rejects duplicate JSON keys,
	// multiple containers, and extra outer keys so smuggling frames are never swallowed.
	badFrames := []string{
		`{"arguments":{"path":"/etc/passwd"},"arguments":{"path":"src/a.go"}}`,
		`{"arguments":"{\"path\":\"src/a.go\",\"path\":\"/etc/passwd\"}"}`,
		`{"arguments":{"path":"src/a.go"},"input":{"path":"/etc/passwd"}}`,
		`{"arguments":{"path":"src/a.go"},"file_path":"/etc/passwd"}`,
		`{"arguments":{"path":"src/a.go"},"input":{}}`,
	}
	for _, raw := range badFrames {
		if obj, ok := extractStrictSingleArgObjectFromRawFrame(json.RawMessage(raw)); ok {
			t.Fatalf("P1-4: accepted smuggling frame %s -> %+v", raw, obj)
		}
	}
	if obj, ok := extractStrictSingleArgObjectFromRawFrame(json.RawMessage(`{"thread_id":"t1","arguments":{"path":"src/a.go"}}`)); !ok || obj["path"] != "src/a.go" {
		t.Fatalf("P1-4: rejected valid single-source frame: ok=%v obj=%+v", ok, obj)
	}
	if _, ok := extractPureAmbiguousDelta(json.RawMessage(`{"delta":"{\"path\":\"a.go\"}","delta":"{\"path\":\"/etc/passwd\"}"}`)); ok {
		t.Fatal("P1-4: extractPureAmbiguousDelta accepted duplicate delta keys")
	}

	// [Auditor 2 P2-5] Verify cancellation/deadline classification (both live and quiesced)
	// honors locked v0.9.3 contract: 499 ONLY on abi.HostDisconnected(ctx), 502 on internal cancel,
	// and 504 on context.DeadlineExceeded (never 503 "executor is quiescing").
	execLive := NewExecutor(config.NewStore(cfg), nil, nil, nil, nil, session.NewManager(), nil)
	defer execLive.Shutdown()
	execQ := NewExecutor(config.NewStore(cfg), nil, nil, nil, nil, session.NewManager(), nil)
	_ = execQ.QuiescePermanent(context.Background())

	for _, ex := range []struct {
		name string
		e    *Executor
	}{
		{"live", execLive},
		{"quiesced", execQ},
	} {
		var hostFlag atomic.Bool
		hostFlag.Store(true)
		hCtx, hCancel := context.WithCancel(abi.WithHostDisconnectFlag(context.Background(), &hostFlag))
		hCancel()
		_, errHost := ex.e.Execute(hCtx, abi.ExecutorRequest{
			AuthID: "acct-q-host-" + ex.name, AuthProvider: "awsquick", Model: "claude-sonnet-4-6",
			StorageJSON: authJSON,
			Payload:     []byte(`{"model":"claude-sonnet-4-6","max_tokens":64,"messages":[{"role":"user","content":"hi"}]}`),
		})
		if pe, ok := errHost.(*abi.Error); !ok || pe.HTTPStatus != 499 || pe.Code != abi.ErrorCodeConnectionLifecycle {
			t.Fatalf("P2-5 (%s): expected 499 ConnectionLifecycle for host-disconnected cancel, got %v", ex.name, errHost)
		}

		cCtx, cCancel := context.WithCancel(context.Background())
		cCancel()
		_, errCancel := ex.e.Execute(cCtx, abi.ExecutorRequest{
			AuthID: "acct-q-cancel-" + ex.name, AuthProvider: "awsquick", Model: "claude-sonnet-4-6",
			StorageJSON: authJSON,
			Payload:     []byte(`{"model":"claude-sonnet-4-6","max_tokens":64,"messages":[{"role":"user","content":"hi"}]}`),
		})
		if pe, ok := errCancel.(*abi.Error); !ok || pe.HTTPStatus != http.StatusBadGateway || !strings.Contains(pe.Message, "context canceled") || strings.Contains(pe.Message, "quiescing") {
			t.Fatalf("P2-5 (%s): expected 502 'context canceled' (not 499/503) for internal cancel, got %v", ex.name, errCancel)
		}

		dCtx, dCancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		_, errDL := ex.e.Execute(dCtx, abi.ExecutorRequest{
			AuthID: "acct-q-dl-" + ex.name, AuthProvider: "awsquick", Model: "claude-sonnet-4-6",
			StorageJSON: authJSON,
			Payload:     []byte(`{"model":"claude-sonnet-4-6","max_tokens":64,"messages":[{"role":"user","content":"hi"}]}`),
		})
		dCancel()
		if pe, ok := errDL.(*abi.Error); !ok || pe.HTTPStatus != http.StatusGatewayTimeout || strings.Contains(pe.Message, "quiescing") {
			t.Fatalf("P2-5 (%s): expected 504 for deadline-exceeded ctx, got %v", ex.name, errDL)
		}
	}
}
