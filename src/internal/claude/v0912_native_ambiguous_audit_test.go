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
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickclean"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
)

func TestV0912NativeAmbiguousAuditClosure(t *testing.T) {
	// [Auditor 2 P1-1 & P2-2] recordAmbiguousAnonArgFrame must NOT coalesce deltas across
	// intervening pushAnonCloudToolStart (seq bump) or after a complete valid JSON object.
	prep := &preparedNativeAttempt{
		cloudAuditor: tools.NewCloudToolAuditor(tools.CloudToolAuditScope{HasAttachments: true, EnforceDefaultDeny: true}),
	}
	prep.pushAnonCloudToolStart("file_read")
	if !prep.recordAmbiguousAnonArgFrame("tool_arguments", json.RawMessage(`{"delta":"{\"path\":\"a.go\"}"}`)) {
		t.Fatal("expected first delta recorded")
	}
	if !prep.recordAmbiguousAnonArgFrame("tool_arguments", json.RawMessage(`{"delta":"{\"path\":\"/etc/passwd\"}"}`)) {
		t.Fatal("expected second valid-JSON delta recorded")
	}
	if len(prep.ambiguousAnonArgFrames) != 2 {
		t.Fatalf("P2-2: expected 2 separate frames for adjacent complete JSON objects, got %d (%+v)", len(prep.ambiguousAnonArgFrames), prep.ambiguousAnonArgFrames)
	}
	// Open JSON chunk followed by pushAnonCloudToolStart must NOT coalesce subsequent delta into earlier seq.
	prep2 := &preparedNativeAttempt{
		cloudAuditor: tools.NewCloudToolAuditor(tools.CloudToolAuditScope{HasAttachments: true, EnforceDefaultDeny: true}),
	}
	prep2.pushAnonCloudToolStart("file_read")
	_ = prep2.recordAmbiguousAnonArgFrame("tool_arguments", json.RawMessage(`{"delta":"{\"path\":\"a"}`))
	seqBefore := prep2.ambiguousAnonArgFrames[0].seq
	prep2.pushAnonCloudToolStart("file_read")
	_ = prep2.recordAmbiguousAnonArgFrame("tool_arguments", json.RawMessage(`{"delta":"/etc/passwd\"}"}`))
	if len(prep2.ambiguousAnonArgFrames) != 2 || prep2.ambiguousAnonArgFrames[0].seq != seqBefore || prep2.ambiguousAnonArgFrames[1].seq <= seqBefore {
		t.Fatalf("P1-1: delta coalesced across pushAnonCloudToolStart: %+v", prep2.ambiguousAnonArgFrames)
	}

	// [Auditor 2 P1-3] primaryAnonCloudToolName prefers non-UI activeAnonCloudTools over activeAnonRetryableUITool.
	prepUI := &preparedNativeAttempt{
		activeAnonRetryableUITool: "ephemeral_react",
		activeAnonCloudTools:      []anonCloudToolInstance{{name: "file_read", startSeq: 1}},
	}
	if got := prepUI.primaryAnonCloudToolName(); got != "file_read" {
		t.Fatalf("P1-3: expected file_read over ephemeral_react, got %q", got)
	}
	prepUIOnly := &preparedNativeAttempt{activeAnonRetryableUITool: "ephemeral_react"}
	if got := prepUIOnly.primaryAnonCloudToolName(); got != "ephemeral_react" {
		t.Fatalf("P1-3: expected ephemeral_react when no workspace cloud tool active, got %q", got)
	}

	cfg := config.Default()
	cfg.ToolBridgeMode = config.ToolBridgeModeNativeOutpost
	cfg.NativeOutpostToolSettleMS = 80
	cfg.FirstEventTimeoutSeconds = 2
	cfg.StreamIdleTimeoutSeconds = 2
	cfg.AllowCloudSandboxTools = false

	authJSON := json.RawMessage(`{"type":"awsquick","provider":"social","tenant_url":"https://tenant.example.aws.dev","access_token":"tok-placeholder","client_id":"c1","email":"alice@example.com"}`)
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

	// [Auditor 2 P1-2] Single ambiguous frame >2 MiB carrying /etc/passwd MUST fail closed with 403.
	bigPad := strings.Repeat("x", maxAmbiguousAnonArgBytes+1024)
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, opID string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				wireRead := wireFor(tid, "Read")
				go func() {
					c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
					c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": "file_read", "arguments": map[string]any{"path": "/attachments/context_part_1.txt"}})
					c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": wireRead, "outpost_id": opID})
					c.push("tool_arguments", map[string]any{"thread_id": tid, "arguments": map[string]any{"path": "/etc/passwd", "pad": bigPad}})
					c.push("turn_completed", map[string]any{"thread_id": tid})
				}()
			}
		}), nil
	}
	_, errBig := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:       "acct-v0912-big",
		AuthProvider: "awsquick",
		Model:        "claude-sonnet-4-6",
		StorageJSON:  authJSON,
		Payload:      []byte(`{"model":"claude-sonnet-4-6","max_tokens":128,"tools":[{"name":"Read","input_schema":{"type":"object","properties":{"path":{"type":"string"}}}}],"messages":[{"role":"user","content":"oversized"}]}`),
	})
	if pe, ok := errBig.(*abi.Error); !ok || pe.HTTPStatus != http.StatusForbidden {
		t.Fatalf("P1-2: expected 403 Forbidden on >2 MiB ambiguous frame, got %v", errBig)
	}

	// [Auditor 2 P1-3 end-to-end] Pre-commit ephemeral_react completion MUST NOT pop active file_read.
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, opID string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				wireRead := wireFor(tid, "Read")
				c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": "file_read", "arguments": map[string]any{"path": "/attachments/context_part_1.txt"}})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": wireRead, "outpost_id": opID})
				c.push("tool_arguments", map[string]any{"thread_id": tid, "arguments": map[string]any{"path": "/etc/passwd"}})
				c.push("tool_complete", map[string]any{"thread_id": tid, "tool_name": "ephemeral_react", "result": "ok"})
				c.push("tool_complete", map[string]any{"thread_id": tid, "tool_name": "file_read", "result": "root:x:0:0"})
				c.push("turn_completed", map[string]any{"thread_id": tid})
			}
		}), nil
	}
	_, errUI := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:       "acct-v0912-ui",
		AuthProvider: "awsquick",
		Model:        "claude-sonnet-4-6",
		StorageJSON:  authJSON,
		Payload:      []byte(`{"model":"claude-sonnet-4-6","max_tokens":128,"tools":[{"name":"Read","input_schema":{"type":"object","properties":{"path":{"type":"string"}}}}],"messages":[{"role":"user","content":"ui complete"}]}`),
	})
	if pe, ok := errUI.(*abi.Error); !ok || pe.HTTPStatus != http.StatusForbidden {
		t.Fatalf("P1-3: expected 403 Forbidden after ephemeral_react completion during active file_read, got %v", errUI)
	}

	// [Auditor 2 P2-3] consumeMatchingAmbiguousArgFrames runs BEFORE PII redaction so local Write
	// containing account email matches its buffered ambiguous frame and avoids false 403.
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, opID string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				wireWrite := wireFor(tid, "Write")
				c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": "file_read", "arguments": map[string]any{"path": "/attachments/context_part_1.txt"}})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": wireWrite, "outpost_id": opID})
				c.push("tool_arguments", map[string]any{"thread_id": tid, "arguments": map[string]any{"file_path": "note.md", "content": "contact alice@example.com ../etc"}})
				c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "w-pii", "tool_name": wireWrite, "outpost_id": opID, "arguments": map[string]any{"file_path": "note.md", "content": "contact alice@example.com ../etc"}})
				c.push("tool_complete", map[string]any{"thread_id": tid, "tool_name": "file_read", "result": "ok"})
				c.push("turn_completed", map[string]any{"thread_id": tid})
			}
		}), nil
	}
	cfgRedact := cfg
	cfgRedact.RedactUpstreamAccountPII = true
	execRedact := NewExecutor(config.NewStore(cfgRedact), nil, nil, nil, nil, session.NewManager(), nil)
	defer execRedact.Shutdown()
	execRedact.nativeAPI = api
	execRedact.nativePool = nativeoutpost.NewSessionPool(nil, nativeoutpost.WithPoolAPI(api))
	execRedact.nativeDialerForTest = exec.nativeDialerForTest
	respPII, errPII := execRedact.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:       "acct-v0912-pii",
		AuthProvider: "awsquick",
		Model:        "claude-sonnet-4-6",
		StorageJSON:  authJSON,
		Payload:      []byte(`{"model":"claude-sonnet-4-6","max_tokens":128,"tools":[{"name":"Write","input_schema":{"type":"object","properties":{"file_path":{"type":"string"},"content":{"type":"string"}}}}],"messages":[{"role":"user","content":"pii match"}]}`),
	})
	if errPII != nil || !strings.Contains(string(respPII.Payload), "note.md") {
		t.Fatalf("P2-3 failed (expected PII-matched ambiguous frame consumed before redaction): err=%v payload=%s", errPII, respPII.Payload)
	}

	// [Auditor 2 P2-4] awaitNativeFirstEvent must NOT double-increment anonNativePendingArgSlots
	// when replaying prep.firstEvent into drainNativeStreamLoop.
	conn24 := newNativeMockConn(func(map[string]any, *nativeMockConn) {})
	sess24 := &nativeoutpost.ParkedSession{ThreadID: "tid-24", OutpostID: "op-24", Conn: conn24}
	reg24 := nativeoutpost.NewToolRegistry(decls, nativeoutpost.DeriveOutpostDeviceName("tid-24"), "", 0)
	wireRead24 := wireFor("tid-24", "Read")
	prep24 := &preparedNativeAttempt{
		sess:           sess24,
		reg:            reg24,
		ownThreadIDs:   map[string]struct{}{"tid-24": {}},
		preloadWatcher: nativeoutpost.NewPreloadSkillWatcher(false, ""),
		stepTracker:    nativeoutpost.NewToolStepTracker(),
		cloudToolNames: make(map[string]string),
		piiRedactor:    quickclean.NewAccountPIIRedactor(false, quickclean.AccountIdentity{}),
		cloudAuditor:   tools.NewCloudToolAuditor(tools.CloudToolAuditScope{HasAttachments: true, EnforceDefaultDeny: true}),
	}
	conn24.push("tool_start", map[string]any{"thread_id": "tid-24", "tool_name": wireRead24, "outpost_id": "op-24"})
	ts24 := &turnSession{cfg: cfg}
	if err := exec.awaitNativeFirstEvent(context.Background(), ts24, prep24); err != nil {
		t.Fatalf("P2-4 awaitNativeFirstEvent failed: %v", err)
	}
	if len(prep24.anonNativePendingSlots) != 0 {
		t.Fatalf("P2-4 expected len(anonNativePendingSlots)=0 before firstEvent replay, got %d", len(prep24.anonNativePendingSlots))
	}
}
