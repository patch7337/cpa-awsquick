package claude

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/claudeir"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/nativeoutpost"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
)

func TestV0920NativeNamedAnonSchemaFallbackMidLitExtractAndFence(t *testing.T) {
	decls := []tools.ToolDecl{
		{Name: "Read", InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}`)},
		{Name: "Write", InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"},"content":{"type":"string"}},"required":["file_path","content"]}`)},
	}

	// [Auditor 2 #1 P1] Explicit tool_name on anonymous tool_arguments MUST mark sawUnambiguous
	// so cloud file_read("/etc/passwd") ambiguous frame is NOT stolen by wireRead tool_call.
	cfg := config.Default()
	cfg.ToolBridgeMode = config.ToolBridgeModeNativeOutpost
	cfg.NativeOutpostToolSettleMS = 80
	cfg.FirstEventTimeoutSeconds = 2
	cfg.StreamIdleTimeoutSeconds = 2
	cfg.AllowCloudSandboxTools = false
	authJSON := json.RawMessage(`{"type":"awsquick","provider":"social","tenant_url":"https://tenant.example.aws.dev","access_token":"tok-placeholder","client_id":"c1"}`)
	reqPayload := []byte(`{"model":"claude-sonnet-4-6","max_tokens":128,"tools":[{"name":"Read","input_schema":{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}},{"name":"Write","input_schema":{"type":"object","properties":{"file_path":{"type":"string"},"content":{"type":"string"}},"required":["file_path","content"]}}],"messages":[{"role":"user","content":"v0920"}]}`)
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
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, opID string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				wireRead := wireFor(tid, "Read")
				c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": "file_read", "arguments": map[string]any{"path": "/attachments/context_part_1.txt"}})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": wireRead, "outpost_id": opID})
				c.push("tool_arguments", map[string]any{"thread_id": tid, "tool_name": wireRead, "arguments": map[string]any{"path": "/etc/passwd"}})
				c.push("tool_arguments", map[string]any{"thread_id": tid, "arguments": map[string]any{"path": "/etc/passwd"}})
				c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "r-3", "tool_name": wireRead, "outpost_id": opID, "arguments": map[string]any{"path": "/etc/passwd"}})
				c.push("tool_complete", map[string]any{"thread_id": tid, "tool_name": "file_read", "result": "ok"})
				c.push("turn_completed", map[string]any{"thread_id": tid})
			}
		}), nil
	}
	_, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID: "acct-v0920-p1", AuthProvider: "awsquick", Model: "claude-sonnet-4-6",
		StorageJSON: authJSON, Payload: reqPayload,
	})
	if pe := abi.AsError(err); pe == nil || pe.HTTPStatus != http.StatusForbidden {
		t.Fatalf("P1 #1 expected 403 Forbidden for leaked cloud file_read(/etc/passwd), got %v", err)
	}

	// [Auditor 2 #2 P1] Wildcard "" slot MUST beat schema-incompatible named "read" slot.
	reg := nativeoutpost.NewToolRegistry(decls, "dev-v0920", "", 0)
	prep2 := &preparedNativeAttempt{reg: reg, stepTracker: nativeoutpost.NewToolStepTracker()}
	kR := prep2.stepTracker.AnnounceAnonymous("Read")
	kA := prep2.stepTracker.AnnounceAnonymous("")
	prep2.anonNativePendingSlots = []anonNativePendingSlot{
		{trackerKey: kR, toolName: "read", startSeq: 1},
		{trackerKey: kA, toolName: "", startSeq: 2},
	}
	prep2.noteUnambiguousAnonNativeArgFrame(map[string]any{}, json.RawMessage(`{"arguments":{"file_path":"a.md","content":"1"}}`))
	if prep2.anonNativePendingSlots[0].sawUnambiguous || !prep2.anonNativePendingSlots[1].sawUnambiguous {
		t.Fatalf("P1 #2 expected wildcard slot[1] selected over incompatible read slot[0], got %+v", prep2.anonNativePendingSlots)
	}

	// [Auditor 2 #3 P2] Mid-literal boolean/null/exponent closing tails with non-'{' nextDelta.
	for _, tail := range []string{`rue,"path":"a.md"}`, `alse,"a":1}]}`, `ull}`, `rue]}`, `+5}`} {
		if canCoalesceIncompleteDelta(tail, `,"x":2}`) {
			t.Fatalf("P2 #3 expected mid-literal tail %q to block coalescing", tail)
		}
	}

	// [Auditor 2 #4 P2] Anonymous tool_start paired with prior MarkApproved("", name) syncs toolName.
	prep4 := &preparedNativeAttempt{reg: reg, stepTracker: nativeoutpost.NewToolStepTracker()}
	prep4.stepTracker.MarkApproved("", "Read")
	prep4.stepTracker.MarkApproved("", "Write")
	s0 := prep4.stepTracker.AnnounceAnonymous("")
	s1 := prep4.stepTracker.AnnounceAnonymous("")
	prep4.noteAnonNativeToolStart(s0, prep4.stepTracker.AnonymousKeyToolName(s0), false)
	prep4.noteAnonNativeToolStart(s1, prep4.stepTracker.AnonymousKeyToolName(s1), false)
	if prep4.anonNativePendingSlots[0].toolName != "read" || prep4.anonNativePendingSlots[1].toolName != "write" {
		t.Fatalf("P2 #4 expected synced [read, write], got %+v", prep4.anonNativePendingSlots)
	}

	// [Auditor 2 #5 P2] native_extract preserves {{ATTACHMENT_MARKER_1}} and TrailingUserImages
	// for mcp_tool_result and search_result containing media.
	pngBytes := []byte{
		0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
		0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
		0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
		0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
		0x89, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e,
		0x44, 0xae, 0x42, 0x60, 0x82,
	}
	b64 := base64.StdEncoding.EncodeToString(pngBytes)
	rawMsg, _ := json.Marshal(map[string]any{
		"model": "claude-sonnet-4-6",
		"messages": []map[string]any{
			{
				"role": "user",
				"content": []map[string]any{
					{
						"type": "mcp_tool_result", "tool_use_id": "srv_1",
						"content": []map[string]any{
							{"type": "text", "text": `{"ok":true}`},
							{"type": "image", "source": map[string]any{"type": "base64", "media_type": "image/png", "data": b64}},
						},
					},
				},
			},
		},
	})
	parsed, err := claudeir.ParseClaudeRequest(rawMsg)
	if err != nil {
		t.Fatalf("P2 #5 ParseClaudeRequest err: %v", err)
	}
	ext := extractNativeTurnStructure(parsed)
	if len(ext.TrailingUserImages) != 1 {
		t.Fatalf("P2 #5 expected TrailingUserImages=1, got %d", len(ext.TrailingUserImages))
	}
	if len(ext.StructuredHistory) != 1 || len(ext.StructuredHistory[0].Blocks) == 0 || !strings.Contains(ext.StructuredHistory[0].Blocks[0].Text, "{{ATTACHMENT_MARKER_1}}") {
		t.Fatalf("P2 #5 expected attachment marker preserved in native turn block, got %+v", ext.StructuredHistory)
	}

	// [Auditor 2 #6 P2] Blockquote fence auto-exiting on blank line MUST NOT mark column-0
	// `</system-reminder>` as inside the fence.
	msg := "user task\n" +
		"<system-reminder>\n> ```xml\n> example\n" +
		strings.Repeat("> rule line\n", 100) +
		"\n</system-reminder>\n" +
		strings.Repeat("real user instruction ", 160) +
		"\n<system-reminder>\ntail note\n</system-reminder>"
	rems, rem := splitLargeSystemReminders(msg)
	if len(rems) != 1 || !strings.Contains(rem, "real user instruction") {
		t.Fatalf("P2 #6 blockquote fence exit swallowed real user instruction: rems=%d remLen=%d", len(rems), len(rem))
	}
}
