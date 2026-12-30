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

func TestV096NativeSubstepUsageAnonPermUIAndInlineThinkingSuppress(t *testing.T) {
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

	// [Sub1-P1-1C] singleToolOnly duplicate tool_call ID must remain idempotent and NOT set skippedExtraForSingle.
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, opID string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				wireRead := wireReadFor(tid)
				c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_id": "dup-1", "tool_name": wireRead, "outpost_id": opID})
				c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "dup-1", "tool_name": wireRead, "outpost_id": opID, "arguments": map[string]any{"file_path": "a.go"}})
				c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "dup-1", "tool_name": wireRead, "outpost_id": opID, "arguments": map[string]any{"file_path": "a.go"}})
				c.push("turn_completed", map[string]any{"thread_id": tid})
			}
		}), nil
	}
	respDup, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:       "acct-v096-dup",
		AuthProvider: "awsquick",
		Model:        "claude-sonnet-4-6",
		StorageJSON:  authJSON,
		Payload:      []byte(`{"model":"claude-sonnet-4-6","max_tokens":128,"tool_choice":{"type":"auto","disable_parallel_tool_use":true},"tools":[{"name":"Read","input_schema":{"type":"object","properties":{"file_path":{"type":"string"}}}}],"messages":[{"role":"user","content":"read a"}]}`),
	})
	if err != nil {
		t.Fatalf("singleToolOnly duplicate tool_call failed: %v", err)
	}
	if !strings.Contains(string(respDup.Payload), "dup-1") {
		t.Fatalf("expected dup-1 emitted, got %s", respDup.Payload)
	}
	if parked, _ := exec.nativePool.AccountStats("acct-v096-dup"); parked != 1 {
		t.Fatalf("expected singleToolOnly duplicate tool_call session parked for Path 1 reuse, got parked=%d", parked)
	}

	// [Sub1-P1-2] Late turn_usage after cloud tool_complete must NOT prematurely cut off substep 2 native tool_call.
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, opID string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				wireRead := wireReadFor(tid)
				c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_id": "ui-1", "tool_name": "todo_write"})
				c.push("tool_complete", map[string]any{"thread_id": tid, "tool_id": "ui-1", "tool_name": "todo_write", "result": "ok"})
				c.push("turn_usage", map[string]any{"thread_id": tid, "input_tokens": 10, "output_tokens": 5})
				// Substep 2 omits message_start, emits prose + slow native tool_start.
				c.push("text_delta", map[string]any{"thread_id": tid, "delta": "Working..."})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_id": "nat-1", "tool_name": wireRead, "outpost_id": opID})
				go func() {
					time.Sleep(350 * time.Millisecond)
					c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "nat-1", "tool_name": wireRead, "outpost_id": opID, "arguments": map[string]any{"file_path": "slow.go"}})
					c.push("turn_completed", map[string]any{"thread_id": tid})
				}()
			}
		}), nil
	}
	respSub, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:       "acct-v096-sub",
		AuthProvider: "awsquick",
		Model:        "claude-sonnet-4-6",
		StorageJSON:  authJSON,
		Payload:      []byte(`{"model":"claude-sonnet-4-6","max_tokens":128,"tools":[{"name":"Read","input_schema":{"type":"object","properties":{"file_path":{"type":"string"}}}}],"messages":[{"role":"user","content":"substep test"}]}`),
	})
	if err != nil {
		t.Fatalf("substep late usage test failed: %v", err)
	}
	if !strings.Contains(string(respSub.Payload), "slow.go") {
		t.Fatalf("expected nat-1 slow.go tool_call preserved across late cloud turn_usage, got %s", respSub.Payload)
	}

	// [Sub1-P1-3 & Sub1-P1-4] Anonymous permission_request + anonymous todo_write follow-up frames.
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, opID string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				wireRead := wireReadFor(tid)
				c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
				// Anonymous retryable UI tool followed by nameless arguments/progress/complete.
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": "todo_write"})
				c.push("tool_arguments", map[string]any{"thread_id": tid, "delta": `{"todos":[]}`})
				c.push("tool_progress", map[string]any{"thread_id": tid, "status": "running"})
				c.push("tool_complete", map[string]any{"thread_id": tid, "output": "ok"})
				// Anonymous permission_request followed by anonymous tool_progress and tool_call.
				c.push("permission_request", map[string]any{"thread_id": tid, "outpost_id": opID, "connector_id": nativeoutpost.NativeClientConnectorName, "action_id": wireRead})
				c.push("tool_progress", map[string]any{"thread_id": tid, "status": "running"})
				c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "ap-1", "tool_name": wireRead, "outpost_id": opID, "arguments": map[string]any{"file_path": "perm.go"}})
				c.push("turn_completed", map[string]any{"thread_id": tid})
			}
		}), nil
	}
	respAnon, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:       "acct-v096-anon",
		AuthProvider: "awsquick",
		Model:        "claude-sonnet-4-6",
		StorageJSON:  authJSON,
		Payload:      []byte(`{"model":"claude-sonnet-4-6","max_tokens":128,"tools":[{"name":"Read","input_schema":{"type":"object","properties":{"file_path":{"type":"string"}}}}],"messages":[{"role":"user","content":"anon perm"}]}`),
	})
	if err != nil {
		t.Fatalf("anonymous permission/ui tool test failed: %v", err)
	}
	if !strings.Contains(string(respAnon.Payload), "perm.go") {
		t.Fatalf("expected ap-1 perm.go tool_call emitted, got %s", respAnon.Payload)
	}

	// [Sub1-P1-5] outboundStreamPipeline with suppressThinking=true must NOT flush stop_sequences
	// lookahead tail or hijackPrefixBuf on inline SegmentThinkingDelta segments.
	parsedStop, _ := ParseClaudeRequest([]byte(`{"model":"claude-sonnet-4-6","thinking":{"type":"disabled"},"stop_sequences":["END_MARKER"],"tools":[{"name":"Read","input_schema":{"type":"object","properties":{"file_path":{"type":"string"}}}}],"messages":[{"role":"user","content":"hi"}]}`))
	sink := &orderingPipelineSink{}
	pl := newOutboundStreamPipelineWithOptions(parsedStop, false, true, false, true, false, 0, true, nil, sink)
	pl.SetSuppressThinking(true)
	if err := pl.processSegments([]tools.StreamSegment{
		{Kind: tools.SegmentTextDelta, Text: "Answer: END_"},
		{Kind: tools.SegmentThinkingDelta, Text: "hidden"},
		{Kind: tools.SegmentTextDelta, Text: "MARKER trailing"},
	}); err != nil {
		t.Fatalf("processSegments err: %v", err)
	}
	if _, err := pl.Flush(nil); err != nil {
		t.Fatalf("Flush err: %v", err)
	}
	if !pl.StopSeqHit() || pl.MatchedStopSeq() != "END_MARKER" {
		t.Fatalf("expected stop_sequence END_MARKER matched across suppressed inline <thinking>, hit=%v seq=%q", pl.StopSeqHit(), pl.MatchedStopSeq())
	}
	if got := sink.text.String(); got != "Answer: " {
		t.Fatalf("expected exact text 'Answer: ', got %q", got)
	}
	// Also verify hijackPrefixBuf is NOT prematurely flushed to SSE across suppressed SegmentThinkingDelta.
	sinkHijack := &orderingPipelineSink{}
	plHijack := newOutboundStreamPipelineWithOptions(parsedStop, false, true, false, true, false, time.Second, true, nil, sinkHijack)
	plHijack.SetSuppressThinking(true)
	if err := plHijack.processSegments([]tools.StreamSegment{
		{Kind: tools.SegmentTextDelta, Text: "Let me run python:\n"},
		{Kind: tools.SegmentThinkingDelta, Text: "hidden"},
	}); err != nil {
		t.Fatalf("hijack processSegments err: %v", err)
	}
	if sinkHijack.text.Len() != 0 {
		t.Fatalf("expected hijackPrefixBuf NOT flushed across suppressed thinking segment, got %q", sinkHijack.text.String())
	}

	// Fingerprint-only nativeBaseConvKey isolation across caller_scope.
	parsedFP, _ := ParseClaudeRequest([]byte(`{"model":"claude-sonnet-4-6","messages":[{"role":"user","content":"same"}]}`))
	tsA := &turnSession{parsed: parsedFP, convKey: session.ResolveConversationKeyFromParsed(nil, map[string]any{session.CallerScopeMetadataKey: "alpha"}, parsedFP.ConversationFields()), toolBucket: "tools"}
	tsB := &turnSession{parsed: parsedFP, convKey: session.ResolveConversationKeyFromParsed(nil, map[string]any{session.CallerScopeMetadataKey: "beta"}, parsedFP.ConversationFields()), toolBucket: "tools"}
	if tsA.nativeBaseConvKey() == tsB.nativeBaseConvKey() {
		t.Fatalf("expected distinct nativeBaseConvKey across caller_scopes, got %q", tsA.nativeBaseConvKey())
	}
}
