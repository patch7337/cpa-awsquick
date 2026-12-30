package claude

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/nativeoutpost"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
)

type orderingPipelineSink struct {
	mu     sync.Mutex
	events []string
	text   strings.Builder
	think  strings.Builder
	tools  []tools.ParsedToolCall
}

func (s *orderingPipelineSink) emitThinking(t string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.think.WriteString(t)
	s.events = append(s.events, "think:"+t)
	return nil
}

func (s *orderingPipelineSink) emitText(t string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.text.WriteString(t)
	s.events = append(s.events, "text:"+t)
	return nil
}

func (s *orderingPipelineSink) emitToolUse(c tools.ParsedToolCall) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tools = append(s.tools, c)
	s.events = append(s.events, "tool:"+c.Name)
	return nil
}

func (s *orderingPipelineSink) hasCommittedTextOrTool() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.text.Len() > 0 || len(s.tools) > 0
}

func (s *orderingPipelineSink) hasEmitted() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.text.Len() > 0 || len(s.tools) > 0 || s.think.Len() > 0
}

func (s *orderingPipelineSink) isThinkingOpen() bool { return false }
func (s *orderingPipelineSink) emitRoutedBannerIfNeeded() error {
	return nil
}

func TestV094NativeMultiSubstepRasterAndUnannounceFixes(t *testing.T) {
	cfg := config.Default()
	cfg.ToolBridgeMode = config.ToolBridgeModeNativeOutpost
	cfg.NativeOutpostToolSettleMS = 120
	cfg.FirstEventTimeoutSeconds = 2
	cfg.StreamIdleTimeoutSeconds = 2
	cfg.AllowCloudSandboxTools = true
	exec := NewExecutor(config.NewStore(cfg), nil, nil, nil, nil, session.NewManager(), nil)
	defer exec.Shutdown()

	api := &testNativeAPI{}
	exec.nativeAPI = api
	exec.nativePool = nativeoutpost.NewSessionPool(nil, nativeoutpost.WithPoolAPI(api))

	decls := []tools.ToolDecl{{Name: "Read", InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"}}}`)}}
	authJSON := json.RawMessage(`{"type":"awsquick","provider":"social","tenant_url":"https://tenant.example.aws.dev","access_token":"tok-placeholder","client_id":"c1"}`)

	// (a) Multi-substep: cloud file_read -> premature turn_usage -> message_complete(continuation_expected)
	// -> text_delta -> tool_start -> slow tool_call (> settleMS) must NOT drop tool_use on settleTimer.
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, opID string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				devName := nativeoutpost.DeriveOutpostDeviceName(tid)
				reg := nativeoutpost.NewToolRegistry(decls, devName, "", 0)
				wireTool := ""
				for n := range reg.RegisteredModelToolNames() {
					wireTool = n
					break
				}
				c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_id": "cloud-1", "tool_name": "file_read"})
				c.push("tool_complete", map[string]any{"thread_id": tid, "tool_id": "cloud-1", "output": "ok"})
				c.push("turn_usage", map[string]any{"thread_id": tid, "input_tokens": 12, "output_tokens": 4})
				c.push("message_complete", map[string]any{"thread_id": tid, "continuation_expected": true})
				c.push("text_delta", map[string]any{"thread_id": tid, "delta": "Checking file..."})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_id": "tc-late", "tool_name": wireTool, "outpost_id": opID})
				go func() {
					time.Sleep(180 * time.Millisecond)
					c.push("tool_call", map[string]any{
						"thread_id": tid, "outpost_id": opID, "tool_call_id": "tc-late",
						"tool_name": wireTool, "arguments": map[string]any{"file_path": "main.go"},
					})
					c.push("turn_completed", map[string]any{"thread_id": tid})
				}()
			}
		}), nil
	}

	resp, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:       "acct-v094-substep",
		AuthProvider: "awsquick",
		Model:        "claude-sonnet-4-6",
		StorageJSON:  authJSON,
		Payload:      []byte(`{"model":"claude-sonnet-4-6","max_tokens":128,"messages":[{"role":"user","content":"inspect main.go"}],"tools":[{"name":"Read","input_schema":{"type":"object","properties":{"file_path":{"type":"string"}}}}]}`),
	})
	if err != nil {
		t.Fatalf("multi-substep Execute failed: %v", err)
	}
	if !strings.Contains(string(resp.Payload), `"stop_reason":"tool_use"`) || !strings.Contains(string(resp.Payload), `"main.go"`) {
		t.Fatalf("expected late tool_use preserved across continuation substep, got %s", resp.Payload)
	}

	// (c) recordNativeRasterOutput rejects empty/non-raster tools unconditionally while allowing
	// anonymous file_get_page_raster resolved via cloudAuditor, syncing DynamicRasterPaths.
	auditor := tools.NewCloudToolAuditor(tools.CloudToolAuditScope{OwnThreadIDs: map[string]struct{}{"tid-raster": {}}})
	prep := &preparedNativeAttempt{
		cloudAuditor: auditor,
		ownThreadIDs: map[string]struct{}{"tid-raster": {}},
	}
	rasterPath := "/data/s3files/users/u1/sessions/tid-raster/page_1.png"
	exec.recordNativeRasterOutput(prep, "non-raster-id", "", json.RawMessage(`{"output":"`+rasterPath+`"}`))
	if prep.nativeScope.SawRasterTool || len(prep.nativeScope.DynamicRasterPaths) != 0 {
		t.Fatalf("empty/non-raster tool must NOT pollute DynamicRasterPaths, got %+v", prep.nativeScope)
	}
	_ = auditor.AuditEvent("tool_start", "r-1", "file_get_page_raster", json.RawMessage(`{"path":"/doc.pdf","page":1}`))
	exec.recordNativeRasterOutput(prep, "r-1", "", json.RawMessage(`{"output":"`+rasterPath+`"}`))
	if !prep.nativeScope.SawRasterTool {
		t.Fatal("expected resolved file_get_page_raster to set SawRasterTool=true")
	}
	if _, ok := prep.nativeScope.DynamicRasterPaths[rasterPath]; !ok {
		t.Fatalf("expected DynamicRasterPaths to record same-session raster path, got %+v", prep.nativeScope.DynamicRasterPaths)
	}
	if auditor.AuditEvent("tool_start", "img-1", "file_read_image", json.RawMessage(`{"path":"`+rasterPath+`"}`)) != tools.CloudToolAllow {
		t.Fatal("expected cloudAuditor synced DynamicRasterPaths to allow file_read_image")
	}

	// (d) Anonymous !keep tool_call unannounces callID ("") instead of synthetic decoded.ID
	// so the turn finishes promptly (no 15s 502) and parks the session cleanly.
	cfgStrict := cfg
	cfgStrict.NativeOutpostToolSettleMS = 80
	cfgStrict.FirstEventTimeoutSeconds = 2
	cfgStrict.StreamIdleTimeoutSeconds = 2
	execStrict := NewExecutor(config.NewStore(cfgStrict), nil, nil, nil, nil, session.NewManager(), nil)
	defer execStrict.Shutdown()
	apiStrict := &testNativeAPI{}
	execStrict.nativeAPI = apiStrict
	execStrict.nativePool = nativeoutpost.NewSessionPool(nil, nativeoutpost.WithPoolAPI(apiStrict))
	twoDecls := []tools.ToolDecl{
		{Name: "Read", InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"}}}`)},
		{Name: "Write", InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"}}}`)},
	}
	execStrict.nativeDialerForTest = func(_ context.Context, _ *turnSession, opID string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				devName := nativeoutpost.DeriveOutpostDeviceName(tid)
				reg := nativeoutpost.NewToolRegistry(twoDecls, devName, "Write", 0)
				wireTool := ""
				for n := range reg.RegisteredModelToolNames() {
					if reg.ResolveClientName(n) == "Read" {
						wireTool = n
						break
					}
				}
				c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_id": "", "tool_name": wireTool, "outpost_id": opID})
				c.push("tool_call", map[string]any{
					"thread_id": tid, "outpost_id": opID, "tool_call_id": "",
					"tool_name": wireTool, "arguments": map[string]any{"file_path": "a.go"},
				})
				c.push("text_delta", map[string]any{"thread_id": tid, "delta": "fallback-done"})
				c.push("turn_completed", map[string]any{"thread_id": tid})
			}
		}), nil
	}
	start := time.Now()
	respAnon, err := execStrict.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:       "acct-v094-anon",
		AuthProvider: "awsquick",
		Model:        "claude-sonnet-4-6",
		StorageJSON:  authJSON,
		Payload:      []byte(`{"model":"claude-sonnet-4-6","max_tokens":128,"tool_choice":{"type":"tool","name":"Write"},"messages":[{"role":"user","content":"call Write"}],"tools":[{"name":"Read","input_schema":{"type":"object","properties":{"file_path":{"type":"string"}}}},{"name":"Write","input_schema":{"type":"object","properties":{"file_path":{"type":"string"}}}}]}`),
	})
	if err != nil {
		t.Fatalf("anonymous !keep tool_call failed: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("anonymous !keep tool_call took too long (%v), expected prompt settle", elapsed)
	}
	if !strings.Contains(string(respAnon.Payload), "fallback-done") {
		t.Fatalf("expected fallback prose preserved, got %s", respAnon.Payload)
	}
}

func TestV094PipelineOrderingFlushBeforeThinkingAndBannerDefer(t *testing.T) {
	// (b1) Text -> Thinking -> Text keeps strict block ordering and flushes pending stop tail before thinking.
	parsed, err := ParseClaudeRequest([]byte(`{
		"model": "claude-sonnet-4-6",
		"stop_sequences": ["END_MARKER"],
		"tools": [{"name":"Read","input_schema":{"type":"object","properties":{"file_path":{"type":"string"}}}}],
		"messages": [{"role":"user","content":"hi"}]
	}`))
	if err != nil {
		t.Fatalf("ParseClaudeRequest err: %v", err)
	}
	sink := &orderingPipelineSink{}
	pl := newOutboundStreamPipelineWithOptions(parsed, true, true, false, false, false, 0, true, nil, sink)
	_ = pl.FeedText("alpha END_MAR")
	_ = pl.FlushBeforeThinking()
	_ = sink.emitThinking("inner thought")
	_ = pl.FeedText("beta")
	if _, err := pl.Flush(nil); err != nil {
		t.Fatalf("Flush err: %v", err)
	}
	thinkIdx, alphaIdx, betaIdx := -1, -1, -1
	for i, ev := range sink.events {
		if strings.Contains(ev, "alpha END_MAR") && alphaIdx == -1 {
			alphaIdx = i
		}
		if strings.HasPrefix(ev, "think:") && thinkIdx == -1 {
			thinkIdx = i
		}
		if strings.Contains(ev, "beta") && betaIdx == -1 {
			betaIdx = i
		}
	}
	if !(alphaIdx >= 0 && thinkIdx > alphaIdx && betaIdx > thinkIdx) {
		t.Fatalf("expected strict alpha < think < beta ordering, events=%v", sink.events)
	}

	// (b2) Banner deferral holds tool_use ONLY while !hasCommittedTextOrTool().
	sinkBanner := &orderingPipelineSink{}
	plBanner := newOutboundStreamPipelineWithOptions(parsed, true, false, false, true, false, 0, true, nil, sinkBanner)
	plBanner.deferToolsForBanner = true
	plBanner.streamHold = true
	call := tools.ParsedToolCall{ID: "t-1", Name: "Read", InputJSON: json.RawMessage(`{"file_path":"a.go"}`)}
	_ = plBanner.processSegments([]tools.StreamSegment{{Kind: tools.SegmentToolCall, Call: call}})
	if len(sinkBanner.tools) != 0 || len(plBanner.queuedTools) != 1 {
		t.Fatalf("expected tool deferred while streamHold && !hasCommittedTextOrTool, sink=%d queued=%d", len(sinkBanner.tools), len(plBanner.queuedTools))
	}
	// Once prose commits, emitProse drains queuedTools strictly ahead of the emitted prose.
	_ = plBanner.emitProse("after")
	if len(sinkBanner.events) < 2 || !strings.HasPrefix(sinkBanner.events[0], "tool:") || !strings.HasPrefix(sinkBanner.events[1], "text:") {
		t.Fatalf("expected queued tool drained before emitProse text, events=%v", sinkBanner.events)
	}
}
