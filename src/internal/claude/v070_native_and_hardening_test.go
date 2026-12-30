package claude

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/attachment"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/models"
	"github.com/cpa-awsquick/cpa-awsquick/internal/nativeoutpost"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickapi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickclean"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
)

// ---- P0-1: Claude Code cc_sess side-requests & subagents must not evict main warm thread ----

func TestV070ClaudeCodeSideRequestIsolatesMainWarmThread(t *testing.T) {
	mgr := session.NewManager()
	cfg := config.Default()
	exec := NewExecutor(config.NewStore(cfg), nil, nil, nil, nil, mgr, nil)
	defer exec.Shutdown()

	storage := []byte(`{"provider":"social","access_token":"tok","id_token":"tok","ws_host":"example.aws.dev"}`)
	makeReq := func(payload string) abi.ExecutorRequest {
		return abi.ExecutorRequest{
			AuthID:      "acct-1",
			Model:       "quick-balanced",
			StorageJSON: storage,
			Payload:     []byte(payload),
		}
	}

	mainTurn1, err := exec.initTurnSession(context.Background(), makeReq(`{
		"model":"quick-balanced",
		"metadata":{"user_id":"{\"device_id\":\"d1\",\"session_id\":\"sess-cc-001\"}"},
		"tools":[{"name":"Bash","input_schema":{"type":"object"}}],
		"messages":[{"role":"user","content":"Implement feature X in src/app.go"}]
	}`))
	if err != nil {
		t.Fatalf("init mainTurn1: %v", err)
	}
	plan1 := mainTurn1.prepareSessionPlan()
	mgr.CommitTurnWithMetadata(mainTurn1.sessKey, plan1.ThreadID, append(mainTurn1.parsed.CanonicalSlice(), "assistant:text:working on it"), nil, mainTurn1.toolsHash, mainTurn1.systemHash, "m1")

	// Background title-generation side-request from the SAME Claude Code session (`tools: []`).
	sideTitle, err := exec.initTurnSession(context.Background(), makeReq(`{
		"model":"quick-fast",
		"metadata":{"user_id":"{\"device_id\":\"d1\",\"session_id\":\"sess-cc-001\"}"},
		"system":"Generate a 3-word title.",
		"messages":[{"role":"user","content":"Summarize: Implement feature X"}]
	}`))
	if err != nil {
		t.Fatalf("init sideTitle: %v", err)
	}
	if sideTitle.sessKey.ConversationKey == mainTurn1.sessKey.ConversationKey {
		t.Fatalf("expected side-request to have isolated SessionKey, both got %q", sideTitle.sessKey.ConversationKey)
	}
	sidePlan := sideTitle.prepareSessionPlan()
	mgr.CommitTurnWithMetadata(sideTitle.sessKey, sidePlan.ThreadID, append(sideTitle.parsed.CanonicalSlice(), "assistant:text:Feature X"), nil, sideTitle.toolsHash, sideTitle.systemHash, "m-side")

	// Main conversation Turn 2 must STILL hit warm delta reuse on plan1.ThreadID!
	mainTurn2, err := exec.initTurnSession(context.Background(), makeReq(`{
		"model":"quick-balanced",
		"metadata":{"user_id":"{\"device_id\":\"d1\",\"session_id\":\"sess-cc-001\"}"},
		"tools":[{"name":"Bash","input_schema":{"type":"object"}}],
		"messages":[
			{"role":"user","content":"Implement feature X in src/app.go"},
			{"role":"assistant","content":"working on it"},
			{"role":"user","content":"Now write unit tests"}
		]
	}`))
	if err != nil {
		t.Fatalf("init mainTurn2: %v", err)
	}
	plan2 := mainTurn2.prepareSessionPlan()
	if !plan2.IsDelta || plan2.ThreadID != plan1.ThreadID {
		t.Fatalf("expected main Turn 2 to keep warm delta on %s, got isDelta=%t thread=%s miss=%s", plan1.ThreadID, plan2.IsDelta, plan2.ThreadID, plan2.DeltaMissReason)
	}
}

// ---- P0-2: status-wrapped permission_request, graph_auth_request, and 8-denial cap ----

func TestV070StatusWrappedPermissionAndApprovalCap(t *testing.T) {
	conn := newFakeFrameConn(16)
	att := newTestTurnAttemptWithFakeConn(conn, false)

	// 1. status-wrapped permission_request -> permission_denied with fallback thread ID.
	resp, _, handled := transport.AutoRefusalResponseForSession(transport.Frame{
		Type:    "status",
		Payload: json.RawMessage(`{"type":"permission_request","connector_id":"mcp__corp","action_id":"corp_read","params_hash":"ph1"}`),
	}, "th-fallback")
	if !handled || resp == nil || resp["type"] != "permission_denied" || resp["sessionId"] != "th-fallback" {
		t.Fatalf("expected permission_denied with fallback sessionId, got handled=%t resp=%+v", handled, resp)
	}

	// 2. graph_auth_request -> graph_auth_response cancelled.
	gResp, _, gHandled := transport.AutoRefusalResponseForSession(transport.Frame{
		Type:    "status",
		Payload: json.RawMessage(`{"type":"graph_auth_request","request_id":"req-99","auth_url":"https://login.example.com"}`),
	}, "th-fallback")
	if !gHandled || gResp == nil || gResp["type"] != "graph_auth_response" {
		t.Fatalf("expected graph_auth_response, got handled=%t resp=%+v", gHandled, gResp)
	}

	// 3. Exceeding maxInteractiveApprovalsPerTurn (8) aborts cleanly without retry.
	for i := 0; i < 9; i++ {
		conn.pushFrame("status", map[string]any{
			"type":         "permission_request",
			"connector_id": "mcp__corp",
			"action_id":    fmt.Sprintf("act_%d", i),
		})
	}
	out := att.awaitFirstBusinessEvent(context.Background())
	if out.err == nil || !strings.Contains(out.err.Error(), "exceeded maximum interactive approval requests") {
		t.Fatalf("expected approval cap error, got out=%+v", out)
	}
	if out.retry != retryNone {
		t.Fatalf("expected non-retryable outcome on approval cap, got retry=%v", out.retry)
	}
}

// ---- P1-1: Path-audited attachment file_read, v0.1.47 load_tools/load_skill, WebFetch hijack ----

func TestV070CloudToolAuditScopeAndMetaLoaders(t *testing.T) {
	scope := tools.CloudToolAuditScope{
		HasAttachments:         true,
		AllowedAttachmentNames: map[string]struct{}{"report.pdf": {}, "context_part_1.txt": {}},
		OwnThreadIDs:           map[string]struct{}{"th-own": {}},
		NativeToolResultNames:  map[string]struct{}{"device_1234_tool__abcd_read": {}},
		WebSearchEnabled:       false,
		PreferClientWebFetch:   true,
	}

	// Legitimate attached_files & native spilled tool output allowed.
	if pol := tools.ClassifyCloudToolForSession("file_read", json.RawMessage(`{"path":"workspace/attached_files/report.pdf"}`), scope); pol != tools.CloudToolAllow {
		t.Fatalf("expected attached_files/report.pdf allowed, got %v", pol)
	}
	if pol := tools.ClassifyCloudToolForSession("file_read", json.RawMessage(`{"path":"workspace/tools/device_1234_tool__abcd_read/out.txt"}`), scope); pol != tools.CloudToolAllow {
		t.Fatalf("expected own native spilled path allowed, got %v", pol)
	}
	// Local repo path MUST abort even when hasAttachments=true!
	if pol := tools.ClassifyCloudToolForSession("file_read", json.RawMessage(`{"path":"src/main.go"}`), scope); pol != tools.CloudToolAbortHijack {
		t.Fatalf("expected local repo path to abort as hijack even with attachments, got %v", pol)
	}
	// Foreign session path MUST abort.
	if pol := tools.ClassifyCloudToolForSession("file_read", json.RawMessage(`{"path":"/data/s3files/users/u1/sessions/th-foreign/attached_files/report.pdf"}`), scope); pol != tools.CloudToolAbortHijack {
		t.Fatalf("expected foreign session path blocked, got %v", pol)
	}
	// Client WebFetch preference aborts cloud web_fetch.
	if pol := tools.ClassifyCloudToolForSession("web_fetch", json.RawMessage(`{"url":"https://example.com"}`), scope); pol != tools.CloudToolAbortHijack {
		t.Fatalf("expected cloud web_fetch aborted when client has WebFetch, got %v", pol)
	}
	// v0.1.47 load_tools & load_skill session-scoped audit.
	if pol := tools.ClassifyCloudToolForSession("load_skill", json.RawMessage(`{"name":"client_tools"}`), scope); pol != tools.CloudToolAllow {
		t.Fatalf("expected load_skill(client_tools) allowed, got %v", pol)
	}
	if pol := tools.ClassifyCloudToolForSession("load_skill", json.RawMessage(`{"name":"other_skill"}`), scope); pol != tools.CloudToolAbortHijack {
		t.Fatalf("expected load_skill(other_skill) blocked, got %v", pol)
	}
	if pol := tools.ClassifyCloudToolForSession("load_tools", json.RawMessage(`{"tool_names":["file_read","device_1234_tool__abcd_read"]}`), scope); pol != tools.CloudToolAllow {
		t.Fatalf("expected load_tools for allowed targets permitted, got %v", pol)
	}
	if pol := tools.ClassifyCloudToolForSession("load_tools", json.RawMessage(`{"tool_names":["run_python"]}`), scope); pol != tools.CloudToolAbortHijack {
		t.Fatalf("expected load_tools(run_python) blocked, got %v", pol)
	}
	if !tools.IsCloudLocalHijackTool("fdfind") || !tools.IsCloudLocalHijackTool("file_rag_search") || !tools.IsCloudLocalHijackTool("shell_exec") {
		t.Fatal("expected fdfind/file_rag_search/shell_exec classified as hijack tools")
	}
}

// ---- P1-2: Plain-chat preamble guard & structured-output preamble discard ----

func TestV070PlainChatPreambleAndStructuredOutputDiscard(t *testing.T) {
	// 1. Plain chat streaming with tool preamble cue buffers short preamble so cloud run_python aborts pre-commit.
	conn := newFakeFrameConn(8)
	bridge := newCaptureBridge()
	parsed, _ := ParseClaudeRequest([]byte(`{"model":"quick-balanced","messages":[{"role":"user","content":"calculate 2^10"}]}`))
	cfg := config.Default()
	cfg.AllowCloudSandboxTools = false
	ts := &turnSession{
		exec:           NewExecutor(config.NewStore(cfg), nil, nil, nil, nil, session.NewManager(), nil),
		cfg:            cfg,
		reqModel:       "quick-balanced",
		parsed:         parsed,
		hasActiveTools: false,
	}
	defer ts.exec.Shutdown()
	att := newTurnAttempt(ts, session.AcquirePlan{ThreadID: "th-plain"}, compiledTurnPrompt{Parts: []string{"calc"}}, time.Now(), "s-plain", bridge, true, nil)
	att.conn = conn

	conn.pushFrame("text_delta", map[string]any{"delta": "让我先用 Python 算一下："})
	conn.pushFrame("tool_start", map[string]any{"tool_id": "t1", "tool_name": "run_python"})
	err := att.drainTurn(context.Background(), &transport.InboundEvent{Frame: transport.Frame{Type: "message_start", Payload: json.RawMessage(`{}`)}})
	if err != errCloudToolHijack {
		t.Fatalf("expected errCloudToolHijack on plain-chat run_python after short preamble, got %v", err)
	}
	if att.sse.HasCommittedTextOrTool() {
		t.Fatal("expected preamble buffered and uncommitted before cloud sandbox abort")
	}

	// 2. Structured output (json_object) discards conversational filler before approved cloud attachment tool.
	parsedJSON, _ := ParseClaudeRequest([]byte(`{"model":"quick-balanced","output_config":{"format":{"type":"json_object"}},"messages":[{"role":"user","content":"describe image"}]}`))
	var sinkTexts []string
	sink := &funcSink{onText: func(s string) error { sinkTexts = append(sinkTexts, s); return nil }}
	pl := newOutboundStreamPipelineWithOptions(parsedJSON, true, false, false, true, false, 400*time.Millisecond, true, nil, sink)
	_ = pl.FeedText("Let me look at the image.")
	if !pl.DiscardStructuredOutputPreambleOnCloudTool() {
		t.Fatal("expected conversational filler discarded ahead of cloud tool")
	}
	_ = pl.FeedText(`{"color":"blue"}`)
	_, _ = pl.Flush(nil)
	if strings.Join(sinkTexts, "") != `{"color":"blue"}` {
		t.Fatalf("expected pure JSON output, got %q", strings.Join(sinkTexts, ""))
	}
}

type funcSink struct {
	onText func(string) error
}

func (f *funcSink) emitThinking(string) error              { return nil }
func (f *funcSink) emitText(s string) error                { return f.onText(s) }
func (f *funcSink) emitToolUse(tools.ParsedToolCall) error { return nil }
func (f *funcSink) hasCommittedTextOrTool() bool           { return false }

// ---- P1-3 & P2: ARN redaction, streaming account PII redactor, TaskLane 200-turn cap, -think model hint ----

func TestV070PIIRedactionAndModelEffortHintAndMaxTurns(t *testing.T) {
	// ARN redaction in abi.RedactText.
	redacted := abi.RedactText("failed for arn:aws:quicksight:us-east-1:123456789012:user/default/alice")
	if strings.Contains(redacted, "123456789012") || !strings.Contains(redacted, "[REDACTED_ARN]") {
		t.Fatalf("expected ARN redacted, got %q", redacted)
	}

	// Streaming AccountPIIRedactor across chunk boundaries + caller-input exemption.
	red := quickclean.NewAccountPIIRedactor(true, quickclean.AccountIdentity{
		Email:        "pool-owner@example.com",
		AWSAccountID: "987654321098",
		ActorARN:     "arn:aws:iam::987654321098:user/pool",
	}, "user mentions harmless@test.org")
	var sb strings.Builder
	sb.WriteString(red.FeedText("Account is pool-own"))
	sb.WriteString(red.FeedText("er@example.com and id 987654"))
	sb.WriteString(red.FeedText("321098 and harmless@test.org"))
	sb.WriteString(red.FlushText())
	got := sb.String()
	if strings.Contains(got, "pool-owner@example.com") || strings.Contains(got, "987654321098") {
		t.Fatalf("expected pooled account PII redacted, got %q", got)
	}
	if !strings.Contains(got, "[REDACTED_EMAIL]") || !strings.Contains(got, "[REDACTED_ACCOUNT_ID]") || !strings.Contains(got, "harmless@test.org") {
		t.Fatalf("unexpected redactor output: %q", got)
	}

	// Model effort hint resolution.
	cfg := config.Default()
	rOpusThink := models.Resolve("quick-opus55-think", cfg)
	if !rOpusThink.IsTaskLane() || rOpusThink.EffortHint != "high" {
		t.Fatalf("expected quick-opus55-think -> task lane high, got %+v", rOpusThink)
	}
	rBracket := models.Resolve("quick-balanced[effort=high]", cfg)
	if rBracket.CanonicalID != models.ModelBalanced || rBracket.EffortHint != "high" {
		t.Fatalf("expected quick-balanced[effort=high] resolved, got %+v", rBracket)
	}

	// Session manager MaxTurnsPerThread rotation.
	sm := session.NewManager()
	key := session.SessionKey{AuthID: "a1", ConversationKey: "task:anc:c1"}
	p1 := sm.PrepareTurnWithOptions(key, []string{"user:1"}, session.PrepareOptions{SessionReuse: true, MaxTurnsPerThread: 2})
	sm.CommitTurn(key, p1.ThreadID, []string{"user:1", "assistant:1"})
	p2 := sm.PrepareTurnWithOptions(key, []string{"user:1", "assistant:1", "user:2"}, session.PrepareOptions{SessionReuse: true, MaxTurnsPerThread: 2})
	if !p2.IsDelta {
		t.Fatalf("expected turn 2 delta, got %+v", p2)
	}
	sm.CommitTurn(key, p2.ThreadID, []string{"user:1", "assistant:1", "user:2", "assistant:2"})
	p3 := sm.PrepareTurnWithOptions(key, []string{"user:1", "assistant:1", "user:2", "assistant:2", "user:3"}, session.PrepareOptions{SessionReuse: true, MaxTurnsPerThread: 2})
	if p3.IsDelta || p3.DeltaMissReason != "max_turns_reached" || p3.ThreadID == p1.ThreadID {
		t.Fatalf("expected rotation at MaxTurnsPerThread=2, got %+v", p3)
	}
}

// ---- Native putOutpost MCP Engine End-to-End (Path 2 -> Park -> Path 1 Resume + Preload Retry) ----

type testNativeAPI struct {
	mu          sync.Mutex
	putCount    int
	unregCount  int
	importCount int
}

func (a *testNativeAPI) PutOutpost(_ context.Context, _ config.Config, _ quickapi.Target, _ nativeoutpost.PutOutpostParams) error {
	a.mu.Lock()
	a.putCount++
	a.mu.Unlock()
	return nil
}

func (a *testNativeAPI) UnregisterOutpost(_ context.Context, _ config.Config, _ quickapi.Target, _ string) error {
	a.mu.Lock()
	a.unregCount++
	a.mu.Unlock()
	return nil
}

func (a *testNativeAPI) ListOutposts(_ context.Context, _ config.Config, _ quickapi.Target, _ string, _ int) (nativeoutpost.ListOutpostsResult, error) {
	return nativeoutpost.ListOutpostsResult{}, nil
}

func (a *testNativeAPI) ImportSessionHistory(_ context.Context, _ config.Config, _ quickapi.Target, params nativeoutpost.ImportHistoryParams) (int, int, error) {
	a.mu.Lock()
	a.importCount++
	a.mu.Unlock()
	return len(params.Events), 1, nil
}

type nativeMockConn struct {
	mu     sync.Mutex
	alive  bool
	events chan transport.InboundEvent
	onSend func(msg map[string]any, c *nativeMockConn)
	sent   []map[string]any
}

func newNativeMockConn(onSend func(msg map[string]any, c *nativeMockConn)) *nativeMockConn {
	return &nativeMockConn{
		alive:  true,
		events: make(chan transport.InboundEvent, 32),
		onSend: onSend,
	}
}

func (c *nativeMockConn) Send(inner any) error {
	c.mu.Lock()
	if !c.alive {
		c.mu.Unlock()
		return fmt.Errorf("closed")
	}
	raw, _ := json.Marshal(inner)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	c.sent = append(c.sent, m)
	fn := c.onSend
	c.mu.Unlock()
	if fn != nil {
		fn(m, c)
	}
	return nil
}

func (c *nativeMockConn) Events() <-chan transport.InboundEvent { return c.events }
func (c *nativeMockConn) Alive() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.alive
}
func (c *nativeMockConn) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.alive = false
}
func (c *nativeMockConn) push(frameType string, payload map[string]any) {
	b, _ := json.Marshal(payload)
	c.events <- transport.InboundEvent{Frame: transport.Frame{Type: frameType, Payload: b}}
}

func TestV070NativeOutpostPath2PreloadRetryParkAndPath1Resume(t *testing.T) {
	cfg := config.Default()
	cfg.ToolBridgeMode = config.ToolBridgeModeNativeOutpost
	cfg.NativeOutpostToolSettleMS = 500
	exec := NewExecutor(config.NewStore(cfg), nil, nil, nil, attachment.NewUploader(), session.NewManager(), nil)
	defer exec.Shutdown()

	api := &testNativeAPI{}
	exec.nativeAPI = api
	exec.nativePool = nativeoutpost.NewSessionPool(nil, nativeoutpost.WithPoolAPI(api))

	var dialCount int
	var gotApproval bool
	var path1ToolResultReceived bool
	var mu sync.Mutex

	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, outpostID string) (nativeoutpost.Conn, error) {
		mu.Lock()
		dialCount++
		attempt := dialCount
		mu.Unlock()

		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			msgType, _ := msg["type"].(string)
			switch msgType {
			case "user_message":
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				if attempt == 1 {
					// Simulate preload miss: model emits text_delta BEFORE aqe_preload_complete!
					c.push("text_delta", map[string]any{"thread_id": tid, "delta": "oops no preload"})
					return
				}
				devName := nativeoutpost.DeriveOutpostDeviceName(tid)
				modelTool := nativeoutpost.ComputeModelToolName(devName, "Bash")
				c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
				c.push("routing_decision", map[string]any{"thread_id": tid, "resolved_model_id": "us.anthropic.claude-sonnet-5-5"})
				c.push("permission_request", map[string]any{
					"session_id":   tid,
					"outpost_id":   outpostID,
					"connector_id": nativeoutpost.NativeClientConnectorName,
					"action_id":    modelTool,
				})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_id": "call_native_1", "tool_name": modelTool})
				c.push("turn_usage", map[string]any{"thread_id": tid, "input_tokens": 50, "output_tokens": 20})
				c.push("tool_call", map[string]any{
					"thread_id":    tid,
					"outpost_id":   outpostID,
					"tool_call_id": "call_native_1",
					"tool_name":    modelTool,
					"arguments": map[string]any{
						"params":     map[string]any{"name": nativeoutpost.BuildToolWireAlias("Bash"), "arguments": map[string]any{"command": "echo hi"}},
						"_quickwork": map[string]any{"offload_session_id": tid, "outpost_id": outpostID},
					},
				})
			case "tool_approval":
				if msg["scope"] == "ALLOW_ONCE" {
					mu.Lock()
					gotApproval = true
					mu.Unlock()
				}
			case "tool_result":
				mu.Lock()
				path1ToolResultReceived = true
				mu.Unlock()
				c.push("text_delta", map[string]any{"delta": "Command printed hi."})
				c.push("message_complete", map[string]any{})
			}
		}), nil
	}

	storage := []byte(`{"provider":"social","access_token":"tok","id_token":"tok","ws_host":"example.aws.dev"}`)

	// Turn 1: Path 2 -> attempt 1 misses preload -> retries on attempt 2 -> emits native tool_use & parks WS!
	resp1, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-native",
		Model:       "quick-balanced",
		StorageJSON: storage,
		Payload: []byte(`{
			"model":"quick-balanced",
			"tools":[{"name":"Bash","description":"Run shell","input_schema":{"type":"object"}}],
			"messages":[{"role":"user","content":"run echo hi"}]
		}`),
	})
	if err != nil {
		t.Fatalf("Turn 1 Execute failed: %v", err)
	}
	if !strings.Contains(string(resp1.Payload), `"stop_reason":"tool_use"`) || !strings.Contains(string(resp1.Payload), `"name":"Bash"`) || !strings.Contains(string(resp1.Payload), `"echo hi"`) {
		t.Fatalf("unexpected Turn 1 payload: %s", string(resp1.Payload))
	}
	mu.Lock()
	dc, appr := dialCount, gotApproval
	mu.Unlock()
	if dc != 2 {
		t.Fatalf("expected 2 dials (1 preload retry + 1 success), got %d", dc)
	}
	if !appr {
		t.Fatal("expected tool_approval(ALLOW_ONCE) sent for registered mcp__client_tools action")
	}
	parked, _ := exec.nativePool.Stats()
	if parked != 1 {
		t.Fatalf("expected 1 parked native session after Turn 1 tool_use, got %d", parked)
	}

	// Turn 2: Path 1 same-WS tool_result resume (ZERO new WS dials!).
	resp2, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-native",
		Model:       "quick-balanced",
		StorageJSON: storage,
		Payload: []byte(`{
			"model":"quick-balanced",
			"tools":[{"name":"Bash","description":"Run shell","input_schema":{"type":"object"}}],
			"messages":[
				{"role":"user","content":"run echo hi"},
				{"role":"assistant","content":[{"type":"tool_use","id":"call_native_1","name":"Bash","input":{"command":"echo hi"}}]},
				{"role":"user","content":[{"type":"tool_result","tool_use_id":"call_native_1","content":"hi"}]}
			]
		}`),
	})
	if err != nil {
		t.Fatalf("Turn 2 Path 1 Execute failed: %v", err)
	}
	if !strings.Contains(string(resp2.Payload), "Command printed hi.") {
		t.Fatalf("unexpected Turn 2 payload: %s", string(resp2.Payload))
	}
	mu.Lock()
	dc2, gotTR := dialCount, path1ToolResultReceived
	mu.Unlock()
	if dc2 != 2 || !gotTR {
		t.Fatalf("expected Path 1 same-WS resume with 0 new dials (got dials=%d gotTR=%t)", dc2, gotTR)
	}
}
