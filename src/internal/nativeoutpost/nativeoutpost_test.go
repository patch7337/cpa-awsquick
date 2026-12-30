package nativeoutpost

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickapi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
)

type stubAPI struct {
	mu              sync.Mutex
	putCalls        []PutOutpostParams
	unregisteredIDs []string
	listPages       map[string]ListOutpostsResult
	importedParams  []ImportHistoryParams
	putErr          error
	importErr       error
}

func (s *stubAPI) PutOutpost(_ context.Context, _ config.Config, _ quickapi.Target, params PutOutpostParams) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.putCalls = append(s.putCalls, params)
	return s.putErr
}

func (s *stubAPI) UnregisterOutpost(_ context.Context, _ config.Config, _ quickapi.Target, outpostID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.unregisteredIDs = append(s.unregisteredIDs, outpostID)
	return nil
}

func (s *stubAPI) ListOutposts(_ context.Context, _ config.Config, _ quickapi.Target, nextToken string, _ int) (ListOutpostsResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listPages == nil {
		return ListOutpostsResult{}, nil
	}
	return s.listPages[nextToken], nil
}

func (s *stubAPI) ImportSessionHistory(_ context.Context, _ config.Config, _ quickapi.Target, params ImportHistoryParams) (int, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.importedParams = append(s.importedParams, params)
	if s.importErr != nil {
		return 0, 0, s.importErr
	}
	return len(params.Events), 1, nil
}

type fakeConn struct {
	mu     sync.Mutex
	alive  bool
	sent   []map[string]any
	events chan transport.InboundEvent
}

func newFakeConn() *fakeConn {
	return &fakeConn{alive: true, events: make(chan transport.InboundEvent, 16)}
}

func (c *fakeConn) Send(inner any) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.alive {
		return fmt.Errorf("closed")
	}
	if m, ok := inner.(map[string]any); ok {
		c.sent = append(c.sent, m)
	}
	return nil
}

func (c *fakeConn) Events() <-chan transport.InboundEvent { return c.events }
func (c *fakeConn) Alive() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.alive
}
func (c *fakeConn) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.alive = false
}

func (c *fakeConn) sentTypes() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, 0, len(c.sent))
	for _, m := range c.sent {
		if t, ok := m["type"].(string); ok {
			out = append(out, t)
		}
	}
	return out
}

func TestToolRegistryNamingIsolationAndDecode(t *testing.T) {
	longName := "mcp__very_long_enterprise_server_namespace__execute_complex_database_migration_operation_v2"
	devName := DeriveOutpostDeviceName("thread-abc-123")
	decls := []tools.ToolDecl{
		{Name: "Bash", Description: "Run shell commands", InputSchema: json.RawMessage(`{"type":"object","properties":{"command":{"type":"string"}}}`)},
		{Name: "Read", Description: strings.Repeat("A", MaxOutpostToolDescBytes+500), InputSchema: json.RawMessage(`{"type":"object"}`)},
		{Name: longName, Description: "Long MCP tool"},
	}

	reg := NewToolRegistry(decls, devName, "", MaxNativeOutpostTools)
	if reg.Size() != 3 {
		t.Fatalf("expected 3 tools, got %d", reg.Size())
	}
	for _, orig := range []string{"Bash", "Read", longName} {
		mn := reg.GetModelToolName(orig)
		if mn == "" || len(mn) > 64 {
			t.Fatalf("model tool name for %s invalid len=%d: %q", orig, len(mn), mn)
		}
		if !reg.IsRegisteredModelToolName(mn) {
			t.Fatalf("expected %q to be registered", mn)
		}
	}

	// Foreign device tool must fail closed.
	foreignName := "device_deadbeef12345678_" + BuildToolWireAlias("Bash")
	if reg.IsRegisteredModelToolName(foreignName) {
		t.Fatalf("foreign device tool must be rejected: %q", foreignName)
	}
	if _, ok := reg.DecodeToolCall(foreignName, map[string]any{"command": "id"}, "call_1"); ok {
		t.Fatalf("DecodeToolCall must fail closed on foreign device prefix")
	}

	// Unwrap nested params + _quickwork + MCP action envelope.
	decoded, ok := reg.DecodeToolCall(
		reg.GetModelToolName("Bash"),
		map[string]any{
			"params": map[string]any{
				"name":      reg.GetAlias("Bash"),
				"arguments": map[string]any{"command": "ls -la", "_quickwork": map[string]any{"offload_session_id": "thread-abc-123"}},
			},
			"_quickwork": map[string]any{"outpost_id": "op-1"},
		},
		"call_bash_1",
	)
	if !ok || decoded.Name != "Bash" || decoded.ID != "call_bash_1" {
		t.Fatalf("unexpected decode result: ok=%t call=%+v", ok, decoded)
	}
	if strings.Contains(string(decoded.InputJSON), "_quickwork") || !strings.Contains(string(decoded.InputJSON), "ls -la") {
		t.Fatalf("expected _quickwork stripped and command preserved, got %s", string(decoded.InputJSON))
	}

	// Routing prompt includes overflow tail and forced choice instruction.
	routing := reg.BuildRoutingPrompt("op-1", &tools.ToolChoiceSpec{Type: "tool", Name: "Bash"})
	if !strings.Contains(routing, "# Additional tool documentation") || !strings.Contains(routing, "[Tool Choice = FORCED]") {
		t.Fatalf("routing prompt missing overflow notes or forced choice: %s", routing)
	}

	// Fingerprint stability.
	reg2 := NewToolRegistry(decls, devName, "", MaxNativeOutpostTools)
	if reg.Fingerprint() != reg2.Fingerprint() {
		t.Fatalf("expected deterministic fingerprint")
	}
}

func TestBuildQuickHistoryEventsInvariants(t *testing.T) {
	devName := DeriveOutpostDeviceName("tid-hist-1")
	turns := []HistoryTurn{
		{Role: "user", Blocks: []HistoryBlock{{Type: "text", Text: "check git status"}}},
		{Role: "assistant", Blocks: []HistoryBlock{
			{Type: "text", Text: "<thinking>internal thought</thinking>\nRunning bash now."},
			{Type: "tool_use", ID: "tu_1", Name: "Bash", Input: map[string]any{"command": "git status"}},
		}},
		{Role: "user", Blocks: []HistoryBlock{
			{Type: "tool_result", ToolUseID: "tu_1", Content: "clean", IsError: false},
			{Type: "text", Text: "Now summarize."},
		}},
	}
	events := BuildQuickHistoryEvents(turns, "tid-hist-1", devName)
	if len(events) != 8 {
		t.Fatalf("expected 8 history events, got %d", len(events))
	}
	if events[0]["type"] != "message_user" || events[1]["type"] != "message_assistant_start" ||
		events[2]["type"] != "tool_start" || events[3]["type"] != "tool_arguments" ||
		events[4]["type"] != "message_assistant_complete" || events[5]["type"] != "tool_result" ||
		events[6]["type"] != "tool_result_projection" || events[7]["type"] != "message_user" {
		t.Fatalf("unexpected event order: %+v", events)
	}
	completeData := events[4]["data"].(map[string]any)
	if completeData["full_content"] != "Running bash now." {
		t.Fatalf("expected leading <thinking> stripped, got %q", completeData["full_content"])
	}

	// Unanswered trailing tool_use must return nil cleanly.
	invalid := turns[:2]
	if BuildQuickHistoryEvents(invalid, "tid-hist-1", devName) != nil {
		t.Fatal("expected nil for unanswered trailing tool_use")
	}
	// Orphan tool_result on first user turn must return nil.
	orphan := []HistoryTurn{{Role: "user", Blocks: []HistoryBlock{{Type: "tool_result", ToolUseID: "tu_x", Content: "oops"}}}}
	if BuildQuickHistoryEvents(orphan, "tid-hist-1", devName) != nil {
		t.Fatal("expected nil for orphan tool_result")
	}
}

func TestPreloadWatcherAndToolStepTracker(t *testing.T) {
	w := NewPreloadSkillWatcher(true, "client_tools")
	if !w.IsPending() {
		t.Fatal("expected watcher pending")
	}
	if st := w.OnFrame("aqe_preload_complete", map[string]any{"skill": "client_tools", "success": true}); st != PreloadConfirmed {
		t.Fatalf("expected PreloadConfirmed, got %v", st)
	}

	w2 := NewPreloadSkillWatcher(true, "client_tools")
	if st := w2.OnFrame("text_delta", map[string]any{"delta": "hi"}); st != PreloadFailed {
		t.Fatalf("expected PreloadFailed on premature text_delta, got %v", st)
	}

	// Parallel tool step tracker with intermediate cloud sub-step reopen.
	tr := NewToolStepTracker()
	tr.MarkGenerationDone()
	tr.ReopenIfNoNativeCalls()
	if tr.IsGenerationDone() {
		t.Fatal("expected ReopenIfNoNativeCalls to reopen generation tracking")
	}
	tr.Announce("tc_1")
	tr.Announce("tc_2")
	tr.RecordDispatched(tools.ParsedToolCall{ID: "tc_1", Name: "Read"})
	tr.MarkGenerationDone()
	if tr.IsStepComplete() {
		t.Fatal("expected incomplete step with only 1 of 2 announced calls dispatched")
	}
	tr.RecordDispatched(tools.ParsedToolCall{ID: "tc_2", Name: "Bash"})
	if !tr.IsStepComplete() {
		t.Fatal("expected complete step once both calls dispatched")
	}
}

func TestFitToolResultFrameCeiling(t *testing.T) {
	big := strings.Repeat("你好世界", 400000) // ~4.8MB UTF-8
	frame := FitToolResultFrame("tc_big", big, false, nil, 65536)
	raw, err := json.Marshal(frame)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if len(raw) > 65536 {
		t.Fatalf("expected fitted frame <= 65536 bytes, got %d", len(raw))
	}
	if !strings.Contains(string(raw), "truncated to fit 1 MiB frame limit") {
		t.Fatalf("expected truncation suffix in fitted frame")
	}
}

func TestSessionPoolBorrowSubsetEvictAndRetire(t *testing.T) {
	api := &stubAPI{}
	pool := NewSessionPool(nil, WithPoolAPI(api), WithPoolMaxPerAccount(2), WithPoolIdleTTL(time.Minute))

	c1 := newFakeConn()
	s1 := &ParkedSession{
		Key:         "a1|conv1|op1",
		AuthID:      "a1",
		OutpostID:   "op1",
		ThreadID:    "th1",
		Conn:        c1,
		Target:      quickapi.Target{BearerToken: "tok"},
		IsIncognito: true,
	}
	pool.Park(s1, []string{"tc_1", "tc_2"}, nil, time.Minute)

	// Strict subset return must retire s1 immediately and return nil.
	if got := pool.BorrowForToolResults("a1", "conv1", []string{"tc_1"}); got != nil {
		t.Fatalf("expected nil on strict subset borrow, got %+v", got)
	}
	if c1.Alive() {
		t.Fatal("expected retired conn closed")
	}
	sent := c1.sentTypes()
	if len(sent) < 2 || sent[0] != "stop_generation" || sent[1] != "session_delete" {
		t.Fatalf("expected stop_generation + session_delete on retire, got %v", sent)
	}

	// Exact match borrow succeeds, and EnsureRunCapacity evicts oldest idle when at cap=2.
	c2 := newFakeConn()
	s2 := &ParkedSession{Key: "a1|c2|op2", AuthID: "a1", OutpostID: "op2", ThreadID: "th2", Conn: c2, Target: quickapi.Target{BearerToken: "tok"}}
	c3 := newFakeConn()
	s3 := &ParkedSession{Key: "a1|c3|op3", AuthID: "a1", OutpostID: "op3", ThreadID: "th3", Conn: c3, Target: quickapi.Target{BearerToken: "tok"}}
	pool.Park(s2, []string{"tc_a"}, nil, time.Minute)
	time.Sleep(5 * time.Millisecond)
	pool.Park(s3, []string{"tc_b"}, nil, time.Minute)

	if evicted := pool.EnsureRunCapacity("a1"); evicted != 1 {
		t.Fatalf("expected 1 evicted idle parked session to make room for new run, got %d", evicted)
	}
	if c2.Alive() {
		t.Fatal("expected oldest idle session s2 to be evicted")
	}
	if got := pool.BorrowForToolResults("a1", "c3", []string{"tc_b"}); got == nil || got.OutpostID != "op3" {
		t.Fatalf("expected exact borrow of op3, got %+v", got)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	pool.DisposeAll(ctx)

	api.mu.Lock()
	unregCount := len(api.unregisteredIDs)
	api.mu.Unlock()
	if unregCount < 2 {
		t.Fatalf("expected background unregisterOutpost calls, got %d", unregCount)
	}
}

func TestOutpostJanitorSafetyFence(t *testing.T) {
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	stale := now.Add(-2 * time.Hour)
	fresh := now.Add(-15 * time.Minute)

	api := &stubAPI{
		listPages: map[string]ListOutpostsResult{
			"": {
				Outposts: []OutpostRecord{
					{OutpostID: "op-gateway-stale", Name: "device 1234", Status: "OFFLINE", LastSeenAt: stale, Capabilities: []any{map[string]any{"name": NativeClientConnectorName}}},
					{OutpostID: "op-gateway-online", Name: "device 5678", Status: "ONLINE", LastSeenAt: stale, Capabilities: []any{map[string]any{"name": NativeClientConnectorName}}},
					{OutpostID: "op-gateway-fresh", Name: "device 9012", Status: "OFFLINE", LastSeenAt: fresh, Capabilities: []any{map[string]any{"name": NativeClientConnectorName}}},
					{OutpostID: "op-official", Name: "MacBook Pro", Status: "OFFLINE", LastSeenAt: stale, Capabilities: []any{map[string]any{"name": "local_files"}}},
					{OutpostID: "op-empty-stale", Name: "op-empty-stale", Status: "OFFLINE", LastSeenAt: stale, Capabilities: nil},
					{OutpostID: "op-other", Name: "Custom Device", Status: "OFFLINE", LastSeenAt: stale, Capabilities: nil},
				},
			},
		},
	}

	janitor := NewOutpostJanitor(
		nil,
		WithJanitorAPI(api),
		WithJanitorTiming(time.Hour, time.Hour, 0),
		WithJanitorNow(func() time.Time { return now }),
	)
	janitor.mu.Lock()
	janitor.accounts["a1"] = JanitorAccount{AuthID: "a1", Target: quickapi.Target{BearerToken: "tok"}}
	janitor.mu.Unlock()

	sum := janitor.SweepOnce(context.Background())
	if sum.ScannedAccounts != 1 || sum.RemovedCount != 2 || sum.FailedAccounts != 0 {
		t.Fatalf("unexpected janitor sweep summary: %+v", sum)
	}
	api.mu.Lock()
	removed := append([]string(nil), api.unregisteredIDs...)
	api.mu.Unlock()
	joined := strings.Join(removed, ",")
	if !strings.Contains(joined, "op-gateway-stale") || !strings.Contains(joined, "op-empty-stale") {
		t.Fatalf("expected only op-gateway-stale and op-empty-stale removed, got %v", removed)
	}
	for _, protected := range []string{"op-gateway-online", "op-gateway-fresh", "op-official", "op-other"} {
		if strings.Contains(joined, protected) {
			t.Fatalf("protected outpost %s was wrongly removed!", protected)
		}
	}
}
