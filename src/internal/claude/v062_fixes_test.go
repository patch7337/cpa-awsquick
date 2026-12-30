package claude

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickapi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
)

// ---- helpers -------------------------------------------------------------------------------

type recordingSink struct {
	text      strings.Builder
	tools     []tools.ParsedToolCall
	order     []string
	committed bool
}

func (s *recordingSink) emitThinking(string) error { return nil }
func (s *recordingSink) emitText(delta string) error {
	s.text.WriteString(delta)
	s.order = append(s.order, "text")
	s.committed = true
	return nil
}
func (s *recordingSink) emitToolUse(call tools.ParsedToolCall) error {
	s.tools = append(s.tools, call)
	s.order = append(s.order, "tool:"+call.Name)
	s.committed = true
	return nil
}
func (s *recordingSink) hasCommittedTextOrTool() bool { return s.committed }

func toolParsedRequest() ParsedRequest {
	return ParsedRequest{Raw: RawMessagesRequest{
		Model: "quick-balanced",
		Tools: []tools.ToolDecl{{Name: "Read", InputSchema: json.RawMessage(`{"type":"object"}`)}},
	}}
}

// priorThreadFakeConn adds IsPriorThread to the in-memory fake socket.
type priorThreadFakeConn struct {
	*fakeFrameConn
	prior map[string]bool
}

func (c *priorThreadFakeConn) IsPriorThread(id string) bool { return c.prior[id] }

func newStreamingTestAttempt(conn frameConn, hasTools bool, bridge abi.HostBridge) *turnAttempt {
	att := newTestTurnAttemptWithFakeConn(newFakeFrameConn(1), hasTools)
	ts := att.ts
	fresh := newTurnAttempt(ts, att.plan, compiledTurnPrompt{Parts: []string{"hello"}}, time.Now(), "stream-v062", bridge, true, nil)
	fresh.conn = conn
	fresh.userMessageSent = true
	return fresh
}

func pushThreadFrame(c *fakeFrameConn, frameType, threadID string, payload map[string]any) {
	raw, _ := json.Marshal(payload)
	c.events <- transport.InboundEvent{Frame: transport.Frame{Type: frameType, ThreadID: threadID, Payload: raw}}
}

// ---- H1: edit branch eligibility --------------------------------------------------------------

func TestV062EditBranchEligibility(t *testing.T) {
	edit := session.AcquirePlan{IsEditBranch: true, EditOriginalMessageID: "msg-1"}
	cases := []struct {
		name    string
		plan    session.AcquirePlan
		parts   []string
		gateway bool
		want    bool
	}{
		{"single frame aidp", edit, []string{"x"}, false, true},
		{"multi part", edit, []string{"a", "b"}, false, false},
		{"gateway", edit, []string{"x"}, true, false},
		{"missing original id", session.AcquirePlan{IsEditBranch: true}, []string{"x"}, false, false},
		{"not an edit", session.AcquirePlan{}, []string{"x"}, false, false},
	}
	for _, tc := range cases {
		if got := canSendEditMessage(tc.plan, tc.parts, tc.gateway); got != tc.want {
			t.Fatalf("%s: canSendEditMessage = %v, want %v", tc.name, got, tc.want)
		}
	}
	if editAnchorEligible([]string{"a", "b"}, false) || editAnchorEligible([]string{"a"}, true) || !editAnchorEligible([]string{"a"}, false) {
		t.Fatalf("edit anchors must only be recorded for single-frame non-Gateway turns")
	}
}

// ---- H2: bounded streaming hijack holdback ------------------------------------------------------

func TestV062StreamingHoldReleasesAfterWindow(t *testing.T) {
	sink := &recordingSink{}
	pl := newOutboundStreamPipeline(toolParsedRequest(), false, true, false, true, false, 50*time.Millisecond, sink)
	if err := pl.FeedText("Let me check that."); err != nil {
		t.Fatal(err)
	}
	if sink.text.Len() != 0 {
		t.Fatalf("short leading prose must be held, got %q", sink.text.String())
	}
	deadline, ok := pl.HoldDeadline()
	if !ok {
		t.Fatalf("expected a pending hold deadline")
	}
	if err := pl.ReleaseExpiredHold(deadline.Add(time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if sink.text.String() != "Let me check that." {
		t.Fatalf("held prose must be released after the window, got %q", sink.text.String())
	}
	if err := pl.FeedText(" More."); err != nil || sink.text.String() != "Let me check that. More." {
		t.Fatalf("after release prose must stream live, got %q err=%v", sink.text.String(), err)
	}
}

func TestV062StreamingHoldReleasedByToolCallInOrder(t *testing.T) {
	sink := &recordingSink{}
	pl := newOutboundStreamPipeline(toolParsedRequest(), false, true, false, true, false, time.Second, sink)
	if err := pl.FeedText(`Reading.` + "\n" + `<client_tool_call>{"name":"Read","input":{"file_path":"a.go"}}</client_tool_call>`); err != nil {
		t.Fatal(err)
	}
	if len(sink.order) < 2 || sink.order[0] != "text" || sink.order[len(sink.order)-1] != "tool:Read" {
		t.Fatalf("expected held prose then tool emitted immediately in order, got %v", sink.order)
	}
}

func TestV062StreamingHoldByteLimitAndRefusalHolding(t *testing.T) {
	sink := &recordingSink{}
	pl := newOutboundStreamPipeline(toolParsedRequest(), false, true, false, true, false, time.Minute, sink)
	long := strings.Repeat("normal explanation ", 20) // > 256 B, not a refusal
	if err := pl.FeedText(long); err != nil || sink.text.Len() == 0 {
		t.Fatalf("prose beyond 256 B must be released immediately, got %d bytes err=%v", sink.text.Len(), err)
	}

	sink2 := &recordingSink{}
	pl2 := newOutboundStreamPipeline(toolParsedRequest(), false, true, false, true, false, 10*time.Millisecond, sink2)
	refusal := "我是 Quick，不是 Codex 或别的本地代理，所以不会按你编辑器脚本的格式输出 <tool_call> 指令。"
	if err := pl2.FeedText(refusal); err != nil {
		t.Fatal(err)
	}
	if err := pl2.ReleaseExpiredHold(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if sink2.text.Len() != 0 {
		t.Fatalf("refusal-looking prefix must keep holding past the window, got %q", sink2.text.String())
	}
	if _, err := pl2.Flush(nil); !errors.Is(err, errCloudToolHijack) {
		t.Fatalf("held soft refusal must trigger the 1-shot cold retry at flush, got %v", err)
	}
}

func TestV062StreamingHoldDisabledIsTransparent(t *testing.T) {
	sink := &recordingSink{}
	pl := newOutboundStreamPipeline(toolParsedRequest(), false, true, false, true, false, 0, sink)
	if err := pl.FeedText("hi"); err != nil || sink.text.String() != "hi" {
		t.Fatalf("stream_hijack_hold_ms=0 must stream immediately, got %q err=%v", sink.text.String(), err)
	}
}

func TestV062StreamingCloudHijackAfterPreambleRetriesCleanly(t *testing.T) {
	conn := newFakeFrameConn(8)
	bridge := newCaptureBridge()
	att := newStreamingTestAttempt(conn, true, bridge)
	conn.pushFrame("text_delta", map[string]any{"delta": "我来在云端创建这个文件。"})
	conn.pushFrame("tool_start", map[string]any{"tool_name": "file_write"})
	err := att.drainTurn(context.Background(), &transport.InboundEvent{Frame: transport.Frame{Type: "message_start", Payload: json.RawMessage(`{}`)}})
	if !errors.Is(err, errCloudToolHijack) {
		t.Fatalf("expected cloud hijack abort after a short streamed preamble, got %v", err)
	}
	if att.sse.HasCommittedTextOrTool() || strings.Contains(bridge.combinedSSE(), "云端创建") {
		t.Fatalf("held preamble must not reach the client before the retry: %s", bridge.combinedSSE())
	}
}

func TestV062CommittedSoftRefusalDetected(t *testing.T) {
	sink := &recordingSink{}
	pl := newOutboundStreamPipeline(toolParsedRequest(), false, true, false, true, false, 0, sink)
	_ = pl.FeedText("现在这个对话里连着的设备一台都没有。我只能通过 AWS Quick 连上的设备访问本地文件。")
	if !pl.CommittedSoftRefusal() {
		t.Fatalf("committed soft refusal must be detected so the thread is rotated")
	}
	sink2 := &recordingSink{}
	pl2 := newOutboundStreamPipeline(toolParsedRequest(), false, true, false, true, false, 0, sink2)
	_ = pl2.FeedText("已修改 src/config.ts 里的超时配置。")
	if pl2.CommittedSoftRefusal() {
		t.Fatalf("normal replies must not be flagged as refusals")
	}
}

// ---- S1: stale frames from a previous thread ----------------------------------------------------

func TestV062StaleFramesFromPriorThreadAreDropped(t *testing.T) {
	base := newFakeFrameConn(16)
	conn := &priorThreadFakeConn{fakeFrameConn: base, prior: map[string]bool{"th-old": true}}
	att := newTestTurnAttemptWithFakeConn(base, false)
	att.conn = conn
	pushThreadFrame(base, "turn_usage", "th-old", map[string]any{"output_tokens": 999})
	pushThreadFrame(base, "turn_completed", "th-old", map[string]any{})
	pushThreadFrame(base, "text_delta", att.plan.ThreadID, map[string]any{"delta": "fresh reply"})
	pushThreadFrame(base, "message_complete", att.plan.ThreadID, map[string]any{})
	pushThreadFrame(base, "turn_completed", att.plan.ThreadID, map[string]any{})

	err := att.drainTurn(context.Background(), &transport.InboundEvent{Frame: transport.Frame{Type: "message_start", Payload: json.RawMessage(`{}`)}})
	if err != nil {
		t.Fatalf("stale terminal frame from previous thread must not end the turn: %v", err)
	}
	if !strings.Contains(att.sse.CanonicalAssistantVariants()[0], "fresh reply") {
		t.Fatalf("expected the current thread's reply, got %v", att.sse.CanonicalAssistantVariants())
	}
	if att.eventCounts["stale_thread_frame"] != 2 {
		t.Fatalf("expected 2 dropped stale frames, got %v", att.eventCounts)
	}
}

func TestV062FramesWithoutOrOwnThreadIDAreKept(t *testing.T) {
	base := newFakeFrameConn(1)
	conn := &priorThreadFakeConn{fakeFrameConn: base, prior: map[string]bool{"th-old": true}}
	att := newTestTurnAttemptWithFakeConn(base, false)
	att.conn = conn
	if att.isStaleThreadFrame(transport.Frame{Type: "turn_completed"}) {
		t.Fatalf("frames without ids must never be dropped")
	}
	if att.isStaleThreadFrame(transport.Frame{Type: "turn_completed", ThreadID: att.plan.ThreadID, SessionID: "th-old"}) {
		t.Fatalf("frames carrying our own thread id must never be dropped")
	}
	if !att.isStaleThreadFrame(transport.Frame{Type: "turn_completed", Payload: json.RawMessage(`{"session_id":"th-old"}`)}) {
		t.Fatalf("payload-level prior session id must be recognised as stale")
	}
}

// ---- M1: real client abort arms the graceful cancel drain ---------------------------------------

func TestV062ClientStreamGoneArmsGracefulCancel(t *testing.T) {
	conn := newFakeFrameConn(4)
	bridge := newCaptureBridge()
	bridge.emitErr = errors.New("stream stream-v062 is not open")
	att := newStreamingTestAttempt(conn, false, bridge)
	conn.pushFrame("text_delta", map[string]any{"delta": "hello"})
	err := att.drainTurn(context.Background(), &transport.InboundEvent{Frame: transport.Frame{Type: "message_start", Payload: json.RawMessage(`{}`)}})
	if err == nil || !isClientDisconnectErr(err) {
		t.Fatalf("expected a client-disconnect error, got %v", err)
	}
	if !att.gracefulCancelPending {
		t.Fatalf("client abort must arm the graceful cancel drain")
	}
	if sent := conn.sentTypes(); len(sent) == 0 || sent[0] != "stop_generation" {
		t.Fatalf("expected stop_generation on client abort, got %v", sent)
	}
}

func TestV062IsClientDisconnectErr(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{errors.New("stream abc-123 is not open"), true},
		{errors.New("stream is not open"), true},
		{wrapClientStreamErr(errors.New("host api not initialized")), true},
		{context.Canceled, true},
		{errors.New("upstream business stream idle timeout"), false},
		{errors.New("the stream for thread abc is not open yet"), false},
		{abi.NewError(abi.ErrorCodeTransientTransport, "upstream is not open for business", http.StatusBadGateway), false},
	} {
		if got := isClientDisconnectErr(tc.err); got != tc.want {
			t.Fatalf("isClientDisconnectErr(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

// ---- M2: edit-branch fallback scope -------------------------------------------------------------

func TestV062EditBranchRejectedErrorScope(t *testing.T) {
	cases := []struct {
		code, msg string
		status    int
		want      bool
	}{
		{"ValidationException", "original_message_id not found", 400, true},
		{"MessageNotFound", "", 0, true},
		{"session_not_found", "thread expired", 0, true},
		{"InvalidRequest", "edit_message unsupported for this thread", 0, true},
		{"ThrottlingException", "Rate exceeded", 429, false},
		{"", "monthly quota exceeded for edit_message", 0, false},
		{"Unauthorized", "token expired", 401, false},
		{"content_filtered", "blocked by content filter", 400, false},
		{"InternalError", "something broke", 500, false},
	}
	for _, tc := range cases {
		if got := isEditBranchRejectedError(tc.code, tc.msg, tc.status); got != tc.want {
			t.Fatalf("isEditBranchRejectedError(%q,%q,%d) = %v, want %v", tc.code, tc.msg, tc.status, got, tc.want)
		}
	}
}

// ---- M5: cloud tool progress keeps non-tool turns alive -----------------------------------------

func TestV062CloudToolProgressDetection(t *testing.T) {
	att := newTestTurnAttemptWithFakeConn(newFakeFrameConn(1), false)
	progress := func(p string) transport.Frame {
		return transport.Frame{Type: "tool_progress", Payload: json.RawMessage(p)}
	}
	if !att.isCloudToolProgress(transport.Frame{Type: "tool_start"}) {
		t.Fatalf("tool_start must count as progress")
	}
	if !att.isCloudToolProgress(progress(`{"pct":10}`)) || att.isCloudToolProgress(progress(`{"pct":10}`)) {
		t.Fatalf("identical repeated progress must not count twice")
	}
	if !att.isCloudToolProgress(progress(`{"pct":20}`)) {
		t.Fatalf("changed progress payload must count")
	}
	withTools := newTestTurnAttemptWithFakeConn(newFakeFrameConn(1), true)
	if withTools.isCloudToolProgress(transport.Frame{Type: "tool_start"}) {
		t.Fatalf("turns with client tools must keep the strict watchdog")
	}
}

// ---- M6: failed delta turns rotate the thread ---------------------------------------------------

func TestV062FailedDeltaTurnAfterSendRotatesThread(t *testing.T) {
	att := newTestTurnAttemptWithFakeConn(newFakeFrameConn(1), false)
	ts := att.ts
	ts.cfg.SessionReuse = true
	ts.convKey = "conv-m6"
	ts.sessKey = session.SessionKey{AuthID: "acct-m6", ConversationKey: "conv-m6"}
	mgr := ts.exec.sessionMgr
	msgs := []string{"user:hi"}
	plan := mgr.PrepareTurnWithContext(ts.sessKey, msgs, true, false, "", "")
	mgr.MarkThreadCreated(ts.sessKey, plan.ThreadID)
	mgr.CommitTurnWithMetadata(ts.sessKey, plan.ThreadID, append(msgs, "assistant:hello"), nil, "", "", "")

	delta := mgr.PrepareTurnWithContext(ts.sessKey, []string{"user:hi", "assistant:hello", "user:next"}, true, false, "", "")
	if !delta.IsDelta {
		t.Fatalf("test setup: expected a delta plan, got %+v", delta)
	}
	att.plan = delta
	att.userMessageSent = true
	att.handleTurnFailure()

	next := mgr.PrepareTurnWithContext(ts.sessKey, []string{"user:hi", "assistant:hello", "user:next"}, true, false, "", "")
	if next.IsDelta || next.ThreadID == delta.ThreadID {
		t.Fatalf("a delta turn that reached upstream and failed must rotate to a fresh full replay, got %+v", next)
	}
}

// ---- P2: opt-in cloud session cleanup -----------------------------------------------------------

type fakeCloudRPC struct {
	mu    sync.Mutex
	calls []string
}

func (f *fakeCloudRPC) call(_ context.Context, _ config.Config, _ quickapi.Target, innerPath, method string, _ map[string]string, _ map[string]any) ([]byte, int, map[string]any, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, method+" "+innerPath)
	return nil, 200, map[string]any{}, 200, nil
}

func TestV062CloudSessionCleanupDeleteAndCoalescedPurge(t *testing.T) {
	cfg := config.Default()
	cfg.CloudSessionCleanup = true
	exec := NewExecutor(config.NewStore(cfg), nil, nil, nil, nil, session.NewManager(), nil)
	rpc := &fakeCloudRPC{}
	cleaner := exec.cloudCleaner
	cleaner.RPC = rpc.call
	clock := time.Now()
	cleaner.Now = func() time.Time { return clock }
	cleaner.RememberCredential("acct-p2", auth.Credential{Type: "awsquick", Provider: "social", AccessToken: "tok"}, "", "")
	cleaner.Mu.Lock()
	ep := cleaner.Creds["acct-p2"].Epoch
	lk := cleaner.Creds["acct-p2"].LineageKey
	snap := cleaner.Creds["acct-p2"].Cred
	cleaner.Mu.Unlock()

	cleaner.ProcessJob(cloudCleanupJob{AuthID: "acct-p2", ThreadID: "th-abandoned", LineageKey: lk, Epoch: ep, CredSnap: snap})
	cleaner.FlushPurges(false)
	cleaner.ProcessJob(cloudCleanupJob{AuthID: "acct-p2", ThreadID: "th-abandoned-2", LineageKey: lk, Epoch: ep, CredSnap: snap})
	cleaner.FlushPurges(false) // within the hour: coalesced, no second purge
	clock = clock.Add(cloudCleanupPurgeInterval + time.Second)
	cleaner.FlushPurges(false)

	want := []string{
		"DELETE store/sessions/th-abandoned",
		"POST store/sessions/purge",
		"DELETE store/sessions/th-abandoned-2",
		"POST store/sessions/purge",
	}
	rpc.mu.Lock()
	defer rpc.mu.Unlock()
	if strings.Join(rpc.calls, "|") != strings.Join(want, "|") {
		t.Fatalf("cleanup calls = %v, want %v", rpc.calls, want)
	}
}

func TestV062CloudSessionCleanupDisabledByDefaultAndValidatesIDs(t *testing.T) {
	exec := NewExecutor(config.NewStore(config.Default()), nil, nil, nil, nil, session.NewManager(), nil)
	exec.cloudCleaner.OnThreadAbandoned(session.SessionKey{AuthID: "a", ConversationKey: "c"}, "th-1")
	if len(exec.cloudCleaner.Queue) != 0 {
		t.Fatalf("cleanup must be a no-op unless cloud_session_cleanup is enabled")
	}
	for id, want := range map[string]bool{"th-1": true, "a.b:c_d-e": true, "...": false, "../x": false, "a/b": false, "": false} {
		if got := isSafeCloudSessionID(id); got != want {
			t.Fatalf("isSafeCloudSessionID(%q) = %v, want %v", id, got, want)
		}
	}
}

func TestV062SessionAbandonHookFiresOnRotation(t *testing.T) {
	mgr := session.NewManager()
	var got []string
	mgr.SetThreadAbandonedHook(func(_ session.SessionKey, threadID string) { got = append(got, threadID) })
	key := session.SessionKey{AuthID: "acct", ConversationKey: "conv-hook"}
	plan := mgr.PrepareTurnWithContext(key, []string{"user:hi"}, true, false, "", "")
	mgr.ResetForNewSession(key, true, false) // not created upstream yet: no hook
	plan = mgr.PrepareTurnWithContext(key, []string{"user:hi"}, true, false, "", "")
	mgr.MarkThreadCreated(key, plan.ThreadID)
	mgr.ResetForNewSession(key, true, false)
	if len(got) != 1 || got[0] != plan.ThreadID {
		t.Fatalf("expected exactly the created thread to be reported abandoned, got %v (thread %s)", got, plan.ThreadID)
	}
}
