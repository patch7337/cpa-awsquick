package claude

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/attachment"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/nativeoutpost"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
)

func TestV093NativePrematureUsageParksAndStopSeqFixes(t *testing.T) {
	cfg := config.Default()
	cfg.ToolBridgeMode = config.ToolBridgeModeNativeOutpost
	cfg.NativeOutpostToolSettleMS = 120
	cfg.FirstEventTimeoutSeconds = 2
	cfg.StreamIdleTimeoutSeconds = 2
	exec := NewExecutor(config.NewStore(cfg), nil, nil, nil, nil, session.NewManager(), nil)
	defer exec.Shutdown()

	api := &testNativeAPI{}
	exec.nativeAPI = api
	exec.nativePool = nativeoutpost.NewSessionPool(nil, nativeoutpost.WithPoolAPI(api))

	// [P0-1] Premature turn_usage followed by tool_start -> tool_call must emit tool_use AND park session.
	decls := []tools.ToolDecl{{Name: "Read", InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"}}}`)}}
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
				c.push("turn_usage", map[string]any{"thread_id": tid, "input_tokens": 10, "output_tokens": 5})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_id": "tc-1", "tool_name": wireTool, "outpost_id": opID})
				c.push("tool_call", map[string]any{
					"thread_id": tid, "outpost_id": opID, "tool_call_id": "tc-1",
					"tool_name": wireTool, "arguments": map[string]any{"file_path": "a.go"},
				})
			}
		}), nil
	}

	authJSON := json.RawMessage(`{"type":"awsquick","provider":"social","tenant_url":"https://tenant.example.aws.dev","access_token":"tok-placeholder","client_id":"c1"}`)
	resp, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:       "acct-v093-p01",
		AuthProvider: "awsquick",
		Model:        "claude-sonnet-4-6",
		StorageJSON:  authJSON,
		Payload:      []byte(`{"model":"claude-sonnet-4-6","max_tokens":128,"messages":[{"role":"user","content":"read a.go"}],"tools":[{"name":"Read","input_schema":{"type":"object","properties":{"file_path":{"type":"string"}}}}]}`),
	})
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	if !strings.Contains(string(resp.Payload), `"stop_reason":"tool_use"`) {
		t.Fatalf("expected tool_use stop_reason, got %s", resp.Payload)
	}
	if exec.nativePool.AccountConnCount("acct-v093-p01") == 0 {
		t.Fatal("expected native session to be parked after premature turn_usage + complete tool_call")
	}

	// [P1-1a] Zero-prefix stop_sequences hit must return 200 stop_sequence instead of 502 empty response.
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, _ string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
				c.push("text_delta", map[string]any{"thread_id": tid, "delta": "STOP"})
				c.push("turn_completed", map[string]any{"thread_id": tid})
			}
		}), nil
	}
	respStop, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:       "acct-v093-stop",
		AuthProvider: "awsquick",
		Model:        "claude-sonnet-4-6",
		StorageJSON:  authJSON,
		Payload:      []byte(`{"model":"claude-sonnet-4-6","max_tokens":128,"stop_sequences":["STOP"],"tools":[{"name":"Read","input_schema":{"type":"object","properties":{"file_path":{"type":"string"}}}}],"messages":[{"role":"user","content":"say STOP"}]}`),
	})
	if err != nil {
		t.Fatalf("zero-prefix stop_sequences failed: %v", err)
	}
	if !strings.Contains(string(respStop.Payload), `"stop_reason":"stop_sequence"`) {
		t.Fatalf("expected stop_reason=stop_sequence, got %s", respStop.Payload)
	}

	// [P1-1b] finalizeToolStep must honor StopHit() and NOT emit post-stop tool_use blocks.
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
				c.push("text_delta", map[string]any{"thread_id": tid, "delta": "halt END_STOP"})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_id": "tc-post", "tool_name": wireTool, "outpost_id": opID})
				c.push("tool_call", map[string]any{
					"thread_id": tid, "outpost_id": opID, "tool_call_id": "tc-post",
					"tool_name": wireTool, "arguments": map[string]any{"file_path": "x.go"},
				})
				c.push("turn_completed", map[string]any{"thread_id": tid})
			}
		}), nil
	}
	respPostStop, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:       "acct-v093-poststop",
		AuthProvider: "awsquick",
		Model:        "claude-sonnet-4-6",
		StorageJSON:  authJSON,
		Payload:      []byte(`{"model":"claude-sonnet-4-6","max_tokens":128,"stop_sequences":["END_STOP"],"tools":[{"name":"Read","input_schema":{"type":"object","properties":{"file_path":{"type":"string"}}}}],"messages":[{"role":"user","content":"stop then call tool"}]}`),
	})
	if err != nil {
		t.Fatalf("post-stop tool_use failed: %v", err)
	}
	if !strings.Contains(string(respPostStop.Payload), `"stop_reason":"stop_sequence"`) || strings.Contains(string(respPostStop.Payload), `"type":"tool_use"`) {
		t.Fatalf("expected stop_sequence without tool_use block, got %s", respPostStop.Payload)
	}
}

func TestV093StreamGoneLockDisconnectAndOrderingFixes(t *testing.T) {
	// [P1-2] ResetForUncommittedRetry and PrepareForMidStreamRetry clear usageMeasurements.
	w := NewSSEWriter("s-1", nil, false, "claude-sonnet-4-6", 10)
	v := 42.0
	w.SetUsageMeasurements([]abi.UsageMeasurement{{Name: "total_tokens", Value: &v}})
	w.ResetForUncommittedRetry(10)
	if len(w.usageMeasurements) != 0 {
		t.Fatalf("ResetForUncommittedRetry must clear usageMeasurements, got %+v", w.usageMeasurements)
	}
	w.SetUsageMeasurements([]abi.UsageMeasurement{{Name: "total_tokens", Value: &v}})
	if err := w.PrepareForMidStreamRetry(); err != nil {
		t.Fatalf("PrepareForMidStreamRetry err: %v", err)
	}
	if len(w.usageMeasurements) != 0 {
		t.Fatalf("PrepareForMidStreamRetry must clear usageMeasurements, got %+v", w.usageMeasurements)
	}

	// [P1-3] isDownstreamStreamGoneErr rejects non-disconnect clientStreamError while keeping isClientDisconnectErr.
	nonDisc := wrapClientStreamErr(errors.New("host api not initialized"))
	if isDownstreamStreamGoneErr(nonDisc) {
		t.Fatal("isDownstreamStreamGoneErr must be false for non-disconnect clientStreamError")
	}
	if !isClientDisconnectErr(nonDisc) {
		t.Fatal("isClientDisconnectErr must stay true for TestV062 compatibility")
	}
	if !isDownstreamStreamGoneErr(wrapClientStreamErr(errors.New("stream abc-1 is not open"))) {
		t.Fatal("isDownstreamStreamGoneErr must be true for 'stream <id> is not open'")
	}

	// [P1-4] acquireConversationLock / acquireNativeConversationLock return 499 ONLY when HostDisconnected.
	cfg := config.Default()
	mgr := session.NewManager()
	exec := NewExecutor(config.NewStore(cfg), nil, nil, nil, nil, mgr, nil)
	defer exec.Shutdown()
	ts := &turnSession{
		exec:    exec,
		cfg:     cfg,
		authID:  "acct-lock",
		convKey: "conv-lock",
		sessKey: session.SessionKey{AuthID: "acct-lock", ConversationKey: "conv-lock"},
	}
	rel, err := mgr.AcquireTurnLock(context.Background(), ts.conversationLockKey())
	if err != nil {
		t.Fatalf("initial lock err: %v", err)
	}
	defer rel()
	canceledInternal, c1 := context.WithCancel(context.Background())
	c1()
	_, errInt := ts.acquireConversationLock(canceledInternal)
	if abiErr := AsABIOrNil(errInt); abiErr != nil && abiErr.HTTPStatus == 499 {
		t.Fatalf("internal cancel must NOT return 499, got %+v", abiErr)
	}
	var hostFlag atomic.Bool
	hostFlag.Store(true)
	canceledHost, c2 := context.WithCancel(abi.WithHostDisconnectFlag(context.Background(), &hostFlag))
	c2()
	_, errHost := ts.acquireNativeConversationLock(canceledHost)
	if abiErr := AsABIOrNil(errHost); abiErr == nil || abiErr.HTTPStatus != 499 {
		t.Fatalf("host disconnect cancel MUST return 499, got %v", errHost)
	}

	// [P2-4] splitHistoryForNativeImport preserves non-empty b.Text on image blocks.
	_, latestText, _ := splitHistoryForNativeImport([]nativeoutpost.HistoryTurn{
		{Role: "user", Blocks: []nativeoutpost.HistoryBlock{{Type: "image", Text: "custom-caption"}}},
	})
	if latestText != "custom-caption" {
		t.Fatalf("expected custom-caption preserved, got %q", latestText)
	}

	// [P2-3] Non-stream hijackGuardActive Text -> ToolCall -> Text preserves tail order.
	parsed, pErr := ParseClaudeRequest([]byte(`{
		"model": "claude-sonnet-4-6",
		"stop_sequences": ["END_MARKER"],
		"tools": [{"name":"Read","input_schema":{"type":"object","properties":{"file_path":{"type":"string"}}}}],
		"messages": [{"role":"user","content":"hi"}]
	}`))
	if pErr != nil {
		t.Fatalf("ParseClaudeRequest err: %v", pErr)
	}
	sink := &mockPipelineSink{}
	pl := newOutboundStreamPipelineWithOptions(parsed, true, true, false, false, false, 0, true, nil, sink)
	_ = pl.FeedText("alpha END_MAR")
	_ = pl.processSegments([]tools.StreamSegment{{Kind: tools.SegmentToolCall, Call: tools.ParsedToolCall{ID: "t1", Name: "Read", InputJSON: json.RawMessage(`{"file_path":"a"}`)}}})
	_ = pl.FeedText("beta")
	_, err = pl.Flush(nil)
	if err != nil {
		t.Fatalf("pipeline flush err: %v", err)
	}
	if !strings.Contains(sink.text.String(), "alpha END_MAR") || !strings.Contains(sink.text.String(), "beta") {
		t.Fatalf("expected both text parts preserved, got %q", sink.text.String())
	}
	if strings.Index(sink.text.String(), "alpha END_MAR") > strings.Index(sink.text.String(), "beta") {
		t.Fatalf("expected text before tool call to precede later text, got %q", sink.text.String())
	}

	// [P2-1] RequestCache requeue on transient DeliverToThread failure preserves popped ref.
	rc := attachment.NewRequestCache()
	origRef := attachment.AttachmentRef{AttachmentID: "att-1", Filename: "f.png", ContentType: "image/png"}
	rc.PutUnboundUpload("a", "l", "https://t", "f.png", "image/png", []byte{1, 2, 3}, origRef)
	popped, hit := rc.TakeUnboundUpload("a", "l", "https://t", "f.png", "image/png", []byte{1, 2, 3})
	if !hit || popped.AttachmentID != "att-1" {
		t.Fatalf("expected cache hit att-1, got hit=%v ref=%+v", hit, popped)
	}
	if !isStrictClient4xxABI(abi.NewError(abi.ErrorCodeTransientTransport, "502", http.StatusBadGateway)) {
		rc.PutUnboundUpload("a", "l", "https://t", "f.png", "image/png", []byte{1, 2, 3}, popped)
	}
	repopped, hit2 := rc.TakeUnboundUpload("a", "l", "https://t", "f.png", "image/png", []byte{1, 2, 3})
	if !hit2 || repopped.AttachmentID != "att-1" {
		t.Fatalf("expected requeued att-1 available after transient failure, got hit=%v ref=%+v", hit2, repopped)
	}
}
