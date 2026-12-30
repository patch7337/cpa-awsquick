package claude

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/nativeoutpost"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
)

type v092UsageCloserBridge struct {
	*captureBridge
	mu           sync.Mutex
	closeCalls   int
	measurements []abi.UsageMeasurement
}

func (b *v092UsageCloserBridge) StreamCloseWithUsage(_ string, detail *abi.Error, m []abi.UsageMeasurement) error {
	b.mu.Lock()
	b.closeCalls++
	b.measurements = append([]abi.UsageMeasurement(nil), m...)
	b.mu.Unlock()
	return b.captureBridge.StreamClose("s", detail)
}

func TestV092NativeStopSeqNoTruncationAndSingleExitUsageCloser(t *testing.T) {
	cfg := config.Default()
	cfg.ToolBridgeMode = config.ToolBridgeModeNativeOutpost
	cfg.NativeOutpostToolSettleMS = 200
	exec := NewExecutor(config.NewStore(cfg), nil, nil, nil, nil, session.NewManager(), nil)
	defer exec.Shutdown()

	api := &testNativeAPI{}
	exec.nativeAPI = api
	exec.nativePool = nativeoutpost.NewSessionPool(nil, nativeoutpost.WithPoolAPI(api))

	// [P0-2] Short reply "OK" with stop_sequences: ["</END>"] must emit "OK" cleanly without tail truncation or 502.
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, _ string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
				c.push("text_delta", map[string]any{"thread_id": tid, "delta": "OK"})
				c.push("turn_usage", map[string]any{"thread_id": tid, "input_tokens": 12, "output_tokens": 2, "cost_usd": 0.012})
				c.push("turn_completed", map[string]any{"thread_id": tid})
			}
		}), nil
	}

	br := &v092UsageCloserBridge{captureBridge: newCaptureBridge()}
	authJSON := json.RawMessage(`{"type":"awsquick","provider":"social","tenant_url":"https://tenant.example.aws.dev","access_token":"tok-placeholder","client_id":"c1"}`)
	resp, err := exec.ExecuteStream(context.Background(), abi.ExecutorRequest{
		StreamID:     "str-v092-1",
		AuthID:       "acct-v092",
		AuthProvider: "awsquick",
		Model:        "quick-balanced",
		Stream:       true,
		StorageJSON:  authJSON,
		Payload:      []byte(`{"model":"quick-balanced","stop_sequences":["</END>"],"tools":[{"name":"Bash","input_schema":{"type":"object","properties":{"command":{"type":"string"}}}}],"messages":[{"role":"user","content":"say OK"}]}`),
	}, br)
	if err != nil {
		t.Fatalf("ExecuteStream err: %v", err)
	}
	// [P1-1] With StreamUsageCloser, ExecutorStreamResponse must NOT carry duplicate UsageMeasurements.
	if len(resp.UsageMeasurements) != 0 {
		t.Fatalf("expected UsageMeasurements nil on ExecutorStreamResponse with StreamUsageCloser, got %+v", resp.UsageMeasurements)
	}
	select {
	case <-br.doneCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for stream close")
	}
	br.mu.Lock()
	closeErr := br.err
	joined := strings.Join(br.chunks, "")
	closeCalls := br.closeCalls
	meas := br.measurements
	br.mu.Unlock()
	if closeErr != nil {
		t.Fatalf("unexpected stream close error: %+v (chunks=%s)", closeErr, joined)
	}
	if !strings.Contains(joined, `"text":"OK"`) {
		t.Fatalf("expected full short reply OK without tail truncation, got %s", joined)
	}
	if closeCalls != 1 || len(meas) != 1 || meas[0].Name != "cost_usd" {
		t.Fatalf("expected single StreamCloseWithUsage with cost_usd, closeCalls=%d meas=%+v", closeCalls, meas)
	}

	// [P0-2] EOF stop_sequence hit preserves valid prefix before stop sequence.
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, _ string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
				c.push("text_delta", map[string]any{"thread_id": tid, "delta": "hello</END>ignored"})
				c.push("turn_completed", map[string]any{"thread_id": tid})
			}
		}), nil
	}
	br2 := &v092UsageCloserBridge{captureBridge: newCaptureBridge()}
	_, err = exec.ExecuteStream(context.Background(), abi.ExecutorRequest{
		StreamID:     "str-v092-2",
		AuthID:       "acct-v092-2",
		AuthProvider: "awsquick",
		Model:        "quick-balanced",
		Stream:       true,
		StorageJSON:  authJSON,
		Payload:      []byte(`{"model":"quick-balanced","stop_sequences":["</END>"],"tools":[{"name":"Bash","input_schema":{"type":"object","properties":{"command":{"type":"string"}}}}],"messages":[{"role":"user","content":"go"}]}`),
	}, br2)
	if err != nil {
		t.Fatalf("ExecuteStream stop_seq err: %v", err)
	}
	select {
	case <-br2.doneCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for stop_seq stream close")
	}
	br2.mu.Lock()
	joined2 := strings.Join(br2.chunks, "")
	err2 := br2.err
	br2.mu.Unlock()
	if err2 != nil || !strings.Contains(joined2, `"text":"hello"`) || strings.Contains(joined2, "ignored") || !strings.Contains(joined2, `"stop_reason":"stop_sequence"`) {
		t.Fatalf("unexpected EOF stop_sequence output err=%v chunks=%s", err2, joined2)
	}
	_ = auth.Credential{}
	_ = transport.Frame{}
}

func TestV092StreamGoneUseNumberExtractRemindersSSEAndTracker(t *testing.T) {
	// [P1-2] Bare upstream "stream closed" must NOT be mistaken for downstream stream gone.
	if isDownstreamStreamGoneErr(errors.New("http2: stream closed")) {
		t.Fatal("http2: stream closed must not match isDownstreamStreamGoneErr")
	}
	if isDownstreamStreamGoneErr(errors.New("bidirectional stream closed")) {
		t.Fatal("bidirectional stream closed must not match isDownstreamStreamGoneErr")
	}
	if !isDownstreamStreamGoneErr(errors.New("stream str-1 is not open")) {
		t.Fatal("CPA host 'stream <id> is not open' must match isDownstreamStreamGoneErr")
	}

	// [P1-11] decodeJSONMapUseNumber preserves >53-bit int64 precision.
	m := decodeJSONMapUseNumber([]byte(`{"id":9007199254740993}`))
	num, ok := m["id"].(json.Number)
	if !ok || num.String() != "9007199254740993" {
		t.Fatalf("expected lossless json.Number 9007199254740993, got %#v", m["id"])
	}

	// [P1-12] extractNativeTurnStructure preserves image placeholders in TrailingUserText.
	parsed, err := ParseClaudeRequest([]byte(`{
		"model": "quick-balanced",
		"messages": [{
			"role": "user",
			"content": [
				{"type": "text", "text": "look"},
				{"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="}}
			]
		}]
	}`))
	if err != nil {
		t.Fatalf("ParseClaudeRequest err: %v", err)
	}
	ext := extractNativeTurnStructure(parsed)
	if len(parsed.Media) != 1 || !strings.Contains(ext.TrailingUserText, parsed.Media[0].Placeholder) {
		t.Fatalf("expected image placeholder %q in TrailingUserText %q", parsed.Media[0].Placeholder, ext.TrailingUserText)
	}

	// [P2-8] splitLargeSystemReminders uses mdscan.FenceTracker (skips ~~~ and 4-backtick fences).
	bigInner := "<system-reminder>\n" + strings.Repeat("x", 1200) + "\n</system-reminder>"
	fenced := "user intro\n" + strings.Repeat("a", 3000) + "\n~~~~xml\n" + bigInner + "\n~~~~\n"
	rems, _ := splitLargeSystemReminders(fenced)
	if len(rems) != 0 {
		t.Fatalf("expected <system-reminder> inside ~~~~ fence untouched, extracted %d", len(rems))
	}

	// [P2-5] SSEWriter.closeActiveBlock resets activeTextBuf and activeThinkBuf.
	w := NewSSEWriter("", nil, false, "quick-balanced", 10)
	_ = w.EmitThinking("thought")
	_ = w.closeActiveBlock()
	if w.activeThinkBuf.Len() != 0 {
		t.Fatalf("expected activeThinkBuf reset after closeActiveBlock, got %d", w.activeThinkBuf.Len())
	}
	_ = w.EmitText("hello")
	_ = w.closeActiveBlock()
	if w.activeTextBuf.Len() != 0 {
		t.Fatalf("expected activeTextBuf reset after closeActiveBlock, got %d", w.activeTextBuf.Len())
	}

	// [P2-5] outboundStreamPipeline clears truncatedTag when StopSeqHit() fires during Flush.
	parsedStop, err := ParseClaudeRequest([]byte(`{
		"model": "quick-balanced",
		"stop_sequences": ["STOP"],
		"tools": [{"name":"Bash","input_schema":{"type":"object","properties":{"command":{"type":"string"}}}}],
		"messages": [{"role":"user","content":"hi"}]
	}`))
	if err != nil {
		t.Fatalf("ParseClaudeRequest stop err: %v", err)
	}
	recSink := &mockPipelineSink{}
	pl := newOutboundStreamPipelineWithOptions(parsedStop, true, true, false, true, false, 0, true, nil, recSink)
	if err := pl.FeedText("abcSTOP<client_tool_call>unterminated"); err != nil {
		t.Fatalf("FeedText err: %v", err)
	}
	trunc, err := pl.Flush(nil)
	if err != nil || trunc {
		t.Fatalf("expected truncatedTag cleared when StopSeqHit is true, trunc=%v err=%v", trunc, err)
	}

	// [v0.9.3 P0-1] ToolStepTracker preserves IsGenerationDone()==false on reopen for v0.9.1
	// compatibility while HasSeenGenerationDone()==true keeps settleTimer/Unannounce/parking consistent.
	tr := nativeoutpost.NewToolStepTracker()
	tr.MarkGenerationDone()
	if !tr.IsGenerationDone() || !tr.HasSeenGenerationDone() {
		t.Fatal("IsGenerationDone and HasSeenGenerationDone must be true after MarkGenerationDone")
	}
	tr.Announce("tc-late")
	if !tr.HasSeenGenerationDone() {
		t.Fatal("expected HasSeenGenerationDone to remain true after late Announce following premature turn_usage")
	}
	tr.Unannounce("tc-late")
	if !tr.IsGenerationDone() || !tr.HasSeenGenerationDone() || tr.AnnouncedCount() != 0 {
		t.Fatalf("expected done=true seenDone=true count=0 after Unannounce, got done=%v seenDone=%v count=%d", tr.IsGenerationDone(), tr.HasSeenGenerationDone(), tr.AnnouncedCount())
	}
}

type mockPipelineSink struct {
	text  strings.Builder
	think strings.Builder
	tools []tools.ParsedToolCall
}

func (s *mockPipelineSink) emitThinking(t string) error { s.think.WriteString(t); return nil }
func (s *mockPipelineSink) emitText(t string) error     { s.text.WriteString(t); return nil }
func (s *mockPipelineSink) emitToolUse(c tools.ParsedToolCall) error {
	s.tools = append(s.tools, c)
	return nil
}
func (s *mockPipelineSink) hasCommittedTextOrTool() bool { return s.text.Len() > 0 || len(s.tools) > 0 }
func (s *mockPipelineSink) hasEmitted() bool             { return s.hasCommittedTextOrTool() || s.think.Len() > 0 }
func (s *mockPipelineSink) isThinkingOpen() bool         { return false }
func (s *mockPipelineSink) emitRoutedBannerIfNeeded() error {
	return nil
}
