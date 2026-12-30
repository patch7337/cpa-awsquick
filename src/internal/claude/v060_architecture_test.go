package claude

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
)

// fakeFrameConn is an in-memory frameConn double for socket-free turnAttempt unit tests.
type fakeFrameConn struct {
	mu     sync.Mutex
	events chan transport.InboundEvent
	sent   []any
	alive  bool
	closed bool
}

func newFakeFrameConn(buf int) *fakeFrameConn {
	return &fakeFrameConn{
		events: make(chan transport.InboundEvent, buf),
		alive:  true,
	}
}

func (f *fakeFrameConn) Send(msg any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, msg)
	return nil
}

func (f *fakeFrameConn) Events() <-chan transport.InboundEvent {
	return f.events
}

func (f *fakeFrameConn) Alive() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.alive && !f.closed
}

func (f *fakeFrameConn) Close() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.closed {
		f.closed = true
		f.alive = false
		close(f.events)
	}
}

func (f *fakeFrameConn) DrainStaleFrames() (int, bool) {
	return 0, f.Alive()
}

func (f *fakeFrameConn) pushFrame(frameType string, payload map[string]any) {
	raw, _ := json.Marshal(payload)
	f.events <- transport.InboundEvent{
		Frame: transport.Frame{
			Type:    frameType,
			Payload: raw,
		},
	}
}

func (f *fakeFrameConn) sentTypes() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, 0, len(f.sent))
	for _, m := range f.sent {
		if mp, ok := m.(map[string]any); ok {
			if t, ok := mp["type"].(string); ok {
				out = append(out, t)
			}
		}
	}
	return out
}

func newTestTurnAttemptWithFakeConn(conn *fakeFrameConn, hasTools bool) *turnAttempt {
	cfg := config.Default()
	cfg.FirstEventTimeoutSeconds = 5
	cfg.StreamIdleTimeoutSeconds = 5
	cfg.TurnTimeoutSeconds = 10
	exec := NewExecutor(config.NewStore(cfg), nil, nil, nil, nil, session.NewManager(), nil)
	var decls []tools.ToolDecl
	if hasTools {
		decls = []tools.ToolDecl{{Name: "Write", InputSchema: json.RawMessage(`{"type":"object"}`)}}
	}
	ts := &turnSession{
		exec:              exec,
		cfg:               cfg,
		authID:            "acct-v060",
		reqModel:          "claude-sonnet-4-6",
		hasActiveTools:    hasTools,
		postCompleteDrain: 40 * time.Millisecond,
		parsed: ParsedRequest{
			Raw: RawMessagesRequest{
				Model: "claude-sonnet-4-6",
				Tools: decls,
			},
		},
	}
	plan := session.AcquirePlan{ThreadID: "th-v060-fake"}
	att := newTurnAttempt(ts, plan, compiledTurnPrompt{Parts: []string{"hello"}}, time.Now(), "msg-v060", nil, false, nil)
	att.conn = conn
	att.userMessageSent = true
	return att
}

func TestV060FrameConnTurnLoopsWithoutSockets(t *testing.T) {
	t.Run("await_and_drain_continuation_and_grace_timer", func(t *testing.T) {
		conn := newFakeFrameConn(16)
		att := newTestTurnAttemptWithFakeConn(conn, false)

		conn.pushFrame("ping", map[string]any{})
		conn.pushFrame("message_start", map[string]any{})
		conn.pushFrame("text_delta", map[string]any{"delta": "Hello "})
		conn.pushFrame("message_complete", map[string]any{"continuation_expected": true})
		conn.pushFrame("message_start", map[string]any{})
		conn.pushFrame("text_delta", map[string]any{"delta": "world!"})
		conn.pushFrame("message_complete", map[string]any{"continuation_expected": false})

		out := att.awaitFirstBusinessEvent(context.Background())
		if out.err != nil || out.first == nil {
			t.Fatalf("awaitFirstBusinessEvent failed: %+v", out)
		}
		if err := att.drainTurn(context.Background(), out.first); err != nil {
			t.Fatalf("drainTurn failed: %v", err)
		}
		if !att.turnHealthy {
			t.Fatalf("expected turnHealthy=true after clean grace completion")
		}
		got := att.sse.CanonicalAssistantText()
		if !strings.Contains(got, "Hello ") || !strings.Contains(got, "world!") {
			t.Fatalf("expected both continued parts in assistant output, got:\n%s", got)
		}
		att.finishConnCleanup()
		if conn.Alive() {
			t.Fatalf("expected non-*transport.Conn closed cleanly on finishConnCleanup")
		}
	})

	t.Run("await_first_peek_intercepts_split_pseudo200_quota", func(t *testing.T) {
		conn := newFakeFrameConn(16)
		att := newTestTurnAttemptWithFakeConn(conn, false)

		conn.pushFrame("text_delta", map[string]any{"delta": "You've reached "})
		conn.pushFrame("text_delta", map[string]any{"delta": "your monthly limit. Please upgrade your plan."})
		conn.pushFrame("turn_completed", map[string]any{})

		out := att.awaitFirstBusinessEvent(context.Background())
		if out.err == nil {
			t.Fatalf("expected pseudo-200 usage limit error, got nil")
		}
		abiErr := abi.AsError(out.err)
		if abiErr.Code != abi.ErrorCodeCredentialQuota || abiErr.HTTPStatus != http.StatusPaymentRequired {
			t.Fatalf("expected ErrorCodeCredentialQuota/402, got %+v", abiErr)
		}
		sent := conn.sentTypes()
		if len(sent) == 0 || sent[0] != "stop_generation" {
			t.Fatalf("expected stop_generation sent on pseudo-200 intercept, got %v", sent)
		}
	})

	t.Run("await_first_detects_cloud_hijack_tool_start", func(t *testing.T) {
		conn := newFakeFrameConn(8)
		att := newTestTurnAttemptWithFakeConn(conn, true)

		conn.pushFrame("tool_start", map[string]any{"tool_name": "file_write", "path": "demo.txt"})

		out := att.awaitFirstBusinessEvent(context.Background())
		if out.retry != retryCloudToolHijack || !errors.Is(out.err, errCloudToolHijack) {
			t.Fatalf("expected retryCloudToolHijack, got %+v", out)
		}
		sent := conn.sentTypes()
		if len(sent) == 0 || sent[0] != "stop_generation" {
			t.Fatalf("expected stop_generation sent on cloud hijack abort, got %v", sent)
		}
	})

	t.Run("intermediate_chunk_grace_guardrail_and_quota", func(t *testing.T) {
		// 1. Clean completion via message_complete graceTimer.
		connOK := newFakeFrameConn(8)
		attOK := newTestTurnAttemptWithFakeConn(connOK, false)
		connOK.pushFrame("text_delta", map[string]any{"delta": "Acknowledged."})
		connOK.pushFrame("message_complete", map[string]any{})
		rk, err := attOK.runIntermediateChunk(context.Background(), "chunk-1")
		if err != nil || rk != retryNone {
			t.Fatalf("expected clean chunk completion, got rk=%v err=%v", rk, err)
		}

		// 2. Guardrail block -> 1-shot retryGuardrailTransient.
		connGR := newFakeFrameConn(8)
		attGR := newTestTurnAttemptWithFakeConn(connGR, false)
		connGR.pushFrame("guardrail_blocked", map[string]any{"message": "blocked"})
		rk, err = attGR.runIntermediateChunk(context.Background(), "chunk-2")
		if rk != retryGuardrailTransient || !errors.Is(err, errTransientGuardrail) {
			t.Fatalf("expected retryGuardrailTransient on chunk guardrail_blocked, got rk=%v err=%v", rk, err)
		}

		// 3. Pseudo-200 usage limit in chunk text -> ErrorCodeCredentialQuota.
		connQ := newFakeFrameConn(8)
		attQ := newTestTurnAttemptWithFakeConn(connQ, false)
		connQ.pushFrame("text_delta", map[string]any{"delta": "You've reached your usage limit for this billing period."})
		connQ.pushFrame("turn_completed", map[string]any{})
		rk, err = attQ.runIntermediateChunk(context.Background(), "chunk-3")
		if rk != retryNone || abi.AsError(err).Code != abi.ErrorCodeCredentialQuota {
			t.Fatalf("expected ErrorCodeCredentialQuota on chunk usage limit, got rk=%v err=%v", rk, err)
		}
	})
}

func TestV060ExecutorObservedModelsBoundedAndClearedOnReconfigure(t *testing.T) {
	cfg := config.Default()
	exec := NewExecutor(config.NewStore(cfg), nil, nil, nil, nil, session.NewManager(), nil)

	for i := 0; i < maxObservedModels+50; i++ {
		exec.recordObservedModel(fmt.Sprintf("acct-%d", i), "default", "claude-sonnet-4-6")
	}
	exec.observedModelMu.RLock()
	n := len(exec.observedModels)
	exec.observedModelMu.RUnlock()
	if n > maxObservedModels {
		t.Fatalf("observedModels exceeded cap %d: got %d", maxObservedModels, n)
	}

	next := cfg
	next.ChatAgentName = "UpdatedAgent"
	exec.OnReconfigure(cfg, next)

	exec.observedModelMu.RLock()
	after := len(exec.observedModels)
	exec.observedModelMu.RUnlock()
	if after != 0 {
		t.Fatalf("expected OnReconfigure to clear observedModels, got %d remaining", after)
	}
}
