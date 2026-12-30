package claude

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/attachment"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/eventstream"
	"github.com/cpa-awsquick/cpa-awsquick/internal/models"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
	"github.com/gorilla/websocket"
)

func TestV061TransparentZeroHoldStreamingAndImmediateToolEmit(t *testing.T) {
	allowFinish := make(chan struct{})
	sentFirst := make(chan struct{})

	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			_, raw, err := conn.ReadMessage()
			if err != nil {
				return
			}
			inner, ok, err := eventstream.DecodeEnvelopePayload(raw)
			if err != nil || !ok {
				continue
			}
			var env struct {
				Type string `json:"type"`
			}
			_ = json.Unmarshal(inner, &env)
			switch env.Type {
			case "session_connect", "federate_status":
				_ = writeAIDPBin(conn, "session_established", map[string]any{})
				_ = writeAIDPBin(conn, "connected", map[string]any{})
			case "session_create":
				_ = writeAIDPBin(conn, "session_created", map[string]any{})
			case "user_message":
				_ = writeAIDPBin(conn, "message_start", map[string]any{})
				// Tiny 22-byte prose + immediate tool call — BOTH must stream live before turn_completed!
				_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "Checking main.go now.\n"})
				_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": `<client_tool_call>{"name":"Read","input":{"file_path":"main.go"}}</client_tool_call>`})
				select {
				case <-sentFirst:
				default:
					close(sentFirst)
				}
				<-allowFinish
				_ = writeAIDPBin(conn, "message_complete", map[string]any{})
				_ = writeAIDPBin(conn, "turn_completed", map[string]any{})
			}
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.WSHost = u.Host
	cfg.TenantURL = srv.URL
	cfg.ChatAgentName = ""
	cfg.AutoProvisionAgent = false
	pool := transport.NewPool(nil)
	defer pool.CloseAll()
	exec := NewExecutor(config.NewStore(cfg), models.NewProvider(config.NewStore(cfg)), nil, pool, attachment.NewUploader(), session.NewManager(), nil)
	exec.postCompleteDrainTime = 20 * time.Millisecond
	credJSON, _ := json.Marshal(auth.Credential{Type: "awsquick", Provider: "social", TenantURL: srv.URL, WSHost: u.Host, IDToken: "tok-0ms"})

	bridge := newCaptureBridge()
	_, err := exec.ExecuteStream(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-0ms",
		Model:       "quick-balanced",
		StreamID:    "stream-0ms",
		StorageJSON: credJSON,
		Payload:     []byte(`{"model":"quick-balanced","stream":true,"tools":[{"name":"Read","input_schema":{"type":"object"}}],"messages":[{"role":"user","content":"Read main.go"}]}`),
	}, bridge)
	if err != nil {
		t.Fatalf("ExecuteStream failed: %v", err)
	}
	<-sentFirst
	deadline := time.Now().Add(2 * time.Second)
	sawBothLive := false
	for time.Now().Before(deadline) {
		cur := bridge.combinedSSE()
		if strings.Contains(cur, "Checking main.go now.") && strings.Contains(cur, `"name":"Read"`) {
			sawBothLive = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	close(allowFinish)
	if !sawBothLive {
		t.Fatalf("expected tiny 22B prose and parsed tool_use to stream LIVE before turn_completed, got:\n%s", bridge.combinedSSE())
	}
	<-bridge.doneCh
}

func TestV061MonotonicWatchdogDeepThinkingFloorAndGracefulCancel(t *testing.T) {
	// 1. Monotonic no-visible-output watchdog: repeated empty deltas + ignored cloud tool_progress
	// must NOT extend idleTimer indefinitely.
	conn := newFakeFrameConn(32)
	att := newTestTurnAttemptWithFakeConn(conn, false)
	att.ts.cfg.WebSearchEnabled = true
	att.ts.exec.streamIdleTimeoutOverride = 90 * time.Millisecond

	stopSpam := make(chan struct{})
	go func() {
		ticker := time.NewTicker(20 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopSpam:
				return
			case <-ticker.C:
				conn.pushFrame("text_delta", map[string]any{"delta": ""})
				conn.pushFrame("tool_progress", map[string]any{"tool_name": "web_search", "status": "running"})
			}
		}
	}()

	start := time.Now()
	err := att.drainTurn(context.Background(), &transport.InboundEvent{
		Frame: transport.Frame{Type: "message_start", Payload: json.RawMessage(`{}`)},
	})
	close(stopSpam)
	elapsed := time.Since(start)
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "idle timeout") {
		t.Fatalf("expected idle timeout despite empty delta / tool_progress spam, got err=%v elapsed=%s", err, elapsed)
	}
	if elapsed > 600*time.Millisecond {
		t.Fatalf("monotonic watchdog stalled too long: %s", elapsed)
	}

	// 2. Deep-thinking + attachments raises first-event timeout floor from 60s to 120s.
	attDeep := newTestTurnAttemptWithFakeConn(newFakeFrameConn(4), false)
	attDeep.ts.cfg.FirstEventTimeoutSeconds = 60
	attDeep.ts.cfg.TurnTimeoutSeconds = 600
	attDeep.ts.exec.firstEventTimeoutOverride = 0
	attDeep.ts.thinkingEffort = "high"
	attDeep.attachments = []attachment.AttachmentRef{{AttachmentID: "att-1", Filename: "context_part_1.txt"}}
	if got := attDeep.effectiveFirstEventTimeout(); got != 120*time.Second {
		t.Fatalf("expected 120s floor for high thinking + attachments, got %s", got)
	}
	attDeep.ts.thinkingEffort = "medium"
	if got := attDeep.effectiveFirstEventTimeout(); got != 60*time.Second {
		t.Fatalf("expected 60s for medium thinking, got %s", got)
	}

	// 3. Client cancel returns immediately (0ms) with stop_generation sent & gracefulCancelPending armed,
	// and gracefulCancelDrain recovers turnHealthy=true once upstream sends turn_aborted.
	connCancel := newFakeFrameConn(8)
	attCancel := newTestTurnAttemptWithFakeConn(connCancel, false)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(20 * time.Millisecond)
		cancel()
	}()
	cStart := time.Now()
	cErr := attCancel.drainTurn(ctx, &transport.InboundEvent{
		Frame: transport.Frame{Type: "message_start", Payload: json.RawMessage(`{}`)},
	})
	if cErr == nil || time.Since(cStart) > 250*time.Millisecond {
		t.Fatalf("expected immediate cancel return (<250ms), elapsed=%s err=%v", time.Since(cStart), cErr)
	}
	if !attCancel.gracefulCancelPending {
		t.Fatalf("expected gracefulCancelPending=true after cancel")
	}
	connCancel.pushFrame("turn_aborted", map[string]any{"reason": "user_cancelled"})
	attCancel.gracefulCancelDrain()
	if !attCancel.turnHealthy || !attCancel.turnEnded {
		t.Fatalf("expected graceful stop_generation ack to mark turnHealthy=true & turnEnded=true, got healthy=%v ended=%v", attCancel.turnHealthy, attCancel.turnEnded)
	}
	sent := connCancel.sentTypes()
	if len(sent) == 0 || sent[0] != "stop_generation" {
		t.Fatalf("expected stop_generation sent on cancel, got %v", sent)
	}
}

func TestV061StructuredOutputFormatAndStripDiet(t *testing.T) {
	cfg := config.Default()
	cfg.SystemPromptDiet = "strip"
	parsed, err := ParseClaudeRequest([]byte(`{
		"model": "quick-balanced",
		"system": "You are Claude Code, a huge verbose IDE system prompt that should be stripped in strip mode.",
		"output_config": {
			"effort": "medium",
			"format": {
				"type": "json_schema",
				"schema": {"type": "object", "properties": {"ok": {"type": "boolean"}}, "required": ["ok"]}
			}
		},
		"tools": [{"name": "Read", "input_schema": {"type": "object", "properties": {"path": {"type": "string"}}}}],
		"messages": [{"role": "user", "content": "Check status"}]
	}`))
	if err != nil {
		t.Fatalf("ParseClaudeRequest failed: %v", err)
	}
	exec := NewExecutor(config.NewStore(cfg), nil, nil, nil, nil, session.NewManager(), nil)
	ts := &turnSession{
		exec:           exec,
		cfg:            cfg,
		parsed:         parsed,
		hasActiveTools: true,
		effectiveTools: parsed.Raw.Tools,
		fullToolsXML:   `<caller_tool_interface><tool name="Read"/></caller_tool_interface>`,
	}
	compiled, err := ts.compileTurnPrompt(context.Background(), session.AcquirePlan{ThreadID: "th-strip"})
	if err != nil {
		t.Fatalf("compileTurnPrompt failed: %v", err)
	}
	if !compiled.SystemDietApplied || compiled.SystemDietAfterBytes != 0 {
		t.Fatalf("expected strip diet applied with afterBytes=0, got applied=%v after=%d", compiled.SystemDietApplied, compiled.SystemDietAfterBytes)
	}
	body := strings.Join(compiled.Parts, "\n")
	if strings.Contains(body, "huge verbose IDE system prompt") {
		t.Fatalf("strip diet failed to omit client system prose:\n%s", body)
	}
	if !strings.Contains(body, `<structured_output_format type="json_schema">`) || !strings.Contains(body, `"required":["ok"]`) {
		t.Fatalf("expected output_config.format schema preserved even in strip mode:\n%s", body)
	}
	if !strings.Contains(body, `<caller_tool_interface>`) {
		t.Fatalf("expected tool interface preserved in strip mode:\n%s", body)
	}
}

func TestV061EditMessageBranchingAndCrossConversationSharedWS(t *testing.T) {
	var (
		mu              sync.Mutex
		wsDialCount     atomic.Int32
		seenFrameTypes  []string
		seenMsgIDs      []string
		seenEditOrigIDs []string
		seenConnThreads []string
	)

	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		wsDialCount.Add(1)
		for {
			_, raw, err := conn.ReadMessage()
			if err != nil {
				return
			}
			inner, ok, err := eventstream.DecodeEnvelopePayload(raw)
			if err != nil || !ok {
				continue
			}
			var env struct {
				Type    string         `json:"type"`
				Payload map[string]any `json:"payload"`
			}
			_ = json.Unmarshal(inner, &env)
			mu.Lock()
			seenFrameTypes = append(seenFrameTypes, env.Type)
			mu.Unlock()
			switch env.Type {
			case "session_connect":
				if sid, ok := env.Payload["session_id"].(string); ok && sid != "" {
					mu.Lock()
					seenConnThreads = append(seenConnThreads, sid)
					mu.Unlock()
				} else {
					_ = writeAIDPBin(conn, "session_established", map[string]any{})
					_ = writeAIDPBin(conn, "connected", map[string]any{})
				}
			case "federate_status":
				_ = writeAIDPBin(conn, "session_established", map[string]any{})
				_ = writeAIDPBin(conn, "connected", map[string]any{})
			case "session_create":
				_ = writeAIDPBin(conn, "session_created", map[string]any{})
			case "user_message":
				if mid, ok := env.Payload["message_id"].(string); ok {
					mu.Lock()
					seenMsgIDs = append(seenMsgIDs, mid)
					mu.Unlock()
				}
				_ = writeAIDPBin(conn, "message_start", map[string]any{})
				_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "First reply."})
				_ = writeAIDPBin(conn, "message_complete", map[string]any{})
				_ = writeAIDPBin(conn, "turn_completed", map[string]any{})
			case "edit_message":
				if orig, ok := env.Payload["original_message_id"].(string); ok {
					mu.Lock()
					seenEditOrigIDs = append(seenEditOrigIDs, orig)
					mu.Unlock()
				}
				_ = writeAIDPBin(conn, "message_start", map[string]any{})
				_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "Edited reply."})
				_ = writeAIDPBin(conn, "message_complete", map[string]any{})
				_ = writeAIDPBin(conn, "turn_completed", map[string]any{})
			}
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.WSHost = u.Host
	cfg.TenantURL = srv.URL
	cfg.ChatAgentName = ""
	cfg.AutoProvisionAgent = false
	pool := transport.NewPool(nil)
	defer pool.CloseAll()
	exec := NewExecutor(config.NewStore(cfg), models.NewProvider(config.NewStore(cfg)), nil, pool, attachment.NewUploader(), session.NewManager(), nil)
	exec.postCompleteDrainTime = 20 * time.Millisecond
	credJSON, _ := json.Marshal(auth.Credential{Type: "awsquick", Provider: "social", TenantURL: srv.URL, WSHost: u.Host, IDToken: "tok-edit"})

	// 1. Turn 1 on explicit conversation A
	_, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-shared-v061",
		Model:       "quick-balanced",
		StorageJSON: credJSON,
		Headers:     http.Header{"X-Conversation-Id": []string{"conv-A"}},
		Payload:     []byte(`{"model":"quick-balanced","messages":[{"role":"user","content":"Draft v1"}]}`),
	})
	if err != nil {
		t.Fatalf("Turn 1 failed: %v", err)
	}

	// 2. Edit/retry Turn 1 on conversation A -> MUST send edit_message with Turn 1's message_id!
	respEdit, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-shared-v061",
		Model:       "quick-balanced",
		StorageJSON: credJSON,
		Headers:     http.Header{"X-Conversation-Id": []string{"conv-A"}},
		Payload:     []byte(`{"model":"quick-balanced","messages":[{"role":"user","content":"Draft v2 edited"}]}`),
	})
	if err != nil {
		t.Fatalf("Turn 1 edit failed: %v", err)
	}
	if !strings.Contains(string(respEdit.Payload), "Edited reply.") {
		t.Fatalf("expected Edited reply., got %s", string(respEdit.Payload))
	}

	// 3. Conversation B on the SAME account -> MUST reuse the exact same Primary Shared WS (1 total dial)
	// and send thread session_connect for Conversation B's thread!
	_, err = exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-shared-v061",
		Model:       "quick-balanced",
		StorageJSON: credJSON,
		Headers:     http.Header{"X-Conversation-Id": []string{"conv-B"}},
		Payload:     []byte(`{"model":"quick-balanced","messages":[{"role":"user","content":"Hello from conv B"}]}`),
	})
	if err != nil {
		t.Fatalf("Conv B failed: %v", err)
	}

	if wsDialCount.Load() != 1 {
		t.Fatalf("expected 1 Primary Shared WS dial across conv-A, edit, and conv-B; got %d", wsDialCount.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seenEditOrigIDs) != 1 || len(seenMsgIDs) < 1 || seenEditOrigIDs[0] != seenMsgIDs[0] {
		t.Fatalf("expected edit_message original_message_id=%v to match Turn 1 message_id=%v", seenEditOrigIDs, seenMsgIDs)
	}
	if len(seenConnThreads) < 2 || seenConnThreads[0] == seenConnThreads[1] {
		t.Fatalf("expected distinct thread session_connect frames for conv-A and conv-B on shared WS, got %v", seenConnThreads)
	}
}
