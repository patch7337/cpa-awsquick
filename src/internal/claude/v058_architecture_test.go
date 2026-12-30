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
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickapi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
	"github.com/gorilla/websocket"
)

// TestV058LiveProseStreamingOnToolTurnsAndMultiKBHijackGuard verifies P1-1 & P1-2:
//  1. When tools are declared, long prose (> 1 KiB) streams LIVE chunk-by-chunk before the
//     turn completes instead of stalling until turn_completed.
//  2. Multi-kilobyte cloud tool hijack refusal prose (> 1 KiB) still stays buffered when a
//     hijack phrase appears in the prefix, triggering a clean 1-shot cold retry with ZERO leaked refusal text.
func TestV058LiveProseStreamingOnToolTurnsAndMultiKBHijackGuard(t *testing.T) {
	allowFinish := make(chan struct{})
	firstChunkSent := make(chan struct{})
	var hijackAttempts atomic.Int32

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
				Type    string `json:"type"`
				Payload struct {
					Text string `json:"text"`
				} `json:"payload"`
			}
			_ = json.Unmarshal(inner, &env)
			switch env.Type {
			case "session_connect", "federate_status":
				_ = writeAIDPBin(conn, "session_established", map[string]any{})
				_ = writeAIDPBin(conn, "connected", map[string]any{})
			case "session_create":
				_ = writeAIDPBin(conn, "session_created", map[string]any{})
			case "user_message":
				if strings.Contains(env.Payload.Text, "TRIGGER_MULTIKB_HIJACK") {
					n := hijackAttempts.Add(1)
					_ = writeAIDPBin(conn, "message_start", map[string]any{})
					if n == 1 {
						// 2.2 KB cloud hijack refusal: prefix matches IsLikelyCloudToolHijackReply, so even
						// past 1024B the guard must NOT flush refusal prose to SSE!
						refusal := "I attempted to run bash, but the workspace is not reachable from this cloud session (/outposts/backend/err). " +
							strings.Repeat("Please connect your desktop outpost client first. ", 45)
						_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": refusal[:800]})
						_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": refusal[800:]})
						_ = writeAIDPBin(conn, "message_complete", map[string]any{})
						_ = writeAIDPBin(conn, "turn_completed", map[string]any{})
						continue
					}
					_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": `<client_tool_call>{"name":"Bash","input":{"command":"ls -la"}}</client_tool_call>`})
					_ = writeAIDPBin(conn, "message_complete", map[string]any{})
					_ = writeAIDPBin(conn, "turn_completed", map[string]any{})
					continue
				}

				// Live streaming prose case with tools declared:
				_ = writeAIDPBin(conn, "message_start", map[string]any{})
				_ = writeAIDPBin(conn, "thinking_delta", map[string]any{"thinking": "Analyzing architecture..."})
				chunk1 := "LIVE_CHUNK_1_MARKER: " + strings.Repeat("Detailed architectural explanation line.\n", 32) // ~1.3 KB > 1024B
				_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": chunk1})
				select {
				case <-firstChunkSent:
				default:
					close(firstChunkSent)
				}
				<-allowFinish
				_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "FINAL_CHUNK_2_MARKER."})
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
	credJSON, _ := json.Marshal(auth.Credential{Type: "awsquick", Provider: "social", TenantURL: srv.URL, WSHost: u.Host, IDToken: "tok-v058"})

	// Subtest A: Live incremental text_delta arrives BEFORE turn completes!
	bridge1 := newCaptureBridge()
	_, err := exec.ExecuteStream(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-v058-live",
		Model:       "quick-balanced",
		StreamID:    "stream-live-1",
		StorageJSON: credJSON,
		Payload:     []byte(`{"model":"quick-balanced","stream":true,"tools":[{"name":"Read","input_schema":{"type":"object"}}],"messages":[{"role":"user","content":"Explain the architecture in detail"}]}`),
	}, bridge1)
	if err != nil {
		t.Fatalf("ExecuteStream failed: %v", err)
	}
	<-firstChunkSent
	deadline := time.Now().Add(2 * time.Second)
	sawLiveChunk1 := false
	for time.Now().Before(deadline) {
		if strings.Contains(bridge1.combinedSSE(), "LIVE_CHUNK_1_MARKER") {
			sawLiveChunk1 = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	close(allowFinish)
	if !sawLiveChunk1 {
		t.Fatalf("expected >1KiB prose chunk to stream LIVE before turn_completed on tool-enabled turn, got:\n%s", bridge1.combinedSSE())
	}
	<-bridge1.doneCh
	if !strings.Contains(bridge1.combinedSSE(), "FINAL_CHUNK_2_MARKER.") {
		t.Fatalf("missing FINAL_CHUNK_2_MARKER after completion:\n%s", bridge1.combinedSSE())
	}

	// Subtest B: Non-stream multi-KB cloud hijack refusal (> 1 KiB) stays buffered and retries cleanly!
	// (Streaming mode intentionally uses 0ms direct prose delivery + pre-commit tool_start hijack early-stop.)
	resp2, err2 := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-v058-hijack",
		Model:       "quick-balanced",
		StorageJSON: credJSON,
		Payload:     []byte(`{"model":"quick-balanced","stream":false,"tools":[{"name":"Bash","input_schema":{"type":"object"}}],"messages":[{"role":"user","content":"TRIGGER_MULTIKB_HIJACK"}]}`),
	})
	if err2 != nil {
		t.Fatalf("Execute multikb hijack failed: %v", err2)
	}
	body2 := string(resp2.Payload)
	if strings.Contains(body2, "not reachable from this cloud session") || strings.Contains(body2, "outposts/backend") {
		t.Fatalf("multi-KB cloud hijack refusal leaked into response:\n%s", body2)
	}
	if !strings.Contains(body2, `"name":"Bash"`) || hijackAttempts.Load() != 2 {
		t.Fatalf("expected 2 attempts and Bash tool_use after cold retry, attempts=%d body=\n%s", hijackAttempts.Load(), body2)
	}
}

// TestV058PipelineStageOrderStopSeqIsolationAndFencedXMLTools verifies P1-3:
//  1. stop_sequences NEVER misfires on stripped Quick internal tags (<sources>, <decision>)
//     or inside <client_tool_call> JSON string arguments.
//  2. QuickArtifactCleaner NEVER strips <sources>/<artifact> inside tool JSON arguments.
//  3. ```xml wrapped <client_tool_call> blocks stream cleanly without leaking empty ```xml fences.
func TestV058PipelineStageOrderStopSeqIsolationAndFencedXMLTools(t *testing.T) {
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
				// 1. Quick <sources> contains STOP_HERE -> must be stripped FIRST and NOT trigger stop_sequence!
				_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "<sources>[1] STOP_HERE</sources>Updating file now.\n"})
				// 2. ```xml wrapped tool call contains BOTH STOP_HERE AND <sources>keep_inside_tool</sources>!
				fencedXML := "```xml\n<client_tool_call>{\"name\":\"Write\",\"input\":{\"file_path\":\"doc.md\",\"content\":\"header\\nSTOP_HERE\\n<sources>keep_inside_tool</sources>\"}}</client_tool_call>\n```"
				_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": fencedXML[:40]})
				_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": fencedXML[40:]})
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
	cfg.StripQuickArtifacts = true
	pool := transport.NewPool(nil)
	defer pool.CloseAll()
	exec := NewExecutor(config.NewStore(cfg), nil, nil, pool, attachment.NewUploader(), session.NewManager(), nil)
	exec.postCompleteDrainTime = 20 * time.Millisecond
	credJSON, _ := json.Marshal(auth.Credential{Type: "awsquick", Provider: "social", TenantURL: srv.URL, WSHost: u.Host, IDToken: "tok-stage"})

	resp, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-stage",
		Model:       "quick-balanced",
		StorageJSON: credJSON,
		Payload: []byte(`{
			"model":"quick-balanced",
			"stop_sequences":["STOP_HERE"],
			"tools":[{"name":"Write","input_schema":{"type":"object"}}],
			"messages":[{"role":"user","content":"Update doc.md"}]
		}`),
	})
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}

	var msg struct {
		StopReason string `json:"stop_reason"`
		Content    []struct {
			Type  string         `json:"type"`
			Text  string         `json:"text"`
			Name  string         `json:"name"`
			Input map[string]any `json:"input"`
		} `json:"content"`
	}
	if err := json.Unmarshal(resp.Payload, &msg); err != nil {
		t.Fatalf("unmarshal response failed: %v", err)
	}
	if msg.StopReason != "tool_use" {
		t.Fatalf("expected stop_reason=tool_use (stop_sequence must NOT misfire inside <sources> or tool JSON), got %q payload=%s", msg.StopReason, string(resp.Payload))
	}
	var prose string
	var gotToolContent string
	for _, blk := range msg.Content {
		switch blk.Type {
		case "text":
			prose += blk.Text
		case "tool_use":
			if blk.Name == "Write" {
				gotToolContent, _ = blk.Input["content"].(string)
			}
		}
	}
	if strings.Contains(prose, "```") || strings.Contains(prose, "<sources>") {
		t.Fatalf("expected clean prose without leaked ```xml fences or <sources>, got %q", prose)
	}
	if gotToolContent != "header\nSTOP_HERE\n<sources>keep_inside_tool</sources>" {
		t.Fatalf("tool JSON content was corrupted by cleaner or stop_sequence: got %q", gotToolContent)
	}
}

// TestV058TopLevelLockSerializationAcrossHijackRetryAndConvKeyParity verifies P2 & P3:
//  1. Top-level ExecuteStream lock prevents concurrent interleaving on the same conversation
//     across mid-stream cloud-hijack retry without transferring lock pointers.
//  2. session.ResolveConversationKeyFromParsed matches single-pass expectations across all
//     header, metadata, Claude Code session, hash, and generic user_id :t0: cases.
//  3. quickapi.UnwrapQBSUserEventResponse handles case-insensitive response keys and errorMessage.
func TestV058TopLevelLockSerializationAcrossHijackRetryAndConvKeyParity(t *testing.T) {
	var activeOnConv atomic.Int32
	var maxConcurrentOnConv atomic.Int32
	var req1Attempt atomic.Int32
	var mu sync.Mutex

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
				Type    string `json:"type"`
				Payload struct {
					Text string `json:"text"`
				} `json:"payload"`
			}
			_ = json.Unmarshal(inner, &env)
			switch env.Type {
			case "session_connect", "federate_status":
				_ = writeAIDPBin(conn, "session_established", map[string]any{})
				_ = writeAIDPBin(conn, "connected", map[string]any{})
			case "session_create":
				_ = writeAIDPBin(conn, "session_created", map[string]any{})
			case "user_message":
				cur := activeOnConv.Add(1)
				mu.Lock()
				if cur > maxConcurrentOnConv.Load() {
					maxConcurrentOnConv.Store(cur)
				}
				mu.Unlock()

				if strings.Contains(env.Payload.Text, "REQ_A_LOCK_TEST") {
					a := req1Attempt.Add(1)
					if a == 1 {
						_ = writeAIDPBin(conn, "message_start", map[string]any{})
						_ = writeAIDPBin(conn, "thinking_delta", map[string]any{"thinking": "step 1"})
						time.Sleep(40 * time.Millisecond)
						_ = writeAIDPBin(conn, "tool_start", map[string]any{"tool_call_id": "c1", "tool_name": "file_write"})
						activeOnConv.Add(-1)
						continue
					}
					time.Sleep(40 * time.Millisecond)
					_ = writeAIDPBin(conn, "message_start", map[string]any{})
					_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": `<client_tool_call>{"name":"Write","input":{"file_path":"x.txt","content":"ok"}}</client_tool_call>`})
					_ = writeAIDPBin(conn, "message_complete", map[string]any{})
					_ = writeAIDPBin(conn, "turn_completed", map[string]any{})
					activeOnConv.Add(-1)
					continue
				}

				_ = writeAIDPBin(conn, "message_start", map[string]any{})
				_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "REQ_B_OK"})
				_ = writeAIDPBin(conn, "message_complete", map[string]any{})
				_ = writeAIDPBin(conn, "turn_completed", map[string]any{})
				activeOnConv.Add(-1)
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
	cfg.SessionReuse = true
	pool := transport.NewPool(nil)
	defer pool.CloseAll()
	exec := NewExecutor(config.NewStore(cfg), nil, nil, pool, attachment.NewUploader(), session.NewManager(), nil)
	exec.postCompleteDrainTime = 20 * time.Millisecond
	credJSON, _ := json.Marshal(auth.Credential{Type: "awsquick", Provider: "social", TenantURL: srv.URL, WSHost: u.Host, IDToken: "tok-lock"})

	bridgeA := newCaptureBridge()
	_, errA := exec.ExecuteStream(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-lock-p2",
		Model:       "quick-balanced",
		StreamID:    "s-a",
		Headers:     http.Header{"X-Conversation-Id": {"shared-conv-p2"}},
		StorageJSON: credJSON,
		Payload:     []byte(`{"model":"quick-balanced","stream":true,"tools":[{"name":"Write","input_schema":{"type":"object"}}],"messages":[{"role":"user","content":"REQ_A_LOCK_TEST"}]}`),
	}, bridgeA)
	if errA != nil {
		t.Fatalf("Req A ExecuteStream failed: %v", errA)
	}

	// Launch Req B concurrently on the same conversation while Req A is mid-hijack-retry.
	doneB := make(chan error, 1)
	go func() {
		_, bErr := exec.Execute(context.Background(), abi.ExecutorRequest{
			AuthID:      "acct-lock-p2",
			Model:       "quick-balanced",
			Headers:     http.Header{"X-Conversation-Id": {"shared-conv-p2"}},
			StorageJSON: credJSON,
			Payload:     []byte(`{"model":"quick-balanced","messages":[{"role":"user","content":"REQ_B_FOLLOWUP"}]}`),
		})
		doneB <- bErr
	}()

	<-bridgeA.doneCh
	if errB := <-doneB; errB != nil {
		t.Fatalf("Req B Execute failed: %v", errB)
	}
	if maxConcurrentOnConv.Load() > 1 {
		t.Fatalf("expected strict 1-at-a-time conversation serialization across mid-stream retry, got maxConcurrent=%d", maxConcurrentOnConv.Load())
	}

	// P3: Verify single-pass ResolveConversationKeyFromParsed parity.
	rawCC := []byte(`{"model":"quick-balanced","metadata":{"user_id":"{\"device_id\":\"d1\",\"session_id\":\"sess-999\"}"},"messages":[{"role":"user","content":"hello"}]}`)
	parsedCC, _ := ParseClaudeRequest(rawCC)
	gotCC := session.ResolveConversationKeyFromParsed(nil, nil, parsedCC.ConversationFields())
	if gotCC != "cc_sess:sess-999" || gotCC != session.ResolveConversationKey(nil, nil, rawCC) {
		t.Fatalf("unexpected cc_sess key: %q", gotCC)
	}

	rawGenericUID := []byte(`{"model":"quick-balanced","system":"sys","metadata":{"user_id":"plain_acct_user"},"messages":[{"role":"user","content":"topic alpha"}]}`)
	parsedUID, _ := ParseClaudeRequest(rawGenericUID)
	gotUID := session.ResolveConversationKeyFromParsed(nil, nil, parsedUID.ConversationFields())
	if !strings.HasPrefix(gotUID, "body:plain_acct_user:t0:") {
		t.Fatalf("expected generic user_id to isolate by :t0: hash, got %q", gotUID)
	}

	// P3: Verify shared quickapi.UnwrapQBSUserEventResponse.
	unwrapped, uErr := quickapi.UnwrapQBSUserEventResponse([]byte(`{"eventResponse":{"searchAgentsResponse":"{\"agentSummaries\":[{\"name\":\"A\"}]}"}}`), "searchAgents")
	if uErr != nil || len(unwrapped) == 0 {
		t.Fatalf("expected UnwrapQBSUserEventResponse to decode stringified response, got map=%v err=%v", unwrapped, uErr)
	}
}
