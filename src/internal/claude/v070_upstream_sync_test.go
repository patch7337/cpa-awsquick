package claude

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/attachment"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/models"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
	"github.com/gorilla/websocket"
)

// TestV070UpstreamSyncSoftRefusalColdRetryDowngradesEffort pins the upstream aws-quick2api
// Stage 4 contract: the single 1-shot cold retry after an uncommitted cloud-tool hijack /
// persona soft refusal must run at thinking_effort=low, regardless of the configured
// default_thinking_effort.
func TestV070UpstreamSyncSoftRefusalColdRetryDowngradesEffort(t *testing.T) {
	var (
		mu      sync.Mutex
		efforts []string
	)
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			_, data, err := conn.ReadMessage()
			if err != nil {
				return
			}
			f, ok := decodeAIDPClientFrame(data)
			if !ok {
				continue
			}
			switch f.Type {
			case "session_connect", "federate_status":
				_ = writeAIDPBin(conn, "session_established", map[string]any{})
				_ = writeAIDPBin(conn, "connected", map[string]any{})
			case "session_create":
				_ = writeAIDPBin(conn, "session_created", map[string]any{"session_id": f.SessionID})
			case "stop_generation":
				_ = writeAIDPBin(conn, "turn_completed", map[string]any{})
			case "user_message":
				var um map[string]any
				_ = json.Unmarshal(f.Payload, &um)
				eff, _ := um["thinking_effort"].(string)
				mu.Lock()
				efforts = append(efforts, eff)
				attempt := len(efforts)
				mu.Unlock()
				_ = writeAIDPBin(conn, "message_start", map[string]any{"resolved_model_id": "us.anthropic.claude-sonnet-5-5"})
				if attempt == 1 {
					// Matches tools.IsLikelySoftRefusal ("en no local terminal" fixture).
					_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "I don't have access to a local terminal — no device is currently connected here."})
					_ = writeAIDPBin(conn, "message_complete", map[string]any{})
					_ = writeAIDPBin(conn, "turn_completed", map[string]any{})
					continue
				}
				_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "Here is the answer in plain text."})
				_ = writeAIDPBin(conn, "turn_usage", map[string]any{"resolved_model_id": "us.anthropic.claude-sonnet-5-5", "input_tokens": 10, "output_tokens": 5})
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
	cfg.DefaultThinkingEffort = "high"
	store := config.NewStore(cfg)
	pool := transport.NewPool(nil)
	defer pool.CloseAll()
	exec := NewExecutor(store, models.NewProvider(store), nil, pool, attachment.NewUploader(), session.NewManager(), nil)
	exec.postCompleteDrainTime = 20 * time.Millisecond

	credJSON, _ := json.Marshal(auth.Credential{
		Type:      "awsquick",
		Provider:  "social",
		WSHost:    u.Host,
		TenantURL: srv.URL,
		IDToken:   "tok-upstream-sync-effort",
		ExpiresAt: time.Now().Add(time.Hour),
	})
	rawReq, _ := json.Marshal(map[string]any{
		"model":    "quick-balanced",
		"stream":   true,
		"messages": []map[string]any{{"role": "user", "content": "list the files in my workspace"}},
		"tools": []map[string]any{
			{"name": "Bash", "description": "Run a shell command", "input_schema": map[string]any{"type": "object", "properties": map[string]any{"command": map[string]any{"type": "string"}}, "required": []string{"command"}}},
		},
	})

	bridge := newCaptureBridge()
	if _, err := exec.ExecuteStream(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-upstream-sync-effort",
		Model:       "quick-balanced",
		StreamID:    "stream-upstream-sync-effort",
		StorageJSON: credJSON,
		Payload:     rawReq,
	}, bridge); err != nil {
		t.Fatalf("ExecuteStream failed: %v", err)
	}
	select {
	case <-bridge.doneCh:
	case <-time.After(5 * time.Second):
		bridge.mu.Lock()
		t.Fatalf("timed out waiting for SSE stream completion; efforts=%v logs=\n%s", efforts, strings.Join(bridge.logs, "\n"))
	}
	if bridge.err != nil {
		t.Fatalf("expected clean SSE close, got err=%v", bridge.err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(efforts) != 2 {
		t.Fatalf("expected 2 attempts (1 soft refusal + 1 cold retry), got efforts=%v sse=\n%s", efforts, bridge.combinedSSE())
	}
	if efforts[0] != "high" {
		t.Fatalf("attempt 1 must honor default_thinking_effort=high, got %q", efforts[0])
	}
	if efforts[1] != "low" {
		t.Fatalf("cold retry must downgrade to thinking_effort=low (upstream Stage 4 overrideThinkingEffort), got %q", efforts[1])
	}
}

// TestV070UpstreamSyncWebSearchSuppressedWithClientTools pins the upstream aws-quick2api
// effectiveWebSearch contract: with active client tools and no native web_search tool, the
// outbound user_message must carry web_search_enabled=false even when web_search_enabled is
// configured true (cloud web_search conflicts with the client tool bridge); a native
// web_search tool forces it back on.
func TestV070UpstreamSyncWebSearchSuppressedWithClientTools(t *testing.T) {
	var (
		mu   sync.Mutex
		vals []bool
	)
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			_, data, err := conn.ReadMessage()
			if err != nil {
				return
			}
			f, ok := decodeAIDPClientFrame(data)
			if !ok {
				continue
			}
			switch f.Type {
			case "session_connect", "federate_status":
				_ = writeAIDPBin(conn, "session_established", map[string]any{})
				_ = writeAIDPBin(conn, "connected", map[string]any{})
			case "session_create":
				_ = writeAIDPBin(conn, "session_created", map[string]any{"session_id": f.SessionID})
			case "user_message":
				var um map[string]any
				_ = json.Unmarshal(f.Payload, &um)
				mu.Lock()
				vals = append(vals, um["web_search_enabled"] == true)
				mu.Unlock()
				_ = writeAIDPBin(conn, "message_start", map[string]any{"resolved_model_id": "us.anthropic.claude-sonnet-5-5"})
				_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "Done."})
				_ = writeAIDPBin(conn, "turn_usage", map[string]any{"resolved_model_id": "us.anthropic.claude-sonnet-5-5", "input_tokens": 10, "output_tokens": 5})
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
	cfg.WebSearchEnabled = true
	store := config.NewStore(cfg)
	pool := transport.NewPool(nil)
	defer pool.CloseAll()
	exec := NewExecutor(store, models.NewProvider(store), nil, pool, attachment.NewUploader(), session.NewManager(), nil)
	exec.postCompleteDrainTime = 20 * time.Millisecond

	credJSON, _ := json.Marshal(auth.Credential{
		Type:      "awsquick",
		Provider:  "social",
		WSHost:    u.Host,
		TenantURL: srv.URL,
		IDToken:   "tok-upstream-sync-websearch",
		ExpiresAt: time.Now().Add(time.Hour),
	})
	run := func(name, streamID string, tools []map[string]any) {
		t.Helper()
		rawReq, _ := json.Marshal(map[string]any{
			"model":    "quick-balanced",
			"stream":   true,
			"messages": []map[string]any{{"role": "user", "content": "what is the latest release of Go?"}},
			"tools":    tools,
		})
		bridge := newCaptureBridge()
		if _, err := exec.ExecuteStream(context.Background(), abi.ExecutorRequest{
			AuthID:      "acct-upstream-sync-websearch",
			Model:       "quick-balanced",
			StreamID:    streamID,
			StorageJSON: credJSON,
			Payload:     rawReq,
		}, bridge); err != nil {
			t.Fatalf("%s: ExecuteStream failed: %v", name, err)
		}
		select {
		case <-bridge.doneCh:
		case <-time.After(5 * time.Second):
			bridge.mu.Lock()
			t.Fatalf("%s: timed out; vals=%v logs=\n%s", name, vals, strings.Join(bridge.logs, "\n"))
		}
		if bridge.err != nil {
			t.Fatalf("%s: expected clean SSE close, got err=%v", name, bridge.err)
		}
	}
	bashSchema := map[string]any{"type": "object", "properties": map[string]any{"command": map[string]any{"type": "string"}}, "required": []string{"command"}}

	// Case 1: client tools present, no native web_search -> cloud web_search suppressed.
	run("client-tools", "stream-ws-client-tools", []map[string]any{
		{"name": "Bash", "description": "Run a shell command", "input_schema": bashSchema},
	})
	// Case 2: native web_search tool forces cloud web_search on regardless of client tools.
	run("native-websearch", "stream-ws-native", []map[string]any{
		{"name": "Bash", "description": "Run a shell command", "input_schema": bashSchema},
		{"name": "web_search_20250305", "type": "web_search_20250305", "name_max_length": 250, "input_schema": bashSchema},
	})
	// Case 3: no tools at all -> configured web_search_enabled honored.
	run("no-tools", "stream-ws-no-tools", nil)

	mu.Lock()
	defer mu.Unlock()
	if len(vals) != 3 {
		t.Fatalf("expected 3 outbound user_message frames, got %d vals=%v", len(vals), vals)
	}
	if vals[0] {
		t.Fatalf("client-tools: web_search_enabled must be false when client tools are active, got true")
	}
	if !vals[1] {
		t.Fatalf("native-websearch: web_search_enabled must be true when a native web_search tool is declared, got false")
	}
	if !vals[2] {
		t.Fatalf("no-tools: web_search_enabled must honor configured true, got false")
	}
}
