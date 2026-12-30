package claude

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	"github.com/cpa-awsquick/cpa-awsquick/internal/promptdiet"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
	"github.com/gorilla/websocket"
)

func TestMapThinkingEffort(t *testing.T) {
	cfg := config.Default()
	cases := []struct {
		name      string
		thinking  *ThinkingSpec
		outputCfg *OutputConfigSpec
		want      string
	}{
		{"disabled", &ThinkingSpec{Type: "disabled"}, &OutputConfigSpec{Effort: "max"}, "off"},
		{"effort_max", &ThinkingSpec{Type: "adaptive"}, &OutputConfigSpec{Effort: "max"}, "max"},
		{"budget_low", &ThinkingSpec{Type: "enabled", BudgetTokens: 2048}, nil, "low"},
		{"budget_med", &ThinkingSpec{Type: "enabled", BudgetTokens: 8192}, nil, "medium"},
		{"budget_high", &ThinkingSpec{Type: "enabled", BudgetTokens: 24576}, nil, "high"},
		{"budget_max", &ThinkingSpec{Type: "enabled", BudgetTokens: 65536}, nil, "max"},
		{"omitted_uses_cfg", nil, nil, "medium"},
	}
	for _, tc := range cases {
		if got := MapThinkingEffort(tc.thinking, tc.outputCfg, cfg); got != tc.want {
			t.Fatalf("%s: got %q want %q", tc.name, got, tc.want)
		}
	}
}

func TestCountTokensOffline(t *testing.T) {
	req := abi.ExecutorRequest{
		Payload: []byte(`{
			"model":"quick-smart",
			"system":"You are helpful.",
			"messages":[{"role":"user","content":[{"type":"text","text":"Analyze this image"},{"type":"image","source":{"type":"base64","media_type":"image/png","data":"AQID"}}]}],
			"tools":[{"name":"read_file","description":"read","input_schema":{"type":"object"}}]
		}`),
	}
	resp, err := CountTokens(context.Background(), req)
	if err != nil {
		t.Fatalf("CountTokens err: %v", err)
	}
	var out map[string]int
	if json.Unmarshal(resp.Payload, &out) != nil || out["input_tokens"] < 1500 {
		t.Fatalf("unexpected token count: %s", string(resp.Payload))
	}
}

type captureBridge struct {
	mu      sync.Mutex
	chunks  []string
	logs    []string
	closed  bool
	err     *abi.Error
	doneCh  chan struct{}
	emitErr error
}

func newCaptureBridge() *captureBridge {
	return &captureBridge{doneCh: make(chan struct{})}
}

func (b *captureBridge) StreamEmit(_ string, payload []byte, _ *abi.Error) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.emitErr != nil {
		return b.emitErr
	}
	b.chunks = append(b.chunks, string(payload))
	return nil
}

func (b *captureBridge) StreamClose(_ string, detail *abi.Error) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.closed {
		b.closed = true
		b.err = detail
		close(b.doneCh)
	}
	return nil
}

func (b *captureBridge) Log(level, msg string, _ map[string]any) {
	b.mu.Lock()
	b.logs = append(b.logs, level+":"+msg)
	b.mu.Unlock()
}

func (b *captureBridge) AuthList() ([]abi.HostAuthFileEntry, error) { return nil, nil }
func (b *captureBridge) AuthGet(string) (abi.HostAuthGetResponse, error) {
	return abi.HostAuthGetResponse{}, nil
}
func (b *captureBridge) AuthSave(string, []byte) error { return nil }
func (b *captureBridge) ContextDone(string) (abi.HostContextDoneResponse, error) {
	return abi.HostContextDoneResponse{}, nil
}
func (b *captureBridge) ContextWait(string, int64) (abi.HostContextWaitResponse, error) {
	return abi.HostContextWaitResponse{}, abi.NewError(abi.ErrorCodeNotImplemented, "unsupported", 501)
}

func (b *captureBridge) combinedSSE() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return strings.Join(b.chunks, "")
}

func (b *captureBridge) snapshotLogs() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.logs...)
}

func decodeAIDPClientFrame(data []byte) (transport.Frame, bool) {
	if len(data) == 0 || data[0] != '{' {
		return transport.Frame{}, false
	}
	inner, ok, err := eventstream.DecodeEnvelopePayload(data)
	if err != nil || !ok {
		return transport.Frame{}, false
	}
	var f transport.Frame
	if json.Unmarshal(inner, &f) != nil {
		return transport.Frame{}, false
	}
	return f, true
}

func writeAIDPBin(c *websocket.Conn, typ string, payload any) error {
	inner, err := json.Marshal(map[string]any{"type": typ, "payload": payload})
	if err != nil {
		return err
	}
	env, err := json.Marshal(map[string]string{"payload": base64.StdEncoding.EncodeToString(inner)})
	if err != nil {
		return err
	}
	wire := eventstream.EncodeMessage(map[string]string{
		":message-type": "event",
		":event-type":   "rawOutputEvent",
		":content-type": "application/json",
	}, env)
	return c.WriteMessage(websocket.BinaryMessage, wire)
}

func writeGatewayCBORBin(c *websocket.Conn, inner map[string]any) error {
	b, err := json.Marshal(inner)
	if err != nil {
		return err
	}
	cborBody, err := eventstream.EncodeCBOR(map[string]any{"payload": b})
	if err != nil {
		return err
	}
	wire := eventstream.EncodeMessage(map[string]string{
		":message-type": "event",
		":event-type":   "rawOutputEvent",
		":content-type": eventstream.ContentTypeCBOR,
	}, cborBody)
	return c.WriteMessage(websocket.BinaryMessage, wire)
}

func TestExecuteStreamEndToEndToolsThinkingAutoRefusalAnd401Retry(t *testing.T) {
	var (
		mu             sync.Mutex
		refusals       []string
		gotSessionCrea bool
		gotUserMsg     map[string]any
		dialAttempts   atomic.Int32
	)

	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oidc/token":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"accessToken":  "acc-fresh",
				"refreshToken": "ref-fresh",
				"idToken":      "id-fresh",
				"expiresIn":    3600,
			})
		case "/integration/quick-work/user-info":
			_ = json.NewEncoder(w).Encode(map[string]any{"actorArn": "arn:aws:quicksight:us-east-1:111:user/u"})
		case "/streaming/quickwork-chat-bidirectional-stream":
			if dialAttempts.Add(1) == 1 && r.URL.Query().Get("token") == "id-expired" {
				http.Error(w, "expired token", http.StatusUnauthorized)
				return
			}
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
				case "federate_status":
					_ = writeAIDPBin(conn, "session_established", map[string]any{})
					_ = writeAIDPBin(conn, "connected", map[string]any{})
				case "session_create":
					mu.Lock()
					gotSessionCrea = true
					mu.Unlock()
					_ = writeAIDPBin(conn, "session_created", map[string]any{"session_id": f.SessionID})
				case "user_message":
					var um map[string]any
					_ = json.Unmarshal(f.Payload, &um)
					mu.Lock()
					gotUserMsg = um
					mu.Unlock()
					// Inject 3 native blocking RPCs BEFORE returning answer.
					_ = writeAIDPBin(conn, "tool_call", map[string]any{"tool_call_id": "ntc-1", "name": "bash", "arguments": map[string]any{"cmd": "id"}})
					_ = writeAIDPBin(conn, "credential_request", map[string]any{"request_id": "creq-1"})
					_ = writeAIDPBin(conn, "approval_requested", map[string]any{"_sncs": map[string]any{"connectorId": "c1", "actionId": "a1", "sessionId": "s1"}})
				case "tool_result", "credential_response", "permission_denied":
					mu.Lock()
					refusals = append(refusals, f.Type)
					count := len(refusals)
					mu.Unlock()
					if count == 3 {
						_ = writeAIDPBin(conn, "message_start", map[string]any{})
						_ = writeAIDPBin(conn, "thinking_delta", map[string]any{"delta": "Reasoning..."})
						_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "Let me read it.\n<client_tool_call>{\"name\":\"read_file\",\"input\":{\"path\":\"go.mod\"}}</client_tool_call>"})
						_ = writeAIDPBin(conn, "turn_usage", map[string]any{"input_tokens": 110, "output_tokens": 42, "cache_read_input_tokens": 15})
						_ = writeAIDPBin(conn, "message_complete", map[string]any{})
					}
				}
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.WSHost = u.Host
	cfg.TenantURL = srv.URL
	cfg.OAuthOIDCBaseURL = srv.URL + "/oidc"

	store := config.NewStore(cfg)
	bridge := newCaptureBridge()
	authMgr := auth.NewManager(store, bridge)
	pool := transport.NewPool(bridge.Log)
	defer pool.CloseAll()
	exec := NewExecutor(store, models.NewProvider(store), authMgr, pool, nil, session.NewManager(), bridge)

	credJSON, _ := json.Marshal(auth.Credential{
		Type:         "awsquick",
		Provider:     "social",
		ClientID:     "cid-1",
		TenantURL:    srv.URL,
		WSHost:       u.Host,
		OIDCEndpoint: srv.URL + "/oidc",
		IDToken:      "id-expired",
		AccessToken:  "acc-old",
		RefreshToken: "ref-0",
		ExpiresAt:    time.Now().Add(time.Hour),
	})

	reqBody := []byte(`{
		"model":"quick-smart",
		"stream":true,
		"thinking":{"type":"enabled","budget_tokens":8192},
		"messages":[{"role":"user","content":"Read go.mod please"}],
		"tools":[{"name":"read_file","description":"Reads a file","input_schema":{"type":"object","properties":{"path":{"type":"string"}}}}]
	}`)

	_, err := exec.ExecuteStream(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-1",
		StreamID:    "str-1",
		Model:       "quick-smart",
		StorageJSON: credJSON,
		Payload:     reqBody,
	}, bridge)
	if err != nil {
		t.Fatalf("ExecuteStream err: %v", err)
	}

	select {
	case <-bridge.doneCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for stream close")
	}
	if bridge.err != nil {
		t.Fatalf("unexpected stream error: %v", bridge.err)
	}

	mu.Lock()
	defer mu.Unlock()
	if !gotSessionCrea || len(refusals) != 3 {
		t.Fatalf("expected session_create and 3 auto-refusals, got sessionCreate=%v refusals=%v", gotSessionCrea, refusals)
	}
	if gotUserMsg["send_origin"] != "programmatic" || gotUserMsg["had_physical_input"] != false {
		t.Fatalf("expected clean API send_origin/had_physical_input, got %+v", gotUserMsg)
	}
	if _, hasInc := gotUserMsg["incognito"]; hasInc {
		t.Fatalf("expected incognito omitted by default, got %v", gotUserMsg["incognito"])
	}
	if _, hasDeskCap := gotUserMsg["acp_first_text"]; hasDeskCap {
		t.Fatalf("expected desktop capability flags omitted when OutpostID is empty")
	}

	sse := bridge.combinedSSE()
	for _, want := range []string{
		`"type":"thinking"`,
		`Reasoning...`,
		`"type":"tool_use"`,
		`"name":"read_file"`,
		`"stop_reason":"tool_use"`,
		`"input_tokens":110`,
	} {
		if !strings.Contains(sse, want) {
			t.Fatalf("SSE output missing %q:\n%s", want, sse)
		}
	}
}

func TestPromptVerbatimIncognitoFallbackAndTransientRetry(t *testing.T) {
	var (
		mu          sync.Mutex
		sawTexts    []string
		sawCustom   []string
		msgAttempts atomic.Int32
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
			case "federate_status":
				_ = writeAIDPBin(conn, "session_established", map[string]any{})
				_ = writeAIDPBin(conn, "connected", map[string]any{})
			case "user_message":
				n := msgAttempts.Add(1)
				var um map[string]any
				_ = json.Unmarshal(f.Payload, &um)
				mu.Lock()
				if txt, ok := um["text"].(string); ok {
					sawTexts = append(sawTexts, txt)
				}
				cp, _ := um["custom_prompt"].(string)
				sawCustom = append(sawCustom, cp)
				mu.Unlock()
				switch n {
				case 1:
					// Reject explicit incognito.
					_ = writeAIDPBin(conn, "error", map[string]any{"code": "INCOGNITO_CHANGE_REFUSED", "message": "incognito rejected"})
				case 2:
					// Transient drop before first business event.
					_ = conn.Close()
					return
				default:
					_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "clean-ok"})
					_ = writeAIDPBin(conn, "message_complete", map[string]any{})
				}
			}
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.Incognito = true
	cfg.SystemPromptMode = "custom_prompt"
	cfg.WSHost = u.Host
	store := config.NewStore(cfg)
	pool := transport.NewPool(nil)
	defer pool.CloseAll()
	exec := NewExecutor(store, models.NewProvider(store), nil, pool, nil, session.NewManager(), nil)

	credJSON, _ := json.Marshal(auth.Credential{
		Type:      "awsquick",
		Provider:  "social",
		WSHost:    u.Host,
		IDToken:   "tok-1",
		ExpiresAt: time.Now().Add(time.Hour),
	})
	reqPayload := []byte(`{
		"model":"quick-fast",
		"system":"You are Claude Code, Anthropic's official CLI.\nx-anthropic-billing-header: strip-me\nKeep <claude_instructions>ok</claude_instructions>.",
		"messages":[{"role":"user","content":"Check <system-reminder>keep verbatim</system-reminder>"}]
	}`)

	resp, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-v",
		Model:       "quick-fast",
		StorageJSON: credJSON,
		Payload:     reqPayload,
	})
	if err != nil {
		t.Fatalf("Execute failed after incognito downgrade + transient retry: %v", err)
	}
	if !strings.Contains(string(resp.Payload), "clean-ok") {
		t.Fatalf("unexpected response payload: %s", string(resp.Payload))
	}

	mu.Lock()
	firstPrompt := sawTexts[0]
	firstCustom := sawCustom[0]
	mu.Unlock()
	if strings.Contains(firstCustom, "strip-me") || strings.Contains(firstPrompt, "strip-me") {
		t.Fatalf("expected billing header stripped from prompt")
	}
	for _, verbatim := range []string{"You are Claude Code", "<claude_instructions>ok</claude_instructions>"} {
		if !strings.Contains(firstCustom, verbatim) {
			t.Fatalf("expected %q preserved verbatim in custom_prompt without neutralization, got:\n%s", verbatim, firstCustom)
		}
	}
	if !strings.Contains(firstPrompt, "<system-reminder>keep verbatim</system-reminder>") {
		t.Fatalf("expected user reminder preserved verbatim in text without neutralization, got:\n%s", firstPrompt)
	}
}

func TestConcurrentSameAccountMissingThreadIDAndUserIDIsolation(t *testing.T) {
	var connCounter atomic.Int32
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		cid := connCounter.Add(1)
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
			case "federate_status":
				_ = writeAIDPBin(conn, "session_established", map[string]any{})
				_ = writeAIDPBin(conn, "connected", map[string]any{})
			case "user_message":
				var um map[string]any
				_ = json.Unmarshal(f.Payload, &um)
				txt, _ := um["text"].(string)
				tag := "A"
				if strings.Contains(txt, "REQ_B") {
					tag = "B"
				}
				// Omit thread_id and session_id intentionally to prove isolated WS delivery!
				_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": fmt.Sprintf("conn%d:%s", cid, tag)})
				_ = writeAIDPBin(conn, "message_complete", map[string]any{})
			}
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.WSHost = u.Host
	store := config.NewStore(cfg)
	pool := transport.NewPool(nil)
	defer pool.CloseAll()
	exec := NewExecutor(store, models.NewProvider(store), nil, pool, nil, session.NewManager(), nil)

	credJSON, _ := json.Marshal(auth.Credential{
		Type:      "awsquick",
		Provider:  "social",
		WSHost:    u.Host,
		IDToken:   "tok-shared",
		ExpiresAt: time.Now().Add(time.Hour),
	})

	var wg sync.WaitGroup
	outs := make([]string, 2)
	errs := make([]error, 2)
	for idx, marker := range []string{"REQ_A", "REQ_B"} {
		wg.Add(1)
		go func(i int, m string) {
			defer wg.Done()
			bridge := newCaptureBridge()
			_, err := exec.ExecuteStream(context.Background(), abi.ExecutorRequest{
				AuthID:      "shared-acct",
				StreamID:    fmt.Sprintf("stream-%d", i),
				Model:       "quick-smart",
				StorageJSON: credJSON,
				Payload:     []byte(fmt.Sprintf(`{"model":"quick-smart","stream":true,"metadata":{"user_id":"same-user"},"messages":[{"role":"user","content":"%s"}]}`, m)),
			}, bridge)
			if err != nil {
				errs[i] = err
				return
			}
			select {
			case <-bridge.doneCh:
			case <-time.After(5 * time.Second):
				errs[i] = errors.New("timeout waiting for stream")
				return
			}
			outs[i] = bridge.combinedSSE()
		}(idx, marker)
	}
	wg.Wait()

	for i, e := range errs {
		if e != nil {
			t.Fatalf("parallel req %d failed: %v", i, e)
		}
	}
	if !strings.Contains(outs[0], ":A") || !strings.Contains(outs[1], ":B") {
		t.Fatalf("parallel streams cross-talked or dropped frames:\nout0=%s\nout1=%s", outs[0], outs[1])
	}
}

func TestChunkedFrameLiveFencedToolAndStopSequence(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	var mode atomic.Int32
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
			case "federate_status":
				_ = writeAIDPBin(conn, "session_established", map[string]any{})
				_ = writeAIDPBin(conn, "connected", map[string]any{})
			case "user_message":
				if mode.Load() == 0 {
					fullFrame := `{"type":"text_delta","payload":{"delta":"Checking now.\n\n` + "```json\\n{\\\"name\\\":\\\"read_file\\\",\\\"input\\\":{\\\"path\\\":\\\"main.go\\\"}}\\n```" + `\n"}}`
					mid := len(fullFrame) / 2
					_ = writeAIDPBin(conn, "_chunked_frame", map[string]any{"chunk_id": "ck1", "chunk_index": 0, "total_chunks": 2, "data": fullFrame[:mid]})
					_ = writeAIDPBin(conn, "_chunked_frame", map[string]any{"chunk_id": "ck1", "chunk_index": 1, "total_chunks": 2, "data": fullFrame[mid:]})
					_ = writeAIDPBin(conn, "message_complete", map[string]any{})
				} else {
					_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "AlphaSTOPGamma"})
					_ = writeAIDPBin(conn, "message_complete", map[string]any{})
				}
			}
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.WSHost = u.Host
	store := config.NewStore(cfg)
	pool := transport.NewPool(nil)
	defer pool.CloseAll()
	exec := NewExecutor(store, models.NewProvider(store), nil, pool, nil, session.NewManager(), nil)

	credJSON, _ := json.Marshal(auth.Credential{Type: "awsquick", Provider: "social", WSHost: u.Host, IDToken: "tok", ExpiresAt: time.Now().Add(time.Hour)})

	// 1. Live streamed chunked frame + fenced JSON tool extraction
	b1 := newCaptureBridge()
	_, err := exec.ExecuteStream(context.Background(), abi.ExecutorRequest{
		AuthID: "acct-chunk", StreamID: "s-chunk", Model: "quick-smart", StorageJSON: credJSON,
		Payload: []byte(`{"model":"quick-smart","stream":true,"messages":[{"role":"user","content":"Check"}],"tools":[{"name":"read_file","input_schema":{"type":"object"}}]}`),
	}, b1)
	if err != nil {
		t.Fatalf("chunked ExecuteStream err: %v", err)
	}
	<-b1.doneCh
	sse1 := b1.combinedSSE()
	if !strings.Contains(sse1, "Checking now.") || !strings.Contains(sse1, `"type":"tool_use"`) || !strings.Contains(sse1, `"name":"read_file"`) || !strings.Contains(sse1, "main.go") || !strings.Contains(sse1, `"stop_reason":"tool_use"`) {
		t.Fatalf("unexpected chunked + live fenced tool SSE:\n%s", sse1)
	}

	// 2. Stop sequence truncation
	mode.Store(1)
	resp2, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID: "acct-stop", Model: "quick-fast", StorageJSON: credJSON,
		Payload: []byte(`{"model":"quick-fast","stop_sequences":["STOP"],"messages":[{"role":"user","content":"Go"}]}`),
	})
	if err != nil {
		t.Fatalf("stop_sequences Execute err: %v", err)
	}
	if !strings.Contains(string(resp2.Payload), `"text":"Alpha"`) || !strings.Contains(string(resp2.Payload), `"stop_reason":"stop_sequence"`) || strings.Contains(string(resp2.Payload), "Gamma") {
		t.Fatalf("unexpected stop sequence output: %s", string(resp2.Payload))
	}
}

func TestTimeoutsIgnorePongAndClientDisconnectAborts(t *testing.T) {
	// cancelSeen is closed (once) by the mock server when stop_generation arrives; the test waits
	// on it instead of sleeping a fixed interval for the async cancel-drain goroutine.
	cancelSeen := make(chan struct{})
	var cancelOnce sync.Once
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
			case "federate_status":
				_ = writeAIDPBin(conn, "session_established", map[string]any{})
				_ = writeAIDPBin(conn, "connected", map[string]any{})
			case "stop_generation":
				cancelOnce.Do(func() { close(cancelSeen) })
			case "user_message":
				// Continuously emit pong and keepalive frames to verify business-frame timer ignores both.
				go func() {
					for i := 0; i < 15; i++ {
						ft := "pong"
						if i%2 == 1 {
							ft = "keepalive"
						}
						if err := writeAIDPBin(conn, ft, map[string]any{"timestamp": i}); err != nil {
							return
						}
						time.Sleep(25 * time.Millisecond)
					}
				}()
			}
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.WSHost = u.Host
	store := config.NewStore(cfg)
	pool := transport.NewPool(nil)
	defer pool.CloseAll()
	exec := NewExecutor(store, models.NewProvider(store), nil, pool, nil, session.NewManager(), nil)
	exec.firstEventTimeoutOverride = 120 * time.Millisecond

	credJSON, _ := json.Marshal(auth.Credential{Type: "awsquick", Provider: "social", WSHost: u.Host, IDToken: "tok", ExpiresAt: time.Now().Add(time.Hour)})

	start := time.Now()
	_, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID: "acct-to", Model: "quick-fast", StorageJSON: credJSON,
		Payload: []byte(`{"model":"quick-fast","messages":[{"role":"user","content":"Hang"}]}`),
	})
	elapsed := time.Since(start)
	if err == nil || elapsed > 2*time.Second {
		t.Fatalf("expected fast first-event timeout ignoring pong frames, elapsed=%s err=%v", elapsed, err)
	}

	// Client ctx cancel must abort promptly without waiting for timeout.
	exec.firstEventTimeoutOverride = 5 * time.Second
	ctxCancel, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	cStart := time.Now()
	_, cErr := exec.ExecuteStream(ctxCancel, abi.ExecutorRequest{
		AuthID: "acct-cancel", StreamID: "s-cancel", Model: "quick-fast", StorageJSON: credJSON,
		Payload: []byte(`{"model":"quick-fast","stream":true,"messages":[{"role":"user","content":"Cancel me"}]}`),
	}, newCaptureBridge())
	if cErr == nil || time.Since(cStart) > time.Second {
		t.Fatalf("expected quick abort on client cancel, elapsed=%s err=%v", time.Since(cStart), cErr)
	}
	select {
	case <-cancelSeen:
	case <-time.After(2 * time.Second):
		t.Fatal("expected stop_generation sent on client cancel")
	}
}

func TestGatewayCBORAndDeltaSystemChangeAndGuardrail(t *testing.T) {
	var (
		mu               sync.Mutex
		sawPaths         []string
		sawThreads       []string
		sawUserPrompts   []string
		sawCustomPrompts []string
		turnNum          atomic.Int32
	)
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		sawPaths = append(sawPaths, r.URL.Path)
		mu.Unlock()
		if !strings.HasPrefix(r.URL.Path, config.DefaultGatewayWSPath) {
			http.NotFound(w, r)
			return
		}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		sd := eventstream.StreamDecoder{Tolerant: true}
		for {
			_, data, err := conn.ReadMessage()
			if err != nil {
				return
			}
			msgs, _ := sd.Feed(data)
			for _, msg := range msgs {
				cval, err := eventstream.DecodeCBOR(msg.Payload)
				if err != nil {
					continue
				}
				cm, _ := cval.(map[string]any)
				inner, _ := cm["payload"].([]byte)
				var f transport.Frame
				_ = json.Unmarshal(inner, &f)
				switch f.Type {
				case "federate_status":
					_ = writeGatewayCBORBin(conn, map[string]any{"type": "session_established", "payload": map[string]any{}})
				case "user_message":
					var um map[string]any
					_ = json.Unmarshal(f.Payload, &um)
					mu.Lock()
					if tid, _ := um["thread_id"].(string); tid != "" {
						sawThreads = append(sawThreads, tid)
					}
					if txt, _ := um["text"].(string); txt != "" {
						sawUserPrompts = append(sawUserPrompts, txt)
					}
					cp, _ := um["custom_prompt"].(string)
					sawCustomPrompts = append(sawCustomPrompts, cp)
					mu.Unlock()
					n := turnNum.Add(1)
					if n <= 2 {
						_ = writeGatewayCBORBin(conn, map[string]any{"type": "text_delta", "payload": map[string]any{"delta": fmt.Sprintf("gw-turn-%d", n)}})
						_ = writeGatewayCBORBin(conn, map[string]any{"type": "message_complete", "payload": map[string]any{}})
					} else {
						_ = writeGatewayCBORBin(conn, map[string]any{"type": "guardrail_blocked", "payload": map[string]any{"message": "Policy block"}})
					}
				}
			}
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.SessionReuse = true
	cfg.SystemPromptMode = "custom_prompt"
	cfg.WSHost = u.Host
	store := config.NewStore(cfg)
	pool := transport.NewPool(nil)
	defer pool.CloseAll()
	exec := NewExecutor(store, models.NewProvider(store), nil, pool, nil, session.NewManager(), nil)

	credJSON, _ := json.Marshal(auth.Credential{
		Type:         "awsquick",
		Provider:     "gateway",
		WSHost:       u.Host,
		AWSAccountID: "123456789012",
		IDToken:      "gw-jwt",
		ExpiresAt:    time.Now().Add(time.Hour),
	})

	// Turn 1: sysA
	r1, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-gw",
		Model:       "quick-smart",
		StorageJSON: credJSON,
		Headers:     http.Header{"X-Conversation-Id": {"conv-gw-1"}},
		Payload:     []byte(`{"model":"quick-smart","system":"SYS_ALPHA","messages":[{"role":"user","content":"Hi 1"}]}`),
	})
	if err != nil || !strings.Contains(string(r1.Payload), "gw-turn-1") {
		t.Fatalf("Gateway Turn 1 failed: err=%v payload=%s", err, string(r1.Payload))
	}

	// Turn 2: matching prefix + changed system prompt (SYS_BETA) -> keeps ThreadID & sends ONLY delta turn + new system!
	r2, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-gw",
		Model:       "quick-smart",
		StorageJSON: credJSON,
		Headers:     http.Header{"X-Conversation-Id": {"conv-gw-1"}},
		Payload:     []byte(`{"model":"quick-smart","system":"SYS_BETA","messages":[{"role":"user","content":"Hi 1"},{"role":"assistant","content":"gw-turn-1"},{"role":"user","content":"Hi 2"}]}`),
	})
	if err != nil || !strings.Contains(string(r2.Payload), "gw-turn-2") {
		t.Fatalf("Gateway Turn 2 failed: err=%v payload=%s", err, string(r2.Payload))
	}

	// Turn 3: guardrail_blocked -> stop_reason: refusal
	r3, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-gw",
		Model:       "quick-smart",
		StorageJSON: credJSON,
		Payload:     []byte(`{"model":"quick-smart","messages":[{"role":"user","content":"Blocked?"}]}`),
	})
	if err != nil || !strings.Contains(string(r3.Payload), `"stop_reason":"refusal"`) {
		t.Fatalf("expected guardrail refusal response, got err=%v payload=%s", err, string(r3.Payload))
	}

	mu.Lock()
	defer mu.Unlock()
	if len(sawThreads) < 2 || sawThreads[0] != sawThreads[1] {
		t.Fatalf("expected Turn 1 & Turn 2 to reuse same ThreadID on system prompt change, got %v", sawThreads)
	}
	if strings.Contains(sawUserPrompts[1], "Hi 1") || !strings.Contains(sawUserPrompts[1], "Hi 2") || !strings.Contains(sawCustomPrompts[1], "SYS_BETA") {
		t.Fatalf("expected delta turn 2 to inject SYS_BETA via custom_prompt without re-sending Hi 1, text=%q custom=%q", sawUserPrompts[1], sawCustomPrompts[1])
	}
}

func TestClaudeCodePromptSeparationPreservesTaskAndRelayPrefix(t *testing.T) {
	var uploadCount atomic.Int32
	var capturedTexts []string
	var mu sync.Mutex
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/integration/") {
			uploadCount.Add(1)
			http.Error(w, `{"error":"unexpected attachment upload"}`, http.StatusBadRequest)
			return
		}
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
			case "federate_status":
				_ = writeAIDPBin(conn, "session_established", map[string]any{})
				_ = writeAIDPBin(conn, "connected", map[string]any{})
			case "user_message":
				var um map[string]any
				_ = json.Unmarshal(f.Payload, &um)
				txt, _ := um["text"].(string)
				mu.Lock()
				capturedTexts = append(capturedTexts, txt)
				mu.Unlock()
				_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "HTML_DONE"})
				_ = writeAIDPBin(conn, "message_complete", map[string]any{})
				_ = writeAIDPBin(conn, "turn_completed", map[string]any{})
			}
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.SystemPromptMode = "inline"
	cfg.WSHost = u.Host
	cfg.TenantURL = srv.URL
	cfg.MaxFrameBytes = 42000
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
		IDToken:   "tok-cc",
		ExpiresAt: time.Now().Add(time.Hour),
	})

	var bigTools []tools.ToolDecl
	for i := 0; i < 42; i++ {
		bigTools = append(bigTools, tools.ToolDecl{
			Name:        fmt.Sprintf("Tool_%02d", i),
			Description: strings.Repeat("Detailed tool schema description for caller execution. ", 8),
			InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string","description":"Target path"},"content":{"type":"string","description":"File body"}},"required":["file_path"]}`),
		})
	}
	userTask := "创建一个 HTML，内容是 SVG 绘制一个鹈鹕骑自行车的 2D 动画"
	hugeReminders := "<system-reminder>\n" + strings.Repeat("Rule line for project coding standards.\n", 1400) + "</system-reminder>\n\n<system-reminder>\nGit status clean.\n</system-reminder>"
	envSystemTurn := "# Environment\n- Primary working directory: D:\\Workspace\\demo\n" + strings.Repeat("# MCP Server Instructions\nDetails here.\n", 1500)

	rawReq, _ := json.Marshal(map[string]any{
		"model":  "quick-smart",
		"stream": false,
		"system": []map[string]any{
			{"type": "text", "text": "You are a Claude agent, built on Anthropic's Claude Agent SDK."},
			{"type": "text", "text": "Follow instructions accurately."},
		},
		"messages": []map[string]any{
			{
				"role": "user",
				"content": []map[string]any{
					{"type": "text", "text": hugeReminders},
					{"type": "text", "text": userTask},
				},
			},
			{
				"role":    "system",
				"content": envSystemTurn,
			},
		},
		"tools": bigTools,
	})

	resp, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-cc",
		Model:       "quick-smart",
		StorageJSON: credJSON,
		Payload:     rawReq,
	})
	if err != nil || !strings.Contains(string(resp.Payload), "HTML_DONE") {
		t.Fatalf("Execute failed: err=%v payload=%s", err, string(resp.Payload))
	}
	if uploadCount.Load() != 1 {
		t.Fatalf("expected exactly 1 failed context_part upload attempt before graceful chunk fallback, got %d", uploadCount.Load())
	}

	mu.Lock()
	allParts := append([]string(nil), capturedTexts...)
	mu.Unlock()
	if len(allParts) < 2 {
		t.Fatalf("expected large Claude Code turn to chunk across >=2 parts under default chunk fallback, got %d", len(allParts))
	}
	joined := strings.Join(allParts, "\n")
	lastPart := allParts[len(allParts)-1]

	if strings.Contains(joined, tools.RelayPromptOverride) {
		t.Fatalf("inline mode must not inject RelayPromptOverride framing")
	}
	if !strings.Contains(joined, "# Environment\n- Primary working directory: D:\\Workspace\\demo") {
		t.Fatalf("expected # Environment head preserved intact across chunks")
	}
	if !strings.Contains(lastPart, userTask) {
		t.Fatalf("expected exact userTask preserved verbatim in final chunk, got:\n%s", lastPart)
	}
	if !strings.Contains(lastPart, "wait for <caller_tool_result>") {
		t.Fatalf("expected wait instruction in tool interface on final chunk")
	}
}

func TestParseWSErrorFrameNestedAndFallback(t *testing.T) {
	nested := transport.Frame{
		Type:    "session_error",
		Raw:     json.RawMessage(`{"type":"session_error","statusCode":500,"detail":{"reason":"nested upstream reason"}}`),
		Payload: json.RawMessage(`{"error":{"code":"upstream_busy","message":"nested bus overloaded"}}`),
	}
	code, msg, status, _ := parseWSErrorFrame(nested)
	if code != "upstream_busy" || msg != "nested bus overloaded" || status != 500 {
		t.Fatalf("unexpected nested parse: code=%q msg=%q status=%d", code, msg, status)
	}

	unstructured := transport.Frame{
		Type:    "turn_failed",
		Raw:     json.RawMessage(`{"type":"turn_failed","weird_field":"Authorization: Bearer secret123","meta":42}`),
		Payload: json.RawMessage(`{}`),
	}
	code2, msg2, _, _ := parseWSErrorFrame(unstructured)
	if code2 != "" || !strings.HasPrefix(msg2, "turn_failed: ") || strings.Contains(msg2, "secret123") {
		t.Fatalf("unexpected redacted fallback snippet: code=%q msg=%q", code2, msg2)
	}
}

func TestCustomPromptPackingLargeClaudeCodeSystem(t *testing.T) {
	var uploadCount atomic.Int32
	var capturedText, capturedCustom string
	var mu sync.Mutex
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/integration/") {
			uploadCount.Add(1)
			http.Error(w, `{"error":"unexpected attachment upload"}`, http.StatusBadRequest)
			return
		}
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
			case "federate_status":
				_ = writeAIDPBin(conn, "session_established", map[string]any{})
				_ = writeAIDPBin(conn, "connected", map[string]any{})
			case "user_message":
				var um map[string]any
				_ = json.Unmarshal(f.Payload, &um)
				mu.Lock()
				capturedText, _ = um["text"].(string)
				capturedCustom, _ = um["custom_prompt"].(string)
				mu.Unlock()
				_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "CUSTOM_PACK_OK"})
				_ = writeAIDPBin(conn, "message_complete", map[string]any{})
			}
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.SystemPromptMode = "custom_prompt"
	cfg.WSHost = u.Host
	cfg.TenantURL = srv.URL
	cfg.MaxFrameBytes = config.DefaultMaxFrameBytes
	store := config.NewStore(cfg)
	pool := transport.NewPool(nil)
	defer pool.CloseAll()
	exec := NewExecutor(store, models.NewProvider(store), nil, pool, attachment.NewUploader(), session.NewManager(), nil)

	credJSON, _ := json.Marshal(auth.Credential{
		Type:      "awsquick",
		Provider:  "social",
		WSHost:    u.Host,
		TenantURL: srv.URL,
		IDToken:   "tok-cp",
		ExpiresAt: time.Now().Add(time.Hour),
	})

	var bigTools []tools.ToolDecl
	for i := 0; i < 42; i++ {
		bigTools = append(bigTools, tools.ToolDecl{
			Name:        fmt.Sprintf("Tool_%02d", i),
			Description: strings.Repeat("Detailed tool schema description for caller execution. ", 8),
			InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string","description":"Target path"},"content":{"type":"string","description":"File body"}},"required":["file_path"]}`),
		})
	}
	userTask := "创建一个 HTML，内容是 SVG 绘制一个鹈鹕骑自行车的 2D 动画"
	hugeReminders := "<system-reminder>\n" + strings.Repeat("Rule line for project coding standards.\n", 1400) + "</system-reminder>"
	envSystemTurn := "# Environment\n- Primary working directory: D:\\Workspace\\demo\n" + strings.Repeat("# MCP Server Instructions\nDetails here.\n", 1500)

	rawReq, _ := json.Marshal(map[string]any{
		"model":  "quick-smart",
		"stream": false,
		"system": []map[string]any{
			{"type": "text", "text": "You are a Claude agent, built on Anthropic's Claude Agent SDK."},
		},
		"messages": []map[string]any{
			{
				"role": "user",
				"content": []map[string]any{
					{"type": "text", "text": hugeReminders},
					{"type": "text", "text": userTask},
				},
			},
			{
				"role":    "system",
				"content": envSystemTurn,
			},
		},
		"tools": bigTools,
	})

	resp, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-cp",
		Model:       "quick-smart",
		StorageJSON: credJSON,
		Payload:     rawReq,
	})
	if err != nil || !strings.Contains(string(resp.Payload), "CUSTOM_PACK_OK") {
		t.Fatalf("Execute failed: err=%v payload=%s", err, string(resp.Payload))
	}
	if uploadCount.Load() != 0 {
		t.Fatalf("expected 0 user_prompt attachment uploads, got %d", uploadCount.Load())
	}

	mu.Lock()
	gotText := capturedText
	gotCustom := capturedCustom
	mu.Unlock()

	if gotText != userTask {
		t.Fatalf("expected um[text] to be clean user task %q, got:\n%s", userTask, gotText)
	}
	if gotCustom == "" || len(gotCustom) > 44000 {
		t.Fatalf("expected non-empty packed custom_prompt <= 44000 bytes, got len=%d", len(gotCustom))
	}
	if strings.Contains(gotCustom, tools.RelayPromptOverride) {
		t.Fatalf("packed custom_prompt must not contain RelayPromptOverride")
	}
	for _, want := range []string{
		"# Environment\n- Primary working directory: D:\\Workspace\\demo",
		"<caller_tool_interface",
		"Tool_00",
		"Tool_41",
	} {
		if !strings.Contains(gotCustom, want) {
			t.Fatalf("packed custom_prompt missing %q (len=%d)", want, len(gotCustom))
		}
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func TestMultiTurnHTMLWriteToolDeltaReuse(t *testing.T) {
	var (
		mu          sync.Mutex
		sawThreads  []string
		sawTexts    []string
		uploadCount atomic.Int32
		turnNum     atomic.Int32
	)
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/integration/") {
			uploadCount.Add(1)
			http.Error(w, `{"error":"unexpected attachment upload"}`, http.StatusBadRequest)
			return
		}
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
			case "federate_status":
				_ = writeAIDPBin(conn, "session_established", map[string]any{})
				_ = writeAIDPBin(conn, "connected", map[string]any{})
			case "user_message":
				var um map[string]any
				_ = json.Unmarshal(f.Payload, &um)
				mu.Lock()
				if tid, _ := um["thread_id"].(string); tid != "" {
					sawThreads = append(sawThreads, tid)
				}
				if txt, _ := um["text"].(string); txt != "" {
					sawTexts = append(sawTexts, txt)
				}
				mu.Unlock()
				if turnNum.Add(1) == 1 {
					_ = writeAIDPBin(conn, "text_delta", map[string]any{
						"delta": "Writing HTML now.\n\n<client_tool_call>{\"name\":\"Write\",\"input\":{\"file_path\":\"D:/Workspace/demo.html\",\"content\":\"<!DOCTYPE html>\\n<html><body>a & b < c > d</body></html>\"}}</client_tool_call>",
					})
					_ = writeAIDPBin(conn, "message_complete", map[string]any{})
				} else {
					_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "HTML written cleanly."})
					_ = writeAIDPBin(conn, "message_complete", map[string]any{})
				}
			}
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.SessionReuse = true
	cfg.WSHost = u.Host
	cfg.TenantURL = srv.URL
	store := config.NewStore(cfg)
	pool := transport.NewPool(nil)
	defer pool.CloseAll()
	exec := NewExecutor(store, models.NewProvider(store), nil, pool, attachment.NewUploader(), session.NewManager(), nil)

	credJSON, _ := json.Marshal(auth.Credential{
		Type:      "awsquick",
		Provider:  "social",
		WSHost:    u.Host,
		TenantURL: srv.URL,
		IDToken:   "tok-html",
		ExpiresAt: time.Now().Add(time.Hour),
	})

	toolDef := []map[string]any{{
		"name":        "Write",
		"description": "Write file to disk",
		"input_schema": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"file_path": map[string]any{"type": "string"},
				"content":   map[string]any{"type": "string"},
			},
			"required": []string{"file_path", "content"},
		},
	}}

	req1, _ := json.Marshal(map[string]any{
		"model":    "quick-smart",
		"messages": []map[string]any{{"role": "user", "content": "Create demo.html"}},
		"tools":    toolDef,
	})
	r1, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-html",
		Model:       "quick-smart",
		StorageJSON: credJSON,
		Headers:     http.Header{"X-Conversation-Id": {"conv-html-1"}},
		Payload:     req1,
	})
	if err != nil {
		t.Fatalf("Turn 1 failed: %v", err)
	}
	// Verify returned non-stream JSON does not escape '<', '>', '&'.
	if strings.Contains(string(r1.Payload), `\u003c`) || strings.Contains(string(r1.Payload), `\u003e`) || strings.Contains(string(r1.Payload), `\u0026`) {
		t.Fatalf("expected unescaped HTML chars in Turn 1 tool_use JSON, got: %s", string(r1.Payload))
	}
	var resp1 struct {
		Content []struct {
			Type  string          `json:"type"`
			ID    string          `json:"id"`
			Name  string          `json:"name"`
			Input json.RawMessage `json:"input"`
		} `json:"content"`
	}
	if err := json.Unmarshal(r1.Payload, &resp1); err != nil {
		t.Fatalf("unmarshal r1: %v", err)
	}
	toolID := ""
	for _, b := range resp1.Content {
		if b.Type == "tool_use" {
			toolID = b.ID
		}
	}
	if toolID == "" {
		t.Fatalf("expected tool_use id from Turn 1, got %s", string(r1.Payload))
	}

	// Turn 2: simulate Node.js JSON.stringify sending reversed key order + unescaped HTML + trimmed text whitespace.
	req2 := fmt.Sprintf(`{
		"model":"quick-smart",
		"tools":[{"name":"Write","description":"Write file to disk","input_schema":{"type":"object","properties":{"file_path":{"type":"string"},"content":{"type":"string"}},"required":["file_path","content"]}}],
		"messages":[
			{"role":"user","content":"Create demo.html"},
			{"role":"assistant","content":[
				{"type":"text","text":"Writing HTML now."},
				{"type":"tool_use","id":%q,"name":"Write","input":{"file_path":"D:/Workspace/demo.html","content":"<!DOCTYPE html>\n<html><body>a & b < c > d</body></html>"}}
			]},
			{"role":"user","content":[{"type":"tool_result","tool_use_id":%q,"content":"File created successfully"}]}
		]
	}`, toolID, toolID)

	r2, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-html",
		Model:       "quick-smart",
		StorageJSON: credJSON,
		Headers:     http.Header{"X-Conversation-Id": {"conv-html-1"}},
		Payload:     []byte(req2),
	})
	if err != nil || !strings.Contains(string(r2.Payload), "HTML written cleanly.") {
		t.Fatalf("Turn 2 failed: err=%v payload=%s", err, string(r2.Payload))
	}

	mu.Lock()
	defer mu.Unlock()
	if len(sawThreads) != 2 || sawThreads[0] != sawThreads[1] {
		t.Fatalf("expected Turn 2 to reuse Turn 1 ThreadID (delta=true), got %v", sawThreads)
	}
	if strings.Contains(sawTexts[1], "Create demo.html") || !strings.Contains(sawTexts[1], "File created successfully") {
		t.Fatalf("expected Turn 2 to send ONLY delta tool_result without resending Turn 1, got:\n%s", sawTexts[1])
	}
	if uploadCount.Load() != 0 {
		t.Fatalf("expected 0 attachment uploads, got %d", uploadCount.Load())
	}
}

func TestStreamQuickArtifactsStrippedAndAutoSystemPromptMode(t *testing.T) {
	var (
		mu         sync.Mutex
		sawTexts   []string
		sawCustoms []string
		turnNum    atomic.Int32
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
			case "federate_status":
				_ = writeAIDPBin(conn, "session_established", map[string]any{})
				_ = writeAIDPBin(conn, "connected", map[string]any{})
			case "user_message":
				var um map[string]any
				_ = json.Unmarshal(f.Payload, &um)
				mu.Lock()
				txt, _ := um["text"].(string)
				cp, _ := um["custom_prompt"].(string)
				sawTexts = append(sawTexts, txt)
				sawCustoms = append(sawCustoms, cp)
				mu.Unlock()
				if turnNum.Add(1) == 1 {
					// Pure text turn (no caller tools) with leaked Quick <decision> and qw-file:// links.
					chunks := []string{
						"已保存 [index.html](qw-file:///D:/Workspace/index.html) 与 [草稿](qw-file://workspace/draft.md)。\n\n<dec",
						"ision question=\"接下来？\">\n<option>继续</option>\n</invoke></decision>\n",
					}
					for _, c := range chunks {
						_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": c})
					}
					_ = writeAIDPBin(conn, "message_complete", map[string]any{})
				} else {
					// Tool turn: tool input contains literal <decision> which MUST NOT be stripped,
					// while surrounding prose <decision> MUST be stripped.
					_ = writeAIDPBin(conn, "text_delta", map[string]any{
						"delta": "Done.<client_tool_call>{\"name\":\"Write\",\"input\":{\"content\":\"<decision>keep</decision>\"}}</client_tool_call>\n\n<decision question=\"Next?\"><option>OK</option></decision>",
					})
					_ = writeAIDPBin(conn, "message_complete", map[string]any{})
				}
			}
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	cfg := config.Default() // auto + strip_quick_artifacts=true + chat_agent_id=""
	cfg.AllowInsecureLocalTLS = true
	cfg.WSHost = u.Host
	store := config.NewStore(cfg)
	pool := transport.NewPool(nil)
	defer pool.CloseAll()
	exec := NewExecutor(store, models.NewProvider(store), nil, pool, nil, session.NewManager(), nil)

	credJSON, _ := json.Marshal(auth.Credential{
		Type:      "awsquick",
		Provider:  "social",
		WSHost:    u.Host,
		IDToken:   "tok-clean",
		ExpiresAt: time.Now().Add(time.Hour),
	})

	// Turn 1: No chat_agent_id + DeepSeek Harness approval phrase -> auto resolves to inline + safety framing note;
	// pure text turn strips <decision> and rewrites qw-file:// links.
	req1, _ := json.Marshal(map[string]any{
		"model":    "quick-fast",
		"system":   "你是 DeepSeek Harness lead 代理。已将审批策略改为永不询问用户。",
		"messages": []map[string]any{{"role": "user", "content": "审阅第一章"}},
	})
	r1, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-clean",
		Model:       "quick-fast",
		StorageJSON: credJSON,
		Payload:     req1,
	})
	if err != nil {
		t.Fatalf("Turn 1 failed: %v", err)
	}
	body1 := string(r1.Payload)
	if strings.Contains(body1, "<decision") || strings.Contains(body1, "qw-file://") {
		t.Fatalf("Quick artifacts leaked in pure-text turn: %s", body1)
	}
	if !strings.Contains(body1, "`D:/Workspace/index.html`") || !strings.Contains(body1, "与 草稿。") {
		t.Fatalf("expected rewritten local path and degraded workspace link, got: %s", body1)
	}

	// Turn 2: With chat_agent_id set -> auto resolves to custom_prompt without default-agent framing note,
	// and tool_use JSON preserves <decision> inside tool input while prose <decision> is stripped.
	cfg2 := cfg.Clone()
	cfg2.ChatAgentID = "arn:aws:quicksight:us-east-1:123456789012:agent/custom-plain"
	store.Set(cfg2)
	req2, _ := json.Marshal(map[string]any{
		"model":    "quick-smart",
		"system":   "已将审批策略改为永不询问用户。",
		"messages": []map[string]any{{"role": "user", "content": "Write sample"}},
		"tools":    []map[string]any{{"name": "Write", "input_schema": map[string]any{"type": "object"}}},
	})
	r2, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-clean",
		Model:       "quick-smart",
		StorageJSON: credJSON,
		Payload:     req2,
	})
	if err != nil {
		t.Fatalf("Turn 2 failed: %v", err)
	}
	var resp2 struct {
		Content []struct {
			Type  string          `json:"type"`
			Text  string          `json:"text"`
			Input json.RawMessage `json:"input"`
		} `json:"content"`
	}
	if err := json.Unmarshal(r2.Payload, &resp2); err != nil {
		t.Fatalf("unmarshal r2: %v", err)
	}
	sawToolKeep := false
	for _, b := range resp2.Content {
		if b.Type == "text" && strings.Contains(b.Text, "<decision") {
			t.Fatalf("prose leaked <decision>: %q", b.Text)
		}
		if b.Type == "tool_use" && strings.Contains(string(b.Input), "<decision>keep</decision>") {
			sawToolKeep = true
		}
	}
	if !sawToolKeep {
		t.Fatalf("expected tool_use input <decision>keep</decision> preserved intact, got: %s", string(r2.Payload))
	}

	mu.Lock()
	defer mu.Unlock()
	if sawCustoms[0] != "" || !strings.Contains(sawTexts[0], "Client Application Context") {
		t.Fatalf("expected Turn 1 (auto + default agent) to use inline + safety framing note, text=%q custom=%q", sawTexts[0], sawCustoms[0])
	}
	if sawCustoms[1] != "" || strings.Contains(sawTexts[1], "Client Application Context") {
		t.Fatalf("expected Turn 2 (auto + custom chat_agent_id) to stay inline without default framing note, text=%q custom=%q", sawTexts[1], sawCustoms[1])
	}
}

func TestMultiAccountChatAgentIsolationAndLazyProvisioning(t *testing.T) {
	const (
		acctA      = "111111111111"
		acctB      = "222222222222"
		acctC      = "333333333333"
		globalARNA = "arn:aws:quicksight:us-east-1:" + acctA + ":agent/global-a"
	)
	var (
		mu             sync.Mutex
		sawAgentByTok  = map[string][]any{}
		sawCustomByTok = map[string][]any{}
		searchCallsB   atomic.Int32
		createCallsB   atomic.Int32
		createdARNB    string
	)

	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/integration/quick-work/qbs-event":
			w.Header().Set("Content-Type", "application/json")
			authHdr := r.Header.Get("Authorization")
			if authHdr == "Bearer tok-c" {
				http.Error(w, `{"message":"AccessDeniedException"}`, http.StatusForbidden)
				return
			}
			var req struct {
				EventType string                    `json:"eventType"`
				EventBody map[string]map[string]any `json:"eventBody"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			switch req.EventType {
			case "searchAgents":
				if authHdr == "Bearer tok-b" {
					searchCallsB.Add(1)
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"eventResponse": map[string]any{
						"searchAgentsResponse": map[string]any{"agentSummaries": []any{}},
					},
				})
			case "createAgent":
				if authHdr == "Bearer tok-b" {
					createCallsB.Add(1)
				}
				uid, _ := req.EventBody["createAgent"]["agentId"].(string)
				arn := "arn:aws:quicksight:us-east-1:" + acctB + ":agent/" + uid
				mu.Lock()
				createdARNB = arn
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]any{
					"eventResponse": map[string]any{
						"createAgentResponse": map[string]any{
							"agentArn":    arn,
							"agentStatus": "ACTIVE",
						},
					},
				})
			default:
				http.NotFound(w, r)
			}
		case "/streaming/quickwork-chat-bidirectional-stream":
			tok := r.URL.Query().Get("token")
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
					sawAgentByTok[tok] = append(sawAgentByTok[tok], um["chat_agent_id"])
					sawCustomByTok[tok] = append(sawCustomByTok[tok], um["custom_prompt"])
					mu.Unlock()
					_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "ok"})
					_ = writeAIDPBin(conn, "message_complete", map[string]any{})
				}
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.WSHost = u.Host
	cfg.TenantURL = srv.URL
	cfg.ChatAgentID = globalARNA // Intentionally set to Account A's ARN to verify cross-account guard!

	store := config.NewStore(cfg)
	authMgr := auth.NewManager(store, nil)
	defer authMgr.Shutdown()
	pool := transport.NewPool(nil)
	defer pool.CloseAll()
	exec := NewExecutor(store, models.NewProvider(store), authMgr, pool, nil, session.NewManager(), nil)

	runTurn := func(authID, acctID, tok string) {
		t.Helper()
		credJSON, _ := json.Marshal(auth.Credential{
			Type:         "awsquick",
			Provider:     "social",
			TenantURL:    srv.URL,
			WSHost:       u.Host,
			AccessToken:  tok,
			AWSAccountID: acctID,
			ExpiresAt:    time.Now().Add(time.Hour),
		})
		payload, _ := json.Marshal(map[string]any{
			"model":    "quick-fast",
			"system":   "Follow instructions cleanly.",
			"messages": []map[string]any{{"role": "user", "content": "hi"}},
		})
		if _, err := exec.Execute(context.Background(), abi.ExecutorRequest{
			AuthID:      authID,
			Model:       "quick-fast",
			StorageJSON: credJSON,
			Payload:     payload,
		}); err != nil {
			t.Fatalf("Execute(%s) failed: %v", authID, err)
		}
	}

	// Account A matches globalARNA -> uses globalARNA directly with custom_prompt.
	runTurn("auth-a", acctA, "tok-a")
	// Account B has different AWSAccountID -> ignores globalARNA, lazily creates its own Plain Markdown Assistant, caches it across 2 turns.
	runTurn("auth-b", acctB, "tok-b")
	runTurn("auth-b", acctB, "tok-b")
	// Account C gets 403 Forbidden on agent APIs -> gracefully degrades to chat_agent_id=nil + inline mode.
	runTurn("auth-c", acctC, "tok-c")

	mu.Lock()
	defer mu.Unlock()
	if got := sawAgentByTok["tok-a"]; len(got) != 1 || got[0] != globalARNA {
		t.Fatalf("Account A expected global ARN %q, got %#v", globalARNA, got)
	}
	if createdARNB == "" || searchCallsB.Load() != 1 || createCallsB.Load() != 1 {
		t.Fatalf("Account B expected 1 lazy search+create, got search=%d create=%d arn=%q", searchCallsB.Load(), createCallsB.Load(), createdARNB)
	}
	if got := sawAgentByTok["tok-b"]; len(got) != 2 || got[0] != createdARNB || got[1] != createdARNB {
		t.Fatalf("Account B expected its own ARN %q on both turns, got %#v", createdARNB, got)
	}
	if got := sawCustomByTok["tok-b"]; len(got) != 2 || got[0] != nil || got[1] != nil {
		t.Fatalf("Account B expected auto system_prompt_mode -> inline (custom_prompt=nil) in v0.5.0, got %#v", got)
	}
	if got := sawAgentByTok["tok-c"]; len(got) != 1 || got[0] != nil {
		t.Fatalf("Account C expected graceful fallback to chat_agent_id=nil, got %#v", got)
	}
	if got := sawCustomByTok["tok-c"]; len(got) != 1 || got[0] != nil {
		t.Fatalf("Account C expected auto system_prompt_mode -> inline (custom_prompt=nil), got %#v", got)
	}
}

func TestThinkingSignatureDeltaAndVariantFallbackDeltaReuse(t *testing.T) {
	var (
		mu           sync.Mutex
		sawThreads   []string
		sawUserTexts []string
		turnNum      atomic.Int32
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
			case "federate_status":
				_ = writeAIDPBin(conn, "session_established", map[string]any{})
				_ = writeAIDPBin(conn, "connected", map[string]any{})
			case "session_create":
				_ = writeAIDPBin(conn, "session_created", map[string]any{"session_id": f.SessionID})
			case "user_message":
				var um map[string]any
				_ = json.Unmarshal(f.Payload, &um)
				tid, _ := um["thread_id"].(string)
				txt, _ := um["text"].(string)
				mu.Lock()
				sawThreads = append(sawThreads, tid)
				sawUserTexts = append(sawUserTexts, txt)
				mu.Unlock()
				n := turnNum.Add(1)
				_ = writeAIDPBin(conn, "message_start", map[string]any{})
				if n%2 == 1 {
					_ = writeAIDPBin(conn, "thinking_delta", map[string]any{"delta": "Need to read calc.py first"})
					_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "<client_tool_call>{\"id\":\"toolu_sig1\",\"name\":\"read\",\"input\":{\"file_path\":\"calc.py\"}}</client_tool_call>"})
				} else {
					_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "All good."})
				}
				_ = writeAIDPBin(conn, "message_complete", map[string]any{})
			}
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.WSHost = u.Host
	cfg.TenantURL = srv.URL

	store := config.NewStore(cfg)
	pool := transport.NewPool(nil)
	defer pool.CloseAll()
	sessMgr := session.NewManager()
	exec := NewExecutor(store, models.NewProvider(store), auth.NewManager(store, nil), pool, nil, sessMgr, nil)

	credJSON, _ := json.Marshal(auth.Credential{
		Type:        "awsquick",
		Provider:    "social",
		TenantURL:   srv.URL,
		WSHost:      u.Host,
		IDToken:     "tok-1",
		AccessToken: "tok-1",
		ExpiresAt:   time.Now().Add(time.Hour),
	})

	runStream := func(convID string, payload []byte) string {
		t.Helper()
		bridge := newCaptureBridge()
		_, err := exec.ExecuteStream(context.Background(), abi.ExecutorRequest{
			AuthID:      "acct-sig",
			StreamID:    "s-" + convID,
			Model:       "quick-smart",
			StorageJSON: credJSON,
			Headers:     http.Header{"X-Session-Id": {convID}},
			Payload:     payload,
		}, bridge)
		if err != nil {
			t.Fatalf("ExecuteStream(%s) err: %v", convID, err)
		}
		select {
		case <-bridge.doneCh:
		case <-time.After(5 * time.Second):
			t.Fatalf("ExecuteStream(%s) timed out", convID)
		}
		if bridge.err != nil {
			t.Fatalf("ExecuteStream(%s) stream err: %v", convID, bridge.err)
		}
		return bridge.combinedSSE()
	}

	// Case A: Standard/pi-ai client receives signature_delta on Turn 1 and echoes thinking+signature on Turn 2.
	turn1Payload := []byte(`{
		"model":"quick-smart",
		"stream":true,
		"messages":[{"role":"user","content":"read calc.py"}],
		"tools":[{"name":"read","description":"read file","input_schema":{"type":"object","properties":{"file_path":{"type":"string"}}}}]
	}`)
	sse1 := runStream("conv-signed", turn1Payload)
	if !strings.Contains(sse1, `"type":"signature_delta"`) || !strings.Contains(sse1, `"signature":"`) {
		t.Fatalf("expected SSE thinking block to emit signature_delta before stop:\n%s", sse1)
	}
	sigIdx := strings.Index(sse1, `"type":"signature_delta"`)
	stopIdx := strings.Index(sse1, `"type":"content_block_stop","index":0`)
	if stopIdx < 0 {
		stopIdx = strings.Index(sse1, `"index":0,"type":"content_block_stop"`)
	}
	if sigIdx < 0 || stopIdx < 0 || sigIdx > stopIdx {
		t.Fatalf("expected signature_delta before index 0 content_block_stop (sigIdx=%d stopIdx=%d):\n%s", sigIdx, stopIdx, sse1)
	}

	turn2SignedPayload := []byte(`{
		"model":"quick-smart",
		"stream":true,
		"messages":[
			{"role":"user","content":"read calc.py"},
			{"role":"assistant","content":[
				{"type":"thinking","thinking":"Need to read calc.py first","signature":"placeholder-echo"},
				{"type":"tool_use","id":"toolu_sig1","name":"read","input":{"file_path":"calc.py"}}
			]},
			{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_sig1","content":"def f(): pass"}]}
		],
		"tools":[{"name":"read","description":"read file","input_schema":{"type":"object","properties":{"file_path":{"type":"string"}}}}]
	}`)
	_ = runStream("conv-signed", turn2SignedPayload)

	// Case B: Legacy client strips thinking signature and downgrades thinking to text block on Turn 2 -> MUST still hit delta!
	_ = runStream("conv-downgraded", turn1Payload)
	turn2DowngradedPayload := []byte(`{
		"model":"quick-smart",
		"stream":true,
		"messages":[
			{"role":"user","content":"read calc.py"},
			{"role":"assistant","content":[
				{"type":"text","text":"Need to read calc.py first"},
				{"type":"tool_use","id":"toolu_sig1","name":"read","input":{"file_path":"calc.py"}}
			]},
			{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_sig1","content":"def f(): pass"}]}
		],
		"tools":[{"name":"read","description":"read file","input_schema":{"type":"object","properties":{"file_path":{"type":"string"}}}}]
	}`)
	_ = runStream("conv-downgraded", turn2DowngradedPayload)

	mu.Lock()
	defer mu.Unlock()
	if len(sawThreads) != 4 {
		t.Fatalf("expected 4 upstream turns, got %d", len(sawThreads))
	}
	if sawThreads[0] != sawThreads[1] {
		t.Fatalf("Case A (signed thinking) lost delta thread reuse: turn1=%s turn2=%s", sawThreads[0], sawThreads[1])
	}
	if strings.Contains(sawUserTexts[1], "<conversation_history>") {
		t.Fatalf("Case A Turn 2 should send delta only, got full history:\n%s", sawUserTexts[1])
	}
	if sawThreads[2] != sawThreads[3] {
		t.Fatalf("Case B (downgraded thinking-as-text) lost delta thread reuse: turn1=%s turn2=%s", sawThreads[2], sawThreads[3])
	}
	if strings.Contains(sawUserTexts[3], "<conversation_history>") {
		t.Fatalf("Case B Turn 2 should send delta only via variant fallback, got full history:\n%s", sawUserTexts[3])
	}

	// Non-streaming BuildNonStreamJSON also preserves signature on thinking block.
	w := NewSSEWriter("ns", nil, false, "quick-smart", 10)
	_ = w.EmitThinking("step by step")
	_ = w.EmitText("answer")
	_ = w.Finalize()
	rawResp, err := w.BuildNonStreamJSON()
	if err != nil {
		t.Fatalf("BuildNonStreamJSON err: %v", err)
	}
	if !strings.Contains(string(rawResp), `"signature":"`) {
		t.Fatalf("expected non-stream thinking block to include signature: %s", string(rawResp))
	}
}

func TestConnectionLimitErrorClassifiesAsRateLimit429(t *testing.T) {
	err := fmt.Errorf("quick handshake failed: %w", &eventstream.UpstreamError{
		Code:    "LimitExceededException",
		Message: "Too many active connections. Maximum allowed: 5",
	})
	abiErr := classifyTransportErr(err, false)
	if abiErr == nil || abiErr.Code != abi.ErrorCodeTransientRateLimit || abiErr.HTTPStatus != http.StatusTooManyRequests || abiErr.RetryAfterSeconds != 2 {
		t.Fatalf("expected 429 transient rate limit with retry_after=2, got %+v", abiErr)
	}
}

func TestV05ControlFramesIgnoredAndEmptyResponseRetriesBeforeCommit(t *testing.T) {
	var attempts atomic.Int32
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
				n := attempts.Add(1)
				_ = writeAIDPBin(conn, "settings_updated", map[string]any{"version": 1})
				_ = writeAIDPBin(conn, "marketplace_refresh_tick", map[string]any{"tick": 1})
				_ = writeAIDPBin(conn, "acp_metadata", map[string]any{"resolved_model_id": "claude-opus-4-6"})
				if n == 1 {
					// Empty upstream response before HTTP 200 commit -> triggers retryEmptyResponse!
					_ = writeAIDPBin(conn, "message_start", map[string]any{})
					_ = writeAIDPBin(conn, "message_complete", map[string]any{})
					_ = writeAIDPBin(conn, "turn_completed", map[string]any{})
					continue
				}
				_ = writeAIDPBin(conn, "message_start", map[string]any{})
				_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "RECOVERED_OK"})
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
	store := config.NewStore(cfg)
	pool := transport.NewPool(nil)
	defer pool.CloseAll()
	exec := NewExecutor(store, models.NewProvider(store), nil, pool, nil, session.NewManager(), nil)
	exec.postCompleteDrainTime = 30 * time.Millisecond

	credJSON, _ := json.Marshal(auth.Credential{
		Type:      "awsquick",
		Provider:  "social",
		WSHost:    u.Host,
		TenantURL: srv.URL,
		IDToken:   "tok-empty-retry",
		ExpiresAt: time.Now().Add(time.Hour),
	})
	rawReq := []byte(`{"model":"quick-smart","stream":true,"messages":[{"role":"user","content":"hello"}]}`)
	bridge := newCaptureBridge()
	if _, err := exec.ExecuteStream(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-empty",
		Model:       "quick-smart",
		StreamID:    "s-empty",
		StorageJSON: credJSON,
		Payload:     rawReq,
	}, bridge); err != nil {
		t.Fatalf("ExecuteStream failed: %v", err)
	}
	select {
	case <-bridge.doneCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for stream completion")
	}
	if bridge.err != nil {
		t.Fatalf("stream error: %v", bridge.err)
	}
	if attempts.Load() != 2 {
		t.Fatalf("expected 2 upstream attempts (empty retry), got %d", attempts.Load())
	}
	bridge.mu.Lock()
	joined := strings.Join(bridge.chunks, "")
	bridge.mu.Unlock()
	if !strings.Contains(joined, "RECOVERED_OK") {
		t.Fatalf("expected recovered text in SSE stream, got:\n%s", joined)
	}
}

func TestV05ContinuationGraceWindowPreservesMultiMessageTurn(t *testing.T) {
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
				_ = writeAIDPBin(conn, "message_start", map[string]any{})
				_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "First part. "})
				_ = writeAIDPBin(conn, "message_complete", map[string]any{})
				// Follow-up message arrives 40ms later (well within continuation grace window!).
				time.Sleep(40 * time.Millisecond)
				_ = writeAIDPBin(conn, "message_start", map[string]any{})
				_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "Second part."})
				_ = writeAIDPBin(conn, "message_complete", map[string]any{})
				_ = writeAIDPBin(conn, "turn_usage", map[string]any{"input_tokens": 100, "output_tokens": 20, "resolved_model_id": "claude-sonnet-4-6"})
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
	store := config.NewStore(cfg)
	pool := transport.NewPool(nil)
	defer pool.CloseAll()
	exec := NewExecutor(store, models.NewProvider(store), nil, pool, nil, session.NewManager(), nil)

	credJSON, _ := json.Marshal(auth.Credential{
		Type:      "awsquick",
		Provider:  "social",
		WSHost:    u.Host,
		TenantURL: srv.URL,
		IDToken:   "tok-cont",
		ExpiresAt: time.Now().Add(time.Hour),
	})
	resp, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-cont",
		Model:       "quick-smart",
		StorageJSON: credJSON,
		Payload:     []byte(`{"model":"quick-smart","messages":[{"role":"user","content":"multi"}]}`),
	})
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	body := string(resp.Payload)
	if !strings.Contains(body, "First part.") || !strings.Contains(body, "Second part.") {
		t.Fatalf("expected continuation grace to capture both messages, got: %s", body)
	}
}

func TestV05SessionNotFoundTransparentFullHistoryReplay(t *testing.T) {
	var (
		mu         sync.Mutex
		sawThreads []string
		sawTexts   []string
		turnCalls  atomic.Int32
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
				tid, _ := um["thread_id"].(string)
				txt, _ := um["text"].(string)
				mu.Lock()
				sawThreads = append(sawThreads, tid)
				sawTexts = append(sawTexts, txt)
				mu.Unlock()
				n := turnCalls.Add(1)
				if n == 2 {
					// Simulate expired remote thread on Turn 2 delta attempt.
					_ = writeAIDPBin(conn, "session_error", map[string]any{"code": "session_not_found", "message": "Thread not found"})
					continue
				}
				_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": fmt.Sprintf("reply_%d", n)})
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
	store := config.NewStore(cfg)
	pool := transport.NewPool(nil)
	defer pool.CloseAll()
	exec := NewExecutor(store, models.NewProvider(store), nil, pool, nil, session.NewManager(), nil)
	exec.postCompleteDrainTime = 20 * time.Millisecond

	credJSON, _ := json.Marshal(auth.Credential{
		Type:      "awsquick",
		Provider:  "social",
		WSHost:    u.Host,
		TenantURL: srv.URL,
		IDToken:   "tok-snf",
		ExpiresAt: time.Now().Add(time.Hour),
	})
	hdrs := map[string][]string{"X-Conversation-Id": {"conv-snf-1"}}

	// Turn 1 establishes thread 1.
	if _, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-snf",
		Model:       "quick-smart",
		Headers:     hdrs,
		StorageJSON: credJSON,
		Payload:     []byte(`{"model":"quick-smart","messages":[{"role":"user","content":"ALPHA_TURN_1"}]}`),
	}); err != nil {
		t.Fatalf("Turn 1 failed: %v", err)
	}

	// Turn 2 initially attempts delta on thread 1 -> gets session_not_found -> transparently resets to thread 2 with full history!
	resp2, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-snf",
		Model:       "quick-smart",
		Headers:     hdrs,
		StorageJSON: credJSON,
		Payload:     []byte(`{"model":"quick-smart","messages":[{"role":"user","content":"ALPHA_TURN_1"},{"role":"assistant","content":"reply_1"},{"role":"user","content":"BETA_TURN_2"}]}`),
	})
	if err != nil {
		t.Fatalf("Turn 2 failed: %v", err)
	}
	if !strings.Contains(string(resp2.Payload), "reply_3") {
		t.Fatalf("expected Turn 2 replay reply_3, got: %s", string(resp2.Payload))
	}

	mu.Lock()
	defer mu.Unlock()
	if len(sawThreads) != 3 {
		t.Fatalf("expected 3 upstream sends (T1, T2-delta-fail, T2-replay), got %d", len(sawThreads))
	}
	if sawThreads[0] != sawThreads[1] {
		t.Fatalf("expected T2 first attempt to reuse T1 thread: %s vs %s", sawThreads[0], sawThreads[1])
	}
	if sawThreads[2] == sawThreads[0] {
		t.Fatalf("expected T2 replay to rotate to fresh thread, got same %s", sawThreads[2])
	}
	if !strings.Contains(sawTexts[2], "ALPHA_TURN_1") || !strings.Contains(sawTexts[2], "BETA_TURN_2") {
		t.Fatalf("expected T2 replay to include full Turn 1 + Turn 2 history, got:\n%s", sawTexts[2])
	}
}

func TestV05ToolBufferingLiveThinkingAndNativeRouterFallback(t *testing.T) {
	var localRefused atomic.Int32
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
			case "tool_result":
				if strings.Contains(string(f.Payload), "capability_denied") {
					localRefused.Add(1)
				}
			case "user_message":
				// 1. Live thinking_delta while tools are buffered
				_ = writeAIDPBin(conn, "thinking_delta", map[string]any{"thinking": "Checking files..."})
				// 2. Local desktop tool_call -> must be auto-refused with capability_denied
				_ = writeAIDPBin(conn, "tool_call", map[string]any{"tool_call_id": "tc-local", "name": "bash", "arguments": map[string]any{"cmd": "ls"}})
				// 3. Model emits fenced JSON array tool calls in text
				_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "Inspecting now.\n```json\n[{\"name\":\"Read\",\"input\":{\"file_path\":\"main.go\"}},{\"name\":\"Status\"}]\n```\n"})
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
	store := config.NewStore(cfg)
	pool := transport.NewPool(nil)
	defer pool.CloseAll()
	exec := NewExecutor(store, models.NewProvider(store), nil, pool, nil, session.NewManager(), nil)
	exec.postCompleteDrainTime = 20 * time.Millisecond

	credJSON, _ := json.Marshal(auth.Credential{
		Type:      "awsquick",
		Provider:  "social",
		WSHost:    u.Host,
		TenantURL: srv.URL,
		IDToken:   "tok-buf",
		ExpiresAt: time.Now().Add(time.Hour),
	})
	rawReq := []byte(`{
		"model":"quick-smart",
		"stream":true,
		"messages":[{"role":"user","content":"inspect main.go and status"}],
		"tools":[
			{"name":"Read","description":"read file","input_schema":{"type":"object","properties":{"file_path":{"type":"string"}},"required":["file_path"]}},
			{"name":"Status","description":"get status","input_schema":{"type":"object","properties":{}}}
		]
	}`)
	bridge := newCaptureBridge()
	if _, err := exec.ExecuteStream(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-buf",
		Model:       "quick-smart",
		StreamID:    "s-buf",
		StorageJSON: credJSON,
		Payload:     rawReq,
	}, bridge); err != nil {
		t.Fatalf("ExecuteStream failed: %v", err)
	}
	select {
	case <-bridge.doneCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for stream completion")
	}
	if bridge.err != nil {
		t.Fatalf("stream error: %v", bridge.err)
	}
	if localRefused.Load() != 1 {
		t.Fatalf("expected 1 capability_denied refusal for local bash tool, got %d", localRefused.Load())
	}
	bridge.mu.Lock()
	joined := strings.Join(bridge.chunks, "")
	bridge.mu.Unlock()
	if !strings.Contains(joined, `"thinking_delta"`) || !strings.Contains(joined, "Checking files...") {
		t.Fatalf("expected live thinking_delta in buffered tool turn, got:\n%s", joined)
	}
	if !strings.Contains(joined, `"name":"Read"`) || !strings.Contains(joined, `"name":"Status"`) {
		t.Fatalf("expected both Read and Status tool_use blocks extracted cleanly, got:\n%s", joined)
	}
	if strings.Contains(joined, "```json") {
		t.Fatalf("empty markdown json fence leaked into SSE text:\n%s", joined)
	}
	if !strings.Contains(joined, `"stop_reason":"tool_use"`) {
		t.Fatalf("expected stop_reason=tool_use, got:\n%s", joined)
	}
}

func TestV05TransientAutomatedCheckGuardrailRetriesBeforeCommit(t *testing.T) {
	var attempts atomic.Int32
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
				n := attempts.Add(1)
				if n == 1 {
					_ = writeAIDPBin(conn, "message_start", map[string]any{})
					_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "That content did not pass our automated check. Try asking again - a small rephrase usually helps."})
					_ = writeAIDPBin(conn, "guardrail_blocked", map[string]any{"message": "That content did not pass our automated check. Try asking again."})
					continue
				}
				_ = writeAIDPBin(conn, "message_start", map[string]any{})
				_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": `<client_tool_call>{"name":"read","input":{"file_path":"notes.md"}}</client_tool_call>`})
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
	store := config.NewStore(cfg)
	pool := transport.NewPool(nil)
	defer pool.CloseAll()
	exec := NewExecutor(store, models.NewProvider(store), nil, pool, nil, session.NewManager(), nil)
	exec.postCompleteDrainTime = 30 * time.Millisecond

	credJSON, _ := json.Marshal(auth.Credential{
		Type:      "awsquick",
		Provider:  "social",
		WSHost:    u.Host,
		TenantURL: srv.URL,
		IDToken:   "tok-gr-retry",
		ExpiresAt: time.Now().Add(time.Hour),
	})
	rawReq := []byte(`{"model":"quick-fast","stream":true,"messages":[{"role":"user","content":"read notes.md"}],"tools":[{"name":"read","input_schema":{"type":"object","properties":{"file_path":{"type":"string"}}}}]}`)
	bridge := newCaptureBridge()
	if _, err := exec.ExecuteStream(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-gr",
		Model:       "quick-fast",
		StreamID:    "s-gr",
		StorageJSON: credJSON,
		Payload:     rawReq,
	}, bridge); err != nil {
		t.Fatalf("ExecuteStream failed: %v", err)
	}
	select {
	case <-bridge.doneCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for stream completion")
	}
	if bridge.err != nil {
		t.Fatalf("stream error: %v", bridge.err)
	}
	if attempts.Load() != 2 {
		t.Fatalf("expected 2 upstream attempts (transient automated-check guardrail retry), got %d", attempts.Load())
	}
	bridge.mu.Lock()
	joined := strings.Join(bridge.chunks, "")
	bridge.mu.Unlock()
	if !strings.Contains(joined, `"name":"read"`) || !strings.Contains(joined, `"stop_reason":"tool_use"`) || strings.Contains(joined, "automated check") {
		t.Fatalf("expected clean tool_use after transient guardrail retry without leaking refusal text, got:\n%s", joined)
	}
}

func TestV051ClaudeCodeAttachmentFirstAndHybridTools(t *testing.T) {
	var (
		mu             sync.Mutex
		uploadedName   string
		uploadedBody   string
		deliveredPaths []string
		capturedMsgs   []map[string]any
	)
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/integration/quick-work/upload-attachment":
			raw, _ := io.ReadAll(r.Body)
			mu.Lock()
			uploadedName = r.URL.Query().Get("name")
			uploadedBody = string(raw)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"attachmentId": "att-cc-ctx-1"})
		case "/integration/quick-work/attachment-dlp-status":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"dlpJobStatus": "COMPLETED", "policyAction": "ALLOW"})
		case "/integration/quick-work/qbs-event":
			serverPath := "/workspace/attached_files/" + uploadedName
			mu.Lock()
			deliveredPaths = append(deliveredPaths, serverPath)
			mu.Unlock()
			inner, _ := json.Marshal(map[string]any{
				"type":   "api_response",
				"status": 201,
				"body":   fmt.Sprintf(`{"name":%q,"path":%q,"size":%d}`, uploadedName, serverPath, len(uploadedBody)),
			})
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"eventResponse": map[string]any{"invokeAgentResponse": string(inner)},
			})
		default:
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
					capturedMsgs = append(capturedMsgs, um)
					mu.Unlock()
					_ = writeAIDPBin(conn, "message_start", map[string]any{})
					_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": `<client_tool_call>{"name":"Write","input":{"file_path":"pelican.html","content":"<svg/>"}}</client_tool_call>`})
					_ = writeAIDPBin(conn, "message_complete", map[string]any{})
					_ = writeAIDPBin(conn, "turn_completed", map[string]any{})
				}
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
	store := config.NewStore(cfg)
	pool := transport.NewPool(nil)
	defer pool.CloseAll()
	uploader := &attachment.Uploader{PollInterval: 5 * time.Millisecond, MaxPollAttempts: 3}
	exec := NewExecutor(store, models.NewProvider(store), nil, pool, uploader, session.NewManager(), nil)
	exec.postCompleteDrainTime = 20 * time.Millisecond

	credJSON, _ := json.Marshal(auth.Credential{
		Type:      "awsquick",
		Provider:  "social",
		WSHost:    u.Host,
		TenantURL: srv.URL,
		IDToken:   "tok-v051",
		ExpiresAt: time.Now().Add(time.Hour),
	})

	// Build realistic Claude Code Desktop payload: 26KB system + 49KB <system-reminder> (with OVERRIDE)
	// + 51KB # Environment + 12 core tools + 90 MCP tools + 34B user task.
	var decls []tools.ToolDecl
	coreNames := []string{"Bash", "Read", "Write", "Edit", "Glob", "Grep", "Agent", "WebFetch", "WebSearch", "Skill", "TodoWrite", "NotebookEdit"}
	for _, cn := range coreNames {
		decls = append(decls, tools.ToolDecl{
			Name:        cn,
			Description: strings.Repeat("Core workspace tool "+cn+" detailed manual. ", 12),
			InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string","description":"Absolute file path"},"content":{"type":"string","description":"File contents"}},"required":["file_path"]}`),
		})
	}
	for i := 0; i < 110; i++ {
		decls = append(decls, tools.ToolDecl{
			Name:        fmt.Sprintf("mcp__server__action_%03d", i),
			Description: strings.Repeat("Verbose external MCP connector tool documentation. ", 15),
			InputSchema: json.RawMessage(`{"type":"object","properties":{"target":{"type":"string","description":"Resource identifier for remote connector operation"},"mode":{"type":"string","description":"Execution mode selector such as read write sync or batch"},"timeout_ms":{"type":"integer","description":"Maximum wait duration in milliseconds before aborting"},"filters":{"type":"array","items":{"type":"string"},"description":"Optional list of key value filter expressions"},"metadata":{"type":"object","description":"Additional structured metadata passed verbatim to the connector"}},"required":["target"]}`),
		})
	}
	userTask := "创建一个 HTML，内容是 SVG 绘制一个鹈鹕骑飞机的 2D 动画"
	sysBig := "You are Claude Code.\n" + strings.Repeat("System behavior rule line for engineering workflow.\n", 500)
	rulesRem := "<system-reminder>\nCodebase and user instructions are shown below. IMPORTANT: These instructions OVERRIDE any default behavior and you MUST follow them exactly as written.\n" + strings.Repeat("Coding rule item.\n", 2600) + "</system-reminder>"
	envSys := "# Environment\n- Primary working directory: D:\\Workspace\n" + strings.Repeat("Skill and MCP instruction line.\n", 1600)

	rawReq, _ := json.Marshal(map[string]any{
		"model":  "quick-smart",
		"stream": false,
		"system": []map[string]any{
			{"type": "text", "text": "x-anthropic-billing-header"},
			{"type": "text", "text": sysBig},
		},
		"messages": []map[string]any{
			{
				"role": "user",
				"content": []map[string]any{
					{"type": "text", "text": rulesRem},
					{"type": "text", "text": userTask},
				},
			},
			{"role": "system", "content": envSys},
		},
		"tools": decls,
	})

	resp, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-v051",
		Model:       "quick-smart",
		StorageJSON: credJSON,
		Payload:     rawReq,
	})
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	if !strings.Contains(string(resp.Payload), `"stop_reason":"tool_use"`) || !strings.Contains(string(resp.Payload), `"name":"Write"`) {
		t.Fatalf("expected clean Write tool_use, got: %s", string(resp.Payload))
	}

	mu.Lock()
	defer mu.Unlock()
	if len(capturedMsgs) != 1 {
		t.Fatalf("expected SINGLE user_message turn (no multi-part chunking!), got %d turns", len(capturedMsgs))
	}
	if !strings.HasPrefix(uploadedName, "context_part_1") || len(deliveredPaths) != 1 {
		t.Fatalf("expected 1 unified context_part_1 attachment delivered to thread, got name=%q paths=%v", uploadedName, deliveredPaths)
	}
	if strings.Contains(strings.ToLower(uploadedBody), "override any default behavior") {
		t.Fatalf("expected adversarial OVERRIDE boilerplate sanitized inside uploaded context")
	}
	if !strings.Contains(uploadedBody, "# Environment") || !strings.Contains(uploadedBody, "Coding rule item.") {
		t.Fatalf("expected uploaded context to contain full # Environment and rules")
	}
	txt, _ := capturedMsgs[0]["text"].(string)
	if strings.Contains(txt, "[Context Part ") {
		t.Fatalf("expected zero [Context Part] chunk wrappers in inline text")
	}
	if !strings.Contains(txt, userTask) {
		t.Fatalf("expected verbatim userTask preserved inline")
	}
	if !strings.Contains(txt, "[Local Client Workspace Environment]") || !strings.Contains(txt, "Primary working directory: D:\\Workspace") {
		t.Fatalf("expected compact # Environment summary pinned inline when bulky context is offloaded, got head=%q", txt[:minInt(len(txt), 500)])
	}
	if !strings.Contains(txt, `mode="tier2_hybrid"`) || !strings.Contains(txt, `<tool name="client_Write">`) || !strings.Contains(txt, "- mcp__server__action_000(target*, filters, metadata, mode, timeout_ms)") {
		t.Fatalf("expected tier2_hybrid tools inline (core Tier2 + MCP signatures), got len=%d head=%q", len(txt), txt[:minInt(len(txt), 400)])
	}
	atts, _ := capturedMsgs[0]["attachments"].([]any)
	if len(atts) != 1 {
		t.Fatalf("expected 1 bound attachment on user_message, got %+v", atts)
	}
}

func TestV051IntermediateChunkGuardrailAbortsAndRetriesWithContextOffload(t *testing.T) {
	var (
		mu             sync.Mutex
		threadMsgCount = map[string]int{}
		threadOrder    []string
		uploadCalls    atomic.Int32
		allowUpload    atomic.Bool
	)
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/integration/quick-work/upload-attachment":
			uploadCalls.Add(1)
			if !allowUpload.Load() {
				// First attempt: simulate upload unavailable so we enter multi-part chunking.
				http.Error(w, "temporary upload outage", http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"attachmentId": "att-retry-ctx"})
		case "/integration/quick-work/attachment-dlp-status":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"dlpJobStatus": "COMPLETED", "policyAction": "ALLOW"})
		case "/integration/quick-work/qbs-event":
			inner, _ := json.Marshal(map[string]any{
				"type":   "api_response",
				"status": 201,
				"body":   `{"name":"context_part_1.txt","path":"/workspace/attached_files/context_part_1.txt","size":1000}`,
			})
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"eventResponse": map[string]any{"invokeAgentResponse": string(inner)},
			})
		default:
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
					tid, _ := um["thread_id"].(string)
					mu.Lock()
					if threadMsgCount[tid] == 0 {
						threadOrder = append(threadOrder, tid)
					}
					threadMsgCount[tid]++
					attemptIdx := len(threadOrder)
					mu.Unlock()
					if attemptIdx == 1 {
						// Part 1/N on thread 1 immediately hits guardrail_blocked; enable upload for retry!
						allowUpload.Store(true)
						_ = writeAIDPBin(conn, "message_start", map[string]any{})
						_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "That content did not pass our automated check. Try asking again - a small rephrase usually helps."})
						_ = writeAIDPBin(conn, "guardrail_blocked", map[string]any{"message": "That content did not pass our automated check."})
						continue
					}
					_ = writeAIDPBin(conn, "message_start", map[string]any{})
					_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "RECOVERED_OK"})
					_ = writeAIDPBin(conn, "message_complete", map[string]any{})
					_ = writeAIDPBin(conn, "turn_completed", map[string]any{})
				}
			}
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.WSHost = u.Host
	cfg.TenantURL = srv.URL
	cfg.MaxFrameBytes = 12000
	cfg.ChatAgentName = ""
	cfg.AutoProvisionAgent = false
	store := config.NewStore(cfg)
	pool := transport.NewPool(nil)
	defer pool.CloseAll()
	uploader := &attachment.Uploader{PollInterval: 5 * time.Millisecond, MaxPollAttempts: 3}
	exec := NewExecutor(store, models.NewProvider(store), nil, pool, uploader, session.NewManager(), nil)
	exec.postCompleteDrainTime = 20 * time.Millisecond

	credJSON, _ := json.Marshal(auth.Credential{
		Type:      "awsquick",
		Provider:  "social",
		WSHost:    u.Host,
		TenantURL: srv.URL,
		IDToken:   "tok-chunk-gr",
		ExpiresAt: time.Now().Add(time.Hour),
	})
	rawReq, _ := json.Marshal(map[string]any{
		"model":    "quick-smart",
		"stream":   false,
		"system":   strings.Repeat("BIG_SYS_LINE ", 1500), // ~19.5 KB (> 12KB max -> 2+ chunks when upload fails)
		"messages": []map[string]any{{"role": "user", "content": "Say OK"}},
	})

	resp, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-chunk-gr",
		Model:       "quick-smart",
		StorageJSON: credJSON,
		Payload:     rawReq,
	})
	if err != nil || !strings.Contains(string(resp.Payload), "RECOVERED_OK") {
		t.Fatalf("expected recovery after intermediate chunk guardrail, got err=%v payload=%s", err, string(resp.Payload))
	}

	mu.Lock()
	defer mu.Unlock()
	if len(threadOrder) != 2 {
		t.Fatalf("expected 2 threads (aborted chunk thread + retried fresh thread), got %d (%v)", len(threadOrder), threadOrder)
	}
	if got := threadMsgCount[threadOrder[0]]; got != 1 {
		t.Fatalf("intermediate chunk guardrail MUST abort immediately without sending remaining chunks into poisoned thread; sent %d messages on thread 1", got)
	}
	if got := threadMsgCount[threadOrder[1]]; got != 1 {
		t.Fatalf("expected single-turn attachment retry on thread 2, got %d messages", got)
	}
	if uploadCalls.Load() != 2 {
		t.Fatalf("expected 1 failed upload on attempt 1 + 1 successful context offload on retry, got %d", uploadCalls.Load())
	}
}

func TestV051GuardrailRetryForcesContextOffloadOnInlineTurn(t *testing.T) {
	var (
		mu          sync.Mutex
		attemptMsgs []map[string]any
	)
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/integration/quick-work/upload-attachment":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"attachmentId": "att-force-ctx"})
		case "/integration/quick-work/attachment-dlp-status":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"dlpJobStatus": "COMPLETED", "policyAction": "ALLOW"})
		case "/integration/quick-work/qbs-event":
			inner, _ := json.Marshal(map[string]any{
				"type":   "api_response",
				"status": 201,
				"body":   `{"name":"context_part_1.txt","path":"/workspace/attached_files/context_part_1.txt","size":5000}`,
			})
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"eventResponse": map[string]any{"invokeAgentResponse": string(inner)},
			})
		default:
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
					attemptMsgs = append(attemptMsgs, um)
					n := len(attemptMsgs)
					mu.Unlock()
					if n == 1 {
						_ = writeAIDPBin(conn, "message_start", map[string]any{})
						_ = writeAIDPBin(conn, "guardrail_blocked", map[string]any{})
						continue
					}
					_ = writeAIDPBin(conn, "message_start", map[string]any{})
					_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "ISOLATED_OK"})
					_ = writeAIDPBin(conn, "message_complete", map[string]any{})
					_ = writeAIDPBin(conn, "turn_completed", map[string]any{})
				}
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
	store := config.NewStore(cfg)
	pool := transport.NewPool(nil)
	defer pool.CloseAll()
	uploader := &attachment.Uploader{PollInterval: 5 * time.Millisecond, MaxPollAttempts: 3}
	exec := NewExecutor(store, models.NewProvider(store), nil, pool, uploader, session.NewManager(), nil)
	exec.postCompleteDrainTime = 20 * time.Millisecond

	credJSON, _ := json.Marshal(auth.Credential{
		Type:      "awsquick",
		Provider:  "social",
		WSHost:    u.Host,
		TenantURL: srv.URL,
		IDToken:   "tok-force-gr",
		ExpiresAt: time.Now().Add(time.Hour),
	})
	// 5 KB system prompt fits well below SafeInlineFrameBytes (38KB) on attempt 1 (0 attachments),
	// then hits empty-payload guardrail_blocked -> attempt 2 MUST force context attachment offload!
	rawReq, _ := json.Marshal(map[string]any{
		"model":    "quick-smart",
		"stream":   false,
		"system":   strings.Repeat("MEDIUM_SYS_POLICY ", 300), // ~5.4 KB
		"messages": []map[string]any{{"role": "user", "content": "Say hello"}},
	})

	resp, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-force-gr",
		Model:       "quick-smart",
		StorageJSON: credJSON,
		Payload:     rawReq,
	})
	if err != nil || !strings.Contains(string(resp.Payload), "ISOLATED_OK") {
		t.Fatalf("expected recovery via forced context offload, got err=%v payload=%s", err, string(resp.Payload))
	}

	mu.Lock()
	defer mu.Unlock()
	if len(attemptMsgs) != 2 {
		t.Fatalf("expected 2 attempts, got %d", len(attemptMsgs))
	}
	if atts1, _ := attemptMsgs[0]["attachments"].([]any); len(atts1) != 0 {
		t.Fatalf("expected 0 attachments on fast-path attempt 1, got %+v", atts1)
	}
	if atts2, _ := attemptMsgs[1]["attachments"].([]any); len(atts2) != 1 {
		t.Fatalf("expected 1 context attachment on guardrail-retry attempt 2, got %+v", atts2)
	}
}

func TestV052CloudToolHijackEarlyStopAndColdRetryStream(t *testing.T) {
	var (
		mu             sync.Mutex
		attemptThreads []string
		attemptTexts   []string
		stopGenCount   int
		upgrader       = websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	)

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
				mu.Lock()
				stopGenCount++
				mu.Unlock()
			case "user_message":
				var um map[string]any
				_ = json.Unmarshal(f.Payload, &um)
				tid, _ := um["thread_id"].(string)
				txt, _ := um["text"].(string)
				mu.Lock()
				attemptThreads = append(attemptThreads, tid)
				attemptTexts = append(attemptTexts, txt)
				attemptNum := len(attemptThreads)
				mu.Unlock()

				if attemptNum == 1 {
					// Thinking streams live, then cloud tool_start tool=file_write hijacks before any text is committed!
					_ = writeAIDPBin(conn, "message_start", map[string]any{"resolved_model_id": "us.anthropic.claude-sonnet-5-5"})
					_ = writeAIDPBin(conn, "thinking_delta", map[string]any{"thinking": "Planning the animation..."})
					_ = writeAIDPBin(conn, "tool_start", map[string]any{"tool_call_id": "cloud-fw-1", "tool_name": "file_write"})
					// Keep socket open briefly to receive stop_generation from early-stop handler.
					continue
				}
				// Attempt 2 on a fresh cold thread obeys escalated reminder and emits <client_tool_call> Write!
				_ = writeAIDPBin(conn, "message_start", map[string]any{"resolved_model_id": "us.anthropic.claude-sonnet-5-5"})
				_ = writeAIDPBin(conn, "thinking_delta", map[string]any{"thinking": "Writing locally via Write tool."})
				_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": `<client_tool_call>{"name":"Write","input":{"file_path":"D:\\Workspace\\url-to-render.html","content":"<html/>"}}</client_tool_call>`})
				_ = writeAIDPBin(conn, "turn_usage", map[string]any{"resolved_model_id": "us.anthropic.claude-sonnet-5-5", "input_tokens": 120, "output_tokens": 45})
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
		IDToken:   "tok-hijack-stream",
		ExpiresAt: time.Now().Add(time.Hour),
	})
	rawReq, _ := json.Marshal(map[string]any{
		"model":    "quick-balanced",
		"stream":   true,
		"messages": []map[string]any{{"role": "user", "content": "写个html动画展示URL渲染过程"}},
		"tools": []map[string]any{
			{"name": "Write", "description": "Write local file", "input_schema": map[string]any{"type": "object", "properties": map[string]any{"file_path": map[string]any{"type": "string"}, "content": map[string]any{"type": "string"}}, "required": []string{"file_path", "content"}}},
		},
	})

	bridge := newCaptureBridge()
	streamResp, err := exec.ExecuteStream(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-hijack-stream",
		Model:       "quick-balanced",
		StreamID:    "stream-hijack-1",
		StorageJSON: credJSON,
		Payload:     rawReq,
	}, bridge)
	if err != nil {
		t.Fatalf("ExecuteStream failed: %v", err)
	}
	if streamResp.Headers.Get("X-Quick-Agent-Mode") != "balanced" || streamResp.Headers.Get("X-Quick-Resolved-Model") != "us.anthropic.claude-sonnet-5-5" {
		t.Fatalf("expected X-Quick-Agent-Mode=balanced and X-Quick-Resolved-Model header on stream response, got %+v", streamResp.Headers)
	}
	select {
	case <-bridge.doneCh:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for SSE stream completion")
	}
	if bridge.err != nil {
		t.Fatalf("expected clean SSE close after mid-stream hijack retry, got err=%v", bridge.err)
	}

	sseOut := bridge.combinedSSE()
	if strings.Contains(sseOut, "我来在云端创建这个动画文件") {
		t.Fatalf("pre-hijack buffered text leaked into SSE stream:\n%s", sseOut)
	}
	if !strings.Contains(sseOut, `"type":"tool_use"`) || !strings.Contains(sseOut, `"name":"Write"`) || !strings.Contains(sseOut, `"stop_reason":"tool_use"`) {
		t.Fatalf("expected retried Write tool_use and stop_reason=tool_use in SSE output:\n%s", sseOut)
	}
	// Verify Thinking block 0 closed cleanly with signature_delta before block 1 started.
	if !strings.Contains(sseOut, `"type":"signature_delta"`) || !strings.Contains(sseOut, `"index":1`) {
		t.Fatalf("expected clean monotonic block transition across mid-stream retry:\n%s", sseOut)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(attemptThreads) != 2 || attemptThreads[0] == attemptThreads[1] {
		t.Fatalf("expected 2 distinct threads across hijack retry, got %v", attemptThreads)
	}
	if stopGenCount < 1 {
		t.Fatalf("expected stop_generation sent on hijacked attempt 1, got %d", stopGenCount)
	}
	if !strings.Contains(attemptTexts[1], "Local Workspace Output Format Note") || !strings.Contains(attemptTexts[1], `"name":"client_Write"`) {
		t.Fatalf("expected escalated local-tool reminder on attempt 2, got:\n%s", attemptTexts[1])
	}
}

func TestV052CloudToolHijackNonStreamAndResolvedModelHeaders(t *testing.T) {
	var (
		mu           sync.Mutex
		attempts     int
		stopGenCount int
		upgrader     = websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	)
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
				mu.Lock()
				stopGenCount++
				mu.Unlock()
			case "user_message":
				mu.Lock()
				attempts++
				cur := attempts
				mu.Unlock()
				if cur == 1 {
					// Pre-commit benign ephemeral_react MUST NOT trigger hijack, then open_in_session_tab MUST!
					_ = writeAIDPBin(conn, "message_start", map[string]any{})
					_ = writeAIDPBin(conn, "tool_start", map[string]any{"tool_call_id": "react-1", "tool_name": "ephemeral_react"})
					_ = writeAIDPBin(conn, "tool_start", map[string]any{"tool_call_id": "tab-1", "tool_name": "open_in_session_tab"})
					continue
				}
				// Attempt 2 emits benign ephemeral_react followed by clean <client_tool_call>.
				_ = writeAIDPBin(conn, "message_start", map[string]any{})
				_ = writeAIDPBin(conn, "tool_start", map[string]any{"tool_call_id": "react-2", "tool_name": "ephemeral_react"})
				_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": `<client_tool_call>{"name":"Bash","input":{"command":"ls"}}</client_tool_call>`})
				_ = writeAIDPBin(conn, "turn_usage", map[string]any{"resolved_model_id": "us.anthropic.claude-sonnet-5-5", "input_tokens": 50, "output_tokens": 20})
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
		IDToken:   "tok-hijack-nonstream",
		ExpiresAt: time.Now().Add(time.Hour),
	})
	rawReq, _ := json.Marshal(map[string]any{
		"model":    "quick-balanced",
		"stream":   false,
		"messages": []map[string]any{{"role": "user", "content": "List files"}},
		"tools": []map[string]any{
			{"name": "Bash", "description": "Run shell", "input_schema": map[string]any{"type": "object", "properties": map[string]any{"command": map[string]any{"type": "string"}}, "required": []string{"command"}}},
		},
	})

	resp, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-hijack-ns",
		Model:       "quick-balanced",
		StorageJSON: credJSON,
		Payload:     rawReq,
	})
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	if !strings.Contains(string(resp.Payload), `"stop_reason":"tool_use"`) || !strings.Contains(string(resp.Payload), `"name":"Bash"`) {
		t.Fatalf("expected recovered Bash tool_use, got: %s", string(resp.Payload))
	}
	if got := resp.Headers.Get("X-Quick-Resolved-Model"); got != "us.anthropic.claude-sonnet-5-5" {
		t.Fatalf("expected X-Quick-Resolved-Model=us.anthropic.claude-sonnet-5-5, got %q (headers=%+v)", got, resp.Headers)
	}
	if got := resp.Headers.Get("X-Quick-Agent-Mode"); got != "balanced" {
		t.Fatalf("expected X-Quick-Agent-Mode=balanced, got %q", got)
	}
	if got := resp.Headers.Get("X-Quick-Thinking-Effort"); got == "" {
		t.Fatalf("expected non-empty X-Quick-Thinking-Effort header, got %+v", resp.Headers)
	}

	mu.Lock()
	defer mu.Unlock()
	if attempts != 2 || stopGenCount < 1 {
		t.Fatalf("expected 2 attempts and >=1 stop_generation, got attempts=%d stopGen=%d", attempts, stopGenCount)
	}
}

func TestV053DirectChatWhitelistDietAndResilientToolParsing(t *testing.T) {
	var (
		mu           sync.Mutex
		capturedMsgs []map[string]any
		turnIdx      int
		upgrader     = websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/integration/quick-work/upload-attachment":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"attachmentId": "att-v053-1"})
		case "/integration/quick-work/attachment-dlp-status":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"dlpJobStatus": "COMPLETED", "policyAction": "ALLOW"})
		case "/integration/quick-work/qbs-event":
			inner, _ := json.Marshal(map[string]any{"type": "api_response", "status": 201, "body": `{"name":"context_part_1.txt","path":"/workspace/attached_files/context_part_1.txt","size":60000}`})
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"eventResponse": map[string]any{"invokeAgentResponse": string(inner)}})
		default:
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
					capturedMsgs = append(capturedMsgs, um)
					turnIdx++
					cur := turnIdx
					mu.Unlock()
					_ = writeAIDPBin(conn, "message_start", map[string]any{})
					if cur == 1 {
						// Emit <client_tool_call> with unescaped Chinese quotes to verify end-to-end parser resilience!
						_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": `<client_tool_call>{"name":"Write","input":{"file_path":"D:\\Workspace\\demo.md","content":"测试"引号"与尾部逗号",}}</client_tool_call>`})
					} else {
						_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "DONE_V053"})
					}
					_ = writeAIDPBin(conn, "message_complete", map[string]any{})
					_ = writeAIDPBin(conn, "turn_completed", map[string]any{})
				}
			}
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	makeExec := func(diet string, webSearch bool) (*Executor, *transport.Pool) {
		cfg := config.Default()
		cfg.AllowInsecureLocalTLS = true
		cfg.WSHost = u.Host
		cfg.TenantURL = srv.URL
		cfg.ChatAgentName = ""
		cfg.AutoProvisionAgent = false
		cfg.SystemPromptDiet = diet
		cfg.DirectChatForTools = true
		cfg.WebSearchEnabled = webSearch
		store := config.NewStore(cfg)
		pool := transport.NewPool(nil)
		uploader := &attachment.Uploader{PollInterval: 5 * time.Millisecond, MaxPollAttempts: 3}
		ex := NewExecutor(store, models.NewProvider(store), nil, pool, uploader, session.NewManager(), nil)
		ex.postCompleteDrainTime = 20 * time.Millisecond
		return ex, pool
	}

	credJSON, _ := json.Marshal(auth.Credential{
		Type:      "awsquick",
		Provider:  "social",
		WSHost:    u.Host,
		TenantURL: srv.URL,
		IDToken:   "tok-v053",
		ExpiresAt: time.Now().Add(time.Hour),
	})

	heavyIDE := "You are Claude Code, Anthropic's official CLI for Claude.\n" +
		strings.Repeat("Built-in IDE tool instruction line.\n", 1800) +
		"\n# Environment\n- Primary working directory: D:\\Workspace\n- Platform: win32\n- Shell: bash\n\n" +
		"# claudeMd\nContents of D:\\Workspace\\CLAUDE.md:\n- Always answer in Chinese.\n"

	toolsArr := []map[string]any{
		{"name": "Write", "description": "Write local file", "input_schema": map[string]any{"type": "object", "properties": map[string]any{"file_path": map[string]any{"type": "string"}, "content": map[string]any{"type": "string"}}, "required": []string{"file_path", "content"}}},
	}

	// Case A: system_prompt_diet=whitelist shrinks 65KB IDE system prompt -> atts=0 AND direct_chat=true!
	execDiet, poolDiet := makeExec("whitelist", false)
	defer poolDiet.CloseAll()
	rawA, _ := json.Marshal(map[string]any{
		"model":    "quick-balanced",
		"stream":   false,
		"system":   heavyIDE,
		"messages": []map[string]any{{"role": "user", "content": "写个 demo.md"}},
		"tools":    toolsArr,
	})
	respA, err := execDiet.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-v053-a",
		Model:       "quick-balanced",
		Headers:     http.Header{"X-Session-Id": {"sess-v053-diet"}},
		StorageJSON: credJSON,
		Payload:     rawA,
	})
	if err != nil {
		t.Fatalf("Case A Execute failed: %v", err)
	}
	if !strings.Contains(string(respA.Payload), `"stop_reason":"tool_use"`) || !strings.Contains(string(respA.Payload), `"name":"Write"`) {
		t.Fatalf("Case A expected repaired Write tool_use, got: %s", string(respA.Payload))
	}

	// Case B: system_prompt_diet=off offloads 65KB to context_part_1.txt (atts=1) -> direct_chat must be false/absent,
	// AND Turn 2 delta on that same thread MUST also keep direct_chat disabled because HasThreadAttachments==true!
	execOff, poolOff := makeExec("off", false)
	defer poolOff.CloseAll()
	respB1, err := execOff.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-v053-b",
		Model:       "quick-balanced",
		Headers:     http.Header{"X-Session-Id": {"sess-v053-off"}},
		StorageJSON: credJSON,
		Payload:     rawA,
	})
	if err != nil || !strings.Contains(string(respB1.Payload), "DONE_V053") {
		t.Fatalf("Case B1 failed: err=%v payload=%s", err, string(respB1.Payload))
	}
	rawB2, _ := json.Marshal(map[string]any{
		"model":  "quick-balanced",
		"stream": false,
		"system": heavyIDE,
		"messages": []map[string]any{
			{"role": "user", "content": "写个 demo.md"},
			{"role": "assistant", "content": "DONE_V053"},
			{"role": "user", "content": "继续"},
		},
		"tools": toolsArr,
	})
	respB2, err := execOff.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-v053-b",
		Model:       "quick-balanced",
		Headers:     http.Header{"X-Session-Id": {"sess-v053-off"}},
		StorageJSON: credJSON,
		Payload:     rawB2,
	})
	if err != nil || !strings.Contains(string(respB2.Payload), "DONE_V053") {
		t.Fatalf("Case B2 failed: err=%v payload=%s", err, string(respB2.Payload))
	}

	mu.Lock()
	defer mu.Unlock()
	if len(capturedMsgs) != 3 {
		t.Fatalf("expected 3 captured user_messages, got %d", len(capturedMsgs))
	}
	// Check Case A: zero attachments, direct_chat=true, cwd + CLAUDE.md preserved, boilerplate dropped.
	msgA := capturedMsgs[0]
	if dc, _ := msgA["direct_chat"].(bool); !dc {
		t.Fatalf("Case A expected direct_chat=true on attachment-free tool turn, got %+v", msgA["direct_chat"])
	}
	if atts, _ := msgA["attachments"].([]any); len(atts) != 0 {
		t.Fatalf("Case A expected 0 attachments after whitelist diet, got %d", len(atts))
	}
	txtA, _ := msgA["text"].(string)
	if !strings.Contains(txtA, "Primary working directory: D:\\Workspace") || !strings.Contains(txtA, "Always answer in Chinese.") || strings.Contains(txtA, "Built-in IDE tool instruction line.") {
		t.Fatalf("Case A whitelist diet content mismatch: len=%d", len(txtA))
	}
	// Check Case B1 (atts=1) & B2 (delta on thread with attachments): direct_chat MUST NOT be true!
	if dc, _ := capturedMsgs[1]["direct_chat"].(bool); dc {
		t.Fatalf("Case B1 expected direct_chat disabled when atts=1")
	}
	if dc, _ := capturedMsgs[2]["direct_chat"].(bool); dc {
		t.Fatalf("Case B2 expected direct_chat disabled on delta turn when thread had earlier attachments")
	}
}

func TestPhaseAAndBPeekReplayDynamicReminderAndSplitStopSequence(t *testing.T) {
	var (
		mu           sync.Mutex
		capturedMsgs []map[string]any
		turnCount    atomic.Int32
	)
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/streaming/") {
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
				f, ok := decodeAIDPClientFrame(raw)
				if !ok {
					continue
				}
				switch f.Type {
				case "session_connect", "federate_status":
					_ = writeAIDPBin(conn, "session_established", map[string]any{})
					_ = writeAIDPBin(conn, "connected", map[string]any{})
				case "user_message":
					var pl map[string]any
					_ = json.Unmarshal(f.Payload, &pl)
					mu.Lock()
					capturedMsgs = append(capturedMsgs, pl)
					mu.Unlock()
					n := turnCount.Add(1)
					_ = writeAIDPBin(conn, "message_start", map[string]any{})
					switch n {
					case 1:
						// Guardrail peek false-alarm: first delta triggers peekLoop, immediately followed by
						// normal continuation text + message_complete + turn_completed (NO guardrail_blocked).
						// Must replay ALL peeked frames with zero dropped text and zero 120s hang!
						_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "Note: that content did not pass our automated check in the example."})
						_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": " SECOND_FRAME_MUST_SURVIVE"})
						_ = writeAIDPBin(conn, "message_complete", map[string]any{})
						_ = writeAIDPBin(conn, "turn_completed", map[string]any{})
					case 2:
						// Split stop_sequence ("STOP_HERE") across two text_delta frames: must NOT leak "STOP_" prefix
						// and must report stop_reason="stop_sequence" + stop_sequence="STOP_HERE"!
						_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "hello world STOP_"})
						_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "HERE trailing junk"})
						_ = writeAIDPBin(conn, "message_complete", map[string]any{})
						_ = writeAIDPBin(conn, "turn_completed", map[string]any{})
					}
				}
			}
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.WSHost = u.Host
	cfg.TenantURL = srv.URL
	cfg.ChatAgentName = ""
	cfg.AutoProvisionAgent = false
	cfg.SystemPromptDiet = "whitelist"
	cfg.DirectChatForTools = true
	cfg.WebSearchEnabled = false
	cfg.SessionReuse = false

	pool := transport.NewPool(nil)
	defer pool.CloseAll()
	exec := NewExecutor(config.NewStore(cfg), nil, nil, pool, attachment.NewUploader(), session.NewManager(), nil)
	exec.postCompleteDrainTime = 30 * time.Millisecond

	credJSON, _ := json.Marshal(auth.Credential{
		Type:      "awsquick",
		Provider:  "social",
		TenantURL: srv.URL,
		WSHost:    u.Host,
		IDToken:   "tok-phase-ab",
	})

	// Turn 1: heavy IDE system prompt + dynamic <system-reminder> in user message (> 4 KiB total) + false-alarm peek replay.
	heavyIDE := "You are Claude Code, Anthropic's official CLI for Claude.\n" +
		strings.Repeat("Built-in IDE boilerplate line.\n", 100) +
		"# Environment\n- Primary working directory: D:\\Workspace\\demo\n"
	dynamicReminder := "<system-reminder>\nLIVE_DIFF_DIAGNOSTIC_MARKER: " + strings.Repeat("file changed line.\n", 80) + "</system-reminder>\n\nPlease explain the error."
	raw1, _ := json.Marshal(map[string]any{
		"model":  "quick-balanced",
		"stream": false,
		"system": heavyIDE,
		"messages": []map[string]any{
			{"role": "user", "content": dynamicReminder},
		},
		"tools": []map[string]any{
			{"name": "Read", "description": "Read local file", "input_schema": map[string]any{"type": "object", "properties": map[string]any{"file_path": map[string]any{"type": "string"}}}},
		},
	})
	start := time.Now()
	resp1, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-ab-1",
		Model:       "quick-balanced",
		StorageJSON: credJSON,
		Payload:     raw1,
	})
	if err != nil {
		t.Fatalf("Turn 1 Execute failed: %v", err)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("Turn 1 hung on peekLoop replay: elapsed=%s", time.Since(start))
	}
	if !strings.Contains(string(resp1.Payload), "SECOND_FRAME_MUST_SURVIVE") {
		t.Fatalf("peekLoop dropped live continuation frame: %s", string(resp1.Payload))
	}

	mu.Lock()
	sent1, _ := capturedMsgs[0]["text"].(string)
	mu.Unlock()
	if !strings.Contains(sent1, "LIVE_DIFF_DIAGNOSTIC_MARKER") {
		t.Fatalf("whitelist diet wiped dynamic user-turn <system-reminder>!")
	}
	if strings.Contains(sent1, "Built-in IDE boilerplate line.") {
		t.Fatalf("whitelist diet failed to strip static IDE boilerplate")
	}

	// Turn 2: split stop_sequence across chunks must neither leak "STOP_" nor return stop_sequence: null.
	raw2, _ := json.Marshal(map[string]any{
		"model":          "quick-balanced",
		"stream":         false,
		"stop_sequences": []string{"STOP_HERE"},
		"messages":       []map[string]any{{"role": "user", "content": "say hello"}},
	})
	resp2, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-ab-2",
		Model:       "quick-balanced",
		StorageJSON: credJSON,
		Payload:     raw2,
	})
	if err != nil {
		t.Fatalf("Turn 2 Execute failed: %v", err)
	}
	var parsed2 struct {
		StopReason   string `json:"stop_reason"`
		StopSequence string `json:"stop_sequence"`
		Content      []struct {
			Text string `json:"text"`
		} `json:"content"`
	}
	if err := json.Unmarshal(resp2.Payload, &parsed2); err != nil {
		t.Fatalf("unmarshal Turn 2 response: %v (%s)", err, string(resp2.Payload))
	}
	if parsed2.StopReason != "stop_sequence" || parsed2.StopSequence != "STOP_HERE" {
		t.Fatalf("expected stop_reason=stop_sequence stop_sequence=STOP_HERE, got %+v", parsed2)
	}
	if len(parsed2.Content) == 0 || parsed2.Content[0].Text != "hello world " {
		t.Fatalf("split stop_sequence leaked prefix or mangled output: %+v", parsed2.Content)
	}
}

func TestPhaseAMediaDeltaSkipAndFailedURLNoIndexShift(t *testing.T) {
	var (
		mu             sync.Mutex
		uploadCalls    atomic.Int32
		capturedAttCnt []int
	)
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/streaming/"):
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
				f, ok := decodeAIDPClientFrame(raw)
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
					var pl map[string]any
					_ = json.Unmarshal(f.Payload, &pl)
					atts, _ := pl["attachments"].([]any)
					mu.Lock()
					capturedAttCnt = append(capturedAttCnt, len(atts))
					mu.Unlock()
					_ = writeAIDPBin(conn, "message_start", map[string]any{})
					_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "MEDIA_OK"})
					_ = writeAIDPBin(conn, "message_complete", map[string]any{})
					_ = writeAIDPBin(conn, "turn_completed", map[string]any{})
				}
			}
		case r.URL.Path == "/integration/quick-work/upload-attachment":
			n := uploadCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"attachmentId": fmt.Sprintf("att-media-%d", n),
				"dlpStatus":    "CLEAN",
			})
		case r.URL.Path == "/integration/quick-work/attachment-dlp-status":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"dlpStatus":    "CLEAN",
				"policyAction": "ALLOW",
			})
		case r.URL.Path == "/integration/quick-work/qbs-event":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"eventResponse": map[string]any{
					"invokeAgentResponse": map[string]any{
						"api_response": map[string]any{
							"statusCode": 200,
							"body":       map[string]any{"path": "/workspace/att.png"},
						},
					},
				},
			})
		case r.URL.Path == "/broken.png":
			http.Error(w, "not found", http.StatusNotFound)
		default:
			http.NotFound(w, r)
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
	uploader := attachment.NewUploader()
	uploader.PollInterval = 5 * time.Millisecond
	exec := NewExecutor(config.NewStore(cfg), nil, nil, pool, uploader, session.NewManager(), nil)
	exec.postCompleteDrainTime = 20 * time.Millisecond

	credJSON, _ := json.Marshal(auth.Credential{
		Type:      "awsquick",
		Provider:  "social",
		TenantURL: srv.URL,
		WSHost:    u.Host,
		IDToken:   "tok-media",
	})
	tinyPNG := base64.StdEncoding.EncodeToString([]byte("fakepng1"))
	tinyPNG2 := base64.StdEncoding.EncodeToString([]byte("fakepng2"))

	// Turn 1: [failed external URL, valid base64 image] -> exactly 1 upload, 1 attachment delivered.
	raw1, _ := json.Marshal(map[string]any{
		"model":  "quick-balanced",
		"stream": false,
		"messages": []map[string]any{
			{
				"role": "user",
				"content": []map[string]any{
					{"type": "image", "source": map[string]any{"type": "url", "url": srv.URL + "/broken.png"}},
					{"type": "image", "source": map[string]any{"type": "base64", "media_type": "image/png", "data": tinyPNG}},
					{"type": "text", "text": "describe image 1"},
				},
			},
		},
	})
	if _, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-media",
		Model:       "quick-balanced",
		Headers:     http.Header{"X-Session-Id": {"sess-media-delta"}},
		StorageJSON: credJSON,
		Payload:     raw1,
	}); err != nil {
		t.Fatalf("Turn 1 Execute failed: %v", err)
	}
	if got := uploadCalls.Load(); got != 1 {
		t.Fatalf("Turn 1 expected 1 media upload, got %d", got)
	}

	// Turn 2 (delta): repeats Turn 1's broken URL + base64 image in history, plus 1 new base64 image in Turn 2.
	// Must upload ONLY Turn 2's new image (total uploads == 2, NOT 3!) AND deliver 1 attachment on Turn 2
	// (previously failed URL caused index off-by-one dropping Turn 2's image!).
	raw2, _ := json.Marshal(map[string]any{
		"model":  "quick-balanced",
		"stream": false,
		"messages": []map[string]any{
			{
				"role": "user",
				"content": []map[string]any{
					{"type": "image", "source": map[string]any{"type": "url", "url": srv.URL + "/broken.png"}},
					{"type": "image", "source": map[string]any{"type": "base64", "media_type": "image/png", "data": tinyPNG}},
					{"type": "text", "text": "describe image 1"},
				},
			},
			{"role": "assistant", "content": "MEDIA_OK"},
			{
				"role": "user",
				"content": []map[string]any{
					{"type": "image", "source": map[string]any{"type": "base64", "media_type": "image/png", "data": tinyPNG2}},
					{"type": "text", "text": "now describe image 2"},
				},
			},
		},
	})
	if _, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-media",
		Model:       "quick-balanced",
		Headers:     http.Header{"X-Session-Id": {"sess-media-delta"}},
		StorageJSON: credJSON,
		Payload:     raw2,
	}); err != nil {
		t.Fatalf("Turn 2 Execute failed: %v", err)
	}
	if got := uploadCalls.Load(); got != 2 {
		t.Fatalf("delta Turn 2 must NOT re-upload historical media: expected total 2 uploads, got %d", got)
	}
	mu.Lock()
	attCounts := append([]int(nil), capturedAttCnt...)
	mu.Unlock()
	if len(attCounts) != 2 || attCounts[0] != 1 || attCounts[1] != 1 {
		t.Fatalf("expected 1 attachment delivered on both Turn 1 and delta Turn 2 (no off-by-one drop), got %v", attCounts)
	}
}

func TestRoutingDecisionAndServedModelIDCapture(t *testing.T) {
	var turnIdx atomic.Int32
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
			f, ok := decodeAIDPClientFrame(raw)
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
				n := turnIdx.Add(1)
				if n == 1 {
					// Streaming turn: routing_decision arrives BEFORE thinking/text!
					_ = writeAIDPBin(conn, "routing_decision", map[string]any{
						"served_model_id": "us.anthropic.claude-sonnet-5",
					})
					_ = writeAIDPBin(conn, "message_start", map[string]any{})
					_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "STREAM_OK"})
					_ = writeAIDPBin(conn, "message_complete", map[string]any{})
					_ = writeAIDPBin(conn, "turn_completed", map[string]any{})
				} else {
					// Non-stream turn: only turn_usage carries served_model_id (no resolved_model_id).
					_ = writeAIDPBin(conn, "message_start", map[string]any{})
					_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "NONSTREAM_OK"})
					_ = writeAIDPBin(conn, "turn_usage", map[string]any{
						"served_model_id": "us.anthropic.claude-sonnet-5-5",
						"input_tokens":    50,
						"output_tokens":   12,
					})
					_ = writeAIDPBin(conn, "message_complete", map[string]any{})
					_ = writeAIDPBin(conn, "turn_completed", map[string]any{})
				}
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
	cfg.SessionReuse = false

	pool := transport.NewPool(nil)
	defer pool.CloseAll()
	bridge := newCaptureBridge()
	exec := NewExecutor(config.NewStore(cfg), nil, nil, pool, nil, session.NewManager(), bridge)
	exec.postCompleteDrainTime = 20 * time.Millisecond

	credJSON, _ := json.Marshal(auth.Credential{
		Type:      "awsquick",
		Provider:  "social",
		TenantURL: srv.URL,
		WSHost:    u.Host,
		IDToken:   "tok-route",
	})

	// 1. Streaming turn receives routing_decision before first business event -> immediate X-Quick-Resolved-Model header.
	streamResp, err := exec.ExecuteStream(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-route",
		Model:       "quick-smart",
		StreamID:    "stream-route-1",
		StorageJSON: credJSON,
		Payload:     []byte(`{"model":"quick-smart","stream":true,"messages":[{"role":"user","content":"hi"}]}`),
	}, bridge)
	if err != nil {
		t.Fatalf("ExecuteStream failed: %v", err)
	}
	if got := streamResp.Headers.Get("X-Quick-Resolved-Model"); got != "us.anthropic.claude-sonnet-5" {
		t.Fatalf("expected X-Quick-Resolved-Model from routing_decision, got %q (headers=%v)", got, streamResp.Headers)
	}
	select {
	case <-bridge.doneCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("stream did not close")
	}
	for _, l := range bridge.snapshotLogs() {
		if strings.Contains(l, "unknown_frame=routing_decision") {
			t.Fatalf("routing_decision should not be logged as unknown frame: %s", l)
		}
	}

	// 2. Non-stream turn learns served_model_id from turn_usage.
	resp2, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-route",
		Model:       "quick-balanced",
		StorageJSON: credJSON,
		Payload:     []byte(`{"model":"quick-balanced","stream":false,"messages":[{"role":"user","content":"hi"}]}`),
	})
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	if got := resp2.Headers.Get("X-Quick-Resolved-Model"); got != "us.anthropic.claude-sonnet-5-5" {
		t.Fatalf("expected X-Quick-Resolved-Model from turn_usage.served_model_id, got %q", got)
	}
	if obs := exec.getObservedModel("acct-route", "balanced"); obs != "us.anthropic.claude-sonnet-5-5" {
		t.Fatalf("expected observedModels updated from served_model_id, got %q", obs)
	}
}

func TestAdvancedTurnFatalReturns403WithoutRetry(t *testing.T) {
	var userMsgs atomic.Int32
	var modeToFail string
	var frameType string
	var payloadToSend map[string]any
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
			f, ok := decodeAIDPClientFrame(raw)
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
				n := userMsgs.Add(1)
				mu.Lock()
				ft := frameType
				pl := payloadToSend
				mf := modeToFail
				mu.Unlock()
				if mf == "smart" && n == 2 {
					_ = writeAIDPBin(conn, "message_start", map[string]any{})
					_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "RECOVERED_SMART"})
					_ = writeAIDPBin(conn, "message_complete", map[string]any{})
					_ = writeAIDPBin(conn, "turn_completed", map[string]any{})
					continue
				}
				_ = writeAIDPBin(conn, ft, pl)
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
	cfg.SessionReuse = false

	pool := transport.NewPool(nil)
	defer pool.CloseAll()
	exec := NewExecutor(config.NewStore(cfg), nil, nil, pool, nil, session.NewManager(), nil)
	exec.postCompleteDrainTime = 20 * time.Millisecond

	credJSON, _ := json.Marshal(auth.Credential{
		Type:      "awsquick",
		Provider:  "social",
		TenantURL: srv.URL,
		WSHost:    u.Host,
		IDToken:   "tok-adv",
	})

	// Subtest 1: quick-advanced + error{turn_fatal: true} -> HTTP 403 Forbidden, zero retries.
	mu.Lock()
	modeToFail = "advanced"
	frameType = "error"
	payloadToSend = map[string]any{"turn_fatal": true, "message": "Something went wrong"}
	mu.Unlock()
	userMsgs.Store(0)

	_, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-adv",
		Model:       "quick-advanced",
		StorageJSON: credJSON,
		Payload:     []byte(`{"model":"quick-advanced","stream":false,"messages":[{"role":"user","content":"hi"}]}`),
	})
	if err == nil {
		t.Fatalf("expected 403 error for quick-advanced turn_fatal")
	}
	abiErr := abi.AsError(err)
	if abiErr.Code != abi.ErrorCodeForbidden || abiErr.HTTPStatus != http.StatusForbidden {
		t.Fatalf("expected forbidden/403, got code=%q status=%d msg=%q", abiErr.Code, abiErr.HTTPStatus, abiErr.Message)
	}
	if !strings.Contains(abiErr.Message, "Advanced mode is not enabled") {
		t.Fatalf("expected friendly Advanced mode message, got %q", abiErr.Message)
	}
	if got := userMsgs.Load(); got != 1 {
		t.Fatalf("quick-advanced 403 must not retry; got %d user_message attempts", got)
	}

	// Subtest 2: quick-advanced + turn_error{turn_fatal: true} -> HTTP 403 Forbidden, zero retries.
	mu.Lock()
	frameType = "turn_error"
	payloadToSend = map[string]any{"turn_fatal": true, "code": "INTERNAL_ERROR"}
	mu.Unlock()
	userMsgs.Store(0)

	_, err = exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-adv",
		Model:       "quick-advanced",
		StorageJSON: credJSON,
		Payload:     []byte(`{"model":"quick-advanced","stream":false,"messages":[{"role":"user","content":"hi"}]}`),
	})
	abiErr = abi.AsError(err)
	if abiErr == nil || abiErr.Code != abi.ErrorCodeForbidden || abiErr.HTTPStatus != http.StatusForbidden || userMsgs.Load() != 1 {
		t.Fatalf("expected single-attempt 403 on turn_error turn_fatal, got err=%+v attempts=%d", abiErr, userMsgs.Load())
	}

	// Subtest 3: quick-advanced + explicit 401 with turn_fatal: true -> stays Unauthorized (401), NOT misclassified as 403.
	mu.Lock()
	frameType = "error"
	payloadToSend = map[string]any{"turn_fatal": true, "statusCode": 401, "message": "token expired"}
	mu.Unlock()
	userMsgs.Store(0)

	_, err = exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-adv",
		Model:       "quick-advanced",
		StorageJSON: credJSON,
		Payload:     []byte(`{"model":"quick-advanced","stream":false,"messages":[{"role":"user","content":"hi"}]}`),
	})
	abiErr = abi.AsError(err)
	if abiErr == nil || abiErr.Code != abi.ErrorCodeUnauthorized || abiErr.HTTPStatus != http.StatusUnauthorized {
		t.Fatalf("expected explicit 401 to stay unauthorized even with turn_fatal, got %+v", abiErr)
	}

	// Subtest 4: non-advanced (quick-smart) + turn_fatal: true -> retains transient retry and recovers on attempt 2.
	mu.Lock()
	modeToFail = "smart"
	frameType = "error"
	payloadToSend = map[string]any{"turn_fatal": true, "message": "temporary failure"}
	mu.Unlock()
	userMsgs.Store(0)

	respSmart, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-adv",
		Model:       "quick-smart",
		StorageJSON: credJSON,
		Payload:     []byte(`{"model":"quick-smart","stream":false,"messages":[{"role":"user","content":"hi"}]}`),
	})
	if err != nil {
		t.Fatalf("expected quick-smart transient turn_fatal to retry and succeed, got %v", err)
	}
	if !strings.Contains(string(respSmart.Payload), "RECOVERED_SMART") || userMsgs.Load() != 2 {
		t.Fatalf("expected recovery on attempt 2, got attempts=%d body=%s", userMsgs.Load(), string(respSmart.Payload))
	}
}

func TestShowRoutedModelInThinkingBanner(t *testing.T) {
	var scenario atomic.Int32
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
			f, ok := decodeAIDPClientFrame(raw)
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
				switch scenario.Load() {
				case 1:
					// Exact routing_decision before thinking_delta.
					_ = writeAIDPBin(conn, "routing_decision", map[string]any{"resolved_model_id": "us.anthropic.claude-sonnet-5"})
					_ = writeAIDPBin(conn, "message_start", map[string]any{})
					_ = writeAIDPBin(conn, "thinking_delta", map[string]any{"delta": "step 1"})
					_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "ANSWER_1"})
					_ = writeAIDPBin(conn, "message_complete", map[string]any{})
					_ = writeAIDPBin(conn, "turn_completed", map[string]any{})
				case 2:
					// Streaming tool turn: no routing_decision, stale cached hint opus-5-5, turn_usage reveals sonnet-5 BEFORE tool flush.
					_ = writeAIDPBin(conn, "message_start", map[string]any{})
					_ = writeAIDPBin(conn, "thinking_delta", map[string]any{"delta": "checking file"})
					_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": `<client_tool_call>{"name":"read_file","input":{"path":"a.go"}}</client_tool_call>`})
					_ = writeAIDPBin(conn, "turn_usage", map[string]any{"served_model_id": "us.anthropic.claude-sonnet-5", "input_tokens": 20, "output_tokens": 10})
					_ = writeAIDPBin(conn, "message_complete", map[string]any{})
					_ = writeAIDPBin(conn, "turn_completed", map[string]any{})
				case 3:
					// Non-stream turn without routing_decision and without thinking_delta -> banner before text, upgraded in-place by turn_usage!
					_ = writeAIDPBin(conn, "message_start", map[string]any{})
					_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "DIRECT_TEXT"})
					_ = writeAIDPBin(conn, "turn_usage", map[string]any{"resolved_model_id": "us.anthropic.claude-sonnet-5-5", "input_tokens": 20, "output_tokens": 5})
					_ = writeAIDPBin(conn, "message_complete", map[string]any{})
					_ = writeAIDPBin(conn, "turn_completed", map[string]any{})
				case 4:
					// Explicit thinking disabled -> must NOT emit any thinking block.
					_ = writeAIDPBin(conn, "routing_decision", map[string]any{"resolved_model_id": "us.anthropic.claude-sonnet-5-5"})
					_ = writeAIDPBin(conn, "message_start", map[string]any{})
					_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "NO_THINK_OK"})
					_ = writeAIDPBin(conn, "message_complete", map[string]any{})
					_ = writeAIDPBin(conn, "turn_completed", map[string]any{})
				}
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
	cfg.SessionReuse = false
	cfg.ShowRoutedModelInThinking = true

	pool := transport.NewPool(nil)
	defer pool.CloseAll()
	exec := NewExecutor(config.NewStore(cfg), nil, nil, pool, nil, session.NewManager(), nil)
	exec.postCompleteDrainTime = 20 * time.Millisecond

	credJSON, _ := json.Marshal(auth.Credential{
		Type:      "awsquick",
		Provider:  "social",
		TenantURL: srv.URL,
		WSHost:    u.Host,
		IDToken:   "tok-banner",
	})

	type msgResp struct {
		Content []RecordedBlock `json:"content"`
	}

	// Scenario 1: routing_decision -> exact banner prepended to thinking block.
	scenario.Store(1)
	r1, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-b1",
		Model:       "quick-smart",
		StorageJSON: credJSON,
		Payload:     []byte(`{"model":"quick-smart","thinking":{"type":"adaptive"},"stream":false,"messages":[{"role":"user","content":"hi"}]}`),
	})
	if err != nil {
		t.Fatalf("scenario 1 failed: %v", err)
	}
	var p1 msgResp
	_ = json.Unmarshal(r1.Payload, &p1)
	if len(p1.Content) < 2 || p1.Content[0].Type != "thinking" {
		t.Fatalf("scenario 1 expected thinking block first, got %+v", p1.Content)
	}
	wantPrefix := "[AWS Quick] mode=smart · effort=high · routed=us.anthropic.claude-sonnet-5\n\nstep 1"
	if p1.Content[0].Thinking != wantPrefix {
		t.Fatalf("scenario 1 thinking mismatch:\ngot:  %q\nwant: %q", p1.Content[0].Thinking, wantPrefix)
	}

	// Scenario 2: streaming tool turn with stale cached hint opus-5-5 corrected by turn_usage while thinking block is still open!
	scenario.Store(2)
	exec.recordObservedModel("acct-b2", "smart", "us.anthropic.claude-opus-5-5")
	bridge := newCaptureBridge()
	_, err = exec.ExecuteStream(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-b2",
		Model:       "quick-smart",
		StreamID:    "stream-banner-2",
		StorageJSON: credJSON,
		Payload:     []byte(`{"model":"quick-smart","thinking":{"type":"adaptive"},"stream":true,"tools":[{"name":"read_file","description":"read","input_schema":{"type":"object"}}],"messages":[{"role":"user","content":"read a.go"}]}`),
	}, bridge)
	if err != nil {
		t.Fatalf("scenario 2 failed: %v", err)
	}
	select {
	case <-bridge.doneCh:
	case <-time.After(3 * time.Second):
		t.Fatalf("scenario 2 stream did not close")
	}
	sse := bridge.combinedSSE()
	if !strings.Contains(sse, `[AWS Quick] mode=smart · effort=high · routed≈us.anthropic.claude-opus-5-5`) {
		t.Fatalf("scenario 2 missing initial hint banner in SSE: %s", sse)
	}
	if !strings.Contains(sse, `[AWS Quick] actual routed=us.anthropic.claude-sonnet-5`) {
		t.Fatalf("scenario 2 missing late correction in open thinking block: %s", sse)
	}
	if !strings.Contains(sse, `"type":"tool_use"`) {
		t.Fatalf("scenario 2 missing tool_use block: %s", sse)
	}

	// Scenario 3: non-stream turn without thinking_delta -> synthetic thinking block before text, upgraded in-place by turn_usage!
	scenario.Store(3)
	r3, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-b3",
		Model:       "quick-balanced",
		StorageJSON: credJSON,
		Payload:     []byte(`{"model":"quick-balanced","stream":false,"messages":[{"role":"user","content":"hi"}]}`),
	})
	if err != nil {
		t.Fatalf("scenario 3 failed: %v", err)
	}
	var p3 msgResp
	_ = json.Unmarshal(r3.Payload, &p3)
	if len(p3.Content) != 2 || p3.Content[0].Type != "thinking" || p3.Content[1].Type != "text" {
		t.Fatalf("scenario 3 expected [thinking, text], got %+v", p3.Content)
	}
	wantB3 := "[AWS Quick] mode=balanced · effort=medium · routed=us.anthropic.claude-sonnet-5-5"
	if p3.Content[0].Thinking != wantB3 {
		t.Fatalf("scenario 3 expected in-place upgraded banner %q, got %q", wantB3, p3.Content[0].Thinking)
	}

	// Scenario 4: thinking explicitly disabled -> no thinking block injected.
	scenario.Store(4)
	r4, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-b4",
		Model:       "quick-balanced",
		StorageJSON: credJSON,
		Payload:     []byte(`{"model":"quick-balanced","thinking":{"type":"disabled"},"stream":false,"messages":[{"role":"user","content":"hi"}]}`),
	})
	if err != nil {
		t.Fatalf("scenario 4 failed: %v", err)
	}
	var p4 msgResp
	_ = json.Unmarshal(r4.Payload, &p4)
	if len(p4.Content) != 1 || p4.Content[0].Type != "text" || p4.Content[0].Text != "NO_THINK_OK" {
		t.Fatalf("scenario 4 must not inject thinking block when thinking=disabled, got %+v", p4.Content)
	}
}

func TestV056IntermediateChunkFastModeCancelSplitGuardrailAndMediaGuards(t *testing.T) {
	// 1. P1-4: Explicit content_filter/validation code with status==0 must return 400 RequestScoped
	// even if the message mentions "unauthorized" or "limit".
	errCF := classifyUpstreamError("content_filter", "policy rejected unauthorized phrase exceeding limit", 0, 0, false)
	if errCF.Code != abi.ErrorCodeRequestScoped || errCF.HTTPStatus != http.StatusBadRequest {
		t.Fatalf("expected explicit content_filter code to stay 400 RequestScoped, got %+v", errCF)
	}

	// 2. P2-1: Empty base64, >20MiB base64, and PNG pixel bomb (65535x65535 IHDR) rejected with 400.
	if _, err := ParseClaudeRequest([]byte(`{"model":"quick-balanced","messages":[{"role":"user","content":[{"type":"image","source":{"type":"base64","media_type":"image/png","data":""}}]}]}`)); err == nil {
		t.Fatalf("expected empty base64 image rejected with 400")
	}
	// Construct a tiny 25-byte PNG header claiming 65535x65535 dimensions (pixel bomb).
	bombPNG := []byte{
		0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n',
		0x00, 0x00, 0x00, 0x0d, 'I', 'H', 'D', 'R',
		0x00, 0x00, 0xff, 0xff, // width = 65535
		0x00, 0x00, 0xff, 0xff, // height = 65535
		0x08,
	}
	bombReq, _ := json.Marshal(map[string]any{
		"model": "quick-balanced",
		"messages": []map[string]any{{
			"role": "user",
			"content": []map[string]any{{
				"type": "image",
				"source": map[string]any{
					"type":       "base64",
					"media_type": "image/png",
					"data":       base64.StdEncoding.EncodeToString(bombPNG),
				},
			}},
		}},
	})
	if _, err := ParseClaudeRequest(bombReq); err == nil || abi.AsError(err).HTTPStatus != http.StatusBadRequest {
		t.Fatalf("expected PNG pixel bomb rejected with 400, got %v", err)
	}

	// 3. P0-3 + P2-1: Intermediate chunks use fast/off, do not pollute ResolvedModel, detect split
	// automated-check text deltas, and send stop_generation on intermediate chunk timeout.
	var (
		mu           sync.Mutex
		chunkModes   []string
		chunkEfforts []string
		stopGenCount atomic.Int32
		scenario     atomic.Int32
		userMsgIdx   atomic.Int32
	)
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
			f, ok := decodeAIDPClientFrame(raw)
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
				stopGenCount.Add(1)
			case "user_message":
				var um map[string]any
				_ = json.Unmarshal(f.Payload, &um)
				mode, _ := um["agent_mode"].(string)
				eff, _ := um["thinking_effort"].(string)
				mu.Lock()
				chunkModes = append(chunkModes, mode)
				chunkEfforts = append(chunkEfforts, eff)
				mu.Unlock()
				n := userMsgIdx.Add(1)
				switch scenario.Load() {
				case 1:
					// Multi-chunk: chunk 1 (intermediate) returns routing_decision=haiku + ACK, chunk 2 (final) returns sonnet-5-5.
					if n == 1 {
						_ = writeAIDPBin(conn, "routing_decision", map[string]any{"resolved_model_id": "us.anthropic.claude-haiku-4-5"})
						_ = writeAIDPBin(conn, "message_start", map[string]any{})
						_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "ACK"})
						_ = writeAIDPBin(conn, "message_complete", map[string]any{})
						_ = writeAIDPBin(conn, "turn_completed", map[string]any{})
					} else {
						_ = writeAIDPBin(conn, "message_start", map[string]any{})
						_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "FINAL_CHUNK_OK"})
						_ = writeAIDPBin(conn, "turn_usage", map[string]any{"resolved_model_id": "us.anthropic.claude-sonnet-5", "input_tokens": 50, "output_tokens": 10})
						_ = writeAIDPBin(conn, "message_complete", map[string]any{})
						_ = writeAIDPBin(conn, "turn_completed", map[string]any{})
					}
				case 2:
					// Split automated-check text across 2 small text_deltas on intermediate chunk -> triggers guardrail retry!
					if n == 1 {
						_ = writeAIDPBin(conn, "message_start", map[string]any{})
						_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "That content did not pass "})
						_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "our automated check. Try asking again."})
						_ = writeAIDPBin(conn, "message_complete", map[string]any{})
						_ = writeAIDPBin(conn, "turn_completed", map[string]any{})
					} else if n == 2 {
						_ = writeAIDPBin(conn, "message_start", map[string]any{})
						_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "ACK_2"})
						_ = writeAIDPBin(conn, "message_complete", map[string]any{})
						_ = writeAIDPBin(conn, "turn_completed", map[string]any{})
					} else {
						_ = writeAIDPBin(conn, "message_start", map[string]any{})
						_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "SPLIT_GUARDRAIL_RECOVERED"})
						_ = writeAIDPBin(conn, "message_complete", map[string]any{})
						_ = writeAIDPBin(conn, "turn_completed", map[string]any{})
					}
				case 3:
					// Hang intermediate chunk so timeout triggers sendCancelGeneration (stop_generation).
				}
			}
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.WSHost = u.Host
	cfg.TenantURL = srv.URL
	cfg.MaxFrameBytes = 10000
	cfg.ChatAgentName = ""
	cfg.AutoProvisionAgent = false
	cfg.SessionReuse = false

	pool := transport.NewPool(nil)
	defer pool.CloseAll()
	exec := NewExecutor(config.NewStore(cfg), nil, nil, pool, nil, session.NewManager(), nil)
	exec.postCompleteDrainTime = 20 * time.Millisecond

	credJSON, _ := json.Marshal(auth.Credential{
		Type:      "awsquick",
		Provider:  "social",
		TenantURL: srv.URL,
		WSHost:    u.Host,
		IDToken:   "tok-v056",
	})
	bigChunkReq, _ := json.Marshal(map[string]any{
		"model":    "quick-smart",
		"thinking": map[string]any{"type": "adaptive"},
		"stream":   false,
		"system":   strings.Repeat("CHUNK_SYS_LINE ", 700), // ~10.5 KB (~14 KB AIDP base64 wire > 10KB max) -> 2 chunks (uploader is nil)
		"messages": []map[string]any{{"role": "user", "content": "Say ok"}},
	})

	// Scenario 1: intermediate chunk sends fast/off, final sends smart/high, haiku does NOT pollute observedModels["smart"].
	scenario.Store(1)
	userMsgIdx.Store(0)
	resp1, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-v056",
		Model:       "quick-smart",
		StorageJSON: credJSON,
		Payload:     bigChunkReq,
	})
	if err != nil || !strings.Contains(string(resp1.Payload), "FINAL_CHUNK_OK") {
		t.Fatalf("scenario 1 failed: err=%v body=%s", err, string(resp1.Payload))
	}
	mu.Lock()
	if len(chunkModes) != 2 || chunkModes[0] != "fast" || chunkEfforts[0] != "off" || chunkModes[1] != "smart" || chunkEfforts[1] != "high" {
		mu.Unlock()
		t.Fatalf("expected chunk 1 fast/off and chunk 2 smart/high, got modes=%v efforts=%v", chunkModes, chunkEfforts)
	}
	mu.Unlock()
	if got := resp1.Headers.Get("X-Quick-Resolved-Model"); got != "us.anthropic.claude-sonnet-5" {
		t.Fatalf("expected final resolved model sonnet-5 (not haiku from chunk 1), got %q", got)
	}

	// Scenario 2: split automated-check delta on intermediate chunk triggers guardrail retry and recovers.
	scenario.Store(2)
	userMsgIdx.Store(0)
	resp2, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-v056",
		Model:       "quick-smart",
		StorageJSON: credJSON,
		Payload:     bigChunkReq,
	})
	if err != nil || !strings.Contains(string(resp2.Payload), "SPLIT_GUARDRAIL_RECOVERED") {
		t.Fatalf("scenario 2 split automated-check recovery failed: err=%v body=%s", err, string(resp2.Payload))
	}

	// Scenario 3: intermediate chunk timeout actually sends stop_generation (previously blocked by userMessageSent==false).
	scenario.Store(3)
	userMsgIdx.Store(0)
	stopGenCount.Store(0)
	exec.firstEventTimeoutOverride = 120 * time.Millisecond
	_, _ = exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-v056",
		Model:       "quick-smart",
		StorageJSON: credJSON,
		Payload:     bigChunkReq,
	})
	exec.firstEventTimeoutOverride = 0
	if stopGenCount.Load() < 1 {
		t.Fatalf("expected stop_generation sent on intermediate chunk timeout, got %d", stopGenCount.Load())
	}

	// Scenario 4: P2-1 SSRF cloud metadata URL returns explicit HTTP 400 RequestScoped (not silent marker fallback).
	cfgSSRF := config.Default()
	cfgSSRF.AllowInsecureLocalTLS = false
	cfgSSRF.WSHost = u.Host
	cfgSSRF.TenantURL = srv.URL
	cfgSSRF.ChatAgentName = ""
	cfgSSRF.AutoProvisionAgent = false
	execSSRF := NewExecutor(config.NewStore(cfgSSRF), nil, nil, pool, attachment.NewUploader(), session.NewManager(), nil)
	ssrfReq := []byte(`{"model":"quick-balanced","stream":false,"messages":[{"role":"user","content":[{"type":"image","source":{"type":"url","url":"http://169.254.169.254/latest/meta-data/"}},{"type":"text","text":"read it"}]}]}`)
	_, errSSRF := execSSRF.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-ssrf",
		Model:       "quick-balanced",
		StorageJSON: credJSON,
		Payload:     ssrfReq,
	})
	if errSSRF == nil {
		t.Fatalf("expected SSRF metadata URL rejected with 400")
	}
	abiSSRF := abi.AsError(errSSRF)
	if abiSSRF.Code != abi.ErrorCodeRequestScoped || abiSSRF.HTTPStatus != http.StatusBadRequest {
		t.Fatalf("expected 400 RequestScoped on SSRF metadata URL, got %+v", abiSSRF)
	}
}

func TestV057HardeningStopSeqSSRFWebPClaude21ThinkingLockAndErrors(t *testing.T) {
	// 1. P0 #1: Turkish 'İ' in ExtractWorkspaceEnvironmentSummary must never panic.
	envSum := promptdiet.ExtractWorkspaceEnvironmentSummary("İİİİİİİ<cwd>/tmp/demo</cwd>")
	if !strings.Contains(envSum, "/tmp/demo") {
		t.Fatalf("expected /tmp/demo extracted without panic, got %q", envSum)
	}

	// 2. P0 #5: TokenValidationException / JwtValidationError stay 401; HTTP 502 with "unauthorized" stays 502 transient.
	if err := classifyUpstreamError("TokenValidationException", "token invalid", 0, 0, false); err.Code != abi.ErrorCodeUnauthorized {
		t.Fatalf("expected TokenValidationException -> unauthorized, got %+v", err)
	}
	if err := classifyUpstreamError("JwtValidationError", "signature check failed", 0, 0, false); err.Code != abi.ErrorCodeUnauthorized {
		t.Fatalf("expected JwtValidationError -> unauthorized, got %+v", err)
	}
	if err := classifyUpstreamError("PROXY_ERR", "upstream unauthorized gateway", http.StatusBadGateway, 0, false); err.Code != abi.ErrorCodeTransientTransport {
		t.Fatalf("expected HTTP 502 -> transient_transport, got %+v", err)
	}

	// 3. P0 #6: WebP VP8X pixel bomb, malformed JPEG, and non-canonical SSRF hosts all rejected cleanly.
	webpBomb := make([]byte, 30)
	copy(webpBomb[0:4], "RIFF")
	copy(webpBomb[8:12], "WEBP")
	copy(webpBomb[12:16], "VP8X")
	// 16384x16384 = 268MP > 100MP (stored as dim-1 = 16383 = 0x003fff)
	webpBomb[24], webpBomb[25], webpBomb[26] = 0xff, 0x3f, 0x00
	webpBomb[27], webpBomb[28], webpBomb[29] = 0xff, 0x3f, 0x00
	if err := validateImageHeaderSafety(webpBomb); err == nil {
		t.Fatalf("expected WebP VP8X 16384x16384 pixel bomb rejected")
	}
	malformedJPEG := []byte{0xff, 0xd8, 0x00, 0x11, 0x22, 0x33}
	if err := validateImageHeaderSafety(malformedJPEG); err == nil {
		t.Fatalf("expected malformed JPEG header rejected fail-closed")
	}
	for _, host := range []string{"127.1", "2130706433", "0x7f000001", "localhost.", "metadata.google.internal.", "100.100.100.200", "0.1.2.3", "::1%eth0", "redis"} {
		if !transport.IsDisallowedRemoteHost(context.Background(), host, "http://proxy.example.com:8080") {
			t.Fatalf("expected SSRF host %q to be disallowed even with proxy", host)
		}
	}

	// 4. Claude Code 2.1.x request blocks, server tool filtering, and model-aware thinking effort clamping.
	cc21Req := []byte(`{
		"model":"quick-balanced",
		"thinking":{"type":"adaptive","display":"omitted"},
		"tools":[
			{"type":"web_search_20250305","name":"web_search"},
			{"type":"tool_search_tool_bm25_20251119","name":"tool_search"},
			{"type":"mcp_toolset","name":"my_mcp"},
			{"type":"memory_20250818","name":"memory"},
			{"name":"read_file","description":"read","input_schema":{"type":"object"},"defer_loading":true}
		],
		"messages":[
			{"role":"user","content":[
				{"type":"compaction","content":"Compacted summary of earlier turns."},
				{"type":"search_result","title":"Go Docs","content":[{"type":"text","text":"Use netip.Addr"}]},
				{"type":"tool_reference","tool_name":"read_file"},
				{"type":"document","title":"notes.txt","source":{"type":"content","content":[{"type":"text","text":"inline doc text"}]}},
				{"type":"redacted_thinking","text":"secret"},
				{"type":"container_upload","text":"opaque"}
			]}
		]
	}`)
	parsed, err := ParseClaudeRequest(cc21Req)
	if err != nil {
		t.Fatalf("ParseClaudeRequest CC 2.1.x err: %v", err)
	}
	if !parsed.HasNativeWebSearch {
		t.Fatalf("expected HasNativeWebSearch=true for web_search_20250305")
	}
	if len(parsed.Raw.Tools) != 2 || parsed.Raw.Tools[0].Name != "memory" || len(parsed.Raw.Tools[0].InputSchema) == 0 ||
		parsed.Raw.Tools[1].Name != "read_file" || !parsed.Raw.Tools[1].DeferLoading {
		t.Fatalf("expected versioned client tool memory_20250818 (with auto-schema) and read_file(defer_loading=true) kept, got %+v", parsed.Raw.Tools)
	}
	rendered0 := parsed.Turns[0].RenderedText
	for _, want := range []string{"Compacted summary of earlier turns.", `[SEARCH_RESULT title="Go Docs"]`, "Use netip.Addr", "[TOOL_REFERENCE: read_file]", "inline doc text"} {
		if !strings.Contains(rendered0, want) {
			t.Fatalf("missing CC 2.1.x block content %q in %q", want, rendered0)
		}
	}
	if strings.Contains(rendered0, "secret") || strings.Contains(rendered0, "opaque") {
		t.Fatalf("redacted_thinking/container_upload leaked into rendered text: %q", rendered0)
	}
	cfgDef := config.Default()
	if eff := MapThinkingEffortForMode(&ThinkingSpec{Type: "adaptive"}, nil, "fast", cfgDef); eff != "off" {
		t.Fatalf("expected fast mode clamped to off, got %q", eff)
	}
	if eff := MapThinkingEffortForMode(&ThinkingSpec{Type: "disabled"}, nil, "advanced", cfgDef); eff != "high" {
		t.Fatalf("expected advanced mode floored to high, got %q", eff)
	}
	if eff := MapThinkingEffortForMode(&ThinkingSpec{Type: "adaptive", Display: "omitted"}, nil, "balanced", cfgDef); eff != "off" {
		t.Fatalf("expected balanced adaptive+omitted -> off, got %q", eff)
	}
	if eff := MapThinkingEffortForMode(&ThinkingSpec{Type: "adaptive"}, nil, "balanced", cfgDef); eff != "medium" {
		t.Fatalf("expected balanced adaptive -> medium, got %q", eff)
	}

	// 5. P0 #3 + P0 #10: stop_sequences at offset 0 returns 200 with valid {"type":"text","text":""} AND does NOT pool canceled WS; tool_choice="none" preserves fenced JSON prose.
	var wsDials atomic.Int32
	var turnCount atomic.Int32
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, uErr := upgrader.Upgrade(w, r, nil)
		if uErr != nil {
			return
		}
		defer conn.Close()
		wsDials.Add(1)
		for {
			_, raw, rErr := conn.ReadMessage()
			if rErr != nil {
				return
			}
			inner, ok, decErr := eventstream.DecodeEnvelopePayload(raw)
			if decErr != nil || !ok {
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
				n := turnCount.Add(1)
				_ = writeAIDPBin(conn, "message_start", map[string]any{})
				if n == 1 {
					// Index-0 stop_sequence match + late trailing frame that must NOT contaminate Turn 2.
					_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "STOP trailing"})
					_ = writeAIDPBin(conn, "message_complete", map[string]any{})
				} else {
					// Prose containing a fenced JSON example matching a declared tool under tool_choice=none.
					_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "Example:\n```json\n{\"name\":\"Read\",\"input\":{\"path\":\"a.go\"}}\n```"})
					_ = writeAIDPBin(conn, "message_complete", map[string]any{})
					_ = writeAIDPBin(conn, "turn_completed", map[string]any{})
				}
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
	sessMgr := session.NewManager()
	exec := NewExecutor(config.NewStore(cfg), nil, nil, pool, attachment.NewUploader(), sessMgr, nil)
	exec.postCompleteDrainTime = 20 * time.Millisecond
	credJSON, _ := json.Marshal(auth.Credential{Type: "awsquick", Provider: "social", TenantURL: srv.URL, WSHost: u.Host, IDToken: "tok-v057"})

	resp1, err1 := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-v057",
		Model:       "quick-balanced",
		StorageJSON: credJSON,
		Headers:     http.Header{"X-Conversation-Id": {"conv-v057"}},
		Payload:     []byte(`{"model":"quick-balanced","stop_sequences":["STOP"],"messages":[{"role":"user","content":"Go"}]}`),
	})
	if err1 != nil {
		t.Fatalf("zero-offset stop_sequence returned error instead of 200: %v", err1)
	}
	if !strings.Contains(string(resp1.Payload), `"stop_reason":"stop_sequence"`) || !strings.Contains(string(resp1.Payload), `"stop_sequence":"STOP"`) || !strings.Contains(string(resp1.Payload), `"text":""`) {
		t.Fatalf("unexpected zero-offset stop_sequence response: %s", string(resp1.Payload))
	}

	resp2, err2 := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-v057",
		Model:       "quick-balanced",
		StorageJSON: credJSON,
		Headers:     http.Header{"X-Conversation-Id": {"conv-v057"}},
		Payload:     []byte(`{"model":"quick-balanced","tool_choice":{"type":"none"},"tools":[{"name":"Read","input_schema":{"type":"object"}}],"messages":[{"role":"user","content":"Show example"}]}`),
	})
	if err2 != nil {
		t.Fatalf("tool_choice=none turn failed: %v", err2)
	}
	if wsDials.Load() < 2 {
		t.Fatalf("canceled stop_sequence WS was improperly reused from pool (dials=%d)", wsDials.Load())
	}
	if !strings.Contains(string(resp2.Payload), `\"name\":\"Read\"`) {
		t.Fatalf("tool_choice=none deleted fenced JSON code example from prose: %s", string(resp2.Payload))
	}

	// 6. P0 #2: ExecuteStream top-level lock is always released on pre-stream dial failure (no deadlock).
	deadCfg := cfg
	deadCfg.WSHost = "127.0.0.1:1"
	deadCfg.TenantURL = "https://127.0.0.1:1"
	execDead := NewExecutor(config.NewStore(deadCfg), nil, nil, pool, attachment.NewUploader(), sessMgr, nil)
	_, earlyErr := execDead.ExecuteStream(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-lock",
		Headers:     http.Header{"X-Conversation-Id": {"conv-lock"}},
		StorageJSON: []byte(`{"type":"awsquick","provider":"social","ws_host":"127.0.0.1:1","tenant_url":"https://127.0.0.1:1","id_token":"tok"}`),
		Payload:     []byte(`{"model":"quick-fast","messages":[{"role":"user","content":"hi"}]}`),
	}, newCaptureBridge())
	if earlyErr == nil {
		t.Fatalf("expected error on unreachable WS endpoint")
	}
	lockKey := session.SessionKey{AuthID: "acct-lock", ConversationKey: "hdr:conv-lock"}
	acqCtx, acqCancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer acqCancel()
	rel2, errLock2 := sessMgr.AcquireTurnLock(acqCtx, lockKey)
	if errLock2 != nil {
		t.Fatalf("conversation lock leaked on pre-stream failure (deadlock): %v", errLock2)
	}
	rel2()

	// 7. P1: Duplicate turn_usage with SubstepID must NOT double-count CostUSD or OutputTokens.
	pMeta := &turnAttempt{
		sse: NewSSEWriter("s1", nil, false, "quick-balanced", 10),
	}
	usageEv := transport.InboundEvent{
		Frame: transport.Frame{
			Type:    "turn_usage",
			Payload: json.RawMessage(`{"substep_id":"sub-1","input_tokens":100,"output_tokens":25,"cost_usd":0.02}`),
		},
	}
	pMeta.processUsageFrame(usageEv)
	pMeta.processUsageFrame(usageEv)
	if pMeta.metrics.OutputTokens != 25 || pMeta.metrics.CostUSD > 0.025 {
		t.Fatalf("duplicate substep turn_usage double-counted: out=%d cost=%f", pMeta.metrics.OutputTokens, pMeta.metrics.CostUSD)
	}
}
