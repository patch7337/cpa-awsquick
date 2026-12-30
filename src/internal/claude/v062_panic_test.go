package claude

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/models"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
	"github.com/gorilla/websocket"
)

// panicHarness is a fake Quick upstream whose text_delta frames carrying "boom" make turn frame
// handling panic. It counts open upstream sockets so tests can prove a panicking attempt never
// leaks its checked-out connection.
type panicHarness struct {
	srv       *httptest.Server
	exec      *Executor
	pool      *transport.Pool
	openConns atomic.Int32
	credJSON  []byte
}

func newPanicHarness(t *testing.T, replyFrames func(c *websocket.Conn)) *panicHarness {
	t.Helper()
	hook := func(f transport.Frame) {
		if f.Type == "text_delta" && bytes.Contains(f.Payload, []byte("boom")) {
			panic("injected frame handling panic")
		}
	}
	turnFrameHookForTest.Store(&hook)
	t.Cleanup(func() { turnFrameHookForTest.Store(nil) })

	h := &panicHarness{}
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	h.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/streaming/quickwork-chat-bidirectional-stream" {
			http.NotFound(w, r)
			return
		}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		h.openConns.Add(1)
		defer h.openConns.Add(-1)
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
				replyFrames(conn)
			}
		}
	}))
	t.Cleanup(h.srv.Close)

	u, _ := url.Parse(h.srv.URL)
	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.WSHost = u.Host
	cfg.TenantURL = h.srv.URL
	store := config.NewStore(cfg)
	bridge := newCaptureBridge()
	h.pool = transport.NewPool(bridge.Log)
	t.Cleanup(h.pool.CloseAll)
	h.exec = NewExecutor(store, models.NewProvider(store), auth.NewManager(store, bridge), h.pool, nil, session.NewManager(), bridge)
	h.exec.postCompleteDrainTime = 20 * time.Millisecond
	h.credJSON, _ = json.Marshal(auth.Credential{
		Type:        "awsquick",
		Provider:    "social",
		TenantURL:   h.srv.URL,
		WSHost:      u.Host,
		IDToken:     "id-ok",
		AccessToken: "acc-ok",
		ExpiresAt:   time.Now().Add(time.Hour),
	})
	return h
}

func (h *panicHarness) request(stream bool) abi.ExecutorRequest {
	body := `{"model":"quick-smart","stream":false,"messages":[{"role":"user","content":"hi"}]}`
	if stream {
		body = `{"model":"quick-smart","stream":true,"messages":[{"role":"user","content":"hi"}]}`
	}
	return abi.ExecutorRequest{AuthID: "acct-panic", StreamID: "str-panic", Model: "quick-smart", StorageJSON: h.credJSON, Payload: []byte(body)}
}

// waitNoOpenConns proves the panicking attempt closed (rather than leaked) its pooled socket.
func (h *panicHarness) waitNoOpenConns(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if h.openConns.Load() == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("upstream socket still open after a recovered panic: %d", h.openConns.Load())
}

func requirePluginError(t *testing.T, err error) {
	t.Helper()
	var abiErr *abi.Error
	if !errors.As(err, &abiErr) || abiErr.HTTPStatus != http.StatusInternalServerError {
		t.Fatalf("expected a 500 plugin error from the recovered panic, got %v", err)
	}
}

func TestV062PanicWhileAwaitingFirstEventFailsCleanly(t *testing.T) {
	h := newPanicHarness(t, func(c *websocket.Conn) {
		_ = writeAIDPBin(c, "text_delta", map[string]any{"delta": "boom"})
	})
	_, err := h.exec.ExecuteStream(context.Background(), h.request(true), newCaptureBridge())
	requirePluginError(t, err)
	h.waitNoOpenConns(t)
}

func TestV062PanicInStreamingDrainClosesStreamCleanly(t *testing.T) {
	h := newPanicHarness(t, func(c *websocket.Conn) {
		_ = writeAIDPBin(c, "message_start", map[string]any{})
		_ = writeAIDPBin(c, "text_delta", map[string]any{"delta": "hello "})
		_ = writeAIDPBin(c, "text_delta", map[string]any{"delta": "boom"})
	})
	bridge := newCaptureBridge()
	if _, err := h.exec.ExecuteStream(context.Background(), h.request(true), bridge); err != nil {
		t.Fatalf("stream should start before the injected panic: %v", err)
	}
	select {
	case <-bridge.doneCh:
	case <-time.After(5 * time.Second):
		t.Fatalf("stream was never closed after the recovered panic")
	}
	if bridge.err == nil || bridge.err.HTTPStatus != http.StatusInternalServerError {
		t.Fatalf("expected the stream to close with a 500 plugin error, got %+v", bridge.err)
	}
	h.waitNoOpenConns(t)
}

func TestV062PanicInNonStreamingDrainFailsCleanly(t *testing.T) {
	h := newPanicHarness(t, func(c *websocket.Conn) {
		_ = writeAIDPBin(c, "message_start", map[string]any{})
		_ = writeAIDPBin(c, "text_delta", map[string]any{"delta": "hello "})
		_ = writeAIDPBin(c, "text_delta", map[string]any{"delta": "boom"})
	})
	_, err := h.exec.Execute(context.Background(), h.request(false))
	requirePluginError(t, err)
	h.waitNoOpenConns(t)
}
