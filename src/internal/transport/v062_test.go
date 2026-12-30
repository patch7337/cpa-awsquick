package transport

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/eventstream"
	"github.com/gorilla/websocket"
)

func TestV062ConnPriorThreadTracking(t *testing.T) {
	c := &Conn{}
	c.SetLastThreadID("th-a")
	if c.IsPriorThread("th-a") {
		t.Fatalf("the active thread is never prior")
	}
	c.SetLastThreadID("th-b")
	if !c.IsPriorThread("th-a") || c.IsPriorThread("th-b") || c.IsPriorThread("") {
		t.Fatalf("expected th-a prior and th-b active")
	}
	c.SetLastThreadID("th-a") // conversation A borrows the socket again
	if c.IsPriorThread("th-a") || !c.IsPriorThread("th-b") {
		t.Fatalf("re-activated thread must leave the prior set; previous one must enter it")
	}
	for i := 0; i < maxPriorThreadIDs+5; i++ {
		c.SetLastThreadID("th-" + string(rune('A'+i)))
	}
	c.metaMu.Lock()
	n := len(c.priorThreadIDs)
	c.metaMu.Unlock()
	if n > maxPriorThreadIDs {
		t.Fatalf("prior thread set must stay bounded, got %d", n)
	}
}

func TestV062IsStaleConnError(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{io.EOF, true},
		{syscall.ECONNRESET, true},
		{errors.New("http: server closed idle connection"), true},
		{errors.New("wsarecv: An existing connection was forcibly closed by the remote host."), true},
		{errors.New("wsasend: An established connection was aborted by the software in your host machine."), true},
		{context.Canceled, false},
		{context.DeadlineExceeded, false},
		{errors.New("x509: certificate signed by unknown authority"), false},
		{nil, false},
	} {
		if got := IsStaleConnError(tc.err); got != tc.want {
			t.Fatalf("IsStaleConnError(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

func TestV062DoQuickRESTRetriesStaleConnOnlyWhenOptedIn(t *testing.T) {
	newServer := func() (*httptest.Server, *atomic.Int32) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if hits.Add(1) == 1 {
				// Simulate a keep-alive socket the server already closed: drop without a response.
				hj, ok := w.(http.Hijacker)
				if !ok {
					t.Errorf("hijack unsupported")
					return
				}
				conn, _, err := hj.Hijack()
				if err == nil {
					_ = conn.Close()
				}
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))
		return srv, &hits
	}
	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true

	srv, hits := newServer()
	defer srv.Close()
	resp, err := DoQuickREST(WithStaleConnRetry(context.Background()), cfg, "", http.MethodPost, srv.URL+"/x", "", nil, []byte(`{}`), 5*time.Second, TLSOptions{})
	if err != nil || resp.StatusCode != http.StatusOK || hits.Load() != 2 {
		t.Fatalf("opted-in call must retry once after a dropped connection: status=%d err=%v hits=%d", resp.StatusCode, err, hits.Load())
	}

	srv2, hits2 := newServer()
	defer srv2.Close()
	if _, err := DoQuickREST(context.Background(), cfg, "", http.MethodPost, srv2.URL+"/x", "", nil, []byte(`{}`), 5*time.Second, TLSOptions{}); err == nil || hits2.Load() != 1 {
		t.Fatalf("calls without the opt-in must not replay POSTs: err=%v hits=%d", err, hits2.Load())
	}
}

func TestV062DoQuickRESTNeverReplaysAfterResponseHeaders(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		// Headers promise 100 bytes, then the socket dies mid-body: the server already processed
		// the request, so this must surface as an error instead of being replayed.
		w.Header().Set("Content-Length", "100")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"partial":`))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, err := hj.Hijack(); err == nil {
				_ = conn.Close()
			}
		}
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	_, err := DoQuickREST(WithStaleConnRetry(context.Background()), cfg, "", http.MethodPost, srv.URL+"/x", "", nil, []byte(`{}`), 5*time.Second, TLSOptions{})
	if err == nil || hits.Load() != 1 {
		t.Fatalf("a body-read failure after response headers must not be retried: err=%v hits=%d", err, hits.Load())
	}
}

func TestV062ReadLoopPanicSurfacesTerminalErrorBeforeClose(t *testing.T) {
	hook := func(f Frame) {
		if f.Type == "panic_for_test" {
			panic("injected frame handling panic")
		}
	}
	frameHookForTest.Store(&hook)
	defer frameHookForTest.Store(nil)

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
			inner, ok, decErr := eventstream.DecodeEnvelopePayload(data)
			if decErr != nil || !ok {
				continue
			}
			var f struct {
				Type string `json:"type"`
			}
			_ = json.Unmarshal(inner, &f)
			switch f.Type {
			case "federate_status":
				_ = conn.WriteMessage(websocket.BinaryMessage, makeAIDPWireFrame(t, map[string]any{"type": "session_established", "payload": map[string]any{}}))
				_ = conn.WriteMessage(websocket.BinaryMessage, makeAIDPWireFrame(t, map[string]any{"type": "connected", "payload": map[string]any{}}))
			case "user_message":
				_ = conn.WriteMessage(websocket.BinaryMessage, makeAIDPWireFrame(t, map[string]any{"type": "text_complete", "payload": map[string]any{}}))
				_ = conn.WriteMessage(websocket.BinaryMessage, makeAIDPWireFrame(t, map[string]any{"type": "panic_for_test", "payload": map[string]any{}}))
			}
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.AllowInsecureLocalTLS = true
	pool := NewPool(nil)
	defer pool.CloseAll()
	c, err := pool.DialEphemeral(context.Background(), AuthSnapshot{AuthID: "acct-panic", Provider: "social", WSHost: u.Host, IDToken: "tok"}, cfg)
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	defer c.Close()
	if err := c.Send(map[string]any{"type": "user_message", "payload": map[string]any{"text": "hi"}}); err != nil {
		t.Fatalf("send failed: %v", err)
	}

	sawComplete := false
	deadline := time.After(5 * time.Second)
	for {
		select {
		case ev, ok := <-c.Events():
			if !ok {
				t.Fatalf("events closed without a terminal error after a readLoop panic (sawComplete=%v)", sawComplete)
			}
			if ev.Err != nil {
				if !strings.Contains(ev.Err.Error(), "panic in transport.readLoop") {
					t.Fatalf("expected the recovered panic as terminal error, got %v", ev.Err)
				}
				if !sawComplete {
					t.Fatalf("frames before the panic must still be delivered in order")
				}
				select {
				case <-c.doneCh:
				case <-time.After(2 * time.Second):
					t.Fatalf("readLoop must finish its teardown after a recovered panic")
				}
				if c.Alive() {
					t.Fatalf("a connection whose readLoop panicked must be dead")
				}
				return
			}
			if ev.Frame.Type == "text_complete" {
				sawComplete = true
			}
		case <-deadline:
			t.Fatalf("timed out waiting for the terminal error (sawComplete=%v)", sawComplete)
		}
	}
}
