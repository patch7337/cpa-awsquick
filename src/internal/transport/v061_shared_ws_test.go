package transport

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/eventstream"
	"github.com/gorilla/websocket"
)

func TestV061ConnTokenRefreshAndSmartIdleTTL(t *testing.T) {
	var (
		mu              sync.Mutex
		refreshedTokens []string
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
			inner, ok, decErr := eventstream.DecodeEnvelopePayload(data)
			if decErr != nil || !ok {
				continue
			}
			var f struct {
				Type  string `json:"type"`
				Token string `json:"token"`
			}
			_ = json.Unmarshal(inner, &f)
			switch f.Type {
			case "federate_status":
				_ = conn.WriteMessage(websocket.BinaryMessage, makeAIDPWireFrame(t, map[string]any{"type": "session_established", "payload": map[string]any{}}))
				_ = conn.WriteMessage(websocket.BinaryMessage, makeAIDPWireFrame(t, map[string]any{"type": "connected", "payload": map[string]any{}}))
			case "token_refresh":
				mu.Lock()
				refreshedTokens = append(refreshedTokens, f.Token)
				mu.Unlock()
			}
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	pool := NewPool(nil)
	defer pool.CloseAll()

	snap := AuthSnapshot{AuthID: "acct-tok", Provider: "social", WSHost: u.Host, IDToken: "tok-old"}
	c, _, err := pool.CheckoutConversation(context.Background(), "conv-1", snap, cfg)
	if err != nil {
		t.Fatalf("checkout failed: %v", err)
	}
	if err := c.RefreshTokenNow("tok-new-v061"); err != nil {
		t.Fatalf("RefreshTokenNow failed: %v", err)
	}
	if got := c.Snapshot().IDToken; got != "tok-new-v061" {
		t.Fatalf("expected updated IDToken tok-new-v061, got %q", got)
	}
	c.SetLastThreadID("th-abc")
	if got := c.LastThreadID(); got != "th-abc" {
		t.Fatalf("expected LastThreadID th-abc, got %q", got)
	}

	// Smart idle TTL: direct OAuth gets 30m, proxied/CBOR capped at 20m.
	pool.mu.Lock()
	directTTL := pool.effectiveIdleTTLLocked(c)
	c.metaMu.Lock()
	c.snap.ProxyURL = "http://127.0.0.1:7890"
	c.metaMu.Unlock()
	proxiedTTL := pool.effectiveIdleTTLLocked(c)
	pool.mu.Unlock()
	if directTTL != defaultDirectConnIdleTTL || proxiedTTL != defaultProxiedConnIdleTTL {
		t.Fatalf("unexpected smart idle TTLs: direct=%s proxied=%s", directTTL, proxiedTTL)
	}

	// Wait briefly for server read loop to observe token_refresh frame.
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(refreshedTokens)
		mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(refreshedTokens) != 1 || refreshedTokens[0] != "tok-new-v061" {
		t.Fatalf("expected server to receive token_refresh frame with tok-new-v061, got %v", refreshedTokens)
	}
}
