package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func TestV060TokenRefreshDoesNotBlockOnSlowUserInfoOrAgentProvision(t *testing.T) {
	tokenIssued := make(chan struct{}, 1)
	releaseUserInfo := make(chan struct{})
	var tokenCalls atomic.Int32

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			n := tokenCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"accessToken":  fmt.Sprintf("fresh-access-%d", n),
				"refreshToken": fmt.Sprintf("fresh-refresh-%d", n),
				"expiresIn":    3600,
			})
			select {
			case tokenIssued <- struct{}{}:
			default:
			}
		case userInfoEndpoint:
			// Simulate slow downstream user-info / outpost discovery.
			select {
			case <-releaseUserInfo:
			case <-time.After(2 * time.Second):
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"actorArn":      "arn:aws:quick:us-east-1:123456789012:user/demo",
				"userAccountId": "123456789012",
				"email":         "demo@example.com",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.AutoProvisionAgent = false
	mgr := NewManager(config.NewStore(cfg), nil)
	defer mgr.Shutdown()

	authID := "acct-concurrent-v060"
	expiredCred := Credential{
		Provider:     "social",
		OIDCEndpoint: srv.URL,
		TenantURL:    srv.URL,
		ClientID:     "cid-1",
		ClientSecret: "csec-1",
		AccessToken:  "stale-access",
		RefreshToken: "rt-1",
		ExpiresAt:    time.Now().UTC().Add(-10 * time.Minute),
	}

	// Goroutine 1 starts refresh; it obtains the new token immediately, releases the token lock,
	// and then blocks inside populateUserInfoAndOutpost (outside the lock).
	g1Done := make(chan Credential, 1)
	g1Err := make(chan error, 1)
	go func() {
		c, err := mgr.RefreshCredential(context.Background(), authID, expiredCred, "", false)
		if err != nil {
			g1Err <- err
			return
		}
		g1Done <- c
	}()

	select {
	case <-tokenIssued:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for goroutine 1 /token call")
	}

	// Wait deterministically until goroutine 1 has cached the fresh token (the per-account token
	// lock is released before it blocks in user-info), instead of sleeping a fixed interval.
	cacheDeadline := time.Now().Add(2 * time.Second)
	for {
		if cached, ok := mgr.GetLatestCached(authID); ok && cached.AccessToken == "fresh-access-1" {
			break
		}
		if time.Now().After(cacheDeadline) {
			t.Fatal("timed out waiting for goroutine 1 to cache fresh-access-1")
		}
		time.Sleep(time.Millisecond)
	}

	// Goroutine 2 requests the same account with skipIfNewerInCache=true while goroutine 1 is still
	// blocked on slow user-info. It MUST receive the fresh cached token quickly without waiting!
	start := time.Now()
	c2, err := mgr.RefreshCredential(context.Background(), authID, expiredCred, "", true)
	elapsed := time.Since(start)
	close(releaseUserInfo)

	if err != nil {
		t.Fatalf("goroutine 2 RefreshCredential failed: %v", err)
	}
	if c2.AccessToken != "fresh-access-1" {
		t.Fatalf("expected goroutine 2 to receive cached fresh-access-1, got %q", c2.AccessToken)
	}
	if elapsed > 250*time.Millisecond {
		t.Fatalf("goroutine 2 blocked on slow user-info/agent work: elapsed=%s", elapsed)
	}
	if tokenCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 /token roundtrip, got %d", tokenCalls.Load())
	}

	select {
	case err := <-g1Err:
		t.Fatalf("goroutine 1 RefreshCredential failed: %v", err)
	case c1 := <-g1Done:
		if c1.AccessToken != "fresh-access-1" || c1.UserAccountID != "123456789012" {
			t.Fatalf("expected goroutine 1 to populate metadata too, got token=%q account=%q", c1.AccessToken, c1.UserAccountID)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for goroutine 1 completion")
	}
}

func TestV060BoundedStoresAndOnReconfigureReset(t *testing.T) {
	// 1. tokenCache enforces maxEntries cap.
	tc := newTokenCache(4)
	for i := 0; i < 10; i++ {
		id := fmt.Sprintf("acct-%d", i)
		tc.set(id, Credential{AccessToken: fmt.Sprintf("tok-%d", i), LastRefresh: time.Now().UTC()})
		time.Sleep(time.Millisecond)
	}
	if got := tc.len(); got > 4 {
		t.Fatalf("tokenCache exceeded maxEntries=4: got %d", got)
	}

	// 2. agentStateStore enforces maxEntries cap and resets cooldowns on Manager.OnReconfigure.
	cfg := config.Default()
	mgr := NewManager(config.NewStore(cfg), nil)
	defer mgr.Shutdown()

	mgr.agents = newAgentStateStore(3)
	for i := 0; i < 8; i++ {
		id := fmt.Sprintf("acct-%d", i)
		mgr.agents.setRetryAfter(id, time.Now().UTC().Add(5*time.Minute))
		mgr.agents.markSynced(id + ":agent-1")
		time.Sleep(time.Millisecond)
	}
	mgr.agents.mu.Lock()
	retryLen := len(mgr.agents.retryAfter)
	syncedLen := len(mgr.agents.synced)
	mgr.agents.mu.Unlock()
	if retryLen > 3 || syncedLen > 3 {
		t.Fatalf("agentStateStore exceeded maxEntries=3: retryAfter=%d synced=%d", retryLen, syncedLen)
	}

	next := cfg
	next.ChatAgentName = "NewAgentName"
	mgr.OnReconfigure(cfg, next)

	if _, ok := mgr.agents.getRetryAfter("acct-7"); ok {
		t.Fatalf("expected OnReconfigure to clear agent retryAfter cooldowns")
	}
	if mgr.agents.isSyncedOrCooling("acct-7:agent-1") {
		t.Fatalf("expected OnReconfigure to clear synced cache")
	}
}
