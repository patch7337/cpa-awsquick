package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func TestV0912RefreshProxyConcurrencyAndEqualLastRefresh(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	var (
		mu       sync.Mutex
		onToken  func()
		tokCount int
	)
	tokSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		tokCount++
		n := tokCount
		fn := onToken
		onToken = nil
		mu.Unlock()
		if fn != nil {
			fn()
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"acc-rot-` + string(rune('0'+n)) + `","refresh_token":"rt-rot-` + string(rune('0'+n)) + `","expires_in":3600}`))
	}))
	defer tokSrv.Close()

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.OutpostRegistrationURL = ""
	cfg.OAuthOIDCBaseURL = tokSrv.URL

	baseCred := Credential{
		Type: ProviderID, Provider: "social", OIDCEndpoint: tokSrv.URL,
		ClientID: "cid", AWSAccountID: "111111111111",
		AccessToken: "acc-1", RefreshToken: "rt-1", IDToken: "id-1",
		ProxyURL:  "http://old.invalid:8080",
		CreatedAt: now.Add(-10 * time.Minute), LastRefresh: now.Add(-2 * time.Minute),
		ExpiresAt: now.Add(time.Minute),
	}
	diskBytes, _ := baseCred.MarshalStorage()
	bridge := &v0911MutableBridge{
		entries: []abi.HostAuthFileEntry{{ID: "alice.json", Name: "alice.json", Path: "/auths/alice.json", AuthIndex: "idx-alice"}},
		files:   map[string][]byte{"idx-alice": diskBytes},
	}
	mgr := NewManager(config.NewStore(cfg), nil)
	defer mgr.Shutdown()
	mgr.SetHostBridge(bridge)

	// 1. Equal LastRefresh stale runtime snapshot MUST NOT resurrect old ProxyURL after SyncCachedProxy("").
	cachedCleared := baseCred
	cachedCleared.ProxyURL = ""
	mgr.setCachedCred("alice.json", cachedCleared)
	mgr.SyncCachedProxy("alice.json", "")

	staleEqual := baseCred
	staleEqual.ProxyURL = "http://old.invalid:8080"
	gotEq, errEq := mgr.RefreshCredential(context.Background(), "alice.json", staleEqual, "", true)
	if errEq != nil || gotEq.ProxyURL != "" {
		t.Fatalf("equal-LastRefresh runtime refresh resurrected old proxy: err=%v proxy=%q", errEq, gotEq.ProxyURL)
	}
	if cur, ok := mgr.getCachedCred("alice.json"); !ok || cur.ProxyURL != "" {
		t.Fatalf("cache proxy overwritten after equal-LastRefresh refresh: ok=%v proxy=%q", ok, cur.ProxyURL)
	}

	// 2. Concurrent SyncCachedProxy("http://new.invalid:9090") during /token HTTP call in RefreshCredential
	// MUST survive upsertRotatedTokens.
	mu.Lock()
	onToken = func() {
		mgr.SyncCachedProxy("alice.json", "http://new.invalid:9090")
		mgr.UpdateCachedIdentity("alice.json", "alice2@example.com", "arn:aws:iam::111111111111:user/alice", "111111111111")
	}
	mu.Unlock()
	gotConc, errConc := mgr.RefreshCredential(context.Background(), "alice.json", staleEqual, "", false)
	if errConc != nil {
		t.Fatalf("concurrent RefreshCredential failed: %v", errConc)
	}
	if gotConc.ProxyURL != "http://new.invalid:9090" {
		t.Fatalf("concurrent SyncCachedProxy lost during RefreshCredential: got %q", gotConc.ProxyURL)
	}
	if cur, ok := mgr.getCachedCred("alice.json"); !ok || cur.ProxyURL != "http://new.invalid:9090" || cur.Email != "alice2@example.com" {
		t.Fatalf("cache lost concurrent proxy/identity write: ok=%v cred=%+v", ok, cur)
	}

	// 3. Concurrent SyncCachedProxy("http://admin.invalid:7777") during RefreshAuth MUST survive upsertFromHostRefresh.
	mu.Lock()
	onToken = func() {
		mgr.SyncCachedProxy("alice.json", "http://admin.invalid:7777")
	}
	mu.Unlock()
	if _, errRA := mgr.RefreshAuth(context.Background(), abi.AuthRefreshRequest{AuthID: "alice.json", StorageJSON: diskBytes}); errRA != nil {
		t.Fatalf("RefreshAuth failed: %v", errRA)
	}
	if cur, ok := mgr.getCachedCred("alice.json"); !ok || cur.ProxyURL != "http://admin.invalid:7777" {
		t.Fatalf("RefreshAuth overwrote concurrent SyncCachedProxy: ok=%v proxy=%q", ok, cur.ProxyURL)
	}
}
