package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func TestV095LineageEvictOnCacheMissPersistProxyAndShutdownContext(t *testing.T) {
	// (a) ShutdownContext honors deadline when bgWG is blocked.
	mgrShut := NewManager(config.NewStore(config.Default()), nil)
	mgrShut.bgMu.Lock()
	mgrShut.bgWG.Add(1)
	stuckWG := mgrShut.bgWG
	mgrShut.bgMu.Unlock()
	start := time.Now()
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer shutCancel()
	mgrShut.ShutdownContext(shutCtx)
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		stuckWG.Done()
		t.Fatalf("ShutdownContext ignored deadline, took %v", elapsed)
	}
	stuckWG.Done()

	// (b) RefreshAuth pre-read lineage swap with empty tokenCache (!okC) MUST still invoke handleAccountLineageChange.
	tokSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"accessToken":  "fresh-tok-b",
			"refreshToken": "fresh-ref-b",
			"expiresIn":    3600,
		})
	}))
	defer tokSrv.Close()

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.OAuthOIDCBaseURL = tokSrv.URL
	mgr := NewManager(config.NewStore(cfg), nil)
	defer mgr.Shutdown()

	var evicted atomic.Bool
	mgr.SetAccountReplacedHook(func(authID string) {
		if authID == "acct-swap" {
			evicted.Store(true)
		}
	})
	expOld := time.Now().UTC().Add(1 * time.Minute).Format(time.RFC3339Nano)
	acctA := []byte(`{"provider":"social","oidc_base_url":"` + tokSrv.URL + `","access_token":"old-a","refresh_token":"ref-a","client_id":"cid-a","client_secret":"csec-a","expires_at":"` + expOld + `"}`)
	acctB := []byte(`{"provider":"social","oidc_base_url":"` + tokSrv.URL + `","access_token":"old-b","refresh_token":"ref-b","client_id":"cid-b","client_secret":"csec-b","expires_at":"` + expOld + `"}`)
	bridge := &v094MutableAuthBridge{diskJSON: acctB}
	mgr.SetHostBridge(bridge)

	if _, err := mgr.RefreshAuth(context.Background(), abi.AuthRefreshRequest{
		AuthID:      "acct-swap",
		StorageJSON: acctA,
	}); err != nil {
		t.Fatalf("RefreshAuth failed: %v", err)
	}
	if !evicted.Load() {
		t.Fatal("expected handleAccountLineageChange invoked even when tokenCache missed (!okC)")
	}

	// (c) PersistCredentialToHost must NOT resurrect a deleted disk proxy_url from memory.
	diskNoProxy := []byte(`{"provider":"social","access_token":"old-b","refresh_token":"ref-b","client_id":"cid-b","client_secret":"csec-b"}`)
	bridgePersist := &v094MutableAuthBridge{diskJSON: diskNoProxy}
	mgrPersist := NewManager(config.NewStore(cfg), nil)
	defer mgrPersist.Shutdown()
	mgrPersist.SetHostBridge(bridgePersist)

	memCred, _, _ := ParseRawCredential(diskNoProxy, "acct-swap", cfg)
	memCred.ProxyURL = "http://127.0.0.1:19999"
	memCred.ChatAgentID = "agent-new-123"
	mgrPersist.PersistCredentialToHost("acct-swap", mgrPersist.AccountEpoch("acct-swap"), memCred, false)
	if bridgePersist.saveCount.Load() != 1 {
		t.Fatalf("expected 1 AuthSave for chat_agent_id update, got %d", bridgePersist.saveCount.Load())
	}
	if strings.Contains(string(bridgePersist.lastSaved), "19999") {
		t.Fatalf("PersistCredentialToHost resurrected deleted disk proxy_url: %s", bridgePersist.lastSaved)
	}
}
