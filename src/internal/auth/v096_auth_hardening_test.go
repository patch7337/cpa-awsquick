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

func TestV096RefreshLineageProtectionNonTokenFieldsAndShutdownLogin(t *testing.T) {
	var hits atomic.Int32
	tokSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"accessToken":  "fresh-tok",
			"refreshToken": "fresh-ref",
			"expiresIn":    3600,
		})
	}))
	defer tokSrv.Close()

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.OAuthOIDCBaseURL = tokSrv.URL
	mgr := NewManager(config.NewStore(cfg), nil)
	defer mgr.Shutdown()

	expOld := time.Now().UTC().Add(1 * time.Minute).Format(time.RFC3339Nano)
	acctA := []byte(`{"provider":"social","oidc_base_url":"` + tokSrv.URL + `","access_token":"old-a","refresh_token":"ref-a","client_id":"cid-a","client_secret":"csec-a","expires_at":"` + expOld + `"}`)
	acctB := []byte(`{"provider":"social","oidc_base_url":"` + tokSrv.URL + `","access_token":"old-b","refresh_token":"ref-b","client_id":"cid-b","client_secret":"csec-b","expires_at":"` + expOld + `"}`)

	credA, _, _ := ParseRawCredential(acctA, "acct-swap", cfg)
	credB, _, _ := ParseRawCredential(acctB, "acct-swap", cfg)

	// [Sub2-P1-4] Cache & disk already hold Account B; stale caller passing Account A
	// must get 409 without evicting Account B or calling /token or poisoning tokenCache.
	var evicted atomic.Bool
	mgr.SetAccountReplacedHook(func(id string) {
		if id == "acct-swap" {
			evicted.Store(true)
		}
	})
	mgr.setCachedCred("acct-swap", credB)
	mgr.SetHostBridge(&v094MutableAuthBridge{diskJSON: acctB})

	_, err := mgr.RefreshCredentialAfter401(context.Background(), "acct-swap", credA, "")
	if abiErr, ok := err.(*abi.Error); !ok || abiErr.HTTPStatus != http.StatusConflict {
		t.Fatalf("expected HTTP 409 for stale pre-replacement caller, got %T %v", err, err)
	}
	if evicted.Load() {
		t.Fatal("stale Account A caller must NOT evict live Account B")
	}
	if hits.Load() != 0 {
		t.Fatalf("expected zero /token hits for stale Account A caller, got %d", hits.Load())
	}
	if cur, ok := mgr.getCachedCred("acct-swap"); !ok || !SameAccountLineage(cur, credB) {
		t.Fatalf("expected tokenCache to retain Account B, got ok=%v cred=%+v", ok, cur)
	}

	// [Sub2-P2-2] Keepalive tokens-only persist preserves disk-deleted/edited non-token fields
	// and PatchAuthData avoids duplicating camelCase proxyUrl / synthesizing client_instance_id.
	diskEdited := []byte(`{"provider":"social","access_token":"old-b","refresh_token":"ref-b","client_id":"cid-b","client_secret":"csec-b","chat_agent_id":"arn:aws:quick:us-east-1:000000000000:agent/custom-2","proxyUrl":"http://127.0.0.1:7890"}`)
	bridgeEdit := &v094MutableAuthBridge{diskJSON: diskEdited}
	mgrEdit := NewManager(config.NewStore(cfg), nil)
	defer mgrEdit.Shutdown()
	mgrEdit.SetHostBridge(bridgeEdit)

	staleMem, _, _ := ParseRawCredential(diskEdited, "acct-swap", cfg)
	staleMem.AccessToken = "rot-b"
	staleMem.RefreshToken = "rot-ref-b"
	staleMem.ExpiresAt = time.Now().UTC().Add(time.Hour)
	staleMem.LastRefresh = time.Now().UTC()
	staleMem.OutpostID = "out-deleted-on-disk"
	staleMem.ChatAgentID = "arn:aws:quick:us-east-1:000000000000:agent/stale-1"
	staleMem.ChatAgentName = "Stale Agent Name"

	mgrEdit.persistCredentialToHost("acct-swap", mgrEdit.AccountEpoch("acct-swap"), staleMem, true, true)
	if bridgeEdit.saveCount.Load() != 1 {
		t.Fatalf("expected 1 keepalive AuthSave, got %d", bridgeEdit.saveCount.Load())
	}
	savedStr := string(bridgeEdit.lastSaved)
	if strings.Contains(savedStr, "out-deleted-on-disk") || strings.Contains(savedStr, "Stale Agent Name") || !strings.Contains(savedStr, "custom-2") {
		t.Fatalf("keepalive tokensOnly save clobbered/resurrected non-token fields: %s", savedStr)
	}
	if strings.Contains(savedStr, `"proxy_url"`) || !strings.Contains(savedStr, `"proxyUrl":"http://127.0.0.1:7890"`) {
		t.Fatalf("expected camelCase proxyUrl updated without injecting duplicate proxy_url: %s", savedStr)
	}
	if strings.Contains(savedStr, `"client_instance_id"`) {
		t.Fatalf("expected derived client_instance_id NOT injected into minimal JSON: %s", savedStr)
	}

	// [Sub2-P2-3] StartLogin after ShutdownContext returns 503 and does not register session.
	mgrShut := NewManager(config.NewStore(cfg), nil)
	mgrShut.ShutdownContext(context.Background())
	mgrShut.bgMu.Lock()
	mgrShut.bgClosed = false // simulate StartLogin having passed early bgClosed check before ShutdownContext locked loginMu
	mgrShut.bgMu.Unlock()
	if _, lErr := mgrShut.StartLogin(context.Background(), abi.AuthLoginStartRequest{}); lErr == nil {
		t.Fatal("expected StartLogin to fail closed when loginClosed=true")
	}
	mgrShut.loginMu.Lock()
	count := len(mgrShut.sessions)
	mgrShut.loginMu.Unlock()
	if count != 0 {
		t.Fatalf("expected 0 registered login sessions after shutdown, got %d", count)
	}
}
