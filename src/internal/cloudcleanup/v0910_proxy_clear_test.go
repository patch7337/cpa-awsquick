package cloudcleanup

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func TestV0910FreshCredentialClearsProxyAndUsesRotatedNearExpiryCache(t *testing.T) {
	var (
		mu         sync.Mutex
		seenBodies []string
	)
	tokSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		seenBodies = append(seenBodies, string(b))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"acc-refreshed","refresh_token":"ref-refreshed","expires_in":3600}`))
	}))
	defer tokSrv.Close()

	cfg := config.Default()
	cfg.Enabled = true
	cfg.CloudSessionCleanup = true
	cfg.AllowInsecureLocalTLS = true
	cfg.OAuthOIDCBaseURL = tokSrv.URL
	cfg.ProxyURL = ""
	cfgStore := config.NewStore(cfg)

	mgr := auth.NewManager(cfgStore, nil)
	defer mgr.Shutdown()

	cleaner := New(Deps{
		CfgStore: cfgStore,
		AuthMgr:  mgr,
	})
	defer cleaner.cancel()

	now := time.Now().UTC()

	// Case 1: non-expired cached credential with cleared ProxyURL must NOT fall back to stale entry.ProxyURL.
	oldValid := auth.Credential{
		Provider:     "social",
		OIDCEndpoint: tokSrv.URL,
		ClientID:     "cid",
		AWSAccountID: "000000000000",
		AccessToken:  "acc-old",
		RefreshToken: "ref-old",
		ProxyURL:     "http://old.invalid:8080",
		ExpiresAt:    now.Add(time.Hour),
		LastRefresh:  now.Add(-5 * time.Minute),
	}
	cleaner.RememberCredential("acct-valid", oldValid, "http://old.invalid:8080", "")

	newValid := oldValid
	newValid.AccessToken = "acc-new"
	newValid.ProxyURL = ""
	newValid.LastRefresh = now
	mgr.RememberCredential("acct-valid", newValid)

	tgtValid, _, _, err := cleaner.Target("acct-valid")
	if err != nil {
		t.Fatalf("Target(acct-valid) err: %v", err)
	}
	if tgtValid.ProxyURL != "" {
		t.Fatalf("acct-valid revived stale proxy_url: %q", tgtValid.ProxyURL)
	}
	if tgtValid.BearerToken != "acc-new" {
		t.Fatalf("acct-valid expected acc-new, got %q", tgtValid.BearerToken)
	}

	// Case 2: near-expiry (<15s) cached credential with cleared ProxyURL and rotated RefreshToken
	// must override stale entry.Cred, refresh using the rotated token, and clear cur.ProxyURL.
	oldNear := auth.Credential{
		Provider:     "social",
		OIDCEndpoint: tokSrv.URL,
		ClientID:     "cid",
		AWSAccountID: "000000000000",
		AccessToken:  "acc-stale",
		RefreshToken: "ref-old",
		ProxyURL:     "http://old.invalid:8080",
		ExpiresAt:    now.Add(10 * time.Second),
		LastRefresh:  now.Add(-5 * time.Minute),
	}
	cleaner.RememberCredential("acct-near", oldNear, "http://old.invalid:8080", "")

	newNear := oldNear
	newNear.AccessToken = "acc-near-cached"
	newNear.RefreshToken = "ref-rotated-new"
	newNear.ProxyURL = ""
	newNear.ExpiresAt = now.Add(12 * time.Second)
	newNear.LastRefresh = now
	mgr.RememberCredential("acct-near", newNear)

	tgtNear, _, _, err := cleaner.Target("acct-near")
	if err != nil {
		t.Fatalf("Target(acct-near) err: %v", err)
	}
	if tgtNear.ProxyURL != "" {
		t.Fatalf("acct-near revived stale proxy_url: %q", tgtNear.ProxyURL)
	}
	if tgtNear.BearerToken != "acc-refreshed" {
		t.Fatalf("acct-near expected acc-refreshed, got %q", tgtNear.BearerToken)
	}

	cleaner.Mu.Lock()
	stored := cleaner.Creds["acct-near"]
	cleaner.Mu.Unlock()
	if stored.ProxyURL != "" || stored.Cred.ProxyURL != "" {
		t.Fatalf("acct-near stored entry kept stale proxy_url: entry=%q cred=%q", stored.ProxyURL, stored.Cred.ProxyURL)
	}

	mu.Lock()
	joined := strings.Join(seenBodies, "\n")
	mu.Unlock()
	if !strings.Contains(joined, "ref-rotated-new") || strings.Contains(joined, "ref-old") {
		t.Fatalf("expected refresh with ref-rotated-new only, got bodies: %s", joined)
	}
}
