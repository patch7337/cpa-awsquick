package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func TestV093PureProxyOAuthDomainsPreReadDiskProxyAndWGRotation(t *testing.T) {
	// [P1-11] Pure-proxy validation permits AWS Quick/IDC/Cognito domains (incl. .cn/awsapps/cognito)
	// even when allowedDomainSuffixes==nil, while still blocking non-AWS .invalid hosts.
	for _, allowed := range []string{
		"https://d-9067abcdef.awsapps.com/start",
		"https://portal.sso.cn-north-1.amazonaws.com.cn/token",
		"https://quick.auth.us-east-1.amazoncognito.com/oauth2/token",
		"https://tenant.example.aws.dev/",
	} {
		if err := validateOAuthCallbackURLWithProxy(allowed, false, nil, "", "http://127.0.0.1:7890"); err != nil {
			t.Fatalf("expected pure-proxy AWS domain %q allowed, got %v", allowed, err)
		}
	}
	if err := validateOAuthCallbackURLWithProxy("https://evil.nonexistent.invalid/token", false, nil, "", "http://127.0.0.1:7890"); err == nil {
		t.Fatal("expected unresolvable non-AWS .invalid host rejected even under proxy")
	}

	// [P1-12] RefreshAuth pre-reads diverged disk proxy_url BEFORE SyncCachedProxy & /token,
	// overriding a stale req.Attributes["proxy_url"].
	tokSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"accessToken":  "fresh-tok-v093",
			"refreshToken": "fresh-ref-v093",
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
	mgr.SetHostBridge(&v092AuthBridge{
		diskJSON: []byte(`{"provider":"social","oidc_base_url":"` + tokSrv.URL + `","access_token":"old","refresh_token":"ref","client_id":"cid","client_secret":"csec","expires_at":"` + expOld + `","proxy_url":"http://127.0.0.1:18888"}`),
	})
	resp, err := mgr.RefreshAuth(context.Background(), abi.AuthRefreshRequest{
		AuthID:      "acct-p",
		Attributes:  map[string]string{"proxy_url": "http://127.0.0.1:19999"},
		StorageJSON: []byte(`{"provider":"social","oidc_base_url":"` + tokSrv.URL + `","access_token":"old","refresh_token":"ref","client_id":"cid","client_secret":"csec","expires_at":"` + expOld + `","proxy_url":"http://127.0.0.1:19999"}`),
	})
	if err != nil {
		// Expected when local proxy port 18888 isn't listening: verify /token dialed the
		// diverged disk proxy 18888 (NOT stale attribute 19999)!
		if !strings.Contains(err.Error(), "18888") || strings.Contains(err.Error(), "19999") {
			t.Fatalf("expected /token to dial pre-read disk proxy 18888 (not stale 19999), got err=%v", err)
		}
	} else if got := resp.Auth.Attributes["proxy_url"]; got != "http://127.0.0.1:18888" {
		t.Fatalf("expected persisted proxy_url=http://127.0.0.1:18888, got %q", got)
	}

	// [P1-10] Concurrent Quiesce & bgWG rotation must stay -race clean.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			qctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
			defer cancel()
			_ = mgr.Quiesce(qctx)
		}()
	}
	wg.Wait()
}
