package quota

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func TestV0921FetchQuotaPropagatesUserInfo401(t *testing.T) {
	var tokenStatus atomic.Int32
	tokenStatus.Store(http.StatusOK)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			st := int(tokenStatus.Load())
			w.WriteHeader(st)
			if st == http.StatusOK {
				_, _ = w.Write([]byte(`{"access_token":"acc-refreshed","refresh_token":"rt-new","expires_in":3600}`))
			} else {
				_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			}
		case "/integration/quick-work/user-info":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"message":"unauthorized"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.OAuthOIDCBaseURL = srv.URL
	cfgStore := config.NewStore(cfg)
	mgr := auth.NewManager(cfgStore, nil)
	defer mgr.Shutdown()
	prov := NewProvider(cfgStore, mgr)

	// (a) No refresh token -> MUST return 401 instead of 400.
	noRTCred, _ := (&auth.Credential{
		Type: auth.ProviderID, Provider: "social_gateway", ClientID: "cid",
		TenantURL: srv.URL, AccessToken: "acc-dead",
	}).MarshalStorage()
	if _, err := prov.FetchQuota(context.Background(), abi.QuotaFetchRequest{
		AuthID: "gw-a.json", StorageJSON: noRTCred,
	}); abi.AsError(err) == nil || abi.AsError(err).HTTPStatus != http.StatusUnauthorized {
		t.Fatalf("P2 #1(a) expected 401, got %v", err)
	}

	// (b) Refresh succeeds but second user-info still returns 401 -> MUST return 401 instead of 400.
	withRTCred, _ := (&auth.Credential{
		Type: auth.ProviderID, Provider: "social_gateway", ClientID: "cid",
		TenantURL: srv.URL, OIDCEndpoint: srv.URL,
		AccessToken: "acc-dead", RefreshToken: "rt-live",
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}).MarshalStorage()
	if _, err := prov.FetchQuota(context.Background(), abi.QuotaFetchRequest{
		AuthID: "gw-b.json", StorageJSON: withRTCred,
	}); abi.AsError(err) == nil || abi.AsError(err).HTTPStatus != http.StatusUnauthorized {
		t.Fatalf("P2 #1(b) expected 401, got %v", err)
	}

	// (c) Proactive refresh fails with 401 -> MUST return preRefreshErr (401) instead of 400.
	tokenStatus.Store(http.StatusUnauthorized)
	expiredRTCred, _ := (&auth.Credential{
		Type: auth.ProviderID, Provider: "social_gateway", ClientID: "cid",
		TenantURL: srv.URL, OIDCEndpoint: srv.URL,
		AccessToken: "acc-dead", RefreshToken: "rt-dead",
		ExpiresAt: time.Now().UTC().Add(-time.Minute),
	}).MarshalStorage()
	if _, err := prov.FetchQuota(context.Background(), abi.QuotaFetchRequest{
		AuthID: "gw-c.json", StorageJSON: expiredRTCred,
	}); abi.AsError(err) == nil || abi.AsError(err).HTTPStatus != http.StatusUnauthorized {
		t.Fatalf("P2 #1(c) expected 401, got %v", err)
	}
}
