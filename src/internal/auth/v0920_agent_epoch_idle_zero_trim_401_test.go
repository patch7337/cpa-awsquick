package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func TestV0920AgentEpochIdleZeroTrimSpaceAndUserInfo401(t *testing.T) {
	var (
		mu             sync.Mutex
		onUserInfo     func()
		agentStatus    = http.StatusForbidden
		tokenHits      atomic.Int32
		userInfoStatus = http.StatusOK
	)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			tokenHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"acc-a-new","refresh_token":"rt-a-new","expires_in":3600}`))
		case userInfoEndpoint:
			mu.Lock()
			fn := onUserInfo
			onUserInfo = nil
			st := userInfoStatus
			mu.Unlock()
			if fn != nil {
				fn()
			}
			w.WriteHeader(st)
			if st == http.StatusOK {
				_, _ = w.Write([]byte(`{"email":"user@example.com","awsAccountId":"111111111111"}`))
			}
		default:
			mu.Lock()
			ast := agentStatus
			mu.Unlock()
			w.WriteHeader(ast)
			if ast == http.StatusOK {
				_, _ = w.Write([]byte(`{"eventResponse":{"searchAgentsResponse":{"agents":[{"agentId":"arn:aws:quick:us-east-1:111111111111:agent/ag-1","name":"API Coding Bridge"}]}}}`))
			} else {
				_, _ = w.Write([]byte(`{"errorMessage":"Forbidden"}`))
			}
		}
	}))
	defer srv.Close()

	now := time.Now().UTC().Truncate(time.Second)
	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.OAuthOIDCBaseURL = srv.URL
	cfg.ChatAgentName = "API Coding Bridge"
	credA := Credential{
		Type: ProviderID, Provider: "social", ClientID: "cid", AWSAccountID: "111111111111",
		TenantURL: srv.URL, OIDCEndpoint: srv.URL, AccessToken: "acc-a", RefreshToken: "rt-a",
		ExpiresAt: now.Add(time.Minute), LastRefresh: now.Add(-10 * time.Minute),
	}
	credB := Credential{
		Type: ProviderID, Provider: "social", ClientID: "cid", AWSAccountID: "222222222222",
		TenantURL: srv.URL, OIDCEndpoint: srv.URL, AccessToken: "acc-b", RefreshToken: "rt-b",
		ExpiresAt: now.Add(2 * time.Hour),
	}
	diskA, _ := credA.MarshalStorage()

	// [Auditor 3 #1 P1] Swap during populateUserInfoAndOutpost MUST prevent ensureChatAgent
	// from resurrecting Account A into epoch=2 cache or poisoning Account B cooldown with 403.
	bridge := &v0911MutableBridge{
		entries: []abi.HostAuthFileEntry{{ID: "work.json", Name: "work.json", Path: "/auths/work.json", AuthIndex: "idx-work"}},
		files:   map[string][]byte{"idx-work": diskA},
	}
	mgr := NewManager(config.NewStore(cfg), nil)
	defer mgr.Shutdown()
	mgr.SetHostBridge(bridge)
	mgr.RememberCredential("work.json", credA)

	mu.Lock()
	onUserInfo = func() {
		mgr.handleAccountLineageChange("work.json")
	}
	mu.Unlock()
	_, err := mgr.RefreshAuth(context.Background(), abi.AuthRefreshRequest{AuthID: "work.json", StorageJSON: diskA})
	if pe := abi.AsError(err); pe == nil || pe.HTTPStatus != http.StatusConflict {
		t.Fatalf("P1 #1 expected 409 Conflict, got %v", err)
	}
	if _, ok := mgr.GetLatestCached("work.json"); ok {
		t.Fatal("P1 #1 stale Account A was resurrected into tokenCache under new epoch")
	}
	if _, cooling := mgr.agents.getRetryAfter("work.json"); cooling {
		t.Fatal("P1 #1 stale Account A 403 poisoned new epoch retry cooldown")
	}

	// [Auditor 3 #2 P2] RefreshIdleWebsocketToken with expectedEpoch==0 captures epoch under lock.
	tokenHits.Store(0)
	mgr2 := NewManager(config.NewStore(cfg), nil)
	defer mgr2.Shutdown()
	mgr2.RememberCredential("work.json", credA)
	// Direct helper simulation: capture epoch=1 then swap to zero-timestamp B before refresh.
	epCaptured := mgr2.AccountEpoch("work.json")
	mgr2.handleAccountLineageChange("work.json")
	mgr2.setCachedCred("work.json", credB)
	if _, err := mgr2.refreshTokenForKeepaliveWithEpoch(context.Background(), "work.json", credA, "", epCaptured); abi.AsError(err) == nil || abi.AsError(err).HTTPStatus != http.StatusConflict {
		t.Fatalf("P2 #2 expected 409 Conflict on captured epoch mismatch, got %v", err)
	}
	if got := tokenHits.Load(); got != 0 {
		t.Fatalf("P2 #2 expected 0 /token hits, got %d", got)
	}

	// [Auditor 3 #3 P2] agentStateStore TrimSpace canonicalization matches forgetAccount.
	until := time.Now().UTC().Add(30 * time.Minute)
	mgr2.agents.setRetryAfter(" trim.json ", until)
	if _, ok := mgr2.agents.getRetryAfter("trim.json"); !ok {
		t.Fatal("P2 #3 expected trimmed getRetryAfter to see padded setRetryAfter")
	}
	mgr2.agents.forgetAccount(" trim.json ")
	if _, ok := mgr2.agents.getRetryAfter(" trim.json "); ok {
		t.Fatal("P2 #3 expected forgetAccount to clear padded retryAfter")
	}

	// [Auditor 3 #6b P2] EnsureUserIdentity returns HTTP 401 when user-info returns 401
	// and aws_account_id is still empty.
	mu.Lock()
	userInfoStatus = http.StatusUnauthorized
	mu.Unlock()
	credNoAcct := Credential{
		Type: ProviderID, Provider: "social_gateway", ClientID: "cid",
		TenantURL: srv.URL, AccessToken: "acc-expired",
	}
	if _, err := mgr2.EnsureUserIdentity(context.Background(), "gw.json", credNoAcct, ""); abi.AsError(err) == nil || abi.AsError(err).HTTPStatus != http.StatusUnauthorized {
		t.Fatalf("P2 #6b expected 401 from EnsureUserIdentity on user-info 401, got %v", err)
	}
}
