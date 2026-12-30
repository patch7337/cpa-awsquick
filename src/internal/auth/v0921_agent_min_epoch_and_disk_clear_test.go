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

func TestV0921AgentMinEpochFenceAndRefreshAuthDiskClear(t *testing.T) {
	// [Auditor 3 P2 #5] agentStateStore minEpoch rejects stale writes/clears atomically.
	as := newAgentStateStore(16)
	as.forgetAccountAtEpoch("work.json", 2)
	as.setRetryAfterForEpoch("work.json", 1, time.Now().UTC().Add(30*time.Minute))
	if _, ok := as.getRetryAfter("work.json"); ok {
		t.Fatal("P2 #5 stale epoch=1 setRetryAfterForEpoch poisoned epoch=2")
	}
	as.setRetryAfterForEpoch("work.json", 2, time.Now().UTC().Add(10*time.Minute))
	as.clearRetryAfterForEpoch("work.json", 1)
	if _, ok := as.getRetryAfter("work.json"); !ok {
		t.Fatal("P2 #5 stale epoch=1 clearRetryAfterForEpoch wiped epoch=2 cooldown")
	}

	// [Auditor 3 P2 #6] RefreshAuth MUST NOT resurrect outpost_id / chat_agent_id / client_instance_id
	// deleted from disk while /token was in flight.
	var (
		mu      sync.Mutex
		onToken func()
	)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		fn := onToken
		onToken = nil
		mu.Unlock()
		if fn != nil {
			fn()
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"acc-new","refresh_token":"rt-new","expires_in":3600}`))
	}))
	defer srv.Close()

	now := time.Now().UTC().Truncate(time.Second)
	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.OAuthOIDCBaseURL = srv.URL
	cfg.OutpostRegistrationURL = "https://outpost.example.invalid/register"
	credInit := Credential{
		Type: ProviderID, Provider: "social", ClientID: "cid", AWSAccountID: "111111111111",
		OIDCEndpoint: srv.URL, AccessToken: "acc-old", RefreshToken: "rt-old",
		OutpostID: "op-old", ClientInstanceID: "inst-old",
		ChatAgentID: "arn:aws:quick:us-east-1:111111111111:agent/ag-old", ChatAgentName: "API Coding Bridge",
		ExpiresAt: now.Add(time.Minute), LastRefresh: now.Add(-10 * time.Minute),
	}
	diskBefore, _ := credInit.MarshalStorage()
	credCleared := credInit
	credCleared.OutpostID = ""
	credCleared.ClientInstanceID = ""
	credCleared.ChatAgentID = ""
	credCleared.ChatAgentName = ""
	diskCleared, _ := credCleared.MarshalStorage()

	bridge := &v0911MutableBridge{
		entries: []abi.HostAuthFileEntry{{ID: "work.json", Name: "work.json", Path: "/auths/work.json", AuthIndex: "idx-work"}},
		files:   map[string][]byte{"idx-work": diskBefore},
	}
	mgr := NewManager(config.NewStore(cfg), nil)
	defer mgr.Shutdown()
	mgr.SetHostBridge(bridge)
	mgr.RememberCredential("work.json", credInit)

	mu.Lock()
	onToken = func() {
		bridge.mu.Lock()
		bridge.files["idx-work"] = diskCleared
		bridge.mu.Unlock()
	}
	mu.Unlock()

	resp, err := mgr.RefreshAuth(context.Background(), abi.AuthRefreshRequest{AuthID: "work.json", StorageJSON: diskBefore})
	if err != nil {
		t.Fatalf("P2 #6 RefreshAuth err: %v", err)
	}
	parsed, ok, err := ParseRawCredential(resp.Auth.StorageJSON, "work.json", cfg)
	if err != nil || !ok {
		t.Fatalf("P2 #6 ParseRawCredential err=%v ok=%v", err, ok)
	}
	// ParseRawCredential intentionally derives deterministicClientInstanceID when absent;
	// assert OutpostID/ChatAgentID/ChatAgentName cleared in storage JSON and raw field absent in cache.
	if parsed.OutpostID != "" || parsed.ChatAgentID != "" || parsed.ChatAgentName != "" {
		t.Fatalf("P2 #6 deleted disk fields were resurrected: %+v", parsed)
	}
	if cached, okC := mgr.getCachedCred("work.json"); !okC || cached.OutpostID != "" || cached.ChatAgentID != "" || cached.ChatAgentName != "" || cached.ClientInstanceID == "inst-old" {
		t.Fatalf("P2 #6 deleted disk fields lingered in cache: ok=%v cred=%+v", okC, cached)
	}
}
