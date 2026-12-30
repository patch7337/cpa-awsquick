package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func TestV0922RefreshAuthChatAgentPartialClearAndEnsureEpochFence(t *testing.T) {
	// [Auditor 3 P2 #2] Clearing chat_agent_id on disk while keeping/changing chat_agent_name
	// MUST clear cached ChatAgentID and preserve disk's ChatAgentName.
	for _, tc := range []struct {
		name         string
		diskNewName  string
		wantNameResp string
	}{
		{"keep_name_clear_id", "API Coding Bridge", "API Coding Bridge"},
		{"change_name_clear_id", "NewAgent", "NewAgent"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var swapped atomic.Bool
			var bridge *v0911MutableBridge
			var diskCleared []byte
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if swapped.CompareAndSwap(false, true) {
					bridge.mu.Lock()
					bridge.files["idx-work"] = diskCleared
					bridge.mu.Unlock()
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"access_token":"acc-new","refresh_token":"rt-new","expires_in":3600}`))
			}))
			defer srv.Close()

			now := time.Now().UTC().Truncate(time.Second)
			cfg := config.Default()
			cfg.AllowInsecureLocalTLS = true
			cfg.OAuthOIDCBaseURL = srv.URL
			credInit := Credential{
				Type: ProviderID, Provider: "social", ClientID: "cid", AWSAccountID: "111111111111",
				OIDCEndpoint: srv.URL, AccessToken: "acc-old", RefreshToken: "rt-old",
				ChatAgentID:   "arn:aws:quick:us-east-1:111111111111:agent/ag-old",
				ChatAgentName: "API Coding Bridge",
				ExpiresAt:     now.Add(time.Minute), LastRefresh: now.Add(-10 * time.Minute),
			}
			diskBefore, _ := credInit.MarshalStorage()
			credCleared := credInit
			credCleared.ChatAgentID = ""
			credCleared.ChatAgentName = tc.diskNewName
			diskCleared, _ = credCleared.MarshalStorage()

			bridge = &v0911MutableBridge{
				entries: []abi.HostAuthFileEntry{{ID: "work.json", Name: "work.json", Path: "/auths/work.json", AuthIndex: "idx-work"}},
				files:   map[string][]byte{"idx-work": diskBefore},
			}
			mgr := NewManager(config.NewStore(cfg), nil)
			defer mgr.Shutdown()
			mgr.SetHostBridge(bridge)
			mgr.RememberCredential("work.json", credInit)

			resp, err := mgr.RefreshAuth(context.Background(), abi.AuthRefreshRequest{AuthID: "work.json", StorageJSON: diskBefore})
			if err != nil {
				t.Fatalf("RefreshAuth err: %v", err)
			}
			parsed, ok, err := ParseRawCredential(resp.Auth.StorageJSON, "work.json", cfg)
			if err != nil || !ok {
				t.Fatalf("ParseRawCredential err=%v ok=%v", err, ok)
			}
			if parsed.ChatAgentID != "" || parsed.ChatAgentName != tc.wantNameResp {
				t.Fatalf("expected ChatAgentID='' ChatAgentName=%q, got id=%q name=%q", tc.wantNameResp, parsed.ChatAgentID, parsed.ChatAgentName)
			}
			if cached, okC := mgr.getCachedCred("work.json"); !okC || cached.ChatAgentID != "" || cached.ChatAgentName != tc.wantNameResp {
				t.Fatalf("cache mismatch: ok=%v id=%q name=%q", okC, cached.ChatAgentID, cached.ChatAgentName)
			}
		})
	}

	// [Auditor 3 P2 #3] Stale pre-replacement credA MUST be skipped by EnsureChatAgent / EnsureChatAgentForEpoch
	// once tokenCache holds credB, without probing upstream or setting cooldown on credB.
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.ChatAgentName = "API Coding Bridge"
	mgr := NewManager(config.NewStore(cfg), nil)
	defer mgr.Shutdown()

	credA := Credential{
		Type: ProviderID, Provider: "social", TenantURL: srv.URL,
		ClientID: "cid-a", AWSAccountID: "111111111111", ActorARN: "arn:aws:iam::111111111111:user/a",
		AccessToken: "tok-a", RefreshToken: "rt-a",
	}
	credB := Credential{
		Type: ProviderID, Provider: "social", TenantURL: srv.URL,
		ClientID: "cid-b", AWSAccountID: "222222222222", ActorARN: "arn:aws:iam::222222222222:user/b",
		AccessToken: "tok-b", RefreshToken: "rt-b",
	}
	mgr.RememberCredential("work.json", credA)
	oldEpoch := mgr.AccountEpoch("work.json")
	mgr.RememberCredential("work.json", credB)

	res1 := mgr.EnsureChatAgent(context.Background(), "work.json", &credA, cfg, "")
	res2 := mgr.EnsureChatAgentForEpoch(context.Background(), "work.json", oldEpoch, &credA, cfg, "")
	if res1.Action != "skipped" || res2.Action != "skipped" {
		t.Fatalf("P2 #3 expected stale caller skipped, got res1=%q res2=%q", res1.Action, res2.Action)
	}
	if hits.Load() != 0 {
		t.Fatalf("P2 #3 expected 0 upstream hits for stale credA, got %d", hits.Load())
	}
	if _, hasCD := mgr.getAgentRetryAfter("work.json"); hasCD {
		t.Fatal("P2 #3 stale credA poisoned credB agent cooldown")
	}
}
