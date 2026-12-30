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

func TestV0914EpochNonJumpRememberFenceAndMidTokenReplace(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	// [Auditor 3 P2-1] Evicting >3000 bumped other-* accounts MUST keep healthy unreplaced Account A
	// at AccountEpoch("A") == 1 (zero false 409s, setAgent succeeds) while preserving X=5 and active B.
	tc := newTokenCache(64)
	credA := Credential{
		Type: ProviderID, Provider: "social", ClientID: "cid", AWSAccountID: "111111111111",
		AccessToken: "acc-a", RefreshToken: "rt-a", CreatedAt: now.Add(-time.Hour), LastRefresh: now.Add(-time.Minute),
	}
	credB := Credential{
		Type: ProviderID, Provider: "social", ClientID: "cid", AWSAccountID: "222222222222",
		AccessToken: "acc-b", RefreshToken: "rt-b", CreatedAt: now, LastRefresh: now,
	}
	tc.set("A", credA)
	epA := tc.epoch("A")
	tc.set("B", credB)
	epB := tc.bumpEpoch("B")
	for i := 0; i < 4; i++ {
		tc.bumpEpoch("X")
	}
	var evictedMu sync.Mutex
	evictedCount := 0
	tc.setOnEpochEvicted(func(_ string, _ uint64) {
		evictedMu.Lock()
		evictedCount++
		evictedMu.Unlock()
	})
	for i := 0; i < 3000; i++ {
		tc.bumpEpoch("other-" + time.Duration(i).String())
	}
	if got := tc.epoch("A"); got != epA || got != 1 {
		t.Fatalf("P2-1: healthy unreplaced Account A epoch jumped from %d to %d", epA, got)
	}
	if got := tc.epoch("B"); got != epB {
		t.Fatalf("P2-1: active Account B epoch changed from %d to %d", epB, got)
	}
	if got := tc.epoch("X"); got != 5 {
		t.Fatalf("P2-1: higher-epoch inactive Account X regressed from 5 to %d", got)
	}
	credAAgent := credA
	credAAgent.ChatAgentID = "agent-111111111111"
	tc.setAgent("A", epA, credAAgent)
	if cur, ok := tc.get("A"); !ok || cur.ChatAgentID != "agent-111111111111" {
		t.Fatalf("P2-1: setAgent on healthy Account A silently skipped after eviction: ok=%v cred=%+v", ok, cur)
	}
	evictedMu.Lock()
	evCnt := evictedCount
	evictedMu.Unlock()
	if evCnt == 0 {
		t.Fatal("P2-1: expected onEpochEvicted callback to fire for transient inactive keys")
	}

	// [Auditor 3 P1-1] Mid-/token account replacement MUST cause RefreshAuth, RefreshCredential,
	// and RefreshTokenForKeepalive to return 409 Conflict without overwriting Account B.
	var (
		mu      sync.Mutex
		onToken func()
	)
	tokSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		fn := onToken
		onToken = nil
		mu.Unlock()
		if fn != nil {
			fn()
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"acc-a-new","refresh_token":"rt-a-new","expires_in":3600}`))
	}))
	defer tokSrv.Close()

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.OAuthOIDCBaseURL = tokSrv.URL
	credA.OIDCEndpoint = tokSrv.URL
	credA.ExpiresAt = now.Add(time.Minute)
	credB.OIDCEndpoint = tokSrv.URL
	credB.ExpiresAt = now.Add(time.Hour)
	diskA, _ := credA.MarshalStorage()
	diskB, _ := credB.MarshalStorage()

	runMidTokenCase := func(name string, call func(mgr *Manager) error) {
		t.Helper()
		bridge := &v0911MutableBridge{
			entries: []abi.HostAuthFileEntry{{ID: "work.json", Name: "work.json", Path: "/auths/work.json", AuthIndex: "idx-work"}},
			files:   map[string][]byte{"idx-work": diskA},
		}
		mgr := NewManager(config.NewStore(cfg), nil)
		defer mgr.Shutdown()
		mgr.SetHostBridge(bridge)
		mgr.setCachedCred("work.json", credA)

		mu.Lock()
		onToken = func() {
			// Replace disk AND in-memory cache with Account B mid-/token (without HostBridge delete).
			bridge.mu.Lock()
			bridge.files["idx-work"] = diskB
			bridge.mu.Unlock()
			mgr.handleAccountLineageChange("work.json")
			mgr.setCachedCred("work.json", credB)
		}
		mu.Unlock()
		err := call(mgr)
		if pe, ok := err.(*abi.Error); !ok || pe.HTTPStatus != http.StatusConflict {
			t.Fatalf("P1-1 %s: expected 409 Conflict on mid-/token replacement, got %v", name, err)
		}
		if cur, ok := mgr.getCachedCred("work.json"); !ok || cur.AWSAccountID != "222222222222" {
			t.Fatalf("P1-1 %s: Account B overwritten in cache: ok=%v cred=%+v", name, ok, cur)
		}
	}

	runMidTokenCase("RefreshAuth", func(mgr *Manager) error {
		_, err := mgr.RefreshAuth(context.Background(), abi.AuthRefreshRequest{AuthID: "work.json", StorageJSON: diskA})
		return err
	})
	runMidTokenCase("RefreshCredential", func(mgr *Manager) error {
		_, err := mgr.RefreshCredential(context.Background(), "work.json", credA, "", false)
		return err
	})
	runMidTokenCase("RefreshTokenForKeepalive", func(mgr *Manager) error {
		_, err := mgr.RefreshTokenForKeepalive(context.Background(), "work.json", credA, "")
		return err
	})

	// [Auditor 3 P1-2] Stale pre-replacement RememberCredential MUST NOT evict or overwrite Account B.
	bridge2 := &v0911MutableBridge{
		entries: []abi.HostAuthFileEntry{{ID: "work.json", Name: "work.json", Path: "/auths/work.json", AuthIndex: "idx-work"}},
		files:   map[string][]byte{"idx-work": diskB},
	}
	mgr2 := NewManager(config.NewStore(cfg), nil)
	defer mgr2.Shutdown()
	mgr2.SetHostBridge(bridge2)
	mgr2.setCachedCred("work.json", credB)
	epBefore := mgr2.AccountEpoch("work.json")
	mgr2.RememberCredential("work.json", credA)
	if mgr2.AccountEpoch("work.json") != epBefore {
		t.Fatalf("P1-2: stale RememberCredential bumped epoch from %d to %d", epBefore, mgr2.AccountEpoch("work.json"))
	}
	if cur, ok := mgr2.getCachedCred("work.json"); !ok || cur.AWSAccountID != "222222222222" {
		t.Fatalf("P1-2: stale RememberCredential overwrote Account B: ok=%v cred=%+v", ok, cur)
	}
	// Empty cache with disk already showing Account B must also reject stale Account A.
	mgr2.tokens.delete("work.json")
	mgr2.RememberCredential("work.json", credA)
	if cur, ok := mgr2.getCachedCred("work.json"); ok {
		t.Fatalf("P1-2: stale RememberCredential repopulated empty cache with Account A: %+v", cur)
	}
}
