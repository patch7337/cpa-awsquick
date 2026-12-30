package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

type v0915FlakyBridge struct {
	v0911MutableBridge
	listErr error
}

func (b *v0915FlakyBridge) AuthList() ([]abi.HostAuthFileEntry, error) {
	if b.listErr != nil {
		return nil, b.listErr
	}
	return b.v0911MutableBridge.AuthList()
}

func TestV0915EvictABARememberLockAndRPCErrorFailClosed(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	// [Auditor 3 P1-1] onEpochEvicted passes evictedEpoch and isEpochStillEvicted returns false
	// once the key is re-activated, closing the ABA window before ResetLineageEpochIfIdle.
	tc := newTokenCache(16)
	tc.bumpEpoch("ek")
	var (
		gotEvID string
		gotEvEp uint64
		stillEv bool
	)
	tc.setOnEpochEvicted(func(authID string, evictedEpoch uint64) {
		if authID == "ek" {
			gotEvID = authID
			gotEvEp = evictedEpoch
			// Simulate concurrent A->B replacement before pool callback checks isEpochStillEvicted.
			tc.bumpEpoch("ek")
			stillEv = tc.isEpochStillEvicted("ek")
		}
	})
	for i := 0; i < 200; i++ {
		tc.bumpEpoch("other-" + time.Duration(i).String())
	}
	if gotEvID != "ek" || gotEvEp != 2 {
		t.Fatalf("P1-1: expected eviction callback for ek with epoch=2, got id=%q ep=%d", gotEvID, gotEvEp)
	}
	if stillEv {
		t.Fatal("P1-1: isEpochStillEvicted returned true after ek was re-activated")
	}

	// [Auditor 3 P1-2] Concurrent RememberCredential calls replacing A -> B MUST bump epoch once,
	// not twice, and preserve B.
	cfg := config.Default()
	credA := Credential{
		Type: ProviderID, Provider: "social", ClientID: "cid", AWSAccountID: "111111111111",
		AccessToken: "acc-a", RefreshToken: "rt-a", CreatedAt: now.Add(-time.Hour), LastRefresh: now.Add(-time.Minute),
		ExpiresAt: now.Add(2 * time.Hour),
	}
	credB := Credential{
		Type: ProviderID, Provider: "social", ClientID: "cid", AWSAccountID: "222222222222",
		AccessToken: "acc-b", RefreshToken: "rt-b", CreatedAt: now, LastRefresh: now,
		ExpiresAt: now.Add(time.Hour),
	}
	diskB, _ := credB.MarshalStorage()
	bridge := &v0915FlakyBridge{
		v0911MutableBridge: v0911MutableBridge{
			entries: []abi.HostAuthFileEntry{{ID: "work.json", Name: "work.json", Path: "/auths/work.json", AuthIndex: "idx-work"}},
			files:   map[string][]byte{"idx-work": diskB},
		},
	}
	mgr := NewManager(config.NewStore(cfg), nil)
	defer mgr.Shutdown()
	mgr.SetHostBridge(bridge)
	mgr.setCachedCred("work.json", credA)
	epBefore := mgr.AccountEpoch("work.json")
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			mgr.RememberCredential("work.json", credB)
		}()
	}
	wg.Wait()
	if got := mgr.AccountEpoch("work.json"); got != epBefore+1 {
		t.Fatalf("P1-2: concurrent RememberCredential double-bumped epoch: before=%d after=%d", epBefore, got)
	}
	if cur, ok := mgr.getCachedCred("work.json"); !ok || cur.AWSAccountID != "222222222222" {
		t.Fatalf("P1-2: Account B missing after concurrent RememberCredential: ok=%v cred=%+v", ok, cur)
	}

	// [Auditor 3 P2-2] Transient AuthList RPC error MUST fail closed (never evict Account B).
	bridge.listErr = errors.New("transient host bridge timeout")
	epB := mgr.AccountEpoch("work.json")
	mgr.RememberCredential("work.json", credA)
	if mgr.AccountEpoch("work.json") != epB {
		t.Fatal("P2-2: RememberCredential evicted Account B during transient AuthList RPC error")
	}
	if _, err := mgr.RefreshCredential(context.Background(), "work.json", credA, "", false); err == nil {
		t.Fatal("P2-2: expected RefreshCredential error during transient AuthList RPC error")
	} else if pe, ok := err.(*abi.Error); !ok || pe.HTTPStatus != http.StatusServiceUnavailable {
		t.Fatalf("P2-2: expected 503 during transient AuthList RPC error, got %v", err)
	}
	bridge.listErr = nil

	// [Auditor 3 P2-1] RefreshAuth succeeds when pre-/token check legitimately pivots from stale cached A to disk B.
	tokSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"acc-b-rot","refresh_token":"rt-b-rot","expires_in":3600}`))
	}))
	defer tokSrv.Close()
	cfg2 := config.Default()
	cfg2.AllowInsecureLocalTLS = true
	cfg2.OAuthOIDCBaseURL = tokSrv.URL
	credB2 := credB
	credB2.OIDCEndpoint = tokSrv.URL
	credB2.ExpiresAt = now.Add(time.Minute)
	diskB2, _ := credB2.MarshalStorage()
	bridge2 := &v0911MutableBridge{
		entries: []abi.HostAuthFileEntry{{ID: "work.json", Name: "work.json", Path: "/auths/work.json", AuthIndex: "idx-work"}},
		files:   map[string][]byte{"idx-work": diskB2},
	}
	mgr2 := NewManager(config.NewStore(cfg2), nil)
	defer mgr2.Shutdown()
	mgr2.SetHostBridge(bridge2)
	mgr2.setCachedCred("work.json", credA)
	resp, err := mgr2.RefreshAuth(context.Background(), abi.AuthRefreshRequest{AuthID: "work.json", StorageJSON: diskB2})
	if err != nil {
		t.Fatalf("P2-1: RefreshAuth failed after legitimate pre-/token lineage bump: %v", err)
	}
	if resp.Auth.ID != "work.json" {
		t.Fatalf("P2-1: unexpected auth response: %+v", resp.Auth)
	}
}
