package auth

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

type v0918SwappingBridge struct {
	v0911MutableBridge
	onList func()
}

func (b *v0918SwappingBridge) AuthList() ([]abi.HostAuthFileEntry, error) {
	if b.onList != nil {
		fn := b.onList
		b.onList = nil
		fn()
	}
	return b.v0911MutableBridge.AuthList()
}

func TestV0918IdleWSPersistConflictAndABAMetadataFence(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	credA := Credential{
		Type: ProviderID, Provider: "social", ClientID: "cid", AWSAccountID: "111111111111",
		AccessToken: "acc-a", RefreshToken: "rt-a", ProxyURL: "http://a.invalid:8080",
		ExpiresAt: now.Add(2 * time.Hour), LastRefresh: now.Add(-10 * time.Minute),
	}
	credB := Credential{
		Type: ProviderID, Provider: "social", ClientID: "cid", AWSAccountID: "222222222222",
		AccessToken: "acc-b", RefreshToken: "rt-b", ProxyURL: "http://b.invalid:8080",
		ExpiresAt: now.Add(2 * time.Hour), LastRefresh: now,
	}
	diskA, _ := credA.MarshalStorage()
	diskB, _ := credB.MarshalStorage()

	// [Auditor 3 #1 P1] RefreshIdleWebsocketToken MUST NOT evict Account B swapped in mid-RPC.
	bridge := &v0918SwappingBridge{
		v0911MutableBridge: v0911MutableBridge{
			entries: []abi.HostAuthFileEntry{{ID: "work.json", Name: "work.json", Path: "/auths/work.json", AuthIndex: "idx-work"}},
			files:   map[string][]byte{"idx-work": diskA},
		},
	}
	mgr := NewManager(config.NewStore(config.Default()), nil)
	defer mgr.Shutdown()
	mgr.SetHostBridge(bridge)
	mgr.RememberCredential("work.json", credA)
	epA, _ := mgr.EpochForCachedCredential("work.json", credA)
	var epB uint64
	bridge.onList = func() {
		bridge.files["idx-work"] = diskB
		mgr.setCachedCred("work.json", credB)
		epB = mgr.tokens.bumpEpoch("work.json")
	}
	if _, err := mgr.RefreshIdleWebsocketToken(context.Background(), "work.json", epA); err == nil {
		t.Fatal("P1: expected RefreshIdleWebsocketToken conflict error")
	} else if pe, ok := err.(*abi.Error); !ok || pe.HTTPStatus != http.StatusConflict {
		t.Fatalf("P1: expected 409 Conflict from RefreshIdleWebsocketToken, got %v", err)
	}
	if mgr.AccountEpoch("work.json") != epB {
		t.Fatalf("P1: RefreshIdleWebsocketToken evicted new Account B (got ep=%d want=%d)", mgr.AccountEpoch("work.json"), epB)
	}

	// [Auditor 3 #2 P1] persistCredentialToHostWithBaseline conflict MUST NOT evict Account C.
	credC := Credential{
		Type: ProviderID, Provider: "social", ClientID: "cid", AWSAccountID: "333333333333",
		AccessToken: "acc-c", RefreshToken: "rt-c",
		ExpiresAt: now.Add(2 * time.Hour), LastRefresh: now.Add(time.Minute),
	}
	diskC, _ := credC.MarshalStorage()
	bridge2 := &v0911MutableBridge{
		entries: []abi.HostAuthFileEntry{{ID: "p.json", Name: "p.json", Path: "/auths/p.json", AuthIndex: "idx-p"}},
		files:   map[string][]byte{"idx-p": diskC},
	}
	mgr2 := NewManager(config.NewStore(config.Default()), nil)
	defer mgr2.Shutdown()
	mgr2.SetHostBridge(bridge2)
	mgr2.setCachedCred("p.json", credC)
	epC := mgr2.tokens.bumpEpoch("p.json")
	mgr2.persistCredentialToHostWithBaseline("p.json", 0, &credA, credA, false, false)
	if cur, ok := mgr2.getCachedCred("p.json"); !ok || cur.AWSAccountID != "333333333333" || mgr2.AccountEpoch("p.json") != epC {
		t.Fatalf("P1: persistCredentialToHostWithBaseline evicted Account C: ok=%v ep=%d want=%d", ok, mgr2.AccountEpoch("p.json"), epC)
	}

	// [Auditor 3 #3 P2] mutateForEpochOrBaseline blocks ABA metadata rollback on zero-CreatedAt A1 -> B -> A2.
	mgr3 := NewManager(config.NewStore(config.Default()), nil)
	defer mgr3.Shutdown()
	credA1 := credA
	credA1.ProxyURL = "http://a1.invalid:8080"
	credA1.LastRefresh = now.Add(-5 * time.Minute)
	mgr3.RememberCredential("aba.json", credA1)
	_, epA1, _ := mgr3.tokens.getWithEpoch("aba.json")
	// Simulate A1 -> B -> A2 (zero CreatedAt on A2).
	mgr3.tokens.bumpEpoch("aba.json")
	credA2 := credA
	credA2.ProxyURL = "http://a2.invalid:8080"
	credA2.LastRefresh = now
	mgr3.setCachedCred("aba.json", credA2)
	epA2 := mgr3.tokens.bumpEpoch("aba.json")
	staleA0 := credA
	staleA0.ProxyURL = "http://a0.invalid:8080"
	staleA0.LastRefresh = now.Add(-15 * time.Minute)
	if _, okMut := mgr3.tokens.mutateForEpochOrBaseline("aba.json", epA1, &staleA0, func(dst *Credential) bool {
		dst.ProxyURL = staleA0.ProxyURL
		return true
	}); okMut {
		t.Fatalf("P2: stale epoch=%d mutated ABA A2 (epoch=%d)", epA1, epA2)
	}
	if cur, ok := mgr3.getCachedCred("aba.json"); !ok || cur.ProxyURL != "http://a2.invalid:8080" {
		t.Fatalf("P2: A2 ProxyURL rolled back: ok=%v proxy=%q", ok, cur.ProxyURL)
	}
}
