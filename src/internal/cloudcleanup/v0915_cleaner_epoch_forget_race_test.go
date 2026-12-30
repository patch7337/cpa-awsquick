package cloudcleanup

import (
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func TestV0915CleanerForgetAccountIfEpochPreservesNewAccount(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	cfg := config.Default()
	cfg.CloudSessionCleanup = true
	store := config.NewStore(cfg)
	mgr := auth.NewManager(store, nil)
	defer mgr.Shutdown()

	c := New(Deps{CfgStore: store, AuthMgr: mgr})
	defer c.Stop()

	credA := auth.Credential{
		Type: auth.ProviderID, Provider: "social", ClientID: "cid", AWSAccountID: "111111111111",
		AccessToken: "acc-a", RefreshToken: "rt-a", CreatedAt: now.Add(-time.Hour), LastRefresh: now.Add(-time.Minute),
		ExpiresAt: now.Add(time.Hour),
	}
	credB := auth.Credential{
		Type: auth.ProviderID, Provider: "social", ClientID: "cid", AWSAccountID: "222222222222",
		AccessToken: "acc-b", RefreshToken: "rt-b", CreatedAt: now, LastRefresh: now,
		ExpiresAt: now.Add(time.Hour),
	}

	// Register old Account A snapshot, then replace with Account B in both authMgr and Cleaner.
	c.RememberCredential("work.json", credA, "", "op-a")
	c.Mu.Lock()
	entryA := c.Creds["work.json"]
	c.Mu.Unlock()

	mgr.RememberCredential("work.json", credB)
	c.RememberCredential("work.json", credB, "", "op-b")
	c.Mu.Lock()
	c.PendingPurge["work.json"] = true
	epochB := c.Creds["work.json"].Epoch
	c.Mu.Unlock()

	// Stale worker executing with entryA must NOT wipe Account B's Creds or PendingPurge.
	if _, err := c.freshCredential("work.json", entryA, ""); err == nil {
		t.Fatal("expected freshCredential with stale entryA to return errNoCleanupCredential")
	}
	if _, _, _, err := c.targetForCandidate(purgeCandidate{
		authID: "work.json", epoch: entryA.Epoch, lineageKey: entryA.LineageKey, credSnap: entryA.Cred,
	}); err == nil {
		t.Fatal("expected targetForCandidate with stale entryA to fail")
	}
	if _, _, ok := c.refreshTargetAfter401("work.json", entryA.Epoch, entryA.Cred); ok {
		t.Fatal("expected refreshTargetAfter401 with stale entryA to fail")
	}
	c.forgetAccountIfEpoch("work.json", entryA.Epoch, entryA.Cred)

	c.Mu.Lock()
	curB, hasB := c.Creds["work.json"]
	hasPending := c.PendingPurge["work.json"]
	c.Mu.Unlock()
	if !hasB || curB.Epoch != epochB || curB.Cred.AWSAccountID != "222222222222" || !hasPending {
		t.Fatalf("P2-6: stale lineage mismatch wiped new Account B state: hasB=%v epoch=%d wantEpoch=%d acct=%q pending=%v",
			hasB, curB.Epoch, epochB, curB.Cred.AWSAccountID, hasPending)
	}
}
