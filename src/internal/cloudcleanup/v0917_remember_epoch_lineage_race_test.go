package cloudcleanup

import (
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func TestV0917RememberCredentialRejectsStaleEpochAndLineage(t *testing.T) {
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

	mgr.RememberCredential("work.json", credA)
	epA, okA := mgr.EpochForCachedCredential("work.json", credA)
	if !okA || epA == 0 {
		t.Fatalf("expected valid epoch for credA, got ep=%d ok=%v", epA, okA)
	}

	// Replace account with B in authMgr and cloudcleanup.
	mgr.RememberCredential("work.json", credB)
	epB, okB := mgr.EpochForCachedCredential("work.json", credB)
	if !okB || epB <= epA {
		t.Fatalf("expected bumped epoch for credB, got epB=%d epA=%d ok=%v", epB, epA, okB)
	}
	c.ForgetAccount("work.json")
	c.RememberCredentialWithEpoch("work.json", epB, credB, "", "op-b")
	c.Mu.Lock()
	c.PendingPurge["work.json"] = true
	c.LastPurge["work.json"] = now
	recordedEpochB := c.Creds["work.json"].Epoch
	c.Mu.Unlock()

	// Stale request holding credA (both with epA and with unguarded epoch=0) MUST NOT overwrite B
	// or wipe B's PendingPurge / LastPurge state.
	c.RememberCredentialWithEpoch("work.json", epA, credA, "", "op-a")
	c.RememberCredential("work.json", credA, "", "op-a")

	c.Mu.Lock()
	cur, has := c.Creds["work.json"]
	pending := c.PendingPurge["work.json"]
	lastPurge := c.LastPurge["work.json"]
	c.Mu.Unlock()
	if !has || cur.Cred.AWSAccountID != "222222222222" || cur.Epoch != recordedEpochB || !pending || lastPurge.IsZero() {
		t.Fatalf("stale credA overwrote Account B in cloudcleanup: has=%v acct=%q epoch=%d want=%d pending=%v lastPurge=%v",
			has, cur.Cred.AWSAccountID, cur.Epoch, recordedEpochB, pending, lastPurge)
	}
}
