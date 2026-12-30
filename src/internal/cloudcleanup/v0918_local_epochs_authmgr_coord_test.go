package cloudcleanup

import (
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func TestV0918LocalEpochsDoNotDisableAuthMgrSyncedCleanup(t *testing.T) {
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
		AccessToken: "acc-a", RefreshToken: "rt-a", CreatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour),
	}
	credB := auth.Credential{
		Type: auth.ProviderID, Provider: "social", ClientID: "cid", AWSAccountID: "222222222222",
		AccessToken: "acc-b", RefreshToken: "rt-b", CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}

	mgr.RememberCredential("work.json", credA)
	epA, _ := mgr.EpochForCachedCredential("work.json", credA)
	c.RememberCredentialWithEpoch("work.json", epA, credA, "", "op-a")

	// Replace A -> B in authMgr (epB = epA + 1).
	mgr.RememberCredential("work.json", credB)
	epB, _ := mgr.EpochForCachedCredential("work.json", credB)

	// Double-bump LocalEpochs via forgetAccountIfEpoch + ForgetAccount (simulating race with OnAccountReplaced).
	c.forgetAccountIfEpoch("work.json", epA, credA)
	c.ForgetAccount("work.json")
	c.Mu.Lock()
	localBefore := c.LocalEpochs["work.json"]
	c.Mu.Unlock()
	if localBefore <= epB {
		t.Fatalf("expected double-incremented LocalEpochs (%d) > epB (%d)", localBefore, epB)
	}

	// Account B must STILL be accepted into cloudcleanup.Creds despite LocalEpochs > epB.
	c.RememberCredentialWithEpoch("work.json", epB, credB, "", "op-b")
	c.Mu.Lock()
	gotB, hasB := c.Creds["work.json"]
	c.Mu.Unlock()
	if !hasB || gotB.Cred.AWSAccountID != "222222222222" {
		t.Fatalf("P1: LocalEpochs > AuthMgr epoch permanently disabled Account B cleanup: has=%v cred=%+v", hasB, gotB)
	}
}
