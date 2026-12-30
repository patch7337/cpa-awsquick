package auth

import (
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func TestV0917TimestampHelperIdentityFenceAndCanPersist(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	// [Auditor 3 #2] isOlderCrossLineageSnapshotWithoutDisk handles mixed CreatedAt/LastRefresh
	// and allows older-created / newer-refreshed replacements while keeping zero-timestamp semantics.
	cachedB := Credential{AWSAccountID: "222222222222", CreatedAt: now}
	staleA := Credential{AWSAccountID: "111111111111", LastRefresh: now.Add(-time.Hour)}
	if !isOlderCrossLineageSnapshotWithoutDisk(cachedB, staleA) {
		t.Fatal("#2: failed to reject stale LastRefresh vs newer CreatedAt")
	}
	cachedB2 := Credential{AWSAccountID: "222222222222", LastRefresh: now}
	staleA2 := Credential{AWSAccountID: "111111111111", CreatedAt: now.Add(-time.Hour)}
	if !isOlderCrossLineageSnapshotWithoutDisk(cachedB2, staleA2) {
		t.Fatal("#2: failed to reject stale CreatedAt vs newer LastRefresh")
	}
	cachedOld := Credential{AWSAccountID: "111111111111", CreatedAt: now.Add(-time.Hour), LastRefresh: now.Add(-time.Hour)}
	newerRefreshed := Credential{AWSAccountID: "222222222222", CreatedAt: now.Add(-24 * time.Hour), LastRefresh: now}
	if isOlderCrossLineageSnapshotWithoutDisk(cachedOld, newerRefreshed) {
		t.Fatal("#2: falsely rejected replacement with older CreatedAt but newer LastRefresh")
	}
	zeroNew := Credential{AWSAccountID: "222222222222"}
	if isOlderCrossLineageSnapshotWithoutDisk(cachedB2, zeroNew) {
		t.Fatal("#2: broke v0.7.7 zero-timestamp in-place replacement contract")
	}

	// [Auditor 3 #5] UpdateCachedIdentityForSession refuses late frames from old epoch or wrong lineage.
	credA := Credential{
		Type: ProviderID, Provider: "social", ClientID: "cid-a", TenantURL: "https://a.example.com",
		AccessToken: "acc-a", RefreshToken: "rt-a", CreatedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour),
	}
	credB := Credential{
		Type: ProviderID, Provider: "social_gateway", ClientID: "cid-b", TenantURL: "https://b.example.com",
		AccessToken: "acc-b", RefreshToken: "rt-b", CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}
	diskA, _ := credA.MarshalStorage()
	diskB, _ := credB.MarshalStorage()
	bridge := &v0915FlakyBridge{
		v0911MutableBridge: v0911MutableBridge{
			entries: []abi.HostAuthFileEntry{{ID: "work.json", Name: "work.json", Path: "/auths/work.json", AuthIndex: "idx-work"}},
			files:   map[string][]byte{"idx-work": diskA},
		},
	}
	mgr := NewManager(config.NewStore(config.Default()), nil)
	defer mgr.Shutdown()
	mgr.SetHostBridge(bridge)
	mgr.RememberCredential("work.json", credA)
	epA, okA := mgr.EpochForCachedCredential("work.json", credA)
	if !okA || epA == 0 {
		t.Fatalf("expected valid epoch for credA, got ep=%d ok=%v", epA, okA)
	}
	bridge.files["idx-work"] = diskB
	mgr.RememberCredential("work.json", credB)
	mgr.UpdateCachedIdentityForSession("work.json", epA, &credA, "a@example.com", "arn:aws:iam::111111111111:user/a", "111111111111")
	if cur, ok := mgr.getCachedCred("work.json"); !ok || cur.Email != "" || cur.AWSAccountID != "" {
		t.Fatalf("#5: stale identity frame polluted Account B: ok=%v cur=%+v", ok, cur)
	}
	epB, _ := mgr.EpochForCachedCredential("work.json", credB)
	mgr.UpdateCachedIdentityForSession("work.json", epB, &credB, "b@example.com", "arn:aws:iam::222222222222:user/b", "222222222222")
	if cur, ok := mgr.getCachedCred("work.json"); !ok || cur.Email != "b@example.com" || cur.AWSAccountID != "222222222222" {
		t.Fatalf("#5: matching epoch/lineage identity update was dropped: ok=%v cur=%+v", ok, cur)
	}

	// [Auditor 3 #6] CanPersistCredentialSnapshot blocks stale Account A snapshot when cache/disk holds B.
	if mgr.CanPersistCredentialSnapshot("work.json", credA) {
		t.Fatal("#6: CanPersistCredentialSnapshot allowed stale Account A snapshot")
	}
	if !mgr.CanPersistCredentialSnapshot("work.json", credB) {
		t.Fatal("#6: CanPersistCredentialSnapshot rejected valid Account B snapshot")
	}
}
