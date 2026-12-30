package auth

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func TestV0913EpochFenceOutpostAndFloor(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)

	// [Auditor 3 P1] expectedEpoch fences upsertRotatedTokens, upsertFromHostRefresh, and setAgent.
	tc := newTokenCache(64)
	credA := Credential{
		Type: ProviderID, Provider: "social", AWSAccountID: "111111111111", Email: "alice@example.com",
		AccessToken: "acc-a", RefreshToken: "rt-a", CreatedAt: now.Add(-time.Hour), LastRefresh: now.Add(-time.Minute),
		ExpiresAt: now.Add(time.Hour),
	}
	credB := Credential{
		Type: ProviderID, Provider: "social", AWSAccountID: "222222222222", Email: "bob@example.com",
		AccessToken: "acc-b", RefreshToken: "rt-b", CreatedAt: now, LastRefresh: now,
		ExpiresAt: now.Add(time.Hour),
	}
	tc.set("acct.json", credA)
	epA := tc.epoch("acct.json")

	// Simulate in-place replacement A -> B.
	tc.bumpEpoch("acct.json")
	tc.delete("acct.json")
	tc.set("acct.json", credB)

	if _, ok := tc.upsertRotatedTokens("acct.json", epA, credA, true); ok {
		t.Fatal("P1: stale upsertRotatedTokens crossed epoch fence")
	}
	if _, ok := tc.upsertFromHostRefresh("acct.json", epA, credA, "", true); ok {
		t.Fatal("P1: stale upsertFromHostRefresh crossed epoch fence")
	}
	credAWithAgent := credA
	credAWithAgent.ChatAgentID = "agent-a"
	credAWithAgent.ChatAgentName = "A"
	tc.setAgent("acct.json", epA, credAWithAgent)
	if got, ok := tc.get("acct.json"); !ok || got.AWSAccountID != "222222222222" || got.ChatAgentID != "" {
		t.Fatalf("P1: Account B corrupted after fenced writes: ok=%v got=%+v", ok, got)
	}

	// [Auditor 3 P2-3] upsertFromHostRefresh preserves concurrent OutpostID and ClientInstanceID.
	epB := tc.epoch("acct.json")
	credBWithOP := credB
	credBWithOP.OutpostID = "op-concurrent"
	credBWithOP.ClientInstanceID = "inst-concurrent"
	tc.set("acct.json", credBWithOP)
	refB := credB
	refB.OutpostID = ""
	refB.ClientInstanceID = ""
	refB.LastRefresh = now.Add(time.Second)
	merged, okM := tc.upsertFromHostRefresh("acct.json", epB, refB, "", true)
	if !okM || merged.OutpostID != "op-concurrent" || merged.ClientInstanceID != "inst-concurrent" {
		t.Fatalf("P2-3: upsertFromHostRefresh dropped concurrent OutpostID/ClientInstanceID: ok=%v cred=%+v", okM, merged)
	}

	// [Auditor 3 P2-4] Evicting >2048 distinct epochs advances epochFloor so Account X never drops below 5.
	tc2 := newTokenCache(64)
	for i := 0; i < 4; i++ {
		tc2.bumpEpoch("X")
	}
	if got := tc2.epoch("X"); got != 5 {
		t.Fatalf("expected X epoch=5, got %d", got)
	}
	for i := 0; i < tc2.maxEntries*4+50; i++ {
		id := "other-" + time.Duration(i).String()
		tc2.bumpEpoch(id)
	}
	if got := tc2.epoch("X"); got < 5 {
		t.Fatalf("P2-4: Account X epoch regressed below 5 after eviction: got %d", got)
	}

	// [Auditor 3 P1 amplification] RefreshIdleWebsocketToken rejects stale epoch and disk lineage mismatch.
	cfg := config.Default()
	diskB, _ := credB.MarshalStorage()
	bridge := &v0911MutableBridge{
		entries: []abi.HostAuthFileEntry{{ID: "acct.json", Name: "acct.json", Path: "/auths/acct.json", AuthIndex: "idx-alice"}},
		files:   map[string][]byte{"idx-alice": diskB},
	}
	mgr := NewManager(config.NewStore(cfg), nil)
	defer mgr.Shutdown()
	mgr.SetHostBridge(bridge)
	mgr.setCachedCred("acct.json", credA)
	epOld := mgr.AccountEpoch("acct.json")
	if _, err := mgr.RefreshIdleWebsocketToken(context.Background(), "acct.json", epOld); err == nil {
		t.Fatal("P1: expected RefreshIdleWebsocketToken to fail on disk lineage mismatch")
	} else if pe, ok := err.(*abi.Error); !ok || pe.HTTPStatus != http.StatusConflict {
		t.Fatalf("P1: expected 409 Conflict from RefreshIdleWebsocketToken, got %v", err)
	}
}
