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

type v0919UnlockSwapBridge struct {
	v0911MutableBridge
}

func TestV0919KeepaliveEpochEntryFenceTrimSpaceAndABA(t *testing.T) {
	var tokenHits atomic.Int32
	tokSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokenHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"acc-new","refresh_token":"rt-new","expires_in":3600}`))
	}))
	defer tokSrv.Close()

	now := time.Now().UTC().Truncate(time.Second)
	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.OAuthOIDCBaseURL = tokSrv.URL

	credA := Credential{
		Type: ProviderID, Provider: "social", ClientID: "cid", AWSAccountID: "111111111111",
		OIDCEndpoint: tokSrv.URL, AccessToken: "acc-a", RefreshToken: "rt-a",
		ExpiresAt: now.Add(time.Minute), LastRefresh: now.Add(-10 * time.Minute),
	}
	credB := Credential{
		Type: ProviderID, Provider: "social", ClientID: "cid", AWSAccountID: "222222222222",
		OIDCEndpoint: tokSrv.URL, AccessToken: "acc-b", RefreshToken: "rt-b",
		ExpiresAt: now.Add(time.Hour), LastRefresh: now,
	}
	diskA, _ := credA.MarshalStorage()
	diskB, _ := credB.MarshalStorage()

	// [Auditor 3 #1 P1] Swap between RefreshIdleWebsocketToken unlock and refreshTokenOnlyWithEpoch
	// MUST return 409 Conflict with ZERO /token calls made for the stale account.
	mgr := NewManager(config.NewStore(cfg), nil)
	defer mgr.Shutdown()
	bridge := &v0919UnlockSwapBridge{
		v0911MutableBridge: v0911MutableBridge{
			entries: []abi.HostAuthFileEntry{{ID: "work.json", Name: "work.json", Path: "/auths/work.json", AuthIndex: "idx-work"}},
			files:   map[string][]byte{"idx-work": diskA},
		},
	}
	mgr.SetHostBridge(bridge)
	mgr.RememberCredential("work.json", credA)
	epA, _ := mgr.EpochForCachedCredential("work.json", credA)

	// Trigger swap inside readDiskCredDetailed via onGet? Note RefreshIdleWebsocketToken holds
	// accountLock during onGet, so wait until unlock releases on a background waiter or directly
	// test refreshTokenForKeepaliveWithEpoch with stale epA after swapping to B.
	bridge.mu.Lock()
	bridge.files["idx-work"] = diskB
	bridge.mu.Unlock()
	mgr.handleAccountLineageChange("work.json")
	mgr.setCachedCred("work.json", credB)
	if _, err := mgr.refreshTokenForKeepaliveWithEpoch(context.Background(), " work.json ", credA, "", epA); err == nil {
		t.Fatal("P1: expected 409 Conflict from refreshTokenForKeepaliveWithEpoch on stale epoch")
	} else if pe, ok := err.(*abi.Error); !ok || pe.HTTPStatus != http.StatusConflict {
		t.Fatalf("P1: expected 409 Conflict, got %v", err)
	}
	if got := tokenHits.Load(); got != 0 {
		t.Fatalf("P1: stale keepalive hit /token %d times, want 0", got)
	}

	// [Auditor 3 #2 P2] tokenCache TrimSpace canonicalization + mergeMetadataForEpoch ABA fence.
	mgr2 := NewManager(config.NewStore(cfg), nil)
	defer mgr2.Shutdown()
	mgr2.RememberCredential(" work.json ", credA)
	if got, ok := mgr2.tokens.get("work.json"); !ok || got.AWSAccountID != "111111111111" {
		t.Fatalf("P2: expected TrimSpace canonical cache hit, got ok=%v cred=%+v", ok, got)
	}
	if got, ok := mgr2.tokens.get(" work.json "); !ok || got.AWSAccountID != "111111111111" {
		t.Fatalf("P2: expected TrimSpace padded cache hit, got ok=%v cred=%+v", ok, got)
	}
	ep1, _ := mgr2.EpochForCachedCredential("work.json", credA)
	// Simulate ABA: A1 -> B -> A2.
	mgr2.handleAccountLineageChange("work.json")
	mgr2.setCachedCred("work.json", credB)
	mgr2.handleAccountLineageChange("work.json")
	credA2 := credA
	credA2.OutpostID = "op-new-a2"
	credA2.LastRefresh = now
	mgr2.setCachedCred("work.json", credA2)
	staleA1 := credA
	staleA1.OutpostID = "op-stale-a1"
	if mgr2.tokens.mergeMetadataForEpoch(" work.json ", ep1, staleA1) {
		t.Fatal("P2: mergeMetadataForEpoch allowed stale A1 metadata write onto A2")
	}
	if cur, _ := mgr2.tokens.get("work.json"); cur.OutpostID != "op-new-a2" {
		t.Fatalf("P2: expected A2 outpost preserved, got %q", cur.OutpostID)
	}

	// [Auditor 3 #3 P2] PreferNewerCached signature takes (authID, onDisk, now);
	// verify mutateForEpochOrBaseline rejects stale ep1 and PreferNewerCached returns onDisk when
	// cache is older/equal or lineage mismatches.
	credDisk := credA2
	credDisk.OutpostID = "op-disk"
	credDisk.ExpiresAt = now.Add(2 * time.Hour)
	credDisk.LastRefresh = now.Add(time.Minute)
	if _, okMut := mgr2.tokens.mutateForEpochOrBaseline("work.json", ep1, &credDisk, func(dst *Credential) bool {
		dst.OutpostID = "op-stale-mut"
		return true
	}); okMut {
		t.Fatal("P2: mutateForEpochOrBaseline should fail on stale epoch ep1")
	}
	gotPref, usedCache := mgr2.PreferNewerCached("work.json", credDisk, now)
	if usedCache || gotPref.OutpostID != "op-disk" {
		t.Fatalf("P2: expected PreferNewerCached to return onDisk, got usedCache=%v cred=%+v", usedCache, gotPref)
	}
}
