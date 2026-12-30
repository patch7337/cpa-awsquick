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

func TestV0923AgentDiskLineageOnCacheMissAndNameReconcileAcrossAllPaths(t *testing.T) {
	// [Auditor 3 P1 #1] On cache miss (!ok) with expectedEpoch=0 after handleAccountLineageChange,
	// EnsureChatAgent / EnsureChatAgentForEpoch MUST verify disk lineage before probing, setting cooldown,
	// caching credA, or mutating *credA.
	var agentHits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		agentHits.Add(1)
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.ChatAgentName = "API Coding Bridge"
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
	diskB, _ := credB.MarshalStorage()
	bridge := &v0911MutableBridge{
		entries: []abi.HostAuthFileEntry{{ID: "work.json", Name: "work.json", Path: "/auths/work.json", AuthIndex: "idx-work"}},
		files:   map[string][]byte{"idx-work": diskB},
	}
	mgr := NewManager(config.NewStore(cfg), nil)
	defer mgr.Shutdown()
	mgr.SetHostBridge(bridge)
	mgr.RememberCredential("work.json", credA)
	newEp := mgr.handleAccountLineageChange("work.json") // cache is now empty (!ok), epoch incremented

	resA := mgr.EnsureChatAgentForEpoch(context.Background(), "work.json", 0, &credA, cfg, "")
	resA2 := mgr.EnsureChatAgent(context.Background(), "work.json", &credA, cfg, "")
	if resA.Action != "skipped" || resA2.Action != "skipped" {
		t.Fatalf("P1 #1 expected skipped on cache miss with mismatched disk lineage, got %q / %q", resA.Action, resA2.Action)
	}
	if agentHits.Load() != 0 {
		t.Fatalf("P1 #1 expected 0 upstream hits for stale credA on cache miss, got %d", agentHits.Load())
	}
	if _, hasCD := mgr.getAgentRetryAfter("work.json"); hasCD {
		t.Fatal("P1 #1 stale credA poisoned credB cooldown on cache miss")
	}
	if mgr.AccountEpoch("work.json") != newEp {
		t.Fatalf("P1 #1 expected epoch unchanged (%d), got %d", newEp, mgr.AccountEpoch("work.json"))
	}
	if _, cachedOK := mgr.getCachedCred("work.json"); cachedOK {
		t.Fatal("P1 #1 stale credA resurrected into tokenCache on cache miss")
	}

	// [Auditor 3 P2 #3] Pre-refresh disk edit `{ChatAgentID: "", ChatAgentName: "NewAgent"}` against
	// newer cached `{ChatAgentID: "arn:old", ChatAgentName: "API Coding Bridge"}` MUST NOT resurrect arn:old
	// across PreferNewerCached, RememberCredential, upsertRotatedTokens, persistCredentialToHostWithBaseline, and RefreshAuth.
	now := time.Now().UTC().Truncate(time.Second)
	cachedOld := Credential{
		Type: ProviderID, Provider: "social", ClientID: "cid", AWSAccountID: "111111111111",
		AccessToken: "acc-new", RefreshToken: "rt-new",
		ChatAgentID: "arn:aws:quick:us-east-1:111111111111:agent/ag-old", ChatAgentName: "API Coding Bridge",
		ExpiresAt: now.Add(time.Hour), LastRefresh: now,
	}
	diskNewName := cachedOld
	diskNewName.AccessToken = "acc-old"
	diskNewName.RefreshToken = "rt-old"
	diskNewName.ChatAgentID = ""
	diskNewName.ChatAgentName = "NewAgent"
	diskNewName.ExpiresAt = now.Add(10 * time.Minute)
	diskNewName.LastRefresh = now.Add(-10 * time.Minute)

	// 1. PreferNewerCached
	mgrP := NewManager(config.NewStore(cfg), nil)
	defer mgrP.Shutdown()
	mgrP.RememberCredential("p.json", cachedOld)
	gotP, okP := mgrP.PreferNewerCached("p.json", diskNewName, now)
	if !okP || gotP.ChatAgentID != "" || gotP.ChatAgentName != "NewAgent" {
		t.Fatalf("P2 #3 PreferNewerCached resurrected old agent: ok=%v id=%q name=%q", okP, gotP.ChatAgentID, gotP.ChatAgentName)
	}

	// 2. RememberCredential (both older disk and newer disk)
	mgrR1 := NewManager(config.NewStore(cfg), nil)
	defer mgrR1.Shutdown()
	mgrR1.RememberCredential("r1.json", cachedOld)
	mgrR1.RememberCredential("r1.json", diskNewName)
	if c1, ok1 := mgrR1.getCachedCred("r1.json"); !ok1 || c1.ChatAgentID != "" || c1.ChatAgentName != "NewAgent" {
		t.Fatalf("P2 #3 RememberCredential(older) failed: ok=%v id=%q name=%q", ok1, c1.ChatAgentID, c1.ChatAgentName)
	}
	newerDiskNewName := diskNewName
	newerDiskNewName.AccessToken = "acc-newest"
	newerDiskNewName.LastRefresh = now.Add(5 * time.Minute)
	newerDiskNewName.ExpiresAt = now.Add(2 * time.Hour)
	mgrR2 := NewManager(config.NewStore(cfg), nil)
	defer mgrR2.Shutdown()
	mgrR2.RememberCredential("r2.json", cachedOld)
	mgrR2.RememberCredential("r2.json", newerDiskNewName)
	if c2, ok2 := mgrR2.getCachedCred("r2.json"); !ok2 || c2.ChatAgentID != "" || c2.ChatAgentName != "NewAgent" {
		t.Fatalf("P2 #3 RememberCredential(newer) failed: ok=%v id=%q name=%q", ok2, c2.ChatAgentID, c2.ChatAgentName)
	}

	// 3. upsertRotatedTokens (both preserveNonTokensFromCache true and false)
	tc := newTokenCache(16)
	tc.set("u.json", cachedOld)
	uTrue, okUT := tc.upsertRotatedTokens("u.json", 0, newerDiskNewName, true)
	if !okUT || uTrue.ChatAgentID != "" || uTrue.ChatAgentName != "NewAgent" {
		t.Fatalf("P2 #3 upsertRotatedTokens(true) failed: ok=%v id=%q name=%q", okUT, uTrue.ChatAgentID, uTrue.ChatAgentName)
	}
	tc2 := newTokenCache(16)
	tc2.set("u2.json", cachedOld)
	uFalse, okUF := tc2.upsertRotatedTokens("u2.json", 0, newerDiskNewName, false)
	if !okUF || uFalse.ChatAgentID != "" || uFalse.ChatAgentName != "NewAgent" {
		t.Fatalf("P2 #3 upsertRotatedTokens(false) failed: ok=%v id=%q name=%q", okUF, uFalse.ChatAgentID, uFalse.ChatAgentName)
	}

	// 4. RefreshAuth where disk was edited BEFORE refresh started.
	tokSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"acc-rot","refresh_token":"rt-rot","expires_in":3600}`))
	}))
	defer tokSrv.Close()
	cfgR := config.Default()
	cfgR.AllowInsecureLocalTLS = true
	cfgR.OAuthOIDCBaseURL = tokSrv.URL
	cachedOld.OIDCEndpoint = tokSrv.URL
	diskNewName.OIDCEndpoint = tokSrv.URL
	rawDisk, _ := diskNewName.MarshalStorage()
	brR := &v0911MutableBridge{
		entries: []abi.HostAuthFileEntry{{ID: "rf.json", Name: "rf.json", Path: "/auths/rf.json", AuthIndex: "idx-rf"}},
		files:   map[string][]byte{"idx-rf": rawDisk},
	}
	mgrRef := NewManager(config.NewStore(cfgR), nil)
	defer mgrRef.Shutdown()
	mgrRef.SetHostBridge(brR)
	mgrRef.RememberCredential("rf.json", cachedOld)
	respRef, errRef := mgrRef.RefreshAuth(context.Background(), abi.AuthRefreshRequest{AuthID: "rf.json", StorageJSON: rawDisk})
	if errRef != nil {
		t.Fatalf("P2 #3 RefreshAuth err: %v", errRef)
	}
	parsedRef, okPR, errPR := ParseRawCredential(respRef.Auth.StorageJSON, "rf.json", cfgR)
	if errPR != nil || !okPR || parsedRef.ChatAgentID != "" || parsedRef.ChatAgentName != "NewAgent" {
		t.Fatalf("P2 #3 RefreshAuth resurrected old agent: ok=%v err=%v id=%q name=%q", okPR, errPR, parsedRef.ChatAgentID, parsedRef.ChatAgentName)
	}
}
