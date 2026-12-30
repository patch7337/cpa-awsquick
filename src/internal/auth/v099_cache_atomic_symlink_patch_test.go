package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func TestV099CacheAtomicityNonResurrectionSymlinkAndPatchCamelKeys(t *testing.T) {
	cfg := config.Default()
	cfg.OutpostRegistrationURL = ""

	// [P1-1] Zero LastRefresh snapshot must never overwrite a rotated refresh_token.
	store := config.NewStore(cfg)
	mgr := NewManager(store, nil)
	defer mgr.Shutdown()

	now := time.Now().UTC()
	oldZero := Credential{
		Provider:     "social",
		AWSAccountID: "000000000000",
		Email:        "alice@example.com",
		AccessToken:  "acc-1",
		RefreshToken: "ref-1",
		ExpiresAt:    now.Add(30 * time.Minute),
	}
	rotated := oldZero
	rotated.AccessToken = "acc-2"
	rotated.RefreshToken = "ref-2"
	rotated.LastRefresh = now
	rotated.ExpiresAt = now.Add(time.Hour)
	mgr.setCachedCred("acct-z", rotated)
	mgr.setCachedCred("acct-z", oldZero)
	gotZ, ok := mgr.GetLatestCached("acct-z")
	if !ok || gotZ.RefreshToken != "ref-2" {
		t.Fatalf("zero LastRefresh overwrote rotated refresh_token: got=%+v ok=%v", gotZ, ok)
	}

	// [P1-1b] mutateLocked must reject stale baseline across account lineage swap.
	acctB := Credential{
		Provider:     "social",
		AWSAccountID: "123456789012",
		Email:        "bob@example.com",
		AccessToken:  "acc-b",
		RefreshToken: "ref-b",
		LastRefresh:  now,
	}
	mgr.setCachedCred("acct-swap", acctB)
	mgr.tokens.mutateLocked("acct-swap", &oldZero, func(dst *Credential) bool {
		dst.Email = "wrong@example.com"
		return true
	})
	gotB, _ := mgr.GetLatestCached("acct-swap")
	if gotB.Email != "bob@example.com" || gotB.RefreshToken != "ref-b" {
		t.Fatalf("mutateLocked crossed lineage boundary: got=%+v", gotB)
	}

	// [P1-2a] refreshTokenOnly fast path must propagate updated manual chat_agent_id,
	// deleted outpost_id, and proxy_url without returning stale cache fields.
	var tokenHits atomic.Int32
	oidcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokenHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"acc-new","refresh_token":"ref-new","expires_in":3600}`))
	}))
	defer oidcSrv.Close()

	cachedPin := Credential{
		Provider:     "social",
		OIDCEndpoint: oidcSrv.URL,
		ClientID:     "cid",
		AWSAccountID: "000000000000",
		AccessToken:  "acc-cached",
		RefreshToken: "ref-cached",
		ChatAgentID:  "manual-old",
		OutpostID:    "op-old",
		ProxyURL:     "http://127.0.0.1:8080",
		ExpiresAt:    now.Add(time.Hour),
		LastRefresh:  now,
	}
	mgr.setCachedCred("acct-fp", cachedPin)
	callerUpdated := cachedPin
	callerUpdated.AccessToken = "acc-stale"
	callerUpdated.LastRefresh = now.Add(-10 * time.Minute)
	callerUpdated.ChatAgentID = "manual-new"
	callerUpdated.OutpostID = ""
	callerUpdated.ProxyURL = ""
	outFP, fromCache, err := mgr.refreshTokenOnly(context.Background(), cfg, "acct-fp", callerUpdated, "", true, 30*time.Second, false)
	if err != nil || !fromCache {
		t.Fatalf("expected fast cache hit, fromCache=%v err=%v", fromCache, err)
	}
	if outFP.ChatAgentID != "manual-new" || outFP.OutpostID != "" || outFP.ProxyURL != "" || outFP.AccessToken != "acc-cached" {
		t.Fatalf("fast path failed to align non-token fields: %+v", outFP)
	}

	// [P1-2b] PreferNewerCached on equal tokens clears deleted manual chat_agent_id / outpost_id in cache.
	eqDisk := outFP
	eqDisk.ChatAgentID = ""
	eqDisk.ChatAgentName = ""
	eqDisk.OutpostID = ""
	_, _ = mgr.PreferNewerCached("acct-fp", eqDisk, now)
	afterEq, _ := mgr.GetLatestCached("acct-fp")
	if afterEq.ChatAgentID != "" || afterEq.OutpostID != "" {
		t.Fatalf("PreferNewerCached equal-token steady state did not clear cache: %+v", afterEq)
	}

	// [P1-2c] EnsureChatAgent must not bind a cached agent across account lineage mismatch.
	cfgAgent := cfg
	cfgAgent.ChatAgentName = "API Coding Bridge"
	storeAgent := config.NewStore(cfgAgent)
	mgrAgent := NewManager(storeAgent, nil)
	defer mgrAgent.Shutdown()
	mgrAgent.setCachedCred("acct-cross", Credential{
		Provider:      "social",
		AWSAccountID:  "000000000000",
		ChatAgentID:   "bare-agent-id",
		ChatAgentName: "API Coding Bridge",
		AccessToken:   "tok-a",
	})
	newAcct := Credential{
		Provider:     "social",
		AWSAccountID: "123456789012",
		AccessToken:  "tok-b",
	}
	res := mgrAgent.EnsureChatAgent(context.Background(), "acct-cross", &newAcct, cfgAgent, "")
	if res.AgentID == "bare-agent-id" || newAcct.ChatAgentID == "bare-agent-id" {
		t.Fatalf("EnsureChatAgent bound cross-lineage cached agent: res=%+v cred=%+v", res, newAcct)
	}

	// [P1-3] Leaf symlink inside nested subdirectory must stay classified as nested and must not hijack root.
	tmp := t.TempDir()
	authDir := filepath.Join(tmp, "auths")
	teamDir := filepath.Join(authDir, "teamA")
	extDir := filepath.Join(tmp, "secrets")
	if err := os.MkdirAll(teamDir, 0o755); err != nil {
		t.Fatalf("mkdir teamDir: %v", err)
	}
	if err := os.MkdirAll(extDir, 0o755); err != nil {
		t.Fatalf("mkdir extDir: %v", err)
	}
	extFile := filepath.Join(extDir, "teamA-work.json")
	if err := os.WriteFile(extFile, []byte(`{}`), 0o600); err != nil {
		t.Fatalf("write extFile: %v", err)
	}
	nestedLink := filepath.Join(teamDir, "work.json")
	if err := os.Symlink(extFile, nestedLink); err != nil {
		t.Fatalf("symlink nestedLink: %v", err)
	}
	if !isNestedHostAuthFileEntry(abi.HostAuthFileEntry{ID: "idx-1", Name: "work.json"}, nestedLink, authDir) {
		t.Fatal("nested leaf symlink escaping authDir was not detected as nested")
	}

	// Multi-level missing subdir under symlinked authDir must also stay nested.
	linkAuthDir := filepath.Join(tmp, "auths-link")
	if err := os.Symlink(authDir, linkAuthDir); err != nil {
		t.Fatalf("symlink linkAuthDir: %v", err)
	}
	missingDeep := filepath.Join(linkAuthDir, "missing1", "missing2", "work.json")
	if !isNestedHostAuthFileEntry(abi.HostAuthFileEntry{ID: "idx-2", Name: "work.json"}, missingDeep, authDir) {
		t.Fatal("missing multi-level nested path under symlinked authDir was not detected as nested")
	}

	// [P2-2] PatchAuthData clears old camelCase keys even on non-empty updates and without origStorage.
	orig := json.RawMessage(`{"type":"awsquick","provider":"social","access_token":"tok-1","chatAgentId":"old-agent","chatAgentName":"Old Name","outpostId":"old-op","proxyUrl":"http://old.invalid:8080"}`)
	ad, err := PatchAuthData(
		"acct-camel",
		orig,
		map[string]string{"chatAgentId": "old-agent", "chatAgentName": "Old Name", "outpostId": "old-op", "proxyUrl": "http://old.invalid:8080"},
		map[string]any{"chatAgentId": "old-agent", "chatAgentName": "Old Name", "outpostId": "old-op", "proxyUrl": "http://old.invalid:8080"},
		Credential{
			Provider:      "social",
			AccessToken:   "tok-1",
			ChatAgentID:   "new-agent",
			ChatAgentName: "New Name",
			OutpostID:     "new-op",
		},
		false,
	)
	if err != nil {
		t.Fatalf("PatchAuthData err: %v", err)
	}
	for _, k := range []string{"chatAgentId", "chatAgentName", "outpostId", "proxyUrl"} {
		if _, exists := ad.Attributes[k]; exists {
			t.Fatalf("stale camelCase key %q left in Attributes: %+v", k, ad.Attributes)
		}
		if _, exists := ad.Metadata[k]; exists {
			t.Fatalf("stale camelCase key %q left in Metadata: %+v", k, ad.Metadata)
		}
	}
	if ad.Attributes["chat_agent_id"] != "new-agent" || ad.Attributes["outpost_id"] != "new-op" {
		t.Fatalf("expected updated snake_case values in Attributes: %+v", ad.Attributes)
	}
	if !strings.Contains(string(ad.StorageJSON), `"new-agent"`) {
		t.Fatalf("expected updated storage json, got %s", ad.StorageJSON)
	}
}
