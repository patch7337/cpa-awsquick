package auth

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

type v098GetOnlyPathBridge struct {
	mu      sync.Mutex
	entries []abi.HostAuthFileEntry
	gets    map[string]abi.HostAuthGetResponse
	saves   []string
}

func (b *v098GetOnlyPathBridge) Log(string, string, map[string]any)          {}
func (b *v098GetOnlyPathBridge) StreamEmit(string, []byte, *abi.Error) error { return nil }
func (b *v098GetOnlyPathBridge) StreamClose(string, *abi.Error) error        { return nil }
func (b *v098GetOnlyPathBridge) ContextDone(string) (abi.HostContextDoneResponse, error) {
	return abi.HostContextDoneResponse{}, nil
}
func (b *v098GetOnlyPathBridge) ContextWait(string, int64) (abi.HostContextWaitResponse, error) {
	return abi.HostContextWaitResponse{}, nil
}
func (b *v098GetOnlyPathBridge) AuthList() ([]abi.HostAuthFileEntry, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]abi.HostAuthFileEntry(nil), b.entries...), nil
}
func (b *v098GetOnlyPathBridge) AuthGet(authIndex string) (abi.HostAuthGetResponse, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.gets[authIndex], nil
}
func (b *v098GetOnlyPathBridge) AuthSave(name string, _ []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.saves = append(b.saves, name)
	return nil
}

func TestV098PinCacheAuthDirEmptyPreserveGotPathAndCamelCaseCleanup(t *testing.T) {
	cfg := config.Default()
	mgr := NewManager(config.NewStore(cfg), nil)
	defer mgr.Shutdown()

	// [3.3a] RecordHostAuthDir("") must NOT clear an already learned authDir.
	mgr.RecordHostAuthDir("/auths")
	mgr.RecordHostAuthDir("")
	if got := mgr.HostAuthDir(); got != "/auths" {
		t.Fatalf("expected HostAuthDir preserved as /auths, got %q", got)
	}

	// [3.3b] readDiskCred & persistCredentialToHost skip Pass-2 entries whose AuthGet reveals nested Path.
	bridge := &v098GetOnlyPathBridge{
		entries: []abi.HostAuthFileEntry{
			{ID: "opaque-sub", Name: "work.json", AuthIndex: "idx-sub"},
			{ID: "opaque-root", Name: "work.json", AuthIndex: "idx-root"},
		},
		gets: map[string]abi.HostAuthGetResponse{
			"idx-sub":  {Name: "work.json", Path: "/auths/sub/work.json", JSON: []byte(`{"provider":"social","access_token":"t-sub","refresh_token":"r-sub","email":"sub@example.com"}`)},
			"idx-root": {Name: "work.json", Path: "/auths/work.json", JSON: []byte(`{"provider":"social","access_token":"t-root","refresh_token":"r-root","email":"root@example.com"}`)},
		},
	}
	mgr.SetHostBridge(bridge)
	_, dc, ok := mgr.readDiskCred("work.json", cfg)
	if !ok || dc.Email != "root@example.com" {
		t.Fatalf("expected readDiskCred to skip nested got.Path and select root work.json, got ok=%v email=%q", ok, dc.Email)
	}

	// [3.1] PreferNewerCached & RememberCredential never resurrect deleted manual chat_agent_id or non-registered outpost_id.
	cached := Credential{
		Type:          ProviderID,
		Provider:      config.OAuthProviderSocial,
		AccessToken:   "new-tok",
		RefreshToken:  "new-ref",
		LastRefresh:   time.Now().UTC(),
		ExpiresAt:     time.Now().UTC().Add(time.Hour),
		ChatAgentID:   "arn:aws:quick:us-east-1:000000000000:agent/manual-pin",
		ChatAgentName: "",
		OutpostID:     "op-deleted",
	}
	onDisk := Credential{
		Type:         ProviderID,
		Provider:     config.OAuthProviderSocial,
		AccessToken:  "old-tok",
		RefreshToken: "old-ref",
		LastRefresh:  time.Now().UTC().Add(-time.Minute),
		ExpiresAt:    time.Now().UTC().Add(30 * time.Minute),
	}
	mgr.setCachedCred("acct-pin", cached)
	newer, okNewer := mgr.PreferNewerCached("acct-pin", onDisk, time.Now().UTC())
	if !okNewer || newer.ChatAgentID != "" || newer.OutpostID != "" {
		t.Fatalf("PreferNewerCached resurrected deleted manual pin/outpost: ok=%v agent=%q outpost=%q", okNewer, newer.ChatAgentID, newer.OutpostID)
	}

	// RememberCredential must also keep disk edits and never resurrect deleted manual pin.
	mgr.setCachedCred("acct-pin2", cached)
	mgr.RememberCredential("acct-pin2", onDisk)
	got2, _ := mgr.getCachedCred("acct-pin2")
	if got2.ChatAgentID != "" || got2.OutpostID != "" {
		t.Fatalf("RememberCredential resurrected deleted manual pin/outpost: agent=%q outpost=%q", got2.ChatAgentID, got2.OutpostID)
	}

	// EnsureChatAgent must NOT treat manual pinned cached agent (empty ChatAgentName) as target auto-agent.
	cfgAgent := config.Default()
	cfgAgent.ChatAgentName = "API Coding Bridge"
	mgrAgent := NewManager(config.NewStore(cfgAgent), nil)
	defer mgrAgent.Shutdown()
	mgrAgent.setCachedCred("acct-agent", cached)
	cCopy := onDisk
	if res := mgrAgent.EnsureChatAgent(context.Background(), "acct-agent", &cCopy, cfgAgent, ""); res.Action == "cached" {
		t.Fatalf("EnsureChatAgent falsely reused manual pin (empty ChatAgentName) as auto agent: %+v", res)
	}

	// [3.4] PatchAuthData updates/deletes BOTH snake_case and camelCase optional fields.
	origCamel := []byte(`{"type":"awsquick","provider":"social","access_token":"old","chatAgentId":"old-agent","chatAgentName":"Old Name","outpostId":"old-op"}`)
	cleared := Credential{Type: ProviderID, Provider: config.OAuthProviderSocial, AccessToken: "new"}
	ad, err := PatchAuthData("acct-cc", origCamel, map[string]string{"chatAgentId": "old-agent", "outpostId": "old-op"}, map[string]any{"chatAgentName": "Old Name"}, cleared, true)
	if err != nil {
		t.Fatalf("PatchAuthData err: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(ad.StorageJSON, &m); err != nil {
		t.Fatalf("unmarshal err: %v", err)
	}
	for _, k := range []string{"chat_agent_id", "chatAgentId", "chat_agent_name", "chatAgentName", "outpost_id", "outpostId"} {
		if _, exists := m[k]; exists {
			t.Fatalf("expected %s deleted from StorageJSON, got %s", k, ad.StorageJSON)
		}
		if _, exists := ad.Attributes[k]; exists {
			t.Fatalf("expected %s deleted from Attributes, got %+v", k, ad.Attributes)
		}
		if _, exists := ad.Metadata[k]; exists {
			t.Fatalf("expected %s deleted from Metadata, got %+v", k, ad.Metadata)
		}
	}
	if strings.Contains(string(ad.StorageJSON), "old-agent") || strings.Contains(string(ad.StorageJSON), "old-op") {
		t.Fatalf("unexpected stale camelCase fields left in StorageJSON: %s", ad.StorageJSON)
	}
}
