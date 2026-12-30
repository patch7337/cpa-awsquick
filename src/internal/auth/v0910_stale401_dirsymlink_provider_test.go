package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

type v0910StaticBridge struct {
	entries []abi.HostAuthFileEntry
	gets    map[string]abi.HostAuthGetResponse
}

func (b *v0910StaticBridge) AuthList() ([]abi.HostAuthFileEntry, error) {
	return append([]abi.HostAuthFileEntry(nil), b.entries...), nil
}
func (b *v0910StaticBridge) AuthGet(idx string) (abi.HostAuthGetResponse, error) {
	return b.gets[idx], nil
}
func (b *v0910StaticBridge) StreamEmit(string, []byte, *abi.Error) error { return nil }
func (b *v0910StaticBridge) StreamClose(string, *abi.Error) error        { return nil }
func (b *v0910StaticBridge) AuthSave(string, []byte) error               { return nil }
func (b *v0910StaticBridge) ContextDone(string) (abi.HostContextDoneResponse, error) {
	return abi.HostContextDoneResponse{}, nil
}
func (b *v0910StaticBridge) ContextWait(string, int64) (abi.HostContextWaitResponse, error) {
	return abi.HostContextWaitResponse{}, abi.NewError(abi.ErrorCodeNotImplemented, "unsupported", 501)
}
func (b *v0910StaticBridge) ModelRegistryUpdated(string) {}
func (b *v0910StaticBridge) Log(string, string, map[string]any) {
}

func TestV0910Stale401DirSymlinkAndForeignProviderGuards(t *testing.T) {
	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.OutpostRegistrationURL = ""

	var tokenHits int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokenHits++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"acc-t2","refresh_token":"ref-t2","expires_in":3600}`))
	}))
	defer srv.Close()

	mgr := NewManager(config.NewStore(cfg), nil)
	defer mgr.Shutdown()

	now := time.Now().UTC()
	// [P1-1a] Fast path: stale T0 401 retry must NOT resurrect deleted proxy_url, chat_agent_id, or outpost_id.
	t1Fresh := Credential{
		Provider:     "social",
		OIDCEndpoint: srv.URL,
		ClientID:     "cid",
		AWSAccountID: "000000000000",
		AccessToken:  "acc-t1",
		RefreshToken: "ref-t1",
		IDToken:      "id-t1",
		ExpiresAt:    now.Add(time.Hour),
		LastRefresh:  now,
	}
	t0Stale := t1Fresh
	t0Stale.AccessToken = "acc-t0"
	t0Stale.RefreshToken = "ref-t0"
	t0Stale.IDToken = "id-t0"
	t0Stale.LastRefresh = now.Add(-10 * time.Minute)
	t0Stale.ProxyURL = "http://old.invalid:8080"
	t0Stale.ChatAgentID = "manual-old"
	t0Stale.OutpostID = "op-old"

	mgr.setCachedCred("acct-401-fast", t1Fresh)
	gotFast, err := mgr.RefreshCredentialAfter401(context.Background(), "acct-401-fast", t0Stale, "")
	if err != nil {
		t.Fatalf("stale 401 fast path err: %v", err)
	}
	if gotFast.ProxyURL != "" || gotFast.ChatAgentID != "" || gotFast.OutpostID != "" {
		t.Fatalf("stale 401 fast path resurrected deleted fields: %+v", gotFast)
	}
	cachedFast, _ := mgr.GetLatestCached("acct-401-fast")
	if cachedFast.ProxyURL != "" || cachedFast.ChatAgentID != "" || cachedFast.OutpostID != "" {
		t.Fatalf("tokenCache corrupted by stale 401 fast path: %+v", cachedFast)
	}

	// [P1-1b] Slow path: when sameRejectedIDToken forces upstream refresh, stale T0 fields must NOT re-stamp cache.
	t1SameID := t1Fresh
	t1SameID.IDToken = "id-same"
	t0SameID := t0Stale
	t0SameID.IDToken = "id-same"
	mgr.setCachedCred("acct-401-slow", t1SameID)
	gotSlow, err := mgr.RefreshCredentialAfter401(context.Background(), "acct-401-slow", t0SameID, "")
	if err != nil {
		t.Fatalf("stale 401 slow path err: %v", err)
	}
	if gotSlow.ProxyURL != "" || gotSlow.ChatAgentID != "" || gotSlow.OutpostID != "" || tokenHits == 0 {
		t.Fatalf("stale 401 slow path resurrected fields: %+v hits=%d", gotSlow, tokenHits)
	}
	cachedSlow, _ := mgr.GetLatestCached("acct-401-slow")
	if cachedSlow.ProxyURL != "" || cachedSlow.ChatAgentID != "" || cachedSlow.OutpostID != "" {
		t.Fatalf("tokenCache corrupted by stale 401 slow path: %+v", cachedSlow)
	}

	// [P1-2] Directory-level symlink child (real-auths/teamA -> ext-teamA) stays classified as nested.
	tmp := t.TempDir()
	realAuths := filepath.Join(tmp, "real-auths")
	extTeam := filepath.Join(tmp, "ext-teamA")
	authsLink := filepath.Join(tmp, "auths-link")
	for _, d := range []string{realAuths, extTeam} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	if err := os.Symlink(extTeam, filepath.Join(realAuths, "teamA")); err != nil {
		t.Fatalf("symlink teamA: %v", err)
	}
	if err := os.Symlink(realAuths, authsLink); err != nil {
		t.Fatalf("symlink auths-link: %v", err)
	}
	if err := os.WriteFile(filepath.Join(extTeam, "work.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatalf("write ext work.json: %v", err)
	}
	if !isNestedHostAuthFileEntry(abi.HostAuthFileEntry{ID: "idx-1", Name: "work.json"}, filepath.Join(authsLink, "teamA", "work.json"), realAuths) {
		t.Fatal("directory symlink via symlinked authDir was not classified as nested")
	}
	if !isNestedHostAuthFileEntry(abi.HostAuthFileEntry{ID: "idx-2", Name: "work.json"}, filepath.Join(extTeam, "work.json"), realAuths) {
		t.Fatal("resolved directory symlink target path was not classified as nested")
	}

	// [P2-1] Foreign provider entry without top-level "type" must NOT be mistaken for awsquick even when query ID contains "awsquick".
	mgr.RecordHostAuthDir(realAuths)
	mgr.SetHostBridge(&v0910StaticBridge{
		entries: []abi.HostAuthFileEntry{
			{ID: "awsquick-alice@example.com.json", Name: "claude-alice.json", Provider: "claude", AuthIndex: "idx-foreign"},
		},
		gets: map[string]abi.HostAuthGetResponse{
			"idx-foreign": {Name: "claude-alice.json", Path: filepath.Join(realAuths, "claude-alice.json"), JSON: []byte(`{"access_token":"sk-other","refresh_token":"rt-other"}`)},
		},
	})
	if _, _, ok := mgr.readDiskCred("awsquick-alice@example.com.json", cfg); ok {
		t.Fatal("P2-1: foreign provider JSON without type was falsely parsed as awsquick")
	}
}
