package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

type v0911MutableBridge struct {
	mu      sync.Mutex
	entries []abi.HostAuthFileEntry
	files   map[string][]byte
	saves   int
}

func (b *v0911MutableBridge) AuthList() ([]abi.HostAuthFileEntry, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]abi.HostAuthFileEntry(nil), b.entries...), nil
}
func (b *v0911MutableBridge) AuthGet(idx string) (abi.HostAuthGetResponse, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	raw := append([]byte(nil), b.files[idx]...)
	return abi.HostAuthGetResponse{Name: "alice.json", Path: "/auths/alice.json", JSON: raw}, nil
}
func (b *v0911MutableBridge) AuthSave(_ string, raw []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.saves++
	b.files["idx-alice"] = append([]byte(nil), raw...)
	return nil
}
func (b *v0911MutableBridge) StreamEmit(string, []byte, *abi.Error) error { return nil }
func (b *v0911MutableBridge) StreamClose(string, *abi.Error) error        { return nil }
func (b *v0911MutableBridge) ContextDone(string) (abi.HostContextDoneResponse, error) {
	return abi.HostContextDoneResponse{}, nil
}
func (b *v0911MutableBridge) ContextWait(string, int64) (abi.HostContextWaitResponse, error) {
	return abi.HostContextWaitResponse{}, abi.NewError(abi.ErrorCodeNotImplemented, "unsupported", 501)
}
func (b *v0911MutableBridge) Log(string, string, map[string]any) {}

func TestV0911LineageReloginAndRuntimeMetadataResurrection(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	t0 := now.Add(-10 * time.Minute)
	t2 := now.Add(-2 * time.Minute)

	// [Auditor 3 P1-1a] SameAccountLineage is symmetric across in-place re-login even when refreshed LastRefresh > T2.
	a1Rot := Credential{
		Provider: "social", AWSAccountID: "111111111111", Email: "alice@example.com",
		RefreshToken: "rt-1-rot", CreatedAt: t0, LastRefresh: now,
	}
	a2 := Credential{
		Provider: "social", AWSAccountID: "111111111111", Email: "alice@example.com",
		RefreshToken: "rt-2", CreatedAt: t2, LastRefresh: t2,
	}
	if SameAccountLineage(a2, a1Rot) || SameAccountLineage(a1Rot, a2) {
		t.Fatal("P1-1a: SameAccountLineage failed to detect symmetric in-place re-login")
	}

	// [Auditor 3 P1-1b] Slow A1 refresh finishing after in-place disk re-login A2 must return 409 and never overwrite A2.
	var (
		bridge  *v0911MutableBridge
		a2Bytes []byte
		swapMu  sync.Mutex
		doSwap  bool
	)
	tokSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		swapMu.Lock()
		shouldSwap := doSwap
		doSwap = false
		swapMu.Unlock()
		if shouldSwap {
			bridge.mu.Lock()
			bridge.files["idx-alice"] = append([]byte(nil), a2Bytes...)
			bridge.mu.Unlock()
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"acc-stale-rot","refresh_token":"rt-stale-rot","expires_in":3600}`))
	}))
	defer tokSrv.Close()

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.OutpostRegistrationURL = ""
	cfg.OAuthOIDCBaseURL = tokSrv.URL

	a1Cred := Credential{
		Type: ProviderID, Provider: "social", OIDCEndpoint: tokSrv.URL,
		ClientID: "cid", AWSAccountID: "111111111111", Email: "alice@example.com",
		AccessToken: "acc-1", RefreshToken: "rt-1", IDToken: "id-1",
		CreatedAt: t0, LastRefresh: t0, ExpiresAt: now.Add(time.Minute),
	}
	a2Cred := Credential{
		Type: ProviderID, Provider: "social", OIDCEndpoint: tokSrv.URL,
		ClientID: "cid", AWSAccountID: "111111111111", Email: "alice@example.com",
		AccessToken: "acc-2", RefreshToken: "rt-2", IDToken: "id-2",
		CreatedAt: t2, LastRefresh: t2, ExpiresAt: now.Add(time.Hour),
	}
	a1Bytes, _ := a1Cred.MarshalStorage()
	a2Bytes, _ = a2Cred.MarshalStorage()

	bridge = &v0911MutableBridge{
		entries: []abi.HostAuthFileEntry{{ID: "alice.json", Name: "alice.json", Path: "/auths/alice.json", AuthIndex: "idx-alice"}},
		files:   map[string][]byte{"idx-alice": a1Bytes},
	}
	mgr := NewManager(config.NewStore(cfg), nil)
	defer mgr.Shutdown()
	mgr.SetHostBridge(bridge)

	swapMu.Lock()
	doSwap = true
	swapMu.Unlock()
	if _, err := mgr.RefreshAuth(context.Background(), abi.AuthRefreshRequest{AuthID: "alice.json", StorageJSON: a1Bytes}); err == nil {
		t.Fatal("P1-1b: expected RefreshAuth to return 409 when A2 replaced A1 in-place during /token")
	}
	if _, dc, ok := mgr.readDiskCred("alice.json", cfg); !ok || dc.RefreshToken != "rt-2" {
		t.Fatalf("P1-1b: disk A2 overwritten: ok=%v cred=%+v", ok, dc)
	}

	// [Auditor 3 P1-2a] 401 fast path must NOT resurrect diskCred.ProxyURL after SyncCachedProxy("").
	diskWithOldProxy := a2Cred
	diskWithOldProxy.ProxyURL = "http://old.invalid:8080"
	diskProxyBytes, _ := diskWithOldProxy.MarshalStorage()
	bridge.mu.Lock()
	bridge.files["idx-alice"] = diskProxyBytes
	bridge.mu.Unlock()

	cachedCleared := a2Cred
	cachedCleared.ProxyURL = ""
	cachedCleared.LastRefresh = now
	cachedCleared.ExpiresAt = now.Add(time.Hour)
	mgr.setCachedCred("alice.json", cachedCleared)
	mgr.SyncCachedProxy("alice.json", "")

	stale401 := a2Cred
	stale401.AccessToken = "acc-old"
	stale401.IDToken = "id-old"
	stale401.LastRefresh = t2.Add(-time.Minute)
	stale401.ProxyURL = "http://old.invalid:8080"
	got401, err401 := mgr.RefreshCredentialAfter401(context.Background(), "alice.json", stale401, "")
	if err401 != nil || got401.ProxyURL != "" {
		t.Fatalf("P1-2a: 401 fast path resurrected disk proxy_url: err=%v proxy=%q", err401, got401.ProxyURL)
	}

	// [Auditor 3 P1-2b] Non-401 RefreshCredential (fast & slow paths) must NOT resurrect deleted metadata.
	diskCleared := a2Cred
	diskCleared.ProxyURL = ""
	diskCleared.ChatAgentID = ""
	diskCleared.OutpostID = ""
	diskClearedBytes, _ := diskCleared.MarshalStorage()
	bridge.mu.Lock()
	bridge.files["idx-alice"] = diskClearedBytes
	bridge.mu.Unlock()

	mgr.setCachedCred("alice.json", cachedCleared)
	staleNon401 := stale401
	staleNon401.ChatAgentID = "manual-old"
	staleNon401.OutpostID = "op-old"
	gotFast, errFast := mgr.RefreshCredential(context.Background(), "alice.json", staleNon401, "", true)
	if errFast != nil || gotFast.ProxyURL != "" || gotFast.ChatAgentID != "" || gotFast.OutpostID != "" {
		t.Fatalf("P1-2b fast path resurrected deleted fields: err=%v cred=%+v", errFast, gotFast)
	}
	gotSlow, errSlow := mgr.RefreshCredential(context.Background(), "alice.json", staleNon401, "", false)
	if errSlow != nil || gotSlow.ProxyURL != "" || gotSlow.ChatAgentID != "" || gotSlow.OutpostID != "" {
		t.Fatalf("P1-2b slow path resurrected deleted fields: err=%v cred=%+v", errSlow, gotSlow)
	}
}
