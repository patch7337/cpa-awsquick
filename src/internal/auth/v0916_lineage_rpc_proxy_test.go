package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func TestV0916LineageRPCFailClosedAndScopedProxySync(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	credA := Credential{
		Type: ProviderID, Provider: "social", ClientID: "cid", AWSAccountID: "111111111111",
		AccessToken: "acc-a", RefreshToken: "rt-a", ProxyURL: "socks5://old.invalid:1080",
		CreatedAt: now.Add(-time.Hour), LastRefresh: now.Add(-10 * time.Minute),
		ExpiresAt: now.Add(2 * time.Hour),
	}
	credB := Credential{
		Type: ProviderID, Provider: "social", ClientID: "cid", AWSAccountID: "222222222222",
		AccessToken: "acc-b", RefreshToken: "rt-b", ProxyURL: "socks5://new.invalid:1080",
		CreatedAt: now, LastRefresh: now,
		ExpiresAt: now.Add(2 * time.Hour),
	}
	diskB, _ := credB.MarshalStorage()

	bridge := &v0915FlakyBridge{
		v0911MutableBridge: v0911MutableBridge{
			entries: []abi.HostAuthFileEntry{{ID: "work.json", Name: "work.json", Path: "/auths/work.json", AuthIndex: "idx-work"}},
			files:   map[string][]byte{"idx-work": diskB},
		},
	}
	mgr := NewManager(config.NewStore(config.Default()), nil)
	defer mgr.Shutdown()
	mgr.SetHostBridge(bridge)
	var replacedCount int
	mgr.SetAccountReplacedHook(func(_ string) {
		replacedCount++
	})
	mgr.setCachedCred("work.json", credB)
	epB := mgr.AccountEpoch("work.json")

	// [Auditor 3 P1-1] Stale Account A snapshot calling PreferNewerCached MUST NOT evict live Account B
	// when disk holds B or when host AuthList returns a transient RPC error.
	if got, newer := mgr.PreferNewerCached("work.json", credA, now); newer || got.AWSAccountID != "111111111111" {
		t.Fatalf("P1-1: unexpected PreferNewerCached result: newer=%v got=%+v", newer, got)
	}
	if mgr.AccountEpoch("work.json") != epB || replacedCount != 0 {
		t.Fatalf("P1-1: stale PreferNewerCached evicted Account B (ep=%d want=%d replaced=%d)",
			mgr.AccountEpoch("work.json"), epB, replacedCount)
	}
	if cur, ok := mgr.getCachedCred("work.json"); !ok || cur.AWSAccountID != "222222222222" {
		t.Fatalf("P1-1: Account B evicted from cache: ok=%v cur=%+v", ok, cur)
	}

	bridge.listErr = errors.New("transient host bridge timeout")
	if _, newer := mgr.PreferNewerCached("work.json", credA, now); newer {
		t.Fatal("P1-1: expected newer=false on transient RPC error")
	}
	if mgr.AccountEpoch("work.json") != epB || replacedCount != 0 {
		t.Fatalf("P1-1: PreferNewerCached evicted Account B during transient RPC error (ep=%d replaced=%d)",
			mgr.AccountEpoch("work.json"), replacedCount)
	}

	// [Auditor 3 P2-1] SyncCachedProxyForCredential with Account A baseline MUST NOT pollute Account B's ProxyURL.
	mgr.SyncCachedProxyForCredential("work.json", &credA, "socks5://old.invalid:1080")
	if cur, ok := mgr.getCachedCred("work.json"); !ok || cur.ProxyURL != "socks5://new.invalid:1080" {
		t.Fatalf("P2-1: stale Account A baseline polluted Account B ProxyURL: ok=%v proxy=%q", ok, cur.ProxyURL)
	}
	// Same-lineage baseline still updates Account B's proxy.
	mgr.SyncCachedProxyForCredential("work.json", &credB, "socks5://updated.invalid:1080")
	if cur, ok := mgr.getCachedCred("work.json"); !ok || cur.ProxyURL != "socks5://updated.invalid:1080" {
		t.Fatalf("P2-1: same-lineage SyncCachedProxyForCredential failed to update ProxyURL: ok=%v proxy=%q", ok, cur.ProxyURL)
	}

	// [Auditor 3 P1-2] RefreshAuth fails closed with 503 on pre-/token host RPC error.
	diskA, _ := credA.MarshalStorage()
	if _, err := mgr.RefreshAuth(context.Background(), abi.AuthRefreshRequest{AuthID: "work.json", StorageJSON: diskA}); err == nil {
		t.Fatal("P1-2: expected RefreshAuth 503 on pre-/token RPC error")
	} else if pe, ok := err.(*abi.Error); !ok || pe.HTTPStatus != http.StatusServiceUnavailable {
		t.Fatalf("P1-2: expected 503 on pre-/token RPC error, got %v", err)
	}
	if mgr.AccountEpoch("work.json") != epB || replacedCount != 0 {
		t.Fatal("P1-2: RefreshAuth pre-/token RPC error evicted Account B")
	}

	// [Auditor 3 P2-2] RefreshIdleWebsocketToken & skipIfNewerInCache fast path fail closed with 503 on RPC error.
	if _, err := mgr.RefreshIdleWebsocketToken(context.Background(), "work.json", epB); err == nil {
		t.Fatal("P2-2: expected RefreshIdleWebsocketToken 503 on RPC error")
	} else if pe, ok := err.(*abi.Error); !ok || pe.HTTPStatus != http.StatusServiceUnavailable {
		t.Fatalf("P2-2: expected 503 from RefreshIdleWebsocketToken, got %v", err)
	}
	staleSameB := credB
	staleSameB.AccessToken = "acc-b-old"
	staleSameB.LastRefresh = now.Add(-5 * time.Minute)
	if _, err := mgr.RefreshCredential(context.Background(), "work.json", staleSameB, "", true); err == nil {
		t.Fatal("P2-2: expected skipIfNewerInCache fast path 503 on RPC error")
	} else if pe, ok := err.(*abi.Error); !ok || pe.HTTPStatus != http.StatusServiceUnavailable {
		t.Fatalf("P2-2: expected 503 from skipIfNewerInCache fast path, got %v", err)
	}

	// [Auditor 3 P1-2] RefreshAuth post-/token RPC error returns 503 instead of issuing AuthUpdate.
	bridge.listErr = nil
	cfg2 := config.Default()
	cfg2.AllowInsecureLocalTLS = true
	credB2 := credB
	credB2.ExpiresAt = now.Add(time.Minute)
	diskB2, _ := credB2.MarshalStorage()
	bridge2 := &v0915FlakyBridge{
		v0911MutableBridge: v0911MutableBridge{
			entries: []abi.HostAuthFileEntry{{ID: "work2.json", Name: "work2.json", Path: "/auths/work2.json", AuthIndex: "idx-work2"}},
			files:   map[string][]byte{"idx-work2": diskB2},
		},
	}
	mgr2 := NewManager(config.NewStore(cfg2), nil)
	defer mgr2.Shutdown()
	mgr2.SetHostBridge(bridge2)
	tokSrv2 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bridge2.listErr = errors.New("post-token host bridge timeout")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"acc-b-rot","refresh_token":"rt-b-rot","expires_in":3600}`))
	}))
	defer tokSrv2.Close()
	cfg2.OAuthOIDCBaseURL = tokSrv2.URL
	credB2.OIDCEndpoint = tokSrv2.URL
	diskB2, _ = credB2.MarshalStorage()
	bridge2.files["idx-work2"] = diskB2
	mgr2.cfgStore.Set(cfg2)
	if _, err := mgr2.RefreshAuth(context.Background(), abi.AuthRefreshRequest{AuthID: "work2.json", StorageJSON: diskB2}); err == nil {
		t.Fatal("P1-2: expected RefreshAuth 503 on post-/token RPC error")
	} else if pe, ok := err.(*abi.Error); !ok || pe.HTTPStatus != http.StatusServiceUnavailable {
		t.Fatalf("P1-2: expected 503 on post-/token RPC error, got %v", err)
	}
}
