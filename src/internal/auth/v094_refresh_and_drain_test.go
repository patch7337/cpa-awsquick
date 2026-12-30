package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

type v094MutableAuthBridge struct {
	mu        sync.Mutex
	diskJSON  []byte
	saveCount atomic.Int32
	lastSaved []byte
}

func (b *v094MutableAuthBridge) Log(string, string, map[string]any)          {}
func (b *v094MutableAuthBridge) StreamEmit(string, []byte, *abi.Error) error { return nil }
func (b *v094MutableAuthBridge) StreamClose(string, *abi.Error) error        { return nil }
func (b *v094MutableAuthBridge) ContextDone(string) (abi.HostContextDoneResponse, error) {
	return abi.HostContextDoneResponse{}, nil
}
func (b *v094MutableAuthBridge) ContextWait(string, int64) (abi.HostContextWaitResponse, error) {
	return abi.HostContextWaitResponse{}, nil
}
func (b *v094MutableAuthBridge) AuthList() ([]abi.HostAuthFileEntry, error) {
	return []abi.HostAuthFileEntry{{ID: "acct-swap", Name: "acct-swap.json", AuthIndex: "idx-swap"}}, nil
}
func (b *v094MutableAuthBridge) AuthGet(authIndex string) (abi.HostAuthGetResponse, error) {
	if authIndex == "idx-swap" {
		b.mu.Lock()
		cp := append([]byte(nil), b.diskJSON...)
		b.mu.Unlock()
		return abi.HostAuthGetResponse{JSON: cp}, nil
	}
	return abi.HostAuthGetResponse{}, nil
}
func (b *v094MutableAuthBridge) AuthSave(_ string, raw []byte) error {
	b.saveCount.Add(1)
	b.mu.Lock()
	b.lastSaved = append([]byte(nil), raw...)
	b.diskJSON = append([]byte(nil), raw...)
	b.mu.Unlock()
	return nil
}

func TestV094BGDrainRetentionAndRefreshLineageAndProxyClear(t *testing.T) {
	// (a) Gen-1 bgWG blocked past short Quiesce timeout must still be drained by Shutdown.
	cfgBase := config.Default()
	mgrDrain := NewManager(config.NewStore(cfgBase), nil)
	mgrDrain.bgMu.Lock()
	mgrDrain.bgWG.Add(1)
	wgGen1 := mgrDrain.bgWG
	mgrDrain.bgMu.Unlock()

	shortCtx, shortCancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer shortCancel()
	if err := mgrDrain.Quiesce(shortCtx); err == nil {
		t.Fatal("expected Quiesce to time out while gen-1 bgWG is active")
	}
	var shutDone atomic.Bool
	go func() {
		mgrDrain.Shutdown()
		shutDone.Store(true)
	}()
	time.Sleep(40 * time.Millisecond)
	if shutDone.Load() {
		t.Fatal("Shutdown returned early without draining gen-1 bgWG")
	}
	wgGen1.Done()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if shutDone.Load() {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !shutDone.Load() {
		t.Fatal("Shutdown did not finish after gen-1 bgWG completed")
	}

	// (b) Pre-read lineage mismatch pivots refresh to disk account B and evicts stale account A.
	var seenRefreshToken atomic.Value
	tokSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if rt, _ := body["refreshToken"].(string); rt != "" {
			seenRefreshToken.Store(rt)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"accessToken":  "fresh-tok-b",
			"refreshToken": "fresh-ref-b",
			"expiresIn":    3600,
		})
	}))
	defer tokSrv.Close()

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.OAuthOIDCBaseURL = tokSrv.URL
	mgr := NewManager(config.NewStore(cfg), nil)
	defer mgr.Shutdown()

	expOld := time.Now().UTC().Add(1 * time.Minute).Format(time.RFC3339Nano)
	acctA := []byte(`{"provider":"social","oidc_base_url":"` + tokSrv.URL + `","access_token":"old-a","refresh_token":"ref-a","client_id":"cid-a","client_secret":"csec-a","expires_at":"` + expOld + `","proxy_url":"http://127.0.0.1:19999"}`)
	acctB := []byte(`{"provider":"social","oidc_base_url":"` + tokSrv.URL + `","access_token":"old-b","refresh_token":"ref-b","client_id":"cid-b","client_secret":"csec-b","expires_at":"` + expOld + `"}`)

	var evicted atomic.Bool
	mgr.SetAccountReplacedHook(func(authID string) {
		if authID == "acct-swap" {
			evicted.Store(true)
		}
	})
	credA, _, _ := ParseRawCredential(acctA, "acct-swap", cfg)
	mgr.setCachedCred("acct-swap", credA)

	bridge := &v094MutableAuthBridge{diskJSON: acctB}
	mgr.SetHostBridge(bridge)

	resp, err := mgr.RefreshAuth(context.Background(), abi.AuthRefreshRequest{
		AuthID:      "acct-swap",
		Attributes:  map[string]string{"proxy_url": "http://127.0.0.1:19999"},
		StorageJSON: acctA,
	})
	if err != nil {
		t.Fatalf("expected lineage pivot refresh to succeed for account B, got %v", err)
	}
	if !evicted.Load() {
		t.Fatal("expected old cached lineage A to be evicted via handleAccountLineageChange")
	}
	if gotRT, _ := seenRefreshToken.Load().(string); gotRT != "ref-b" {
		t.Fatalf("expected /token to use disk account B refresh_token ref-b, got %q", gotRT)
	}
	if strings.Contains(string(resp.Auth.StorageJSON), "cid-a") || !strings.Contains(string(resp.Auth.StorageJSON), "cid-b") {
		t.Fatalf("expected persisted credential to be account B, got %s", resp.Auth.StorageJSON)
	}
	if gotProxy := resp.Auth.Attributes["proxy_url"]; gotProxy != "" {
		t.Fatalf("expected cleared proxy_url after lineage pivot, got %q", gotProxy)
	}

	// (c) Post-/token persist-lock lineage mismatch returns HTTP 409 without overwriting disk account B.
	acctC := []byte(`{"provider":"social","oidc_base_url":"` + tokSrv.URL + `","access_token":"old-c","refresh_token":"ref-c","client_id":"cid-c","client_secret":"csec-c","expires_at":"` + expOld + `"}`)
	bridgeSwap := &v094MutableAuthBridge{diskJSON: acctB}
	tokSwapSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bridgeSwap.mu.Lock()
		bridgeSwap.diskJSON = acctC
		bridgeSwap.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"accessToken":  "fresh-tok-b-stale",
			"refreshToken": "fresh-ref-b-stale",
			"expiresIn":    3600,
		})
	}))
	defer tokSwapSrv.Close()

	cfgSwap := config.Default()
	cfgSwap.AllowInsecureLocalTLS = true
	cfgSwap.OAuthOIDCBaseURL = tokSwapSrv.URL
	mgrSwap := NewManager(config.NewStore(cfgSwap), nil)
	defer mgrSwap.Shutdown()
	mgrSwap.SetHostBridge(bridgeSwap)
	acctBSwap := []byte(`{"provider":"social","oidc_base_url":"` + tokSwapSrv.URL + `","access_token":"old-b","refresh_token":"ref-b","client_id":"cid-b","client_secret":"csec-b","expires_at":"` + expOld + `"}`)
	bridgeSwap.diskJSON = acctBSwap

	_, err = mgrSwap.RefreshAuth(context.Background(), abi.AuthRefreshRequest{
		AuthID:      "acct-swap",
		StorageJSON: acctBSwap,
	})
	if err == nil {
		t.Fatal("expected HTTP 409 conflict when disk lineage changes during /token")
	}
	abiErr, ok := err.(*abi.Error)
	if !ok || abiErr.HTTPStatus != http.StatusConflict {
		t.Fatalf("expected HTTP 409 *abi.Error, got %T %v", err, err)
	}
	if bridgeSwap.saveCount.Load() != 0 {
		t.Fatalf("expected zero AuthSave writes on lineage conflict, got %d", bridgeSwap.saveCount.Load())
	}

	// (d) Deleting proxy_url on disk clears stale req.Attributes["proxy_url"] instead of resurrecting it.
	acctNoProxy := []byte(`{"provider":"social","oidc_base_url":"` + tokSrv.URL + `","access_token":"old-b","refresh_token":"ref-b","client_id":"cid-b","client_secret":"csec-b","expires_at":"` + expOld + `"}`)
	acctWithProxy := []byte(`{"provider":"social","oidc_base_url":"` + tokSrv.URL + `","access_token":"old-b","refresh_token":"ref-b","client_id":"cid-b","client_secret":"csec-b","expires_at":"` + expOld + `","proxy_url":"http://127.0.0.1:19999"}`)
	bridgeClear := &v094MutableAuthBridge{diskJSON: acctNoProxy}
	mgr.SetHostBridge(bridgeClear)
	respClear, err := mgr.RefreshAuth(context.Background(), abi.AuthRefreshRequest{
		AuthID:      "acct-swap",
		Attributes:  map[string]string{"proxy_url": "http://127.0.0.1:19999"},
		StorageJSON: acctWithProxy,
	})
	if err != nil {
		t.Fatalf("expected RefreshAuth after deleting disk proxy_url to succeed directly, got %v", err)
	}
	if got := respClear.Auth.Attributes["proxy_url"]; got != "" {
		t.Fatalf("expected deleted disk proxy_url to stay empty (not resurrected from Attributes), got %q", got)
	}
}
