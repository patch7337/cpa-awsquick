package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

type v092AuthBridge struct {
	diskJSON []byte
}

func (b *v092AuthBridge) Log(string, string, map[string]any)          {}
func (b *v092AuthBridge) StreamEmit(string, []byte, *abi.Error) error { return nil }
func (b *v092AuthBridge) StreamClose(string, *abi.Error) error        { return nil }
func (b *v092AuthBridge) ContextDone(string) (abi.HostContextDoneResponse, error) {
	return abi.HostContextDoneResponse{}, nil
}
func (b *v092AuthBridge) ContextWait(string, int64) (abi.HostContextWaitResponse, error) {
	return abi.HostContextWaitResponse{}, nil
}
func (b *v092AuthBridge) AuthList() ([]abi.HostAuthFileEntry, error) {
	return []abi.HostAuthFileEntry{{ID: "acct-p", Name: "acct-p.json", AuthIndex: "idx-1"}}, nil
}
func (b *v092AuthBridge) AuthGet(authIndex string) (abi.HostAuthGetResponse, error) {
	if authIndex == "idx-1" {
		return abi.HostAuthGetResponse{JSON: b.diskJSON}, nil
	}
	return abi.HostAuthGetResponse{}, nil
}
func (b *v092AuthBridge) AuthSave(string, []byte) error { return nil }

func TestV092RefreshAuthPreservesDiskProxyAndBlocksUnresolvableProxySSRF(t *testing.T) {
	// [P1-4] RefreshAuth must recompute proxyState from same-lineage diskCred.ProxyURL
	// instead of wiping it with stale empty proxyState computed from req.StorageJSON.
	tokSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"accessToken":  "fresh-tok-placeholder",
			"refreshToken": "fresh-ref-placeholder",
			"expiresIn":    3600,
		})
	}))
	defer tokSrv.Close()

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.OAuthOIDCBaseURL = tokSrv.URL
	store := config.NewStore(cfg)
	mgr := NewManager(store, nil)
	defer mgr.Shutdown()

	expOld := time.Now().UTC().Add(1 * time.Minute).Format(time.RFC3339Nano)
	mgr.SetHostBridge(&v092AuthBridge{
		diskJSON: []byte(`{"provider":"social","oidc_base_url":"` + tokSrv.URL + `","access_token":"old","refresh_token":"ref","client_id":"cid","client_secret":"csec","expires_at":"` + expOld + `","proxy_url":"http://127.0.0.1:7890"}`),
	})
	resp, err := mgr.RefreshAuth(context.Background(), abi.AuthRefreshRequest{
		AuthID:      "acct-p",
		StorageJSON: []byte(`{"provider":"social","oidc_base_url":"` + tokSrv.URL + `","access_token":"old","refresh_token":"ref","client_id":"cid","client_secret":"csec","expires_at":"` + expOld + `"}`),
	})
	if err != nil {
		t.Fatalf("RefreshAuth err: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(resp.Auth.StorageJSON, &out); err != nil {
		t.Fatalf("unmarshal StorageJSON: %v", err)
	}
	if out["proxy_url"] != "http://127.0.0.1:7890" {
		t.Fatalf("expected disk proxy_url preserved after RefreshAuth, got %v", out["proxy_url"])
	}

	// [P1-6] validateOAuthCallbackURLWithProxy rejects unresolvable non-allowlisted host (RFC 6761 .invalid)
	// and DNS-rebinding/IMDS hosts even with proxyURL set.
	errSSRF := validateOAuthCallbackURLWithProxy(
		"https://nonexistent.invalid/token",
		false,
		nil,
		"",
		"http://127.0.0.1:7890",
	)
	if errSSRF == nil || !strings.Contains(errSSRF.Error(), "could not be resolved safely") {
		t.Fatalf("expected unresolvable non-allowlisted host rejected in proxy mode, got %v", errSSRF)
	}
	errNip := validateOAuthCallbackURLWithProxy(
		"https://169.254.169.254.nip.io/token",
		false,
		nil,
		"",
		"http://127.0.0.1:7890",
	)
	if errNip == nil {
		t.Fatal("expected DNS-rebinding host 169.254.169.254.nip.io rejected even with proxyURL set")
	}
}
