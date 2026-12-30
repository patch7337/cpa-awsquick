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

type v097SubdirBridge struct {
	mu      sync.Mutex
	entries []abi.HostAuthFileEntry
	files   map[string][]byte
	saves   atomic.Int32
}

func (b *v097SubdirBridge) Log(string, string, map[string]any)          {}
func (b *v097SubdirBridge) StreamEmit(string, []byte, *abi.Error) error { return nil }
func (b *v097SubdirBridge) StreamClose(string, *abi.Error) error        { return nil }
func (b *v097SubdirBridge) ContextDone(string) (abi.HostContextDoneResponse, error) {
	return abi.HostContextDoneResponse{}, nil
}
func (b *v097SubdirBridge) ContextWait(string, int64) (abi.HostContextWaitResponse, error) {
	return abi.HostContextWaitResponse{}, nil
}
func (b *v097SubdirBridge) AuthList() ([]abi.HostAuthFileEntry, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]abi.HostAuthFileEntry(nil), b.entries...), nil
}
func (b *v097SubdirBridge) AuthGet(authIndex string) (abi.HostAuthGetResponse, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, e := range b.entries {
		if e.AuthIndex == authIndex {
			return abi.HostAuthGetResponse{Name: e.Name, Path: e.Path, JSON: append([]byte(nil), b.files[authIndex]...)}, nil
		}
	}
	return abi.HostAuthGetResponse{}, nil
}
func (b *v097SubdirBridge) AuthSave(name string, raw []byte) error {
	b.saves.Add(1)
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, e := range b.entries {
		if e.Name == name && !strings.ContainsAny(e.ID, "/\\") {
			b.files[e.AuthIndex] = append([]byte(nil), raw...)
		}
	}
	return nil
}

func TestV097SubdirNameIsolationAndDeletedManualChatAgentPin(t *testing.T) {
	tokSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"accessToken":  "fresh-tok",
			"refreshToken": "fresh-ref",
			"expiresIn":    3600,
		})
	}))
	defer tokSrv.Close()

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.OAuthOIDCBaseURL = tokSrv.URL

	// [Item 13] Subdirectory ID="sub/work.json", Name="work.json" must NEVER hijack root "work.json".
	rootJSON := []byte(`{"provider":"social","oidc_base_url":"` + tokSrv.URL + `","access_token":"old-root","refresh_token":"ref-root","client_id":"cid-root","client_secret":"csec-root","email":"root@example.com"}`)
	subJSON := []byte(`{"provider":"social","oidc_base_url":"` + tokSrv.URL + `","access_token":"old-sub","refresh_token":"ref-sub","client_id":"cid-sub","client_secret":"csec-sub","email":"sub@example.com"}`)
	bridge := &v097SubdirBridge{
		entries: []abi.HostAuthFileEntry{
			{ID: "sub/work.json", Name: "work.json", Path: "/auths/sub/work.json", AuthIndex: "idx-sub"},
			{ID: "work.json", Name: "work.json", Path: "/auths/work.json", AuthIndex: "idx-root"},
		},
		files: map[string][]byte{
			"idx-sub":  subJSON,
			"idx-root": rootJSON,
		},
	}
	mgr := NewManager(config.NewStore(cfg), nil)
	defer mgr.Shutdown()
	mgr.SetHostBridge(bridge)

	_, gotDisk, ok := mgr.readDiskCred("work.json", cfg)
	if !ok || gotDisk.Email != "root@example.com" {
		t.Fatalf("expected root work.json matched, got ok=%v email=%q", ok, gotDisk.Email)
	}
	_, gotSub, okSub := mgr.readDiskCred("sub/work.json", cfg)
	if !okSub || gotSub.Email != "sub@example.com" {
		t.Fatalf("expected sub/work.json matched by exact ID, got ok=%v email=%q", okSub, gotSub.Email)
	}
	// Stem lookup "work" must also skip nested sub/work.json and match root work.json.
	_, gotStem, okStem := mgr.readDiskCred("work", cfg)
	if !okStem || gotStem.Email != "root@example.com" {
		t.Fatalf("expected stem work matched to root work.json, got ok=%v email=%q", okStem, gotStem.Email)
	}

	// [Item 14] Deleted manually pinned chat_agent_id (empty chat_agent_name) must NOT be resurrected
	// from tokenCache during RefreshAuth or refreshTokenOnly, and PatchAuthData must delete stale attrs/meta.
	diskWithoutPin := []byte(`{"provider":"social","oidc_base_url":"` + tokSrv.URL + `","access_token":"old-pin","refresh_token":"ref-pin","client_id":"cid-pin","client_secret":"csec-pin","email":"pin@example.com","expires_at":"` + time.Now().UTC().Add(30*time.Second).Format(time.RFC3339Nano) + `"}`)
	pinBridge := &v097SubdirBridge{
		entries: []abi.HostAuthFileEntry{
			{ID: "pin.json", Name: "pin.json", Path: "/auths/pin.json", AuthIndex: "idx-pin"},
		},
		files: map[string][]byte{"idx-pin": diskWithoutPin},
	}
	mgrPin := NewManager(config.NewStore(cfg), nil)
	defer mgrPin.Shutdown()
	mgrPin.SetHostBridge(pinBridge)

	cachedWithManualPin, _, _ := ParseRawCredential(diskWithoutPin, "pin.json", cfg)
	cachedWithManualPin.ChatAgentID = "arn:aws:quick:us-east-1:000000000000:agent/manual-pin"
	cachedWithManualPin.ChatAgentName = ""
	cachedWithManualPin.LastRefresh = time.Now().UTC()
	cachedWithManualPin.ExpiresAt = time.Now().UTC().Add(time.Hour)
	mgrPin.setCachedCred("pin.json", cachedWithManualPin)

	resp, err := mgrPin.RefreshAuth(context.Background(), abi.AuthRefreshRequest{
		AuthID:      "pin.json",
		StorageJSON: diskWithoutPin,
		Attributes:  map[string]string{"outpost_id": "stale-op", "chat_agent_id": "arn:aws:quick:us-east-1:000000000000:agent/manual-pin", "chat_agent_name": "stale-name"},
		Metadata:    map[string]any{"outpost_id": "stale-op", "chat_agent_id": "arn:aws:quick:us-east-1:000000000000:agent/manual-pin", "chat_agent_name": "stale-name"},
	})
	if err != nil {
		t.Fatalf("RefreshAuth failed: %v", err)
	}
	if strings.Contains(string(resp.Auth.StorageJSON), "manual-pin") {
		t.Fatalf("deleted manual chat_agent_id resurrected in StorageJSON: %s", resp.Auth.StorageJSON)
	}
	for _, k := range []string{"outpost_id", "chat_agent_id", "chat_agent_name"} {
		if _, exists := resp.Auth.Attributes[k]; exists {
			t.Fatalf("expected cleared %s deleted from Attributes, got %+v", k, resp.Auth.Attributes)
		}
		if _, exists := resp.Auth.Metadata[k]; exists {
			t.Fatalf("expected cleared %s deleted from Metadata, got %+v", k, resp.Auth.Metadata)
		}
	}
}
