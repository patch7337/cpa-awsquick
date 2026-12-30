package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func TestV0926RefreshOutpostClearAndFileCallbackDomains(t *testing.T) {
	// [Auditor 3 P2-5] RefreshAuth !hasPreDisk && hasDisk must clear stale OutpostID when
	// diskCred.OutpostID == "" and cfg.OutpostRegistrationURL == "".
	tokSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"acc-rot-26","refresh_token":"rt-rot-26","expires_in":3600}`))
	}))
	defer tokSrv.Close()

	cfgR := config.Default()
	cfgR.AllowInsecureLocalTLS = true
	cfgR.OAuthOIDCBaseURL = tokSrv.URL
	cfgR.OutpostRegistrationURL = ""

	callerCred := Credential{
		Type: ProviderID, Provider: "social", OIDCEndpoint: tokSrv.URL,
		ClientID: "cid", AWSAccountID: "111111111111", AccessToken: "tok", RefreshToken: "rt-1",
		OutpostID: "op-stale",
	}
	diskNoOutpost := callerCred
	diskNoOutpost.OutpostID = ""
	rawCaller, _ := callerCred.MarshalStorage()
	rawDiskNoOutpost, _ := diskNoOutpost.MarshalStorage()
	flip := &v0924FlipBridge{
		entry:      abi.HostAuthFileEntry{ID: "clearop.json", Name: "clearop.json", Path: "/auths/clearop.json", AuthIndex: "idx-op"},
		afterFirst: rawDiskNoOutpost,
	}
	mgrR := NewManager(config.NewStore(cfgR), nil)
	defer mgrR.Shutdown()
	mgrR.SetHostBridge(flip)
	resp, err := mgrR.RefreshAuth(context.Background(), abi.AuthRefreshRequest{AuthID: "clearop.json", StorageJSON: rawCaller})
	if err != nil {
		t.Fatalf("P2-5 RefreshAuth err: %v", err)
	}
	if strings.Contains(string(resp.Auth.StorageJSON), `"outpost_id"`) {
		t.Fatalf("P2-5 expected stale outpost_id cleared in !hasPreDisk branch, got %s", resp.Auth.StorageJSON)
	}

	// [Auditor 3 P2-6] tryProcessCPAFileCallback must enforce awsAllowedDomains on token_endpoint
	// and auth_endpoint for social / social_gateway login sessions.
	for _, prov := range []string{config.OAuthProviderSocial, config.OAuthProviderSocialGateway} {
		tmpDir := t.TempDir()
		cfg := config.Default()
		cfg.AllowInsecureLocalTLS = false
		mgr := NewManager(config.NewStore(cfg), nil)
		defer mgr.Shutdown()

		state := "st-v0926-" + prov
		sess := &loginSession{
			state:         state,
			status:        abi.AuthLoginStatusPending,
			oauthProvider: prov,
			region:        "us-east-1",
			idcRegion:     "us-east-1",
			pkceVer:       "verifier-placeholder",
			cfg:           cfg,
			expiresAt:     time.Now().Add(5 * time.Minute),
		}
		cbFile := filepath.Join(tmpDir, ".oauth-"+ProviderID+"-"+state+".oauth")
		payload, _ := json.Marshal(map[string]any{
			"code":           "code-123",
			"token_endpoint": "https://attacker.example/token",
		})
		if err := os.WriteFile(cbFile, payload, 0600); err != nil {
			t.Fatalf("write callback file: %v", err)
		}
		pollResp, handled := mgr.tryProcessCPAFileCallback(context.Background(), sess, tmpDir)
		if !handled || pollResp.Status != abi.AuthLoginStatusError || !strings.Contains(pollResp.Message, "token_endpoint") {
			t.Fatalf("P2-6 provider=%s expected invalid token_endpoint rejection, got handled=%v resp=%+v", prov, handled, pollResp)
		}
		// A rejected callback file is single-use: it must have been consumed from disk so a poll
		// loop cannot replay the same rejected payload forever.
		if _, statErr := os.Stat(cbFile); !os.IsNotExist(statErr) {
			t.Fatalf("P2-6 provider=%s rejected callback file must be removed from disk, stat err=%v", prov, statErr)
		}

		// Also verify auth_endpoint rejected on non-AWS domain.
		state2 := "st-v0926-auth-" + prov
		sess2 := &loginSession{
			state:         state2,
			status:        abi.AuthLoginStatusPending,
			oauthProvider: prov,
			region:        "us-east-1",
			idcRegion:     "us-east-1",
			pkceVer:       "verifier-placeholder",
			cfg:           cfg,
			expiresAt:     time.Now().Add(5 * time.Minute),
		}
		cbFile2 := filepath.Join(tmpDir, ".oauth-"+ProviderID+"-"+state2+".oauth")
		payload2, _ := json.Marshal(map[string]any{
			"code":          "code-123",
			"auth_endpoint": "https://attacker.example/authorize",
		})
		if err := os.WriteFile(cbFile2, payload2, 0600); err != nil {
			t.Fatalf("write callback file 2: %v", err)
		}
		pollResp2, handled2 := mgr.tryProcessCPAFileCallback(context.Background(), sess2, tmpDir)
		if !handled2 || pollResp2.Status != abi.AuthLoginStatusError || !strings.Contains(pollResp2.Message, "auth_endpoint") {
			t.Fatalf("P2-6 provider=%s expected invalid auth_endpoint rejection, got handled=%v resp=%+v", prov, handled2, pollResp2)
		}
		if _, statErr := os.Stat(cbFile2); !os.IsNotExist(statErr) {
			t.Fatalf("P2-6 provider=%s rejected auth_endpoint callback file must be removed from disk, stat err=%v", prov, statErr)
		}
		sess.mu.Lock()
		sessStatus := sess.status
		sess.mu.Unlock()
		if sessStatus != abi.AuthLoginStatusError {
			t.Fatalf("P2-6 provider=%s rejected callback must latch session status to error, got %q", prov, sessStatus)
		}
	}
}
