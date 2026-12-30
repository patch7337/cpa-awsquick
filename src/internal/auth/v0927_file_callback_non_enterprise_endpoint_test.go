package auth

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func TestV0927FileCallbackRejectsNonEnterpriseInjectedEndpoints(t *testing.T) {
	// [Auditor 3 P2-6] Even an AWS-matching domain injected in a callback file for social /
	// social_gateway MUST be rejected instead of flipping useForm=true.
	for _, prov := range []string{config.OAuthProviderSocial, config.OAuthProviderSocialGateway} {
		for _, tc := range []struct {
			field string
			url   string
		}{
			{"token_endpoint", "https://ec2-54-1-2-3.compute-1.amazonaws.com/token"},
			{"auth_endpoint", "https://ec2-54-1-2-3.compute-1.amazonaws.com/authorize"},
		} {
			tmpDir := t.TempDir()
			cfg := config.Default()
			cfg.AllowInsecureLocalTLS = false
			mgr := NewManager(config.NewStore(cfg), nil)
			defer mgr.Shutdown()

			state := "st-v0927-" + prov + "-" + tc.field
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
				"code":   "code-123",
				tc.field: tc.url,
			})
			if err := os.WriteFile(cbFile, payload, 0600); err != nil {
				t.Fatalf("write callback file: %v", err)
			}
			resp, handled := mgr.tryProcessCPAFileCallback(context.Background(), sess, tmpDir)
			if !handled || resp.Status != abi.AuthLoginStatusError || !strings.Contains(resp.Message, "non-enterprise") {
				t.Fatalf("P2-6 provider=%s field=%s expected non-enterprise rejection, got handled=%v resp=%+v", prov, tc.field, handled, resp)
			}
		}
	}
}
