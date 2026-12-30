package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func TestV0925PersistCallerProxyAndNoPreDiskUnnamedPinClear(t *testing.T) {
	// [Auditor 3 P2-1] EnsureChatAgent must preserve caller Attributes["proxy_url"] on *cred and tokenCache
	// without writing that attribute proxy onto disk JSON.
	const discoveredARN = "arn:aws:quicksight:us-east-1:111111111111:agent/discovered-v0925"
	agSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"eventResponse":{"searchAgentsResponse":{"agents":[{"agentId":"` + discoveredARN + `","name":"API Coding Bridge","agentStatus":"ACTIVE","agentLifecycle":"PUBLISHED"}]},"describeAgentResponse":{"agentId":"` + discoveredARN + `","name":"API Coding Bridge","agentStatus":"ACTIVE","agentLifecycle":"PUBLISHED","instructions":"plain markdown"}}}`))
	}))
	defer agSrv.Close()

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.ChatAgentName = "API Coding Bridge"
	cfg.AutoProvisionAgent = false

	diskCred := Credential{
		Type: ProviderID, Provider: "social", TenantURL: agSrv.URL,
		ClientID: "cid", AWSAccountID: "111111111111", AccessToken: "tok", ProxyURL: "",
	}
	rawDisk, _ := diskCred.MarshalStorage()
	br := &v0924DynamicBridge{
		entry: abi.HostAuthFileEntry{ID: "proxy.json", Name: "proxy.json", Path: "/auths/proxy.json", AuthIndex: "idx-px"},
		raw:   rawDisk,
	}
	mgr := NewManager(config.NewStore(cfg), nil)
	defer mgr.Shutdown()
	mgr.SetHostBridge(br)

	callerCred := diskCred
	callerCred.ProxyURL = "direct"
	res := mgr.EnsureChatAgent(context.Background(), "proxy.json", &callerCred, cfg, "direct")
	if res.AgentID != discoveredARN {
		t.Fatalf("P2-1 expected discovered agent %q, got %+v", discoveredARN, res)
	}
	if callerCred.ProxyURL != "direct" {
		t.Fatalf("P2-1 EnsureChatAgent clobbered caller ProxyURL: got %q", callerCred.ProxyURL)
	}
	if cached, okC := mgr.getCachedCred("proxy.json"); !okC || cached.ProxyURL != "direct" {
		t.Fatalf("P2-1 tokenCache ProxyURL clobbered: ok=%v proxy=%q", okC, cached.ProxyURL)
	}
	br.mu.Lock()
	saved := string(br.raw)
	br.mu.Unlock()
	if strings.Contains(saved, `"proxy_url":"direct"`) {
		t.Fatalf("P2-1 caller attribute proxy leaked onto disk JSON: %s", saved)
	}

	// [Auditor 3 P2-3] RefreshAuth !hasPreDisk clears unnamed manual ChatAgentID when disk file omits chat_agent_id/chat_agent_name.
	tokSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"acc-rot","refresh_token":"rt-rot","expires_in":3600}`))
	}))
	defer tokSrv.Close()
	cfgR := config.Default()
	cfgR.AllowInsecureLocalTLS = true
	cfgR.OAuthOIDCBaseURL = tokSrv.URL
	callerPin := Credential{
		Type: ProviderID, Provider: "social", OIDCEndpoint: tokSrv.URL,
		ClientID: "cid", AWSAccountID: "111111111111", AccessToken: "tok", RefreshToken: "rt-1",
		ChatAgentID: "arn:aws:quicksight:us-east-1:111111111111:agent/manual", ChatAgentName: "",
	}
	diskNoAgent := callerPin
	diskNoAgent.ChatAgentID = ""
	diskNoAgent.ChatAgentName = ""
	rawCallerPin, _ := callerPin.MarshalStorage()
	rawDiskNoAgent, _ := diskNoAgent.MarshalStorage()
	flip := &v0924FlipBridge{
		entry:      abi.HostAuthFileEntry{ID: "clearpin.json", Name: "clearpin.json", Path: "/auths/clearpin.json", AuthIndex: "idx-cp"},
		afterFirst: rawDiskNoAgent,
	}
	mgrR := NewManager(config.NewStore(cfgR), nil)
	defer mgrR.Shutdown()
	mgrR.SetHostBridge(flip)
	resp, err := mgrR.RefreshAuth(context.Background(), abi.AuthRefreshRequest{AuthID: "clearpin.json", StorageJSON: rawCallerPin})
	if err != nil {
		t.Fatalf("P2-3 RefreshAuth err: %v", err)
	}
	if strings.Contains(string(resp.Auth.StorageJSON), `"chat_agent_id"`) {
		t.Fatalf("P2-3 expected unnamed manual chat_agent_id cleared in !hasPreDisk branch, got %s", resp.Auth.StorageJSON)
	}
}
