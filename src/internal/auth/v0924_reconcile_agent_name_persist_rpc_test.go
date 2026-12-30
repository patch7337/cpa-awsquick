package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

type v0924ErrGetBridge struct {
	entry abi.HostAuthFileEntry
}

func (b *v0924ErrGetBridge) AuthList() ([]abi.HostAuthFileEntry, error) {
	return []abi.HostAuthFileEntry{b.entry}, nil
}
func (b *v0924ErrGetBridge) AuthGet(string) (abi.HostAuthGetResponse, error) {
	return abi.HostAuthGetResponse{}, errors.New("rpc timeout")
}
func (b *v0924ErrGetBridge) AuthSave(string, []byte) error               { return nil }
func (b *v0924ErrGetBridge) StreamEmit(string, []byte, *abi.Error) error { return nil }
func (b *v0924ErrGetBridge) StreamClose(string, *abi.Error) error        { return nil }
func (b *v0924ErrGetBridge) ContextDone(string) (abi.HostContextDoneResponse, error) {
	return abi.HostContextDoneResponse{}, nil
}
func (b *v0924ErrGetBridge) ContextWait(string, int64) (abi.HostContextWaitResponse, error) {
	return abi.HostContextWaitResponse{}, abi.NewError(abi.ErrorCodeNotImplemented, "unsupported", 501)
}
func (b *v0924ErrGetBridge) Log(string, string, map[string]any) {}

type v0924DynamicBridge struct {
	mu        sync.Mutex
	entry     abi.HostAuthFileEntry
	raw       []byte
	saveCount int
}

func (b *v0924DynamicBridge) AuthList() ([]abi.HostAuthFileEntry, error) {
	return []abi.HostAuthFileEntry{b.entry}, nil
}
func (b *v0924DynamicBridge) AuthGet(string) (abi.HostAuthGetResponse, error) {
	b.mu.Lock()
	cp := append([]byte(nil), b.raw...)
	b.mu.Unlock()
	return abi.HostAuthGetResponse{Name: b.entry.Name, Path: b.entry.Path, JSON: cp}, nil
}
func (b *v0924DynamicBridge) AuthSave(_ string, data []byte) error {
	b.mu.Lock()
	b.saveCount++
	b.raw = append([]byte(nil), data...)
	b.mu.Unlock()
	return nil
}
func (b *v0924DynamicBridge) StreamEmit(string, []byte, *abi.Error) error { return nil }
func (b *v0924DynamicBridge) StreamClose(string, *abi.Error) error        { return nil }
func (b *v0924DynamicBridge) ContextDone(string) (abi.HostContextDoneResponse, error) {
	return abi.HostContextDoneResponse{}, nil
}
func (b *v0924DynamicBridge) ContextWait(string, int64) (abi.HostContextWaitResponse, error) {
	return abi.HostContextWaitResponse{}, abi.NewError(abi.ErrorCodeNotImplemented, "unsupported", 501)
}
func (b *v0924DynamicBridge) Log(string, string, map[string]any) {}

func TestV0924ReconcileAgentNameAndPersistRPCAndConcurrentEdit(t *testing.T) {
	// [Auditor 3 P1-2] ReconcileChatAgentFromAuthoritative copies non-empty ChatAgentName when dst.ChatAgentName == "".
	dst1 := Credential{ChatAgentID: "arn:aws:quick:us-east-1:111111111111:agent/manual", ChatAgentName: ""}
	authCred := Credential{ChatAgentID: "", ChatAgentName: "NewAgent"}
	if !ReconcileChatAgentFromAuthoritative(&dst1, authCred) || dst1.ChatAgentID != "" || dst1.ChatAgentName != "NewAgent" {
		t.Fatalf("P1-2 expected dst1 cleared+renamed to NewAgent, got id=%q name=%q", dst1.ChatAgentID, dst1.ChatAgentName)
	}
	dst2 := Credential{ChatAgentID: "", ChatAgentName: ""}
	if !ReconcileChatAgentFromAuthoritative(&dst2, authCred) || dst2.ChatAgentName != "NewAgent" {
		t.Fatalf("P1-2 expected dst2 populated with NewAgent, got id=%q name=%q", dst2.ChatAgentID, dst2.ChatAgentName)
	}
	origJSON := json.RawMessage(`{"type":"awsquick","provider":"social","client_id":"cid","access_token":"tok","chat_agent_id":"arn:aws:quick:us-east-1:111111111111:agent/manual"}`)
	patched, err := PatchAuthData("a.json", origJSON, nil, nil, dst1, false)
	if err != nil || !strings.Contains(string(patched.StorageJSON), `"chat_agent_name":"NewAgent"`) || strings.Contains(string(patched.StorageJSON), `"chat_agent_id"`) {
		t.Fatalf("P1-2 expected PatchAuthData to write chat_agent_name=NewAgent and drop chat_agent_id, got err=%v json=%s", err, patched.StorageJSON)
	}

	// [Auditor 3 P2-4] Transient AuthGet RPC error must fail closed (okPersist=false).
	cfg := config.Default()
	mgrErr := NewManager(config.NewStore(cfg), nil)
	defer mgrErr.Shutdown()
	mgrErr.SetHostBridge(&v0924ErrGetBridge{
		entry: abi.HostAuthFileEntry{ID: "err.json", Name: "err.json", Path: "/auths/err.json", AuthIndex: "idx-err"},
	})
	sample := Credential{Type: ProviderID, Provider: "social", ClientID: "cid", AWSAccountID: "111111111111", AccessToken: "tok"}
	if _, ok := mgrErr.persistCredentialToHostChecked("err.json", 0, &sample, sample, false, false); ok {
		t.Fatal("P2-4 expected persistCredentialToHostChecked to fail closed on AuthGet RPC error")
	}

	// [Auditor 3 P2-1] callerIsStaleSnapshot cache-hit reconciles diskCred.ChatAgentName.
	now := time.Now().UTC().Truncate(time.Second)
	cached := sample
	cached.RefreshToken = "rt-new"
	cached.ChatAgentID = "arn:aws:quick:us-east-1:111111111111:agent/old"
	cached.ChatAgentName = ""
	cached.LastRefresh = now
	cached.ExpiresAt = now.Add(time.Hour)
	diskStale := cached
	diskStale.AccessToken = "tok-old"
	diskStale.RefreshToken = "rt-old"
	diskStale.ChatAgentID = ""
	diskStale.ChatAgentName = "NewAgent"
	diskStale.LastRefresh = now.Add(-10 * time.Minute)
	diskStale.ExpiresAt = now.Add(10 * time.Minute)
	diskStaleRaw, _ := diskStale.MarshalStorage()
	mgrSnap := NewManager(config.NewStore(cfg), nil)
	defer mgrSnap.Shutdown()
	mgrSnap.SetHostBridge(&v0924DynamicBridge{
		entry: abi.HostAuthFileEntry{ID: "snap.json", Name: "snap.json", Path: "/auths/snap.json", AuthIndex: "idx-snap"},
		raw:   diskStaleRaw,
	})
	mgrSnap.RememberCredential("snap.json", cached)
	gotSnap, fromCache, _, errSnap := mgrSnap.refreshTokenOnlyWithEpoch(context.Background(), cfg, "snap.json", diskStale, "", true, 30*time.Second, false, true, false, 0)
	if errSnap != nil || !fromCache || gotSnap.ChatAgentID != "" || gotSnap.ChatAgentName != "NewAgent" {
		t.Fatalf("P2-1 expected callerIsStaleSnapshot to reconcile NewAgent, got fromCache=%v err=%v id=%q name=%q", fromCache, errSnap, gotSnap.ChatAgentID, gotSnap.ChatAgentName)
	}

	// [Auditor 3 P2-2] RefreshAuth !hasPreDisk branch preserves diskCred.ChatAgentName.
	tokSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"acc-rot","refresh_token":"rt-rot","expires_in":3600}`))
	}))
	defer tokSrv.Close()
	cfgR := config.Default()
	cfgR.AllowInsecureLocalTLS = true
	cfgR.OAuthOIDCBaseURL = tokSrv.URL
	callerNoPre := sample
	callerNoPre.OIDCEndpoint = tokSrv.URL
	callerNoPre.RefreshToken = "rt-1"
	callerNoPre.ChatAgentID = "arn:aws:quick:us-east-1:111111111111:agent/old"
	callerNoPre.ChatAgentName = "OldAgent"
	diskNew := callerNoPre
	diskNew.ChatAgentID = ""
	diskNew.ChatAgentName = "NewAgent"
	rawCaller, _ := callerNoPre.MarshalStorage()
	rawDiskNew, _ := diskNew.MarshalStorage()
	brR := &v0924DynamicBridge{
		entry: abi.HostAuthFileEntry{ID: "nopre.json", Name: "nopre.json", Path: "/auths/nopre.json", AuthIndex: "idx-np"},
		raw:   nil, // empty at pre-disk read
	}
	// Return rawDiskNew on second call via wrapper by seeding a custom bridge that flips after 1st AuthGet.
	flipBr := &v0924FlipBridge{entry: brR.entry, afterFirst: rawDiskNew}
	mgrRef := NewManager(config.NewStore(cfgR), nil)
	defer mgrRef.Shutdown()
	mgrRef.SetHostBridge(flipBr)
	respRef, errRef := mgrRef.RefreshAuth(context.Background(), abi.AuthRefreshRequest{AuthID: "nopre.json", StorageJSON: rawCaller})
	if errRef != nil {
		t.Fatalf("P2-2 RefreshAuth failed: %v", errRef)
	}
	parsedRef, okPR, errPR := ParseRawCredential(respRef.Auth.StorageJSON, "nopre.json", cfgR)
	if errPR != nil || !okPR || parsedRef.ChatAgentID != "" || parsedRef.ChatAgentName != "NewAgent" {
		t.Fatalf("P2-2 expected !hasPreDisk RefreshAuth to adopt NewAgent, got ok=%v err=%v id=%q name=%q", okPR, errPR, parsedRef.ChatAgentID, parsedRef.ChatAgentName)
	}

	// [Auditor 3 P2-3] Concurrent disk edit pinning manual chat_agent_id during EnsureChatAgent MUST NOT be overwritten in *cred or tokenCache.
	const pinnedARN = "arn:aws:quicksight:us-east-1:111111111111:agent/pinned-by-operator"
	const discoveredARN = "arn:aws:quicksight:us-east-1:111111111111:agent/discovered-old"
	var dyn *v0924DynamicBridge
	agSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Simulate operator concurrently pinning a manual chat_agent_id on disk during discovery RPC.
		pinned := sample
		pinned.TenantURL = "https://" + r.Host
		pinned.ChatAgentID = pinnedARN
		pinned.ChatAgentName = "PinnedAgent"
		rawPinned, _ := pinned.MarshalStorage()
		dyn.mu.Lock()
		dyn.raw = rawPinned
		dyn.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"eventResponse":{"searchAgentsResponse":{"agents":[{"agentId":"` + discoveredARN + `","name":"API Coding Bridge","agentStatus":"ACTIVE","agentLifecycle":"PUBLISHED"}]},"describeAgentResponse":{"agentId":"` + discoveredARN + `","name":"API Coding Bridge","agentStatus":"ACTIVE","agentLifecycle":"PUBLISHED","instructions":"plain markdown"}}}`))
	}))
	defer agSrv.Close()
	cfgAg := config.Default()
	cfgAg.AllowInsecureLocalTLS = true
	cfgAg.ChatAgentName = "API Coding Bridge"
	cfgAg.AutoProvisionAgent = false
	credAg := sample
	credAg.TenantURL = agSrv.URL
	rawInit, _ := credAg.MarshalStorage()
	dyn = &v0924DynamicBridge{
		entry: abi.HostAuthFileEntry{ID: "pin.json", Name: "pin.json", Path: "/auths/pin.json", AuthIndex: "idx-pin"},
		raw:   rawInit,
	}
	mgrAg := NewManager(config.NewStore(cfgAg), nil)
	defer mgrAg.Shutdown()
	mgrAg.SetHostBridge(dyn)
	mgrAg.RememberCredential("pin.json", credAg)
	resAg := mgrAg.EnsureChatAgent(context.Background(), "pin.json", &credAg, cfgAg, "")
	if resAg.AgentID != pinnedARN || credAg.ChatAgentID != pinnedARN {
		t.Fatalf("P2-3 expected EnsureChatAgent to adopt concurrent disk pin %q, got res=%+v cred.ID=%q", pinnedARN, resAg, credAg.ChatAgentID)
	}
	if cachedAg, okC := mgrAg.getCachedCred("pin.json"); !okC || cachedAg.ChatAgentID != pinnedARN {
		t.Fatalf("P2-3 tokenCache overwritten with stale discovered agent: ok=%v id=%q", okC, cachedAg.ChatAgentID)
	}

	// [Auditor 3 P2-3b] Concurrent disk edit changing chat_agent_name to "CustomAgent" (empty chat_agent_id)
	// during EnsureChatAgent MUST return skipped and preserve "CustomAgent" in tokenCache.
	var dynName *v0924DynamicBridge
	agNameSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		renamed := sample
		renamed.TenantURL = "https://" + r.Host
		renamed.ChatAgentID = ""
		renamed.ChatAgentName = "CustomAgent"
		rawRenamed, _ := renamed.MarshalStorage()
		dynName.mu.Lock()
		dynName.raw = rawRenamed
		dynName.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"eventResponse":{"searchAgentsResponse":{"agents":[{"agentId":"` + discoveredARN + `","name":"API Coding Bridge","agentStatus":"ACTIVE","agentLifecycle":"PUBLISHED"}]},"describeAgentResponse":{"agentId":"` + discoveredARN + `","name":"API Coding Bridge","agentStatus":"ACTIVE","agentLifecycle":"PUBLISHED","instructions":"plain markdown"}}}`))
	}))
	defer agNameSrv.Close()
	credName := sample
	credName.TenantURL = agNameSrv.URL
	rawInitName, _ := credName.MarshalStorage()
	dynName = &v0924DynamicBridge{
		entry: abi.HostAuthFileEntry{ID: "rename.json", Name: "rename.json", Path: "/auths/rename.json", AuthIndex: "idx-rename"},
		raw:   rawInitName,
	}
	mgrName := NewManager(config.NewStore(cfgAg), nil)
	defer mgrName.Shutdown()
	mgrName.SetHostBridge(dynName)
	mgrName.RememberCredential("rename.json", credName)
	resName := mgrName.EnsureChatAgent(context.Background(), "rename.json", &credName, cfgAg, "")
	if resName.Action != "skipped" {
		t.Fatalf("P2-3b expected skipped on concurrent chat_agent_name change, got %+v", resName)
	}
	if cachedName, okC := mgrName.getCachedCred("rename.json"); !okC || cachedName.ChatAgentID != "" || cachedName.ChatAgentName != "CustomAgent" {
		t.Fatalf("P2-3b tokenCache must preserve empty ID + CustomAgent, got ok=%v id=%q name=%q", okC, cachedName.ChatAgentID, cachedName.ChatAgentName)
	}
}

type v0924FlipBridge struct {
	entry      abi.HostAuthFileEntry
	calls      int
	afterFirst []byte
}

func (b *v0924FlipBridge) AuthList() ([]abi.HostAuthFileEntry, error) {
	b.calls++
	if b.calls == 1 {
		return nil, nil
	}
	return []abi.HostAuthFileEntry{b.entry}, nil
}
func (b *v0924FlipBridge) AuthGet(string) (abi.HostAuthGetResponse, error) {
	return abi.HostAuthGetResponse{Name: b.entry.Name, Path: b.entry.Path, JSON: append([]byte(nil), b.afterFirst...)}, nil
}
func (b *v0924FlipBridge) AuthSave(string, []byte) error               { return nil }
func (b *v0924FlipBridge) StreamEmit(string, []byte, *abi.Error) error { return nil }
func (b *v0924FlipBridge) StreamClose(string, *abi.Error) error        { return nil }
func (b *v0924FlipBridge) ContextDone(string) (abi.HostContextDoneResponse, error) {
	return abi.HostContextDoneResponse{}, nil
}
func (b *v0924FlipBridge) ContextWait(string, int64) (abi.HostContextWaitResponse, error) {
	return abi.HostContextWaitResponse{}, abi.NewError(abi.ErrorCodeNotImplemented, "unsupported", 501)
}
func (b *v0924FlipBridge) Log(string, string, map[string]any) {}
