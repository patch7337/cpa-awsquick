package claude

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
	"github.com/cpa-awsquick/cpa-awsquick/internal/claudestream"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/nativeoutpost"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickapi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
)

func TestV090ProxyPrecedenceAndPersistGuards(t *testing.T) {
	// 1. Canonical precedence: account ("direct" or custom) > plugin cfg.ProxyURL > host ProxyURL.
	if _, eff := auth.ResolveEffectiveProxy(nil, nil, nil, "direct", "http://plugin:8080", "http://host:8080"); eff != "direct" {
		t.Fatalf("expected account direct override, got %q", eff)
	}
	if _, eff := auth.ResolveEffectiveProxy(nil, nil, nil, "http://acct:8080", "http://plugin:8080", "http://host:8080"); eff != "http://acct:8080" {
		t.Fatalf("expected account custom proxy, got %q", eff)
	}
	if _, eff := auth.ResolveEffectiveProxy(nil, nil, nil, "", "http://plugin:8080", "http://host:8080"); eff != "http://plugin:8080" {
		t.Fatalf("expected plugin cfg.ProxyURL ahead of host proxy, got %q", eff)
	}
	if _, eff := auth.ResolveEffectiveProxy(nil, nil, nil, "", "", "http://host:8080"); eff != "http://host:8080" {
		t.Fatalf("expected host proxy fallback when account & plugin unset, got %q", eff)
	}

	// 2. PersistCredentialToHost preserves disk proxy_url when in-memory cred.ProxyURL is empty
	//    and skips AuthSave for nested subdirectory auth files.
	cfg := config.Default()
	mgr := auth.NewManager(config.NewStore(cfg), nil)
	defer mgr.Shutdown()

	bridge := &v090PersistBridge{
		files: []abi.HostAuthFileEntry{
			{ID: "acct-flat.json", AuthIndex: "idx-flat", Name: "acct-flat.json", Path: "/auths/acct-flat.json"},
			{ID: "sub/acct-nested.json", AuthIndex: "idx-nested", Name: "sub/acct-nested.json", Path: "/auths/sub/acct-nested.json"},
		},
		data: map[string]abi.HostAuthGetResponse{
			"idx-flat": {
				AuthIndex: "idx-flat",
				Name:      "acct-flat.json",
				Path:      "/auths/acct-flat.json",
				JSON:      json.RawMessage(`{"type":"awsquick","provider":"social","tenant_url":"https://tenant.example.aws.dev","client_id":"c1","access_token":"old-acc","refresh_token":"old-ref","proxy_url":"http://keep-me:8080"}`),
			},
			"idx-nested": {
				AuthIndex: "idx-nested",
				Name:      "sub/acct-nested.json",
				Path:      "/auths/sub/acct-nested.json",
				JSON:      json.RawMessage(`{"type":"awsquick","provider":"social","tenant_url":"https://tenant.example.aws.dev","client_id":"c2","access_token":"old-acc","refresh_token":"old-ref"}`),
			},
		},
		saved: make(map[string]json.RawMessage),
	}
	mgr.SetHostBridge(bridge)

	mgr.PersistCredentialToHost("acct-flat.json", 0, auth.Credential{
		Type:         "awsquick",
		Provider:     "social",
		TenantURL:    "https://tenant.example.aws.dev",
		ClientID:     "c1",
		AccessToken:  "new-acc",
		RefreshToken: "new-ref",
		ProxyURL:     "",
	}, true)
	if raw := string(bridge.saved["acct-flat.json"]); !strings.Contains(raw, `"proxy_url":"http://keep-me:8080"`) || !strings.Contains(raw, `"access_token":"new-acc"`) {
		t.Fatalf("expected disk proxy_url preserved during token persist, got %s", raw)
	}

	mgr.PersistCredentialToHost("sub/acct-nested.json", 0, auth.Credential{
		Type:         "awsquick",
		Provider:     "social",
		TenantURL:    "https://tenant.example.aws.dev",
		ClientID:     "c2",
		AccessToken:  "new-acc-2",
		RefreshToken: "new-ref-2",
	}, true)
	if _, wrote := bridge.saved["sub/acct-nested.json"]; wrote || bridge.saveCount.Load() != 1 {
		t.Fatalf("expected nested subdir auth file skipped from host.auth.save, saveCount=%d", bridge.saveCount.Load())
	}
}

type v090PersistBridge struct {
	abi.HostBridge
	mu        sync.Mutex
	files     []abi.HostAuthFileEntry
	data      map[string]abi.HostAuthGetResponse
	saved     map[string]json.RawMessage
	saveCount atomic.Int32
}

func (b *v090PersistBridge) Log(string, string, map[string]any)         {}
func (b *v090PersistBridge) AuthList() ([]abi.HostAuthFileEntry, error) { return b.files, nil }
func (b *v090PersistBridge) AuthGet(idx string) (abi.HostAuthGetResponse, error) {
	return b.data[idx], nil
}
func (b *v090PersistBridge) AuthSave(name string, raw []byte) error {
	b.saveCount.Add(1)
	b.mu.Lock()
	b.saved[name] = append([]byte(nil), raw...)
	b.mu.Unlock()
	return nil
}

func TestV090SessionIncognitoToggleAndRepeatedEditHashes(t *testing.T) {
	sm := session.NewManager()
	key := session.SessionKey{AuthID: "acct-1", ConversationKey: "hdr:conv-v090"}

	// 1. incognito_toggled rotates thread instead of silently mixing incognito/non-incognito turns.
	p1 := sm.PrepareTurnWithOptions(key, []string{"user:hi"}, session.PrepareOptions{
		SessionReuse:    true,
		ConfigIncognito: false,
		ToolsHash:       "t-init",
		SystemHash:      "s-init",
	})
	sm.CommitTurnWithMetadata(key, p1.ThreadID, []string{"user:hi", "assistant:hello"}, nil, "t-init", "s-init", "msg-u1")

	pToggle := sm.PrepareTurnWithOptions(key, []string{"user:hi", "assistant:hello", "user:next"}, session.PrepareOptions{
		SessionReuse:    true,
		ConfigIncognito: true,
		ToolsHash:       "t-init",
		SystemHash:      "s-init",
	})
	if pToggle.IsDelta || pToggle.DeltaMissReason != "incognito_toggled" || pToggle.ThreadID == p1.ThreadID || !pToggle.Incognito {
		t.Fatalf("expected incognito_toggled rotation, got %+v", pToggle)
	}

	// 2. Repeated same-index edit_message preserves pre-edit ToolsHash/SystemHash.
	key2 := session.SessionKey{AuthID: "acct-1", ConversationKey: "hdr:conv-edit-v090"}
	e1 := sm.PrepareTurnWithOptions(key2, []string{"user:1"}, session.PrepareOptions{SessionReuse: true, ToolsHash: "t-base", SystemHash: "s-base"})
	sm.CommitTurnWithMetadata(key2, e1.ThreadID, []string{"user:1", "assistant:1"}, nil, "t-base", "s-base", "u1")
	e2 := sm.PrepareTurnWithOptions(key2, []string{"user:1", "assistant:1", "user:2"}, session.PrepareOptions{SessionReuse: true, ToolsHash: "t-base", SystemHash: "s-base"})
	sm.CommitTurnWithMetadata(key2, e2.ThreadID, []string{"user:1", "assistant:1", "user:2", "assistant:2"}, nil, "t-base", "s-base", "u2")

	// First edit at turn 2 with modified tools/system hashes.
	ed1 := sm.PrepareTurnWithOptions(key2, []string{"user:1", "assistant:1", "user:2-edited"}, session.PrepareOptions{SessionReuse: true, ToolsHash: "t-edit1", SystemHash: "s-edit1"})
	if !ed1.IsEditBranch || ed1.ToolsUnchanged || !ed1.SystemChanged {
		t.Fatalf("expected first edit to flag tool/system change, got %+v", ed1)
	}
	sm.CommitTurnWithMetadata(key2, ed1.ThreadID, []string{"user:1", "assistant:1", "user:2-edited", "assistant:2-edited"}, nil, "t-edit1", "s-edit1", "u2-ed1")

	// Second edit back to t-base/s-base at the SAME turn index must match preserved pre-edit hashes!
	ed2 := sm.PrepareTurnWithOptions(key2, []string{"user:1", "assistant:1", "user:2-edited-again"}, session.PrepareOptions{SessionReuse: true, ToolsHash: "t-base", SystemHash: "s-base"})
	if !ed2.IsEditBranch || !ed2.ToolsUnchanged || ed2.SystemChanged {
		t.Fatalf("expected second same-index edit to preserve pre-edit ToolsHash/SystemHash, got %+v", ed2)
	}
}

type v090PutRetryAPI struct {
	mu       sync.Mutex
	putCalls int
}

func (a *v090PutRetryAPI) PutOutpost(_ context.Context, _ config.Config, target quickapi.Target, _ nativeoutpost.PutOutpostParams) error {
	a.mu.Lock()
	a.putCalls++
	n := a.putCalls
	a.mu.Unlock()
	if n == 1 {
		return abi.NewError(abi.ErrorCodeUnauthorized, "expired", http.StatusUnauthorized)
	}
	if target.BearerToken != "fresh-acc" {
		return abi.NewError(abi.ErrorCodeUnauthorized, "expected refreshed bearer, got "+target.BearerToken, http.StatusUnauthorized)
	}
	return nil
}
func (a *v090PutRetryAPI) UnregisterOutpost(context.Context, config.Config, quickapi.Target, string) error {
	return nil
}
func (a *v090PutRetryAPI) ListOutposts(context.Context, config.Config, quickapi.Target, string, int) (nativeoutpost.ListOutpostsResult, error) {
	return nativeoutpost.ListOutpostsResult{}, nil
}
func (a *v090PutRetryAPI) ImportSessionHistory(context.Context, config.Config, quickapi.Target, nativeoutpost.ImportHistoryParams) (int, int, error) {
	return 0, 0, nil
}

func TestV090NativePath1PutOutpost401RetryAndTrackerAndStopSequence(t *testing.T) {
	// 1. Anonymous MarkApproved("", ...) never steals a named sibling slot in ToolStepTracker.
	tr := nativeoutpost.NewToolStepTracker()
	tr.Announce("tc-named-1")
	tr.MarkApproved("", "Bash")
	tr.MarkGenerationDone()
	tr.RecordDispatched(tools.ParsedToolCall{ID: "tc-named-1", Name: "Bash", InputJSON: json.RawMessage(`{}`)})
	if tr.HasUnfulfilledApproval() {
		t.Fatalf("expected anonymous approval consumed cleanly after dispatch")
	}
	if !tr.IsStepComplete() {
		t.Fatalf("expected step complete after dispatching tc-named-1")
	}

	// 2. Native registry rejects duplicate JSON keys and preserves 64-bit integer precision.
	reg := nativeoutpost.NewToolRegistryWithPinned([]tools.ToolDecl{
		{Name: "Record", InputSchema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"integer"}}}`)},
	}, "dev-1", "", nil, 16)
	if _, ok := reg.DecodeToolCall("Record", json.RawMessage(`{"id":1,"id":2}`), "c1"); ok {
		t.Fatalf("expected duplicate JSON key in native tool_call rejected")
	}
	decoded, ok := reg.DecodeToolCall("Record", json.RawMessage(`{"id":9007199254740993}`), "c2")
	if !ok || !strings.Contains(string(decoded.InputJSON), "9007199254740993") {
		t.Fatalf("expected lossless 64-bit int in native DecodeToolCall, got ok=%v json=%s", ok, string(decoded.InputJSON))
	}

	// 3. UsageMeasurements separates additive cost_usd from cumulative total_cost_usd.
	acc := claudestream.NewUsageAccumulator()
	acc.Absorb(json.RawMessage(`{"step_id":"s1","input_tokens":10,"output_tokens":5,"cost_usd":0.015,"total_cost_usd":0.015}`), "", "")
	acc.Absorb(json.RawMessage(`{"step_id":"s2","input_tokens":20,"output_tokens":6,"cost_usd":0.02,"total_cost_usd":0.025}`), "", "")
	meas := acc.UsageMeasurements()
	if len(meas) != 1 || meas[0].Name != "cost_usd" || meas[0].Value == nil || *meas[0].Value < 0.0349 || *meas[0].Value > 0.0351 {
		t.Fatalf("expected additive cost_usd=0.035 in UsageMeasurements, got %+v", meas)
	}

	// 4. Streaming stop_sequence hit at byte 0 emits empty text block before message_delta.
	br := &captureBridge{}
	sw := NewSSEWriter("s-stop0", br, true, "quick-balanced", 5)
	if err := sw.FinalizePayloadWithStopSequence("stop_sequence", "STOP"); err != nil {
		t.Fatalf("FinalizePayloadWithStopSequence failed: %v", err)
	}
	joined := strings.Join(br.chunks, "")
	if !strings.Contains(joined, `"type":"text"`) || !strings.Contains(joined, `"stop_reason":"stop_sequence"`) {
		t.Fatalf("expected empty text content block before stop_sequence message_delta, got %s", joined)
	}

	// 5. Native Path 1 PutOutpost 401 -> token refresh -> immediate PutOutpost retry succeeds.
	tokSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"accessToken":  "fresh-acc",
			"refreshToken": "fresh-ref",
			"expiresIn":    3600,
		})
	}))
	defer tokSrv.Close()

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.ToolBridgeMode = config.ToolBridgeModeNativeOutpost
	cfg.OAuthOIDCBaseURL = tokSrv.URL
	cfgStore := config.NewStore(cfg)
	authMgr := auth.NewManager(cfgStore, nil)
	defer authMgr.Shutdown()

	putAPI := &v090PutRetryAPI{}
	exec := NewExecutor(cfgStore, nil, authMgr, nil, nil, session.NewManager(), nil)
	exec.nativeAPI = putAPI
	defer exec.Shutdown()

	conn := newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
		if msg["type"] == "tool_result" {
			c.events <- transport.InboundEvent{Frame: transport.Frame{
				Type:    "text_delta",
				Payload: json.RawMessage(`{"delta":"resumed-ok"}`),
			}}
		}
	})
	borrowed := &nativeoutpost.ParkedSession{
		Key:                   "k1",
		AuthID:                "acct-p1",
		ConversationKey:       "conv-p1",
		Conn:                  conn,
		OutpostID:             "out-p1",
		ThreadID:              "tid-p1",
		WorkingSessionID:      "ws-p1",
		DeviceName:            "dev-p1",
		RegisteredFingerprint: "old-fp",
		Target:                quickapi.Target{TenantURL: tokSrv.URL, BearerToken: "stale-acc"},
		Cfg:                   cfg,
		Busy:                  true,
	}
	exec.nativePool.RegisterBusy(borrowed)

	parsed, err := ParseClaudeRequest([]byte(`{
		"model": "quick-balanced",
		"tools": [{"name":"Bash","input_schema":{"type":"object","properties":{"command":{"type":"string"}}}}],
		"messages": [
			{"role":"user","content":"hi"},
			{"role":"assistant","content":[{"type":"tool_use","id":"tc-1","name":"Bash","input":{"command":"ls"}}]},
			{"role":"user","content":[{"type":"tool_result","tool_use_id":"tc-1","content":"ok"}]}
		]
	}`))
	if err != nil {
		t.Fatalf("ParseClaudeRequest failed: %v", err)
	}
	ts := &turnSession{
		exec:   exec,
		cfg:    cfg,
		parsed: parsed,
		cred: auth.Credential{
			Type:         "awsquick",
			Provider:     "social",
			TenantURL:    tokSrv.URL,
			OIDCEndpoint: tokSrv.URL,
			ClientID:     "cid-1",
			AccessToken:  "stale-acc",
			RefreshToken: "ref-1",
		},
		authID:  "acct-p1",
		sessKey: session.SessionKey{AuthID: "acct-p1", ConversationKey: "conv-p1"},
	}
	extracted := extractNativeTurnStructure(parsed)
	prep, handled, pErr := exec.prepareNativePath1(context.Background(), ts, borrowed, extracted, "", false)
	if !handled || pErr != nil || prep == nil {
		t.Fatalf("expected Path 1 PutOutpost 401 refresh retry to succeed, handled=%t err=%v prep=%v", handled, pErr, prep)
	}
	putAPI.mu.Lock()
	calls := putAPI.putCalls
	putAPI.mu.Unlock()
	if calls != 2 {
		t.Fatalf("expected exactly 2 PutOutpost calls (initial 401 + refreshed retry), got %d", calls)
	}
}
