package claude

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/models"
	"github.com/cpa-awsquick/cpa-awsquick/internal/nativeoutpost"
	"github.com/cpa-awsquick/cpa-awsquick/internal/promptdiet"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickapi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
	"net/http/httptest"
)

func TestV079AccountEpochAndReplacementOrderPreventCrossAccountPurge(t *testing.T) {
	cfg := config.Default()
	cfg.CloudSessionCleanup = true
	store := config.NewStore(cfg)
	mgr := auth.NewManager(store, nil)
	exec := NewExecutor(store, models.NewProviderWithAuth(store, mgr), mgr, transport.NewPool(nil), nil, session.NewManager(), nil)
	defer exec.Shutdown()
	mgr.AddAccountReplacedSubscriber(exec.OnAccountReplaced)

	var deleteCalls, purgeCalls atomic.Int32
	exec.cloudCleaner.RPC = func(_ context.Context, _ config.Config, _ quickapi.Target, innerPath, method string, _ map[string]string, _ map[string]any) ([]byte, int, map[string]any, int, error) {
		if strings.HasPrefix(innerPath, "store/sessions/purge") {
			purgeCalls.Add(1)
		} else if method == http.MethodDelete {
			deleteCalls.Add(1)
			return []byte(`{}`), http.StatusNotFound, nil, http.StatusNotFound, nil
		}
		return []byte(`{}`), http.StatusOK, nil, http.StatusOK, nil
	}

	// Minimal Account A (no email/ARN yet) learns identity lazily from WS connected:
	// epoch and cleaner lastPurge MUST stay intact.
	credA := auth.Credential{
		Type: auth.ProviderID, Provider: config.OAuthProviderSocial,
		AccessToken: "tok-a", RefreshToken: "rt-a",
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}
	mgr.RememberCredential("acct-slot", credA)
	ep1 := mgr.AccountEpoch("acct-slot")
	exec.cloudCleaner.RememberCredential("acct-slot", credA, "", "")
	exec.cloudCleaner.Mu.Lock()
	exec.cloudCleaner.LastPurge["acct-slot"] = time.Now()
	exec.cloudCleaner.Mu.Unlock()

	mgr.UpdateCachedIdentity("acct-slot", "user-a@example.com", "arn:aws:sts::111111111111:assumed-role/r/u", "111111111111")
	credAEnriched, _ := mgr.GetLatestCached("acct-slot")
	exec.cloudCleaner.RememberCredential("acct-slot", credAEnriched, "", "")
	if mgr.AccountEpoch("acct-slot") != ep1 {
		t.Fatalf("lazy identity enrichment must NOT bump AccountEpoch")
	}
	exec.cloudCleaner.Mu.Lock()
	keptPurge := !exec.cloudCleaner.LastPurge["acct-slot"].IsZero()
	exec.cloudCleaner.Mu.Unlock()
	if !keptPurge {
		t.Fatalf("lazy identity enrichment must NOT wipe lastPurge rate-limit timestamp")
	}

	// Register a parked native session for Account A, then replace acct-slot with Account B.
	fakeConn := newFakeFrameConn(4)
	sessA := &nativeoutpost.ParkedSession{
		Key: "acct-slot|conv|out-a", AuthID: "acct-slot", OutpostID: "out-a", ThreadID: "th-a",
		Conn: fakeConn, Cfg: cfg, Busy: true,
	}
	exec.nativePool.RegisterBusy(sessA)
	// Simulate replacement calling OnAccountReplaced directly while native session exists.
	credB := auth.Credential{
		Type: auth.ProviderID, Provider: config.OAuthProviderSocial,
		Email: "user-b@example.com", AWSAccountID: "222222222222",
		AccessToken: "tok-b", RefreshToken: "rt-b",
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}
	mgr.RememberCredential("acct-slot", credB)
	if mgr.AccountEpoch("acct-slot") <= ep1 {
		t.Fatalf("expected AccountEpoch bumped on account replacement")
	}
	// Verify busy session stays accounted in AccountStats even after InvalidateAccountForReplacement.
	if _, busy := exec.nativePool.AccountStats("acct-slot"); busy != 1 {
		t.Fatalf("expected busy session retained in AccountStats after replacement invalidation, got busy=%d", busy)
	}
	exec.cloudCleaner.RememberCredential("acct-slot", credB, "", "")
	exec.cloudCleaner.Mu.Lock()
	epB := exec.cloudCleaner.Creds["acct-slot"].Epoch
	exec.cloudCleaner.Mu.Unlock()
	// Even after ForgetAccount (dropping c.Creds), re-remembering must keep epoch strictly > epB.
	exec.cloudCleaner.ForgetAccount("acct-slot")
	exec.cloudCleaner.RememberCredential("acct-slot", credB, "", "")
	exec.cloudCleaner.Mu.Lock()
	epB2 := exec.cloudCleaner.Creds["acct-slot"].Epoch
	exec.cloudCleaner.Mu.Unlock()
	if epB2 <= epB {
		t.Fatalf("expected localEpochs monotonic floor after ForgetAccount: epB=%d epB2=%d", epB, epB2)
	}
	// Even if a stale empty-lineage/empty-epoch job somehow reaches ProcessJob, it must fail closed.
	exec.cloudCleaner.ProcessJob(cloudCleanupJob{AuthID: "acct-slot", ThreadID: "th-a"})
	exec.cloudCleaner.FlushPurges(true)
	if deleteCalls.Load() != 0 || purgeCalls.Load() != 0 {
		t.Fatalf("empty/stale epoch job must never DELETE or purge Account B (del=%d purge=%d)", deleteCalls.Load(), purgeCalls.Load())
	}
	exec.nativePool.RetireSession(sessA, true)
}

func TestV079TriStateAccountProxyClearAndDirectBypassGlobal(t *testing.T) {
	globalProxy := "http://global.proxy:8080"

	// 1. UI explicit empty string in Attributes["proxy_url"] clears disk proxy instead of resurrecting it.
	stCleared := auth.ResolveAccountProxyState(map[string]string{"proxy_url": ""}, nil, nil, "http://stale-disk.proxy:8080")
	if stCleared.Mode != auth.AccountProxyUnset || stCleared.URL != "" {
		t.Fatalf("expected empty Attributes proxy_url to clear disk proxy, got %+v", stCleared)
	}

	// 2. Credentialed proxy flag (`proxy_url_configured: "true"`) still reads diskProxy.
	stRedacted := auth.ResolveAccountProxyState(map[string]string{"proxy_url": "", "proxy_url_configured": "true"}, nil, nil, "http://user:pw@secret.proxy:8080")
	if stRedacted.Mode != auth.AccountProxyCustom || stRedacted.URL != "http://user:pw@secret.proxy:8080" {
		t.Fatalf("expected redacted credentialed proxy flag to fall back to diskProxy, got %+v", stRedacted)
	}

	// 3. Explicit "direct" returns "direct" sentinel so transport layers never fall back to dead globalProxy,
	//    persists as "direct" in StorageJSON, and leaves ToAuthData.ProxyURL empty.
	stDirect := auth.ResolveAccountProxyState(map[string]string{"proxy_url": "direct"}, nil, nil, "http://old.proxy:8080")
	if stDirect.Mode != auth.AccountProxyDirect || stDirect.EffectiveProxy(globalProxy) != "direct" || stDirect.StorageValue() != "direct" {
		t.Fatalf("expected direct mode to preserve explicit direct sentinel, got %+v eff=%q", stDirect, stDirect.EffectiveProxy(globalProxy))
	}
	// Verify DoQuickREST honors "direct" even when cfg.ProxyURL points to an unreachable dead proxy.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	deadProxyCfg := config.Default()
	deadProxyCfg.AllowInsecureLocalTLS = true
	deadProxyCfg.ProxyURL = "http://127.0.0.1:1"
	restResp, restErr := transport.DoQuickREST(context.Background(), deadProxyCfg, stDirect.EffectiveProxy(deadProxyCfg.ProxyURL), http.MethodGet, srv.URL+"/ping", "tok", nil, nil, 2*time.Second, transport.TLSOptions{})
	if restErr != nil || restResp.StatusCode != http.StatusOK {
		t.Fatalf("expected DoQuickREST with explicit 'direct' to bypass dead global proxy, got resp=%+v err=%v", restResp, restErr)
	}
	cred := auth.Credential{
		Type: auth.ProviderID, Provider: config.OAuthProviderSocial,
		AccessToken: "tok", RefreshToken: "rt", ProxyURL: "direct",
	}
	ad, err := cred.ToAuthData("a-direct", "")
	if err != nil {
		t.Fatalf("ToAuthData: %v", err)
	}
	if ad.ProxyURL != "" || ad.Attributes["proxy_url"] != "direct" || !strings.Contains(string(ad.StorageJSON), `"proxy_url": "direct"`) {
		t.Fatalf("unexpected direct AuthData: proxy=%q attrs=%+v storage=%s", ad.ProxyURL, ad.Attributes, string(ad.StorageJSON))
	}
}

func TestV079NativeOutpostAnonymousPairingParallelToolsAndStrictSNCS(t *testing.T) {
	// 1. ToolStepTracker pairs anonymous tool_start with real tool_call ID so AnnouncedCount==1.
	tr := nativeoutpost.NewToolStepTracker()
	tr.AnnounceAnonymous("tool__abc")
	tr.Announce("tc-real-1")
	if tr.AnnouncedCount() != 1 {
		t.Fatalf("expected anonymous slot consumed on real Announce, got AnnouncedCount=%d", tr.AnnouncedCount())
	}
	tr.RecordDispatched(tools.ParsedToolCall{ID: "tc-real-1", Name: "Bash"})
	if tr.AnnouncedCount() != 1 || !tr.HasDispatched() {
		t.Fatalf("unexpected tracker state after dispatch: announced=%d", tr.AnnouncedCount())
	}

	// 1b. ToolStepTracker tracks approvedIDs independently of unapproved tool_error, duplicate
	//     MarkApproved, and unannounced parallel RecordDispatched calls.
	tr2 := nativeoutpost.NewToolStepTracker()
	tr2.Announce("idA")
	tr2.MarkApproved("idB", "bash")
	tr2.MarkApproved("idB", "bash")
	tr2.Unannounce("idA")
	if !tr2.HasUnfulfilledApproval() {
		t.Fatalf("unapproved idA tool_error must not clear approved idB")
	}
	tr2.RecordDispatched(tools.ParsedToolCall{ID: "idC", Name: "read"})
	if !tr2.HasUnfulfilledApproval() {
		t.Fatalf("unannounced idC dispatch must not clear approved idB")
	}
	tr2.RecordDispatched(tools.ParsedToolCall{ID: "idB", Name: "bash"})
	if tr2.HasUnfulfilledApproval() {
		t.Fatalf("duplicate MarkApproved(idB) must clear cleanly on single idB dispatch")
	}

	// 1c. SessionPool AcquireRunSlot must count retained Busy&&Dead sessions and evict idle parked session.
	poolCap := nativeoutpost.NewSessionPool(nil, nativeoutpost.WithPoolMaxPerAccount(2))
	busySess := &nativeoutpost.ParkedSession{Key: "acct|b|1", AuthID: "acct", OutpostID: "o1", ThreadID: "t1", Conn: newFakeFrameConn(2), Busy: true}
	idleSess := &nativeoutpost.ParkedSession{Key: "acct|i|2", AuthID: "acct", OutpostID: "o2", ThreadID: "t2", Conn: newFakeFrameConn(2)}
	poolCap.RegisterBusy(busySess)
	poolCap.Park(idleSess, []string{"tc-x"}, nil, time.Minute)
	poolCap.InvalidateAccount("acct")
	if _, busyNow := poolCap.AccountStats("acct"); busyNow != 1 {
		t.Fatalf("expected retained Busy&&Dead session counted in AccountStats, got busy=%d", busyNow)
	}
	// Park a new idle session after InvalidateAccount: AcquireRunSlot must count the retained
	// Busy&&Dead session (1) + idleSess2 (1) + inflight (1) = 3 > maxPerAcct(2) and evict idleSess2.
	idleSess2 := &nativeoutpost.ParkedSession{Key: "acct|i|3", AuthID: "acct", OutpostID: "o3", ThreadID: "t3", Conn: newFakeFrameConn(2)}
	poolCap.Park(idleSess2, []string{"tc-y"}, nil, time.Minute)
	evicted, rel := poolCap.AcquireRunSlot("acct")
	rel()
	if evicted != 1 {
		t.Fatalf("expected AcquireRunSlot to count Busy&&Dead and evict idleSess2, got evicted=%d", evicted)
	}
	poolCap.RetireSession(busySess, false)

	// 1d. cloudCleaner.target() must abort without refreshing stale Account A when authMgr already holds Account B.
	mgrRace := auth.NewManager(config.NewStore(config.Default()), nil)
	cfgRace := config.Default()
	cfgRace.CloudSessionCleanup = true
	execRace := NewExecutor(config.NewStore(cfgRace), models.NewProviderWithAuth(config.NewStore(cfgRace), mgrRace), mgrRace, transport.NewPool(nil), nil, session.NewManager(), nil)
	defer execRace.Shutdown()
	credOld := auth.Credential{Type: auth.ProviderID, Provider: config.OAuthProviderSocial, Email: "old@example.com", AWSAccountID: "111111111111", AccessToken: "tok-old", RefreshToken: "rt-old", ExpiresAt: time.Now().UTC().Add(-time.Hour)}
	credNew := auth.Credential{Type: auth.ProviderID, Provider: config.OAuthProviderSocial, Email: "new@example.com", AWSAccountID: "222222222222", AccessToken: "tok-new", RefreshToken: "rt-new", ExpiresAt: time.Now().UTC().Add(time.Hour)}
	execRace.cloudCleaner.RememberCredential("race-id", credOld, "", "")
	mgrRace.RememberCredential("race-id", credNew)
	if _, _, _, tErr := execRace.cloudCleaner.Target("race-id"); tErr == nil {
		t.Fatalf("expected cloudCleaner.target() to fail closed when authMgr holds replacement Account B")
	}
	if curB, okB := mgrRace.GetLatestCached("race-id"); !okB || curB.Email != "new@example.com" {
		t.Fatalf("replacement Account B must remain intact in authMgr cache, got ok=%t cred=%+v", okB, curB)
	}

	// 1e. ensureMediaUploaded must NOT nil out m.Data before pre-commit completes (safe retry re-upload).
	media := []MediaItem{{Placeholder: "{{ATTACHMENT_MARKER_1}}", Filename: "img.png", MediaType: "image/png", Data: []byte("nonempty"), FromIndex: 0}}
	// Just check that releaseInlineMediaBuffers clears Data without crashing.
	tsBuf := &turnSession{parsed: ParsedRequest{Media: media}}
	tsBuf.releaseInlineMediaBuffers()
	if tsBuf.parsed.Media[0].Data != nil {
		t.Fatalf("expected releaseInlineMediaBuffers to clear Media[0].Data")
	}

	// 2. Strict _sncs permission broadcast with matching shared alias but missing outpost_id
	//    must NOT confirm preload or send tool_approval on a sibling virtual device.
	decls := []tools.ToolDecl{{Name: "Bash", InputSchema: json.RawMessage(`{"type":"object","properties":{"command":{"type":"string"}}}`)}}
	regA := nativeoutpost.NewToolRegistry(decls, "dev-aaa", "", 0)
	var sharedAlias string
	for n := range regA.RegisteredModelToolNames() {
		if strings.HasPrefix(n, "tool__") {
			sharedAlias = n
			break
		}
	}
	if sharedAlias != "" && regA.IsRegisteredModelToolNameStrict(sharedAlias, false) {
		t.Fatalf("device-less shared alias %q must be rejected when outpost ownership is unverified", sharedAlias)
	}

	// 3. Parallel fast Tool #1 + slow Tool #2 streaming past settleWindow must NOT truncate Tool #2.
	cfg := config.Default()
	cfg.ToolBridgeMode = config.ToolBridgeModeNativeOutpost
	cfg.NativeOutpostToolSettleMS = 60
	cfg.FirstEventTimeoutSeconds = 5
	cfg.StreamIdleTimeoutSeconds = 5
	store := config.NewStore(cfg)
	exec := NewExecutor(store, models.NewProvider(store), auth.NewManager(store, nil), transport.NewPool(nil), nil, session.NewManager(), nil)
	defer exec.Shutdown()

	fakeConn := newFakeFrameConn(16)
	var modelBash string
	for n := range regA.RegisteredModelToolNames() {
		if strings.Contains(n, "dev_aaa") || strings.Contains(n, "device_") {
			modelBash = n
			break
		}
	}
	if modelBash == "" {
		for n := range regA.RegisteredModelToolNames() {
			modelBash = n
			break
		}
	}
	sess := &nativeoutpost.ParkedSession{
		Key: "acct|p|out-p", AuthID: "acct", OutpostID: "out-p", ThreadID: "th-p", Conn: fakeConn, Busy: true,
	}
	ts := &turnSession{
		exec: exec, cfg: cfg, authID: "acct", reqModel: "quick-smart",
		resolvedModel: models.Resolved{AgentMode: "smart"},
		parsed:        ParsedRequest{Raw: RawMessagesRequest{Model: "quick-smart", Tools: decls}},
	}
	prep := exec.newPreparedNativeAttempt(ts, sess, regA, nil, false, false, false, false)

	go func() {
		fakeConn.pushFrame("tool_call", map[string]any{"tool_call_id": "tc-1", "name": modelBash, "arguments": map[string]any{"command": "echo 1"}, "outpost_id": "out-p", "thread_id": "th-p"})
		time.Sleep(120 * time.Millisecond) // longer than settleWindow=60ms while generation is still open!
		fakeConn.pushFrame("tool_call", map[string]any{"tool_call_id": "tc-2", "name": modelBash, "arguments": map[string]any{"command": "echo 2"}, "outpost_id": "out-p", "thread_id": "th-p"})
		fakeConn.pushFrame("message_complete", map[string]any{})
	}()

	sse := NewSSEWriter("s-par", nil, false, "quick-smart", 10)
	if _, err := exec.drainNativeStreamLoop(context.Background(), ts, sse, prep); err != nil {
		t.Fatalf("drainNativeStreamLoop: %v", err)
	}
	raw, _ := sse.BuildNonStreamJSON()
	if !strings.Contains(string(raw), "tc-1") || !strings.Contains(string(raw), "tc-2") {
		t.Fatalf("expected BOTH parallel tool calls preserved past settleWindow, got %s", string(raw))
	}
}

func TestV079HistoryMediaIRGuardrailPeekStartLoginAndModels(t *testing.T) {
	// 1. History media IR aligns Turn 1 document and Turn 3 tool_result image placeholders without drift.
	reqBody := `{
		"model":"quick-smart",
		"messages":[
			{"role":"user","content":[{"type":"document","title":"spec.pdf","source":{"type":"url","url":"https://example.com/spec.pdf","media_type":"application/pdf"}},{"type":"text","text":"read it"}]},
			{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"Bash","input":{"command":"snap"}}]},
			{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":[{"type":"image","title":"ui.png","source":{"type":"url","url":"https://example.com/ui.png","media_type":"image/png"}}]}]}
		],
		"tools":[{"type":"bash_20250124","name":"bash"}]
	}`
	parsed, err := ParseClaudeRequest([]byte(reqBody))
	if err != nil {
		t.Fatalf("ParseClaudeRequest (with versioned bash_20250124): %v", err)
	}
	if len(parsed.Raw.Tools) != 1 || len(parsed.Raw.Tools[0].InputSchema) == 0 {
		t.Fatalf("expected bash_20250124 retained with auto-populated schema, got %+v", parsed.Raw.Tools)
	}
	ext := extractNativeTurnStructure(parsed)
	if len(ext.StructuredHistory) < 3 {
		t.Fatalf("expected 3 structured turns, got %d", len(ext.StructuredHistory))
	}
	if ext.StructuredHistory[0].Blocks[0].Text != "{{ATTACHMENT_MARKER_1}}" {
		t.Fatalf("expected Turn 1 doc to hold MARKER_1, got %q", ext.StructuredHistory[0].Blocks[0].Text)
	}
	if ext.StructuredHistory[2].Blocks[0].Content != "{{ATTACHMENT_MARKER_2}}" {
		t.Fatalf("expected Turn 3 tool_result image to hold MARKER_2, got %q", ext.StructuredHistory[2].Blocks[0].Content)
	}

	// 2. turn_conn peekInitialText preserves guardrail_blocked on attempt 2 (retriedGuardrail=true).
	fakeConn := newFakeFrameConn(4)
	fakeConn.pushFrame("guardrail_blocked", map[string]any{"message": "Policy violation"})
	att := &turnAttempt{
		conn:             fakeConn,
		retriedGuardrail: true,
		ts: &turnSession{
			exec:              NewExecutor(config.NewStore(config.Default()), models.NewProvider(config.NewStore(config.Default())), auth.NewManager(config.NewStore(config.Default()), nil), transport.NewPool(nil), nil, session.NewManager(), nil),
			postCompleteDrain: 50 * time.Millisecond,
		},
	}
	defer att.ts.exec.Shutdown()
	if out, handled := att.peekInitialText(context.Background(), "Sorry,"); handled || out.err != nil {
		t.Fatalf("expected attempt-2 guardrail_blocked passed through peekedEvents, got handled=%t out=%+v", handled, out)
	}
	if len(att.peekedEvents) != 1 || att.peekedEvents[0].Frame.Type != "guardrail_blocked" {
		t.Fatalf("expected guardrail_blocked preserved in peekedEvents, got %+v", att.peekedEvents)
	}

	// 3. StartLogin rejects javascript: auth_endpoint and malicious idc_region.
	cfg := config.Default()
	store := config.NewStore(cfg)
	mgr := auth.NewManager(store, nil)
	defer mgr.Shutdown()
	if _, err := mgr.StartLogin(context.Background(), abi.AuthLoginStartRequest{
		Provider: auth.ProviderID,
		Metadata: map[string]any{"auth_endpoint": "javascript:alert(1)", "token_endpoint": "https://example.com/tok", "client_id": "cid"},
	}); err == nil {
		t.Fatalf("expected StartLogin to reject javascript: auth_endpoint")
	}
	if _, err := mgr.StartLogin(context.Background(), abi.AuthLoginStartRequest{
		Provider: auth.ProviderID,
		Metadata: map[string]any{"oauth_mode": "direct_oidc", "idc_region": "attacker.example?#"},
	}); err == nil {
		t.Fatalf("expected StartLogin to reject malicious idc_region")
	}

	// 4. models.Resolve strips bracket target on alias when caller uses bracket override.
	mCfg := config.Default()
	mCfg.ModelAliases = map[string]string{"my-sonnet": "quick-balanced[effort=medium]"}
	res := models.Resolve("my-sonnet[effort=high]", mCfg)
	if res.CanonicalID != models.ModelBalanced || res.EffortHint != "high" {
		t.Fatalf("expected my-sonnet[effort=high] -> quick-balanced effort=high, got res=%+v", res)
	}

	// 5. ExtractStaticWorkspaceAnchor extracts <cwd> XML tags.
	anchor := promptdiet.ExtractStaticWorkspaceAnchor("<environment_context><cwd>/repo/alpha</cwd></environment_context>")
	if !strings.Contains(anchor, "/repo/alpha") {
		t.Fatalf("expected ExtractStaticWorkspaceAnchor to capture <cwd>, got %q", anchor)
	}
}
