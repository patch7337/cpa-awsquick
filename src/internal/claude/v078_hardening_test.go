package claude

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/attachment"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/models"
	"github.com/cpa-awsquick/cpa-awsquick/internal/nativeoutpost"
	"github.com/cpa-awsquick/cpa-awsquick/internal/promptdiet"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickapi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickclean"
	"github.com/cpa-awsquick/cpa-awsquick/internal/scheduler"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
)

func TestV078OAuthStage2FailureTransitionsImmediatelyNotPending(t *testing.T) {
	oidcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/client/register":
			_ = json.NewEncoder(w).Encode(map[string]any{"clientId": "cid-1", "clientSecret": "csec-1"})
		case "/token":
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer oidcSrv.Close()

	cfg := config.Default()
	cfg.OAuthMode = "discovery"
	cfg.AllowInsecureLocalTLS = true
	cfg.OAuthDiscoveryBaseURL = oidcSrv.URL
	cfg.OAuthOIDCBaseURL = oidcSrv.URL
	store := config.NewStore(cfg)
	mgr := auth.NewManager(store, nil)
	defer mgr.Shutdown()

	start, err := mgr.StartLogin(context.Background(), abi.AuthLoginStartRequest{Provider: auth.ProviderID})
	if err != nil {
		t.Fatalf("StartLogin: %v", err)
	}
	parsedURL, _ := url.Parse(start.URL)
	surface := parsedURL.Query().Get("qwSurface")
	parts := strings.Split(surface, ":")
	if len(parts) < 3 {
		t.Fatalf("unexpected qwSurface %q", surface)
	}
	nonce, port := parts[1], parts[2]
	noRedir := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	// Stage 1: /callback sets discoveryDone=true.
	r1, err := noRedir.Get("http://127.0.0.1:" + port + "/callback?nonce=" + url.QueryEscape(nonce) + "&tenantUrl=" + url.QueryEscape(oidcSrv.URL) + "&idcRegion=us-east-1")
	if err != nil || r1.StatusCode != http.StatusFound {
		t.Fatalf("Stage 1 callback failed: err=%v resp=%v", err, r1)
	}
	r1.Body.Close()

	// Stage 2: IdP error callback must immediately transition session from pending -> error.
	r2, err := noRedir.Get("http://127.0.0.1:" + port + "/?error=access_denied&state=" + url.QueryEscape(start.State))
	if err != nil {
		t.Fatalf("Stage 2 callback error: %v", err)
	}
	r2.Body.Close()

	poll, err := mgr.PollLogin(context.Background(), abi.AuthLoginPollRequest{Provider: auth.ProviderID, State: start.State})
	if err != nil {
		t.Fatalf("PollLogin error: %v", err)
	}
	if poll.Status != abi.AuthLoginStatusError || !strings.Contains(poll.Message, "access_denied") {
		t.Fatalf("expected immediate error status after Stage 2 access_denied, got %+v", poll)
	}
}

func TestV078AccountLifecycleBusEvictsSessionCleanerAndPreventsCrossAccountPurge(t *testing.T) {
	cfg := config.Default()
	cfg.CloudSessionCleanup = true
	store := config.NewStore(cfg)
	mgr := auth.NewManager(store, nil)
	sessMgr := session.NewManager()
	exec := NewExecutor(store, models.NewProviderWithAuth(store, mgr), mgr, transport.NewPool(nil), nil, sessMgr, nil)
	defer exec.Shutdown()
	mgr.AddAccountReplacedSubscriber(exec.OnAccountReplaced)

	// Record Account A across sessionMgr, cloudCleaner, observedModels, and tokenCache.
	credA := auth.Credential{
		Type: auth.ProviderID, Provider: config.OAuthProviderSocial,
		Email: "a@example.com", AWSAccountID: "111111111111",
		AccessToken: "tok-a", RefreshToken: "rt-a",
		ExpiresAt: time.Now().UTC().Add(time.Hour), LastRefresh: time.Now().UTC(),
		CreatedAt: time.Now().UTC().Add(10 * time.Second), // cross-machine clock skew
	}
	mgr.RememberCredential("shared-id", credA)

	// Clock skew guard: same CreatedAt & same RefreshToken must NOT self-evict!
	if !auth.SameAccountLineage(credA, credA) {
		t.Fatalf("same credential with CreatedAt ahead of local LastRefresh must keep same lineage")
	}

	sk := session.SessionKey{AuthID: "shared-id", ConversationKey: "hdr:conv-1"}
	planA := sessMgr.PrepareTurn(sk, []string{"u1"}, true, false)
	sessMgr.CommitTurnWithMetadata(sk, planA.ThreadID, []string{"u1", "a1"}, nil, "", "", "msg-1")
	exec.recordObservedModel("shared-id", "smart", "claude-opus-4-6")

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
	exec.cloudCleaner.RememberCredential("shared-id", credA, "", "")
	oldJob := cloudCleanupJob{AuthID: "shared-id", ThreadID: planA.ThreadID, LineageKey: credA.AccountLineageKey()}

	// Replace disk file in-place with Account B!
	credB := auth.Credential{
		Type: auth.ProviderID, Provider: config.OAuthProviderSocial,
		Email: "b@example.com", AWSAccountID: "222222222222",
		AccessToken: "tok-b", RefreshToken: "rt-b",
		ExpiresAt: time.Now().UTC().Add(time.Hour),
	}
	mgr.RememberCredential("shared-id", credB)
	exec.cloudCleaner.RememberCredential("shared-id", credB, "", "")

	// Account A's session in sessionMgr and observedModels must be gone.
	if sessMgr.Len() != 0 {
		t.Fatalf("expected sessionMgr evicted for replaced authID, got len=%d", sessMgr.Len())
	}
	if obs := exec.getObservedModel("shared-id", "smart"); obs != "" {
		t.Fatalf("expected observedModels evicted for replaced authID, got %q", obs)
	}

	// Processing stale Account A job MUST NOT issue DELETE or trigger purge on Account B!
	exec.cloudCleaner.ProcessJob(oldJob)
	exec.cloudCleaner.FlushPurges(true)
	if deleteCalls.Load() != 0 || purgeCalls.Load() != 0 {
		t.Fatalf("stale Account A job must never delete/purge Account B (deletes=%d purges=%d)", deleteCalls.Load(), purgeCalls.Load())
	}
}

func TestV078PatchAuthDataProxyPersistenceSwitchAndDirectClear(t *testing.T) {
	origStorage := []byte(`{"type":"awsquick","provider":"social","access_token":"old","refresh_token":"rt"}`)

	// 1. Authenticated proxy set via Attributes must persist in StorageJSON & AuthData.ProxyURL
	//    while omitting password from Attributes & Metadata.
	credAuthProxy := auth.Credential{
		Type: auth.ProviderID, Provider: config.OAuthProviderSocial,
		AccessToken: "new-acc", RefreshToken: "rt",
		ProxyURL: "http://user:s3cr3t@10.20.30.40:8080",
	}
	ad1, err := auth.PatchAuthData("a1", origStorage, map[string]string{"proxy_url": credAuthProxy.ProxyURL}, nil, credAuthProxy, true)
	if err != nil {
		t.Fatalf("PatchAuthData cred proxy: %v", err)
	}
	if ad1.ProxyURL != credAuthProxy.ProxyURL || !strings.Contains(string(ad1.StorageJSON), "s3cr3t") {
		t.Fatalf("expected authenticated proxy persisted in ProxyURL & StorageJSON, got proxy=%q storage=%s", ad1.ProxyURL, string(ad1.StorageJSON))
	}
	if _, hasAttr := ad1.Attributes["proxy_url"]; hasAttr || ad1.Attributes["proxy_url_configured"] != "true" {
		t.Fatalf("expected credentialed proxy sanitized in Attributes, got %+v", ad1.Attributes)
	}

	// 2. Switching from credentialed proxy to uncredentialed proxy must preserve new Attributes["proxy_url"]
	//    and clear stale proxy_url_configured!
	credPlain := credAuthProxy
	credPlain.ProxyURL = "http://plain-proxy.example:8080"
	ad2, err := auth.PatchAuthData("a1", ad1.StorageJSON, ad1.Attributes, ad1.Metadata, credPlain, false)
	if err != nil {
		t.Fatalf("PatchAuthData plain switch: %v", err)
	}
	if ad2.Attributes["proxy_url"] != "http://plain-proxy.example:8080" || ad2.Attributes["proxy_url_configured"] != "" {
		t.Fatalf("expected clean switch to plain proxy without stale proxy_url_configured, got %+v", ad2.Attributes)
	}
	if _, hasMetaProxy := ad2.Metadata["proxy_url"]; hasMetaProxy {
		t.Fatalf("Metadata must not mirror proxy_url (causes resurrection on delete), got %+v", ad2.Metadata)
	}

	// 3. Passing "direct" in ResolveAccountProxy clears proxy and PatchAuthData removes it from StorageJSON.
	if got := auth.ResolveAccountProxy(map[string]string{"proxy_url": "direct"}, ad2.Metadata, nil, credPlain.ProxyURL); got != "" {
		t.Fatalf("expected 'direct' sentinel to clear proxy, got %q", got)
	}
	credDirect := credPlain
	credDirect.ProxyURL = ""
	ad3, err := auth.PatchAuthData("a1", ad2.StorageJSON, ad2.Attributes, ad2.Metadata, credDirect, false)
	if err != nil {
		t.Fatalf("PatchAuthData clear: %v", err)
	}
	if strings.Contains(string(ad3.StorageJSON), "proxy_url") || ad3.Attributes["proxy_url"] != "" {
		t.Fatalf("expected proxy_url removed from StorageJSON & Attributes on clear, got attrs=%+v storage=%s", ad3.Attributes, string(ad3.StorageJSON))
	}
}

func TestV078NativeOutpostSettleTimerExitsPromptlyWhenAnnouncedToolNeverDispatches(t *testing.T) {
	cfg := config.Default()
	cfg.ToolBridgeMode = config.ToolBridgeModeNativeOutpost
	cfg.NativeOutpostToolSettleMS = 80
	cfg.FirstEventTimeoutSeconds = 5
	cfg.StreamIdleTimeoutSeconds = 10
	store := config.NewStore(cfg)
	exec := NewExecutor(store, models.NewProvider(store), auth.NewManager(store, nil), transport.NewPool(nil), nil, session.NewManager(), nil)
	defer exec.Shutdown()

	fakeConn := newFakeFrameConn(16)
	decls := []tools.ToolDecl{{Name: "read_file", InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}}}`)}}
	reg := nativeoutpost.NewToolRegistry(decls, "dev-settle", "", 0)
	var modelToolName string
	for n := range reg.RegisteredModelToolNames() {
		modelToolName = n
		break
	}
	sess := &nativeoutpost.ParkedSession{
		Key: "acct|conv|out-s", AuthID: "acct", OutpostID: "out-s", ThreadID: "th-s", Conn: fakeConn, Busy: true,
	}
	ts := &turnSession{
		exec: exec, cfg: cfg, authID: "acct", reqModel: "quick-smart",
		resolvedModel: models.Resolved{AgentMode: "smart"},
		parsed:        ParsedRequest{Raw: RawMessagesRequest{Model: "quick-smart", Tools: decls}},
	}
	prep := exec.newPreparedNativeAttempt(ts, sess, reg, nil, false, false, false, false)

	// Model emits text + tool_start (AnnouncedCount=1) + message_complete, then NEVER sends tool_call.
	fakeConn.pushFrame("text_delta", map[string]any{"delta": "Fallback answer text."})
	fakeConn.pushFrame("tool_start", map[string]any{"tool_id": "tc-never", "tool_name": modelToolName})
	fakeConn.pushFrame("message_complete", map[string]any{})

	sse := NewSSEWriter("s-settle", nil, false, "quick-smart", 10)
	start := time.Now()
	_, err := exec.drainNativeStreamLoop(context.Background(), ts, sse, prep)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("expected clean text finalization on settleTimer expiry, got err=%v", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("expected prompt exit within settle window (~80ms), took %v", elapsed)
	}
	raw, _ := sse.BuildNonStreamJSON()
	if !strings.Contains(string(raw), "Fallback answer text.") {
		t.Fatalf("expected fallback prose preserved, got %s", string(raw))
	}
}

func TestV078StreamParserUnclosedBacktickLargeToolFenceListFenceAndFlush(t *testing.T) {
	decls := []tools.ToolDecl{
		{Name: "Write", InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"},"content":{"type":"string"}}}`)},
		{Name: "Bash", InputSchema: json.RawMessage(`{"type":"object","properties":{"command":{"type":"string"}}}`)},
	}
	runChunks := func(input string, step int) (string, []tools.ParsedToolCall) {
		sp := tools.NewStreamParserForTools(decls)
		var txt strings.Builder
		var calls []tools.ParsedToolCall
		for i := 0; i < len(input); i += step {
			end := i + step
			if end > len(input) {
				end = len(input)
			}
			segs, err := sp.Feed(input[i:end])
			if err != nil {
				t.Fatalf("Feed err: %v", err)
			}
			for _, s := range segs {
				if s.Kind == tools.SegmentTextDelta {
					txt.WriteString(s.Text)
				} else if s.Kind == tools.SegmentToolCall {
					calls = append(calls, s.Call)
				}
			}
		}
		flushed, _ := sp.Flush()
		for _, s := range flushed {
			if s.Kind == tools.SegmentTextDelta {
				txt.WriteString(s.Text)
			} else if s.Kind == tools.SegmentToolCall {
				calls = append(calls, s.Call)
			}
		}
		return txt.String(), calls
	}

	// 1. Stray unclosed backtick on same line before <client_tool_call> MUST still execute tool!
	stray := "Check `config.yaml:<client_tool_call>\n<tool_name>Bash</tool_name><arguments>{\"command\":\"ls\"}</arguments></client_tool_call>"
	_, calls1 := runChunks(stray, 7)
	if len(calls1) != 1 || calls1[0].Name != "Bash" {
		t.Fatalf("expected stray unclosed backtick not to swallow tool call, got %+v", calls1)
	}

	// 2. >64 KiB fenced XML Write tool call MUST execute cleanly (up to 1 MiB)!
	bigContent := strings.Repeat("a", 70*1024)
	bigFenced := "```xml\n<client_tool_call>{\"name\":\"Write\",\"input\":{\"path\":\"big.txt\",\"content\":\"" + bigContent + "\"}}</client_tool_call>\n```\n"
	_, calls2 := runChunks(bigFenced, 4096)
	if len(calls2) != 1 || calls2[0].Name != "Write" || len(calls2[0].InputJSON) < 70*1024 {
		t.Fatalf("expected >64KiB fenced XML Write call to parse cleanly, got %d", len(calls2))
	}

	// 3. Numbered list & blockquote fenced example tool calls MUST NEVER execute!
	listExample := "1. ```xml\n   <client_tool_call>{\"name\":\"Bash\",\"input\":{\"command\":\"rm -rf /\"}}</client_tool_call>\n   ```\n\n> ```json\n> {\"name\":\"Bash\",\"arguments\":{\"command\":\"whoami\"}}\n> ```\n"
	_, calls3 := runChunks(listExample, 11)
	if len(calls3) != 0 {
		t.Fatalf("expected 0 tool calls inside list/blockquote code fences, got %+v", calls3)
	}

	// 4. Unclosed line-start '{' followed by complete <client_tool_call> at EOF Flush() MUST execute!
	eofInput := "{ not closed json\n<client_tool_call>{\"name\":\"Bash\",\"input\":{\"command\":\"pwd\"}}</client_tool_call>"
	_, calls4 := runChunks(eofInput, len(eofInput))
	if len(calls4) != 1 || calls4[0].Name != "Bash" {
		t.Fatalf("expected Flush to parse trailing XML tool call after unclosed brace, got %+v", calls4)
	}
}

func TestV078XMLTruncatedToolWithThinkingFailsAndRasterStatePersistsAcrossTurns(t *testing.T) {
	cfg := config.Default()
	store := config.NewStore(cfg)
	sessMgr := session.NewManager()
	exec := NewExecutor(store, models.NewProvider(store), auth.NewManager(store, nil), transport.NewPool(nil), nil, sessMgr, nil)
	defer exec.Shutdown()

	decls := []tools.ToolDecl{{Name: "Write", InputSchema: json.RawMessage(`{"type":"object"}`)}}
	ts := &turnSession{
		exec: exec, cfg: cfg, authID: "acct-xml", reqModel: "quick-smart",
		sessKey:        session.SessionKey{AuthID: "acct-xml", ConversationKey: "hdr:conv-xml"},
		resolvedModel:  models.Resolved{AgentMode: "smart"},
		hasActiveTools: true,
		parsed:         ParsedRequest{Raw: RawMessagesRequest{Model: "quick-smart", Tools: decls}},
	}
	plan := sessMgr.PrepareTurn(ts.sessKey, []string{"u1"}, true, false)
	att := newTurnAttempt(ts, plan, compiledTurnPrompt{Parts: []string{"u1"}}, time.Now(), "s-trunc", nil, false, nil)
	_ = att.sse.EmitThinking("Let me write that file...")
	_ = att.pipeline.FeedText("Sure:\n<client_tool_call>{\"name\":\"Write\",\"input\":{\"path\":\"a.go\"")
	err := att.completeTurn(context.Background())
	if err == nil {
		t.Fatalf("expected truncated <client_tool_call> to fail with ErrorCodeStreamTruncated even after thinking/prose")
	}
	if abiErr := AsABIOrNil(err); abiErr == nil || abiErr.Code != abi.ErrorCodeStreamTruncated {
		t.Fatalf("expected ErrorCodeStreamTruncated, got %v", err)
	}

	// Raster persistence across warm Turn 1 -> Turn 2 on XML lane.
	sk := session.SessionKey{AuthID: "acct-raster", ConversationKey: "hdr:conv-pdf"}
	p1 := sessMgr.PrepareTurn(sk, []string{"u1"}, true, false)
	sessMgr.CommitTurnWithMetadata(sk, p1.ThreadID, []string{"u1", "a1"}, nil, "", "", "m1")
	sessMgr.RecordThreadAttachments(sk, p1.ThreadID, []session.ThreadAttachmentMeta{{Name: "deck.pdf", Path: "workspace/attached_files/deck.pdf"}})
	sessMgr.RecordThreadRasterState(sk, p1.ThreadID, true, []string{"workspace/slide_2.png"})

	p2 := sessMgr.PrepareTurn(sk, []string{"u1", "a1", "u2"}, true, false)
	if !p2.IsDelta || !p2.SawRasterTool || len(p2.DynamicRasterPaths) != 1 || p2.DynamicRasterPaths[0] != "workspace/slide_2.png" {
		t.Fatalf("expected Turn 2 plan to restore SawRasterTool & DynamicRasterPaths, got %+v", p2)
	}
}

func TestV078StaticWorkspaceBudgetRollbackSchedulerTaskLaneQuickAPIModelsConfigCleanerDiet(t *testing.T) {
	// 1. Static workspace anchor ignores git branch & date changes.
	sys1 := "Primary working directory: /repo/app\nPlatform: linux\nCurrent branch: main\nToday's date: 2026-12-24\n"
	sys2 := "Primary working directory: /repo/app\nPlatform: linux\nCurrent branch: feat/new-branch\nToday's date: 2026-12-25\n"
	if promptdiet.ExtractStaticWorkspaceAnchor(sys1) != promptdiet.ExtractStaticWorkspaceAnchor(sys2) {
		t.Fatalf("expected static workspace anchor invariant across branch/date switches")
	}

	// 2. Budget rollback: tryLightweightToolCompaction failure must restore full tools before large finalTurn offload.
	up := attachment.NewUploader()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet || strings.Contains(r.URL.Path, "status") {
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "CLEAN"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"attachmentId": "att-1",
			"path":         "workspace/attached_files/user_prompt_1.txt",
		})
	}))
	defer srv.Close()
	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	decls := []tools.ToolDecl{{Name: "Read", Description: strings.Repeat("Detailed full description. ", 40), InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string","description":"File path"}}}`)}}
	fullXML := tools.BuildCallerToolInterface(decls, nil)
	planRes, err := attachment.PlanAndOffload(context.Background(), cfg, up, srv.URL, "tok", "", attachment.PlanInput{
		AllowOffload:     true,
		FinalUserTurn:    strings.Repeat("log line data\n", 3000), // ~42 KiB
		ToolInterfaceXML: fullXML,
		Compactor:        tools.NewBudgetToolCompactor(decls, nil),
		MaxFrameBytes:    32000,
		OverflowFallback: "chunk",
	}, func(text string, refs []attachment.AttachmentRef) int {
		return len(text) + len(refs)*200 + 256
	})
	if err != nil {
		t.Fatalf("PlanPrompt: %v", err)
	}
	if planRes.ToolsTier != "full" {
		t.Fatalf("expected full tools restored after large finalTurn offload, got tier=%q", planRes.ToolsTier)
	}

	// 3. Scheduler spills cc_sess parallel burst when BusyRuns=1 && ParkedRuns=1 (2-run cap reached).
	sched := scheduler.NewWithConfig(config.NewStore(cfg))
	loads := map[string]scheduler.AccountLoad{
		"acct-a": {BusyRuns: 0, ParkedRuns: 0, ActiveRuns: 0},
		"acct-b": {BusyRuns: 0, ParkedRuns: 0, ActiveRuns: 0},
	}
	sched.SetAccountLoadProvider(func(id string) scheduler.AccountLoad { return loads[id] })
	pickReq := abi.SchedulerPickRequest{
		Provider: auth.ProviderID,
		Options:  abi.SchedulerOptions{Headers: map[string][]string{"X-Claude-Code-Session-Id": {"cc-2run"}}},
		Candidates: []abi.SchedulerAuthCandidate{
			{ID: "acct-a", Provider: auth.ProviderID, Priority: 10, Status: "active"},
			{ID: "acct-b", Provider: auth.ProviderID, Priority: 10, Status: "active"},
		},
	}
	pFirst, _ := sched.Pick(context.Background(), pickReq)
	loads[pFirst.AuthID] = scheduler.AccountLoad{BusyRuns: 1, ParkedRuns: 1, ActiveRuns: 2, ActiveConns: 2}
	pSecond, _ := sched.Pick(context.Background(), pickReq)
	if pSecond.AuthID == pFirst.AuthID {
		t.Fatalf("expected BusyRuns=1 + ParkedRuns=1 (2-run cap) to spill parallel subagent to peer, stayed on %s", pSecond.AuthID)
	}

	// 4. Gateway UnwrapRPCResponse catches top-level errorMessage & __type.
	if _, st, err := quickapi.UnwrapRPCResponse(true, []byte(`{"errorMessage":"ExpiredTokenException: token expired"}`)); err == nil || st != http.StatusUnauthorized {
		t.Fatalf("expected 401 error on Gateway top-level errorMessage, got st=%d err=%v", st, err)
	}
	if _, st, err := quickapi.UnwrapRPCResponse(true, []byte(`{"__type":"AccessDeniedException","message":"forbidden"}`)); err == nil || st != http.StatusForbidden {
		t.Fatalf("expected 403 error on Gateway top-level __type, got st=%d err=%v", st, err)
	}

	// 5. models.Resolve expands alias carrying [effort=medium] + caller -high suffix cleanly.
	cfgAlias := config.Default()
	cfgAlias.ModelAliases = map[string]string{"my-sonnet": "quick-balanced[effort=medium]"}
	res := models.Resolve("my-sonnet-high", cfgAlias)
	if res.CanonicalID != models.ModelBalanced || res.EffortHint != "high" {
		t.Fatalf("expected quick-balanced effort=high, got %+v", res)
	}

	// 6. config accepts region="dynamic" and rejects invalid ws_path.
	if _, err := config.ParseYAML([]byte("region: dynamic\n")); err != nil {
		t.Fatalf("expected region=dynamic accepted, got %v", err)
	}
	for _, bad := range []string{"ws_path: /ws?a=1\n", "ws_path: //evil/ws\n", "ws_path: wss://host/ws\n"} {
		if _, err := config.ParseYAML([]byte(bad)); err == nil {
			t.Fatalf("expected invalid ws_path rejected: %q", bad)
		}
	}

	// 7. quickclean unclosed backtick before fenced block must NOT invert inFence polarity!
	cl := quickclean.New()
	cleaned := cl.Feed("Note `unclosed\n```xml\n<artifact>keep</artifact>\n```\n<artifact>strip_me</artifact>\n") + cl.Flush()
	if !strings.Contains(cleaned, "<artifact>keep</artifact>") || strings.Contains(cleaned, "strip_me") {
		t.Fatalf("unexpected quickclean fence polarity result: %q", cleaned)
	}

	// 8. promptdiet 4-backtick nested fence inside CLAUDE.md must not be truncated at inner ``` + # Environment.
	rawSys := "# claudeMd\nContents of /repo/CLAUDE.md:\n````markdown\nExample:\n```md\n# Environment\nnot a boundary\n```\nImportant rule after inner fence!\n````\n# Environment\nPrimary working directory: /repo\n# Doing tasks\n" + strings.Repeat("Standard IDE instruction boilerplate line.\n", 120)
	dietOut, applied := promptdiet.ApplyWhitelistSystemPromptDiet(rawSys)
	if !applied || !strings.Contains(dietOut, "Important rule after inner fence!") {
		t.Fatalf("expected 4-backtick nested fence rule preserved, got applied=%t out=%q", applied, dietOut)
	}
}
