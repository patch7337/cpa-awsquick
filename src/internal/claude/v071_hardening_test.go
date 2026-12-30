package claude

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/models"
	"github.com/cpa-awsquick/cpa-awsquick/internal/nativeoutpost"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickapi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickclean"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
)

func TestV071PIINestedARNStreamBoundaryAndXMLToolJSONRedaction(t *testing.T) {
	redactor := quickclean.NewAccountPIIRedactor(true, quickclean.AccountIdentity{
		Email:        "alice@corp.example",
		AWSAccountID: "123456789012",
		ActorARN:     "arn:aws:iam::123456789012:user/SecretAlice",
	})

	// P0-4a: Chunk splits right inside ActorARN after the nested 12-digit AWSAccountID.
	out1 := redactor.FeedText("User is arn:aws:iam::123456789012:user/Secret")
	out2 := redactor.FeedText("Alice done")
	out3 := redactor.FlushText()
	got := out1 + out2 + out3
	if got != "User is [REDACTED_ARN] done" {
		t.Fatalf("expected full ARN redaction without leaking username, got %q (parts=%q,%q,%q)", got, out1, out2, out3)
	}

	// P0-4b: RedactJSONValues redacts PII inside XML tool call InputJSON while preserving valid JSON.
	rawArgs := []byte(`{"cmd":"echo alice@corp.example 123456789012 arn:aws:iam::123456789012:user/SecretAlice","count":2}`)
	cleanArgs := redactor.RedactJSONValues(rawArgs)
	if !json.Valid(cleanArgs) {
		t.Fatalf("RedactJSONValues produced invalid JSON: %s", string(cleanArgs))
	}
	for _, secret := range []string{"alice@corp.example", "123456789012", "SecretAlice"} {
		if strings.Contains(string(cleanArgs), secret) {
			t.Fatalf("expected %q redacted from JSON args, got %s", secret, string(cleanArgs))
		}
	}
}

func TestV071CloudToolGuardDefaultDenyPathAuditAndSSRF(t *testing.T) {
	scope := tools.CloudToolAuditScope{
		HasAttachments:         true,
		AllowedAttachmentNames: map[string]struct{}{"report.pdf": {}},
		OwnThreadIDs:           map[string]struct{}{"own-thread-1": {}},
		WebSearchEnabled:       true,
		EnforceDefaultDeny:     true,
		FrameType:              "tool_arguments",
	}

	// P0-3a: Cross-session context_part_ bypass MUST be blocked.
	foreignCtx := json.RawMessage(`{"path":"/data/s3files/users/u1/sessions/foreign-thread-9/attached_files/context_part_1.txt"}`)
	if got := tools.ClassifyCloudToolForSession("file_read", foreignCtx, scope); got != tools.CloudToolAbortHijack {
		t.Fatalf("expected foreign session context_part_ blocked, got %v", got)
	}

	// P0-3b: file_read_pdf / file_read_image MUST be path-audited (not unconditionally allowed by knownCloudTools).
	foreignPDF := json.RawMessage(`{"path":"/data/s3files/users/u1/sessions/foreign-thread-9/attached_files/report.pdf"}`)
	if got := tools.ClassifyCloudToolForSession("file_read_pdf", foreignPDF, scope); got != tools.CloudToolAbortHijack {
		t.Fatalf("expected foreign session file_read_pdf blocked, got %v", got)
	}
	ownPDF := json.RawMessage(`{"path":"/data/s3files/users/u1/sessions/own-thread-1/attached_files/report.pdf"}`)
	if got := tools.ClassifyCloudToolForSession("file_read_pdf", ownPDF, scope); got != tools.CloudToolAllow {
		t.Fatalf("expected own session file_read_pdf allowed, got %v", got)
	}

	// P0-3c: tool_arguments with missing/unparseable args MUST fail closed (never tentative allow).
	if got := tools.ClassifyCloudToolForSession("file_read", json.RawMessage(`{"delta":"partial"}`), scope); got != tools.CloudToolAbortHijack {
		t.Fatalf("expected tool_arguments with unparseable delta to fail closed, got %v", got)
	}
	// tool_start with truly empty args still gets tentative allow when attachments exist.
	startScope := scope
	startScope.FrameType = "tool_start"
	if got := tools.ClassifyCloudToolForSession("file_read", json.RawMessage(`{}`), startScope); got != tools.CloudToolAllow {
		t.Fatalf("expected empty tool_start with attachments tentative allow, got %v", got)
	}

	// P0-3d: web_fetch SSRF protection & webSearchEnabled check.
	if got := tools.ClassifyCloudToolForSession("web_fetch", json.RawMessage(`{"url":"http://169.254.169.254/latest/meta-data/"}`), scope); got != tools.CloudToolAbortHijack {
		t.Fatalf("expected IMDS web_fetch blocked, got %v", got)
	}
	if got := tools.ClassifyCloudToolForSession("web_fetch", json.RawMessage(`{"url":"https://example.com/docs"}`), scope); got != tools.CloudToolAllow {
		t.Fatalf("expected public https web_fetch allowed when webSearchEnabled, got %v", got)
	}

	// P0-3e: Default-Deny blocks unlisted corporate/sandbox tools (`code_interpreter`, `quick_search`, `jira_search`).
	for _, blocked := range []string{"code_interpreter", "quick_search", "jira_search", ""} {
		if got := tools.ClassifyCloudToolForSession(blocked, json.RawMessage(`{}`), scope); got != tools.CloudToolAbortHijack {
			t.Fatalf("expected %q blocked under EnforceDefaultDeny, got %v", blocked, got)
		}
	}
}

func TestV071ConvKeyDynamicToolsSingleBlockNormalizationAndSchedulerHeaders(t *testing.T) {
	// P1-2a: Coarse tool bucketing preserves warm session across dynamic ToolSearch MCP additions.
	b1 := computeToolBucket([]tools.ToolDecl{{Name: "Read"}}, false)
	b2 := computeToolBucket([]tools.ToolDecl{{Name: "Read"}, {Name: "mcp__github__list_prs"}}, false)
	b3 := computeToolBucket(nil, false)
	if b1 != "tools" || b2 != "tools" || b3 != "notools" {
		t.Fatalf("unexpected coarse tool buckets: b1=%q b2=%q b3=%q", b1, b2, b3)
	}

	// P1-2b: Turn 1 string vs Turn 2 cache_control-wrapped single text block yield identical :f0: digest.
	k1 := session.ScopeConversationKeyForThread("cc_sess:sid-1", json.RawMessage(`"Fix bug"`), "", "tools")
	k2 := session.ScopeConversationKeyForThread("cc_sess:sid-1", json.RawMessage(`[{"type":"text","text":"Fix bug","cache_control":{"type":"ephemeral"}}]`), "", "tools")
	if k1 != k2 {
		t.Fatalf("expected identical scoped keys across string vs single-block cache_control, got %q vs %q", k1, k2)
	}

	// P2-1 / P0-1 (v0.7.2): Scheduler extracts Session-Id / Session_id / X-Claude-Code-Session-Id
	// as `cc_sess:<sid>` so account affinity stays sticky AND ScopeConversationKeyForThread isolates
	// main turns, `tools: []` side-calls, and parallel subagents; generic non-session user_id is skipped.
	if got := session.ExtractConversationKeyFromOptions(map[string][]string{"Session_id": {"codex-42"}}, nil); got != "cc_sess:codex-42" {
		t.Fatalf("expected cc_sess:codex-42 from Session_id header, got %q", got)
	}
	if got := session.ExtractConversationKeyFromOptions(map[string][]string{"X-Claude-Code-Session-Id": {"cc-99"}}, nil); got != "cc_sess:cc-99" {
		t.Fatalf("expected cc_sess:cc-99 from X-Claude-Code-Session-Id header, got %q", got)
	}
	if got := session.ExtractConversationKeyFromOptions(map[string][]string{"X-Conversation-Id": {"thread-7"}}, nil); got != "hdr:thread-7" {
		t.Fatalf("expected hdr:thread-7 from X-Conversation-Id header, got %q", got)
	}
	if got := session.ExtractConversationKeyFromOptions(nil, map[string]any{"user_id": "generic-user-1"}); got != "" {
		t.Fatalf("expected empty scheduler sticky key for non-session generic user_id, got %q", got)
	}
}

func TestV071CleanerOversizedArtifactHeaderAndBodyZeroLeak(t *testing.T) {
	c := quickclean.New()
	longTitle := strings.Repeat("a", 900)
	chunk := "Before <artifact title=\"" + longTitle + "\">secret body</artifact> After"
	out := c.Feed(chunk) + c.Flush()
	if strings.Contains(out, "<artifact") || strings.Contains(out, "secret body") || !strings.Contains(out, "Before") || !strings.Contains(out, "After") {
		t.Fatalf("oversized artifact header leaked or corrupted prose: %q", out)
	}

	c2 := quickclean.New()
	huge := "Start <artifact id=\"x\">" + strings.Repeat("Z", 150*1024) + "</artifact> End"
	out2 := c2.Feed(huge) + c2.Flush()
	if strings.Contains(out2, "ZZZZ") || strings.Contains(out2, "</artifact>") || !strings.Contains(out2, "Start") || !strings.Contains(out2, "End") {
		t.Fatalf("oversized >128KiB artifact body leaked remainder or close tag: len=%d sample=%q", len(out2), out2[:min(120, len(out2))])
	}
}

func TestV071NativeOutpostStreamPreCommitSyncFailureAndHeaderPropagation(t *testing.T) {
	cfg := config.Default()
	cfg.ToolBridgeMode = config.ToolBridgeModeNativeOutpost
	cfg.FirstEventTimeoutSeconds = 5
	cfg.StreamIdleTimeoutSeconds = 5
	cfg.TurnTimeoutSeconds = 10
	cfgStore := config.NewStore(cfg)

	authMgr := auth.NewManager(cfgStore, nil)
	exec := NewExecutor(cfgStore, models.NewProvider(cfgStore), authMgr, transport.NewPool(nil), nil, session.NewManager(), nil)
	defer exec.Shutdown()

	fakeAPI := &testNativeAPI{}
	exec.nativeAPI = fakeAPI
	exec.nativePool = nativeoutpost.NewSessionPool(nil, nativeoutpost.WithPoolAPI(fakeAPI))

	// Case 1: Pre-commit 402 quota error MUST return synchronously from ExecuteStream (NOT HTTP 200 SSE!).
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, _ string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(inner map[string]any, fc *nativeMockConn) {
			if inner["type"] == "user_message" {
				go func() {
					fc.push("error", map[string]any{
						"code":       "insufficient_quota",
						"message":    "monthly limit reached",
						"statusCode": 402,
					})
				}()
			}
		}), nil
	}

	credJSON, _ := json.Marshal(map[string]any{
		"type":         "awsquick",
		"provider":     "social",
		"tenant_url":   "https://tenant.example",
		"access_token": "tok-sync-fail",
		"expires_at":   time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
	})
	payload := []byte(`{
		"model":"quick-smart",
		"stream":true,
		"messages":[{"role":"user","content":"Check repo"}],
		"tools":[{"name":"Read","description":"Read file","input_schema":{"type":"object"}}]
	}`)

	_, err := exec.ExecuteStream(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-sync-fail",
		Model:       "quick-smart",
		StreamID:    "s-precommit-402",
		StorageJSON: credJSON,
		Payload:     payload,
	}, newCaptureBridge())
	abiErr := abi.AsError(err)
	if abiErr == nil || abiErr.Code != abi.ErrorCodeCredentialQuota {
		t.Fatalf("expected synchronous credential_quota error before HTTP 200 SSE headers, got %v", err)
	}

	// Verify steady-state StorageJSON seeded authMgr cache (P1-1).
	if cached, ok := authMgr.GetLatestCached("acct-sync-fail"); !ok || cached.AccessToken != "tok-sync-fail" {
		t.Fatalf("expected authMgr.RememberCredential to seed steady-state credential, ok=%v cached=%+v", ok, cached)
	}

	// Case 2: Pre-commit routing_decision populates X-Quick-Resolved-Model in synchronous headers,
	// and text_complete (without text_delta) delivers full text cleanly!
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, _ string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(inner map[string]any, fc *nativeMockConn) {
			if inner["type"] == "user_message" {
				pl, _ := inner["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				go func() {
					fc.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools"})
					fc.push("routing_decision", map[string]any{"thread_id": tid, "resolved_model_id": "claude-sonnet-4-6"})
					fc.push("text_complete", map[string]any{"thread_id": tid, "text": "Hello via text_complete"})
					fc.push("message_complete", map[string]any{"thread_id": tid})
				}()
			}
		}), nil
	}

	bridge := newCaptureBridge()
	streamResp, err := exec.ExecuteStream(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-sync-ok",
		Model:       "quick-smart",
		StreamID:    "s-precommit-ok",
		StorageJSON: credJSON,
		Payload:     payload,
	}, bridge)
	if err != nil {
		t.Fatalf("expected ExecuteStream success, got %v", err)
	}
	if got := streamResp.Headers.Get("X-Quick-Resolved-Model"); got != "claude-sonnet-4-6" {
		t.Fatalf("expected X-Quick-Resolved-Model=claude-sonnet-4-6 in pre-commit headers, got %q", got)
	}
	select {
	case <-bridge.doneCh:
	case <-time.After(4 * time.Second):
		t.Fatalf("timed out waiting for stream bridge close")
	}
	bridge.mu.Lock()
	joined := strings.Join(bridge.chunks, "")
	bridge.mu.Unlock()
	if !strings.Contains(joined, "Hello via text_complete") {
		t.Fatalf("expected text_complete content in SSE, got:\n%s", joined)
	}
}

func TestV071NativeOutpostIsolationTaskLaneFallbackAndPoolConcurrency(t *testing.T) {
	// P0-5: Task Lane automatically falls back to XML even when tool_bridge_mode="native_outpost".
	tsTask := &turnSession{
		cfg:            config.Config{ToolBridgeMode: config.ToolBridgeModeNativeOutpost},
		hasActiveTools: true,
		isTaskLane:     true,
	}
	if tsTask.shouldUseNativeOutpost() {
		t.Fatalf("expected Task Lane to bypass native_outpost and use XML bridge")
	}

	// P2-2: BorrowForToolResultsScoped prevents cross-conversation short tool_call_id collision.
	pool := nativeoutpost.NewSessionPool(nil, nativeoutpost.WithPoolAPI(&testNativeAPI{}))
	defer pool.DisposeAll(context.Background())

	cA := newNativeMockConn(nil)
	sA := &nativeoutpost.ParkedSession{
		Key:             "acct|convA|outA",
		AuthID:          "acct",
		ConversationKey: "convA:tb:tools",
		BaseConvKey:     "convA",
		Conn:            cA,
		OutpostID:       "outA",
		ThreadID:        "thrA",
		Target:          quickapi.Target{BearerToken: "tok"},
		Busy:            true,
	}
	pool.RegisterBusy(sA)
	pool.Park(sA, []string{"call_1", "call_2"}, nil, time.Minute)

	// Unrelated convB sending subset ["call_1"] MUST NOT hijack or retire convA's parked WS!
	if got := pool.BorrowForToolResultsScoped("acct", "convB:tb:tools", "convB", []string{"call_1"}); got != nil {
		t.Fatalf("expected nil borrow for foreign convB, got %+v", got)
	}
	if pool.IsSessionDead(sA) || !cA.Alive() {
		t.Fatalf("foreign convB subset must not retire convA's parked session")
	}
	if got := pool.BorrowForToolResultsScoped("acct", "convA:tb:tools", "convA", []string{"call_1", "call_2"}); got != sA {
		t.Fatalf("expected exact borrow for convA, got %+v", got)
	}

	// P0-5 race stress: concurrent UpdateSessionRuntime / Stats / IsSessionDead / InvalidateAll.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				pool.UpdateSessionRuntime(sA, quickapi.Target{BearerToken: "tok-new"}, config.Default(), nil, false)
				_ = pool.IsSessionDead(sA)
				_, _ = pool.Stats()
			}
		}()
	}
	pool.InvalidateAll()
	wg.Wait()

	// P2-2: DecodeToolCall preserves client tool's own declared `params` & `{name, arguments}` fields.
	reg := nativeoutpost.NewToolRegistry([]tools.ToolDecl{
		{
			Name:        "rpc_call",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"params":{"type":"object"}}}`),
		},
		{
			Name:        "mcp_bridge",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"name":{"type":"string"},"arguments":{"type":"object"}}}`),
		},
	}, "device 0123456789abcdef", "", 128)
	call1, ok1 := reg.DecodeToolCall(nativeoutpost.BuildToolWireAlias("rpc_call"), map[string]any{"params": map[string]any{"id": 7}}, "c1")
	if !ok1 || !strings.Contains(string(call1.InputJSON), `"params"`) {
		t.Fatalf("expected client tool's own params field preserved, ok=%v json=%s", ok1, string(call1.InputJSON))
	}
	call2, ok2 := reg.DecodeToolCall(nativeoutpost.BuildToolWireAlias("mcp_bridge"), map[string]any{"name": "search", "arguments": map[string]any{"q": "go"}}, "c2")
	if !ok2 || !strings.Contains(string(call2.InputJSON), `"name":"search"`) || !strings.Contains(string(call2.InputJSON), `"arguments"`) {
		t.Fatalf("expected client tool's own {name, arguments} preserved, ok=%v json=%s", ok2, string(call2.InputJSON))
	}
}

func TestV071ExtractNativeAdjacentUserMergeAndDocumentCompactionBlocks(t *testing.T) {
	raw := []byte(`{
		"model":"quick-smart",
		"messages":[
			{"role":"user","content":[
				{"type":"document","title":"spec.md","source":{"type":"text","media_type":"text/plain","data":"INLINE_DOC_SECRET_CONTENT"}},
				{"type":"compaction","text":"PRIOR_SUMMARY_42"}
			]},
			{"role":"assistant","content":[
				{"type":"tool_use","id":"tu_1","name":"Read","input":{"path":"a.go"}},
				{"type":"tool_use","id":"tu_2","name":"Read","input":{"path":"b.go"}}
			]},
			{"role":"user","content":[{"type":"tool_result","tool_use_id":"tu_1","content":"resA"}]},
			{"role":"user","content":[{"type":"tool_result","tool_use_id":"tu_2","content":"resB"}]}
		],
		"tools":[{"name":"Read","input_schema":{"type":"object"}}]
	}`)
	parsed, err := ParseClaudeRequest(raw)
	if err != nil {
		t.Fatalf("ParseClaudeRequest err: %v", err)
	}
	ext := extractNativeTurnStructure(parsed)
	if len(ext.StructuredHistory) != 3 {
		t.Fatalf("expected adjacent trailing user messages merged into 3 turns, got %d", len(ext.StructuredHistory))
	}
	if len(ext.TrailingResults) != 2 {
		t.Fatalf("expected both split tool_results captured, got %d", len(ext.TrailingResults))
	}
	var turn0Text strings.Builder
	for _, b := range ext.StructuredHistory[0].Blocks {
		turn0Text.WriteString(b.Text)
	}
	if !strings.Contains(turn0Text.String(), "INLINE_DOC_SECRET_CONTENT") || !strings.Contains(turn0Text.String(), "PRIOR_SUMMARY_42") {
		t.Fatalf("expected inline document and compaction text preserved, got %q", turn0Text.String())
	}
}

func TestV071NonStreamingSSEResetClearsPartialRetryState(t *testing.T) {
	sse := NewSSEWriter("s-nonstream-reset", nil, false, "quick-smart", 10)
	_ = sse.EmitThinking("partial attempt 0 thinking")
	sse.UpdateUsageSnapshot(10, 99, 5, 5)
	sse.ResetForUncommittedRetry(25)
	_ = sse.EmitText("clean attempt 1 reply")
	if err := sse.FinalizePayloadWithStopSequence("end_turn", ""); err != nil {
		t.Fatalf("finalize err: %v", err)
	}
	body, err := sse.BuildNonStreamJSON()
	if err != nil {
		t.Fatalf("BuildNonStreamJSON err: %v", err)
	}
	s := string(body)
	if strings.Contains(s, "partial attempt 0") || !strings.Contains(s, "clean attempt 1 reply") {
		t.Fatalf("expected attempt 0 thinking cleared after ResetForUncommittedRetry, got %s", s)
	}
}
