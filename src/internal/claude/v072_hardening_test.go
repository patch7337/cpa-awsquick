package claude

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/eventstream"
	"github.com/cpa-awsquick/cpa-awsquick/internal/models"
	"github.com/cpa-awsquick/cpa-awsquick/internal/nativeoutpost"
	"github.com/cpa-awsquick/cpa-awsquick/internal/promptdiet"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickclean"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tasklane"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
)

func TestV072SessionHeadersScopedIsolation(t *testing.T) {
	// P0-1: Claude Code v2.1+ session headers map to cc_sess:<sid> so ScopeConversationKeyForThread
	// isolates main turns, tools:[] side-calls, and parallel subagents sharing one CLI session.
	hdr := http.Header{"X-Claude-Code-Session-Id": {"cli-sess-1"}}
	kMainBase := session.ResolveConversationKey(hdr, nil, []byte(`{"messages":[{"role":"user","content":"Fix auth bug"}]}`))
	if kMainBase != "cc_sess:cli-sess-1" {
		t.Fatalf("expected cc_sess:cli-sess-1, got %q", kMainBase)
	}
	mainScoped := session.ScopeConversationKeyForThread(kMainBase, json.RawMessage(`"Fix auth bug"`), "", "tools")
	sideScoped := session.ScopeConversationKeyForThread(kMainBase, json.RawMessage(`"Generate a title"`), "", "notools")
	subagentScoped := session.ScopeConversationKeyForThread(kMainBase, json.RawMessage(`"Search test files"`), "", "tools")
	if mainScoped == sideScoped || mainScoped == subagentScoped || sideScoped == subagentScoped {
		t.Fatalf("expected distinct scoped keys for main/side/subagent, got main=%q side=%q sub=%q", mainScoped, sideScoped, subagentScoped)
	}

	// Thread-level header X-Conversation-Id retains hdr:<id> semantics without f0/tb scoping.
	threadKey := session.ResolveConversationKey(http.Header{"X-Conversation-Id": {"conv-9"}}, nil, nil)
	if threadKey != "hdr:conv-9" {
		t.Fatalf("expected hdr:conv-9, got %q", threadKey)
	}
	if got := session.ScopeConversationKeyForThread(threadKey, json.RawMessage(`"Hello"`), "", "tools"); got != "hdr:conv-9" {
		t.Fatalf("expected thread-level hdr key unchanged, got %q", got)
	}
}

func TestV072NativeOutpostMessageStartDoesNotCommitPreCommitGate(t *testing.T) {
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

	credJSON, _ := json.Marshal(map[string]any{
		"type":         "awsquick",
		"provider":     "social",
		"tenant_url":   "https://tenant.example",
		"access_token": "tok-v072-precommit",
		"expires_at":   time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
	})
	payload := []byte(`{
		"model":"quick-smart",
		"stream":true,
		"messages":[{"role":"user","content":"Check repo"}],
		"tools":[{"name":"Read","description":"Read file","input_schema":{"type":"object"}}]
	}`)

	// Case 1: message_start arrives BEFORE error(402) -> ExecuteStream MUST STILL fail synchronously before HTTP 200!
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, _ string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(inner map[string]any, fc *nativeMockConn) {
			if inner["type"] == "user_message" {
				pl, _ := inner["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				go func() {
					fc.push("message_start", map[string]any{"thread_id": tid})
					fc.push("error", map[string]any{
						"thread_id":  tid,
						"code":       "insufficient_quota",
						"message":    "daily quota exceeded",
						"statusCode": 402,
					})
				}()
			}
		}), nil
	}
	_, err := exec.ExecuteStream(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-v072-ms-402",
		Model:       "quick-smart",
		StreamID:    "s-v072-ms-402",
		StorageJSON: credJSON,
		Payload:     payload,
	}, newCaptureBridge())
	if abiErr := abi.AsError(err); abiErr == nil || abiErr.Code != abi.ErrorCodeCredentialQuota {
		t.Fatalf("expected synchronous credential_quota after message_start, got %v", err)
	}

	// Case 2: message_start arrives BEFORE routing_decision & native tool_start (with omitted aqe_preload_complete)
	// -> X-Quick-Resolved-Model MUST be populated AND registered native tool confirms preload without retries!
	dialCount := 0
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, _ string) (nativeoutpost.Conn, error) {
		dialCount++
		return newNativeMockConn(func(inner map[string]any, fc *nativeMockConn) {
			if inner["type"] == "user_message" {
				pl, _ := inner["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				outpostID, _ := pl["outpostId"].(string)
				devName := nativeoutpost.DeriveOutpostDeviceName(tid)
				reg := nativeoutpost.NewToolRegistry([]tools.ToolDecl{{Name: "Read"}}, devName, "", nativeoutpost.MaxNativeOutpostTools)
				var wireName string
				for n := range reg.RegisteredModelToolNames() {
					wireName = n
					break
				}
				go func() {
					fc.push("message_start", map[string]any{"thread_id": tid, "resolved_model_id": "claude-opus-4-6"})
					fc.push("tool_start", map[string]any{"thread_id": tid, "tool_id": "tc-1", "tool_name": wireName})
					fc.push("tool_call", map[string]any{
						"thread_id":    tid,
						"outpost_id":   outpostID,
						"tool_call_id": "tc-1",
						"tool_name":    wireName,
						"arguments":    map[string]any{"path": "README.md"},
						"_quickwork":   map[string]any{"offload_session_id": tid},
					})
					fc.push("turn_usage", map[string]any{"thread_id": tid, "input_tokens": 100, "output_tokens": 20})
				}()
			}
		}), nil
	}
	bridge := newCaptureBridge()
	resp, err := exec.ExecuteStream(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-v072-ms-ok",
		Model:       "quick-smart",
		StreamID:    "s-v072-ms-ok",
		StorageJSON: credJSON,
		Payload:     payload,
	}, bridge)
	if err != nil {
		t.Fatalf("expected ExecuteStream success when native tool fires without aqe_preload_complete, got %v", err)
	}
	if dialCount != 1 {
		t.Fatalf("expected zero wasted preload retries when registered native tool fired, dialCount=%d", dialCount)
	}
	if got := resp.Headers.Get("X-Quick-Resolved-Model"); got != "claude-opus-4-6" {
		t.Fatalf("expected X-Quick-Resolved-Model=claude-opus-4-6 extracted from message_start, got %q", got)
	}
	select {
	case <-bridge.doneCh:
	case <-time.After(4 * time.Second):
		t.Fatalf("timed out waiting for stream close")
	}
}

func TestV072CloudToolGuardDynamicRasterMetaLoaderAndSSRF(t *testing.T) {
	// P0-3: Extract dynamic raster PNG paths from file_get_page_raster tool_result and allow file_read_image.
	ownIDs := map[string]struct{}{"sid-own-1": {}}
	rasterResult := json.RawMessage(`{"result":"Rendered page 1 to /data/s3files/users/u1/sessions/sid-own-1/rasters/page_1.png and workspace/rasters/page_2.png"}`)
	paths := tools.ExtractSafeSameSessionRasterPaths(rasterResult, ownIDs)
	if len(paths) != 2 {
		t.Fatalf("expected 2 extracted raster paths, got %v", paths)
	}
	dynSet := make(map[string]struct{}, len(paths))
	for _, p := range paths {
		dynSet[p] = struct{}{}
	}
	scope := tools.CloudToolAuditScope{
		HasAttachments:         true,
		AllowedAttachmentNames: map[string]struct{}{"report [final].pdf": {}},
		DynamicRasterPaths:     dynSet,
		SawRasterTool:          true,
		OwnThreadIDs:           ownIDs,
		NativeToolResultNames:  map[string]struct{}{"device_abc_tool_read": {}},
		WebSearchEnabled:       true,
		EnforceDefaultDeny:     true,
		FrameType:              "tool_arguments",
	}

	if got := tools.ClassifyCloudToolForSession("file_read_image", json.RawMessage(`{"path":"/data/s3files/users/u1/sessions/sid-own-1/rasters/page_1.png"}`), scope); got != tools.CloudToolAllow {
		t.Fatalf("expected own-session dynamic raster PNG allowed for file_read_image, got %v", got)
	}
	if got := tools.ClassifyCloudToolForSession("file_read_image", json.RawMessage(`{"path":"/data/s3files/users/u1/sessions/sid-foreign-9/rasters/page_1.png"}`), scope); got != tools.CloudToolAbortHijack {
		t.Fatalf("expected foreign-session raster PNG blocked, got %v", got)
	}
	// Bracketed legitimate filename must pass when in AllowedAttachmentNames.
	if got := tools.ClassifyCloudToolForSession("file_read_pdf", json.RawMessage(`{"path":"workspace/attached_files/Report [Final].pdf"}`), scope); got != tools.CloudToolAllow {
		t.Fatalf("expected Report [Final].pdf allowed, got %v", got)
	}

	// P1-2: load_skill / load_tools on bare tool_start (`{"id":"tc1","name":"load_skill"}`) MUST NOT fail on top-level "name".
	startScope := scope
	startScope.FrameType = "tool_start"
	if got := tools.ClassifyCloudToolForSession("load_skill", json.RawMessage(`{"id":"tc1","name":"load_skill"}`), startScope); got != tools.CloudToolAllow {
		t.Fatalf("expected bare load_skill tool_start tentative allow, got %v", got)
	}
	// Stringified JSON arguments wrapping {"params":{"path":...}} must unwrap cleanly.
	nestedArgs := json.RawMessage(`{"tool_name":"file_read","arguments":"{\"params\":{\"path\":\"workspace/attached_files/Report [Final].pdf\"}}"}`)
	if got := tools.ClassifyCloudToolForSession("file_read", nestedArgs, scope); got != tools.CloudToolAllow {
		t.Fatalf("expected nested stringified params path allowed, got %v", got)
	}
	// ripgrep follow=true must be blocked.
	if got := tools.ClassifyCloudToolForSession("ripgrep", json.RawMessage(`{"path":"workspace/attached_files","pattern":"foo","follow":true}`), scope); got != tools.CloudToolAbortHijack {
		t.Fatalf("expected ripgrep follow:true blocked, got %v", got)
	}

	// P0-4: Non-canonical IPv4, 0.0.0.0/8, and IPv6 NAT64/6to4 must be blocked in web_fetch.
	for _, badURL := range []string{
		"http://169.254.43518/latest/meta-data/",
		"http://0251.0376.0251.0376/latest/meta-data/",
		"http://0xa9.0xfe.0xa9.0xfe/latest/meta-data/",
		"http://127.1:8080/",
		"http://0.0.0.1/",
		"http://[64:ff9b::a9fe:a9fe]/latest/meta-data/",
		"http://[2002:a9fe:a9fe::1]/",
	} {
		pl, _ := json.Marshal(map[string]any{"url": badURL})
		if got := tools.ClassifyCloudToolForSession("web_fetch", pl, scope); got != tools.CloudToolAbortHijack {
			t.Fatalf("expected SSRF URL %q blocked, got %v", badURL, got)
		}
	}
	// Fail-closed on proxy DNS resolution failure.
	if !transport.IsDisallowedRemoteHost(context.Background(), "nonexistent-internal-host-v072.invalid", "http://127.0.0.1:8080") {
		t.Fatalf("expected IsDisallowedRemoteHost to fail closed on DNS failure even with proxy")
	}
}

func TestV072SanitizerLinearPerfModelsAuthPIICBORAndTaskLane(t *testing.T) {
	// P1-1: 300KB single-line payload + <system-reminder> must complete in O(n) (<200ms, not O(L^2) OOM).
	hugeLine := strings.Repeat("a", 300_000) + "<system-reminder>System prompt hint</system-reminder>"
	t0 := time.Now()
	out := promptdiet.SanitizeInlineSystemReminders(hugeLine)
	if elapsed := time.Since(t0); elapsed > 500*time.Millisecond {
		t.Fatalf("SanitizeInlineSystemReminders took too long (%s); possible O(L^2) regression", elapsed)
	}
	if !strings.Contains(out, "System prompt hint") {
		t.Fatalf("expected sanitized output to preserve content")
	}

	// P1-3: models.Resolve effort suffixes on quick-opus55 / quick-balanced / quick-smart.
	resOpusHigh := models.Resolve("quick-opus55-high", config.Default())
	if resOpusHigh.CanonicalID != models.ModelOpus55 || !resOpusHigh.IsTaskLane() || resOpusHigh.EffortHint != "high" {
		t.Fatalf("unexpected quick-opus55-high resolution: %+v", resOpusHigh)
	}
	resBalLow := models.Resolve("quick-balanced-low", config.Default())
	if resBalLow.CanonicalID != models.ModelBalanced || resBalLow.AgentMode != "balanced" || resBalLow.EffortHint != "low" {
		t.Fatalf("unexpected quick-balanced-low resolution: %+v", resBalLow)
	}

	// P1-4 & P1-5: EffectiveTokenEndpoint prioritizes Enterprise TokenEndpoint; ToAuthData omits credentialed proxy_url from Attributes;
	// PreferNewerCached does NOT overwrite newer on-disk credential with zero-LastRefresh seed.
	cfg := config.Default()
	cfg.OAuthOIDCBaseURL = "https://oidc.us-east-1.amazonaws.com"
	entCred := auth.Credential{
		Provider:      config.OAuthProviderEnterprise,
		TokenEndpoint: "https://idp.corp.example/oauth2/token",
		AccessToken:   "ent-tok",
		ProxyURL:      "http://alice:supersecret@proxy.example:8080",
	}
	if ep := entCred.EffectiveTokenEndpoint(cfg); ep != "https://idp.corp.example/oauth2/token" {
		t.Fatalf("expected Enterprise TokenEndpoint to win over OAuthOIDCBaseURL, got %q", ep)
	}
	ad, err := entCred.ToAuthData("acct-ent-1", "acct-ent-1.json")
	if err != nil {
		t.Fatalf("ToAuthData failed: %v", err)
	}
	if strings.Contains(ad.Attributes["proxy_url"], "supersecret") {
		t.Fatalf("expected proxy password omitted from Attributes, got %q", ad.Attributes["proxy_url"])
	}

	mgr := auth.NewManager(config.NewStore(cfg), nil)
	defer mgr.Shutdown()
	now := time.Now().UTC()
	mgr.RememberCredential("acct-cache", auth.Credential{
		AccessToken: "old-seed-tok",
		ExpiresAt:   now.Add(40 * time.Minute),
	})
	onDiskNew := auth.Credential{
		AccessToken: "new-disk-tok",
		ExpiresAt:   now.Add(40 * time.Minute),
		LastRefresh: now.Add(-1 * time.Minute),
	}
	picked, usedCache := mgr.PreferNewerCached("acct-cache", onDiskNew, now)
	if usedCache || picked.AccessToken != "new-disk-tok" {
		t.Fatalf("expected on-disk newer credential to win over zero-LastRefresh seed, usedCache=%v tok=%q", usedCache, picked.AccessToken)
	}

	// P1-7: AccountPIIRedactor preserves int64 precision, avoids HTML escaping, redacts numeric AccountID & map keys,
	// matches non-ASCII uppercase ARN, and supports dynamic UpdateIdentity.
	red := quickclean.NewAccountPIIRedactor(true, quickclean.AccountIdentity{
		ActorARN: "arn:aws:iam::123456789012:user/Özgür",
	})
	red.UpdateIdentity(quickclean.AccountIdentity{
		Email:        "pool@corp.example",
		AWSAccountID: "123456789012",
	})
	if got := red.FeedText("ARN: arn:aws:iam::123456789012:user/Özgür") + red.FlushText(); got != "ARN: [REDACTED_ARN]" {
		t.Fatalf("expected non-ASCII uppercase ARN redacted, got %q", got)
	}
	rawJSON := []byte(`{"big_id":9007199254740993,"acct":123456789012,"cmd":"a && b > c","accounts":{"123456789012":"pool@corp.example"}}`)
	cleanJSON := string(red.RedactJSONValues(rawJSON))
	if !strings.Contains(cleanJSON, "9007199254740993") {
		t.Fatalf("expected int64 precision preserved, got %s", cleanJSON)
	}
	if strings.Contains(cleanJSON, `\u0026`) || strings.Contains(cleanJSON, `\u003e`) {
		t.Fatalf("expected HTML escaping disabled, got %s", cleanJSON)
	}
	if strings.Contains(cleanJSON, "123456789012") || strings.Contains(cleanJSON, "pool@corp.example") {
		t.Fatalf("expected numeric AccountID, map key, and email redacted, got %s", cleanJSON)
	}

	// P2-1: ChunkAssembler.Reset releases stale fragments so subsequent chunked frames succeed.
	asm := transport.NewChunkAssembler()
	_, _, _, _ = asm.Feed(transport.Frame{
		Type:    "_chunked_frame",
		Payload: json.RawMessage(`{"chunk_id":"stale-1","total_chunks":2,"chunk_index":0,"data":"abc"}`),
	})
	asm.Reset()
	full, handled, completed, err := asm.Feed(transport.Frame{
		Type:    "_chunked_frame",
		Payload: json.RawMessage(`{"chunk_id":"fresh-1","total_chunks":1,"chunk_index":0,"data":"{\"type\":\"text_delta\",\"payload\":{\"delta\":\"hi\"}}"}`),
	})
	if err != nil || !handled || !completed || full.Type != "text_delta" {
		t.Fatalf("expected clean assembly after Reset, full=%+v handled=%v completed=%v err=%v", full, handled, completed, err)
	}

	// P2-2: CBOR excessive item count rejected without huge preallocation; nested tool_result depth capped.
	hugeCBOR := append([]byte{0x9a, 0x00, 0x02, 0x00, 0x00}, make([]byte, 131072)...)
	if _, err := eventstream.DecodeCBOR(hugeCBOR); err == nil {
		t.Fatalf("expected CBOR decoder to reject >65536 items")
	}
	deep := `{"type":"text","text":"leaf"}`
	for i := 0; i < 8; i++ {
		deep = `{"type":"tool_result","tool_use_id":"t1","content":[` + deep + `]}`
	}
	deepReq := `{"model":"quick-smart","messages":[{"role":"user","content":[` + deep + `]}]}`
	if _, err := ParseClaudeRequest([]byte(deepReq)); err == nil {
		t.Fatalf("expected deeply nested tool_result (>4) rejected")
	}

	// P3-2: config.ParseYAML rejects non-loopback http:// even with allow_insecure_local_tls=true.
	if _, err := config.ParseYAML([]byte("allow_insecure_local_tls: true\ntenant_url: http://remote.example.com\n")); err == nil {
		t.Fatalf("expected non-loopback http tenant_url rejected even with allow_insecure_local_tls=true")
	}
}

func TestV072NativeBaseConvKeyAndThinkingSuppression(t *testing.T) {
	if got := tasklane.FormatAnchorName("cpa-opus-anchor", "high"); got != "cpa-opus-anchor-high" {
		t.Fatalf("unexpected anchor name: %q", got)
	}
	// Verify nativeBaseConvKey invariance across dynamic system prompt changes (P1-6).
	p1, err := ParseClaudeRequest([]byte(`{"model":"quick-smart","system":"Time: 10:00","messages":[{"role":"user","content":"Inspect bug"}]}`))
	if err != nil {
		t.Fatalf("parse p1: %v", err)
	}
	p2, err := ParseClaudeRequest([]byte(`{"model":"quick-smart","system":"Time: 10:05","messages":[{"role":"user","content":"Inspect bug"}]}`))
	if err != nil {
		t.Fatalf("parse p2: %v", err)
	}
	ts1 := &turnSession{parsed: p1, convKey: session.ResolveConversationKeyFromParsed(nil, nil, p1.ConversationFields())}
	ts2 := &turnSession{parsed: p2, convKey: session.ResolveConversationKeyFromParsed(nil, nil, p2.ConversationFields())}
	if ts1.convKey == ts2.convKey {
		t.Fatalf("expected raw hash convKeys to differ when system prompt changes")
	}
	if ts1.nativeBaseConvKey() != ts2.nativeBaseConvKey() {
		t.Fatalf("expected nativeBaseConvKey invariant across dynamic system prompt changes: %q vs %q", ts1.nativeBaseConvKey(), ts2.nativeBaseConvKey())
	}

	// Verify thinking.type=disabled & display=omitted suppress outbound thinking (P2-3).
	pDis, _ := ParseClaudeRequest([]byte(`{"model":"quick-advanced","thinking":{"type":"disabled"},"messages":[{"role":"user","content":"hi"}]}`))
	sse := NewSSEWriter("s-dis", nil, false, "quick-advanced", 10)
	att := &turnAttempt{ts: &turnSession{parsed: pDis, cfg: config.Default()}, sse: sse}
	if err := att.emitThinking("secret cot"); err != nil {
		t.Fatalf("emitThinking err: %v", err)
	}
	if sse.HasVisibleOutput() || sse.IsThinkingOpen() {
		t.Fatalf("expected thinking.type=disabled to suppress outbound thinking blocks")
	}

	pOmit, _ := ParseClaudeRequest([]byte(`{"model":"quick-smart","thinking":{"type":"adaptive","display":"omitted"},"messages":[{"role":"user","content":"hi"}]}`))
	sse2 := NewSSEWriter("s-omit", nil, false, "quick-smart", 10)
	att2 := &turnAttempt{ts: &turnSession{parsed: pOmit, cfg: config.Default()}, sse: sse2}
	if err := att2.emitThinking("hidden cot"); err != nil {
		t.Fatalf("emitThinking err: %v", err)
	}
	if sse2.HasVisibleOutput() || sse2.IsThinkingOpen() {
		t.Fatalf("expected thinking.display=omitted to suppress outbound thinking blocks")
	}
}
