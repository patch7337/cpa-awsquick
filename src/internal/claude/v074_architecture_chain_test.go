package claude

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"image"
	"image/color"
	"image/gif"
	"image/png"
	"net/http"
	"net/http/httptest"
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
	"github.com/cpa-awsquick/cpa-awsquick/internal/scheduler"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
)

func TestV074AuthNextRefreshAndModelsForAuthUpdate(t *testing.T) {
	cfg := config.Default()
	store := config.NewStore(cfg)
	mgr := auth.NewManager(store, nil)
	mp := models.NewProviderWithAuth(store, mgr)

	// 1. Credential without ExpiresAt (opaque token) MUST still get non-zero NextRefreshAfter.
	opaqueCred := auth.Credential{
		Type:         auth.ProviderID,
		Provider:     config.OAuthProviderSocial,
		AccessToken:  "opaque-access",
		RefreshToken: "rt-1",
	}
	ad, err := opaqueCred.ToAuthData("acct-opaque", "acct-opaque.json")
	if err != nil {
		t.Fatalf("ToAuthData failed: %v", err)
	}
	if ad.NextRefreshAfter.IsZero() {
		t.Fatalf("expected non-zero NextRefreshAfter for refreshable credential without ExpiresAt")
	}

	// 2. When in-memory tokenCache holds a fresher rotated token, ModelsForAuth surfaces it in AuthUpdate.
	diskCred := auth.Credential{
		Type:         auth.ProviderID,
		Provider:     config.OAuthProviderSocial,
		AccessToken:  "old-acc",
		RefreshToken: "rt-old",
		ExpiresAt:    time.Now().UTC().Add(20 * time.Minute),
		LastRefresh:  time.Now().UTC().Add(-10 * time.Minute),
	}
	diskJSON, _ := diskCred.MarshalStorage()
	newerCred := diskCred
	newerCred.AccessToken = "new-acc"
	newerCred.RefreshToken = "rt-rotated"
	newerCred.ExpiresAt = time.Now().UTC().Add(55 * time.Minute)
	newerCred.LastRefresh = time.Now().UTC()
	mgr.RememberCredential("acct-sync", newerCred)

	mResp, err := mp.ModelsForAuth(context.Background(), abi.AuthModelRequest{
		AuthID:       "acct-sync",
		AuthProvider: auth.ProviderID,
		StorageJSON:  diskJSON,
	})
	if err != nil {
		t.Fatalf("ModelsForAuth err: %v", err)
	}
	if len(mResp.AuthUpdate.StorageJSON) == 0 || !strings.Contains(string(mResp.AuthUpdate.StorageJSON), "rt-rotated") {
		t.Fatalf("expected ModelsForAuth AuthUpdate to carry rotated refresh_token, got %s", string(mResp.AuthUpdate.StorageJSON))
	}

	// 3. Gateway credentials advertise text-only input modalities.
	gwCred := auth.Credential{
		Type:         auth.ProviderID,
		Provider:     config.OAuthProviderGateway,
		TenantURL:    "https://gw.example.com",
		AWSAccountID: "123456789012",
		AccessToken:  "gw-acc",
	}
	gwJSON, _ := gwCred.MarshalStorage()
	gwResp, err := mp.ModelsForAuth(context.Background(), abi.AuthModelRequest{
		AuthID:       "acct-gw",
		AuthProvider: auth.ProviderID,
		StorageJSON:  gwJSON,
	})
	if err != nil || len(gwResp.Models) == 0 {
		t.Fatalf("Gateway ModelsForAuth failed: err=%v len=%d", err, len(gwResp.Models))
	}
	if len(gwResp.Models[0].SupportedInputModalities) != 1 || gwResp.Models[0].SupportedInputModalities[0] != "text" {
		t.Fatalf("expected gateway input modalities [text], got %v", gwResp.Models[0].SupportedInputModalities)
	}
}

func TestV074GlobalProxyHotReloadNotShadowedBySyncCachedProxy(t *testing.T) {
	cfg := config.Default()
	cfg.ProxyURL = "http://old-global-proxy:8080"
	store := config.NewStore(cfg)
	mgr := auth.NewManager(store, nil)

	diskCred := auth.Credential{
		Type:         auth.ProviderID,
		Provider:     config.OAuthProviderSocial,
		AccessToken:  "acc-1",
		RefreshToken: "rt-1",
		ExpiresAt:    time.Now().UTC().Add(45 * time.Minute),
		LastRefresh:  time.Now().UTC(),
	}
	mgr.RememberCredential("acct-proxy", diskCred)
	// Account itself has NO proxy_url -> SyncCachedProxy receives "" (never global cfg.ProxyURL).
	req := abi.ExecutorRequest{AuthID: "acct-proxy"}
	mgr.SyncCachedProxy("acct-proxy", resolveAccountProxyURL(req, diskCred))

	if p := resolveEffectiveProxyURL(req, diskCred, store.Get()); p != "http://old-global-proxy:8080" {
		t.Fatalf("expected initial global proxy, got %q", p)
	}

	// Hot-reload global proxy to direct (empty).
	nextCfg := cfg
	nextCfg.ProxyURL = ""
	store.Set(nextCfg)

	cached, _ := mgr.GetLatestCached("acct-proxy")
	if cached.ProxyURL != "" {
		t.Fatalf("expected cached account ProxyURL to stay empty, got %q", cached.ProxyURL)
	}
	if p := resolveEffectiveProxyURL(req, cached, store.Get()); p != "" {
		t.Fatalf("expected hot-reloaded direct proxy \"\", got %q", p)
	}
}

func TestV074DeltaUserMessageSentRotatesThreadOnPreCommitRetry(t *testing.T) {
	sessMgr := session.NewManager()
	key := session.SessionKey{AuthID: "acct-delta", ConversationKey: "hdr:conv-1"}
	p1 := sessMgr.PrepareTurn(key, []string{"user:hi"}, true, false)
	sessMgr.MarkThreadCreated(key, p1.ThreadID)
	sessMgr.CommitTurnWithMetadata(key, p1.ThreadID, []string{"user:hi", "assistant:hello"}, nil, "", "", "msg-1")

	p2 := sessMgr.PrepareTurn(key, []string{"user:hi", "assistant:hello", "user:next"}, true, false)
	if !p2.IsDelta || p2.ThreadID != p1.ThreadID {
		t.Fatalf("expected delta on same thread, got %+v", p2)
	}
	ts := &turnSession{
		exec:    &Executor{sessionMgr: sessMgr},
		cfg:     config.Default(),
		convKey: "hdr:conv-1",
		sessKey: key,
	}
	// Once userMessageSent is true on a delta turn, resetAfterUncommittedError MUST rotate thread.
	rotated := ts.resetAfterUncommittedError(p2, true)
	if rotated.ThreadID == p1.ThreadID || rotated.IsDelta {
		t.Fatalf("expected fresh non-delta thread after userMessageSent failure, got %+v", rotated)
	}
}

func TestV074NativeParallelToolsAfterTurnUsageUsesSettleWindow(t *testing.T) {
	tr := nativeoutpost.NewToolStepTracker()
	// Upstream emits turn_usage BEFORE any tool_start / tool_call.
	tr.MarkGenerationDone()
	tr.RecordDispatched(tools.ParsedToolCall{ID: "call_1", Name: "Read", InputJSON: json.RawMessage(`{"path":"a.go"}`)})
	if tr.IsStepComplete() {
		t.Fatalf("IsStepComplete must be false when turn_usage preceded tool_call so settleTimer collects parallel siblings")
	}
	tr.RecordDispatched(tools.ParsedToolCall{ID: "call_2", Name: "Grep", InputJSON: json.RawMessage(`{"pattern":"foo"}`)})
	if len(tr.Dispatched()) != 2 {
		t.Fatalf("expected 2 dispatched calls, got %d", len(tr.Dispatched()))
	}

	// Normal order (tool_start -> tool_call -> turn_usage) still completes immediately (0ms delay).
	tr2 := nativeoutpost.NewToolStepTracker()
	tr2.Announce("call_a")
	tr2.RecordDispatched(tools.ParsedToolCall{ID: "call_a", Name: "Read", InputJSON: json.RawMessage(`{}`)})
	tr2.MarkGenerationDone()
	if !tr2.IsStepComplete() {
		t.Fatalf("expected immediate completion when tool_start/tool_call preceded turn_usage")
	}
}

func TestV074NativePath1PreCommitFailureFallsBackToPath2(t *testing.T) {
	cfg := config.Default()
	cfg.ToolBridgeMode = config.ToolBridgeModeNativeOutpost
	cfg.AutoProvisionAgent = false
	cfg.NativeOutpostToolSettleMS = 500
	store := config.NewStore(cfg)
	mgr := auth.NewManager(store, nil)
	exec := NewExecutor(store, models.NewProvider(store), mgr, transport.NewPool(nil), attachment.NewUploader(), session.NewManager(), nil)
	exec.firstEventTimeoutOverride = 5 * time.Second
	exec.postCompleteDrainTime = 20 * time.Millisecond

	fakeAPI := &testNativeAPI{}
	exec.nativeAPI = fakeAPI
	exec.nativePool = nativeoutpost.NewSessionPool(nil, nativeoutpost.WithPoolAPI(fakeAPI))

	credJSON, _ := json.Marshal(map[string]any{
		"type":         "awsquick",
		"provider":     "social",
		"tenant_url":   "https://tenant.example",
		"access_token": "tok-v074-p05",
		"expires_at":   time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
	})

	// Pre-park a Path 1 session whose WS closes immediately upon receiving tool_result.
	deadOnResumeConn := newNativeMockConn(func(inner map[string]any, fc *nativeMockConn) {
		if inner["type"] == "tool_result" {
			fc.Close()
		}
	})
	parkedSess := &nativeoutpost.ParkedSession{
		Key:                   "acct-p05|hdr:conv-p05|out-old",
		AuthID:                "acct-p05",
		ConversationKey:       "hdr:conv-p05",
		BaseConvKey:           "hdr:conv-p05",
		Conn:                  deadOnResumeConn,
		OutpostID:             "out-old",
		ThreadID:              "tid-old",
		WorkingSessionID:      "ws-old",
		DeviceName:            nativeoutpost.DeriveOutpostDeviceName("tid-old"),
		RegisteredFingerprint: "old-fp",
		Cfg:                   cfg,
	}
	exec.nativePool.Park(parkedSess, []string{"tc-1"}, nil, time.Minute)

	var path2Dialed atomic.Int32
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, _ string) (nativeoutpost.Conn, error) {
		path2Dialed.Add(1)
		return newNativeMockConn(func(inner map[string]any, fc *nativeMockConn) {
			if inner["type"] == "user_message" {
				pl, _ := inner["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				go func() {
					fc.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools"})
					fc.push("text_delta", map[string]any{"thread_id": tid, "delta": "Recovered via Path 2"})
					fc.push("turn_completed", map[string]any{"thread_id": tid})
				}()
			}
		}), nil
	}

	payload := []byte(`{
		"model":"quick-smart",
		"stream":false,
		"messages":[
			{"role":"user","content":"read a.go"},
			{"role":"assistant","content":[{"type":"tool_use","id":"tc-1","name":"Read","input":{"path":"a.go"}}]},
			{"role":"user","content":[{"type":"tool_result","tool_use_id":"tc-1","content":"package main"}]}
		],
		"tools":[{"name":"Read","description":"Read file","input_schema":{"type":"object"}}]
	}`)
	resp, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-p05",
		Model:       "quick-smart",
		Headers:     http.Header{"X-Conversation-Id": []string{"conv-p05"}},
		StorageJSON: credJSON,
		Payload:     payload,
	})
	if err != nil {
		t.Fatalf("expected Path 1 pre-commit failure to fall back to Path 2, got err: %v", err)
	}
	if path2Dialed.Load() != 1 {
		t.Fatalf("expected 1 Path 2 fallback dial, got %d", path2Dialed.Load())
	}
	if !strings.Contains(string(resp.Payload), "Recovered via Path 2") {
		t.Fatalf("unexpected fallback payload: %s", string(resp.Payload))
	}
}

func TestV074TaskLaneFallbackClearsThreadIDGenAndWhitelistsOwnThread(t *testing.T) {
	sessMgr := session.NewManager()
	key := session.SessionKey{AuthID: "acct-tl", ConversationKey: "task:high:hdr:conv-tl"}
	p1 := sessMgr.PrepareTurnWithOptions(key, []string{"user:hi"}, session.PrepareOptions{
		SessionReuse: true,
		ThreadIDGen:  func() string { return "scheduled-deadanchor--0123456789abcdef" },
	})
	if !strings.HasPrefix(p1.ThreadID, "scheduled-deadanchor--") {
		t.Fatalf("expected scheduled thread id, got %q", p1.ThreadID)
	}
	// Reset with nil ThreadIDGen (degrading from Task Lane -> standard Cloud Lane) MUST clear closure!
	p2 := sessMgr.ResetForNewSessionWithGen(key, true, false, nil)
	if strings.HasPrefix(p2.ThreadID, "scheduled-") {
		t.Fatalf("expected standard UUID after clearing ThreadIDGen on fallback, got %q", p2.ThreadID)
	}

	// Task Lane turnAttempt must strictly drop frames from any other scheduled-* thread.
	att := &turnAttempt{
		ts:   &turnSession{isTaskLane: true},
		plan: session.AcquirePlan{ThreadID: "scheduled-anchor1--aaaa1111bbbb2222"},
	}
	foreignFrame := transport.Frame{
		Type:     "text_delta",
		ThreadID: "scheduled-anchor1--cccc3333dddd4444",
		Payload:  json.RawMessage(`{"scope":"task_stream","delta":"OK"}`),
	}
	if !att.isStaleThreadFrame(foreignFrame) {
		t.Fatalf("expected foreign task_stream thread frame to be dropped by Task Lane whitelist")
	}
	ownFrame := transport.Frame{
		Type:     "text_delta",
		ThreadID: "scheduled-anchor1--aaaa1111bbbb2222",
		Payload:  json.RawMessage(`{"scope":"task_stream","delta":"real"}`),
	}
	if att.isStaleThreadFrame(ownFrame) {
		t.Fatalf("expected own Task Lane thread frame to be accepted")
	}
}

func TestV074SocialGatewayDefaultsAndGatewayBinaryMediaRejected(t *testing.T) {
	cfg := config.Default()
	sgw := auth.Credential{Provider: config.OAuthProviderSocialGateway}
	sgw.Normalize(cfg)
	if sgw.TenantURL != "" || sgw.EffectiveTenantURL(cfg) != "" {
		t.Fatalf("expected social_gateway without explicit tenant_url NOT to default to AIDP DataPlane, got %q", sgw.EffectiveTenantURL(cfg))
	}

	// Binary image on Gateway must return 400 request_scoped instead of silent placeholder drop.
	exec := NewExecutor(config.NewStore(cfg), models.NewProvider(config.NewStore(cfg)), nil, nil, attachment.NewUploader(), session.NewManager(), nil)
	gwCred := auth.Credential{Provider: config.OAuthProviderGateway, TenantURL: "https://gw.example.com", AWSAccountID: "123456789012"}
	media := []MediaItem{{Placeholder: "{{ATTACHMENT_MARKER_1}}", Filename: "pic.png", MediaType: "image/png", Data: []byte{0x89, 'P', 'N', 'G'}}}
	retried := false
	err := exec.ensureMediaUploaded(context.Background(), cfg, &gwCred, "acct-gw", "", media, 0, map[int]attachment.AttachmentRef{}, map[string]string{}, &retried)
	if err == nil || AsABIOrNil(err) == nil || AsABIOrNil(err).HTTPStatus != http.StatusBadRequest {
		t.Fatalf("expected 400 request_scoped error for binary image on Gateway, got %v", err)
	}
}

func TestV074GIFImageTranscodedToPNGAndCorruptRejected(t *testing.T) {
	img := image.NewPaletted(image.Rect(0, 0, 2, 2), color.Palette{color.Black, color.White})
	img.SetColorIndex(0, 0, 1)
	var gifBuf bytes.Buffer
	if err := gif.Encode(&gifBuf, img, nil); err != nil {
		t.Fatalf("gif.Encode failed: %v", err)
	}
	outBytes, outCT, outName, changed, err := attachment.TranscodeUnsupportedImageToPNG("image/gif", "anim.gif", gifBuf.Bytes())
	if err != nil || !changed {
		t.Fatalf("expected GIF->PNG transcode success, got changed=%v err=%v", changed, err)
	}
	if outCT != "image/png" || outName != "anim.png" {
		t.Fatalf("unexpected transcoded meta: ct=%q name=%q", outCT, outName)
	}
	if _, err := png.Decode(bytes.NewReader(outBytes)); err != nil {
		t.Fatalf("transcoded output is not valid PNG: %v", err)
	}

	// Corrupt WebP payload must return 400 rather than falling back to text/plain.
	_, _, _, _, badErr := attachment.TranscodeUnsupportedImageToPNG("image/webp", "broken.webp", []byte("RIFFxxxxWEBPgarbage"))
	if badErr == nil || AsABIOrNil(badErr) == nil || AsABIOrNil(badErr).HTTPStatus != http.StatusBadRequest {
		t.Fatalf("expected 400 for corrupt webp, got %v", badErr)
	}
}

func TestV074RefreshAfter401ClearsStaleIDTokenAndSchedulerSpillsSaturatedAccount(t *testing.T) {
	// 1. RefreshCredentialAfter401 clears a retained JWT IDToken with >15m left when refresh omits id_token.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "fresh-ent-acc",
			"expires_in":   3600,
		})
	}))
	defer srv.Close()

	hdrB64 := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	plJSON, _ := json.Marshal(map[string]any{"exp": time.Now().UTC().Add(40 * time.Minute).Unix(), "email": "u@corp.example"})
	staleJWT := hdrB64 + "." + base64.RawURLEncoding.EncodeToString(plJSON) + ".sig"

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	store := config.NewStore(cfg)
	mgr := auth.NewManager(store, nil)
	cred := auth.Credential{
		Type:          auth.ProviderID,
		Provider:      config.OAuthProviderEnterprise,
		ClientID:      "cid",
		TokenEndpoint: srv.URL + "/oauth2/token",
		AccessToken:   "old-acc",
		IDToken:       staleJWT,
		RefreshToken:  "rt-1",
	}
	refreshed, err := mgr.RefreshCredentialAfter401(context.Background(), "acct-401", cred, "")
	if err != nil {
		t.Fatalf("RefreshCredentialAfter401 failed: %v", err)
	}
	if refreshed.IDToken != "" || refreshed.PreferredAIDPToken() != "fresh-ent-acc" {
		t.Fatalf("expected stale IDToken cleared after 401 refresh, got id=%q pref=%q", refreshed.IDToken, refreshed.PreferredAIDPToken())
	}

	// 2. Scheduler spills saturated cc_sess sticky account (ActiveRuns>=2) onto healthy peer.
	sched := scheduler.NewWithConfig(store)
	loads := map[string]scheduler.AccountLoad{
		"acct-a": {ActiveRuns: 0},
		"acct-b": {ActiveRuns: 0},
	}
	sched.SetAccountLoadProvider(func(authID string) scheduler.AccountLoad {
		return loads[authID]
	})
	req := abi.SchedulerPickRequest{
		Provider: auth.ProviderID,
		Options: abi.SchedulerOptions{
			Headers: map[string][]string{"X-Claude-Code-Session-Id": {"sess-parallel-1"}},
		},
		Candidates: []abi.SchedulerAuthCandidate{
			{ID: "acct-a", Provider: auth.ProviderID, Priority: 10, Status: "active"},
			{ID: "acct-b", Provider: auth.ProviderID, Priority: 10, Status: "active"},
		},
	}
	firstPick, err := sched.Pick(context.Background(), req)
	if err != nil || !firstPick.Handled {
		t.Fatalf("first pick failed: %+v err=%v", firstPick, err)
	}
	// Saturate sticky account with 2 active runs -> next parallel subagent must spill to peer!
	loads[firstPick.AuthID] = scheduler.AccountLoad{ActiveRuns: 2}
	spillPick, err := sched.Pick(context.Background(), req)
	if err != nil || !spillPick.Handled || spillPick.AuthID == firstPick.AuthID {
		t.Fatalf("expected saturated cc_sess sticky account %s to spill to peer, got %+v err=%v", firstPick.AuthID, spillPick, err)
	}
}
