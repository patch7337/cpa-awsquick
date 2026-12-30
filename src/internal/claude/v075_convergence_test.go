package claude

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"math"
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
	"github.com/cpa-awsquick/cpa-awsquick/internal/eventstream"
	"github.com/cpa-awsquick/cpa-awsquick/internal/models"
	"github.com/cpa-awsquick/cpa-awsquick/internal/nativeoutpost"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickapi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickclean"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quota"
	"github.com/cpa-awsquick/cpa-awsquick/internal/scheduler"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
)

func TestV075SchedulerParkedRunsPreserveTurn2StickyAffinity(t *testing.T) {
	store := config.NewStore(config.Default())
	sched := scheduler.NewWithConfig(store)
	loads := map[string]scheduler.AccountLoad{
		"acct-a": {BusyRuns: 0, ParkedRuns: 0, ActiveRuns: 0},
		"acct-b": {BusyRuns: 0, ParkedRuns: 0, ActiveRuns: 0},
	}
	sched.SetAccountLoadProvider(func(authID string) scheduler.AccountLoad {
		return loads[authID]
	})

	req := abi.SchedulerPickRequest{
		Provider: auth.ProviderID,
		Options: abi.SchedulerOptions{
			Headers: map[string][]string{"X-Claude-Code-Session-Id": {"sess-parked-1"}},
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

	// 2 parked runs waiting for Turn 2 tool_result MUST NOT spill sticky cc_sess off owning account!
	loads[firstPick.AuthID] = scheduler.AccountLoad{BusyRuns: 0, ParkedRuns: 2, ActiveRuns: 2, ActiveConns: 4}
	turn2Pick, err := sched.Pick(context.Background(), req)
	if err != nil || !turn2Pick.Handled || turn2Pick.AuthID != firstPick.AuthID {
		t.Fatalf("expected Turn-2 with 2 parked runs to stay on owning account %s, got %+v err=%v", firstPick.AuthID, turn2Pick, err)
	}

	// 2 actively BUSY streaming runs MUST spill parallel burst to healthy peer!
	loads[firstPick.AuthID] = scheduler.AccountLoad{BusyRuns: 2, ParkedRuns: 0, ActiveRuns: 2, ActiveConns: 2}
	spillPick, err := sched.Pick(context.Background(), req)
	if err != nil || !spillPick.Handled || spillPick.AuthID == firstPick.AuthID {
		t.Fatalf("expected 2 busy runs to spill to healthy peer, got %+v err=%v", spillPick, err)
	}
}

func TestV075NativeBroadcastForeignToolCallIgnoredNot403AndSideRequestDoesNotRetireParked(t *testing.T) {
	cfg := config.Default()
	cfg.ToolBridgeMode = config.ToolBridgeModeNativeOutpost
	cfg.AutoProvisionAgent = false
	cfg.NativeOutpostToolSettleMS = 200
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
		"access_token": "tok-v075",
		"expires_at":   time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
	})

	// 1. Active native_outpost turn receives a sibling broadcast tool_call (foreign outpost_id)
	// before its own text_delta -> must ignore broadcast rather than returning HTTP 403.
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, outpostID string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(inner map[string]any, fc *nativeMockConn) {
			if inner["type"] == "user_message" {
				pl, _ := inner["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				go func() {
					fc.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools"})
					// Sibling account-level broadcast for a different outpost/session:
					fc.push("tool_call", map[string]any{
						"tool_call_id": "foreign_tc_99",
						"tool_name":    "mcp__client_tools__Bash",
						"outpost_id":   "outpost-sibling-other",
						"arguments":    map[string]any{"cmd": "ls"},
						"_quickwork":   map[string]any{"offload_session_id": "foreign-tid-99", "outpost_id": "outpost-sibling-other"},
					})
					fc.push("text_delta", map[string]any{"thread_id": tid, "delta": "Own response ok"})
					fc.push("turn_completed", map[string]any{"thread_id": tid})
				}()
			}
		}), nil
	}

	payload := []byte(`{
		"model":"quick-smart",
		"stream":false,
		"messages":[{"role":"user","content":"Say hello"}],
		"tools":[{"name":"Read","description":"Read file","input_schema":{"type":"object"}}]
	}`)
	resp, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-bcast",
		Model:       "quick-smart",
		Headers:     http.Header{"X-Claude-Code-Session-Id": []string{"cc-main-1"}},
		StorageJSON: credJSON,
		Payload:     payload,
	})
	if err != nil {
		t.Fatalf("expected foreign sibling tool_call broadcast to be ignored, got err: %v", err)
	}
	if !strings.Contains(string(resp.Payload), "Own response ok") {
		t.Fatalf("unexpected payload: %s", string(resp.Payload))
	}

	// 2. Parked main-thread WS must NOT be retired by a `tools: []` background side-request.
	parkedConn := newNativeMockConn(nil)
	parsedMain, _ := ParseClaudeRequest(payload)
	convFields := parsedMain.ConversationFields()
	mainBase := session.ScopeConversationKeyForThread("cc_sess:cc-main-1", convFields.FirstUserRawJSON, convFields.FirstTurnCanonical, "tools")
	exec.nativePool.Park(&nativeoutpost.ParkedSession{
		Key:             "acct-bcast|" + mainBase + "|out-parked",
		AuthID:          "acct-bcast",
		ConversationKey: mainBase,
		BaseConvKey:     mainBase,
		Conn:            parkedConn,
		OutpostID:       "out-parked",
		ThreadID:        "tid-parked",
		Cfg:             cfg,
	}, []string{"tc-parked-1"}, nil, time.Minute)

	// Simulate a tools:[] side request with same cc_sess and same first message (e.g. title summary).
	sidePayload := []byte(`{"model":"quick-fast","stream":false,"messages":[{"role":"user","content":"Say hello"}]}`)
	tsSide, err := exec.initTurnSession(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-bcast",
		Model:       "quick-fast",
		Headers:     http.Header{"X-Claude-Code-Session-Id": []string{"cc-main-1"}},
		StorageJSON: credJSON,
		Payload:     sidePayload,
	})
	if err != nil {
		t.Fatalf("initTurnSession side failed: %v", err)
	}
	if tsSide.toolBucket != "notools" {
		t.Fatalf("expected notools bucket for side request, got %q", tsSide.toolBucket)
	}
	if tsSide.nativeBaseConvKey() == mainBase {
		t.Fatalf("side request nativeBaseConvKey %q must not collide with main tools bucket %q", tsSide.nativeBaseConvKey(), mainBase)
	}
	if parked, _ := exec.nativePool.AccountStats("acct-bcast"); parked != 1 {
		t.Fatalf("expected parked main WS to remain intact, got parked=%d", parked)
	}
}

func TestV075StreamParserCodeFenceFallbackAndXMLParameterLiteralSafety(t *testing.T) {
	decls := []tools.ToolDecl{
		{Name: "Bash", Description: "run command"},
		{Name: "Write", Description: "write file"},
	}

	// 1. Example tool tags inside ```go code fence MUST NOT trigger tool execution or truncation.
	sp := tools.NewStreamParserForTools(decls)
	codeExample := "Here is an example:\n```go\nconst tag = `<client_tool_call>{\"name\":\"Bash\",\"arguments\":{\"cmd\":\"echo hi\"}}</client_tool_call>`\n```\nDone."
	segs1, err := sp.Feed(codeExample)
	if err != nil {
		t.Fatalf("Feed failed: %v", err)
	}
	segs2, truncated := sp.Flush()
	if truncated {
		t.Fatalf("expected no truncated tag for code fence example")
	}
	var textBuf strings.Builder
	for _, s := range append(segs1, segs2...) {
		if s.Kind == tools.SegmentToolCall {
			t.Fatalf("unexpected tool call parsed from inside ```go code fence: %+v", s.Call)
		}
		textBuf.WriteString(s.Text)
	}
	if textBuf.String() != codeExample {
		t.Fatalf("code fence example text mutated:\ngot:  %q\nwant: %q", textBuf.String(), codeExample)
	}

	// 2. Malformed prose <tool_call>...</tool_call> must emit verbatim instead of silently dropping text.
	sp2 := tools.NewStreamParserForTools(decls)
	prose := "Use <tool_call>not-valid-json-here</tool_call> in docs."
	s1, _ := sp2.Feed(prose)
	s2, _ := sp2.Flush()
	var proseOut strings.Builder
	for _, s := range append(s1, s2...) {
		proseOut.WriteString(s.Text)
	}
	if proseOut.String() != prose {
		t.Fatalf("expected unparseable tool_call prose preserved verbatim, got %q want %q", proseOut.String(), prose)
	}

	// 3. XML <invoke><parameter> containing literal </parameter> and </invoke> in code must NOT truncate.
	xmlCall := `<invoke name="Write"><parameter name="file_path">parser.go</parameter><parameter name="content">func strip() string { return "</parameter></invoke>" }</parameter></invoke>`
	calls, ok := tools.ParseClientToolCalls(xmlCall, "tc-xml", decls)
	if !ok || len(calls) != 1 || calls[0].Name != "Write" {
		t.Fatalf("ParseClientToolCalls failed: ok=%v calls=%+v", ok, calls)
	}
	var args map[string]any
	if err := json.Unmarshal(calls[0].InputJSON, &args); err != nil {
		t.Fatalf("unmarshal InputJSON: %v", err)
	}
	wantContent := `func strip() string { return "</parameter></invoke>" }`
	if args["content"] != wantContent {
		t.Fatalf("XML parameter truncated! got=%q want=%q", args["content"], wantContent)
	}
}

func TestV075WireFrameBudgetAndFitToolResultForWire(t *testing.T) {
	bigText := strings.Repeat("A", 1_200_000)
	frame := nativeoutpost.FitToolResultFrameForWire("tc_wire_1", bigText, false, nil, nativeoutpost.MaxToolResultFrameBytes, false)
	inner, err := json.Marshal(frame)
	if err != nil {
		t.Fatalf("marshal frame: %v", err)
	}
	wire, err := eventstream.EncodeRawInputEvent(inner)
	if err != nil {
		t.Fatalf("EncodeRawInputEvent: %v", err)
	}
	if len(wire) > nativeoutpost.MaxToolResultFrameBytes {
		t.Fatalf("AIDP wire tool_result frame exceeded 1 MiB ceiling: wire=%d inner=%d", len(wire), len(inner))
	}
	if got := eventstream.RawInputEventWireBytes(len(inner)); got != len(wire) {
		t.Fatalf("RawInputEventWireBytes mismatch: got=%d actual=%d", got, len(wire))
	}
}

func TestV075GatewayCBOREmptyAndNaNAndQBSInner401Propagation(t *testing.T) {
	// 1. Gateway CBOR empty payload / empty map returns (nil, false, nil) without falling through to JSON error.
	for _, sample := range []any{map[string]any{}, map[string]any{"payload": ""}} {
		cborBytes, err := eventstream.EncodeCBOR(sample)
		if err != nil {
			t.Fatalf("EncodeCBOR: %v", err)
		}
		msg := eventstream.Message{
			Headers: map[string]eventstream.Header{
				":message-type": {Type: eventstream.HeaderString, Str: "event"},
				":event-type":   {Type: eventstream.HeaderString, Str: "rawOutputEvent"},
				":content-type": {Type: eventstream.HeaderString, Str: eventstream.ContentTypeCBOR},
			},
			Payload: cborBytes,
		}
		inner, handled, exErr := eventstream.ExtractGatewayPayload(msg)
		if exErr != nil || handled || len(inner) != 0 {
			t.Fatalf("expected clean ignore on CBOR control/empty frame, got handled=%v err=%v inner=%q", handled, exErr, inner)
		}
	}

	// 2. CBOR map with NaN float does not fail JSON marshaling or tear down WS.
	cborNaN, err := eventstream.EncodeCBOR(map[string]any{"type": "metrics", "score": math.NaN()})
	if err != nil {
		t.Fatalf("EncodeCBOR NaN: %v", err)
	}
	innerNaN, handledNaN, exErrNaN := eventstream.ExtractGatewayPayload(eventstream.Message{
		Headers: map[string]eventstream.Header{
			":message-type": {Type: eventstream.HeaderString, Str: "event"},
			":event-type":   {Type: eventstream.HeaderString, Str: "rawOutputEvent"},
			":content-type": {Type: eventstream.HeaderString, Str: eventstream.ContentTypeCBOR},
		},
		Payload: cborNaN,
	})
	if exErrNaN != nil || !handledNaN || !strings.Contains(string(innerNaN), `"score":null`) {
		t.Fatalf("expected NaN sanitized to null, got handled=%v err=%v inner=%s", handledNaN, exErrNaN, innerNaN)
	}

	// 3. QBS errorMessage with statusCode=401 preserves innerStatus=401 and enables Quota 401 refresh.
	var qbsCalls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/token") {
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "fresh-qbs-tok", "expires_in": 3600})
			return
		}
		if !strings.Contains(r.URL.Path, "qbs-event") {
			_ = json.NewEncoder(w).Encode(map[string]any{})
			return
		}
		n := qbsCalls.Add(1)
		if n == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"eventResponse": map[string]any{
					"statusCode":   401,
					"errorMessage": "Token expired Bearer sk-super-secret-value-1234567890",
				},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"eventResponse": map[string]any{
				"invokeAgentResponse": map[string]any{
					"type":       "api_response",
					"statusCode": 200,
					"body": map[string]any{
						"usage": map[string]any{
							"session":        map[string]any{"limit": 500, "remaining": 0},
							"overageMonthly": map[string]any{"used": "12.5", "limit": "100"},
						},
					},
				},
			},
		})
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.AutoProvisionAgent = false
	cfg.ChatAgentName = ""
	store := config.NewStore(cfg)
	mgr := auth.NewManager(store, nil)
	qProv := quota.NewProvider(store, mgr)

	credJSON, _ := json.Marshal(auth.Credential{
		Type:          auth.ProviderID,
		Provider:      config.OAuthProviderEnterprise,
		TenantURL:     srv.URL,
		ClientID:      "cid",
		TokenEndpoint: srv.URL + "/token",
		AccessToken:   "old-tok",
		RefreshToken:  "rt-1",
		ExpiresAt:     time.Now().UTC().Add(time.Hour),
	})
	qResp, err := qProv.FetchQuota(context.Background(), abi.QuotaFetchRequest{
		AuthID:      "acct-qbs-401",
		StorageJSON: credJSON,
	})
	if err != nil {
		t.Fatalf("expected QBS inner 401 to auto-refresh and succeed, got err=%v", err)
	}
	if qbsCalls.Load() != 2 {
		t.Fatalf("expected 2 QBS profile/usage attempts (401 + refreshed retry), got %d", qbsCalls.Load())
	}
	// Verify remaining=0 -> RemainingFraction=0.0 (NOT 1.0!) and camelCase overageMonthly parsed!
	if len(qResp.Groups) != 2 || qResp.Groups[0].Buckets[0].RemainingFraction != 0 {
		t.Fatalf("expected session RemainingFraction=0.0 and overageMonthly group, got %+v", qResp.Groups)
	}
	foundOverage := false
	for _, m := range qResp.Summary {
		if m.Key == "overage_used" && m.Value == 12.5 {
			foundOverage = true
		}
	}
	if !foundOverage {
		t.Fatalf("expected camelCase overageMonthly string value 12.5 parsed, got %+v", qResp.Summary)
	}

	// Verify secret redaction in UnwrapQBSEventResponse errorMessage.
	_, innerSt, uErr := quickapi.UnwrapQBSEventResponse([]byte(`{"statusCode":401,"errorMessage":"Bearer sk-super-secret-value-1234567890"}`))
	if innerSt != 401 || uErr == nil || strings.Contains(uErr.Error(), "sk-super-secret-value") {
		t.Fatalf("expected innerStatus=401 and redacted errorMessage, got status=%d err=%v", innerSt, uErr)
	}
}

func TestV075RefreshAfter401BypassesStaleIDTokenCacheAndModelsForAuthPreservesDiskFields(t *testing.T) {
	var tokenHits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tokenHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "fresh-after-401-acc",
			"expires_in":   3600,
		})
	}))
	defer srv.Close()

	hdrB64 := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	plJSON, _ := json.Marshal(map[string]any{"exp": time.Now().UTC().Add(45 * time.Minute).Unix()})
	staleJWT := hdrB64 + "." + base64.RawURLEncoding.EncodeToString(plJSON) + ".sig"

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.TenantURL = "https://global-override.example"
	store := config.NewStore(cfg)
	mgr := auth.NewManager(store, nil)

	diskCred := auth.Credential{
		Type:          auth.ProviderID,
		Provider:      config.OAuthProviderEnterprise,
		ClientID:      "cid",
		TokenEndpoint: srv.URL + "/oauth2/token",
		AccessToken:   "disk-acc",
		IDToken:       staleJWT,
		RefreshToken:  "rt-1",
		LastRefresh:   time.Now().UTC().Add(-10 * time.Minute),
		ExpiresAt:     time.Now().UTC().Add(30 * time.Minute),
	}
	// Simulate a newer proactive refresh in cache that updated AccessToken but kept the SAME rejected IDToken.
	cachedCred := diskCred
	cachedCred.AccessToken = "proactive-acc"
	cachedCred.LastRefresh = time.Now().UTC()
	mgr.RememberCredential("acct-stale-id", cachedCred)

	refreshed, err := mgr.RefreshCredentialAfter401(context.Background(), "acct-stale-id", diskCred, "")
	if err != nil {
		t.Fatalf("RefreshCredentialAfter401 err: %v", err)
	}
	if tokenHits.Load() != 1 || refreshed.IDToken != "" || refreshed.PreferredAIDPToken() != "fresh-after-401-acc" {
		t.Fatalf("expected RefreshCredentialAfter401 to bypass stale-IDToken cache and clear IDToken, hits=%d id=%q pref=%q", tokenHits.Load(), refreshed.IDToken, refreshed.PreferredAIDPToken())
	}

	// Verify ModelsForAuth AuthUpdate preserves custom StorageJSON fields, host proxy_url attribute,
	// and does NOT bake global cfg.TenantURL into StorageJSON.
	mp := models.NewProviderWithAuth(store, mgr)
	origStorage := []byte(`{"type":"awsquick","provider":"enterprise","client_id":"cid","access_token":"disk-acc","refresh_token":"rt-1","custom_ext_field":"keep-me","last_refresh":"2026-01-01T00:00:00Z"}`)
	mResp, err := mp.ModelsForAuth(context.Background(), abi.AuthModelRequest{
		AuthID:       "acct-stale-id",
		AuthProvider: auth.ProviderID,
		StorageJSON:  origStorage,
		Attributes:   map[string]string{"proxy_url": "http://acct-proxy:8080", "custom_tag": "vip"},
	})
	if err != nil {
		t.Fatalf("ModelsForAuth err: %v", err)
	}
	var updatedMap map[string]any
	if err := json.Unmarshal(mResp.AuthUpdate.StorageJSON, &updatedMap); err != nil {
		t.Fatalf("unmarshal AuthUpdate StorageJSON: %v", err)
	}
	if updatedMap["custom_ext_field"] != "keep-me" {
		t.Fatalf("expected unknown StorageJSON field preserved, got %+v", updatedMap)
	}
	if _, baked := updatedMap["tenant_url"]; baked {
		t.Fatalf("global cfg.TenantURL must NOT be baked into StorageJSON: %+v", updatedMap)
	}
	if mResp.AuthUpdate.ProxyURL != "http://acct-proxy:8080" || mResp.AuthUpdate.Attributes["custom_tag"] != "vip" {
		t.Fatalf("expected host Attributes & proxy_url preserved, got proxy=%q attrs=%+v", mResp.AuthUpdate.ProxyURL, mResp.AuthUpdate.Attributes)
	}
	if mResp.AuthUpdate.FileName != "" {
		t.Fatalf("expected empty FileName on patched AuthUpdate so host filename is not overwritten, got %q", mResp.AuthUpdate.FileName)
	}
}

func TestV075CleanerCommonMarkInlineBackticksJSXAndCanonicalDigestAndTaskLaneAccountKey(t *testing.T) {
	// 1. Cleaner: single-line ```<artifact>``` must NOT flip inFence; PascalCase <Artifact /> preserved.
	cl := quickclean.New()
	in := "Inline ```<artifact>``` test.\n<Artifact title=\"Demo\" />\n<artifact id=\"1\">strip me</artifact>\nKeep me."
	out := cl.Feed(in) + cl.Flush()
	if !strings.Contains(out, "```<artifact>```") {
		t.Fatalf("expected inline triple-backtick code preserved, got %q", out)
	}
	if !strings.Contains(out, `<Artifact title="Demo" />`) {
		t.Fatalf("expected PascalCase JSX <Artifact /> preserved, got %q", out)
	}
	if strings.Contains(out, "strip me") {
		t.Fatalf("expected lowercase Quick <artifact> stripped even after single-line backticks, got %q", out)
	}

	// 2. neutralizeXMLHistoryForNative restores JSON "name":"client_Write" -> "name":"Write".
	hist := `{"name":"client_Write","arguments":{"path":"a.go"}}`
	gotHist := neutralizeXMLHistoryForNative(hist, map[string]string{"Write": "client_Write"})
	if !strings.Contains(gotHist, `"name":"Write"`) {
		t.Fatalf("expected JSON alias restored, got %q", gotHist)
	}

	// 3. canonicalizeJSONForDigest normalizes 1.0 == 1.
	if canonicalizeJSONForDigest(json.RawMessage(`{"temperature":1.0}`)) != canonicalizeJSONForDigest(json.RawMessage(`{"temperature":1}`)) {
		t.Fatalf("expected 1.0 and 1 to produce identical canonical digests")
	}

	// 4. BuildWSConnection prefers AuthSnapshot.Stage over cfg.BuildStage.
	cfg := config.Default()
	cfg.BuildStage = "prod"
	uBeta, _, _, err := transport.BuildWSConnection(transport.AuthSnapshot{
		Provider: "social",
		Stage:    "beta",
		WSHost:   "aidp.example.dev",
		IDToken:  "tok",
	}, cfg, "ws-1")
	if err != nil || !strings.Contains(uBeta, "channel=beta") {
		t.Fatalf("expected AuthSnapshot.Stage=beta to override cfg.BuildStage=prod, got %q err=%v", uBeta, err)
	}
}
