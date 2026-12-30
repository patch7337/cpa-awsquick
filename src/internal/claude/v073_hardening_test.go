package claude

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/eventstream"
	"github.com/cpa-awsquick/cpa-awsquick/internal/models"
	"github.com/cpa-awsquick/cpa-awsquick/internal/nativeoutpost"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickclean"
	"github.com/cpa-awsquick/cpa-awsquick/internal/scheduler"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
	"github.com/gorilla/websocket"
)

func TestV073NativePath1RealTransportConnDrainStaleFrames(t *testing.T) {
	// P0-1: Verify real *transport.Conn Path 1 continuation reuses the parked WS instead of
	// misinterpreting DrainStaleFrames()'s `stillAlive=true` as `hadErr=true`.
	var wsDials atomic.Int32
	var toolResultsSeen atomic.Int32
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wsDials.Add(1)
		ws, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer ws.Close()
		sendFrame := func(obj map[string]any) {
			raw, _ := json.Marshal(obj)
			wrapped, _ := json.Marshal(map[string]string{"payload": base64.StdEncoding.EncodeToString(raw)})
			wire := eventstream.EncodeMessage(map[string]string{
				":message-type": "event",
				":event-type":   "rawOutputEvent",
				":content-type": "application/json",
			}, wrapped)
			_ = ws.WriteMessage(websocket.BinaryMessage, wire)
		}
		var activeTID, activeOutpost string
		for {
			_, data, err := ws.ReadMessage()
			if err != nil {
				return
			}
			var env struct {
				Payload struct {
					Payload string `json:"payload"`
				} `json:"payload"`
			}
			if json.Unmarshal(data, &env) != nil || env.Payload.Payload == "" {
				continue
			}
			inner, decErr := base64.StdEncoding.DecodeString(env.Payload.Payload)
			if decErr != nil || len(inner) == 0 {
				continue
			}
			var fr map[string]any
			if json.Unmarshal(inner, &fr) != nil {
				continue
			}
			ft, _ := fr["type"].(string)
			switch ft {
			case "session_connect":
				sendFrame(map[string]any{"type": "connected", "payload": map[string]any{"email": "pooled@corp.example"}})
			case "user_message":
				pl, _ := fr["payload"].(map[string]any)
				activeTID, _ = pl["thread_id"].(string)
				activeOutpost, _ = pl["outpostId"].(string)
				devName := nativeoutpost.DeriveOutpostDeviceName(activeTID)
				reg := nativeoutpost.NewToolRegistry([]tools.ToolDecl{{Name: "Read"}}, devName, "", nativeoutpost.MaxNativeOutpostTools)
				wireName := reg.GetModelToolName("Read")
				sendFrame(map[string]any{"type": "aqe_preload_complete", "payload": map[string]any{"thread_id": activeTID, "skill": "client_tools", "success": true}})
				sendFrame(map[string]any{"type": "tool_start", "payload": map[string]any{"thread_id": activeTID, "tool_id": "call_real_1", "tool_name": wireName}})
				sendFrame(map[string]any{
					"type": "tool_call",
					"payload": map[string]any{
						"thread_id":    activeTID,
						"outpost_id":   activeOutpost,
						"tool_call_id": "call_real_1",
						"tool_name":    wireName,
						"arguments":    map[string]any{"path": "README.md"},
						"_quickwork":   map[string]any{"offload_session_id": activeTID},
					},
				})
				sendFrame(map[string]any{"type": "turn_usage", "payload": map[string]any{"thread_id": activeTID, "input_tokens": 50, "output_tokens": 10}})
			case "tool_result":
				toolResultsSeen.Add(1)
				sendFrame(map[string]any{"type": "text_delta", "payload": map[string]any{"thread_id": activeTID, "delta": "Path 1 reused real transport.Conn!"}})
				sendFrame(map[string]any{"type": "message_complete", "payload": map[string]any{"thread_id": activeTID}})
			}
		}
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.ToolBridgeMode = config.ToolBridgeModeNativeOutpost
	cfg.ChatAgentName = ""
	cfg.AutoProvisionAgent = false
	cfg.AllowInsecureLocalTLS = true
	cfg.WSHost = strings.TrimPrefix(srv.URL, "https://")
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
		"tenant_url":   srv.URL,
		"ws_host":      cfg.WSHost,
		"access_token": "tok-real-path1",
		"expires_at":   time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
	})
	hdr := http.Header{"X-Claude-Code-Session-Id": {"real-ws-sess-1"}}

	// Turn 1: parks real *transport.Conn waiting for call_real_1.
	turn1Payload := []byte(`{
		"model":"quick-smart",
		"stream":false,
		"messages":[{"role":"user","content":"Read README.md"}],
		"tools":[{"name":"Read","description":"Read file","input_schema":{"type":"object"}}]
	}`)
	resp1, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-real-path1",
		Model:       "quick-smart",
		Headers:     hdr,
		StorageJSON: credJSON,
		Payload:     turn1Payload,
	})
	if err != nil {
		t.Fatalf("Turn 1 failed: %v", err)
	}
	if !strings.Contains(string(resp1.Payload), `"call_real_1"`) {
		t.Fatalf("expected call_real_1 tool_use in Turn 1, got %s", string(resp1.Payload))
	}

	// Turn 2: returns tool_result for call_real_1 -> MUST reuse the parked real *transport.Conn!
	turn2Payload := []byte(`{
		"model":"quick-smart",
		"stream":false,
		"messages":[
			{"role":"user","content":"Read README.md"},
			{"role":"assistant","content":[{"type":"tool_use","id":"call_real_1","name":"Read","input":{"path":"README.md"}}]},
			{"role":"user","content":[{"type":"tool_result","tool_use_id":"call_real_1","content":"file content"}]}
		],
		"tools":[{"name":"Read","description":"Read file","input_schema":{"type":"object"}}]
	}`)
	resp2, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-real-path1",
		Model:       "quick-smart",
		Headers:     hdr,
		StorageJSON: credJSON,
		Payload:     turn2Payload,
	})
	if err != nil {
		t.Fatalf("Turn 2 failed: %v", err)
	}
	if !strings.Contains(string(resp2.Payload), "Path 1 reused real transport.Conn!") {
		t.Fatalf("unexpected Turn 2 payload: %s", string(resp2.Payload))
	}
	if wsDials.Load() != 1 || toolResultsSeen.Load() != 1 {
		t.Fatalf("expected exactly 1 WS dial and 1 Path 1 tool_result, got dials=%d toolResults=%d", wsDials.Load(), toolResultsSeen.Load())
	}
}

func TestV073NativePreCommitDirectToolCallAndConnectorToolStart(t *testing.T) {
	// P0-2: Direct tool_call arriving during awaitNativeFirstEvent must NOT be auto-refused with
	// capability_denied, and connector-named tool_start ("mcp__client_tools") must NOT be 403-blocked.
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
		"access_token": "tok-v073-p02",
		"expires_at":   time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
	})
	payload := []byte(`{
		"model":"quick-smart",
		"stream":false,
		"messages":[{"role":"user","content":"Check file"}],
		"tools":[{"name":"Read","description":"Read file","input_schema":{"type":"object"}}]
	}`)

	// Case A: direct tool_call in pre-commit without preceding tool_start.
	var sawCapabilityDenied atomic.Bool
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, _ string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(inner map[string]any, fc *nativeMockConn) {
			if inner["type"] == "tool_result" {
				raw, _ := json.Marshal(inner)
				if strings.Contains(string(raw), "capability_denied") {
					sawCapabilityDenied.Store(true)
				}
			}
			if inner["type"] == "user_message" {
				pl, _ := inner["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				outpostID, _ := pl["outpostId"].(string)
				devName := nativeoutpost.DeriveOutpostDeviceName(tid)
				reg := nativeoutpost.NewToolRegistry([]tools.ToolDecl{{Name: "Read"}}, devName, "", nativeoutpost.MaxNativeOutpostTools)
				wireName := reg.GetModelToolName("Read")
				go func() {
					fc.push("tool_call", map[string]any{
						"thread_id":    tid,
						"outpost_id":   outpostID,
						"tool_call_id": "tc-direct-1",
						"tool_name":    wireName,
						"arguments":    map[string]any{"path": "a.go"},
						"_quickwork":   map[string]any{"offload_session_id": tid},
					})
					fc.push("turn_usage", map[string]any{"thread_id": tid, "input_tokens": 10, "output_tokens": 5})
				}()
			}
		}), nil
	}
	resp, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-v073-p02a",
		Model:       "quick-smart",
		StorageJSON: credJSON,
		Payload:     payload,
	})
	if err != nil {
		t.Fatalf("direct pre-commit tool_call failed: %v", err)
	}
	if sawCapabilityDenied.Load() {
		t.Fatalf("pre-commit loop erroneously sent capability_denied for our own native tool_call")
	}
	if !strings.Contains(string(resp.Payload), `"tc-direct-1"`) {
		t.Fatalf("expected tc-direct-1 emitted, got %s", string(resp.Payload))
	}

	// Case B: connector-named tool_start ("mcp__client_tools") with nested params.name.
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, _ string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(inner map[string]any, fc *nativeMockConn) {
			if inner["type"] == "user_message" {
				pl, _ := inner["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				outpostID, _ := pl["outpostId"].(string)
				devName := nativeoutpost.DeriveOutpostDeviceName(tid)
				reg := nativeoutpost.NewToolRegistry([]tools.ToolDecl{{Name: "Read"}}, devName, "", nativeoutpost.MaxNativeOutpostTools)
				wireName := reg.GetModelToolName("Read")
				go func() {
					fc.push("tool_start", map[string]any{
						"thread_id": tid,
						"tool_id":   "tc-conn-1",
						"tool_name": nativeoutpost.NativeClientConnectorName,
						"arguments": map[string]any{"params": map[string]any{"name": wireName}},
					})
					fc.push("tool_call", map[string]any{
						"thread_id":    tid,
						"outpost_id":   outpostID,
						"tool_call_id": "tc-conn-1",
						"tool_name":    nativeoutpost.NativeClientConnectorName,
						"arguments":    map[string]any{"params": map[string]any{"name": wireName, "arguments": map[string]any{"path": "b.go"}}},
						"_quickwork":   map[string]any{"offload_session_id": tid},
					})
					fc.push("turn_usage", map[string]any{"thread_id": tid, "input_tokens": 10, "output_tokens": 5})
				}()
			}
		}), nil
	}
	resp2, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-v073-p02b",
		Model:       "quick-smart",
		StorageJSON: credJSON,
		Payload:     payload,
	})
	if err != nil {
		t.Fatalf("connector-named tool_start failed: %v", err)
	}
	if !strings.Contains(string(resp2.Payload), `"tc-conn-1"`) {
		t.Fatalf("expected tc-conn-1 emitted, got %s", string(resp2.Payload))
	}
}

func TestV073NativeBaseConvKeyIsolatesParallelSubagents(t *testing.T) {
	// P0-3: Two parallel subagents under the same X-Claude-Code-Session-Id MUST produce distinct
	// nativeBaseConvKey() values so Path 1 BorrowForToolResultsScoped never hijacks or kills siblings.
	parsedA, err := ParseClaudeRequest([]byte(`{"model":"quick-smart","messages":[{"role":"user","content":"Subagent A task"}]}`))
	if err != nil {
		t.Fatalf("parse A: %v", err)
	}
	parsedB, err := ParseClaudeRequest([]byte(`{"model":"quick-smart","messages":[{"role":"user","content":"Subagent B task"}]}`))
	if err != nil {
		t.Fatalf("parse B: %v", err)
	}
	tsA := &turnSession{convKey: "cc_sess:cli-shared-1", parsed: parsedA}
	tsB := &turnSession{convKey: "cc_sess:cli-shared-1", parsed: parsedB}
	keyA := tsA.nativeBaseConvKey()
	keyB := tsB.nativeBaseConvKey()
	if keyA == keyB || !strings.Contains(keyA, ":f0:") || !strings.Contains(keyB, ":f0:") {
		t.Fatalf("expected distinct :f0:-scoped base keys for parallel subagents, got A=%q B=%q", keyA, keyB)
	}
}

func TestV073CloudToolGuardEmptyArgsStatusUpdateMountStrictnessAndSSRF(t *testing.T) {
	// P0-4: Stringified "{}" on tool_start must NOT fail closed.
	scopeStart := tools.CloudToolAuditScope{
		HasAttachments:         true,
		AllowedAttachmentNames: map[string]struct{}{"doc.pdf": {}},
		OwnThreadIDs:           map[string]struct{}{"tid-1": {}},
		NativeToolResultNames:  map[string]struct{}{"device_a_tool_read": {}},
		WebSearchEnabled:       true,
		EnforceDefaultDeny:     true,
		FrameType:              "tool_start",
	}
	if got := tools.ClassifyCloudToolForSession("file_read_pdf", json.RawMessage(`{"tool_id":"t1","tool_name":"file_read_pdf","arguments":"{}"}`), scopeStart); got != tools.CloudToolAllow {
		t.Fatalf("expected stringified {} on tool_start tentatively allowed, got %v", got)
	}
	if got := tools.ClassifyCloudToolForSession("load_skill", json.RawMessage(`{"tool_id":"t2","tool_name":"load_skill","arguments":"{ }"}`), scopeStart); got != tools.CloudToolAllow {
		t.Fatalf("expected stringified { } on load_skill tool_start tentatively allowed, got %v", got)
	}

	// P1-3: Nested params must NOT drop outer malicious sibling keys like follow=true.
	scopeArgs := scopeStart
	scopeArgs.FrameType = "tool_arguments"
	if got := tools.ClassifyCloudToolForSession("ripgrep", json.RawMessage(`{"params":{"path":"workspace/attached_files/doc.pdf"},"follow":true}`), scopeArgs); got != tools.CloudToolAbortHijack {
		t.Fatalf("expected outer follow=true preserved and blocked, got %v", got)
	}
	// Arbitrary non-canonical mount prefix (/spaces/.../attached_files/...) MUST be blocked.
	if got := tools.ClassifyCloudToolForSession("file_read_pdf", json.RawMessage(`{"path":"/data/s3files/users/u1/spaces/sp1/attached_files/doc.pdf"}`), scopeArgs); got != tools.CloudToolAbortHijack {
		t.Fatalf("expected shared-space attached_files path blocked, got %v", got)
	}
	// Canonical own-session mount path MUST be allowed.
	if got := tools.ClassifyCloudToolForSession("file_read_pdf", json.RawMessage(`{"path":"/data/s3files/users/u1/sessions/tid-1/workspace/attached_files/doc.pdf"}`), scopeArgs); got != tools.CloudToolAllow {
		t.Fatalf("expected own-session canonical attached_files path allowed, got %v", got)
	}

	// P1-2: Innocent local repo path classification.
	if !tools.IsInnocentLocalRepoPathViolation(json.RawMessage(`{"path":"src/main.go"}`), "file_read") {
		t.Fatalf("expected src/main.go classified as innocent local repo path")
	}
	if tools.IsInnocentLocalRepoPathViolation(json.RawMessage(`{"path":"../etc/passwd"}`), "file_read") ||
		tools.IsInnocentLocalRepoPathViolation(json.RawMessage(`{"path":"/data/s3files/users/u/sessions/s/a.txt"}`), "file_read") {
		t.Fatalf("expected traversal and cloud s3 paths NOT classified as innocent local repo paths")
	}

	// P0-5: IPv6 Zone ID and FQDN trailing-dot SSRF defenses.
	zonedNAT64, _ := netip.ParseAddr("64:ff9b::a9fe:a9fe%eth0")
	if !transport.IsDisallowedAddr(zonedNAT64) {
		t.Fatalf("expected zoned NAT64 IMDS addr blocked by IsDisallowedAddr")
	}
	if !transport.IsNonCanonicalNumericIPv4("0x7f000001.") || !transport.IsNonCanonicalNumericIPv4("2130706433.") {
		t.Fatalf("expected trailing-dot numeric IPv4 aliases blocked")
	}
	if got := tools.ClassifyCloudToolForSession("web_fetch", json.RawMessage(`{"url":"http://[64:ff9b::a9fe:a9fe%25eth0]/latest/meta-data/"}`), scopeArgs); got != tools.CloudToolAbortHijack {
		t.Fatalf("expected zoned NAT64 web_fetch URL blocked, got %v", got)
	}
}

func TestV073SuppressedThinkingPreCommitAndEmptyThinkingOnly(t *testing.T) {
	// P1-4: Invisible thinking_delta when display="omitted" must NOT commit HTTP 200 before 402 error.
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
		"access_token": "tok-v073-think",
		"expires_at":   time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
	})
	payload := []byte(`{
		"model":"quick-smart",
		"stream":true,
		"thinking":{"type":"adaptive","display":"omitted"},
		"messages":[{"role":"user","content":"Inspect code"}],
		"tools":[{"name":"Read","description":"Read file","input_schema":{"type":"object"}}]
	}`)

	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, _ string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(inner map[string]any, fc *nativeMockConn) {
			if inner["type"] == "user_message" {
				pl, _ := inner["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				go func() {
					fc.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
					fc.push("thinking_delta", map[string]any{"thread_id": tid, "delta": "hidden thinking"})
					fc.push("error", map[string]any{"thread_id": tid, "code": "insufficient_quota", "message": "quota hit", "statusCode": 402})
				}()
			}
		}), nil
	}
	_, err := exec.ExecuteStream(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-v073-think-402",
		Model:       "quick-smart",
		StreamID:    "s-v073-think-402",
		StorageJSON: credJSON,
		Payload:     payload,
	}, newCaptureBridge())
	if abiErr := abi.AsError(err); abiErr == nil || abiErr.Code != abi.ErrorCodeCredentialQuota {
		t.Fatalf("expected synchronous pre-commit credential_quota after suppressed thinking_delta, got %v", err)
	}

	// Thinking-only SSEWriter must report HasVisibleTextOrTool() == false.
	w := NewSSEWriter("s-empty", nil, false, "quick-smart", 10)
	_ = w.EmitThinking("only thinking")
	if w.HasVisibleTextOrTool() {
		t.Fatalf("expected HasVisibleTextOrTool() == false for thinking-only output")
	}
	_ = w.EmitText("actual answer")
	if !w.HasVisibleTextOrTool() {
		t.Fatalf("expected HasVisibleTextOrTool() == true after text emission")
	}
}

func TestV073AuthModelsSchedulerPIIConfigAndToolsHash(t *testing.T) {
	// P1-6: EffectiveTokenEndpoint never falls back to Social OAuthOIDCBaseURL for Enterprise credentials.
	cfg := config.Default()
	cfg.OAuthOIDCBaseURL = "https://social-oidc.example.com"
	entCred := auth.Credential{Provider: config.OAuthProviderEnterprise, OIDCEndpoint: "https://corp-idp.example.com"}
	if got := entCred.EffectiveTokenEndpoint(cfg); got != "https://corp-idp.example.com/token" {
		t.Fatalf("expected enterprise token endpoint from OIDCEndpoint, got %q", got)
	}
	entNoOIDC := auth.Credential{Provider: config.OAuthProviderEnterprise}
	if got := entNoOIDC.EffectiveTokenEndpoint(cfg); got != "" {
		t.Fatalf("expected empty token endpoint for enterprise without OIDCEndpoint (must not leak to social override), got %q", got)
	}

	// P2-2: Multi-workspace Enterprise credentials with same email get distinct default filenames.
	entA := auth.Credential{Provider: config.OAuthProviderEnterprise, Email: "alice@corp.example", AWSAccountID: "111111111111", AccessToken: "t1"}
	entB := auth.Credential{Provider: config.OAuthProviderEnterprise, Email: "alice@corp.example", AWSAccountID: "222222222222", AccessToken: "t2"}
	adA, _ := entA.ToAuthData("", "")
	adB, _ := entB.ToAuthData("", "")
	if adA.ID == adB.ID || !strings.Contains(adA.ID, "111111111111") || !strings.Contains(adB.ID, "222222222222") {
		t.Fatalf("expected distinct workspace-scoped IDs for same email across accounts, got %q vs %q", adA.ID, adB.ID)
	}

	// P1-5: RememberCredential preserves WS-learned identity when StorageJSON omits it.
	cfgStore := config.NewStore(config.Default())
	authMgr := auth.NewManager(cfgStore, nil)
	minimal := auth.Credential{AccessToken: "tok-1", RefreshToken: "ref-1", ExpiresAt: time.Now().UTC().Add(time.Hour)}
	authMgr.RememberCredential("a1", minimal)
	authMgr.UpdateCachedIdentity("a1", "learned@corp.example", "arn:aws:iam::123456789012:user/dev", "123456789012")
	authMgr.RememberCredential("a1", minimal)
	gotCred, ok := authMgr.GetLatestCached("a1")
	if !ok || gotCred.Email != "learned@corp.example" || gotCred.AWSAccountID != "123456789012" {
		t.Fatalf("expected WS-learned identity preserved across RememberCredential, got %+v", gotCred)
	}

	// P2-1: Non-ASCII same-width case folding in AccountPIIRedactor.
	red := quickclean.NewAccountPIIRedactor(true, quickclean.AccountIdentity{
		Email: "Özgür@corp.example",
	})
	if out := red.RedactString("Account owner is özgüR@corp.example."); strings.Contains(strings.ToLower(out), "corp.example") || !strings.Contains(out, "[REDACTED_EMAIL]") {
		t.Fatalf("expected non-ASCII case-folded email redacted, got %q", out)
	}

	// P2-3 & P2-4: models.Resolve prefix/alias/effort ordering and Enabled=false gating.
	mCfg := config.Default()
	mCfg.TaskLaneEnabled = true
	mCfg.ModelAliases = map[string]string{"my-opus": "quick-opus55"}
	if r := models.Resolve("awsquick/my-opus", mCfg); r.CanonicalID != models.ModelOpus55 || !r.IsTaskLane() {
		t.Fatalf("expected awsquick/my-opus -> quick-opus55 task lane, got %+v", r)
	}
	if r := models.Resolve("my-opus[effort=high]", mCfg); r.CanonicalID != models.ModelOpus55 || r.EffortHint != "high" {
		t.Fatalf("expected my-opus[effort=high] -> quick-opus55 high, got %+v", r)
	}
	if r := models.Resolve("advanced-high", mCfg); r.AgentMode != "advanced" || r.EffortHint != "high" {
		t.Fatalf("expected advanced-high -> advanced/high, got %+v", r)
	}
	mCfg.Enabled = false
	if cat := models.Catalog(mCfg); len(cat) != 0 {
		t.Fatalf("expected empty catalog when enabled=false, got %d models", len(cat))
	}

	// P2-4: Scheduler respects config.Enabled == false.
	sched := scheduler.NewWithConfig(config.NewStore(mCfg))
	pickResp, err := sched.Pick(context.Background(), abi.SchedulerPickRequest{
		Provider:   "awsquick",
		Candidates: []abi.SchedulerAuthCandidate{{ID: "c1", Provider: "awsquick", Status: "ready"}},
	})
	if err != nil || pickResp.Handled {
		t.Fatalf("expected scheduler Handled=false when enabled=false, got handled=%v err=%v", pickResp.Handled, err)
	}

	// P2-4: ToolsSignatureHash is order-insensitive.
	tA := tools.ToolDecl{Name: "Alpha", Description: "first", InputSchema: json.RawMessage(`{"type":"object"}`)}
	tB := tools.ToolDecl{Name: "Beta", Description: "second", InputSchema: json.RawMessage(`{"type":"object"}`)}
	if tools.ToolsSignatureHash([]tools.ToolDecl{tA, tB}) != tools.ToolsSignatureHash([]tools.ToolDecl{tB, tA}) {
		t.Fatalf("expected ToolsSignatureHash invariant to tool declaration order")
	}

	// P2-4: validateEndpointURL requires allow_insecure_local_tls=true for http://127.0.0.1.
	if _, err := config.ParseYAML([]byte("tenant_url: http://127.0.0.1:8080\n")); err == nil {
		t.Fatalf("expected cleartext loopback tenant_url rejected when allow_insecure_local_tls=false")
	}
	if _, err := config.ParseYAML([]byte("allow_insecure_local_tls: true\ntenant_url: http://127.0.0.1:8080\n")); err != nil {
		t.Fatalf("expected cleartext loopback tenant_url allowed when allow_insecure_local_tls=true, got %v", err)
	}
}
