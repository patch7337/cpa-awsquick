package tests

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"
)

type loadedPlugin struct {
	lib     *nativePluginLib
	dllDir  string
	api     *cabiPluginAPI
	hostAPI *cabiHostAPI
	harness *hostHarness
}

func loadRealDLL(t *testing.T) *loadedPlugin {
	t.Helper()
	// Go c-shared libraries keep runtime sysmon threads mapped until process exit (golang/go#11100);
	// use a best-effort cleaned OS temp dir instead of t.TempDir so file locking on teardown
	// does not fail a passing test.
	tmpDir, err := os.MkdirTemp("", "cpa-awsquick-lib-*")
	if err != nil {
		t.Fatalf("mkdtemp: %v", err)
	}
	libPath := filepath.Join(tmpDir, "cpa-awsquick"+sharedLibExt)

	srcDir, err := filepath.Abs(filepath.Join("..", "src"))
	if err != nil {
		_ = os.RemoveAll(tmpDir)
		t.Fatalf("abs src dir: %v", err)
	}
	cmd := exec.Command("go", "build", "-buildmode=c-shared", "-ldflags", "-X main.pluginVersion=0.1.0-test", "-o", libPath, "./cmd/plugin")
	cmd.Dir = srcDir
	buildEnv := append(os.Environ(), "CGO_ENABLED=1")
	if runtime.GOARCH == "amd64" {
		buildEnv = append(buildEnv, "GOAMD64=v1", "CGO_CFLAGS=-march=x86-64")
	} else if runtime.GOOS == "linux" && runtime.GOARCH == "arm64" {
		buildEnv = append(buildEnv, "GOARM64=v8.0", "CGO_CFLAGS=-march=armv8-a")
	}
	cmd.Env = buildEnv
	if out, err := cmd.CombinedOutput(); err != nil {
		_ = os.RemoveAll(tmpDir)
		t.Fatalf("build c-shared plugin failed: %v\n%s", err, string(out))
	}

	lib, err := openNativePlugin(libPath)
	if err != nil {
		_ = os.RemoveAll(tmpDir)
		t.Fatalf("openNativePlugin failed: %v", err)
	}

	h := newHostHarness()
	setActiveHarness(h)

	hostAPI := newCABIHostAPI()
	pluginAPI := newCABIPluginAPI()
	lp := &loadedPlugin{
		lib:     lib,
		dllDir:  tmpDir,
		api:     pluginAPI,
		hostAPI: hostAPI,
		harness: h,
	}

	rc := lib.init(unsafe.Pointer(lp.hostAPI), unsafe.Pointer(lp.api))
	if rc != 0 {
		lp.close()
		t.Fatalf("cliproxy_plugin_init failed rc=%d", rc)
	}
	if uint32(lp.api.abi_version) != 1 {
		lp.close()
		t.Fatalf("unexpected plugin abiVersion %d", lp.api.abi_version)
	}
	return lp
}

func (lp *loadedPlugin) close() {
	if lp.lib != nil {
		lp.lib.shutdown()
	}
	setActiveHarness(nil)
	// Do not FreeLibrary/dlclose a Go c-shared library inside a running Go test host process:
	// Go's c-shared runtime keeps background sysmon threads alive (golang/go#11100);
	// process exit cleans it up safely.
	if lp.hostAPI != nil {
		freeCABIPtr(unsafe.Pointer(lp.hostAPI))
		lp.hostAPI = nil
	}
	if lp.api != nil {
		freeCABIPtr(unsafe.Pointer(lp.api))
		lp.api = nil
	}
	if lp.dllDir != "" {
		_ = os.RemoveAll(lp.dllDir)
		lp.dllDir = ""
	}
}

func (lp *loadedPlugin) call(t *testing.T, method string, reqObj any) (bool, json.RawMessage, map[string]any, int) {
	t.Helper()
	mBytes := append([]byte(method), 0)
	cMethod := (*byte)(allocCBytes(mBytes))
	defer freeCABIPtr(unsafe.Pointer(cMethod))
	var reqBytes []byte
	if reqObj != nil {
		var err error
		reqBytes, err = json.Marshal(reqObj)
		if err != nil {
			t.Fatalf("marshal %s request: %v", method, err)
		}
	}
	var reqPtr unsafe.Pointer
	if len(reqBytes) > 0 {
		reqPtr = allocCBytes(reqBytes)
		defer freeCABIPtr(reqPtr)
	}
	resp := allocCABIBuffer()
	defer freeCABIPtr(unsafe.Pointer(resp))
	rc := lp.lib.call(
		cMethod,
		reqPtr,
		uintptr(len(reqBytes)),
		unsafe.Pointer(resp),
	)
	rawResp := copyCABIBuffer(*resp)
	if resp.ptr != nil {
		lp.lib.free(resp.ptr, uintptr(resp.len))
	}
	var env struct {
		OK     bool            `json:"ok"`
		Result json.RawMessage `json:"result"`
		Error  map[string]any  `json:"error"`
	}
	if len(rawResp) > 0 {
		if err := json.Unmarshal(rawResp, &env); err != nil {
			t.Fatalf("unmarshal %s envelope (%s): %v", method, string(rawResp), err)
		}
	}
	return env.OK, env.Result, env.Error, int(rc)
}

func TestBlackBoxDLLFullLifecycleAndAIDPFlows(t *testing.T) {
	mock := newMockAIDPServer()
	defer mock.Close()

	lp := loadRealDLL(t)
	defer lp.close()

	cfgYAML := fmt.Sprintf(`
enabled: true
ws_host: %q
tenant_url: %q
outpost_registration_url: %q
client_version: "1.2.4759"
session_reuse: true
incognito: true
overflow_fallback: "trim"
max_frame_bytes: 58000
ping_interval_seconds: 45
default_thinking_effort: "medium"
allow_insecure_local_tls: true
oauth_discovery_base_url: %q
oauth_oidc_base_url: %q
`, mock.WSHost(), mock.URL(), mock.URL()+"/outpost/register", mock.URL()+"/sn", mock.URL()+"/oidc")

	// 1. plugin.register & capabilities check
	ok, resRaw, errObj, rc := lp.call(t, "plugin.register", map[string]any{
		"config_yaml":    []byte(cfgYAML),
		"schema_version": 10,
	})
	if !ok || rc != 0 {
		t.Fatalf("plugin.register failed rc=%d err=%+v", rc, errObj)
	}
	var reg struct {
		SchemaVersion uint32 `json:"schema_version"`
		Metadata      struct {
			Name string `json:"Name"`
			Logo string `json:"Logo"`
		} `json:"metadata"`
		Capabilities struct {
			ModelRegistrar        bool     `json:"model_registrar"`
			ModelProvider         bool     `json:"model_provider"`
			AuthProvider          bool     `json:"auth_provider"`
			Scheduler             bool     `json:"scheduler"`
			Executor              bool     `json:"executor"`
			ExecutorModelScope    string   `json:"executor_model_scope"`
			ExecutorInputFormats  []string `json:"executor_input_formats"`
			ExecutorOutputFormats []string `json:"executor_output_formats"`
			QuotaProvider         bool     `json:"quota_provider"`
		} `json:"capabilities"`
	}
	if err := json.Unmarshal(resRaw, &reg); err != nil {
		t.Fatalf("decode registration: %v", err)
	}
	if reg.SchemaVersion != 10 || reg.Capabilities.ExecutorModelScope != "oauth" || !reg.Capabilities.Scheduler || !reg.Capabilities.QuotaProvider {
		t.Fatalf("unexpected registration: %+v", reg)
	}
	if !strings.HasPrefix(reg.Metadata.Logo, "data:image/png;base64,") {
		t.Fatalf("expected embedded official Amazon Quick PNG logo in metadata, got %q", reg.Metadata.Logo)
	}

	ok, authIDRaw, errObj, _ := lp.call(t, "auth.identifier", nil)
	if !ok {
		t.Fatalf("auth.identifier failed: %+v", errObj)
	}
	var authIDResp struct {
		Identifier          string   `json:"identifier"`
		Identifiers         []string `json:"identifiers"`
		CredentialProviders []string `json:"credential_providers"`
		Entries             []struct {
			Identifier string `json:"identifier"`
			Name       string `json:"name"`
			Logo       string `json:"logo"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(authIDRaw, &authIDResp); err != nil {
		t.Fatalf("decode auth.identifier: %v", err)
	}
	if authIDResp.Identifier != "awsquick" || len(authIDResp.Entries) != 1 || authIDResp.Entries[0].Identifier != "awsquick" || authIDResp.Entries[0].Name != "Amazon Quick" || authIDResp.Entries[0].Logo != reg.Metadata.Logo {
		t.Fatalf("unexpected auth.identifier entries/logo: %+v", authIDResp)
	}

	// 2. model.register & model.for_auth & scheduler.pick & executor.count_tokens
	ok, _, _, _ = lp.call(t, "model.for_auth", map[string]any{"AuthID": "a1", "AuthProvider": "awsquick"})
	if !ok {
		t.Fatalf("model.for_auth failed")
	}
	ok, foreignRaw, _, _ := lp.call(t, "scheduler.pick", map[string]any{
		"Provider":   "codex",
		"Candidates": []map[string]any{{"ID": "c1", "Provider": "codex", "Status": "ready"}},
	})
	if !ok {
		t.Fatalf("scheduler.pick failed")
	}
	var pickForeign struct{ Handled bool }
	_ = json.Unmarshal(foreignRaw, &pickForeign)
	if pickForeign.Handled {
		t.Fatalf("scheduler must ignore foreign provider")
	}

	ok, tokRaw, _, _ := lp.call(t, "executor.count_tokens", map[string]any{
		"Model":   "quick-smart",
		"Payload": []byte(`{"model":"quick-smart","messages":[{"role":"user","content":"Hello offline counter"}]}`),
	})
	if !ok {
		t.Fatalf("executor.count_tokens failed")
	}
	var tokResp struct{ Payload []byte }
	_ = json.Unmarshal(tokRaw, &tokResp)
	if !strings.Contains(string(tokResp.Payload), "input_tokens") {
		t.Fatalf("unexpected count_tokens payload: %s", string(tokResp.Payload))
	}

	// 3. Real Discovery Loopback OAuth flow via DLL
	ok, startRaw, errObj, _ := lp.call(t, "auth.login.start", map[string]any{"Provider": "awsquick"})
	if !ok {
		t.Fatalf("auth.login.start failed: %+v", errObj)
	}
	var startResp struct {
		URL   string
		State string
	}
	_ = json.Unmarshal(startRaw, &startResp)
	u, _ := url.Parse(startResp.URL)
	parts := regexp.MustCompile(`^desktop:([^:]+):([0-9]+):(.+)$`).FindStringSubmatch(u.Query().Get("qwSurface"))
	if len(parts) != 4 {
		t.Fatalf("unexpected qwSurface %q", u.Query().Get("qwSurface"))
	}
	noRedir := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r1, err := noRedir.Get(fmt.Sprintf("http://127.0.0.1:%s/callback?nonce=%s&tenantUrl=%s&idcRegion=us-east-1", parts[2], url.QueryEscape(parts[1]), url.QueryEscape(mock.URL())))
	if err != nil || r1.StatusCode != http.StatusFound {
		t.Fatalf("GET /callback failed: err=%v resp=%v", err, r1)
	}
	r1.Body.Close()
	r2, err := noRedir.Get(fmt.Sprintf("http://127.0.0.1:%s/?code=dll-code-1&state=%s", parts[2], url.QueryEscape(startResp.State)))
	if err != nil || r2.StatusCode != http.StatusOK {
		t.Fatalf("GET / failed: err=%v resp=%v", err, r2)
	}
	r2.Body.Close()

	ok, pollRaw, _, _ := lp.call(t, "auth.login.poll", map[string]any{"Provider": "awsquick", "State": startResp.State})
	if !ok {
		t.Fatalf("auth.login.poll failed")
	}
	var pollResp struct {
		Status string
		Auth   struct {
			ID          string
			Provider    string
			StorageJSON []byte
		}
	}
	_ = json.Unmarshal(pollRaw, &pollResp)
	if pollResp.Status != "success" || pollResp.Auth.Provider != "awsquick" {
		t.Fatalf("unexpected poll response: %+v", pollResp)
	}
	var provisionedCred struct {
		ChatAgentID   string `json:"chat_agent_id"`
		ChatAgentName string `json:"chat_agent_name"`
	}
	if err := json.Unmarshal(pollResp.Auth.StorageJSON, &provisionedCred); err != nil {
		t.Fatalf("decode provisioned storage_json: %v", err)
	}
	if !strings.HasPrefix(provisionedCred.ChatAgentID, "arn:aws:quicksight:us-east-1:123456789012:agent/") ||
		provisionedCred.ChatAgentName != "API Coding Bridge" ||
		mock.agentSearchCalls.Load() < 1 || mock.agentCreateCalls.Load() != 1 {
		t.Fatalf("expected login to check & auto-create API Coding Bridge, got cred=%+v search=%d create=%d",
			provisionedCred, mock.agentSearchCalls.Load(), mock.agentCreateCalls.Load())
	}

	// 4. End-to-End Stream Turn 1: incognito downgrade retry + image upload + thinking + Track A tool + vx() denial
	sc1 := lp.harness.prepareStream("dll-stream-1")
	imgB64 := base64.StdEncoding.EncodeToString([]byte("DLLPNG"))
	req1Payload := fmt.Sprintf(`{
		"model":"quick-smart",
		"thinking":{"type":"enabled","budget_tokens":20000},
		"messages":[{"role":"user","content":[
			{"type":"text","text":"FIRST_TURN inspect image"},
			{"type":"image","source":{"type":"base64","media_type":"image/png","data":"%s"}}
		]}],
		"tools":[{"name":"read_file","description":"read file","input_schema":{"type":"object"}}]
	}`, imgB64)

	ok, _, errObj, _ = lp.call(t, "executor.execute_stream", map[string]any{
		"AuthID":      "acct-dll",
		"Model":       "quick-smart",
		"stream_id":   "dll-stream-1",
		"Headers":     http.Header{"X-Conversation-Id": {"conv-dll-1"}},
		"StorageJSON": pollResp.Auth.StorageJSON,
		"Payload":     []byte(req1Payload),
	})
	if !ok {
		t.Fatalf("execute_stream turn 1 failed: %+v", errObj)
	}
	select {
	case <-sc1.done:
	case <-time.After(5 * time.Second):
		lp.harness.mu.Lock()
		t.Fatalf("timeout waiting for dll-stream-1 (chunks=%d, closed=%v, logs=%+v)", len(sc1.chunks), sc1.closed, lp.harness.logs)
		lp.harness.mu.Unlock()
	}
	sse1 := strings.Join(sc1.chunks, "")
	if !strings.Contains(sse1, `"thinking_delta"`) || !strings.Contains(sse1, `"name":"read_file"`) || !strings.Contains(sse1, `"stop_reason":"tool_use"`) {
		t.Fatalf("unexpected Turn 1 SSE:\n%s", sse1)
	}
	if strings.Contains(sse1, "<client_tool_call>") {
		t.Fatalf("raw tag leaked in SSE")
	}
	if mock.capabilityDeniedCount.Load() < 1 {
		t.Fatalf("expected vx() capability_denied reply")
	}

	// 5. Turn 2: Shadow Transcript delta verification (must NOT repeat "FIRST_TURN inspect image")
	toolIDMatch := regexp.MustCompile(`"id":"(toolu_[^"]+)"`).FindStringSubmatch(sse1)
	if len(toolIDMatch) != 2 {
		t.Fatalf("failed to extract toolu_ id from Turn 1 SSE:\n%s", sse1)
	}
	turn1ToolID := toolIDMatch[1]
	sc2 := lp.harness.prepareStream("dll-stream-2")
	req2Payload := fmt.Sprintf(`{
		"model":"quick-smart",
		"messages":[
			{"role":"user","content":[{"type":"text","text":"FIRST_TURN inspect image"},{"type":"image","source":{"type":"base64","media_type":"image/png","data":"%s"}}]},
			{"role":"assistant","content":[{"type":"text","text":"Calling tool now. "},{"type":"tool_use","id":%q,"name":"read_file","input":{"path":"go.mod"}}]},
			{"role":"user","content":[{"type":"tool_result","tool_use_id":%q,"content":"SECOND_TURN go 1.26"}]}
		],
		"tools":[{"name":"read_file","description":"read file","input_schema":{"type":"object"}}]
	}`, imgB64, turn1ToolID, turn1ToolID)

	ok, _, errObj, _ = lp.call(t, "executor.execute_stream", map[string]any{
		"AuthID":      "acct-dll",
		"Model":       "quick-smart",
		"stream_id":   "dll-stream-2",
		"Headers":     http.Header{"X-Conversation-Id": {"conv-dll-1"}},
		"StorageJSON": pollResp.Auth.StorageJSON,
		"Payload":     []byte(req2Payload),
	})
	if !ok {
		t.Fatalf("execute_stream turn 2 failed: %+v", errObj)
	}
	select {
	case <-sc2.done:
	case <-time.After(5 * time.Second):
		t.Fatalf("timeout waiting for dll-stream-2")
	}
	mock.mu.Lock()
	lastUM := mock.userMessages[len(mock.userMessages)-1]
	mock.mu.Unlock()
	if strings.Contains(lastUM.Content, "FIRST_TURN") || !strings.Contains(lastUM.Content, "SECOND_TURN") {
		t.Fatalf("expected Shadow Transcript delta-only Turn 2 prompt, got:\n%s", lastUM.Content)
	}
	if lastUM.ChatAgentID != provisionedCred.ChatAgentID {
		t.Fatalf("expected Turn 2 user_message.chat_agent_id=%q, got %q", provisionedCred.ChatAgentID, lastUM.ChatAgentID)
	}
	// Note WS wire protocol verification from Turn 1/2:
	mock.mu.Lock()
	wsOrg := mock.wsOriginHeaders[0]
	wsAuth := mock.wsAuthHeaders[0]
	s3CT := mock.s3PutContentTypes[0]
	s3Auth := mock.s3PutAuthHeaders[0]
	qbsObj := mock.qbsStatusBodyIsObject[0]
	mock.mu.Unlock()
	if wsOrg != "file://" || wsAuth != "" {
		t.Fatalf("WS headers violation Origin=%q Auth=%q", wsOrg, wsAuth)
	}
	if s3CT != "application/octet-stream" || s3Auth != "" || !qbsObj {
		t.Fatalf("attachment pipeline violation s3CT=%q s3Auth=%q qbsObj=%v", s3CT, s3Auth, qbsObj)
	}

	// 6. Test History Offloading + Overflow Fallback "chunk" + Reconfigure session_reuse=false (session_delete)
	chunkCfgYAML := strings.Replace(cfgYAML, "session_reuse: true", "session_reuse: false", 1)
	chunkCfgYAML = strings.Replace(chunkCfgYAML, `overflow_fallback: "trim"`, `overflow_fallback: "chunk"`, 1)
	chunkCfgYAML = strings.Replace(chunkCfgYAML, "max_frame_bytes: 58000", "max_frame_bytes: 4096", 1)
	ok, _, errObj, _ = lp.call(t, "plugin.reconfigure", map[string]any{"config_yaml": []byte(chunkCfgYAML), "schema_version": 10})
	if !ok {
		t.Fatalf("plugin.reconfigure failed: %+v", errObj)
	}
	scChunk := lp.harness.prepareStream("dll-stream-chunk")
	ok, _, errObj, _ = lp.call(t, "executor.execute_stream", map[string]any{
		"AuthID":      "acct-dll",
		"Model":       "quick-smart",
		"stream_id":   "dll-stream-chunk",
		"Headers":     http.Header{"X-Conversation-Id": {"conv-dll-chunk"}},
		"StorageJSON": pollResp.Auth.StorageJSON,
		"Payload":     []byte(`{"model":"quick-smart","messages":[{"role":"user","content":"` + strings.Repeat("HistoryContext ", 400) + `"},{"role":"assistant","content":"ok"},{"role":"user","content":"` + strings.Repeat("FinalChunkWord ", 400) + `"}]}`),
	})
	if !ok {
		t.Fatalf("execute_stream chunk failed: %+v", errObj)
	}
	select {
	case <-scChunk.done:
	case <-time.After(5 * time.Second):
		t.Fatalf("timeout waiting for chunk stream")
	}
	var foundCtxTxt bool
	var delCount int
	deadline := time.Now().Add(500 * time.Millisecond)
	for {
		mock.mu.Lock()
		foundCtxTxt = false
		for _, fn := range mock.uploadedFilenames {
			if strings.HasPrefix(fn, "context_part_") {
				foundCtxTxt = true
			}
		}
		delCount = len(mock.deletedSessionIDs)
		mock.mu.Unlock()
		if foundCtxTxt && delCount >= 1 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !foundCtxTxt || delCount < 1 {
		t.Fatalf("expected context_part_*.txt upload (%v) and session_delete (%d)", foundCtxTxt, delCount)
	}

	// 7. Restore normal budget & test all 5 error classes + quota.fetch!
	ok, _, _, _ = lp.call(t, "plugin.reconfigure", map[string]any{"config_yaml": []byte(cfgYAML), "schema_version": 10})
	if !ok {
		t.Fatalf("reconfigure restore failed")
	}
	for _, tc := range []struct {
		mode string
		want string
	}{
		{"quota", "credential_quota"},
		{"rate_limit", "transient_rate_limit"},
		{"bad_request", "request_scoped"},
	} {
		mock.SetWSMode(tc.mode)
		ok, _, errObj, _ = lp.call(t, "executor.execute_stream", map[string]any{
			"AuthID":      "acct-dll",
			"Model":       "quick-smart",
			"stream_id":   "err-" + tc.mode,
			"Headers":     http.Header{"X-Conversation-Id": {"conv-" + tc.mode}},
			"StorageJSON": pollResp.Auth.StorageJSON,
			"Payload":     []byte(`{"model":"quick-smart","messages":[{"role":"user","content":"trigger error"}]}`),
		})
		if ok || errObj["code"] != tc.want {
			t.Fatalf("mode %s: expected error code %q, got ok=%v err=%+v", tc.mode, tc.want, ok, errObj)
		}
	}

	// Mid-stream truncation -> stream_truncated via host.stream.close!
	mock.SetWSMode("truncate")
	scTrunc := lp.harness.prepareStream("err-truncate")
	ok, _, errObj, _ = lp.call(t, "executor.execute_stream", map[string]any{
		"AuthID":      "acct-dll",
		"Model":       "quick-smart",
		"stream_id":   "err-truncate",
		"Headers":     http.Header{"X-Conversation-Id": {"conv-truncate"}},
		"StorageJSON": pollResp.Auth.StorageJSON,
		"Payload":     []byte(`{"model":"quick-smart","messages":[{"role":"user","content":"truncate"}]}`),
	})
	if !ok {
		t.Fatalf("expected initial stream accept before mid-stream drop, got %+v", errObj)
	}
	select {
	case <-scTrunc.done:
	case <-time.After(5 * time.Second):
		t.Fatalf("timeout waiting for truncate close")
	}
	if scTrunc.errObj["code"] != "stream_truncated" {
		t.Fatalf("expected stream_truncated error detail, got %+v", scTrunc.errObj)
	}
	mock.SetWSMode("")

	// Quota fetch + 403 forbidden + auth.refresh unauthorized check
	ok, qRaw, errObj, _ := lp.call(t, "quota.fetch", map[string]any{
		"auth_id":      "acct-dll",
		"provider":     "awsquick",
		"storage_json": pollResp.Auth.StorageJSON,
	})
	if !ok || !strings.Contains(string(qRaw), `"PRO"`) {
		t.Fatalf("quota.fetch unexpected: ok=%v raw=%s err=%+v", ok, string(qRaw), errObj)
	}

	forbiddenStorage, _ := json.Marshal(map[string]any{
		"type":         "awsquick",
		"provider":     "social",
		"tenant_url":   mock.URL(),
		"access_token": "quota-forbidden",
	})
	ok, _, errObj, _ = lp.call(t, "quota.fetch", map[string]any{
		"auth_id":      "acct-forbidden",
		"provider":     "awsquick",
		"storage_json": forbiddenStorage,
	})
	if ok || errObj["code"] != "forbidden" {
		t.Fatalf("expected forbidden error on quota 403, got ok=%v err=%+v", ok, errObj)
	}

	badRefStorage, _ := json.Marshal(map[string]any{
		"type":          "awsquick",
		"provider":      "social",
		"tenant_url":    mock.URL(),
		"oidc_endpoint": mock.URL() + "/oidc",
		"client_id":     "mock-client-id",
		"access_token":  "acc-expired",
		"refresh_token": "bad-refresh",
	})
	ok, _, errObj, _ = lp.call(t, "auth.refresh", map[string]any{
		"AuthID":       "acct-unauth",
		"AuthProvider": "awsquick",
		"StorageJSON":  badRefStorage,
	})
	if ok || errObj["code"] != "unauthorized" {
		t.Fatalf("expected unauthorized error on invalid_grant refresh, got ok=%v err=%+v", ok, errObj)
	}

	// 8. Secret Redaction audit over captured host.log records
	lp.harness.mu.Lock()
	logsJSON, _ := json.Marshal(lp.harness.logs)
	lp.harness.mu.Unlock()
	for _, secret := range []string{"acc-secret-tok", "ref-secret-tok", "mock-client-secret-topsecret"} {
		if strings.Contains(string(logsJSON), secret) {
			t.Fatalf("SECURITY VIOLATION: secret %q leaked into host.log: %s", secret, string(logsJSON))
		}
	}

	// 9. Refactored Architecture Black-Box Checks (default incognito=false + session_create,
	// parallel same-account no_thread_id, chunked+3-family auto-refusal, Gateway CBOR+Quota, Enterprise refresh, real timeout)
	defaultCfgYAML := fmt.Sprintf(`
enabled: true
ws_host: %q
tenant_url: %q
client_version: "1.2.4759"
session_reuse: false
allow_insecure_local_tls: true
first_event_timeout_seconds: 5
stream_idle_timeout_seconds: 10
turn_timeout_seconds: 15
`, mock.WSHost(), mock.URL())
	ok, _, errObj, _ = lp.call(t, "plugin.reconfigure", map[string]any{"config_yaml": []byte(defaultCfgYAML), "schema_version": 10})
	if !ok {
		t.Fatalf("reconfigure defaultCfgYAML failed: %+v", errObj)
	}

	// 9a. Parallel same-account streams omitting thread_id
	mock.SetWSMode("no_thread_id")
	var parWG sync.WaitGroup
	parSSE := make([]string, 2)
	for i, promptTag := range []string{"PARALLEL_ONE", "PARALLEL_TWO"} {
		parWG.Add(1)
		go func(idx int, marker string) {
			defer parWG.Done()
			sid := fmt.Sprintf("dll-par-%d", idx)
			sc := lp.harness.prepareStream(sid)
			okCall, _, eObj, _ := lp.call(t, "executor.execute_stream", map[string]any{
				"AuthID":      "acct-parallel-shared",
				"Model":       "quick-smart",
				"stream_id":   sid,
				"StorageJSON": pollResp.Auth.StorageJSON,
				"Payload":     []byte(fmt.Sprintf(`{"model":"quick-smart","messages":[{"role":"user","content":"%s"}]}`, marker)),
			})
			if !okCall {
				t.Errorf("parallel execute_stream %d failed: %+v", idx, eObj)
				return
			}
			select {
			case <-sc.done:
			case <-time.After(5 * time.Second):
				t.Errorf("timeout waiting for parallel stream %d", idx)
				return
			}
			parSSE[idx] = strings.Join(sc.chunks, "")
		}(i, promptTag)
	}
	parWG.Wait()
	if !strings.Contains(parSSE[0], "isolated-P1") || !strings.Contains(parSSE[1], "isolated-P2") {
		t.Fatalf("parallel same-account streams failed:\n[0]=%s\n[1]=%s", parSSE[0], parSSE[1])
	}
	if mock.sessionCreatedCount.Load() < 2 {
		t.Fatalf("expected session_create emitted under default incognito=false, got %d", mock.sessionCreatedCount.Load())
	}

	// 9b. Chunked frame + 3-family blocking RPC auto-refusal mid-turn
	mock.SetWSMode("chunked_and_refusals")
	scRef := lp.harness.prepareStream("dll-chunked-refusals")
	ok, _, errObj, _ = lp.call(t, "executor.execute_stream", map[string]any{
		"AuthID":      "acct-refusal",
		"Model":       "quick-smart",
		"stream_id":   "dll-chunked-refusals",
		"StorageJSON": pollResp.Auth.StorageJSON,
		"Payload":     []byte(`{"model":"quick-smart","messages":[{"role":"user","content":"Run test"}]}`),
	})
	if !ok {
		t.Fatalf("chunked_and_refusals failed: %+v", errObj)
	}
	select {
	case <-scRef.done:
	case <-time.After(5 * time.Second):
		t.Fatalf("timeout waiting for chunked_and_refusals stream")
	}
	if !strings.Contains(strings.Join(scRef.chunks, ""), "chunked-after-3-refusals") {
		t.Fatalf("expected reassembled chunked response after 3 auto-refusals, got: %v", scRef.chunks)
	}

	// 9c. Gateway CBOR executor.execute + Gateway quota.fetch + Enterprise form refresh
	mock.SetWSMode("")
	gwCredJSON, _ := json.Marshal(map[string]any{
		"type":           "awsquick",
		"provider":       "gateway",
		"tenant_url":     mock.URL(),
		"ws_host":        mock.WSHost(),
		"token_endpoint": mock.URL() + "/oauth2/token",
		"client_id":      "ent-cid-1",
		"aws_account_id": "123456789012",
		"id_token":       "gw-id-jwt",
		"access_token":   "gw-acc-1",
		"refresh_token":  "gw-ref-1",
	})
	ok, gwExecRaw, errObj, _ := lp.call(t, "executor.execute", map[string]any{
		"AuthID":      "acct-gw-dll",
		"Model":       "quick-smart",
		"StorageJSON": gwCredJSON,
		"Payload":     []byte(`{"model":"quick-smart","messages":[{"role":"user","content":"Gateway CBOR hello"}]}`),
	})
	if !ok || !strings.Contains(decodeExecPayload(t, gwExecRaw), "gateway-cbor-reply") {
		t.Fatalf("Gateway CBOR executor.execute failed: ok=%v raw=%s err=%+v", ok, string(gwExecRaw), errObj)
	}
	ok, gwQuotaRaw, errObj, _ := lp.call(t, "quota.fetch", map[string]any{
		"auth_id":      "acct-gw-dll",
		"provider":     "awsquick",
		"storage_json": gwCredJSON,
	})
	if !ok || !strings.Contains(string(gwQuotaRaw), "ENTERPRISE_GATEWAY") || mock.gatewayQuotaCalls.Load() < 1 {
		t.Fatalf("Gateway quota.fetch failed: ok=%v raw=%s err=%+v calls=%d", ok, string(gwQuotaRaw), errObj, mock.gatewayQuotaCalls.Load())
	}
	ok, entRefRaw, errObj, _ := lp.call(t, "auth.refresh", map[string]any{
		"AuthID":       "acct-gw-dll",
		"AuthProvider": "awsquick",
		"StorageJSON":  gwCredJSON,
	})
	if !ok || mock.entRefreshCalls.Load() < 1 || !strings.Contains(string(entRefRaw), `"aws_account_id":"123456789012"`) {
		t.Fatalf("Enterprise/Gateway auth.refresh failed: ok=%v raw=%s err=%+v", ok, string(entRefRaw), errObj)
	}

	// 9d. Real first_event_timeout_seconds=5 fires cleanly (5s + 1 pre-output retry = ~10s) while upstream sends continuous pong
	mock.SetWSMode("pong_only")
	startTO := time.Now()
	ok, _, errObj, _ = lp.call(t, "executor.execute_stream", map[string]any{
		"AuthID":      "acct-timeout",
		"Model":       "quick-fast",
		"stream_id":   "dll-timeout",
		"StorageJSON": pollResp.Auth.StorageJSON,
		"Payload":     []byte(`{"model":"quick-fast","messages":[{"role":"user","content":"Hang check"}]}`),
	})
	if ok || time.Since(startTO) < 8*time.Second || time.Since(startTO) > 13*time.Second || errObj["code"] != "transient_transport" {
		t.Fatalf("expected ~10s (5s x 2 attempts) transient_transport timeout under pong_only, ok=%v elapsed=%s err=%+v", ok, time.Since(startTO), errObj)
	}
	mock.SetWSMode("")

	t.Log("all 9 black-box DLL test sections passed cleanly")
}

func decodeExecPayload(t *testing.T, raw json.RawMessage) string {
	t.Helper()
	var resp struct {
		Payload []byte `json:"Payload"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return ""
	}
	return string(resp.Payload)
}

func TestBlackBoxSchemaV16NegotiationAndCallbacks(t *testing.T) {
	mock := newMockAIDPServer()
	defer mock.Close()

	lp := loadRealDLL(t)
	defer lp.close()

	baseCfg := func(enabled bool, schedMode string) string {
		return fmt.Sprintf(`
enabled: %t
scheduler_mode: %q
ws_host: %q
tenant_url: %q
allow_insecure_local_tls: true
oauth_discovery_base_url: %q
oauth_oidc_base_url: %q
`, enabled, schedMode, mock.WSHost(), mock.URL(), mock.URL()+"/sn", mock.URL()+"/oidc")
	}

	// 1. Schema v16 full scheduler mode (CPA v8.1.37 contract)
	ok, raw, errObj, rc := lp.call(t, "plugin.register", map[string]any{
		"config_yaml":    []byte(baseCfg(true, "full")),
		"schema_version": 16,
	})
	if !ok || rc != 0 {
		t.Fatalf("schema v16 register failed rc=%d err=%+v", rc, errObj)
	}
	type v16Caps struct {
		SchemaVersion uint32 `json:"schema_version"`
		Capabilities  struct {
			Executor                      bool `json:"executor"`
			Scheduler                     bool `json:"scheduler"`
			SchedulerAcrossPriorities     bool `json:"scheduler_across_priorities"`
			SchedulerPickCancel           bool `json:"scheduler_pick_cancel"`
			SessionBindingAdvisor         bool `json:"session_binding_advisor"`
			SessionBindingOutcomeObserver bool `json:"session_binding_outcome_observer"`
			SessionBindingRestorer        bool `json:"session_binding_restorer"`
		} `json:"capabilities"`
	}
	var reg v16Caps
	if err := json.Unmarshal(raw, &reg); err != nil {
		t.Fatalf("decode v16 reg: %v", err)
	}
	if reg.SchemaVersion != 16 || !reg.Capabilities.Scheduler || !reg.Capabilities.SchedulerAcrossPriorities || !reg.Capabilities.SchedulerPickCancel || reg.Capabilities.SessionBindingOutcomeObserver || !reg.Capabilities.SessionBindingRestorer || reg.Capabilities.SessionBindingAdvisor {
		t.Fatalf("unexpected v16 full capabilities: %+v", reg)
	}

	// 2. scheduler_mode: "advisor" under Schema v16
	ok, raw, errObj, rc = lp.call(t, "plugin.reconfigure", map[string]any{
		"config_yaml":    []byte(baseCfg(true, "advisor")),
		"schema_version": 16,
	})
	if !ok || rc != 0 {
		t.Fatalf("schema v16 advisor reconfigure failed rc=%d err=%+v", rc, errObj)
	}
	reg = v16Caps{}
	if err := json.Unmarshal(raw, &reg); err != nil {
		t.Fatalf("decode v16 advisor reg: %v", err)
	}
	if reg.Capabilities.Scheduler || !reg.Capabilities.SessionBindingAdvisor || !reg.Capabilities.SchedulerPickCancel || !reg.Capabilities.SessionBindingOutcomeObserver || !reg.Capabilities.SessionBindingRestorer {
		t.Fatalf("unexpected v16 advisor capabilities: %+v", reg)
	}

	// 2b. scheduler_mode: "advisor" under Schema v14
	ok, raw, errObj, rc = lp.call(t, "plugin.reconfigure", map[string]any{
		"config_yaml":    []byte(baseCfg(true, "advisor")),
		"schema_version": 14,
	})
	if !ok || rc != 0 {
		t.Fatalf("schema v14 advisor reconfigure failed rc=%d err=%+v", rc, errObj)
	}
	reg = v16Caps{}
	if err := json.Unmarshal(raw, &reg); err != nil {
		t.Fatalf("decode v14 advisor reg: %v", err)
	}
	if reg.SchemaVersion != 14 || reg.Capabilities.Scheduler || !reg.Capabilities.SessionBindingAdvisor || !reg.Capabilities.SchedulerPickCancel || reg.Capabilities.SessionBindingOutcomeObserver || reg.Capabilities.SessionBindingRestorer {
		t.Fatalf("unexpected v14 advisor capabilities: %+v", reg)
	}

	// 3. enabled: false disables all declared capabilities
	ok, raw, errObj, rc = lp.call(t, "plugin.reconfigure", map[string]any{
		"config_yaml":    []byte(baseCfg(false, "full")),
		"schema_version": 16,
	})
	if !ok || rc != 0 {
		t.Fatalf("enabled=false reconfigure failed rc=%d err=%+v", rc, errObj)
	}
	reg = v16Caps{}
	_ = json.Unmarshal(raw, &reg)
	if reg.Capabilities.Executor || reg.Capabilities.Scheduler || reg.Capabilities.SessionBindingAdvisor || reg.Capabilities.SessionBindingRestorer {
		t.Fatalf("expected empty capabilities when enabled=false, got %+v", reg)
	}

	// Re-enable for callback tests
	ok, _, errObj, rc = lp.call(t, "plugin.reconfigure", map[string]any{
		"config_yaml":    []byte(baseCfg(true, "full")),
		"schema_version": 16,
	})
	if !ok || rc != 0 {
		t.Fatalf("re-enable failed rc=%d err=%+v", rc, errObj)
	}

	// 3b. session_binding.restore.{event,lookup,release} round-trip
	ok, _, errObj, _ = lp.call(t, "session_binding.restore.event", map[string]any{
		"binding_key":  "bind-1",
		"session_key":  "sess-1",
		"provider":     "awsquick",
		"model":        "quick-balanced",
		"auth_id":      "acct-r1",
		"affinity_ttl": int64(time.Hour),
		"committed":    true,
		"sequence":     1,
	})
	if !ok {
		t.Fatalf("session_binding.restore.event failed: %+v", errObj)
	}
	ok, lookupRaw, errObj, _ := lp.call(t, "session_binding.restore.lookup", map[string]any{
		"binding_key": "bind-1",
		"session_key": "sess-1",
		"provider":    "awsquick",
		"candidates":  []map[string]any{{"ID": "acct-r1", "Provider": "awsquick", "Status": "ready"}},
	})
	if !ok {
		t.Fatalf("session_binding.restore.lookup failed: %+v", errObj)
	}
	var lookupResp struct {
		AuthID  string `json:"auth_id"`
		Handled bool   `json:"handled"`
	}
	_ = json.Unmarshal(lookupRaw, &lookupResp)
	if !lookupResp.Handled || lookupResp.AuthID != "acct-r1" {
		t.Fatalf("expected restore lookup hit acct-r1, got %+v", lookupResp)
	}
	ok, _, errObj, _ = lp.call(t, "session_binding.restore.release", map[string]any{
		"binding_keys": []string{"bind-1"},
		"session_keys": []string{"sess-1"},
		"auth_id":      "acct-r1",
		"sequence":     2,
	})
	if !ok {
		t.Fatalf("session_binding.restore.release failed: %+v", errObj)
	}
	ok, lookupRaw2, _, _ := lp.call(t, "session_binding.restore.lookup", map[string]any{
		"binding_key": "bind-1",
		"provider":    "awsquick",
	})
	lookupResp = struct {
		AuthID  string `json:"auth_id"`
		Handled bool   `json:"handled"`
	}{}
	_ = json.Unmarshal(lookupRaw2, &lookupResp)
	if !ok || lookupResp.Handled {
		t.Fatalf("expected restore lookup miss after release, got ok=%v resp=%+v", ok, lookupResp)
	}

	// 4. host.context.wait immediate wakeup mid-call returns 499 / connection_lifecycle
	mock.SetWSMode("pong_only")
	gwCredJSON, _ := json.Marshal(map[string]any{
		"type":           "awsquick",
		"provider":       "gateway",
		"tenant_url":     mock.URL(),
		"ws_host":        mock.WSHost(),
		"token_endpoint": mock.URL() + "/oauth2/token",
		"client_id":      "ent-cid-1",
		"aws_account_id": "123456789012",
		"id_token":       "gw-id-jwt",
		"access_token":   "gw-acc-1",
		"refresh_token":  "gw-ref-1",
	})
	// Cancel only once the plugin is provably parked inside host.context.wait (the harness records
	// each callback hit), instead of racing a fixed 80ms sleep against the dial + first-event path.
	go func() {
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			lp.harness.mu.Lock()
			hits := lp.harness.callbackHits["host.context.wait"]
			lp.harness.mu.Unlock()
			if hits >= 1 {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		lp.harness.markContextDone("cb-cancel-wait-1")
	}()
	ok, _, errObj, _ = lp.call(t, "executor.execute", map[string]any{
		"AuthID":           "acct-cancel-dll",
		"Model":            "quick-smart",
		"host_callback_id": "cb-cancel-wait-1",
		"StorageJSON":      gwCredJSON,
		"Payload":          []byte(`{"model":"quick-smart","messages":[{"role":"user","content":"Cancel test"}]}`),
	})
	if ok || errObj["code"] != "connection_lifecycle" {
		t.Fatalf("expected connection_lifecycle (499) on host.context.wait wakeup, got ok=%v err=%+v", ok, errObj)
	}
	lp.harness.mu.Lock()
	waitHits := lp.harness.callbackHits["host.context.wait"]
	lp.harness.mu.Unlock()
	if waitHits < 1 {
		t.Fatalf("expected host.context.wait callback hit >= 1, got %d", waitHits)
	}
	mock.SetWSMode("")

	// 4b. A 499 cancel must tear down only the affected attempt: the SAME account and credential
	// must immediately serve a healthy turn afterwards, proving the cancel path neither poisons
	// the account's cached credential nor strands its pooled transport in an unusable state.
	ok, afterCancelRaw, errObj, _ := lp.call(t, "executor.execute", map[string]any{
		"AuthID":      "acct-cancel-dll",
		"Model":       "quick-smart",
		"StorageJSON": gwCredJSON,
		"Payload":     []byte(`{"model":"quick-smart","messages":[{"role":"user","content":"After cancel"}]}`),
	})
	if !ok || !strings.Contains(decodeExecPayload(t, afterCancelRaw), "gateway-cbor-reply") {
		t.Fatalf("same account must serve a healthy turn right after a 499 cancel: ok=%v raw=%s err=%+v", ok, string(afterCancelRaw), errObj)
	}

	// 5. host.auth.save callback round-trip via expired credential refresh during executor.execute
	expiredGWCredJSON, _ := json.Marshal(map[string]any{
		"type":           "awsquick",
		"provider":       "gateway",
		"tenant_url":     mock.URL(),
		"ws_host":        mock.WSHost(),
		"token_endpoint": mock.URL() + "/oauth2/token",
		"client_id":      "ent-cid-1",
		"aws_account_id": "123456789012",
		"id_token":       "gw-id-jwt-old",
		"access_token":   "gw-acc-old",
		"refresh_token":  "gw-ref-1",
		"expires_at":     time.Now().UTC().Add(-10 * time.Minute).Format(time.RFC3339),
	})
	lp.harness.mu.Lock()
	lp.harness.authFiles["awsquick-gw-save.json"] = expiredGWCredJSON
	lp.harness.mu.Unlock()
	ok, execSaveRaw, errObj, _ := lp.call(t, "executor.execute", map[string]any{
		"AuthID":      "awsquick-gw-save.json",
		"Model":       "quick-smart",
		"StorageJSON": expiredGWCredJSON,
		"Payload":     []byte(`{"model":"quick-smart","messages":[{"role":"user","content":"Refresh save test"}]}`),
	})
	if !ok || !strings.Contains(decodeExecPayload(t, execSaveRaw), "gateway-cbor-reply") {
		t.Fatalf("executor.execute with expired cred failed: ok=%v raw=%s err=%+v", ok, string(execSaveRaw), errObj)
	}
	lp.harness.mu.Lock()
	savedHits := lp.harness.callbackHits["host.auth.save"]
	savedPayload := append([]byte(nil), lp.harness.savedAuths["awsquick-gw-save.json"]...)
	lp.harness.mu.Unlock()
	if savedHits < 1 || len(savedPayload) == 0 || !strings.Contains(string(savedPayload), "ent-acc-refreshed") {
		t.Fatalf("expected host.auth.save callback hit >= 1 with refreshed token, got hits=%d savedLen=%d payload=%s", savedHits, len(savedPayload), string(savedPayload))
	}
	// The persisted credential is what the host will reload on next process start: it must parse
	// back as an awsquick credential, keep the refresh_token (the mock token endpoint does not
	// rotate it, so dropping it would permanently brick the account), and carry an expires_at
	// that moved into the future instead of the stale past timestamp.
	var savedCred struct {
		Type         string    `json:"type"`
		Provider     string    `json:"provider"`
		AccessToken  string    `json:"access_token"`
		RefreshToken string    `json:"refresh_token"`
		ExpiresAt    time.Time `json:"expires_at"`
		AWSAccountID string    `json:"aws_account_id"`
	}
	if err := json.Unmarshal(savedPayload, &savedCred); err != nil {
		t.Fatalf("host.auth.save payload is not valid JSON: %v\n%s", err, string(savedPayload))
	}
	if savedCred.Type != "awsquick" || savedCred.Provider != "gateway" || savedCred.AWSAccountID != "123456789012" {
		t.Fatalf("host.auth.save must preserve type/provider/account identity, got %+v", savedCred)
	}
	if savedCred.AccessToken != "ent-acc-refreshed" {
		t.Fatalf("host.auth.save must persist the refreshed access_token, got %q", savedCred.AccessToken)
	}
	if savedCred.RefreshToken != "gw-ref-1" {
		t.Fatalf("host.auth.save must preserve the un-rotated refresh_token, got %q", savedCred.RefreshToken)
	}
	if !savedCred.ExpiresAt.After(time.Now().UTC()) {
		t.Fatalf("host.auth.save must advance expires_at into the future, got %s", savedCred.ExpiresAt.Format(time.RFC3339))
	}
}
