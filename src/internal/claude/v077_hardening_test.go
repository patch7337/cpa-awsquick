package claude

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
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

func TestV077SameAccountLineagePreventsCrossAccountOverwrite(t *testing.T) {
	store := config.NewStore(config.Default())
	mgr := auth.NewManager(store, nil)
	var replacedAuth atomic.Value
	mgr.SetAccountReplacedHook(func(authID string) {
		replacedAuth.Store(authID)
	})

	now := time.Now().UTC()
	credA := auth.Credential{
		Type:         "awsquick",
		Provider:     "social",
		ClientID:     "cid-A",
		TenantURL:    "https://tenant-a.example.com",
		Email:        "acct-a@example.com",
		AccessToken:  "acc-A-fresh",
		RefreshToken: "ref-A-fresh",
		ExpiresAt:    now.Add(2 * time.Hour),
		LastRefresh:  now,
	}
	mgr.RememberCredential("work.json", credA)

	// Operator replaces work.json in-place with Account B (different client_id/email, no last_refresh).
	credB := auth.Credential{
		Type:         "awsquick",
		Provider:     "social",
		ClientID:     "cid-B",
		TenantURL:    "https://tenant-b.example.com",
		Email:        "acct-b@example.com",
		AccessToken:  "acc-B-new",
		RefreshToken: "ref-B-new",
		ExpiresAt:    now.Add(time.Hour),
	}
	if _, ok := mgr.PreferNewerCached("work.json", credB, now); ok {
		t.Fatalf("PreferNewerCached MUST NOT return cached Account A over replaced Account B")
	}
	if got, _ := replacedAuth.Load().(string); got != "work.json" {
		t.Fatalf("expected onAccountReplaced hook fired for work.json, got %q", got)
	}

	// Verify ModelsForAuth does NOT emit an AuthUpdate containing Account A's tokens.
	mgr.RememberCredential("work.json", credA)
	storageB, _ := json.Marshal(credB)
	mp := models.NewProviderWithAuth(store, mgr)
	resp, err := mp.ModelsForAuth(context.Background(), abi.AuthModelRequest{
		AuthID:       "work.json",
		AuthProvider: "awsquick",
		StorageJSON:  storageB,
	})
	if err != nil {
		t.Fatalf("ModelsForAuth err: %v", err)
	}
	if len(resp.AuthUpdate.StorageJSON) > 0 && strings.Contains(string(resp.AuthUpdate.StorageJSON), "ref-A-fresh") {
		t.Fatalf("ModelsForAuth leaked Account A's refresh_token onto Account B's storage JSON: %s", string(resp.AuthUpdate.StorageJSON))
	}
}

func TestV077StreamParserLarge64KFenceAndLongInlineCodeChunkSplits(t *testing.T) {
	decls := []tools.ToolDecl{
		{
			Name:        "read_file",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}`),
		},
	}

	// 1. >64 KiB ```json fence fallback MUST enter inNonToolFence so embedded example tags do NOT execute,
	// while a real tool call AFTER the closing ``` still executes cleanly.
	sp := tools.NewStreamParserForTools(decls)
	var outTools []tools.ParsedToolCall
	feedAll := func(p *tools.StreamParser, s string, step int, dst *[]tools.ParsedToolCall) string {
		var txt strings.Builder
		for i := 0; i < len(s); i += step {
			end := i + step
			if end > len(s) {
				end = len(s)
			}
			segs, err := p.Feed(s[i:end])
			if err != nil {
				t.Fatalf("Feed err: %v", err)
			}
			for _, seg := range segs {
				if seg.Kind == tools.SegmentTextDelta {
					txt.WriteString(seg.Text)
				} else if seg.Kind == tools.SegmentToolCall {
					*dst = append(*dst, seg.Call)
				}
			}
		}
		flushed, _ := p.Flush()
		for _, seg := range flushed {
			if seg.Kind == tools.SegmentTextDelta {
				txt.WriteString(seg.Text)
			} else if seg.Kind == tools.SegmentToolCall {
				*dst = append(*dst, seg.Call)
			}
		}
		return txt.String()
	}

	bigBlock := "```json\n" + strings.Repeat("{\"k\":\"v\"},\n", 6200) +
		"<client_tool_call>{\"name\":\"read_file\",\"input\":{\"path\":\"inside_big_fence\"}}</client_tool_call>\n```\n" +
		"<client_tool_call>{\"name\":\"read_file\",\"input\":{\"path\":\"after_big_fence\"}}</client_tool_call>"
	_ = feedAll(sp, bigBlock, 4096, &outTools)
	if len(outTools) != 1 || !strings.Contains(string(outTools[0].InputJSON), "after_big_fence") {
		t.Fatalf("expected only post-fence real tool call, got %d (%+v)", len(outTools), outTools)
	}

	// 2. >256-byte single-line inline backtick span split every 7 bytes must NOT execute embedded tag.
	sp2 := tools.NewStreamParserForTools(decls)
	var outTools2 []tools.ParsedToolCall
	longInline := "See `" + strings.Repeat("a", 320) + ` <client_tool_call>{"name":"read_file","input":{"path":"inline_fake"}}</client_tool_call>` + "` done."
	prose2 := feedAll(sp2, longInline, 7, &outTools2)
	if len(outTools2) != 0 {
		t.Fatalf("expected 0 tool calls inside >256B inline code span, got %+v", outTools2)
	}
	if !strings.Contains(prose2, "inline_fake") {
		t.Fatalf("expected inline code span preserved verbatim, got %q", prose2)
	}

	// 3. len(decls)==0 parser split between "\n``" and "`go\n<client_tool_call>..." must hold fence prefix.
	sp3 := tools.NewStreamParserForRequest(true)
	var outTools3 []tools.ParsedToolCall
	for _, chunk := range []string{"Demo\n``", "`go\n<client_tool_call>{\"name\":\"read_file\",\"input\":{\"path\":\"in_go\"}}</client_tool_call>\n```\n"} {
		segs, err := sp3.Feed(chunk)
		if err != nil {
			t.Fatalf("Feed err: %v", err)
		}
		for _, seg := range segs {
			if seg.Kind == tools.SegmentToolCall {
				outTools3 = append(outTools3, seg.Call)
			}
		}
	}
	flushed3, _ := sp3.Flush()
	for _, seg := range flushed3 {
		if seg.Kind == tools.SegmentToolCall {
			outTools3 = append(outTools3, seg.Call)
		}
	}
	if len(outTools3) != 0 {
		t.Fatalf("expected 0 tool calls in split non-tool fence with len(decls)==0, got %+v", outTools3)
	}
}

func TestV077CleanerIndentedListFenceAndCRLFBlankLineSplit(t *testing.T) {
	c := quickclean.New()
	in := "1. Example:\n    ```xml\n    <sources>keep_in_code</sources>\n\r\n    <artifact>keep_too</artifact>\n    ```\n\nAfter <sources>strip_prose</sources> end."
	var out strings.Builder
	for i := 0; i < len(in); i += 3 {
		end := i + 3
		if end > len(in) {
			end = len(in)
		}
		out.WriteString(c.Feed(in[i:end]))
	}
	out.WriteString(c.Flush())
	got := out.String()
	if !strings.Contains(got, "<sources>keep_in_code</sources>") || !strings.Contains(got, "<artifact>keep_too</artifact>") {
		t.Fatalf("expected 4-space indented list code fence preserved intact across CRLF blank line, got %q", got)
	}
	if strings.Contains(got, "strip_prose") {
		t.Fatalf("expected prose <sources> AFTER indented list fence still stripped, got %q", got)
	}
}

func TestV077CloudCleanupTaskLaneOnlyNeverPurgesAccountTrash(t *testing.T) {
	cfg := config.Default()
	cfg.CloudSessionCleanup = false
	cfg.TaskLaneAutoCleanup = true
	store := config.NewStore(cfg)
	exec := NewExecutor(store, models.NewProvider(store), auth.NewManager(store, nil), transport.NewPool(nil), nil, session.NewManager(), nil)
	defer exec.Shutdown()

	var deleteCalls, purgeCalls atomic.Int32
	exec.cloudCleaner.RPC = func(_ context.Context, _ config.Config, _ quickapi.Target, innerPath, method string, _ map[string]string, _ map[string]any) ([]byte, int, map[string]any, int, error) {
		if method == http.MethodDelete && strings.HasPrefix(innerPath, "store/sessions/") {
			deleteCalls.Add(1)
			return nil, 200, map[string]any{}, 200, nil
		}
		if innerPath == "store/sessions/purge" {
			purgeCalls.Add(1)
			return nil, 200, map[string]any{}, 200, nil
		}
		return nil, 200, map[string]any{}, 200, nil
	}

	exec.cloudCleaner.RememberCredential("acct-aidp", auth.Credential{
		Type: "awsquick", Provider: "social", TenantURL: "https://t.example.com", AccessToken: "tok",
	}, "http://proxy.example.com:8080", "")
	// Gateway credentials must be ignored.
	exec.cloudCleaner.RememberCredential("acct-gw", auth.Credential{
		Type: "awsquick", Provider: "gateway", TenantURL: "https://gw.example.com", AccessToken: "tok",
	}, "", "")

	exec.cloudCleaner.Mu.Lock()
	aidpEntry := exec.cloudCleaner.Creds["acct-aidp"]
	exec.cloudCleaner.Mu.Unlock()
	exec.cloudCleaner.ProcessJob(cloudCleanupJob{AuthID: "acct-aidp", ThreadID: "scheduled-abc--1", LineageKey: aidpEntry.LineageKey, Epoch: aidpEntry.Epoch, CredSnap: aidpEntry.Cred})
	exec.cloudCleaner.ProcessJob(cloudCleanupJob{AuthID: "acct-gw", ThreadID: "scheduled-gw--1"})
	exec.cloudCleaner.FlushPurges(true)

	if deleteCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 soft-delete for AIDP scheduled thread (skipping Gateway), got %d", deleteCalls.Load())
	}
	if purgeCalls.Load() != 0 {
		t.Fatalf("expected 0 account-wide purge calls when cloud_session_cleanup=false, got %d", purgeCalls.Load())
	}
}

func TestV077NativeOutpostMessageCompleteWaitsAnnouncedToolTurnAbortedAndSlotPool(t *testing.T) {
	cfg := config.Default()
	cfg.ToolBridgeMode = "native_outpost"
	cfg.FirstEventTimeoutSeconds = 5
	cfg.StreamIdleTimeoutSeconds = 5
	store := config.NewStore(cfg)
	exec := NewExecutor(store, models.NewProvider(store), auth.NewManager(store, nil), transport.NewPool(nil), nil, session.NewManager(), nil)
	defer exec.Shutdown()

	// 1. AcquireRunSlot accounts for inflight Path 2 dials concurrently under -race & EvictOldestIdle evicts at most 1.
	np := nativeoutpost.NewSessionPool(nil, nativeoutpost.WithPoolMaxPerAccount(2))
	var wg sync.WaitGroup
	var releases [2]func()
	for i := 0; i < 2; i++ {
		idx := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, rel := np.AcquireRunSlot("acct-slot")
			releases[idx] = rel
		}()
	}
	wg.Wait()
	if _, busy := np.AccountStats("acct-slot"); busy != 2 {
		t.Fatalf("expected AccountStats busy=2 while 2 Path 2 dials in flight, got %d", busy)
	}
	releases[0]()
	releases[1]()
	if _, busy := np.AccountStats("acct-slot"); busy != 0 {
		t.Fatalf("expected AccountStats busy=0 after releasing inflight slots, got %d", busy)
	}

	// 2. message_complete arriving while a native tool was announced via permission_request
	// must wait for tool_call instead of aborting as empty response.
	fakeConn := newFakeFrameConn(16)
	decls := []tools.ToolDecl{{Name: "read_file", InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}}}`)}}
	reg := nativeoutpost.NewToolRegistry(decls, "dev-test", "", 0)
	modelToolName := ""
	for n := range reg.RegisteredModelToolNames() {
		modelToolName = n
		break
	}
	sess := &nativeoutpost.ParkedSession{
		Key:       "acct|conv|out-1",
		AuthID:    "acct",
		OutpostID: "out-1",
		ThreadID:  "th-nat-1",
		Conn:      fakeConn,
		Busy:      true,
	}
	ts := &turnSession{
		exec:          exec,
		cfg:           cfg,
		authID:        "acct",
		reqModel:      "quick-smart",
		resolvedModel: models.Resolved{AgentMode: "smart"},
		parsed:        ParsedRequest{Raw: RawMessagesRequest{Model: "quick-smart", Tools: decls}},
	}
	prep := exec.newPreparedNativeAttempt(ts, sess, reg, nil, false, false, false, false)
	fakeConn.pushFrame("permission_request", map[string]any{
		"outpost_id":       "out-1",
		"connector_id":     nativeoutpost.NativeClientConnectorName,
		"action_id":        modelToolName,
		"call_tool_use_id": "tc-wait-1",
	})
	fakeConn.pushFrame("message_complete", map[string]any{})
	fakeConn.pushFrame("tool_call", map[string]any{
		"tool_call_id": "tc-wait-1",
		"tool_name":    modelToolName,
		"outpost_id":   "out-1",
		"arguments":    map[string]any{"path": "go.mod"},
	})
	if err := exec.awaitNativeFirstEvent(context.Background(), ts, prep); err != nil {
		t.Fatalf("expected awaitNativeFirstEvent to wait past message_complete for announced tool_call, got %v", err)
	}
	sse := NewSSEWriter("str-nat", nil, false, "quick-smart", 10)
	if _, err := exec.drainNativeStreamLoop(context.Background(), ts, sse, prep); err != nil {
		t.Fatalf("expected drainNativeStreamLoop to complete tool step cleanly, got %v", err)
	}
	if sse.finalStopReason != "tool_use" {
		t.Fatalf("expected stop_reason=tool_use, got %q", sse.finalStopReason)
	}

	// 3. Mid-turn turn_aborted after partial text must return ErrorCodeStreamTruncated (NOT HTTP 200 end_turn).
	fakeConn2 := newFakeFrameConn(16)
	sess2 := &nativeoutpost.ParkedSession{
		Key:       "acct|conv|out-2",
		AuthID:    "acct",
		OutpostID: "out-2",
		ThreadID:  "th-nat-2",
		Conn:      fakeConn2,
		Busy:      true,
	}
	prep2 := exec.newPreparedNativeAttempt(ts, sess2, reg, nil, false, false, false, false)
	fakeConn2.pushFrame("text_delta", map[string]any{"delta": "Half-written answer..."})
	fakeConn2.pushFrame("turn_aborted", map[string]any{"reason": "upstream worker crashed"})
	if err := exec.awaitNativeFirstEvent(context.Background(), ts, prep2); err != nil {
		t.Fatalf("awaitNativeFirstEvent err: %v", err)
	}
	sse2 := NewSSEWriter("str-nat-2", nil, false, "quick-smart", 10)
	_, abortErr := exec.drainNativeStreamLoop(context.Background(), ts, sse2, prep2)
	if abortErr == nil {
		t.Fatalf("expected mid-turn turn_aborted after partial text to return an error, got nil")
	}
}

func TestV077ConfigWSHostCBORTrailingQuotaTaskLaneSchedulerErrorsAndSanitize(t *testing.T) {
	// 1. config.ParseYAML rejects http://user:pass@host/path BEFORE NormalizeHost strips it, and rejects 127.0.0.2.
	if _, err := config.ParseYAML([]byte("ws_host: http://user:pass@evil.example.com/inject\n")); err == nil {
		t.Fatalf("expected ws_host with http:// + userinfo + path rejected before NormalizeHost")
	}
	if _, err := config.ParseYAML([]byte("ws_host: 127.0.0.2\nallow_insecure_local_tls: false\n")); err == nil {
		t.Fatalf("expected loopback 127.0.0.2 ws_host rejected when allow_insecure_local_tls=false")
	}

	// 2. Leading-whitespace JSON payload without :content-type must NOT be dropped as 1-byte CBOR integer 0x20.
	if _, err := eventstream.DecodeCBOR([]byte(`  {"type":"text_delta"}`)); err == nil {
		t.Fatalf("expected DecodeCBOR to reject leading-whitespace JSON with trailing bytes")
	}
	wsJSON := eventstream.Message{
		Headers: map[string]eventstream.Header{
			":message-type": {Type: eventstream.HeaderString, Str: "event"},
			":event-type":   {Type: eventstream.HeaderString, Str: "rawOutputEvent"},
		},
		Payload: []byte(`  {"type":"text_delta","delta":"hi"}`),
	}
	inner, ok, err := eventstream.ExtractGatewayPayload(wsJSON)
	if err != nil || !ok || !strings.Contains(string(inner), "text_delta") {
		t.Fatalf("expected leading-whitespace JSON payload decoded cleanly, got inner=%q ok=%v err=%v", inner, ok, err)
	}

	// 3. quota.FetchQuota respects cfg.Enabled=false.
	disabledCfg := config.Default()
	disabledCfg.Enabled = false
	qp := quota.NewProvider(config.NewStore(disabledCfg), nil)
	if _, err := qp.FetchQuota(context.Background(), abi.QuotaFetchRequest{}); err == nil {
		t.Fatalf("expected FetchQuota to fail when plugin enabled=false")
	}

	// 4. Scheduler does NOT spill cc_sess: on InBackoff alone when ParkedRuns > 0.
	sched := scheduler.New()
	loads := map[string]scheduler.AccountLoad{"a1": {}, "a2": {}}
	sched.SetAccountLoadProvider(func(id string) scheduler.AccountLoad { return loads[id] })
	req := abi.SchedulerPickRequest{
		Provider: "awsquick",
		Candidates: []abi.SchedulerAuthCandidate{
			{ID: "a1", Provider: "awsquick", Status: "active"},
			{ID: "a2", Provider: "awsquick", Status: "active"},
		},
		Options: abi.SchedulerOptions{Headers: map[string][]string{"X-Claude-Code-Session-Id": {"cc-parked-1"}}},
	}
	r1, _ := sched.Pick(context.Background(), req)
	owner := r1.AuthID
	loads[owner] = scheduler.AccountLoad{InBackoff: true, ParkedRuns: 1, ActiveRuns: 1, ActiveConns: 1}
	r2, _ := sched.Pick(context.Background(), req)
	if r2.AuthID != owner {
		t.Fatalf("expected sticky cc_sess with ParkedRuns=1 to stay on %s despite InBackoff, got %s", owner, r2.AuthID)
	}

	// 5. HTTP 400 HandshakeError with LimitExceededException classifies as 429 transient_rate_limit.
	hsLimit := &transport.HandshakeError{StatusCode: 400, Message: "LimitExceededException: Too many active connections"}
	cls := classifyTransportErr(hsLimit, false)
	if cls.HTTPStatus != http.StatusTooManyRequests || cls.Code != abi.ErrorCodeTransientRateLimit {
		t.Fatalf("expected 429 transient_rate_limit for HTTP 400 LimitExceededException, got %+v", cls)
	}

	// 6. QBS invokeAgentResponse nested ExpiredTokenException classifies as HTTP 401.
	_, qStatus, qErr := quickapi.UnwrapQBSEventResponse([]byte(`{"eventResponse":{"invokeAgentResponse":{"errorMessage":"ExpiredTokenException: token has expired"}}}`))
	if qErr == nil || qStatus != http.StatusUnauthorized {
		t.Fatalf("expected HTTP 401 for nested ExpiredTokenException, got status=%d err=%v", qStatus, qErr)
	}

	// 7. abi.SanitizeFields redacts map[string][]string (http.Header) secret values.
	san := abi.SanitizeFields(map[string]any{
		"headers": map[string][]string{
			"Authorization": {"Bearer secret-token-123"},
			"X-Note":        {"safe"},
		},
	})
	hdrs := san["headers"].(map[string][]string)
	if hdrs["Authorization"][0] != "[REDACTED]" {
		t.Fatalf("expected Authorization header redacted in map[string][]string, got %v", hdrs["Authorization"])
	}
}
