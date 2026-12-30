package claude

import (
	"context"
	"encoding/json"
	"errors"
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
	"github.com/cpa-awsquick/cpa-awsquick/internal/eventstream"
	"github.com/cpa-awsquick/cpa-awsquick/internal/models"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
	"github.com/gorilla/websocket"
)

// TestV059FencedParallelXMLAndEmbeddedClosingTag covers P1-1:
//  1. Multiple sibling <client_tool_call> blocks inside one ```xml fence must ALL parse
//     without leaking raw XML or empty fences.
//  2. A fenced <client_tool_call> whose JSON string argument contains literal </client_tool_call>
//     must NOT truncate early (opening tag stripped before findClosingToolTag).
func TestV059FencedParallelXMLAndEmbeddedClosingTag(t *testing.T) {
	decls := []tools.ToolDecl{
		{Name: "read_file", InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}}}`)},
		{Name: "write_file", InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"},"content":{"type":"string"}}}`)},
	}

	// 1. Two parallel <client_tool_call> blocks inside one ```xml fence.
	p1 := tools.NewStreamParserForTools(decls)
	input1 := "Let me inspect both files.\n```xml\n" +
		"<client_tool_call>{\"name\":\"read_file\",\"input\":{\"path\":\"a.go\"}}</client_tool_call>\n" +
		"<client_tool_call>{\"name\":\"read_file\",\"input\":{\"path\":\"b.go\"}}</client_tool_call>\n" +
		"```\n"
	var text1 strings.Builder
	var calls1 []tools.ParsedToolCall
	for i := 0; i < len(input1); i += 17 {
		end := i + 17
		if end > len(input1) {
			end = len(input1)
		}
		segs, err := p1.Feed(input1[i:end])
		if err != nil {
			t.Fatalf("Feed failed: %v", err)
		}
		for _, s := range segs {
			if s.Kind == tools.SegmentTextDelta {
				text1.WriteString(s.Text)
			} else if s.Kind == tools.SegmentToolCall {
				calls1 = append(calls1, s.Call)
			}
		}
	}
	flushed, trunc := p1.Flush()
	if trunc {
		t.Fatal("unexpected truncatedTag on valid fenced parallel XML tool calls")
	}
	for _, s := range flushed {
		if s.Kind == tools.SegmentTextDelta {
			text1.WriteString(s.Text)
		} else if s.Kind == tools.SegmentToolCall {
			calls1 = append(calls1, s.Call)
		}
	}
	if len(calls1) != 2 {
		t.Fatalf("expected 2 parallel tool calls from single ```xml fence, got %d (text=%q)", len(calls1), text1.String())
	}
	if strings.Contains(text1.String(), "```") || strings.Contains(text1.String(), "client_tool_call") {
		t.Fatalf("leaked fence or XML tags into prose: %q", text1.String())
	}

	// 2. Fenced <client_tool_call> with literal </client_tool_call> inside JSON string argument.
	p2 := tools.NewStreamParserForTools(decls)
	input2 := "```xml\n<client_tool_call>{\"name\":\"write_file\",\"input\":{\"path\":\"doc.md\",\"content\":\"example </client_tool_call> inside string\"}}</client_tool_call>\n```\n"
	segs2, err := p2.Feed(input2)
	if err != nil {
		t.Fatalf("Feed embedded closing tag failed: %v", err)
	}
	f2, _ := p2.Flush()
	segs2 = append(segs2, f2...)
	var calls2 []tools.ParsedToolCall
	for _, s := range segs2 {
		if s.Kind == tools.SegmentToolCall {
			calls2 = append(calls2, s.Call)
		}
	}
	if len(calls2) != 1 || calls2[0].Name != "write_file" {
		t.Fatalf("expected 1 write_file call with embedded closing tag preserved, got %+v", calls2)
	}
	var gotArgs map[string]string
	if err := json.Unmarshal(calls2[0].InputJSON, &gotArgs); err != nil {
		t.Fatalf("invalid InputJSON: %v (%s)", err, string(calls2[0].InputJSON))
	}
	if gotArgs["content"] != "example </client_tool_call> inside string" {
		t.Fatalf("embedded closing tag truncated argument: got %q", gotArgs["content"])
	}
}

// TestV059ConvKeyPrecedenceAndParity covers P1-2:
//  1. Explicit body conversation_id/session_id/thread_id overrides generic reqMeta user_id
//     so two conversations of the same user never collide.
//  2. Generic user_id without explicit conversation_id produces identical `:t0:<hash>` keys
//     across both ResolveConversationKey (scheduler) and ResolveConversationKeyFromParsed (executor).
func TestV059ConvKeyPrecedenceAndParity(t *testing.T) {
	reqMeta := map[string]any{"user_id": "shared_user_alice"}

	rawConvA := []byte(`{"model":"quick-balanced","conversation_id":"conv-alpha","messages":[{"role":"user","content":"hi A"}]}`)
	rawConvB := []byte(`{"model":"quick-balanced","conversation_id":"conv-beta","messages":[{"role":"user","content":"hi B"}]}`)
	parsedA, err := ParseClaudeRequest(rawConvA)
	if err != nil {
		t.Fatalf("ParseClaudeRequest A: %v", err)
	}
	parsedB, err := ParseClaudeRequest(rawConvB)
	if err != nil {
		t.Fatalf("ParseClaudeRequest B: %v", err)
	}

	kA1 := session.ResolveConversationKey(nil, reqMeta, rawConvA)
	kA2 := session.ResolveConversationKeyFromParsed(nil, reqMeta, parsedA.ConversationFields())
	kB1 := session.ResolveConversationKey(nil, reqMeta, rawConvB)
	kB2 := session.ResolveConversationKeyFromParsed(nil, reqMeta, parsedB.ConversationFields())

	if kA1 != "body:conv-alpha" || kA2 != "body:conv-alpha" {
		t.Fatalf("expected body:conv-alpha to override generic user_id, got raw=%q parsed=%q", kA1, kA2)
	}
	if kB1 != "body:conv-beta" || kB2 != "body:conv-beta" {
		t.Fatalf("expected body:conv-beta to override generic user_id, got raw=%q parsed=%q", kB1, kB2)
	}

	// Generic user_id without explicit conversation_id -> identical :t0: hash on both paths.
	rawTopic1 := []byte(`{"model":"quick-balanced","system":"sys","messages":[{"role":"user","content":"topic one"}]}`)
	rawTopic2 := []byte(`{"model":"quick-balanced","system":"sys","messages":[{"role":"user","content":"topic two"}]}`)
	parsedT1, _ := ParseClaudeRequest(rawTopic1)
	parsedT2, _ := ParseClaudeRequest(rawTopic2)

	t1Raw := session.ResolveConversationKey(nil, reqMeta, rawTopic1)
	t1Parsed := session.ResolveConversationKeyFromParsed(nil, reqMeta, parsedT1.ConversationFields())
	t2Raw := session.ResolveConversationKey(nil, reqMeta, rawTopic2)
	t2Parsed := session.ResolveConversationKeyFromParsed(nil, reqMeta, parsedT2.ConversationFields())

	if t1Raw != t1Parsed || !strings.HasPrefix(t1Raw, "meta:shared_user_alice:t0:") {
		t.Fatalf("expected parity meta:shared_user_alice:t0:..., got raw=%q parsed=%q", t1Raw, t1Parsed)
	}
	if t2Raw != t2Parsed || t1Raw == t2Raw {
		t.Fatalf("expected distinct topic keys with parity, got t1=%q t2Raw=%q t2Parsed=%q", t1Raw, t2Raw, t2Parsed)
	}
}

// TestV059ThreadAttachmentAllowsFollowupFileRead covers P1-3:
// On Turn 2 of a thread that uploaded attachments on Turn 1 (HasThreadAttachments=true,
// current-turn len(attachments)==0), cloud file_read must NOT trigger a false hijack abort.
func TestV059ThreadAttachmentAllowsFollowupFileRead(t *testing.T) {
	parsed, err := ParseClaudeRequest([]byte(`{
		"model":"quick-balanced",
		"tools":[{"name":"Read","input_schema":{"type":"object","properties":{"file_path":{"type":"string"}}}}],
		"messages":[{"role":"user","content":"summarize the pdf we uploaded earlier"}]
	}`))
	if err != nil {
		t.Fatalf("ParseClaudeRequest: %v", err)
	}
	ts := &turnSession{
		cfg:            config.Default(),
		parsed:         parsed,
		hasActiveTools: true,
	}
	att := newTurnAttempt(
		ts,
		session.AcquirePlan{ThreadID: "th-att-1", HasThreadAttachments: true},
		compiledTurnPrompt{Parts: []string{"summarize"}},
		time.Now(),
		"", nil, false, nil,
	)

	frame := transport.Frame{
		Type:    "tool_start",
		Payload: json.RawMessage(`{"tool_name":"file_read","input":{"path":"/workspace/quarterly_report.pdf"}}`),
	}
	if toolName, hijack := att.shouldAbortForCloudHijack(frame); hijack {
		t.Fatalf("expected HasThreadAttachments=true to allow cloud file_read, but aborted tool=%q", toolName)
	}

	// Contrast: when HasThreadAttachments=false and len(attachments)==0, cloud file_read MUST abort.
	attNoAtt := newTurnAttempt(
		ts,
		session.AcquirePlan{ThreadID: "th-no-att", HasThreadAttachments: false},
		compiledTurnPrompt{Parts: []string{"read local file"}},
		time.Now(),
		"", nil, false, nil,
	)
	if _, hijack := attNoAtt.shouldAbortForCloudHijack(frame); !hijack {
		t.Fatal("expected cloud file_read without any thread attachments to trigger hijack abort")
	}
}

// TestV059HijackPrefixHardCapPreventsFalseRetry covers P1-5a:
// A long (> 4 KiB) coding analysis merely quoting a hijack refusal string must release live
// once past 4 KiB and must NOT trigger errCloudToolHijack on Flush.
func TestV059HijackPrefixHardCapPreventsFalseRetry(t *testing.T) {
	parsed, err := ParseClaudeRequest([]byte(`{
		"model":"quick-balanced",
		"tools":[{"name":"Read","input_schema":{"type":"object"}}],
		"messages":[{"role":"user","content":"review error handling"}]
	}`))
	if err != nil {
		t.Fatalf("ParseClaudeRequest: %v", err)
	}
	sse := NewSSEWriter("", nil, false, "quick-balanced", 10)
	att := &turnAttempt{
		ts:  &turnSession{cfg: config.Default(), parsed: parsed, hasActiveTools: true},
		sse: sse,
	}
	pl := newOutboundStreamPipeline(parsed, false, true, false, false, false, 0, att)

	// Feed > 4 KiB prose containing a cloudHijackReplySubstrings quote.
	longProse := "When debugging errors such as \"Unknown tool: Read\" or /outposts/backend/ paths, " +
		strings.Repeat("this detailed engineering explanation continues with concrete remediation steps. ", 65)
	if err := pl.FeedText(longProse); err != nil {
		t.Fatalf("FeedText failed: %v", err)
	}
	if !sse.HasCommittedTextOrTool() {
		t.Fatal("expected > 4 KiB prose quoting hijack substring to release live before EOF")
	}
	if _, err := pl.Flush(nil); err != nil {
		t.Fatalf("expected Flush to succeed without false errCloudToolHijack, got %v", err)
	}
}

// TestV059Pseudo200UsageLimitMainAndChunk covers P1-5b:
//  1. Main turn returning split text_delta "You have reached your " + "usage limit for this month."
//     returns 402 ErrorCodeCredentialQuota before committing SSE.
//  2. Intermediate chunk returning pseudo-200 usage limit text aborts with 402 ErrorCodeCredentialQuota.
func TestV059Pseudo200UsageLimitMainAndChunk(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	var mode atomic.Int32 // 0 = main turn split text_delta, 1 = intermediate chunk pseudo-200

	wsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			_, data, err := conn.ReadMessage()
			if err != nil {
				return
			}
			inner, ok, decErr := eventstream.DecodeEnvelopePayload(data)
			if decErr != nil || !ok {
				continue
			}
			var f transport.Frame
			_ = json.Unmarshal(inner, &f)
			switch f.Type {
			case "session_connect", "federate_status":
				_ = writeAIDPBin(conn, "session_established", map[string]any{})
				_ = writeAIDPBin(conn, "connected", map[string]any{})
			case "session_create":
				_ = writeAIDPBin(conn, "session_created", map[string]any{})
			case "user_message":
				if mode.Load() == 0 {
					_ = writeAIDPBin(conn, "message_start", map[string]any{})
					_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "You have reached your "})
					_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "usage limit for this billing period."})
					_ = writeAIDPBin(conn, "message_complete", map[string]any{})
					_ = writeAIDPBin(conn, "turn_completed", map[string]any{})
				} else {
					_ = writeAIDPBin(conn, "text_delta", map[string]any{"delta": "Sorry, your monthly limit exceeded. Please upgrade."})
					_ = writeAIDPBin(conn, "message_complete", map[string]any{})
					_ = writeAIDPBin(conn, "turn_completed", map[string]any{})
				}
			}
		}
	}))
	defer wsSrv.Close()
	wsURL, _ := url.Parse(wsSrv.URL)

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.TLSFingerprint = "standard"
	cfg.SessionReuse = false
	cfg.OverflowFallback = "chunk"
	cfg.MaxFrameBytes = 4096
	cfg.ChatAgentName = ""
	cfg.AutoProvisionAgent = false
	cfg.WSHost = wsURL.Host
	cfgStore := config.NewStore(cfg)

	pool := transport.NewPool(nil)
	defer pool.CloseAll()
	exec := NewExecutor(cfgStore, models.NewProvider(cfgStore), nil, pool, nil, session.NewManager(), nil)
	exec.postCompleteDrainTime = 30 * time.Millisecond

	credJSON, _ := json.Marshal(auth.Credential{
		Provider:    "social",
		AccessToken: "tok-quota-test",
		WSHost:      wsURL.Host,
	})

	// 1. Main turn split pseudo-200 usage limit -> 402 ErrorCodeCredentialQuota.
	mode.Store(0)
	_, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-quota-1",
		Model:       "quick-balanced",
		StorageJSON: credJSON,
		Payload:     []byte(`{"model":"quick-balanced","messages":[{"role":"user","content":"hello"}]}`),
	})
	abiErr := abi.AsError(err)
	if abiErr == nil || abiErr.Code != abi.ErrorCodeCredentialQuota || abiErr.HTTPStatus != http.StatusPaymentRequired {
		t.Fatalf("expected 402 ErrorCodeCredentialQuota on main turn pseudo-200 usage limit, got %+v (raw=%v)", abiErr, err)
	}

	// 2. Intermediate chunk pseudo-200 usage limit -> 402 ErrorCodeCredentialQuota.
	mode.Store(1)
	bigPayload, _ := json.Marshal(map[string]any{
		"model": "quick-balanced",
		"messages": []map[string]any{
			{"role": "user", "content": strings.Repeat("Chunk context line 1234567890.\n", 180)},
		},
	})
	gwCredJSON, _ := json.Marshal(auth.Credential{
		Provider:     "social",
		AccessToken:  "tok-quota-2",
		WSHost:       wsURL.Host,
		AuthEndpoint: "",
	})
	// Disable uploader so PlanAndOffload uses OverflowFallback="chunk" and triggers runIntermediateChunk.
	execNoUp := NewExecutor(cfgStore, models.NewProvider(cfgStore), nil, pool, nil, session.NewManager(), nil)
	execNoUp.uploader = nil
	execNoUp.postCompleteDrainTime = 30 * time.Millisecond
	_, err2 := execNoUp.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-quota-2",
		Model:       "quick-balanced",
		StorageJSON: gwCredJSON,
		Payload:     bigPayload,
	})
	abiErr2 := abi.AsError(err2)
	if abiErr2 == nil || abiErr2.Code != abi.ErrorCodeCredentialQuota || abiErr2.HTTPStatus != http.StatusPaymentRequired {
		t.Fatalf("expected 402 ErrorCodeCredentialQuota on intermediate chunk pseudo-200 usage limit, got %+v (raw=%v)", abiErr2, err2)
	}
}

// TestV059JSONWireLenAndCustomPromptBudgetAndEmptyRequest covers P2-1, P2-2, P2-3:
//  1. jsonEncodedStringLen matches len(json.Marshal(s)) byte-for-byte.
//  2. buildPackedCustomPrompt enforces maxBytes on JSON-marshaled wire length.
//  3. preparePostCommitRetry resets retries.transient for Attempt 2.
//  4. ParseClaudeRequest rejects whitespace-only prompts with 400 ErrorCodeRequestScoped.
func TestV059JSONWireLenAndCustomPromptBudgetAndEmptyRequest(t *testing.T) {
	// 1. jsonEncodedStringLen exact byte-for-byte parity with encoding/json.Marshal.
	samples := []string{
		`simple ascii`,
		`{"name":"Read","input":{"path":"C:\\Users\\a\n<tag>&\"quote\""}}`,
		"中文字符 + \x00\x01\x1f + line\u2028sep\u2029end",
		strings.Repeat(`<tool name="mcp__srv__op">{"a":"b"}</tool>`+"\n", 50),
	}
	for _, s := range samples {
		raw, err := json.Marshal(s)
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		if got := jsonEncodedStringLen(s); got != len(raw) {
			t.Fatalf("jsonEncodedStringLen mismatch for %q: got %d want %d", s, got, len(raw))
		}
	}

	// 2. buildPackedCustomPrompt strictly honors JSON wire byte budget on quote/XML-heavy tools.
	var manyTools []tools.ToolDecl
	for i := 0; i < 60; i++ {
		manyTools = append(manyTools, tools.ToolDecl{
			Name:        "mcp__suite__op_" + strings.Repeat("x", 8) + "_" + string(rune('a'+(i%26))),
			Description: `Executes <action> & returns "structured" JSON payload with details.`,
			InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string","description":"Target <path> & \"mode\""},"flag":{"type":"boolean"}},"required":["path"]}`),
		})
	}
	fullXML := tools.BuildCallerToolInterface(manyTools, nil)
	const budget = 16000
	packed := buildPackedCustomPrompt(strings.Repeat("Rule line with <xml> & \"quotes\".\n", 200), manyTools, nil, fullXML, budget)
	if packed == "" {
		t.Fatal("expected non-empty packed custom_prompt")
	}
	marshaled, _ := json.Marshal(packed)
	if len(marshaled) > budget {
		t.Fatalf("packed custom_prompt exceeded JSON wire budget: wire=%d > max=%d (raw=%d)", len(marshaled), budget, len(packed))
	}

	// 3. preparePostCommitRetry resets transient retry budget and sets empty flag.
	cfgStore := config.NewStore(config.Default())
	exec := NewExecutor(cfgStore, models.NewProvider(cfgStore), nil, transport.NewPool(nil), attachment.NewUploader(), session.NewManager(), nil)
	ts := &turnSession{
		exec:    exec,
		cfg:     config.Default(),
		sessKey: session.SessionKey{AuthID: "a1", ConversationKey: "c1"},
		retries: retryTracker{transient: true},
	}
	att := &turnAttempt{plan: session.AcquirePlan{ThreadID: "th-1"}}
	if !ts.preparePostCommitRetry(errEmptyUpstreamResponse, att) {
		t.Fatal("expected preparePostCommitRetry to accept errEmptyUpstreamResponse")
	}
	if ts.retries.transient {
		t.Fatal("expected retries.transient to reset to false for post-commit retry attempt")
	}
	if !ts.retries.empty {
		t.Fatal("expected retries.empty to be marked true")
	}

	// 4. ParseClaudeRequest rejects empty/whitespace-only prompts with 400.
	_, emptyErr := ParseClaudeRequest([]byte(`{"model":"quick-balanced","messages":[{"role":"user","content":"   \n\t  "}]}`))
	abiEmpty := abi.AsError(emptyErr)
	if abiEmpty == nil || abiEmpty.Code != abi.ErrorCodeRequestScoped || abiEmpty.HTTPStatus != http.StatusBadRequest {
		t.Fatalf("expected 400 ErrorCodeRequestScoped for whitespace-only messages, got %+v (raw=%v)", abiEmpty, emptyErr)
	}
	// Image-only message with no text must still be accepted.
	imgOnly, imgErr := ParseClaudeRequest([]byte(`{"model":"quick-balanced","messages":[{"role":"user","content":[{"type":"image","source":{"type":"base64","media_type":"image/png","data":"iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="}}]}]}`))
	if imgErr != nil || len(imgOnly.Media) != 1 {
		t.Fatalf("expected image-only message to succeed, got media=%d err=%v", len(imgOnly.Media), imgErr)
	}
}

var _ = errors.New
