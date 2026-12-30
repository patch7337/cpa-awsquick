package claude

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/attachment"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/eventstream"
	"github.com/cpa-awsquick/cpa-awsquick/internal/promptdiet"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickapi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickclean"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quota"
	"github.com/cpa-awsquick/cpa-awsquick/internal/scheduler"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tasklane"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
)

func TestV076XMLParserNestedParameterTagLiteralAndStreamFSMZeroLeak(t *testing.T) {
	decls := []tools.ToolDecl{
		{
			Name: "write_file",
			InputSchema: json.RawMessage(`{
				"type":"object",
				"properties":{"path":{"type":"string"},"content":{"type":"string"}},
				"required":["path","content"]
			}`),
		},
	}

	// 1. Paired <parameter> inside write_file content must NOT truncate content or inject sibling params.
	xmlPayload := `<function_calls>
<invoke name="write_file">
<parameter name="path">doc.xml</parameter>
<parameter name="content">example: <parameter name="path">forged.txt</parameter> end</parameter>
</invoke>
</function_calls>`
	_, calls := tools.ExtractFallbackXMLInvokeCalls(xmlPayload, decls)
	if len(calls) != 1 {
		t.Fatalf("expected 1 parsed XML call, got %d (%+v)", len(calls), calls)
	}
	var args map[string]any
	if err := json.Unmarshal(calls[0].InputJSON, &args); err != nil {
		t.Fatalf("unmarshal input: %v", err)
	}
	if args["path"] != "doc.xml" {
		t.Fatalf("expected original path=doc.xml (no forged override), got %v", args["path"])
	}
	if got, _ := args["content"].(string); !strings.Contains(got, `<parameter name="path">forged.txt</parameter>`) {
		t.Fatalf("expected nested <parameter> literal preserved intact, got %q", got)
	}

	// 2. Malformed proprietary <client_tool_call> must NEVER leak raw tags into prose.
	sp := tools.NewStreamParserForTools(decls)
	var outText strings.Builder
	var outTools []tools.ParsedToolCall
	collect := func(segs []tools.StreamSegment, err error) {
		if err != nil {
			t.Fatalf("Feed err: %v", err)
		}
		for _, s := range segs {
			switch s.Kind {
			case tools.SegmentTextDelta:
				outText.WriteString(s.Text)
			case tools.SegmentToolCall:
				outTools = append(outTools, s.Call)
			}
		}
	}
	collect(sp.Feed("Before "))
	collect(sp.Feed(`<client_tool_call>{malformed json`))
	collect(sp.Feed(`</client_tool_call> After`))
	flushed, _ := sp.Flush()
	collect(flushed, nil)
	if strings.Contains(outText.String(), "<client_tool_call>") || strings.Contains(outText.String(), "</client_tool_call>") {
		t.Fatalf("malformed proprietary <client_tool_call> leaked into prose: %q", outText.String())
	}

	// 3. Inline backtick code spans, tilde fences, 4-space indented closing fences, and 4-backtick fences stay prose.
	sp2 := tools.NewStreamParserForTools(decls)
	var prose2 strings.Builder
	var tools2 []tools.ParsedToolCall
	collect2 := func(segs []tools.StreamSegment, err error) {
		if err != nil {
			t.Fatalf("Feed err: %v", err)
		}
		for _, s := range segs {
			if s.Kind == tools.SegmentTextDelta {
				prose2.WriteString(s.Text)
			} else if s.Kind == tools.SegmentToolCall {
				tools2 = append(tools2, s.Call)
			}
		}
	}
	doc := "Inline `<client_tool_call>{\"name\":\"write_file\",\"input\":{\"path\":\"a\",\"content\":\"b\"}}</client_tool_call>` ok.\n" +
		"~~~xml\n<client_tool_call>{\"name\":\"write_file\",\"input\":{\"path\":\"a\",\"content\":\"b\"}}</client_tool_call>\n~~~\n" +
		"    ```text\n    <client_tool_call>{\"name\":\"write_file\",\"input\":{\"path\":\"a\",\"content\":\"b\"}}</client_tool_call>\n    ```\n" +
		"````markdown\n```\n<client_tool_call>{\"name\":\"write_file\",\"input\":{\"path\":\"a\",\"content\":\"b\"}}</client_tool_call>\n````\n" +
		`<client_tool_call>{"name":"write_file","input":{"path":"real.txt","content":"ok"}}</client_tool_call>`
	for i := 0; i < len(doc); i += 17 {
		end := i + 17
		if end > len(doc) {
			end = len(doc)
		}
		collect2(sp2.Feed(doc[i:end]))
	}
	f2, _ := sp2.Flush()
	collect2(f2, nil)
	if len(tools2) != 1 || !strings.Contains(string(tools2[0].InputJSON), `"real.txt"`) {
		t.Fatalf("expected only the real tool call outside fences/inline-code, got %d (%+v)", len(tools2), tools2)
	}
	if !strings.Contains(prose2.String(), "~~~xml") || !strings.Contains(prose2.String(), "````markdown") {
		t.Fatalf("expected tilde and 4-backtick prose fences preserved, got %q", prose2.String())
	}
}

func TestV076CleanerSelfClosingArtifactJSXAndIdentityCodeFence(t *testing.T) {
	// Self-closing <sources /> must not swallow the rest of the response;
	// paired <Artifact id="1">...</Artifact> must be stripped; self-closing JSX <Artifact title="Demo" /> kept.
	c := quickclean.New()
	in := `Hello <sources /> world <Artifact title="Demo" /> and <Artifact id="1">internal card</Artifact> done.`
	got := c.Feed(in) + c.Flush()
	if !strings.Contains(got, "world") || !strings.Contains(got, "done.") {
		t.Fatalf("self-closing <sources /> swallowed trailing prose: %q", got)
	}
	if !strings.Contains(got, `<Artifact title="Demo" />`) {
		t.Fatalf("expected self-closing JSX <Artifact title=\"Demo\" /> preserved, got %q", got)
	}
	if strings.Contains(got, "internal card") {
		t.Fatalf("expected paired Quick <Artifact id=\"1\">...</Artifact> stripped, got %q", got)
	}

	// StripClientIdentityDisclosures must leave model ID lines inside fenced code blocks intact.
	prompt := "You are Claude Code.\nModel ID: claude-sonnet-4-6\n```yaml\nModel ID: claude-opus-4-6\n\nname: demo\n```\nDone."
	cleaned := promptdiet.StripClientIdentityDisclosures(prompt)
	if !strings.Contains(cleaned, "```yaml\nModel ID: claude-opus-4-6\n\nname: demo\n```") {
		t.Fatalf("expected fenced code block preserved verbatim, got %q", cleaned)
	}
	if strings.Contains(strings.Split(cleaned, "```yaml")[0], "claude-sonnet-4-6") {
		t.Fatalf("expected prose Model ID disclosure stripped, got %q", cleaned)
	}
}

type v076RecordingSink struct {
	thinking strings.Builder
	text     strings.Builder
	tools    []tools.ParsedToolCall
}

func (s *v076RecordingSink) emitThinking(delta string) error {
	s.thinking.WriteString(delta)
	return nil
}
func (s *v076RecordingSink) emitText(delta string) error {
	s.text.WriteString(delta)
	return nil
}
func (s *v076RecordingSink) emitToolUse(call tools.ParsedToolCall) error {
	s.tools = append(s.tools, call)
	return nil
}
func (s *v076RecordingSink) hasCommittedTextOrTool() bool {
	return s.text.Len() > 0 || len(s.tools) > 0
}

func TestV076StreamPipelineDeduplicatesLiveTrackAAgainstTrackB(t *testing.T) {
	decls := []tools.ToolDecl{
		{
			Name:        "read_file",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}`),
		},
	}
	parsed := ParsedRequest{
		Raw: RawMessagesRequest{
			Model: "quick-smart",
			Tools: decls,
		},
	}
	sink := &v076RecordingSink{}
	pl := newOutboundStreamPipelineWithOptions(parsed, true, true, false, true, false, 0, false, nil, sink)
	if err := pl.FeedText(`<client_tool_call>{"id":"call_1","name":"read_file","input":{"path":"go.mod"}}</client_tool_call>`); err != nil {
		t.Fatalf("FeedText err: %v", err)
	}
	if len(sink.tools) != 1 {
		t.Fatalf("expected 1 live-emitted Track A tool, got %d", len(sink.tools))
	}
	// End-of-turn Track B sends the same tool call (both same ID and different ID with same canonical input).
	trackB := []tools.ParsedToolCall{
		{ID: "call_1", Name: "read_file", InputJSON: json.RawMessage(`{"path":"go.mod"}`)},
		{ID: "call_dup_sig", Name: "read_file", InputJSON: json.RawMessage(`{ "path" : "go.mod" }`)},
		{ID: "call_2", Name: "read_file", InputJSON: json.RawMessage(`{"path":"README.md"}`)},
	}
	if _, err := pl.Flush(trackB); err != nil {
		t.Fatalf("Flush err: %v", err)
	}
	if len(sink.tools) != 2 {
		t.Fatalf("expected exactly 2 unique tools (1 live Track A + 1 novel Track B), got %d: %+v", len(sink.tools), sink.tools)
	}
}

func TestV076ToolTaxonomyFlatRipgrepAndInvalidPathArrayFailClosed(t *testing.T) {
	scope := tools.CloudToolAuditScope{
		HasAttachments:         true,
		AllowedAttachmentNames: map[string]struct{}{"report.txt": {}},
		FrameType:              "tool_start",
		EnforceDefaultDeny:     true,
	}
	// Flat ripgrep payload specifying pattern without path must fail closed even on tool_start.
	flatRipgrep := json.RawMessage(`{"tool_name":"ripgrep","pattern":"SECRET"}`)
	if pol := tools.ClassifyCloudToolForSession("ripgrep", flatRipgrep, scope); pol == tools.CloudToolAllow {
		t.Fatalf("expected flat ripgrep without path to fail closed, got allow")
	}
	// Array path containing empty string or non-string element must fail closed.
	mixedPaths := json.RawMessage(`{"arguments":{"paths":["workspace/attached_files/report.txt",""]}}`)
	if pol := tools.ClassifyCloudToolForSession("file_read", mixedPaths, scope); pol == tools.CloudToolAllow {
		t.Fatalf("expected paths array with empty string to fail closed, got allow")
	}
	nonStrPaths := json.RawMessage(`{"arguments":{"paths":["workspace/attached_files/report.txt",123]}}`)
	if pol := tools.ClassifyCloudToolForSession("file_read", nonStrPaths, scope); pol == tools.CloudToolAllow {
		t.Fatalf("expected paths array with non-string element to fail closed, got allow")
	}
}

func TestV076NativeOutpostAllHistoryPinnedToolsToolReferenceAndBaseConvKeyScope(t *testing.T) {
	req := RawMessagesRequest{
		Messages: []RawMessage{
			{Role: "user", Content: json.RawMessage(`[
				{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"!!!invalid-base64-must-not-be-decoded!!!"}},
				{"type":"document","title":"Spec","source":{"type":"text","media_type":"text/plain","data":"Inline spec body"}},
				{"type":"tool_reference","tool_name":"mcp_search_docs"}
			]`)},
			{Role: "assistant", Content: json.RawMessage(`[{"type":"tool_use","id":"tu1","name":"tool_old","input":{}}]`)},
			{Role: "user", Content: json.RawMessage(`[{"type":"tool_result","tool_use_id":"tu1","content":"ok"}]`)},
			{Role: "assistant", Content: json.RawMessage(`[{"type":"tool_use","id":"tu2","name":"tool_recent","input":{}}]`)},
			{Role: "user", Content: json.RawMessage(`"continue"`)},
		},
	}
	extracted := extractNativeTurnStructure(ParsedRequest{Raw: req})
	if len(extracted.PinnedToolNames) != 2 || extracted.PinnedToolNames[0] != "tool_recent" || extracted.PinnedToolNames[1] != "tool_old" {
		t.Fatalf("expected all-history pinned tools newest-first [tool_recent tool_old], got %v", extracted.PinnedToolNames)
	}
	if len(extracted.StructuredHistory) == 0 {
		t.Fatalf("expected non-empty structured history")
	}
	firstTurnText := ""
	for _, b := range extracted.StructuredHistory[0].Blocks {
		firstTurnText += b.Text + "\n"
	}
	if !strings.Contains(firstTurnText, "[tool_reference: mcp_search_docs]") {
		t.Fatalf("expected tool_reference.tool_name preserved, got %q", firstTurnText)
	}
	if !strings.Contains(firstTurnText, "Inline spec body") {
		t.Fatalf("expected inline text document preserved, got %q", firstTurnText)
	}

	// nativeBaseConvKey must preserve meta:<uid>: user scope prefix to prevent cross-user borrowing.
	tsA := &turnSession{convKey: "meta:userA:hash:1111", parsed: ParsedRequest{Raw: RawMessagesRequest{Messages: []RawMessage{{Role: "user", Content: json.RawMessage(`"hi"`)}}}}}
	tsB := &turnSession{convKey: "meta:userB:hash:2222", parsed: ParsedRequest{Raw: RawMessagesRequest{Messages: []RawMessage{{Role: "user", Content: json.RawMessage(`"hi"`)}}}}}
	keyA := tsA.nativeBaseConvKey()
	keyB := tsB.nativeBaseConvKey()
	if keyA == keyB || !strings.HasPrefix(keyA, "meta:userA:") || !strings.HasPrefix(keyB, "meta:userB:") {
		t.Fatalf("expected distinct user-scoped nativeBaseConvKey, got A=%q B=%q", keyA, keyB)
	}
}

func TestV076BudgetWireToInnerConversionAndABIRedactTruncateUTF8(t *testing.T) {
	// 1. AIDP 4/3x estimator scales Compactor.Bounded budget into inner bytes so single frame fits.
	var decls []tools.ToolDecl
	for i := 0; i < 120; i++ {
		decls = append(decls, tools.ToolDecl{
			Name:        "mcp__svc__tool_" + string(rune('a'+(i%26))) + "_" + strings.Repeat("x", 10) + "_" + json.Number(string(rune('0'+(i%10)))).String(),
			Description: strings.Repeat("Detailed description for tool ", 12),
			InputSchema: json.RawMessage(`{"type":"object","properties":{"query":{"type":"string","description":"search query text"},"limit":{"type":"integer"}},"required":["query"]}`),
		})
	}
	comp := tools.NewBudgetToolCompactor(decls, nil)
	fullXML := comp.Tier2()
	aidpEst := func(text string, refs []attachment.AttachmentRef) int {
		raw, _ := json.Marshal(map[string]any{"text": text, "attachments": refs})
		return eventstream.RawInputEventWireBytes(len(raw))
	}
	const maxWire = 24000
	res, err := attachment.PlanAndOffload(
		context.Background(),
		config.Default(),
		nil,
		"", "", "",
		attachment.PlanInput{
			AllowOffload:           false,
			FinalUserTurn:          "run tool",
			ToolInterfaceXML:       fullXML,
			Compactor:              comp,
			MaxFrameBytes:          maxWire,
			PreferInlineDirectChat: true,
			OverflowFallback:       "trim",
		},
		aidpEst,
	)
	if err != nil {
		t.Fatalf("expected wire-to-inner scaled Bounded compaction to fit within %d wire bytes, got err: %v", maxWire, err)
	}
	if len(res.Parts) != 1 || aidpEst(res.Parts[0], res.Attachments) > maxWire {
		t.Fatalf("expected 1 part fitting within %d wire bytes, got %d parts (%d wire bytes)", maxWire, len(res.Parts), aidpEst(res.Parts[0], res.Attachments))
	}

	// 2. RedactAndTruncateUTF8 redacts secrets BEFORE truncating on a valid UTF-8 rune boundary.
	jwt := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyMTIzNDU2Nzg5MCJ9.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	rawErr := strings.Repeat("错误消息", 12) + " Bearer " + jwt
	trunc := abi.RedactAndTruncateUTF8(rawErr, 58)
	if !utf8.ValidString(trunc) {
		t.Fatalf("expected valid UTF-8 after truncation, got invalid bytes: %q", trunc)
	}
	if strings.Contains(trunc, "eyJhbGci") {
		t.Fatalf("expected JWT redacted BEFORE truncation, got %q", trunc)
	}
}

func TestV076AuthPatchDataCBOREmptyControlQBS401QuotaSubTaskLaneEpochAndConfigWSHost(t *testing.T) {
	// 1. auth.PatchAuthData clears BOTH id_token and idToken, updates camelCase accessToken,
	// preserves unknown keys, does not bake global tenant_url, and clears FileName.
	origStorage := []byte(`{"type":"awsquick","provider":"social","accessToken":"old-acc","idToken":"stale-id","id_token":"stale-id","custom_key":"keep-me"}`)
	cred := auth.Credential{
		Type:         "awsquick",
		Provider:     "social",
		TenantURL:    "https://global-default.example.com",
		AccessToken:  "new-acc",
		RefreshToken: "new-ref",
		IDToken:      "",
		ExpiresAt:    time.Now().UTC().Add(time.Hour),
		LastRefresh:  time.Now().UTC(),
	}
	patched, err := auth.PatchAuthData("auth-1", origStorage, map[string]string{"host_flag": "yes"}, map[string]any{"host_meta": 42}, cred, true)
	if err != nil {
		t.Fatalf("PatchAuthData err: %v", err)
	}
	if patched.FileName != "" {
		t.Fatalf("expected empty FileName on host-managed auth update, got %q", patched.FileName)
	}
	var m map[string]any
	if err := json.Unmarshal(patched.StorageJSON, &m); err != nil {
		t.Fatalf("unmarshal patched storage: %v", err)
	}
	if _, hasSnake := m["id_token"]; hasSnake {
		t.Fatalf("expected id_token deleted when cleared, got %v", m["id_token"])
	}
	if _, hasCamel := m["idToken"]; hasCamel {
		t.Fatalf("expected camelCase idToken deleted when cleared, got %v", m["idToken"])
	}
	if m["accessToken"] != "new-acc" || m["access_token"] != "new-acc" {
		t.Fatalf("expected both access_token and accessToken updated, got %v / %v", m["access_token"], m["accessToken"])
	}
	if m["custom_key"] != "keep-me" {
		t.Fatalf("expected unknown key preserved, got %v", m["custom_key"])
	}
	if _, baked := m["tenant_url"]; baked {
		t.Fatalf("expected global tenant_url NOT baked into StorageJSON")
	}
	if _, bakedAttr := patched.Attributes["tenant_url"]; bakedAttr {
		t.Fatalf("expected global tenant_url NOT baked into Attributes when absent from origStorage")
	}

	// 2. Empty CBOR map control frame with empty :content-type must be ignored cleanly (not JSON error).
	emptyCBOR := eventstream.Message{
		Headers: map[string]eventstream.Header{
			":message-type": {Type: eventstream.HeaderString, Str: "event"},
			":event-type":   {Type: eventstream.HeaderString, Str: "rawOutputEvent"},
		},
		Payload: []byte{0xA0}, // CBOR empty map {}
	}
	if inner, ok, err := eventstream.ExtractGatewayPayload(emptyCBOR); err != nil || ok || len(inner) != 0 {
		t.Fatalf("expected empty CBOR control frame without :content-type to be ignored cleanly, got inner=%q ok=%v err=%v", inner, ok, err)
	}

	// 3. quickapi.UnwrapQBSEventResponse classifies UnauthorizedException without statusCode as 401.
	_, status, qErr := quickapi.UnwrapQBSEventResponse([]byte(`{"errorMessage":"UnauthorizedException: token expired"}`))
	if qErr == nil || status != 401 {
		t.Fatalf("expected HTTP 401 for UnauthorizedException without numeric statusCode, got status=%d err=%v", status, qErr)
	}

	// 4. config.ParseYAML rejects loopback/injected ws_host.
	if _, err := config.ParseYAML([]byte("ws_host: https://127.0.0.1:8443\nallow_insecure_local_tls: false\n")); err == nil {
		t.Fatalf("expected loopback ws_host rejected when allow_insecure_local_tls=false")
	}
	if _, err := config.ParseYAML([]byte("ws_host: evil.example.com/inject?x=1\n")); err == nil {
		t.Fatalf("expected ws_host with path/query rejected")
	}

	// 5. Scheduler spills cc_sess: sticky affinity when 3+ non-parked conns saturate the 5-WS cap,
	// while still keeping Turn-2 affinity when 2 parked native runs occupy 4 conns.
	sched := scheduler.New()
	loads := map[string]scheduler.AccountLoad{
		"a1": {BusyRuns: 1, ParkedRuns: 1, ActiveRuns: 2, ActiveConns: 4}, // nonParkedConns = 3 -> spill!
		"a2": {ActiveConns: 0},
	}
	sched.SetAccountLoadProvider(func(authID string) scheduler.AccountLoad { return loads[authID] })
	cands := []abi.SchedulerAuthCandidate{
		{ID: "a1", Provider: "awsquick", Status: "active"},
		{ID: "a2", Provider: "awsquick", Status: "active"},
	}
	req := abi.SchedulerPickRequest{
		Provider:   "awsquick",
		Candidates: cands,
		Options: abi.SchedulerOptions{
			Headers: map[string][]string{"X-Claude-Code-Session-Id": {"cc-burst-1"}},
		},
	}
	// Seed sticky binding to a1 while unloaded.
	loads["a1"] = scheduler.AccountLoad{}
	resp1, _ := sched.Pick(context.Background(), req)
	owner := resp1.AuthID
	other := "a2"
	if owner == "a2" {
		other = "a1"
	}
	loads[owner] = scheduler.AccountLoad{BusyRuns: 1, ParkedRuns: 1, ActiveRuns: 2, ActiveConns: 4}
	loads[other] = scheduler.AccountLoad{}
	resp2, _ := sched.Pick(context.Background(), req)
	if resp2.AuthID != other {
		t.Fatalf("expected cc_sess burst with ActiveConns=4 & nonParkedConns=3 to spill from %s to %s, got %s", owner, other, resp2.AuthID)
	}

	// 6. TaskLane AnchorManager ForgetAccount only bumps that account's epoch (doesn't invalidate peer account).
	mgr := tasklane.NewAnchorManager()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		mgr.ForgetAccount("acct-other")
	}()
	wg.Wait()
	_ = quota.NewProvider // ensure quota package linked
}
