package tools

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestBuildCallerToolInterfaceAndChoiceModes(t *testing.T) {
	decls := []ToolDecl{
		{
			Name:        "read_file",
			Description: "Reads a file from disk",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}`),
		},
	}
	xml := BuildCallerToolInterface(decls, &ToolChoiceSpec{
		Type:                   "tool",
		Name:                   "read_file",
		DisableParallelToolUse: true,
	})
	for _, want := range []string{
		"<caller_tool_interface>",
		`name="read_file"`,
		"<client_tool_call>",
		`tool_choice=tool`,
		`disable_parallel_tool_use=true`,
	} {
		if !strings.Contains(xml, want) {
			t.Fatalf("missing %q in prompt XML:\n%s", want, xml)
		}
	}

	noneXML := BuildCallerToolInterface(decls, &ToolChoiceSpec{Type: "none"})
	if !strings.Contains(noneXML, `mode="none"`) {
		t.Fatalf("expected none mode block, got %s", noneXML)
	}
	if hist := FormatToolUseXML("toolu_abc", "read_file", json.RawMessage(`{"path":"a.txt"}`)); strings.Contains(hist, "id=") || !strings.HasPrefix(hist, "<client_tool_call>") || !strings.Contains(hist, "<call_id>toolu_abc</call_id>") {
		t.Fatalf("expected FormatToolUseXML to use bare <client_tool_call> tag and preserve <call_id>, got:\n%s", hist)
	}
}

func TestBuildCallerToolInterfaceCompactionAndDeltaReminder(t *testing.T) {
	// Build 20 realistic large tools (>50 KB) resembling Claude Code default schemas.
	bigDesc := strings.Repeat("Detailed tool usage instructions covering workspace rules and edge cases. ", 30)
	bigSchema := json.RawMessage(`{
		"type":"object",
		"properties":{
			"path":{"type":"string","description":"` + strings.Repeat("Absolute or relative file path under workspace root. ", 5) + `"},
			"pattern":{"type":"string","description":"Regular expression"}
		},
		"required":["path"],
		"additionalProperties":false
	}`)
	decls := make([]ToolDecl, 0, 20)
	for i := 0; i < 20; i++ {
		decls = append(decls, ToolDecl{
			Name:        strings.Join([]string{"Tool", string(rune('A' + i))}, "_"),
			Description: bigDesc,
			InputSchema: bigSchema,
		})
	}
	rawTotal := 0
	for _, d := range decls {
		rawTotal += len(d.Name) + len(d.Description) + len(d.InputSchema)
	}
	if rawTotal < 50000 {
		t.Fatalf("expected synthetic input >50KB, got %d", rawTotal)
	}
	full := BuildCallerToolInterface(decls, nil)
	if len(full) <= 18000 {
		t.Fatalf("expected BuildCallerToolInterface to preserve full schemas verbatim (> 18000 bytes), got %d", len(full))
	}
	compacted := BuildCallerToolInterfaceTier3(decls, nil)
	if len(compacted) >= 24000 {
		t.Fatalf("expected Tier3 compacted XML < 24000 bytes, got %d", len(compacted))
	}
	for _, want := range []string{`<caller_tool_interface>`, `"required":["path"]`, `"Tool_A"`, `"Tool_T"`} {
		if !strings.Contains(compacted, want) {
			t.Fatalf("compacted XML lost essential structural piece %q", want)
		}
	}
	if hist := FormatToolUseAsHistory("toolu_json", "read_file", json.RawMessage(`{"path":"a.txt"}`)); !strings.HasPrefix(hist, "<client_tool_call>{") || !strings.Contains(hist, `"name":"read_file"`) {
		t.Fatalf("unexpected FormatToolUseAsHistory output: %s", hist)
	}
	relay := BuildRelaySystemBlock("Follow project rules.", decls[:1], nil, false)
	if !strings.Contains(relay, RelayPromptOverride) || !strings.Contains(relay, "<caller_instructions>") || !strings.Contains(relay, `"Tool_A"`) {
		t.Fatalf("unexpected BuildRelaySystemBlock: %s", relay)
	}

	delta := BuildDeltaToolReminder(decls, &ToolChoiceSpec{Type: "any"})
	if len(delta) >= 2048 || !strings.Contains(delta, "Tool_A") || !strings.Contains(delta, "tool_choice=any") {
		t.Fatalf("unexpected delta reminder (%d bytes):\n%s", len(delta), delta)
	}
	if h1, h2 := ToolsSignatureHash(decls), ToolsSignatureHash(decls); h1 == "" || h1 != h2 {
		t.Fatalf("expected deterministic non-empty tool signature hash, got %q vs %q", h1, h2)
	}
}

func TestStreamParserByteByByteZeroLeakAndUTF8(t *testing.T) {
	sample := "前置中文说明。<client_tool_call><tool_name>read_file</tool_name><arguments>{\"path\":\"/tmp/a.txt\"}</arguments></client_tool_call>中间比较 x < y 正常。<client_tool_call>\n{\"name\":\"bash\",\"arguments\":{\"cmd\":\"ls\"}}\n</client_tool_call>收尾文字。"

	rawBytes := []byte(sample)
	p := NewStreamParser()
	var collectedText strings.Builder
	var calls []ParsedToolCall

	for i := 0; i < len(rawBytes); i++ {
		segs, err := p.FeedBytes(rawBytes[i : i+1])
		if err != nil {
			t.Fatalf("FeedBytes error at byte %d: %v", i, err)
		}
		for _, seg := range segs {
			switch seg.Kind {
			case SegmentTextDelta:
				if strings.Contains(seg.Text, "<client_tool_call>") || strings.Contains(seg.Text, "</client_tool_call>") || strings.Contains(seg.Text, "<tool_name>") {
					t.Fatalf("leaked raw tool tag into text_delta: %q", seg.Text)
				}
				collectedText.WriteString(seg.Text)
			case SegmentToolCall:
				calls = append(calls, seg.Call)
			}
		}
	}
	flushed, trunc := p.Flush()
	if trunc {
		t.Fatalf("unexpected truncatedToolTag")
	}
	for _, seg := range flushed {
		if seg.Kind == SegmentTextDelta {
			collectedText.WriteString(seg.Text)
		}
	}

	wantText := "前置中文说明。中间比较 x < y 正常。收尾文字。"
	if collectedText.String() != wantText {
		t.Fatalf("text mismatch:\ngot:  %q\nwant: %q", collectedText.String(), wantText)
	}
	if len(calls) != 2 {
		t.Fatalf("expected 2 tool calls, got %d (%+v)", len(calls), calls)
	}
	if calls[0].Name != "read_file" || string(calls[0].InputJSON) != `{"path":"/tmp/a.txt"}` {
		t.Fatalf("call 0 mismatch: %+v (%s)", calls[0], string(calls[0].InputJSON))
	}
	if calls[1].Name != "bash" || string(calls[1].InputJSON) != `{"cmd":"ls"}` {
		t.Fatalf("call 1 mismatch: %+v (%s)", calls[1], string(calls[1].InputJSON))
	}
}

func TestStreamParserTruncatedToolCallDoesNotLeak(t *testing.T) {
	p := NewStreamParser()
	segs, err := p.Feed("Hello <client_tool_call><tool_name>partial")
	if err != nil {
		t.Fatalf("Feed err: %v", err)
	}
	var text strings.Builder
	for _, s := range segs {
		if s.Kind == SegmentTextDelta {
			text.WriteString(s.Text)
		}
	}
	flushed, trunc := p.Flush()
	if !trunc {
		t.Fatalf("expected truncated=true")
	}
	if len(flushed) != 0 {
		t.Fatalf("expected partial unclosed tool XML suppressed on flush, got %+v", flushed)
	}
	if text.String() != "Hello " {
		t.Fatalf("expected only %q, got %q", "Hello ", text.String())
	}
}

func TestStreamParserAttributedOpenTagZeroLeakAndPartialEOF(t *testing.T) {
	// Reproduce Opus 5.5 emitting <client_tool_call id="step5_bash"> in 1-byte chunks,
	// alongside a similar non-matching prefix <client_tool_caller>.
	sample := "Step 4 done. <client_tool_caller>keep</client_tool_caller> <client_tool_call id=\"step5_bash\">\n  <tool_name>Bash</tool_name>\n  <arguments>{\"command\":\"echo 22\"}</arguments>\n</client_tool_call >Tail."
	p := NewStreamParser()
	var text strings.Builder
	var calls []ParsedToolCall
	for i := 0; i < len(sample); i++ {
		segs, err := p.FeedBytes([]byte{sample[i]})
		if err != nil {
			t.Fatalf("FeedBytes err at %d: %v", i, err)
		}
		for _, s := range segs {
			switch s.Kind {
			case SegmentTextDelta:
				if strings.Contains(s.Text, "step5_bash") || strings.Contains(s.Text, "<tool_name>") {
					t.Fatalf("leaked attributed client_tool_call fragment: %q", s.Text)
				}
				text.WriteString(s.Text)
			case SegmentToolCall:
				calls = append(calls, s.Call)
			}
		}
	}
	flushed, trunc := p.Flush()
	if trunc {
		t.Fatalf("unexpected truncated=true")
	}
	for _, s := range flushed {
		if s.Kind == SegmentTextDelta {
			text.WriteString(s.Text)
		}
	}
	wantText := "Step 4 done. <client_tool_caller>keep</client_tool_caller> Tail."
	if text.String() != wantText {
		t.Fatalf("text mismatch:\ngot:  %q\nwant: %q", text.String(), wantText)
	}
	if len(calls) != 1 || calls[0].Name != "Bash" || string(calls[0].InputJSON) != `{"command":"echo 22"}` {
		t.Fatalf("expected parsed Bash call, got %+v", calls)
	}
	if !strings.HasPrefix(calls[0].ID, "toolu_") || calls[0].ID == "step5_bash" {
		t.Fatalf("expected fresh toolu_ id instead of step5_bash, got %q", calls[0].ID)
	}

	// Unclosed attributed open header at EOF must be suppressed on Flush.
	p2 := NewStreamParser()
	segs2, err2 := p2.Feed("Prefix <client_tool_call id=\"partial")
	if err2 != nil {
		t.Fatalf("Feed err2: %v", err2)
	}
	var text2 strings.Builder
	for _, s := range segs2 {
		if s.Kind == SegmentTextDelta {
			text2.WriteString(s.Text)
		}
	}
	flushed2, trunc2 := p2.Flush()
	if !trunc2 || len(flushed2) != 0 || text2.String() != "Prefix " {
		t.Fatalf("expected truncated suppression on partial attributed header, got trunc=%v flushed=%+v text=%q", trunc2, flushed2, text2.String())
	}
}

func TestNativeRouterThreeWayRoutingAndVxRefusal(t *testing.T) {
	router := NewNativeRouter([]ToolDecl{{Name: "read_file"}, {Name: "weather_lookup"}})

	// 1. Local built-in desktop tool (read_file / bash) MUST deny immediately BEFORE caller lookup,
	// even if caller also declared a tool of the same name.
	d0 := router.HandleFrame("tool_call", json.RawMessage(`{"tool_call_id":"tc-0","name":"read_file","arguments":{"path":"go.mod"}}`))
	if d0.Action != ActionDenyLocal {
		t.Fatalf("expected built-in desktop tool read_file to ActionDenyLocal even when declared, got %+v", d0)
	}

	// 2. Non-local custom caller tool -> EmitCaller
	d1 := router.HandleFrame("tool_call", json.RawMessage(`{"tool_call_id":"tc-1","name":"weather_lookup","arguments":{"city":"NYC"}}`))
	if d1.Action != ActionEmitCaller || d1.Call.Name != "weather_lookup" || d1.Call.ID != "tc-1" {
		t.Fatalf("expected EmitCaller, got %+v", d1)
	}

	// 3. Cloud built-in -> IgnoreCloud
	d2 := router.HandleFrame("tool_call", json.RawMessage(`{"tool_call_id":"tc-2","name":"web_search","arguments":{"q":"test"}}`))
	if d2.Action != ActionIgnoreCloud {
		t.Fatalf("expected IgnoreCloud, got %+v", d2)
	}

	// 4. Unknown local device tool -> DenyLocal with exact vx() capability_denied shape
	d3 := router.HandleFrame("tool_call", json.RawMessage(`{"tool_call_id":"tc-3","name":"local_shell_exec","arguments":{"cmd":"whoami"}}`))
	if d3.Action != ActionDenyLocal {
		t.Fatalf("expected DenyLocal, got %+v", d3)
	}
	b, _ := json.Marshal(d3.DenyPayload)
	if !strings.Contains(string(b), `"errorCode":"capability_denied"`) || !strings.Contains(string(b), `"tool_call_id":"tc-3"`) || !strings.Contains(string(b), `"isError":true`) {
		t.Fatalf("unexpected vx() payload: %s", string(b))
	}
}

func FuzzStreamParserZeroLeak(f *testing.F) {
	f.Add("normal text <client_tool_call><tool_name>t</tool_name><arguments>{}</arguments></client_tool_call> tail", uint8(3))
	f.Add("a < b <c <cl <client_tool_call <client_tool_call><tool_name>x</tool_name><arguments>{\"k\":\"v\"}</arguments></client_tool_call>", uint8(1))
	f.Add("<client_tool_call>unclosed", uint8(2))

	f.Fuzz(func(t *testing.T, input string, chunkSize uint8) {
		step := int(chunkSize%7) + 1
		p := NewStreamParser()
		b := []byte(input)
		var outText strings.Builder
		for i := 0; i < len(b); i += step {
			end := i + step
			if end > len(b) {
				end = len(b)
			}
			segs, err := p.FeedBytes(b[i:end])
			if err != nil {
				return
			}
			for _, s := range segs {
				if s.Kind == SegmentTextDelta {
					if strings.Contains(s.Text, "<client_tool_call>") || strings.Contains(s.Text, "</client_tool_call>") {
						t.Fatalf("leaked tag in text segment: %q", s.Text)
					}
					outText.WriteString(s.Text)
				}
			}
		}
		_, _ = p.Flush()
	})
}

func TestQuoteInvalidStringEscapesAndJSONAwareCloseTag(t *testing.T) {
	// 1. Repair raw regex / Windows escapes + literal newline inside arguments.
	norm := NormalizeToolArgsJSON("{\"pattern\":\"\\\\s+\\d+\\\\.txt\",\"path\":\"C:\\Users\\Patch\",\"note\":\"line1\nline2\"}")
	var decoded map[string]string
	if err := json.Unmarshal(norm, &decoded); err != nil {
		t.Fatalf("expected valid repaired JSON, got %s (err=%v)", string(norm), err)
	}
	if decoded["path"] != `C:\Users\Patch` || !strings.Contains(decoded["note"], "line1\nline2") {
		t.Fatalf("unexpected decoded args: %+v", decoded)
	}

	// 2. Literal </client_tool_call> inside JSON string must not truncate StreamParser prematurely.
	raw := `Before <client_tool_call><tool_name>write_file</tool_name><arguments>{"path":"a.go","content":"demo </client_tool_call> literal"}</arguments></client_tool_call> After`
	p := NewStreamParser()
	var text strings.Builder
	var calls []ParsedToolCall
	for i := 0; i < len(raw); i += 5 {
		end := i + 5
		if end > len(raw) {
			end = len(raw)
		}
		segs, err := p.Feed(raw[i:end])
		if err != nil {
			t.Fatalf("Feed err: %v", err)
		}
		for _, s := range segs {
			switch s.Kind {
			case SegmentTextDelta:
				text.WriteString(s.Text)
			case SegmentToolCall:
				calls = append(calls, s.Call)
			}
		}
	}
	flushed, trunc := p.Flush()
	for _, s := range flushed {
		if s.Kind == SegmentTextDelta {
			text.WriteString(s.Text)
		}
	}
	if trunc || len(calls) != 1 || calls[0].Name != "write_file" {
		t.Fatalf("expected 1 intact write_file call, got trunc=%v calls=%+v text=%q", trunc, calls, text.String())
	}
	if !strings.Contains(string(calls[0].InputJSON), "</client_tool_call>") || text.String() != "Before  After" {
		t.Fatalf("unexpected call payload or text: call=%s text=%q", string(calls[0].InputJSON), text.String())
	}

	// 3. ResolveToolName handles prefixes, case, and separator normalization.
	decls := []ToolDecl{{Name: "read_file"}, {Name: "listDir"}}
	for _, tc := range []struct {
		in, want string
	}{
		{"read_file", "read_file"},
		{"READ_FILE", "read_file"},
		{"functions.read_file", "read_file"},
		{"default_api:read-file", "read_file"},
		{"list_dir", "listDir"},
	} {
		got, ok := ResolveToolName(decls, tc.in)
		if !ok || got != tc.want {
			t.Fatalf("ResolveToolName(%q) = (%q, %v), want (%q, true)", tc.in, got, ok, tc.want)
		}
	}
}

func TestNativeRouterUnknownCloudAndProgressFrames(t *testing.T) {
	router := NewNativeRouter([]ToolDecl{{Name: "custom_inspect"}})

	// Unknown cloud/workspace Quick tool must be ignored cleanly, NOT capability_denied.
	if d := router.HandleFrame("tool_call", json.RawMessage(`{"tool_call_id":"c1","name":"workspace_canvas_render","arguments":{}}`)); d.Action != ActionIgnoreCloud {
		t.Fatalf("expected unknown cloud tool to ActionIgnoreCloud, got %+v", d)
	}

	// Prefixed caller tool across tool_start -> tool_progress -> tool_complete emits canonical name.
	if d := router.HandleFrame("tool_start", json.RawMessage(`{"tool_call_id":"c2","name":"functions.custom_inspect"}`)); d.Action != ActionIgnore {
		t.Fatalf("expected ActionIgnore on tool_start without args, got %+v", d)
	}
	if d := router.HandleFrame("tool_progress", json.RawMessage(`{"tool_call_id":"c2","partial_json":"{\"path\":\"x\"}"}`)); d.Action != ActionIgnore {
		t.Fatalf("expected ActionIgnore on tool_progress, got %+v", d)
	}
	d := router.HandleFrame("tool_complete", json.RawMessage(`{"tool_call_id":"c2"}`))
	if d.Action != ActionEmitCaller || d.Call.Name != "custom_inspect" || !strings.Contains(string(d.Call.InputJSON), `"path":"x"`) {
		t.Fatalf("expected EmitCaller on tool_complete, got %+v", d)
	}

	// Explicit local desktop tool without caller declaration still refuses immediately.
	dLocal := router.HandleFrame("tool_call", json.RawMessage(`{"tool_call_id":"c3","name":"bash","arguments":{"cmd":"id"}}`))
	if dLocal.Action != ActionDenyLocal {
		t.Fatalf("expected bash desktop tool to ActionDenyLocal, got %+v", dLocal)
	}
}

func TestTier3PreservesHomonymousParamsAndTextParamAndValidation(t *testing.T) {
	// 1. Tool with parameters named description, title, default must NOT lose them in Tier3 compaction.
	decls := []ToolDecl{
		{
			Name:        "create_issue",
			Description: "Create tracker issue",
			InputSchema: json.RawMessage(`{
				"type":"object",
				"description":"root schema description",
				"title":"CreateIssueInput",
				"additionalProperties":false,
				"properties":{
					"title":{"type":"string","description":"Issue title","default":"Untitled"},
					"description":{"type":"string","description":"Markdown details"},
					"default":{"type":"boolean","description":"Set as default"}
				},
				"required":["title","description"]
			}`),
		},
	}
	t3 := BuildCallerToolInterfaceTier3(decls, nil)
	for _, want := range []string{`"title":`, `"description":`, `"default":`, `"required":["title","description"]`} {
		if !strings.Contains(t3, want) {
			t.Fatalf("Tier3 stripped real parameter %q:\n%s", want, t3)
		}
	}
	if strings.Contains(t3, "root schema description") || strings.Contains(t3, "CreateIssueInput") || strings.Contains(t3, `"additionalProperties":false`) {
		t.Fatalf("Tier3 failed to strip schema-level metadata:\n%s", t3)
	}

	// 2. Alternate <tool_call> and <function_call>, <text_param>, and CLIENT_TOOL_TEXT parsing.
	streamSample := `Intro. <tool_call><tool_name>write_html</tool_name><arguments>{"path":"pelican.html"}</arguments><text_param name="html">
<!DOCTYPE html>
<html><svg><text>"quotes" & </tool_call></svg></html>
</text_param></tool_call> Mid. <function_call><tool_name>run_cmd</tool_name><arguments>{"cmd":"ls"}</arguments>
CLIENT_TOOL_TEXT key=stdin
line1 "raw"
END_CLIENT_TOOL_TEXT
</function_call> Tail.`
	p := NewStreamParserForRequest(true)
	var outText strings.Builder
	var parsedCalls []ParsedToolCall
	for i := 0; i < len(streamSample); i += 2 {
		end := i + 2
		if end > len(streamSample) {
			end = len(streamSample)
		}
		segs, err := p.Feed(streamSample[i:end])
		if err != nil {
			t.Fatalf("Feed err: %v", err)
		}
		for _, s := range segs {
			switch s.Kind {
			case SegmentTextDelta:
				outText.WriteString(s.Text)
			case SegmentToolCall:
				parsedCalls = append(parsedCalls, s.Call)
			}
		}
	}
	flushed, trunc := p.Flush()
	if trunc || len(flushed) != 0 {
		t.Fatalf("expected clean flush, got trunc=%v flushed=%+v", trunc, flushed)
	}
	if outText.String() != "Intro.  Mid.  Tail." || len(parsedCalls) != 2 {
		t.Fatalf("unexpected parse result text=%q calls=%+v", outText.String(), parsedCalls)
	}
	var args0 map[string]string
	if err := json.Unmarshal(parsedCalls[0].InputJSON, &args0); err != nil || parsedCalls[0].MalformedArgs {
		t.Fatalf("expected valid html args without MalformedArgs, err=%v call=%+v", err, parsedCalls[0])
	}
	if !strings.Contains(args0["html"], `"quotes" & </tool_call>`) || args0["path"] != "pelican.html" {
		t.Fatalf("unexpected text_param merge: %+v", args0)
	}
	var args1 map[string]string
	if err := json.Unmarshal(parsedCalls[1].InputJSON, &args1); err != nil || args1["stdin"] != `line1 "raw"` {
		t.Fatalf("unexpected CLIENT_TOOL_TEXT merge: %+v", args1)
	}

	// 3. Passthrough when hasTools == false preserves XML literals untouched.
	noToolParser := NewStreamParserForRequest(false)
	segsNoTool, err := noToolParser.Feed("<tool_call>example</tool_call>")
	if err != nil {
		t.Fatalf("noTool Feed err: %v", err)
	}
	flNoTool, _ := noToolParser.Flush()
	var bufNoTool strings.Builder
	for _, s := range append(segsNoTool, flNoTool...) {
		bufNoTool.WriteString(s.Text)
	}
	if bufNoTool.String() != "<tool_call>example</tool_call>" {
		t.Fatalf("expected passthrough XML when hasTools=false, got %q", bufNoTool.String())
	}

	// 4. ValidateAndFilterToolCall enforces none, tool, disable_parallel_tool_use, undeclared, and duplicate keys.
	valDecls := []ToolDecl{{Name: "read_file"}, {Name: "write_file"}}
	if _, keep, _ := ValidateAndFilterToolCall(ParsedToolCall{Name: "read_file", InputJSON: json.RawMessage(`{}`)}, valDecls, &ToolChoiceSpec{Type: "none"}, 0); keep {
		t.Fatal("expected tool_choice=none to reject tool call")
	}
	if _, keep, _ := ValidateAndFilterToolCall(ParsedToolCall{Name: "write_file", InputJSON: json.RawMessage(`{}`)}, valDecls, &ToolChoiceSpec{Type: "tool", Name: "read_file"}, 0); keep {
		t.Fatal("expected tool_choice=tool to reject wrong tool name")
	}
	if _, keep, _ := ValidateAndFilterToolCall(ParsedToolCall{Name: "read_file", InputJSON: json.RawMessage(`{}`)}, valDecls, &ToolChoiceSpec{Type: "auto", DisableParallelToolUse: true}, 1); keep {
		t.Fatal("expected disable_parallel_tool_use to reject second tool call")
	}
	if _, keep, _ := ValidateAndFilterToolCall(ParsedToolCall{Name: "undeclared", InputJSON: json.RawMessage(`{}`)}, valDecls, nil, 0); keep {
		t.Fatal("expected undeclared tool rejected")
	}
	dupCall, keep, _ := ValidateAndFilterToolCall(ParsedToolCall{Name: "read_file", InputJSON: json.RawMessage(`{"a":1,"a":2}`)}, valDecls, nil, 0)
	if keep || !dupCall.MalformedArgs {
		t.Fatalf("expected duplicate JSON key to be rejected with MalformedArgs=true, got keep=%v call=%+v", keep, dupCall)
	}
}

func TestNativeRouterExtendedFieldsEmbeddedAndBareJSONFallback(t *testing.T) {
	decls := []ToolDecl{
		{Name: "custom_search", InputSchema: json.RawMessage(`{"type":"object"}`)},
		{Name: "write_html", InputSchema: json.RawMessage(`{"type":"object"}`)},
	}

	// 1. NativeRouter reads tool_id, title, nested progress.input_delta, rawInput, and message_complete.tool_calls.
	r := NewNativeRouter(decls)
	dStart := r.HandleFrame("tool_start", json.RawMessage(`{"tool_id":"tid-1","title":"custom_search"}`))
	if dStart.Action != ActionIgnore {
		t.Fatalf("expected wait for args on tool_start without args, got %+v", dStart)
	}
	dProg := r.HandleFrame("tool_progress", json.RawMessage(`{"tool_id":"tid-1","progress":{"input_delta":"{\"path\":\"main.go\"}"}}`))
	if dProg.Action != ActionIgnore {
		t.Fatalf("expected intermediate progress wait, got %+v", dProg)
	}
	drained := r.DrainPendingCallerCalls()
	if len(drained) != 1 || drained[0].ID != "tid-1" || drained[0].Name != "custom_search" || string(drained[0].InputJSON) != `{"path":"main.go"}` {
		t.Fatalf("unexpected drained call from progress.input_delta: %+v", drained)
	}

	r2 := NewNativeRouter(decls)
	embedded := r2.HandleEmbeddedToolCalls(json.RawMessage(`{
		"tool_calls":[
			{"toolId":"emb-1","title":"write_html","rawInput":{"path":"index.html"}},
			{"id":"emb-cloud","name":"read_attachment","arguments":{"id":"a1"}}
		]
	}`))
	if len(embedded) != 2 || embedded[0].Action != ActionEmitCaller || embedded[0].Call.Name != "write_html" || embedded[1].Action != ActionIgnoreCloud {
		t.Fatalf("unexpected embedded tool_calls routing: %+v", embedded)
	}

	// 2. Trailing bare JSON after narration paragraph extracts cleanly while leaving pure prose untouched.
	clean, calls := ExtractFallbackFencedToolCalls("Let me inspect that file first.\n\n{\"type\":\"tool_use\",\"name\":\"custom_search\",\"input\":{\"path\":\"a.go\"}}", decls)
	if len(calls) != 1 || calls[0].Name != "custom_search" || clean != "Let me inspect that file first." {
		t.Fatalf("unexpected trailing bare JSON fallback extraction: clean=%q calls=%+v", clean, calls)
	}
	proseOnly, noCalls := ExtractFallbackFencedToolCalls("Just explaining {\"a\":1} in plain prose.\n\n{\"not_a_tool\":true}", decls)
	if len(noCalls) != 0 || !strings.Contains(proseOnly, `"not_a_tool"`) {
		t.Fatalf("expected non-tool JSON prose untouched, got clean=%q calls=%+v", proseOnly, noCalls)
	}
}

func TestStreamParserLiveFencedAndBareJSONToolExtraction(t *testing.T) {
	decls := []ToolDecl{
		{Name: "read_file", InputSchema: json.RawMessage(`{"type":"object"}`)},
		{Name: "run_test", InputSchema: json.RawMessage(`{"type":"object"}`)},
	}

	sample := "Checking files now.\n\n```json\n{\"name\":\"read_file\",\"input\":{\"path\":\"go.mod\"}}\n```\n\nAlso note this non-tool block:\n```json\n{\"foo\":\"bar\"}\n```\nNow testing:\n\n{\"type\":\"tool_use\",\"name\":\"run_test\",\"input\":{\"pkg\":\"./...\"}}"

	p := NewStreamParserForTools(decls)
	var outText strings.Builder
	var calls []ParsedToolCall
	for i := 0; i < len(sample); i += 3 {
		end := i + 3
		if end > len(sample) {
			end = len(sample)
		}
		segs, err := p.Feed(sample[i:end])
		if err != nil {
			t.Fatalf("Feed err: %v", err)
		}
		for _, s := range segs {
			switch s.Kind {
			case SegmentTextDelta:
				outText.WriteString(s.Text)
			case SegmentToolCall:
				calls = append(calls, s.Call)
			}
		}
	}
	flushed, trunc := p.Flush()
	if trunc {
		t.Fatal("expected trunc=false")
	}
	for _, s := range flushed {
		switch s.Kind {
		case SegmentTextDelta:
			outText.WriteString(s.Text)
		case SegmentToolCall:
			calls = append(calls, s.Call)
		}
	}
	if len(calls) != 2 || calls[0].Name != "read_file" || calls[1].Name != "run_test" {
		t.Fatalf("expected 2 live extracted JSON tool calls, got %+v (text=%q)", calls, outText.String())
	}
	if !strings.Contains(outText.String(), `{"foo":"bar"}`) {
		t.Fatalf("expected non-tool JSON fence preserved verbatim, got %q", outText.String())
	}
	if strings.Contains(outText.String(), "go.mod") || strings.Contains(outText.String(), `"run_test"`) {
		t.Fatalf("leaked JSON tool call into text segments: %q", outText.String())
	}
}

func TestV05ToolEnhancementsTier2ArrayWrappersZeroArgAndEmptyFences(t *testing.T) {
	decls := []ToolDecl{
		{
			Name:        "Read",
			Description: strings.Repeat("Reads a file from the local filesystem with line offsets. ", 8),
			InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string","description":"` + strings.Repeat("Absolute path to the file on disk. ", 8) + `"},"limit":{"type":"integer"}},"required":["file_path"]}`),
		},
		{
			Name:        "ListStatus",
			Description: "Returns workspace status with no required inputs.",
			InputSchema: json.RawMessage(`{"type":"object","properties":{}}`),
		},
	}

	// 1. Tier2 compacts verbose descriptions while preserving parameter types & required array.
	full := BuildCallerToolInterface(decls, nil)
	tier2 := BuildCallerToolInterfaceTier2(decls, nil)
	if len(tier2) >= len(full) {
		t.Fatalf("expected Tier2 (%d) shorter than Full (%d)", len(tier2), len(full))
	}
	if !strings.Contains(tier2, `"required":["file_path"]`) || !strings.Contains(tier2, `"type":"integer"`) {
		t.Fatalf("Tier2 dropped schema types/required:\n%s", tier2)
	}

	// 2. Delta reminder includes parameter signatures.
	delta := BuildDeltaToolReminder(decls, nil)
	if !strings.Contains(delta, "Read(file_path*, limit)") || !strings.Contains(delta, "ListStatus") {
		t.Fatalf("expected parameter signatures in BuildDeltaToolReminder, got:\n%s", delta)
	}

	// 3. ParseClientToolCalls supports JSON arrays, OpenAI tool_calls wrappers, and zero-arg declared tools.
	arrCalls, okArr := ParseClientToolCalls(`[{"name":"Read","input":{"file_path":"a.go"}},{"name":"ListStatus"}]`, "fb", decls)
	if !okArr || len(arrCalls) != 2 || arrCalls[0].Name != "Read" || arrCalls[1].Name != "ListStatus" || string(arrCalls[1].InputJSON) != "{}" {
		t.Fatalf("unexpected array parse: calls=%+v ok=%v", arrCalls, okArr)
	}
	wrappedCalls, okWrap := ParseClientToolCalls(`{"tool_calls":[{"function":{"name":"Read","arguments":"{\"file_path\":\"b.go\"}"}},{"name":"ListStatus"}]}`, "fb", decls)
	if !okWrap || len(wrappedCalls) != 2 || !strings.Contains(string(wrappedCalls[0].InputJSON), `"b.go"`) || wrappedCalls[1].Name != "ListStatus" {
		t.Fatalf("unexpected OpenAI wrapper parse: calls=%+v ok=%v", wrappedCalls, okWrap)
	}

	// 4. StreamParser detects line-start JSON array tool calls and multi-call <client_tool_call> payloads.
	sample := "Running checks:\n\n[{\"name\":\"Read\",\"input\":{\"file_path\":\"c.go\"}},{\"name\":\"ListStatus\"}]\n\n<client_tool_call>{\"tool_calls\":[{\"name\":\"Read\",\"input\":{\"file_path\":\"d.go\"}}]}</client_tool_call>\nDone."
	p := NewStreamParserForTools(decls)
	segs, feedErr := p.Feed(sample)
	if feedErr != nil {
		t.Fatalf("Feed err: %v", feedErr)
	}
	flushed, _ := p.Flush()
	segs = append(segs, flushed...)
	var gotCalls []ParsedToolCall
	var outText strings.Builder
	for _, s := range segs {
		switch s.Kind {
		case SegmentToolCall:
			gotCalls = append(gotCalls, s.Call)
		case SegmentTextDelta:
			outText.WriteString(s.Text)
		}
	}
	if len(gotCalls) != 3 || gotCalls[0].Name != "Read" || gotCalls[1].Name != "ListStatus" || gotCalls[2].Name != "Read" {
		t.Fatalf("expected 3 extracted tool calls from array + wrapper, got %+v (text=%q)", gotCalls, outText.String())
	}

	// 5. DropEmptyMarkdownFences cleans leftover empty ```json fences while preserving real code blocks.
	cleaned := DropEmptyMarkdownFences("Here you go:\n```json\n   \n```\n```go\nfmt.Println(1)\n```\n")
	if strings.Contains(cleaned, "```json") || !strings.Contains(cleaned, "fmt.Println(1)") {
		t.Fatalf("unexpected DropEmptyMarkdownFences result: %q", cleaned)
	}
}

func TestMarshalJSONNoEscapeHTML(t *testing.T) {
	call, ok := ParseClientToolCall(`{"name":"Write","input":{"html":"<div>a & b</div>"}}`, "toolu_1")
	if !ok {
		t.Fatalf("ParseClientToolCall failed")
	}
	if string(call.InputJSON) != `{"html":"<div>a & b</div>"}` {
		t.Fatalf("expected unescaped HTML JSON, got %s", string(call.InputJSON))
	}
}

func TestHybridToolInterface(t *testing.T) {
	// 1. BuildCallerToolInterfaceHybrid returns "" when no MCP tools exist.
	coreOnly := []ToolDecl{
		{Name: "Read", Description: "Read local file.", InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"}},"required":["file_path"]}`)},
	}
	if hyb := BuildCallerToolInterfaceHybrid(coreOnly, nil); hyb != "" {
		t.Fatalf("expected empty hybrid output when no mcp__ tools exist, got %q", hyb)
	}

	// 3. Mixed core + MCP toolsets keep core at Tier2 and compact MCP into <secondary_tools>,
	// while promoting an explicitly chosen MCP tool via tool_choice into <declared_tools>.
	mixed := append([]ToolDecl(nil), coreOnly...)
	mixed = append(mixed,
		ToolDecl{Name: "mcp__browser__open", Description: "Open browser tab with full verbose docs.", InputSchema: json.RawMessage(`{"type":"object","properties":{"url":{"type":"string","description":"Target URL"}},"required":["url"]}`)},
		ToolDecl{Name: "mcp__mem__search", Description: "Search memory database.", InputSchema: json.RawMessage(`{"type":"object","properties":{"query":{"type":"string"},"limit":{"type":"integer"}},"required":["query"]}`)},
	)
	hyb := BuildCallerToolInterfaceHybrid(mixed, nil)
	if !strings.Contains(hyb, `mode="tier2_hybrid"`) || !strings.Contains(hyb, `<tool name="Read">`) || !strings.Contains(hyb, `<secondary_tools`) || !strings.Contains(hyb, "- mcp__browser__open(url*)") || !strings.Contains(hyb, "- mcp__mem__search(query*, limit)") {
		t.Fatalf("unexpected hybrid output:\n%s", hyb)
	}
	if strings.Contains(hyb, `<tool name="mcp__browser__open">`) {
		t.Fatalf("expected mcp__browser__open compacted into <secondary_tools>, got:\n%s", hyb)
	}

	hybPinned := BuildCallerToolInterfaceHybrid(mixed, &ToolChoiceSpec{Type: "tool", Name: "mcp__browser__open"})
	if !strings.Contains(hybPinned, `<tool name="mcp__browser__open">`) || !strings.Contains(hybPinned, `tool_choice=tool`) {
		t.Fatalf("expected pinned mcp tool promoted into <declared_tools>, got:\n%s", hybPinned)
	}
}

func TestV052CloudHijackClassifierAndRecencyAnchors(t *testing.T) {
	// 1. Hijack tool classification hits cloud workspace tools and excludes benign attachment/search tools.
	for _, hijackName := range []string{"file_write", "write_file", "open_in_session_tab", "run_python", "run_python_with_files", "run_shell", "folder_list", "ripgrep", "list_outposts", "coding_agent"} {
		if !IsCloudLocalHijackTool(hijackName) {
			t.Fatalf("expected %q classified as cloud hijack tool", hijackName)
		}
		if !IsCloudLocalHijackFrame(hijackName, json.RawMessage(`{"path":"demo.html"}`), true) {
			t.Fatalf("expected %q frame classified as cloud hijack even when attachments present", hijackName)
		}
	}
	for _, benignName := range []string{"ephemeral_react", "read_attachment", "fetch_attachment", "attachment_reader", "web_search", "quick_search", "think"} {
		if IsCloudLocalHijackTool(benignName) || IsCloudLocalHijackFrame(benignName, json.RawMessage(`{}`), false) {
			t.Fatalf("expected benign cloud tool %q NOT classified as hijack", benignName)
		}
	}
	// file_read is permitted when turn carries uploaded attachments (AWS Quick reads context_part_*.txt via file_read
	// without including the path on tool_start), or when payload references attachment/context_part; otherwise hijack.
	if IsCloudLocalHijackFrame("file_read", json.RawMessage(`{}`), true) {
		t.Fatalf("expected file_read permitted when turn carries attachments")
	}
	if IsCloudLocalHijackFrame("file_read", json.RawMessage(`{"path":"/attachments/context_part_1_abc.txt"}`), false) {
		t.Fatalf("expected file_read on context_part attachment permitted")
	}
	if !IsCloudLocalHijackFrame("file_read", json.RawMessage(`{"path":"D:\\Workspace\\main.go"}`), false) {
		t.Fatalf("expected file_read on local workspace path without attachments flagged as hijack")
	}

	// 2. Cloud hijack prose error detection.
	for _, sample := range []string{"Error: Unknown tool: Write", "This path is not reachable from this cloud session.", "请在 AWS Quick 桌面端操作"} {
		if !IsLikelyCloudToolHijackReply(sample) {
			t.Fatalf("expected hijack prose detected for %q", sample)
		}
	}
	if IsLikelyCloudToolHijackReply("Here is a concise explanation of HTTP/2 multiplexing.") {
		t.Fatalf("false positive hijack prose detection on normal reply")
	}

	// 3. Recency anchor appears at tail of all tool tiers and delta reminder forbids native function calls.
	mixed := []ToolDecl{
		{Name: "Write", Description: "Write local file.", InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"},"content":{"type":"string"}},"required":["file_path","content"]}`)},
		{Name: "Bash", Description: "Run local shell command.", InputSchema: json.RawMessage(`{"type":"object","properties":{"command":{"type":"string"}},"required":["command"]}`)},
		{Name: "mcp__demo__ping", Description: "Ping.", InputSchema: json.RawMessage(`{"type":"object","properties":{"target":{"type":"string"}}}`)},
	}
	for label, rendered := range map[string]string{
		"full":          BuildCallerToolInterface(mixed, nil),
		"tier2":         BuildCallerToolInterfaceTier2(mixed, nil),
		"tier2_hybrid":  BuildCallerToolInterfaceHybrid(mixed, nil),
		"tier3":         BuildCallerToolInterfaceTier3(mixed, nil),
		"ultra_compact": BuildCallerToolInterfaceUltraCompact(mixed, nil),
	} {
		idxAnchor := strings.LastIndex(rendered, "Skip cloud workspace tools (file_write, open_in_session_tab, run_python, run_shell)")
		idxClose := strings.LastIndex(rendered, "</caller_tool_interface>")
		if idxAnchor < 0 || idxClose < 0 || idxAnchor >= idxClose {
			t.Fatalf("expected recency anchor right before </caller_tool_interface> in %s:\n%s", label, rendered)
		}
	}

	delta := BuildDeltaToolReminder(mixed, nil)
	if !strings.Contains(delta, "never native function calls") || !strings.Contains(delta, "file_write/open_in_session_tab/run_python") {
		t.Fatalf("expected delta reminder to warn against native calls and cloud tools, got:\n%s", delta)
	}

	retryRem := BuildCloudHijackRetryReminder(mixed)
	if !strings.Contains(retryRem, `"name":"Write"`) || !strings.Contains(retryRem, `"name":"Bash"`) || !strings.Contains(retryRem, "file_write") {
		t.Fatalf("expected escalated hijack retry reminder with concrete Write/Bash examples, got:\n%s", retryRem)
	}
}

func TestV053ParserResilienceChineseQuotesTrailingCommasAndXMLInvoke(t *testing.T) {
	decls := []ToolDecl{
		{Name: "Write", InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"},"content":{"type":"string"}},"required":["file_path","content"]}`)},
		{Name: "Read", InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"}},"required":["file_path"]}`)},
		{Name: "Bash", InputSchema: json.RawMessage(`{"type":"object","properties":{"command":{"type":"string"}},"required":["command"]}`)},
	}

	// 1. Unescaped inner double quotes in Chinese prose + HTML attributes + trailing comma inside <client_tool_call>.
	brokenChinese := `{"name":"Write","input":{"file_path":"D:\Workspace\note.html","content":"所谓"工作窃取", "协程调度": <div class="card">原理</div>",}}`
	calls, ok := ParseClientToolCalls(brokenChinese, "tc-zh", decls)
	if !ok || len(calls) != 1 || calls[0].Name != "Write" || calls[0].MalformedArgs {
		t.Fatalf("expected broken Chinese/HTML quote JSON repaired cleanly, ok=%v calls=%+v", ok, calls)
	}
	var inp map[string]string
	if err := json.Unmarshal(calls[0].InputJSON, &inp); err != nil {
		t.Fatalf("repaired InputJSON invalid: %v (%s)", err, string(calls[0].InputJSON))
	}
	if !strings.Contains(inp["content"], `所谓"工作窃取", "协程调度": <div class="card">原理</div>`) {
		t.Fatalf("unexpected repaired content: %q", inp["content"])
	}

	// 2. Streaming parser recovers <client_tool_call> containing unescaped quotes fed in small chunks.
	streamSample := "开始写入。\n<client_tool_call>" + brokenChinese + "</client_tool_call>\n"
	sp := NewStreamParserForTools(decls)
	var gotStreamCalls []ParsedToolCall
	for i := 0; i < len(streamSample); i += 11 {
		end := i + 11
		if end > len(streamSample) {
			end = len(streamSample)
		}
		segs, err := sp.Feed(streamSample[i:end])
		if err != nil {
			t.Fatalf("Feed err: %v", err)
		}
		for _, s := range segs {
			if s.Kind == SegmentToolCall {
				gotStreamCalls = append(gotStreamCalls, s.Call)
			}
		}
	}
	flushed, trunc := sp.Flush()
	if trunc {
		t.Fatalf("unexpected truncated tag on repaired JSON stream")
	}
	for _, s := range flushed {
		if s.Kind == SegmentToolCall {
			gotStreamCalls = append(gotStreamCalls, s.Call)
		}
	}
	if len(gotStreamCalls) != 1 || gotStreamCalls[0].Name != "Write" {
		t.Fatalf("expected 1 streaming Write call after quote repair, got %+v", gotStreamCalls)
	}

	// 3. Mildly truncated JSON tail (missing 1 closing brace).
	truncTail := `{"name":"Bash","input":{"command":"git status"}`
	if tCalls, tOK := ParseClientToolCalls(truncTail, "tc-trunc", decls); !tOK || len(tCalls) != 1 || tCalls[0].Name != "Bash" {
		t.Fatalf("expected missing closing brace repaired, ok=%v calls=%+v", tOK, tCalls)
	}

	// 4. Parallel <antml:function_calls> with multiple <antml:invoke> blocks via StreamParser.
	xmlMulti := "Checking workspace:\n<antml:function_calls>\n" +
		"<antml:invoke name=\"Read\"><antml:parameter name=\"file_path\">go.mod</antml:parameter></antml:invoke>\n" +
		"<antml:invoke name=\"Bash\"><antml:parameter name=\"command\">go test ./...</antml:parameter></antml:invoke>\n" +
		"</antml:function_calls>\n"
	sp2 := NewStreamParserForTools(decls)
	segs2, err := sp2.Feed(xmlMulti)
	if err != nil {
		t.Fatalf("Feed xmlMulti err: %v", err)
	}
	f2, _ := sp2.Flush()
	segs2 = append(segs2, f2...)
	var xmlCalls []ParsedToolCall
	for _, s := range segs2 {
		if s.Kind == SegmentToolCall {
			xmlCalls = append(xmlCalls, s.Call)
		}
	}
	if len(xmlCalls) != 2 || xmlCalls[0].Name != "Read" || xmlCalls[1].Name != "Bash" {
		t.Fatalf("expected 2 parallel antml:invoke calls, got %+v", xmlCalls)
	}

	// 5. Fallback extractor recovers standalone <invoke> matching decls and leaves unknown XML untouched.
	fallbackText := "Let me write it.\n<invoke name=\"Write\"><parameter name=\"file_path\">a.go</parameter><parameter name=\"content\">\npackage main\n</parameter></invoke>"
	cleanFB, fbCalls := ExtractFallbackXMLInvokeCalls(fallbackText, decls)
	if len(fbCalls) != 1 || fbCalls[0].Name != "Write" || cleanFB != "Let me write it." {
		t.Fatalf("unexpected ExtractFallbackXMLInvokeCalls: clean=%q calls=%+v", cleanFB, fbCalls)
	}
	var fbInp map[string]string
	_ = json.Unmarshal(fbCalls[0].InputJSON, &fbInp)
	if fbInp["content"] != "package main" {
		t.Fatalf("expected trimmed outer newline pair in XML parameter, got %q", fbInp["content"])
	}
	unmatchedXML := "Docs: <invoke name=\"UnknownWidget\"><parameter name=\"x\">1</parameter></invoke>"
	if cU, uCalls := ExtractFallbackXMLInvokeCalls(unmatchedXML, decls); len(uCalls) != 0 || cU != unmatchedXML {
		t.Fatalf("expected unmatched XML preserved verbatim, got clean=%q calls=%+v", cU, uCalls)
	}
}

func TestPhaseANativeRouterAndValidatorHardening(t *testing.T) {
	// NativeRouter with hasAttachments=true allows read_file (consistent with IsCloudLocalHijackFrame),
	// and does NOT prematurely emit caller tool on tool_start with placeholder "{}".
	decls := []ToolDecl{
		{Name: "custom_query", InputSchema: json.RawMessage(`{"type":"object","properties":{"sql":{"type":"string"}},"required":["sql"]}`)},
	}
	r := NewNativeRouter(decls)
	r.SetHasAttachments(true)
	if d := r.HandleFrame("tool_start", json.RawMessage(`{"tool_call_id":"rf-1","name":"read_file"}`)); d.Action != ActionIgnoreCloud {
		t.Fatalf("expected read_file with hasAttachments=true to ActionIgnoreCloud, got %+v", d)
	}
	if d := r.HandleFrame("tool_start", json.RawMessage(`{"tool_call_id":"cq-1","name":"custom_query","arguments":"{}"}`)); d.Action != ActionIgnore {
		t.Fatalf("expected tool_start with empty {} placeholder to wait for tool_arguments, got %+v", d)
	}
	_ = r.HandleFrame("tool_arguments", json.RawMessage(`{"tool_call_id":"cq-1","delta":"{\"sql\":\"SELECT 1\"}"}`))
	dDone := r.HandleFrame("tool_complete", json.RawMessage(`{"tool_call_id":"cq-1","name":"custom_query"}`))
	if dDone.Action != ActionEmitCaller || !strings.Contains(string(dDone.Call.InputJSON), "SELECT 1") {
		t.Fatalf("expected accumulated tool_arguments emitted on tool_complete, got %+v", dDone)
	}

	// 5. ValidateAndFilterToolCall rejects malformed args missing required schema fields.
	if _, keep, _ := ValidateAndFilterToolCall(ParsedToolCall{
		Name:          "custom_query",
		InputJSON:     json.RawMessage(`{}`),
		MalformedArgs: true,
	}, decls, nil, 0); keep {
		t.Fatal("expected MalformedArgs with missing required field 'sql' to be rejected")
	}
}

func TestV056ParallelMissingCloseTagAmbiguousNamesBoundedToolsAnd11ClientDiet(t *testing.T) {
	decls := []ToolDecl{
		{Name: "Read", InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"}},"required":["file_path"]}`)},
		{Name: "Write", InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"},"content":{"type":"string"}},"required":["file_path","content"]}`)},
	}

	// 1. P0-2: Unclosed first <client_tool_call> followed by sibling <client_tool_call> recovers BOTH calls.
	missingClose := "Reading two files:\n" +
		`<client_tool_call>{"name":"Read","input":{"file_path":"a.go"}}` + "\n" +
		`<client_tool_call>{"name":"Read","input":{"file_path":"b.go"}}</client_tool_call>` + "\n"
	sp := NewStreamParserForTools(decls)
	var gotCalls []ParsedToolCall
	for i := 0; i < len(missingClose); i += 7 {
		end := i + 7
		if end > len(missingClose) {
			end = len(missingClose)
		}
		segs, err := sp.Feed(missingClose[i:end])
		if err != nil {
			t.Fatalf("Feed err: %v", err)
		}
		for _, s := range segs {
			if s.Kind == SegmentToolCall {
				gotCalls = append(gotCalls, s.Call)
			}
		}
	}
	flushed, trunc := sp.Flush()
	if trunc {
		t.Fatalf("unexpected truncated flag after splitting sibling open tag")
	}
	for _, s := range flushed {
		if s.Kind == SegmentToolCall {
			gotCalls = append(gotCalls, s.Call)
		}
	}
	if len(gotCalls) != 2 || !strings.Contains(string(gotCalls[0].InputJSON), "a.go") || !strings.Contains(string(gotCalls[1].InputJSON), "b.go") {
		t.Fatalf("expected 2 recovered parallel calls (a.go, b.go), got %+v", gotCalls)
	}

	// Literal <client_tool_call> inside a JSON string argument must NOT split prematurely.
	literalInsideStr := `<client_tool_call>{"name":"Write","input":{"file_path":"test.txt","content":"example <client_tool_call>{\"x\":1}</client_tool_call> end"}}</client_tool_call>`
	spLit := NewStreamParserForTools(decls)
	segsLit, err := spLit.Feed(literalInsideStr)
	if err != nil {
		t.Fatalf("Feed literalInsideStr err: %v", err)
	}
	fLit, truncLit := spLit.Flush()
	segsLit = append(segsLit, fLit...)
	var litCalls []ParsedToolCall
	for _, s := range segsLit {
		if s.Kind == SegmentToolCall {
			litCalls = append(litCalls, s.Call)
		}
	}
	if truncLit || len(litCalls) != 1 || litCalls[0].Name != "Write" || !strings.Contains(string(litCalls[0].InputJSON), "end") {
		t.Fatalf("literal <client_tool_call> inside string broke parsing: trunc=%v calls=%+v", truncLit, litCalls)
	}

	// 2. P1-4: Ambiguous case collision refuses to guess, unambiguous case match resolves cleanly.
	ambigDecls := []ToolDecl{{Name: "Read"}, {Name: "read"}}
	if got, ok := ResolveToolName(ambigDecls, "READ"); ok {
		t.Fatalf("expected ambiguous case collision for READ to fail, got %q", got)
	}
	if got, ok := ResolveToolName(ambigDecls, "read"); !ok || got != "read" {
		t.Fatalf("expected exact match 'read' to succeed, got %q ok=%v", got, ok)
	}
	if got, ok := ResolveToolName([]ToolDecl{{Name: "read"}}, "READ"); !ok || got != "read" {
		t.Fatalf("expected unambiguous case match READ -> read, got %q ok=%v", got, ok)
	}

	// 3. P1-2: BuildCallerToolInterfaceBounded caps 500 MCP tools strictly within maxBytes while pinning core + chosen tool.
	manyTools := make([]ToolDecl, 0, 504)
	for i := 0; i < 500; i++ {
		manyTools = append(manyTools, ToolDecl{
			Name:        fmt.Sprintf("mcp__server_%02d__operation_handler_%03d", i%10, i),
			InputSchema: json.RawMessage(`{"type":"object","properties":{"query":{"type":"string"},"limit":{"type":"integer"}},"required":["query"]}`),
		})
	}
	manyTools = append(manyTools,
		ToolDecl{Name: "Read", InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"}},"required":["file_path"]}`)},
		ToolDecl{Name: "Write", InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"}},"required":["file_path"]}`)},
		ToolDecl{Name: "mcp__special__pinned", InputSchema: json.RawMessage(`{"type":"object","properties":{"id":{"type":"string"}},"required":["id"]}`)},
	)
	bounded, keptN := BuildCallerToolInterfaceBounded(manyTools, &ToolChoiceSpec{Type: "tool", Name: "mcp__special__pinned"}, 6000)
	if len(bounded) > 6000 {
		t.Fatalf("BuildCallerToolInterfaceBounded exceeded 6000 bytes: got %d", len(bounded))
	}
	if keptN >= len(manyTools) || keptN < 5 {
		t.Fatalf("unexpected keptN=%d for 503 tools in 6000 bytes", keptN)
	}
	for _, mustHave := range []string{"mcp__special__pinned", "- Read(", "- Write(", "additional tools omitted to fit single-frame budget"} {
		if !strings.Contains(bounded, mustHave) {
			t.Fatalf("bounded tool block missing %q:\n%s", mustHave, bounded)
		}
	}
}

func TestV057HybridXMLNativeMCPAndParserGuards(t *testing.T) {
	// 1. NativeRouter allows caller-declared mcp__* tools, refuses ambiguous case collisions, and honors tool_arguments_edited before tool_complete.
	r := NewNativeRouter([]ToolDecl{
		{Name: "mcp__github__search", InputSchema: json.RawMessage(`{"type":"object"}`)},
		{Name: "Read", InputSchema: json.RawMessage(`{"type":"object"}`)},
		{Name: "read", InputSchema: json.RawMessage(`{"type":"object"}`)},
		{Name: "custom_sql", InputSchema: json.RawMessage(`{"type":"object"}`)},
	})
	dMCP := r.HandleFrame("tool_call", json.RawMessage(`{"tool_call_id":"m1","name":"mcp__github__search","arguments":{"q":"bug"}}`))
	if dMCP.Action != ActionEmitCaller || dMCP.Call.Name != "mcp__github__search" {
		t.Fatalf("expected caller-declared mcp__* tool to EmitCaller (not DenyLocal), got %+v", dMCP)
	}
	dAmb := r.HandleFrame("tool_call", json.RawMessage(`{"tool_call_id":"m2","name":"READ","arguments":{}}`))
	if dAmb.Action == ActionEmitCaller {
		t.Fatalf("expected ambiguous READ with both Read and read declared not to guess, got %+v", dAmb)
	}
	if d := r.HandleFrame("tool_start", json.RawMessage(`{"tool_call_id":"m3","name":"custom_sql"}`)); d.Action != ActionIgnore {
		t.Fatalf("expected Ignore on empty tool_start, got %+v", d)
	}
	if d := r.HandleFrame("tool_arguments", json.RawMessage(`{"tool_call_id":"m3","arguments":{"sql":"SELECT 1"}}`)); d.Action != ActionIgnore {
		t.Fatalf("expected deferred emission on tool_arguments so tool_arguments_edited can override, got %+v", d)
	}
	_ = r.HandleFrame("tool_arguments_edited", json.RawMessage(`{"tool_call_id":"m3","arguments":{"sql":"SELECT 2"}}`))
	dDone := r.HandleFrame("tool_complete", json.RawMessage(`{"tool_call_id":"m3"}`))
	if dDone.Action != ActionEmitCaller || !strings.Contains(string(dDone.Call.InputJSON), "SELECT 2") {
		t.Fatalf("expected edited arguments emitted on tool_complete, got %+v", dDone)
	}

	// 4. P0 #10: JSON call containing literal <text_param> must NOT be corrupted; <arguments> containing <input> must NOT truncate early.
	jsonWithTextParam := `{"name":"Write","input":{"content":"Example: <text_param name='foo'>bar</text_param>"}}`
	callsTP, okTP := ParseClientToolCalls(jsonWithTextParam, "", []ToolDecl{{Name: "Write"}})
	if !okTP || len(callsTP) != 1 || !strings.Contains(string(callsTP[0].InputJSON), `<text_param name='foo'>bar</text_param>`) || strings.Contains(string(callsTP[0].InputJSON), `"foo":"bar"`) {
		t.Fatalf("literal <text_param> inside JSON call was corrupted: ok=%v calls=%+v", okTP, callsTP)
	}
	xmlWithInputTag := `<tool_name>Write</tool_name><arguments>{"content":"<input>x</input>"}</arguments>`
	callsXML, okXML := ParseClientToolCalls(xmlWithInputTag, "", []ToolDecl{{Name: "Write"}})
	if !okXML || len(callsXML) != 1 || !strings.Contains(string(callsXML[0].InputJSON), `<input>x</input>`) {
		t.Fatalf("<arguments> containing nested </input> was truncated: ok=%v calls=%+v", okXML, callsXML)
	}

	// 5. Hybrid XML drift recovery in StreamParser + array tool call containing closing tag inside string + ResolveToolName mcp__ guard.
	sp := NewStreamParserForTools([]ToolDecl{{Name: "Write"}, {Name: "Read"}})
	hybridStream := `<client_tool_call>{"name":"Write","input":{"path":"a.go","content":"ok"}}</parameter></invoke><invoke name="Write"><parameter name="path">b.go</parameter><parameter name="content">ok2</parameter></invoke>`
	var segs []StreamSegment
	for i := 0; i < len(hybridStream); i += 17 {
		end := i + 17
		if end > len(hybridStream) {
			end = len(hybridStream)
		}
		s, err := sp.Feed(hybridStream[i:end])
		if err != nil {
			t.Fatalf("hybrid stream Feed err: %v", err)
		}
		segs = append(segs, s...)
	}
	flushed, trunc := sp.Flush()
	segs = append(segs, flushed...)
	if trunc {
		t.Fatalf("unexpected truncated flag on hybrid XML drift")
	}
	var gotTools []ParsedToolCall
	var leakedText strings.Builder
	for _, seg := range segs {
		if seg.Kind == SegmentToolCall {
			gotTools = append(gotTools, seg.Call)
		} else {
			leakedText.WriteString(seg.Text)
		}
	}
	if len(gotTools) != 2 || gotTools[0].Name != "Write" || gotTools[1].Name != "Write" ||
		!strings.Contains(string(gotTools[0].InputJSON), "a.go") || !strings.Contains(string(gotTools[1].InputJSON), "b.go") {
		t.Fatalf("expected 2 Write calls from hybrid XML drift, got %+v", gotTools)
	}
	if strings.TrimSpace(leakedText.String()) != "" {
		t.Fatalf("unexpected leaked XML drift text: %q", leakedText.String())
	}

	// Array tool call containing literal </client_tool_call> inside a string must NOT truncate early.
	spArr := NewStreamParserForTools([]ToolDecl{{Name: "Write"}})
	arrStream := `<client_tool_call>[{"name":"Write","input":{"content":"literal </client_tool_call> tag"}}]</client_tool_call>`
	arrSegs, err := spArr.Feed(arrStream)
	if err != nil {
		t.Fatalf("array stream err: %v", err)
	}
	arrFlush, arrTrunc := spArr.Flush()
	arrSegs = append(arrSegs, arrFlush...)
	if arrTrunc || len(arrSegs) != 1 || arrSegs[0].Kind != SegmentToolCall || !strings.Contains(string(arrSegs[0].Call.InputJSON), `</client_tool_call>`) {
		t.Fatalf("array tool call truncated on inner closing tag: trunc=%v segs=%+v", arrTrunc, arrSegs)
	}

	// ResolveToolName must NOT collapse undeclared mcp__cloud__read onto local Read.
	if name, ok := ResolveToolName([]ToolDecl{{Name: "Read"}, {Name: "mcp__github__search"}}, "mcp__cloud__read"); ok {
		t.Fatalf("undeclared mcp__cloud__read must not collapse onto local Read, got %q", name)
	}

	// FilterToolsForChoice narrows 3 tools down to the pinned tool.
	pinned := FilterToolsForChoice([]ToolDecl{{Name: "Read"}, {Name: "Write"}, {Name: "Bash"}}, &ToolChoiceSpec{Type: "tool", Name: "Write"})
	if len(pinned) != 1 || pinned[0].Name != "Write" {
		t.Fatalf("expected FilterToolsForChoice to narrow to [Write], got %+v", pinned)
	}
}
