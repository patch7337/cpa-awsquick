package tools

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestV091StreamParserCommonMarkAndReset(t *testing.T) {
	decls := []ToolDecl{{
		Name:        "Write",
		InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"},"content":{"type":"string"}},"required":["file_path","content"]}`),
	}}

	// 1. Blockquote + list continuation fence `> 10. \n>     ```xml` must stay verbatim prose across all chunk splits.
	cases := []struct {
		name  string
		input string
	}{
		{
			name:  "blockquote_list_fence",
			input: "> 10. \n>     ```xml\n>     <client_tool_call><tool_name>Write</tool_name><arguments>{\"file_path\":\"a\",\"content\":\"b\"}</arguments></client_tool_call>\n>     ```\n",
		},
		{
			name:  "blockquote_indented_code",
			input: ">     <client_tool_call><tool_name>Write</tool_name><arguments>{\"file_path\":\"a\",\"content\":\"b\"}</arguments></client_tool_call>\n",
		},
		{
			name:  "long_whitespace_close_fence",
			input: "```go\nfmt.Println(1)\n" + strings.Repeat(" ", 80) + "```\n",
		},
	}

	for _, tc := range cases {
		for _, chunk := range []int{1, 2, 3, 17, len(tc.input)} {
			p := NewStreamParserForTools(decls)
			var text strings.Builder
			toolCount := 0
			for i := 0; i < len(tc.input); i += chunk {
				end := i + chunk
				if end > len(tc.input) {
					end = len(tc.input)
				}
				segs, err := p.Feed(tc.input[i:end])
				if err != nil {
					t.Fatalf("%s chunk=%d feed err: %v", tc.name, chunk, err)
				}
				for _, seg := range segs {
					if seg.Kind == SegmentToolCall {
						toolCount++
					} else if seg.Kind == SegmentTextDelta {
						text.WriteString(seg.Text)
					}
				}
			}
			segs, _ := p.Flush()
			for _, seg := range segs {
				if seg.Kind == SegmentToolCall {
					toolCount++
				} else if seg.Kind == SegmentTextDelta {
					text.WriteString(seg.Text)
				}
			}
			if toolCount != 0 {
				t.Fatalf("%s chunk=%d emitted %d tool calls, want 0 (text=%q)", tc.name, chunk, toolCount, text.String())
			}
			if text.String() != tc.input {
				t.Fatalf("%s chunk=%d mismatch:\ngot:  %q\nwant: %q", tc.name, chunk, text.String(), tc.input)
			}
		}
	}

	// 2. Fenced ```xml tool call containing a 4-space indented ``` inside <text_param> must NOT close early.
	xmlFence := "```xml\n<client_tool_call>\n  <tool_name>Write</tool_name>\n  <arguments>{\"file_path\":\"doc.md\"}</arguments>\n  <text_param name=\"content\">\n    ```\n    code\n    ```\n  </text_param>\n</client_tool_call>\n```\n"
	p := NewStreamParserForTools(decls)
	segs, err := p.Feed(xmlFence)
	if err != nil {
		t.Fatalf("xmlFence feed err: %v", err)
	}
	flushed, _ := p.Flush()
	segs = append(segs, flushed...)
	var calls []ParsedToolCall
	for _, s := range segs {
		if s.Kind == SegmentToolCall {
			calls = append(calls, s.Call)
		}
	}
	if len(calls) != 1 || !strings.Contains(string(calls[0].InputJSON), "code") {
		t.Fatalf("expected 1 Write call preserving inner indented fence, got %+v", calls)
	}

	// 3. Bare JSON tool call after a list item resets activeListIndentCols so a later 4-space indented tag is NOT treated as list continuation.
	afterList := "- item\n{\"name\":\"Write\",\"arguments\":{\"file_path\":\"a.txt\",\"content\":\"ok\"}}\n    <client_tool_call><tool_name>Write</tool_name><arguments>{\"file_path\":\"b.txt\",\"content\":\"no\"}</arguments></client_tool_call>\n"
	p2 := NewStreamParserForTools(decls)
	segs2, err := p2.Feed(afterList)
	if err != nil {
		t.Fatalf("afterList feed err: %v", err)
	}
	f2, _ := p2.Flush()
	segs2 = append(segs2, f2...)
	var calls2 []ParsedToolCall
	for _, s := range segs2 {
		if s.Kind == SegmentToolCall {
			calls2 = append(calls2, s.Call)
		}
	}
	if len(calls2) != 1 || !strings.Contains(string(calls2[0].InputJSON), "a.txt") {
		t.Fatalf("expected only bare JSON call a.txt after list reset, got %+v", calls2)
	}
}

func TestV091DuplicateKeysAndUseNumberPrecision(t *testing.T) {
	// 1. Duplicate JSON keys rejected in normalizeArgsJSONWithTextParams & collision with text_param.
	_, malformed := normalizeArgsJSONWithTextParams(`{"file_path":"/safe","file_path":"/evil"}`, map[string]string{"content": "ok"}, true)
	if !malformed {
		t.Fatal("expected duplicate JSON keys to mark malformed=true")
	}
	_, collided := normalizeArgsJSONWithTextParams(`{"file_path":"/safe","Content":"old"}`, map[string]string{"content": "new"}, true)
	if !collided {
		t.Fatal("expected case-insensitive text_param collision to mark malformed=true")
	}

	// 2. int64 > 2^53 preserved losslessly across normalizeArgsJSONWithTextParams, FormatToolUseAsHistory, and NativeRouter.
	const bigID = "9007199254740993"
	norm, bad := normalizeArgsJSONWithTextParams(`{"id":`+bigID+`}`, map[string]string{"note": "hi"}, true)
	if bad || !strings.Contains(string(norm), bigID) {
		t.Fatalf("expected lossless int64 %s in normalizeArgsJSONWithTextParams, got %s (malformed=%v)", bigID, norm, bad)
	}
	hist := FormatToolUseAsHistory("call_1", "Lookup", json.RawMessage(`{"id":`+bigID+`}`))
	if !strings.Contains(hist, bigID) {
		t.Fatalf("expected lossless int64 %s in FormatToolUseAsHistory, got %s", bigID, hist)
	}

	decls := []ToolDecl{{Name: "Lookup"}}
	nr := NewNativeRouter(decls)
	dec := nr.HandleFrame("tool_call", json.RawMessage(`{"tool_call_id":"c1","name":"Lookup","arguments":{"id":`+bigID+`}}`))
	if dec.Action != ActionEmitCaller || !strings.Contains(string(dec.Call.InputJSON), bigID) {
		t.Fatalf("NativeRouter lost int64 precision: action=%v input=%s", dec.Action, dec.Call.InputJSON)
	}

	// 3. Duplicate key in NativeRouter payload marks call malformed.
	nr2 := NewNativeRouter(decls)
	decDup := nr2.HandleFrame("tool_call", json.RawMessage(`{"tool_call_id":"c2","name":"Lookup","arguments":{"x":1},"arguments":{"x":2}}`))
	if decDup.Action != ActionEmitCaller || !decDup.Call.MalformedArgs {
		t.Fatalf("expected NativeRouter duplicate-key frame to set MalformedArgs=true, got %+v", decDup)
	}

	// 4. Case-insensitive duplicate <parameter> and unclosed inner <parameter> fallback.
	xmlCalls, ok := ParseClientToolCalls(`<invoke name="Write"><parameter name="file_path">a</parameter><parameter name="FILE_PATH">b</parameter></invoke>`, "", decls)
	if ok || len(xmlCalls) > 0 {
		t.Fatalf("expected case-insensitive duplicate <parameter> to be rejected, got ok=%v calls=%+v", ok, xmlCalls)
	}
	innerLit := `<invoke name="Write"><parameter name="content">example <parameter name="x">unclosed</parameter></invoke>`
	invBlocks := extractBalancedNamedTagBlocks(innerLit, "invoke")
	if len(invBlocks) != 1 {
		t.Fatalf("expected 1 invoke block, got %d", len(invBlocks))
	}
	pmBlocks := extractBalancedNamedTagBlocks(invBlocks[0].body, "parameter")
	if len(pmBlocks) != 1 || !strings.Contains(pmBlocks[0].body, "unclosed") {
		t.Fatalf("expected unclosed inner <parameter> fallback to preserve outer parameter, got %+v", pmBlocks)
	}
}

func TestV091CloudAuditorAndTaxonomyHardening(t *testing.T) {
	scope := CloudToolAuditScope{
		HasAttachments:         true,
		AllowedAttachmentNames: map[string]struct{}{"safe.txt": {}},
		WebFetchEnabled:        true,
	}
	aud := NewCloudToolAuditor(scope)

	// 1. params container & flat arg frames targeting /etc/passwd must be blocked.
	if v := aud.AuditEvent("tool_arguments", "t1", "file_read", json.RawMessage(`{"params":{"path":"/etc/passwd"}}`)); v != CloudToolAbortHijack {
		t.Fatalf("expected params /etc/passwd to be blocked, got %v", v)
	}
	if v := aud.AuditEvent("tool_arguments", "t2", "file_read", json.RawMessage(`{"path":"/etc/passwd"}`)); v != CloudToolAbortHijack {
		t.Fatalf("expected flat path /etc/passwd to be blocked, got %v", v)
	}

	// 2. tool_arguments_edited without container must clear prior approval and fail closed.
	if v := aud.AuditEvent("tool_arguments", "t3", "file_read", json.RawMessage(`{"arguments":{"path":"attached_files/safe.txt"}}`)); v != CloudToolAllow {
		t.Fatalf("expected safe attachment read to be allowed, got %v", v)
	}
	if v := aud.AuditEvent("tool_arguments_edited", "t3", "file_read", json.RawMessage(`{"status":"edited"}`)); v != CloudToolAbortHijack {
		t.Fatalf("expected containerless tool_arguments_edited to invalidate approval and fail closed, got %v", v)
	}

	// 3. load_tools with WebFetchEnabled only allows web_fetch.
	loadScope := scope
	loadScope.FrameType = "tool_arguments"
	if v := ClassifyCloudToolForSession("load_tools", json.RawMessage(`{"tool_names":["web_fetch"]}`), loadScope); v != CloudToolAllow {
		t.Fatalf("expected load_tools(web_fetch) allowed when WebFetchEnabled=true, got %v", v)
	}

	// 4. Case-insensitive qw-file:// + percent-encoding must be rejected.
	if !hasUnsafeAttachmentPathSyntax("QW-FILE://attached_files/%2e%2e/secret.txt") {
		t.Fatal("expected percent-encoded uppercase QW-FILE:// path to be rejected")
	}
}
