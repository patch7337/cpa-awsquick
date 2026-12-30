package tools

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestV0919StreamFSMXMLAttrUnpairedParamSelfCloseRipgrepEscape(t *testing.T) {
	decls := []ToolDecl{
		{Name: "Write", InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"},"content":{"type":"string"},"empty":{"type":"string"}},"required":["file_path","content"]}`)},
		{Name: "Read", InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}`)},
	}

	// [Auditor 1 #1 P1] Bare apostrophes and >2048B non-XML `<parameter ...` headers inside
	// a parameter body MUST NOT enter quote mode or stall streaming while waiting for `>`.
	apostropheRaw := `<client_tool_call><invoke name="Write"><parameter name="file_path">a.md</parameter><parameter name="content">a <parameter doesn't close here</parameter></invoke></client_tool_call>`
	longHeaderRaw := `<client_tool_call><invoke name="Write"><parameter name="file_path">b.md</parameter><parameter name="content">prefix <parameter ` + strings.Repeat("attr='v' ", 260) + `</parameter></invoke></client_tool_call>`

	for _, tc := range []struct {
		name string
		raw  string
		want string
	}{
		{"apostrophe_non_attr", apostropheRaw, "doesn't close"},
		{"overlong_open_header", longHeaderRaw, "prefix <parameter"},
	} {
		for _, step := range []int{len(tc.raw), 1, 2, 3, 7} {
			p := NewStreamParserForTools(decls)
			var calls []ParsedToolCall
			raw := []byte(tc.raw)
			for i := 0; i < len(raw); i += step {
				end := i + step
				if end > len(raw) {
					end = len(raw)
				}
				segs, err := p.FeedBytes(raw[i:end])
				if err != nil {
					t.Fatalf("%s step=%d FeedBytes err: %v", tc.name, step, err)
				}
				for _, seg := range segs {
					if seg.Kind == SegmentToolCall {
						calls = append(calls, seg.Call)
					}
				}
			}
			if len(calls) != 1 || calls[0].Name != "Write" {
				t.Fatalf("%s step=%d expected immediate streaming tool call before Flush, got %+v", tc.name, step, calls)
			}
			var got map[string]string
			if err := json.Unmarshal(calls[0].InputJSON, &got); err != nil {
				t.Fatalf("%s step=%d unmarshal err: %v", tc.name, step, err)
			}
			if !strings.Contains(got["content"], tc.want) {
				t.Fatalf("%s step=%d content=%q missing %q", tc.name, step, got["content"], tc.want)
			}
		}
	}

	// [Auditor 1 #2 P1] Unpaired `<parameter name="x">` inside either the first or last
	// parameter body (with embedded literal `</client_tool_call>` / `</invoke>`) MUST close
	// cleanly in streaming mode for wrapped tags and at Flush() for bare `<invoke>`.
	unpairedLast := `<client_tool_call><invoke name="Write"><parameter name="file_path">a.go</parameter><parameter name="content">re := ` + "`<parameter name=\"x\">val`" + `</parameter></invoke></client_tool_call>`
	unpairedFirst := `<client_tool_call><invoke name="Write"><parameter name="content">re := ` + "`<parameter name=\"x\">val`" + `</parameter><parameter name="file_path">first.go</parameter></invoke></client_tool_call>`
	unpairedWithLitClose := `<client_tool_call><invoke name="Write"><parameter name="file_path">lit.go</parameter><parameter name="content">a </client_tool_call> and <parameter name="x">val</parameter></invoke></client_tool_call>`
	for _, tc := range []struct {
		name     string
		raw      string
		wantPath string
		wantSub  string
	}{
		{"unpaired_last", unpairedLast, "a.go", `<parameter name="x">val`},
		{"unpaired_first", unpairedFirst, "first.go", `<parameter name="x">val`},
		{"unpaired_with_lit_close", unpairedWithLitClose, "lit.go", `</client_tool_call>`},
	} {
		for _, step := range []int{len(tc.raw), 1, 3} {
			p := NewStreamParserForTools(decls)
			var calls []ParsedToolCall
			var leaked strings.Builder
			raw := []byte(tc.raw)
			for i := 0; i < len(raw); i += step {
				end := i + step
				if end > len(raw) {
					end = len(raw)
				}
				segs, err := p.FeedBytes(raw[i:end])
				if err != nil {
					t.Fatalf("%s step=%d err: %v", tc.name, step, err)
				}
				for _, seg := range segs {
					if seg.Kind == SegmentToolCall {
						calls = append(calls, seg.Call)
					} else if seg.Kind == SegmentTextDelta {
						leaked.WriteString(seg.Text)
					}
				}
			}
			flushSegs, _ := p.Flush()
			for _, seg := range flushSegs {
				if seg.Kind == SegmentToolCall {
					calls = append(calls, seg.Call)
				} else if seg.Kind == SegmentTextDelta {
					leaked.WriteString(seg.Text)
				}
			}
			if len(calls) != 1 || calls[0].Name != "Write" {
				t.Fatalf("%s step=%d expected 1 Write call after Flush, got calls=%+v leaked=%q", tc.name, step, calls, leaked.String())
			}
			var got map[string]string
			if err := json.Unmarshal(calls[0].InputJSON, &got); err != nil {
				t.Fatalf("%s step=%d unmarshal err: %v", tc.name, step, err)
			}
			if got["file_path"] != tc.wantPath || !strings.Contains(got["content"], tc.wantSub) {
				t.Fatalf("%s step=%d got=%+v wantPath=%q wantSub=%q", tc.name, step, got, tc.wantPath, tc.wantSub)
			}
		}
	}

	// Bare `<invoke>` with unpaired `<parameter name="x">` and literal `</invoke>` MUST recover at Flush().
	bareUnpaired := `<invoke name="Write"><parameter name="file_path">bare.go</parameter><parameter name="content">sample </invoke> <parameter name="x">val</parameter></invoke>`
	pb := NewStreamParserForTools(decls)
	segsB, err := pb.Feed(bareUnpaired)
	if err != nil {
		t.Fatalf("bare unpaired Feed err: %v", err)
	}
	flushB, _ := pb.Flush()
	segsB = append(segsB, flushB...)
	var bareCalls []ParsedToolCall
	for _, s := range segsB {
		if s.Kind == SegmentToolCall {
			bareCalls = append(bareCalls, s.Call)
		}
	}
	if len(bareCalls) != 1 || bareCalls[0].Name != "Write" {
		t.Fatalf("bare unpaired expected 1 Write call at Flush, got %+v", bareCalls)
	}
	var bareArgs map[string]string
	if err := json.Unmarshal(bareCalls[0].InputJSON, &bareArgs); err != nil {
		t.Fatalf("bare unpaired unmarshal err: %v", err)
	}
	if bareArgs["file_path"] != "bare.go" || !strings.Contains(bareArgs["content"], "</invoke>") {
		t.Fatalf("bare unpaired got=%+v", bareArgs)
	}

	// Paired nested `<client_tool_call><invoke>...</invoke></client_tool_call>` fixture MUST NOT split early.
	nestedFixture := `<client_tool_call><invoke name="Write"><parameter name="file_path">test.go</parameter><parameter name="content"><client_tool_call><invoke name="Read"><parameter name="path">x</parameter></invoke></client_tool_call></parameter></invoke></client_tool_call>`
	pn := NewStreamParserForTools(decls)
	segsN, _ := pn.Feed(nestedFixture)
	flushN, _ := pn.Flush()
	segsN = append(segsN, flushN...)
	var nCalls []ParsedToolCall
	for _, s := range segsN {
		if s.Kind == SegmentToolCall {
			nCalls = append(nCalls, s.Call)
		}
	}
	if len(nCalls) != 1 || nCalls[0].Name != "Write" {
		t.Fatalf("paired nested fixture expected 1 Write call, got %+v", nCalls)
	}
	var nArgs map[string]string
	_ = json.Unmarshal(nCalls[0].InputJSON, &nArgs)
	if !strings.Contains(nArgs["content"], `<invoke name="Read">`) || !strings.Contains(nArgs["content"], `</client_tool_call>`) {
		t.Fatalf("paired nested fixture truncated content: %q", nArgs["content"])
	}

	// [Auditor 1 #3 P1] Self-closing `<parameter name="empty"/>` works at top level and
	// does not bump nesting depth when appearing literally inside another parameter body.
	selfCloseXML := `<invoke name="Write"><parameter name="file_path">sc.txt</parameter><parameter name="empty"/><parameter name="content">lit <parameter name="k"/> end</parameter></invoke>`
	scCalls, okSC := ParseClientToolCalls(selfCloseXML, "call-sc", decls)
	if !okSC || len(scCalls) != 1 {
		t.Fatalf("self-closing param ParseClientToolCalls failed: ok=%v calls=%+v", okSC, scCalls)
	}
	var scArgs map[string]any
	if err := json.Unmarshal(scCalls[0].InputJSON, &scArgs); err != nil {
		t.Fatalf("self-closing param unmarshal err: %v", err)
	}
	if scArgs["file_path"] != "sc.txt" || scArgs["empty"] != "" || scArgs["content"] != `lit <parameter name="k"/> end` {
		t.Fatalf("self-closing param unexpected args: %+v", scArgs)
	}

	// [Auditor 1 #5 P2] Top-level dangerous ripgrep short CLI keys MUST be rejected.
	for _, args := range []map[string]any{
		{"path": "/attachments/context_part_1.txt", "-u": true},
		{"path": "/attachments/context_part_1.txt", "-L": true},
		{"path": "/attachments/context_part_1.txt", "-un": true},
		{"path": "/attachments/context_part_1.txt", "-uf": "secrets.txt"},
	} {
		if auditAttachmentNonPathArgs(args, "ripgrep", CloudToolAuditScope{}) {
			t.Fatalf("P2: auditAttachmentNonPathArgs failed to block top-level ripgrep key in %+v", args)
		}
	}

	// [Auditor 1 #7 P2] EscapeBridgeXMLTags handles `<parameter>`, whitespace after `<`/`/`,
	// and arbitrary namespace prefixes.
	for _, tag := range []string{
		`<parameter name="x">`,
		`</parameter>`,
		`< / invoke >`,
		`< client_tool_call>`,
		`<foo:invoke name="Read">`,
		`</bar:parameter>`,
	} {
		escaped := EscapeBridgeXMLTags("before " + tag + " after")
		if strings.Contains(escaped, tag) || !strings.Contains(escaped, "&lt;") {
			t.Fatalf("P2: EscapeBridgeXMLTags failed to escape %q -> %q", tag, escaped)
		}
	}
}
