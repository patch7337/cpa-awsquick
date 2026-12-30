package tools

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestV0922XMLInvokeOuterGuardFallbackSchemaEOFInlineAndAntml(t *testing.T) {
	decls := []ToolDecl{
		{Name: "Write", InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"},"path":{"type":"string"},"content":{"type":"string"},"y":{"type":"string"}},"required":["content"]}`)},
		{Name: "Read", InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}`)},
	}

	// [Auditor 1 P1-1] Balanced outer `<parameter name="content">...</parameter></invoke>` containing literal
	// `<parameter .../>` / `</invoke>` + `<invoke name="Read"...>` MUST NOT split into a phantom Read call.
	balancedCases := []struct {
		name string
		raw  string
	}{
		{
			name: "self_closing_inner_param_and_read",
			raw:  `<invoke name="Write"><parameter name="content">example:<parameter name="empty"/></invoke><invoke name="Read"/></parameter></invoke>`,
		},
		{
			name: "closed_inner_param_and_read",
			raw:  `<invoke name="Write"><parameter name="content">example:<parameter name="x">v</parameter></invoke><invoke name="Read"><parameter name="path">b.go</parameter></invoke></parameter></invoke>`,
		},
	}
	for _, tc := range balancedCases {
		t.Run("P1-1_"+tc.name, func(t *testing.T) {
			calls, ok := ParseClientToolCalls(tc.raw, "c-p11", decls)
			if !ok || len(calls) != 1 || calls[0].Name != "Write" {
				t.Fatalf("expected single Write call, got ok=%v calls=%+v", ok, calls)
			}
			var args map[string]any
			_ = json.Unmarshal(calls[0].InputJSON, &args)
			content, _ := args["content"].(string)
			if !strings.Contains(content, `<invoke name="Read"`) {
				t.Fatalf("expected intact literal inner invoke inside content, got %q", content)
			}
		})
	}

	// Genuine unbalanced parallel call MUST still recover both Write and Read.
	unbalParallel := "<invoke name=\"Write\"><parameter name=\"path\">a.txt</parameter><parameter name=\"content\">unclosed <parameter name=\"x\">example</parameter></invoke>\n<invoke name=\"Read\"><parameter name=\"path\">b.go</parameter></invoke>"
	callsPar, okPar := ParseClientToolCalls(unbalParallel, "c-p11-par", decls)
	if !okPar || len(callsPar) != 2 || callsPar[0].Name != "Write" || callsPar[1].Name != "Read" {
		t.Fatalf("P1-1 expected unbalanced parallel [Write, Read], got ok=%v calls=%+v", okPar, callsPar)
	}

	// [Auditor 1 P1-2] (2A) undeclared inner self-closing param, (2B) duplicate param,
	// (2C) balanced outer `</parameter>` after inner `</invoke>` and declared self-closing `<parameter name="y"/>`.
	t.Run("P1-2_2A_undeclared_inner_self_close", func(t *testing.T) {
		raw := `<invoke name="Write"><parameter name="content">doc <parameter name="x">v</parameter><parameter name="bogus_example"/></invoke>`
		_, calls := ExtractFallbackXMLInvokeCalls(raw, decls)
		if len(calls) != 0 {
			t.Fatalf("expected 0 calls for undeclared inner self-closing param, got %+v", calls)
		}
	})
	t.Run("P1-2_2B_duplicate_param_self_close", func(t *testing.T) {
		raw := `<invoke name="Write"><parameter name="path">a.go</parameter><parameter name="content">doc <parameter name="x">v</parameter><parameter name="path"/></invoke>`
		_, calls := ExtractFallbackXMLInvokeCalls(raw, decls)
		if len(calls) != 0 {
			t.Fatalf("expected 0 calls for duplicate self-closing param, got %+v", calls)
		}
	})
	t.Run("P1-2_2C_balanced_outer_after_inner_invoke_close", func(t *testing.T) {
		raw := `<invoke name="Write"><parameter name="content"><parameter name="x">v</parameter><parameter name="y"/></invoke></parameter></invoke>`
		_, calls := ExtractFallbackXMLInvokeCalls(raw, decls)
		if len(calls) != 1 || calls[0].Name != "Write" {
			t.Fatalf("expected single Write call, got %+v", calls)
		}
		var args map[string]any
		_ = json.Unmarshal(calls[0].InputJSON, &args)
		if _, hasY := args["y"]; hasY {
			t.Fatalf("inner literal <parameter name=\"y\"/> leaked as top-level arg: %+v", args)
		}
		content, _ := args["content"].(string)
		if !strings.Contains(content, `<parameter name="y"/>`) || !strings.Contains(content, `</invoke>`) {
			t.Fatalf("expected inner literal content preserved, got %q", content)
		}
	})

	// [Auditor 1 P1-3] EOF Pass 3 allows prose before a verified sibling `<client_tool_call>`.
	p13 := `<client_tool_call><invoke name="Write"><parameter name="path">a.go</parameter><parameter name="content">first </client_tool_call> and <client_tool_call> literal</parameter></invoke></client_tool_call>` + "\nNext:\n" + `<client_tool_call>{"name":"Read","arguments":{"path":"b.go"}}</client_tool_call>`
	sp13 := NewStreamParserForTools(decls)
	s13, _ := sp13.Feed(p13)
	f13, _ := sp13.Flush()
	s13 = append(s13, f13...)
	var c13 []ParsedToolCall
	var txt13 strings.Builder
	for _, seg := range s13 {
		switch seg.Kind {
		case SegmentToolCall:
			c13 = append(c13, seg.Call)
		case SegmentTextDelta:
			txt13.WriteString(seg.Text)
		}
	}
	if len(c13) != 2 || c13[0].Name != "Write" || c13[1].Name != "Read" {
		t.Fatalf("P1-3 expected [Write, Read], got calls=%+v text=%q", c13, txt13.String())
	}
	if !strings.Contains(txt13.String(), "Next:") {
		t.Fatalf("P1-3 expected prose 'Next:' preserved, got %q", txt13.String())
	}

	// [Auditor 1 P2-1] Closing backtick inside `<invoke ...>` header ends inline code span before tag body.
	p21 := "Use `<invoke name=\"Read\" x=\"a` \"/> prose\n<invoke name=\"Read\"><parameter name=\"path\">real.go</parameter></invoke>"
	sp21 := NewStreamParserForTools(decls)
	var s21 []StreamSegment
	for i := 0; i < len(p21); i += 5 {
		end := i + 5
		if end > len(p21) {
			end = len(p21)
		}
		chunk, _ := sp21.Feed(p21[i:end])
		s21 = append(s21, chunk...)
	}
	f21, _ := sp21.Flush()
	s21 = append(s21, f21...)
	var c21 []ParsedToolCall
	var txt21 strings.Builder
	for _, seg := range s21 {
		switch seg.Kind {
		case SegmentToolCall:
			c21 = append(c21, seg.Call)
		case SegmentTextDelta:
			txt21.WriteString(seg.Text)
		}
	}
	if len(c21) != 1 || c21[0].Name != "Read" || !strings.Contains(string(c21[0].InputJSON), "real.go") {
		t.Fatalf("P2-1 expected single Read(real.go), got calls=%+v text=%q", c21, txt21.String())
	}
	if !strings.Contains(txt21.String(), "`<invoke name=\"Read\" x=\"a`") {
		t.Fatalf("P2-1 expected inline code preserved verbatim, got %q", txt21.String())
	}

	// [Auditor 1 P2-2] Bare `<antml:invoke>` in prose MUST NOT swallow tail text, while named call still executes.
	p22Prose := "See <antml:invoke> docs.\nMore text after."
	sp22 := NewStreamParserForTools(decls)
	s22, _ := sp22.Feed(p22Prose)
	f22, _ := sp22.Flush()
	s22 = append(s22, f22...)
	var txt22 strings.Builder
	for _, seg := range s22 {
		if seg.Kind == SegmentToolCall {
			t.Fatalf("P2-2 unexpected tool call from bare <antml:invoke>: %+v", seg.Call)
		}
		if seg.Kind == SegmentTextDelta {
			txt22.WriteString(seg.Text)
		}
	}
	if txt22.String() != p22Prose {
		t.Fatalf("P2-2 bare <antml:invoke> altered prose: got %q want %q", txt22.String(), p22Prose)
	}
	sp22Call := NewStreamParserForTools(decls)
	s22Call, _ := sp22Call.Feed(`<antml:invoke name="Read"><parameter name="path">a.go</parameter></antml:invoke>`)
	f22Call, _ := sp22Call.Flush()
	s22Call = append(s22Call, f22Call...)
	var got22Call []ParsedToolCall
	for _, seg := range s22Call {
		if seg.Kind == SegmentToolCall {
			got22Call = append(got22Call, seg.Call)
		}
	}
	if len(got22Call) != 1 || got22Call[0].Name != "Read" {
		t.Fatalf("P2-2 named <antml:invoke> failed: %+v", got22Call)
	}
}
