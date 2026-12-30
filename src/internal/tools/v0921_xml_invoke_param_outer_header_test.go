package tools

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestV0921XMLInvokeParamDepthOuterHeadersAndEOF(t *testing.T) {
	decls := []ToolDecl{
		{Name: "Write", InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"},"content":{"type":"string"},"empty":{"type":"string"}},"required":["file_path","content"]}`)},
		{Name: "Read", InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}`)},
	}

	// [Auditor 1 P1-1] Unpaired inner `<parameter>` followed by trailing self-closing `<parameter name="empty"/>`
	// works across ParseClientToolCalls, StreamParser, and ExtractFallbackXMLInvokeCalls.
	p11 := `<invoke name="Write"><parameter name="file_path">a.go</parameter><parameter name="content">prefix <parameter name="x">v</parameter><parameter name="empty"/></invoke>`
	calls11, ok11 := ParseClientToolCalls(p11, "c11", decls)
	if !ok11 || len(calls11) != 1 || calls11[0].Name != "Write" {
		t.Fatalf("P1-1 ParseClientToolCalls failed: ok=%v calls=%+v", ok11, calls11)
	}
	var args11 map[string]any
	_ = json.Unmarshal(calls11[0].InputJSON, &args11)
	if args11["file_path"] != "a.go" || args11["empty"] != "" {
		t.Fatalf("P1-1 unexpected args: %+v", args11)
	}
	_, fbCalls11 := ExtractFallbackXMLInvokeCalls(p11, decls)
	if len(fbCalls11) != 1 || fbCalls11[0].Name != "Write" {
		t.Fatalf("P1-1 ExtractFallbackXMLInvokeCalls failed: %+v", fbCalls11)
	}

	// [Auditor 1 P1-2] Parallel calls where first parameter contains an unpaired `<invoke name="Read">`
	// MUST parse cleanly into 2 separate calls instead of merging and dropping both.
	p12 := "<client_tool_call>\n<invoke name=\"Write\"><parameter name=\"file_path\">a.go</parameter><parameter name=\"content\">doc := `<invoke name=\"Read\">`</parameter></invoke>\n<invoke name=\"Read\"><parameter name=\"path\">b.go</parameter></invoke>\n</client_tool_call>"
	sp12 := NewStreamParserForTools(decls)
	s12, _ := sp12.Feed(p12)
	f12, _ := sp12.Flush()
	s12 = append(s12, f12...)
	var c12 []ParsedToolCall
	for _, seg := range s12 {
		if seg.Kind == SegmentToolCall {
			c12 = append(c12, seg.Call)
		}
	}
	if len(c12) != 2 || c12[0].Name != "Write" || c12[1].Name != "Read" {
		t.Fatalf("P1-2 expected [Write, Read], got %+v", c12)
	}

	// [Auditor 1 P1-3] Outer header scanning handles quoted `>`, spaced `name =`, `name` after `>`,
	// rejects non-`name` `filename=`, and supports headers > 256B.
	longDesc := strings.Repeat("d", 280)
	headerCases := []struct {
		name      string
		raw       string
		wantCalls int
		wantText  string
	}{
		{"self_close_gt_in_attr", `<invoke name="Read" note="a>b"/>` + "\nAll done.", 1, "All done."},
		{"filename_not_name", `See <invoke filename="doc.xml"> for details.`, 0, `See <invoke filename="doc.xml"> for details.`},
		{"spaced_name_eq", `<invoke name = "Read"><parameter name="path">a.go</parameter></invoke>`, 1, ""},
		{"name_after_gt_attr", `<invoke note="a>b" name="Read"/>`, 1, ""},
		{"header_over_256b", `<invoke name="Read" description="` + longDesc + `"><parameter name="path">a.go</parameter></invoke>`, 1, ""},
	}
	for _, tc := range headerCases {
		t.Run(tc.name, func(t *testing.T) {
			p := NewStreamParserForTools(decls)
			segs, _ := p.Feed(tc.raw)
			f, _ := p.Flush()
			segs = append(segs, f...)
			var calls []ParsedToolCall
			var txt strings.Builder
			for _, seg := range segs {
				if seg.Kind == SegmentToolCall {
					calls = append(calls, seg.Call)
				} else if seg.Kind == SegmentTextDelta {
					txt.WriteString(seg.Text)
				}
			}
			if len(calls) != tc.wantCalls {
				t.Fatalf("P1-3 %s: got %d calls (%+v), want %d (text=%q)", tc.name, len(calls), calls, tc.wantCalls, txt.String())
			}
			if tc.wantText != "" && !strings.Contains(txt.String(), tc.wantText) {
				t.Fatalf("P1-3 %s: text %q missing %q", tc.name, txt.String(), tc.wantText)
			}
		})
	}

	// [Auditor 1 P2-1] Duplicate empty `name=""` + `name="Read"` MUST be rejected.
	if _, _, _, st := scanNamedXMLOpenTagAt([]byte(`<invoke name="" name="Read"/>`), 0, "invoke"); st != 0 {
		t.Fatalf("P2-1 expected duplicate name rejected (st=0), got st=%d", st)
	}
	if calls, ok := ParseClientToolCalls(`<invoke name="Write"><parameter name="" name="file_path">a.txt</parameter><parameter name="content">ok</parameter></invoke>`, "dup", decls); ok && len(calls) > 0 {
		t.Fatalf("P2-1 expected duplicate empty param name rejected, got %+v", calls)
	}

	// [Auditor 1 P2-2] Empty namespace close tag `</:parameter>` MUST be rejected.
	if _, st := matchNamedXMLCloseTagAt([]byte(`</:parameter>`), 0, "parameter"); st != 0 {
		t.Fatalf("P2-2 expected empty namespace close tag rejected, got st=%d", st)
	}
	p22 := `<client_tool_call><invoke name="Write"><parameter name="file_path">a.go</parameter><parameter name="content">x := "</:parameter></invoke></client_tool_call>"</parameter></invoke></client_tool_call>`
	sp22 := NewStreamParserForTools(decls)
	s22, _ := sp22.Feed(p22)
	f22, _ := sp22.Flush()
	s22 = append(s22, f22...)
	var c22 []ParsedToolCall
	var txt22 strings.Builder
	for _, seg := range s22 {
		if seg.Kind == SegmentToolCall {
			c22 = append(c22, seg.Call)
		} else if seg.Kind == SegmentTextDelta {
			txt22.WriteString(seg.Text)
		}
	}
	if len(c22) != 1 || strings.Contains(txt22.String(), "</client_tool_call>") {
		t.Fatalf("P2-2 empty namespace close caused early split/leak: calls=%+v text=%q", c22, txt22.String())
	}

	// [Auditor 1 P2-3] Content containing 2+ literal `<client_tool_call>` pairs + unpaired `<parameter>`
	// followed by a real sibling `<client_tool_call>` MUST preserve BOTH calls at Flush().
	p23 := "<client_tool_call><invoke name=\"Write\"><parameter name=\"file_path\">a.go</parameter><parameter name=\"content\">doc := `<parameter name=\"x\"><client_tool_call>1</client_tool_call><client_tool_call>2</client_tool_call>`</parameter></invoke></client_tool_call>\n<client_tool_call><invoke name=\"Read\"><parameter name=\"path\">b.go</parameter></invoke></client_tool_call>"
	sp23 := NewStreamParserForTools(decls)
	s23, _ := sp23.Feed(p23)
	f23, _ := sp23.Flush()
	s23 = append(s23, f23...)
	var c23 []ParsedToolCall
	for _, seg := range s23 {
		if seg.Kind == SegmentToolCall {
			c23 = append(c23, seg.Call)
		}
	}
	if len(c23) != 2 || c23[0].Name != "Write" || c23[1].Name != "Read" {
		t.Fatalf("P2-3 expected [Write, Read], got %+v", c23)
	}
}
