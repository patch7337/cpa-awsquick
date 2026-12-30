package tools

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestV0928PrecomputedSpansInvokeStreamAndClientText(t *testing.T) {
	decls := []ToolDecl{
		{Name: "Write", InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"},"content":{"type":"string"},"note":{"type":"string"}}}`)},
		{Name: "Bash", InputSchema: json.RawMessage(`{"type":"object","properties":{"command":{"type":"string"}}}`)},
	}

	// [Auditor 1 P1-1] Broken/unescaped inner double quotes in JSON must NOT expose single-quoted <text_param>.
	p11 := `{"name":"Write","input":{"file_path":"a.md","note":"say "hi","docs":"<text_param name='content'>INJECTED</text_param>"}}`
	calls11, ok11 := ParseClientToolCalls(p11, "c-11", decls)
	if !ok11 || len(calls11) != 1 {
		t.Fatalf("P1-1 expected single Write call, got ok=%v calls=%+v", ok11, calls11)
	}
	var a11 map[string]any
	_ = json.Unmarshal(calls11[0].InputJSON, &a11)
	if _, injected := a11["content"]; injected {
		t.Fatalf("P1-1 single-quoted <text_param> inside JSON injected parameter: %+v", a11)
	}

	// Unclosed outer `{` followed by a valid JSON object containing single-quoted <text_param>.
	p11b := "{\n{\"name\":\"Write\",\"input\":{\"file_path\":\"a.md\",\"content\":\"docs: <text_param name='content'>INJECTED</text_param>\"}}"
	_, tp11b, _ := extractOuterTextParamBlocksChecked(p11b)
	if len(tp11b) != 0 {
		t.Fatalf("P1-1B valid JSON after unclosed '{' was not protected: %+v", tp11b)
	}

	// [Auditor 1 P1-2] Outer <text_param> after </invoke> must remain protected in findClosingToolTag.
	p12 := "<client_tool_call>\n<function_calls>\n<invoke name=\"Write\">\n<parameter name=\"file_path\">doc.md</parameter>\n</invoke>\n<text_param name=\"content\">\nliteral </client_tool_call> inside content\n</text_param>\n</function_calls>\n</client_tool_call>"
	for _, step := range []int{len(p12), 1} {
		sp := NewStreamParser()
		var got []ParsedToolCall
		var leaked strings.Builder
		for i := 0; i < len(p12); i += step {
			end := i + step
			if end > len(p12) {
				end = len(p12)
			}
			segs, _ := sp.FeedBytes([]byte(p12[i:end]))
			for _, sg := range segs {
				if sg.Kind == SegmentToolCall {
					got = append(got, sg.Call)
				} else if sg.Kind == SegmentTextDelta {
					leaked.WriteString(sg.Text)
				}
			}
		}
		fl, _ := sp.Flush()
		for _, sg := range fl {
			if sg.Kind == SegmentToolCall {
				got = append(got, sg.Call)
			} else if sg.Kind == SegmentTextDelta {
				leaked.WriteString(sg.Text)
			}
		}
		if len(got) != 1 || got[0].Name != "Write" || leaked.Len() != 0 {
			t.Fatalf("P1-2 step=%d lost outer <text_param> protection after </invoke>: calls=%+v leaked=%q", step, got, leaked.String())
		}
	}

	// [Auditor 1 P2-1 & P2-2] Strict O(N) on repeated <arguments> without valid boundary and mismatched `{...]`
	for name, big := range map[string]string{
		"args_no_boundary": strings.Repeat("<arguments>a</arguments>x", 20000),
		"json_mismatch":    strings.Repeat("{", 50000) + "]x",
	} {
		start := time.Now()
		_, _, _ = extractOuterTextParamBlocksChecked(big)
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("P2-1/P2-2 %s exceeded linear budget: %v", name, elapsed)
		}
	}

	// [Auditor 1 P2-3] Unpaired literal <parameter> inside <invoke> still lets trailing outer <text_param> be extracted.
	p23 := "<invoke name=\"Write\"><parameter name=\"file_path\">doc.md</parameter><parameter name=\"note\">literal <parameter name=\"x\"> tag</parameter></invoke>\n<text_param name=\"content\">hello</text_param>"
	_, tp23, _ := extractOuterTextParamBlocksChecked(p23)
	if tp23["content"] != "hello" {
		t.Fatalf("P2-3 scanProtectedInvokeEnd swallowed trailing outer <text_param>: %+v", tp23)
	}

	// [Auditor 1 P2-4] CommonMark §4.5 fence rules: inline ```inline``` does NOT open a fence or poison later fences.
	p24a := "```inline```\n<text_param name=\"content\">REAL_CONTENT</text_param>\n```json\n{\"a\":1}\n```\n"
	_, tp24a, _ := extractOuterTextParamBlocksChecked(p24a)
	if tp24a["content"] != "REAL_CONTENT" {
		t.Fatalf("P2-4A inline triple-backtick falsely swallowed outer <text_param>: %+v", tp24a)
	}
	p24b := "````inline````\n```json\n<text_param name=\"content\">LITERAL_IN_FENCE</text_param>\n```\n"
	_, tp24b, _ := extractOuterTextParamBlocksChecked(p24b)
	if len(tp24b) != 0 {
		t.Fatalf("P2-4B bogus 4-backtick inline line poisoned real fence protection: %+v", tp24b)
	}

	// [Auditor 1 P2-5] `name="</text_param>"` must NOT close <text_param> protection early.
	p25 := `<client_tool_call><tool_name>Write</tool_name><arguments>{"file_path":"a.md"}</arguments><text_param name="</text_param>">body </client_tool_call> tail</text_param></client_tool_call>`
	sp25 := NewStreamParser()
	var c25 []ParsedToolCall
	segs25, _ := sp25.FeedBytes([]byte(p25))
	fl25, _ := sp25.Flush()
	for _, sg := range append(segs25, fl25...) {
		if sg.Kind == SegmentToolCall {
			c25 = append(c25, sg.Call)
		}
	}
	if len(c25) != 1 || c25[0].Name != "Write" {
		t.Fatalf("P2-5 name=\"</text_param>\" terminated <text_param> protection early: calls=%+v", c25)
	}

	// [Auditor 1 P2-6] Bare \r, `</client_tool_callfoo>`, and empty CLIENT_TOOL_TEXT body.
	p26cr := "<client_tool_call><tool_name>Write</tool_name><arguments>{\"file_path\":\"a.md\"}</arguments>\nCLIENT_TOOL_TEXT content\nEND_CLIENT_TOOL_TEXT\r</client_tool_call> mid\nEND_CLIENT_TOOL_TEXT\n</client_tool_call>"
	sp26cr := NewStreamParser()
	var c26cr []ParsedToolCall
	segs26cr, _ := sp26cr.FeedBytes([]byte(p26cr))
	fl26cr, _ := sp26cr.Flush()
	for _, sg := range append(segs26cr, fl26cr...) {
		if sg.Kind == SegmentToolCall {
			c26cr = append(c26cr, sg.Call)
		}
	}
	if len(c26cr) != 1 || !strings.Contains(string(c26cr[0].InputJSON), "mid") {
		t.Fatalf("P2-6 bare CR broke CLIENT_TOOL_TEXT end boundary: %+v", c26cr)
	}

	p26pfx := "<client_tool_call><tool_name>Write</tool_name><arguments>{\"file_path\":\"a.md\"}</arguments>\nCLIENT_TOOL_TEXT content\nEND_CLIENT_TOOL_TEXT</client_tool_callfoo> </client_tool_call> mid\nEND_CLIENT_TOOL_TEXT\n</client_tool_call>"
	sp26pfx := NewStreamParser()
	var c26pfx []ParsedToolCall
	segs26pfx, _ := sp26pfx.FeedBytes([]byte(p26pfx))
	fl26pfx, _ := sp26pfx.Flush()
	for _, sg := range append(segs26pfx, fl26pfx...) {
		if sg.Kind == SegmentToolCall {
			c26pfx = append(c26pfx, sg.Call)
		}
	}
	if len(c26pfx) != 1 || !strings.Contains(string(c26pfx[0].InputJSON), "mid") {
		t.Fatalf("P2-6 closePrefix missing '>' boundary check: %+v", c26pfx)
	}

	p26empty := "CLIENT_TOOL_TEXT a\nEND_CLIENT_TOOL_TEXT\nCLIENT_TOOL_TEXT b\nhello\nEND_CLIENT_TOOL_TEXT\n"
	_, tp26empty, _ := extractOuterTextParamBlocksChecked(p26empty)
	if v, ok := tp26empty["a"]; !ok || v != "" || tp26empty["b"] != "hello" {
		t.Fatalf("P2-6 empty CLIENT_TOOL_TEXT swallowed sibling block: %+v", tp26empty)
	}
}
