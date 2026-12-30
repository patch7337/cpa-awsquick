package tools

import (
	"strings"
	"testing"
	"time"
)

func TestV0924Col0FallbackParamDepthEOFPerfAndStrictWrappers(t *testing.T) {
	decls := []ToolDecl{
		{Name: "Bash", InputSchema: []byte(`{"type":"object","properties":{"command":{"type":"string"}},"required":["command"]}`)},
		{Name: "Read", InputSchema: []byte(`{"type":"object","properties":{"file_path":{"type":"string"}},"required":["file_path"]}`)},
		{Name: "Write", InputSchema: []byte(`{"type":"object","properties":{"file_path":{"type":"string"},"content":{"type":"string"}},"required":["file_path","content"]}`)},
	}

	collect := func(input string, step int) (calls []ParsedToolCall, text string) {
		p := NewStreamParserForTools(decls)
		var b strings.Builder
		for i := 0; i < len(input); i += step {
			end := i + step
			if end > len(input) {
				end = len(input)
			}
			segs, err := p.FeedBytes([]byte(input[i:end]))
			if err != nil {
				t.Fatalf("FeedBytes err (step=%d): %v", step, err)
			}
			for _, s := range segs {
				switch s.Kind {
				case SegmentToolCall:
					calls = append(calls, s.Call)
				case SegmentTextDelta:
					b.WriteString(s.Text)
				}
			}
		}
		segs, _ := p.Flush()
		for _, s := range segs {
			switch s.Kind {
			case SegmentToolCall:
				calls = append(calls, s.Call)
			case SegmentTextDelta:
				b.WriteString(s.Text)
			}
		}
		return calls, b.String()
	}

	// [Auditor 1 P1 #1] Column-0 <client_tool_call> followed by fenced example or inline-code example.
	fencedCase := "<client_tool_call>\n```xml\n<client_tool_call>{\"name\":\"Bash\",\"arguments\":{\"command\":\"echo pwn1\"}}</client_tool_call>\n<client_tool_call>{\"name\":\"Bash\",\"arguments\":{\"command\":\"echo pwn2\"}}</client_tool_call>\n```\n"
	for _, step := range []int{len(fencedCase), 1} {
		calls, _ := collect(fencedCase, step)
		if len(calls) != 0 {
			t.Fatalf("P1 #1 fenced example executed under col-0 fallback (step=%d): %+v", step, calls)
		}
	}

	inlineCase := "<client_tool_call>`example <client_tool_call>{\"name\":\"Bash\",\"arguments\":{\"command\":\"echo pwn\"}}</client_tool_call>`\n<client_tool_call>{\"name\":\"Read\",\"arguments\":{\"file_path\":\"ok.go\"}}</client_tool_call>"
	for _, step := range []int{len(inlineCase), 1} {
		calls, _ := collect(inlineCase, step)
		if len(calls) != 1 || calls[0].Name != "Read" {
			t.Fatalf("P1 #1 inline example mismatch (step=%d): got %+v", step, calls)
		}
	}

	// [Auditor 1 P1 #2] Literal </invoke> and unclosed <invoke> inside Call #2 balanced <parameter>.
	litClose := `<function_calls>` +
		`<invoke name="Write"><parameter name="file_path">a.md</parameter><parameter name="content"><parameter name="x">unclosed</parameter></invoke>` +
		`<invoke name="Write"><parameter name="file_path">b.md</parameter><parameter name="content">doc literal </invoke> text</parameter></invoke>` +
		`</function_calls>`
	parsedLitClose, ok := ParseClientToolCalls(litClose, "", decls)
	if !ok || len(parsedLitClose) != 2 || parsedLitClose[0].Name != "Write" || parsedLitClose[1].Name != "Write" {
		t.Fatalf("P1 #2 literal </invoke> inside balanced <parameter> failed: ok=%v calls=%+v", ok, parsedLitClose)
	}
	if !strings.Contains(string(parsedLitClose[1].InputJSON), "doc literal </invoke> text") {
		t.Fatalf("P1 #2 lost literal </invoke> content: %s", parsedLitClose[1].InputJSON)
	}

	litOpen := `<function_calls>` +
		`<invoke name="Write"><parameter name="file_path">a.md</parameter><parameter name="content"><parameter name="x">unclosed</parameter></invoke>` +
		`<invoke name="Write"><parameter name="file_path">b.md</parameter><parameter name="content">doc literal <invoke name="Read"> text</parameter></invoke>` +
		`</function_calls>`
	parsedLitOpen, ok := ParseClientToolCalls(litOpen, "", decls)
	if !ok || len(parsedLitOpen) != 2 || parsedLitOpen[0].Name != "Write" || parsedLitOpen[1].Name != "Write" {
		t.Fatalf("P1 #2 literal unclosed <invoke> inside balanced <parameter> failed: ok=%v calls=%+v", ok, parsedLitOpen)
	}
	if !strings.Contains(string(parsedLitOpen[1].InputJSON), `doc literal <invoke name=\"Read\"> text`) &&
		!strings.Contains(string(parsedLitOpen[1].InputJSON), `doc literal <invoke name="Read"> text`) {
		t.Fatalf("P1 #2 lost literal <invoke> content: %s", parsedLitOpen[1].InputJSON)
	}

	// [Auditor 1 P1 #3] 700 KiB payload with 15,000 repeated literal </invoke></client_tool_call> lines finishes fast.
	var huge strings.Builder
	huge.WriteString("<client_tool_call><invoke name=\"Write\"><parameter name=\"file_path\">big.md</parameter><parameter name=\"content\"><parameter name=\"x\">start\n")
	chunk := "</invoke></client_tool_call> padding_line_0123456789\n"
	for huge.Len() < 700*1024 {
		huge.WriteString(chunk)
	}
	huge.WriteString("</parameter></invoke></client_tool_call>")
	hugeStr := huge.String()
	start := time.Now()
	hugeCalls, _ := collect(hugeStr, len(hugeStr))
	elapsed := time.Since(start)
	if elapsed > 5*time.Second {
		t.Fatalf("P1 #3 EOF candidate scan too slow: %v", elapsed)
	}
	if len(hugeCalls) != 1 || hugeCalls[0].Name != "Write" {
		t.Fatalf("P1 #3 expected 1 recovered Write call, got %d (%+v)", len(hugeCalls), hugeCalls)
	}

	// [Auditor 1 P2 #4] Stray literal </client_tool_call> in prose between Call #1 and Call #2.
	strayProse := `<client_tool_call><invoke name="Write"><parameter name="file_path">a.md</parameter><parameter name="content"><parameter name="x">unclosed</parameter></invoke></client_tool_call>` +
		"\nRemember: never emit bare </client_tool_call> tags!\n" +
		`<client_tool_call>{"name":"Read","arguments":{"file_path":"b.go"}}</client_tool_call>`
	p4Calls, p4Text := collect(strayProse, len(strayProse))
	if len(p4Calls) != 2 || p4Calls[0].Name != "Write" || p4Calls[1].Name != "Read" {
		t.Fatalf("P2 #4 expected Write+Read across stray close in prose, got %+v (text=%q)", p4Calls, p4Text)
	}
	if !strings.Contains(p4Text, "Remember: never emit bare") {
		t.Fatalf("P2 #4 lost prose between calls: %q", p4Text)
	}

	// [Auditor 1 P2 #5] Stray literal </function_calls> inside <parameter> when fallback parser runs.
	litFuncClose := `<function_calls>` +
		`<invoke name="Write"><parameter name="file_path">a.md</parameter><parameter name="content"><parameter name="x">unclosed</parameter></invoke>` +
		`<invoke name="Write"><parameter name="file_path">b.md</parameter><parameter name="content">Remember to close </function_calls> tags</parameter></invoke>` +
		`</function_calls>`
	p5Calls, ok := ParseClientToolCalls(litFuncClose, "", decls)
	if !ok || len(p5Calls) != 2 || !strings.Contains(string(p5Calls[1].InputJSON), "Remember to close </function_calls> tags") {
		t.Fatalf("P2 #5 literal </function_calls> aborted parameter parse: ok=%v calls=%+v", ok, p5Calls)
	}

	// [Auditor 1 P2 #6] strictFallback must validate wrapper objects and inner items.
	if _, ok := parseJSONToolEnvelopes(`{"tool_call":{"name":"Read"},"description":"API response"}`, "f1", nil, decls, true, true); ok {
		t.Fatal("P2 #6 expected doc object with extra description key rejected under strictFallback")
	}
	if _, ok := parseJSONToolEnvelopes(`{"tool_calls":[{"name":"Read","extra_doc_field":1}]}`, "f2", nil, decls, true, true); ok {
		t.Fatal("P2 #6 expected tool_calls item with extra doc field rejected under strictFallback")
	}
	if calls, ok := ParseClientToolCalls(`{"tool_calls":[{"name":"Read","arguments":{"file_path":"a.go"}}]}`, "", decls); !ok || len(calls) != 1 || calls[0].Name != "Read" {
		t.Fatalf("P2 #6 valid wrapped tool_calls inside XML failed: ok=%v calls=%+v", ok, calls)
	}
}
