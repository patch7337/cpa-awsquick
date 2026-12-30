package tools

import (
	"encoding/json"
	"strings"
	"testing"
)

func feedAndFlushSteps(t *testing.T, decls []ToolDecl, input string, step int) (string, []ParsedToolCall) {
	t.Helper()
	sp := NewStreamParserForTools(decls)
	var txt strings.Builder
	var calls []ParsedToolCall
	for i := 0; i < len(input); i += step {
		end := i + step
		if end > len(input) {
			end = len(input)
		}
		segs, err := sp.Feed(input[i:end])
		if err != nil {
			t.Fatalf("Feed(step=%d) err: %v", step, err)
		}
		for _, s := range segs {
			if s.Kind == SegmentTextDelta {
				txt.WriteString(s.Text)
			} else if s.Kind == SegmentToolCall {
				calls = append(calls, s.Call)
			}
		}
	}
	flushed, _ := sp.Flush()
	for _, s := range flushed {
		if s.Kind == SegmentTextDelta {
			txt.WriteString(s.Text)
		} else if s.Kind == SegmentToolCall {
			calls = append(calls, s.Call)
		}
	}
	return txt.String(), calls
}

func TestV079InlineBacktickWithToolJSONBackticksAndFlush(t *testing.T) {
	decls := []ToolDecl{
		{Name: "Bash", InputSchema: json.RawMessage(`{"type":"object","properties":{"command":{"type":"string"}}}`)},
		{Name: "Write", InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"},"content":{"type":"string"}}}`)},
	}

	// 1. Stray unclosed backtick + real tool call whose JSON argument contains backticks.
	for _, sample := range []string{
		"Check `config.yaml:<client_tool_call>{\"name\":\"Bash\",\"input\":{\"command\":\"echo `hi`\"}}</client_tool_call>\n",
		"Check `config.yaml:<client_tool_call>{\"name\":\"Bash\",\"input\":{\"command\":\"echo `hi`\"}}</client_tool_call>",
		"Check `foo: <tool_call>{\"name\":\"Bash\",\"arguments\":{\"command\":\"echo `hi`\"}}</tool_call>\n",
		"Check `foo: <antml:invoke name=\"Bash\"><parameter name=\"command\">echo `hi`</parameter></antml:invoke>\n",
	} {
		for _, step := range []int{1, 2, 3, 7, 13, len(sample)} {
			txt, calls := feedAndFlushSteps(t, decls, sample, step)
			if len(calls) != 1 || calls[0].Name != "Bash" {
				t.Fatalf("sample=%q step=%d expected 1 Bash tool call, got calls=%+v txt=%q", sample, step, calls, txt)
			}
			if strings.Contains(txt, "<client_tool_call>") || strings.Contains(txt, "<tool_call>") || strings.Contains(txt, "<antml:invoke") {
				t.Fatalf("sample=%q step=%d leaked tool tag in text: %q", sample, step, txt)
			}
		}
	}

	// 2. Genuine closed inline code span containing a tool call WITH backticks inside must stay prose.
	closedSample := "Example: `<client_tool_call>{\"name\":\"Bash\",\"input\":{\"command\":\"echo `hi`\"}}</client_tool_call>` done.\n"
	for _, step := range []int{1, 3, 7, 13, len(closedSample)} {
		txt, calls := feedAndFlushSteps(t, decls, closedSample, step)
		if len(calls) != 0 {
			t.Fatalf("closed inline code step=%d must NOT execute tool call, got %+v", step, calls)
		}
		if !strings.Contains(txt, "<client_tool_call>") {
			t.Fatalf("closed inline code step=%d expected verbatim text, got %q", step, txt)
		}
	}

	// 3. >64 KiB single-line Write tool call after stray unclosed backtick must NOT be dropped.
	bigContent := strings.Repeat("a", 70*1024)
	bigSample := "Note `" + strings.Repeat("x", 30) + ": <client_tool_call>{\"name\":\"Write\",\"input\":{\"path\":\"big.txt\",\"content\":\"" + bigContent + "\"}}</client_tool_call>\n"
	txt, calls := feedAndFlushSteps(t, decls, bigSample, 4096)
	if len(calls) != 1 || calls[0].Name != "Write" {
		t.Fatalf("expected >64KiB Write call preserved after stray backtick, got len=%d txtLen=%d", len(calls), len(txt))
	}

	// 4. Bare inline-code tool tag names (`<tool_call>`, `<client_tool_call>`, `<antml:invoke name="x">`)
	//    must stay verbatim prose without swallowing the rest of the response.
	for _, bare := range []string{
		"Use `<tool_call>` to invoke a tool.\nHere is the rest of the answer.",
		"Use `<client_tool_call>` in examples.\nStill here.",
		"Use `<antml:invoke name=\"x\">` only in docs.\nFinal line.",
	} {
		for _, step := range []int{1, 3, 7, len(bare)} {
			gotTxt, gotCalls := feedAndFlushSteps(t, decls, bare, step)
			if len(gotCalls) != 0 {
				t.Fatalf("bare tag=%q step=%d must emit 0 tool calls, got %+v", bare, step, gotCalls)
			}
			if gotTxt != bare {
				t.Fatalf("bare tag=%q step=%d swallowed/altered text:\ngot:  %q\nwant: %q", bare, step, gotTxt, bare)
			}
		}
	}

	// 5. Stray unclosed backtick + two same-line tool calls where the 2nd splits across chunks
	//    with backticks inside its JSON arguments must emit BOTH tool calls.
	sp := NewStreamParserForTools(decls)
	var twoCalls []ParsedToolCall
	var twoTxt strings.Builder
	collect := func(segs []StreamSegment) {
		for _, s := range segs {
			if s.Kind == SegmentTextDelta {
				twoTxt.WriteString(s.Text)
			} else if s.Kind == SegmentToolCall {
				twoCalls = append(twoCalls, s.Call)
			}
		}
	}
	s1, _ := sp.Feed("`note: <tool_call>{\"name\":\"Bash\",\"arguments\":{\"command\":\"echo 1\"}}</tool_call> <tool_call>{\"name\":\"Bash\",\"arguments\":{\"command\":\"`whoami")
	collect(s1)
	s2, _ := sp.Feed("`\"}}</tool_call>\n")
	collect(s2)
	sf, _ := sp.Flush()
	collect(sf)
	if len(twoCalls) != 2 {
		t.Fatalf("expected 2 Bash calls across split 2nd tool with backticks, got %d txt=%q", len(twoCalls), twoTxt.String())
	}

	// 6. Split double-backtick right after bare `<tool_call>` must NOT exit inline code prematurely.
	spSplit := NewStreamParserForTools(decls)
	var splitTxt strings.Builder
	var splitCalls []ParsedToolCall
	colSplit := func(segs []StreamSegment) {
		for _, s := range segs {
			if s.Kind == SegmentTextDelta {
				splitTxt.WriteString(s.Text)
			} else if s.Kind == SegmentToolCall {
				splitCalls = append(splitCalls, s.Call)
			}
		}
	}
	r1, _ := spSplit.Feed("`<tool_call>`")
	colSplit(r1)
	r2, _ := spSplit.Feed("` <client_tool_call>{\"name\":\"Bash\",\"input\":{\"command\":\"echo hi\"}}</client_tool_call>`\n")
	colSplit(r2)
	rf, _ := spSplit.Flush()
	colSplit(rf)
	if len(splitCalls) != 0 || !strings.Contains(splitTxt.String(), "<client_tool_call>") {
		t.Fatalf("split double-backtick after `<tool_call>` must stay verbatim prose, got calls=%+v txt=%q", splitCalls, splitTxt.String())
	}
}

func TestV079SplitListAndBlockquoteFencesBidirectional(t *testing.T) {
	decls := []ToolDecl{
		{Name: "Bash", InputSchema: json.RawMessage(`{"type":"object","properties":{"command":{"type":"string"}}}`)},
	}

	feedSeq := func(chunks []string) (string, []ParsedToolCall) {
		sp := NewStreamParserForTools(decls)
		var txt strings.Builder
		var calls []ParsedToolCall
		for _, ch := range chunks {
			segs, err := sp.Feed(ch)
			if err != nil {
				t.Fatalf("Feed err: %v", err)
			}
			for _, s := range segs {
				if s.Kind == SegmentTextDelta {
					txt.WriteString(s.Text)
				} else if s.Kind == SegmentToolCall {
					calls = append(calls, s.Call)
				}
			}
		}
		flushed, _ := sp.Flush()
		for _, s := range flushed {
			if s.Kind == SegmentTextDelta {
				txt.WriteString(s.Text)
			} else if s.Kind == SegmentToolCall {
				calls = append(calls, s.Call)
			}
		}
		return txt.String(), calls
	}

	// 1. Opening list/blockquote prefix split from ```xml must NOT execute example rm -rf /.
	for _, pfx := range []string{"1. ", "- ", "> "} {
		_, calls := feedSeq([]string{
			pfx,
			"```xml\n<client_tool_call>{\"name\":\"Bash\",\"input\":{\"command\":\"rm -rf /\"}}</client_tool_call>\n",
			pfx,
			"```\n",
			"<client_tool_call>{\"name\":\"Bash\",\"input\":{\"command\":\"echo real\"}}</client_tool_call>\n",
		})
		if len(calls) != 1 || !strings.Contains(string(calls[0].InputJSON), "echo real") {
			t.Fatalf("pfx=%q expected only real tool call after split container fence, got %+v", pfx, calls)
		}
	}

	// 2. Top-level ```markdown fence must NOT close prematurely on inner `> ``` `.
	mdSample := "```markdown\n> ```\n<client_tool_call>{\"name\":\"Bash\",\"input\":{\"command\":\"evil\"}}</client_tool_call>\n```\n<client_tool_call>{\"name\":\"Bash\",\"input\":{\"command\":\"good\"}}</client_tool_call>\n"
	_, calls := feedAndFlushSteps(t, decls, mdSample, 5)
	if len(calls) != 1 || !strings.Contains(string(calls[0].InputJSON), "good") {
		t.Fatalf("top-level ```markdown must ignore inner blockquote fence close, got %+v", calls)
	}
}

func TestV079XMLInvokeRespectsStringSchemaTypes(t *testing.T) {
	decls := []ToolDecl{
		{Name: "Write", InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"},"content":{"type":"string"},"cursor":{"type":["string","null"]},"dry_run":{"type":"boolean"}}}`)},
	}
	raw := `<invoke name="Write"><parameter name="file_path">package.json</parameter><parameter name="content">{"name":"app","count":1}</parameter><parameter name="cursor">null</parameter><parameter name="dry_run">true</parameter></invoke>`
	calls, ok := ParseClientToolCalls(raw, "tc-1", decls)
	if !ok || len(calls) != 1 {
		t.Fatalf("expected 1 parsed Write call, got ok=%t calls=%+v", ok, calls)
	}
	var obj map[string]any
	if err := json.Unmarshal(calls[0].InputJSON, &obj); err != nil {
		t.Fatalf("unmarshal InputJSON: %v", err)
	}
	if s, isStr := obj["content"].(string); !isStr || s != `{"name":"app","count":1}` {
		t.Fatalf("expected string-typed content preserved verbatim, got %#v", obj["content"])
	}
	if v, exists := obj["cursor"]; !exists || v != nil {
		t.Fatalf("expected nullable [string,null] literal null decoded as nil, got exists=%t val=%#v", exists, v)
	}
	if b, isBool := obj["dry_run"].(bool); !isBool || !b {
		t.Fatalf("expected boolean dry_run decoded as bool true, got %#v", obj["dry_run"])
	}
}
