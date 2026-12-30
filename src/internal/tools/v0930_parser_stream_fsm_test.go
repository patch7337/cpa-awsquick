package tools

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestV0930Round30ParserAndStreamFSM(t *testing.T) {
	decls := []ToolDecl{
		{
			Name: "Write",
			InputSchema: []byte(`{
				"type":"object",
				"properties":{
					"file_path":{"type":"string"},
					"note":{"type":"string"},
					"desc":{"type":"string"},
					"content":{"type":"string"}
				},
				"required":["file_path"]
			}`),
		},
	}

	// [Auditor 1 P1-1] scanRepair must stay linear O(N) on repeated `{ "x ` + `}`.
	p11In := strings.Repeat(`{ "x `, 20000) + "}"
	t0 := time.Now()
	_, _, _ = extractOuterTextParamBlocksChecked(p11In)
	if d := time.Since(t0); d > 250*time.Millisecond {
		t.Fatalf("P1-1 scanRepair too slow (%v) — suspected O(N^2) regression", d)
	}

	// [Auditor 1 P1-2] Repeated <invoke> blocks with unclosed literal <parameter> must stay O(N).
	p12In := strings.Repeat(`<invoke name="a"><parameter name="x"><parameter name="y"></parameter></invoke>`+"\n"+`<text_param name="z"></text_param>`+"\n", 5000)
	t1 := time.Now()
	_, paramsP12, _ := extractOuterTextParamBlocksChecked(p12In)
	if d := time.Since(t1); d > 250*time.Millisecond {
		t.Fatalf("P1-2 extractOuterTextParamBlocksChecked × scanProtectedInvokeEnd too slow (%v) — suspected O(N^2)", d)
	}
	if _, ok := paramsP12["z"]; !ok {
		t.Fatalf("P1-2 expected outer <text_param name=\"z\"> extracted")
	}

	// [Auditor 1 P1-3] classifyJSONStringQuoteLookahead inside scanRepair must prevent
	// unescaped `""hi":` and `""bar", baz` from flipping parity and injecting <text_param>.
	for _, tc := range []struct {
		name string
		in   string
	}{
		{"colon_nonkey", `{"name":"Write","input":{"file_path":"a.md","note":"say ""hi": <text_param name='content'>INJECTED</text_param> "}}`},
		{"comma_nonkey", `{"name":"Write","input":{"file_path":"a.md","note":"say ""bar", baz <text_param name='content'>INJECTED</text_param> "}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stripped, params, _ := extractOuterTextParamBlocksChecked(tc.in)
			if len(params) != 0 || stripped != tc.in {
				t.Fatalf("P1-3 %s injected or modified: params=%v stripped=%q", tc.name, params, stripped)
			}
			calls, ok := ParseClientToolCalls(tc.in, "c1", decls)
			if ok {
				for _, c := range calls {
					if strings.Contains(string(c.InputJSON), `"content":"INJECTED"`) || strings.Contains(string(c.InputJSON), `"content": "INJECTED"`) {
						t.Fatalf("P1-3 %s injected content into Write call: %s", tc.name, string(c.InputJSON))
					}
				}
			}
		})
	}

	// [Auditor 1 P1-4] hasJSONPayloadPreContext must recognize `< / text_param >`,
	// line-anchored `END_CLIENT_TOOL_TEXT`, and non-space XML whitespace after `<arguments`.
	for _, tc := range []struct {
		name string
		in   string
		want string
	}{
		{
			name: "ws_close_text_param",
			in:   "<client_tool_call>\n<text_param name=\"content\">hello< / text_param >\n{\"name\":\"Write\",\"input\":{\"file_path\":\"a.md\",\"desc\":\"</client_tool_call>\"}}\n</client_tool_call>",
			want: "hello",
		},
		{
			name: "end_client_tool_text",
			in:   "<client_tool_call>\nCLIENT_TOOL_TEXT content\nhello\nEND_CLIENT_TOOL_TEXT\n{\"name\":\"Write\",\"input\":{\"file_path\":\"a.md\",\"desc\":\"</client_tool_call>\"}}\n</client_tool_call>",
			want: "hello",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sp := NewStreamParserForTools(decls)
			segs1, err := sp.FeedBytes([]byte(tc.in))
			if err != nil {
				t.Fatalf("P1-4 %s FeedBytes error: %v", tc.name, err)
			}
			segs2, _ := sp.Flush()
			var calls []ParsedToolCall
			for _, seg := range append(segs1, segs2...) {
				if seg.Kind == SegmentToolCall {
					calls = append(calls, seg.Call)
				}
			}
			if len(calls) != 1 || calls[0].Name != "Write" {
				t.Fatalf("P1-4 %s expected 1 Write call, got %+v", tc.name, calls)
			}
			inp := string(calls[0].InputJSON)
			if !strings.Contains(inp, tc.want) || !strings.Contains(inp, `</client_tool_call>`) {
				t.Fatalf("P1-4 %s unexpected InputJSON: %s", tc.name, inp)
			}
		})
	}
	if !hasJSONPayloadPreContext([]byte("<arguments\tid=\"1\">{"), len("<arguments\tid=\"1\">")) {
		t.Fatal("P1-4 expected <arguments\\tid=\"1\"> to be recognized as JSON pre-context")
	}

	// [Auditor 1 P2-1] precomputeLater must skip JSON spans and <arguments> so literal
	// </parameter></invoke> inside JSON/args never swallows outer <text_param>.
	p21JSON := "<invoke name=\"Write\"><parameter name=\"file_path\">a.md</parameter><parameter name=\"note\">literal <parameter name=\"x\"> tag</parameter></invoke>\n<text_param name=\"content\">REAL_OUTER</text_param>\n{\"cmd\":\"</parameter></invoke>\"}\n"
	if _, params, _ := extractOuterTextParamBlocksChecked(p21JSON); params["content"] != "REAL_OUTER" {
		t.Fatalf("P2-1 JSON literal </parameter></invoke> swallowed outer <text_param>: %v", params)
	}
	p21Args := "<invoke name=\"Write\"><parameter name=\"file_path\">a.md</parameter><parameter name=\"note\">literal <parameter name=\"x\"> tag</parameter></invoke>\n<text_param name=\"content\">REAL_OUTER</text_param>\n<arguments>{\"cmd\":\"</parameter></invoke>\"}</arguments>\n"
	if _, params, _ := extractOuterTextParamBlocksChecked(p21Args); params["content"] != "REAL_OUTER" {
		t.Fatalf("P2-1 <arguments> literal </parameter></invoke> swallowed outer <text_param>: %v", params)
	}

	// [Auditor 1 P2-2] isOuterMarkerLineAt detects inline-prefixed outer <text_param>
	// (e.g. `</arguments><text_param...>` or `Note: <text_param...>`) after raw newline.
	for _, pfx := range []string{"</arguments>", "<tool_name>Write</tool_name>", "Note: "} {
		p22In := fmt.Sprintf("{ \"x\": \"oops\n%s<text_param name=\"content\">REAL</text_param>\n{\"a\": \"1\"}", pfx)
		_, params, _ := extractOuterTextParamBlocksChecked(p22In)
		if params["content"] != "REAL" {
			t.Fatalf("P2-2 prefix %q swallowed outer <text_param>: %v", pfx, params)
		}
	}

	// [Auditor 1 P2-3] Strictly decreasing unclosed fence runs + large tail must stay fast (O(N log N)).
	var fb strings.Builder
	for k := 452; k >= 3; k-- {
		fb.WriteString(strings.Repeat("`", k))
		fb.WriteByte('\n')
	}
	fb.WriteString(strings.Repeat("\n", 100000))
	t2 := time.Now()
	_, _, _ = extractOuterTextParamBlocksChecked(fb.String())
	if d := time.Since(t2); d > 250*time.Millisecond {
		t.Fatalf("P2-3 decreasing unclosed fences too slow (%v) — suspected O(N^1.5) regression", d)
	}
}
