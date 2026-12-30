package tools

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestV0934Round34TailWhitelistTypoAndSpacedCloseTags(t *testing.T) {
	// [R34-1 P1-1] isValidPostTextParamTail must reject HTML <input type="text">, [1], {foo},
	// </text_param>, </arguments foo>, and same-line CLIENT_TOOL_TEXT.
	for _, tc := range []struct {
		name string
		in   string
	}{
		{"html_input_attr_json", "{\"name\":\"Write\",\"input\":{\"file_path\":\"doc.html\",\"content\":\"example:\n" + `{"a":{"b":"1"}}<text_param name='desc'>INJECTED</text_param><input type="text">"}}`},
		{"html_input_attr_nl", "{\"name\":\"Write\",\"input\":{\"file_path\":\"doc.xml\",\"content\":\"<cfg>\n<text_param name='desc'>INJECTED</text_param><input type=\\\"text\\\">\n</cfg>\"}}"},
		{"array_subscript", "{\"name\":\"Write\",\"input\":{\"file_path\":\"doc.md\",\"content\":\"example:\n" + `{"a":{"b":"1"}}<text_param name='desc'>INJECTED</text_param>[1]"}}`},
		{"brace_ident", "{\"name\":\"Write\",\"input\":{\"file_path\":\"doc.md\",\"content\":\"example:\n" + `{"a":{"b":"1"}}<text_param name='desc'>INJECTED</text_param>{foo}"}}`},
		{"dup_text_param_close", "{\"name\":\"Write\",\"input\":{\"file_path\":\"doc.md\",\"content\":\"example:\n" + `{"a":{"b":"1"}}<text_param name='desc'>INJECTED</text_param></text_param>"}}`},
		{"args_close_with_attr", "{\"name\":\"Write\",\"input\":{\"file_path\":\"doc.md\",\"content\":\"example:\n" + `{"a":{"b":"1"}}<text_param name='desc'>INJECTED</text_param></arguments foo>"}}`},
		{"sameline_client_tool_text", "{\"name\":\"Write\",\"input\":{\"file_path\":\"doc.md\",\"content\":\"example:\n" + `{"a":{"b":"1"}}<text_param name='desc'>INJECTED</text_param> CLIENT_TOOL_TEXT foo\n"}}`},
	} {
		_, params, _ := extractOuterTextParamBlocksChecked(tc.in)
		if _, leaked := params["desc"]; leaked {
			t.Fatalf("P1-1 %s leaked <text_param desc>: %#v", tc.name, params)
		}
	}

	// [R34-1 P2-2] Complete `}`-on-`[` with odd unescaped quote + real outer <text_param> must NOT
	// falsely trigger usedMissingClose when Pass 2 synthesized 0 closing brackets.
	decls := []ToolDecl{
		{
			Name:        "Write",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"},"tags":{"type":"array"},"desc":{"type":"string"},"content":{"type":"string"}}}`),
		},
	}
	completeOdd := "{\"name\":\"Write\",\"input\":{\"file_path\":\"a.md\",\"tags\":[\"x\",\"y\"},\"desc\":\"say \"hi ok\"}}\n<text_param name=\"content\">REAL</text_param>"
	calls, ok := ParseClientToolCalls(completeOdd, "c1", decls)
	if !ok || len(calls) != 1 || calls[0].MalformedArgs {
		t.Fatalf("P2-2 expected valid repaired call with MalformedArgs=false, got ok=%t calls=%+v", ok, calls)
	}
	var args map[string]any
	if err := json.Unmarshal(calls[0].InputJSON, &args); err != nil || args["content"] != "REAL" {
		t.Fatalf("P2-2 expected content=REAL merged cleanly, got %q err=%v", string(calls[0].InputJSON), err)
	}

	// [R34-1 P2-3] Fallback classifyJSONStringQuoteLookahead (opts.suffixNet == nil) handles Turkish İ U+0130.
	lookWithTurkish := "},\"b\":\"" + strings.Repeat("İ", 5) + "\"}</parameter>}"
	if !classifyJSONStringQuoteLookahead(lookWithTurkish, true, false, '[', []byte{'{', '['}) {
		t.Fatal("P2-3 expected fallback lookahead with non-ASCII U+0130 and </parameter> to succeed")
	}

	// [R34-1 P2-4] Whitespace-padded closing tags `< / input >` and `< / arguments >` must preserve outer <text_param>.
	s2 := "{ \"x\": \"oops\n< / input ><text_param name=\"content\">REAL</text_param>\n{\"a\": \"1\"}"
	if _, params, _ := extractOuterTextParamBlocksChecked(s2); params["content"] != "REAL" {
		t.Fatalf("P2-4A spaced < / input > swallowed outer <text_param>: %#v", params)
	}
	s3 := "{\"a\":\"foo\nbar\"}< / arguments ><text_param name=\"b\">REAL</text_param>{\"c\":\"d\"}"
	if _, params, _ := extractOuterTextParamBlocksChecked(s3); params["b"] != "REAL" {
		t.Fatalf("P2-4B spaced < / arguments > swallowed outer <text_param>: %#v", params)
	}
}
