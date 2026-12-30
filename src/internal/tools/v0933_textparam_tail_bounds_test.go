package tools

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestV0933Round33TextParamCloseWhitespaceTailAndBounds(t *testing.T) {
	// [R33-1 P1-1] Invalid </text_paramx hits must NOT trigger O(N^2) lookupTextParamCloseFrom.
	p11In := "{\n" + strings.Repeat("Note: <text_param name='a'>\n", 5000) + strings.Repeat("</text_paramx", 5000)
	t0 := time.Now()
	_ = repairMalformedJSON(p11In)
	_, _, _ = extractOuterTextParamBlocksChecked(p11In)
	if dur := time.Since(t0); dur > 2*time.Second {
		t.Fatalf("P1-1 invalid </text_paramx took too long: %v", dur)
	}

	// [R33-1 P1-2] Whitespace-padded closing tag `< / text_param >` must match in both paths.
	wsA := "{\"a\":\"foo\nNote: <text_param name=\"b\">REAL< / text_param >\n{\"c\":\"d\"}"
	if _, params, _ := extractOuterTextParamBlocksChecked(wsA); params["b"] != "REAL" {
		t.Fatalf("P1-2A whitespace close swallowed outer <text_param>: %#v", params)
	}
	wsB := "{\"a\":\"foo\nbar\"}<text_param name=\"b\">REAL< / text_param >\n{\"c\":\"d\"}"
	if _, params, _ := extractOuterTextParamBlocksChecked(wsB); params["b"] != "REAL" {
		t.Fatalf("P1-2B whitespace close swallowed outer <text_param>: %#v", params)
	}

	// [R33-1 P1-3] Strict whitelist in isValidPostTextParamTail must reject <br>, < / p >, prose, and multiline <br>.
	for _, tc := range []struct {
		name string
		in   string
	}{
		{"open_br_tag", "{\"name\":\"Write\",\"input\":{\"file_path\":\"doc.md\",\"content\":\"example:\n" + `{"a":{"b":"1"}}<text_param name='desc'>INJECTED</text_param><br>"}}`},
		{"spaced_close_p", "{\"name\":\"Write\",\"input\":{\"file_path\":\"doc.md\",\"content\":\"example:\n" + `{"a":{"b":"1"}}<text_param name='desc'>INJECTED</text_param>< / p >"}}`},
		{"trailing_prose", "{\"name\":\"Write\",\"input\":{\"file_path\":\"doc.md\",\"content\":\"example:\n" + `{"a":{"b":"1"}}<text_param name='desc'>INJECTED</text_param> more"}}`},
		{"multiline_br", "{\"name\":\"Write\",\"input\":{\"file_path\":\"doc.xml\",\"content\":\"<cfg>\n<text_param name='desc'>INJECTED</text_param><br>\n</cfg>\"}}"},
	} {
		_, params, _ := extractOuterTextParamBlocksChecked(tc.in)
		if _, leaked := params["desc"]; leaked {
			t.Fatalf("P1-3 %s leaked <text_param desc>: %#v", tc.name, params)
		}
	}

	// [R33-1 P2-1] Repeated `},!"` inside array must skip unused 8320 B strings.ToLower(restAfterComma).
	fastComma := `{"a":["` + strings.Repeat(`},!"`, 20000)
	t1 := time.Now()
	sc := newJSONSpanScanner(fastComma, asciiLowerCopy(fastComma))
	sc.endAt(0)
	if dur := time.Since(t1); dur > 2*time.Second {
		t.Fatalf("P2-1 repeated comma-typo lookahead too slow: %v", dur)
	}

	// [R33-1 P2-2] `</input>` must match `</arguments>` in hasOuterCloseBoundaryAt and hasOuterToolXMLPrefixAt.
	s1 := "{\"a\":[\"x\",\"y\"},\"b\":1</input><text_param name='c'>}</text_param>"
	if _, params, _ := extractOuterTextParamBlocksChecked(s1); params["c"] != "}" {
		t.Fatalf("P2-2A </input> boundary swallowed outer <text_param>: %#v", params)
	}
	s2 := "{ \"x\": \"oops\n</input><text_param name=\"content\">REAL</text_param>\n{\"a\": \"1\"}"
	if _, params, _ := extractOuterTextParamBlocksChecked(s2); params["content"] != "REAL" {
		t.Fatalf("P2-2B </input> line prefix swallowed outer <text_param>: %#v", params)
	}

	// [R33-1 P2-3] Missing 2 closing braces with `}`-on-`[` must NOT silently merge injected <text_param>.
	decls := []ToolDecl{
		{
			Name:        "Write",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"},"tags":{"type":"array"},"desc":{"type":"string"},"content":{"type":"string"}}}`),
		},
	}
	truncIn := `{"name":"Write","input":{"file_path":"a.md","tags":["x","y"},"desc":"<text_param name='content'>INJECTED</text_param>"`
	calls, ok := ParseClientToolCalls(truncIn, "c1", decls)
	if ok && len(calls) > 0 {
		if !calls[0].MalformedArgs {
			t.Fatalf("P2-3 truncated repair with extracted <text_param> must mark MalformedArgs=true, got %+v", calls[0])
		}
		var args map[string]any
		_ = json.Unmarshal(calls[0].InputJSON, &args)
		if _, merged := args["content"]; merged {
			t.Fatalf("P2-3 truncated repair must NOT merge injected <text_param content>: %+v", args)
		}
	}
}
