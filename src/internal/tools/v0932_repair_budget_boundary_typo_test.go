package tools

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestV0932Round32RepairBudgetBoundaryAndBracketTypo(t *testing.T) {
	// [R32-1 P1-1] Distinct 14-byte bracket prefixes (Variants A & B) must terminate cleanly in linear time.
	groups := make([]string, 4096)
	for k := 0; k < 4096; k++ {
		var bits strings.Builder
		bits.WriteByte('{')
		for b := 0; b < 12; b++ {
			if (k>>b)&1 == 1 {
				bits.WriteByte('[')
			} else {
				bits.WriteByte('{')
			}
		}
		bits.WriteString(`{"x",`)
		groups[k] = bits.String()
	}
	variantA := strings.Join(groups, "") + "{}"
	startA := time.Now()
	scA := newJSONSpanScanner(variantA, asciiLowerCopy(variantA))
	for pos := 0; pos < len(variantA); pos++ {
		if variantA[pos] == '{' {
			scA.endAt(pos)
		}
	}
	if dur := time.Since(startA); dur > 2*time.Second {
		t.Fatalf("P1-1 variantA took too long: %v (repairExhausted=%t)", dur, scA.repairExhausted)
	}

	variantB := strings.Join(groups, "") + `"b":{"d":` + strings.Repeat("{", 16384) + strings.Repeat("}", 16384) + `"e"`
	startB := time.Now()
	scB := newJSONSpanScanner(variantB, asciiLowerCopy(variantB))
	for pos := 0; pos < len(variantB); pos++ {
		if variantB[pos] == '{' {
			scB.endAt(pos)
		}
	}
	if dur := time.Since(startB); dur > 2*time.Second {
		t.Fatalf("P1-1 variantB took too long: %v (repairExhausted=%t)", dur, scB.repairExhausted)
	}

	// [R32-1 P1-2] `}`-on-`[` followed by </arguments> and CLIENT_TOOL_TEXT containing `}` must NOT swallow CLIENT_TOOL_TEXT.
	ctInput := "{\"a\":[\"x\",\"y\"}</arguments>\nCLIENT_TOOL_TEXT content\n}\nEND_CLIENT_TOOL_TEXT"
	_, paramsCT, _ := extractOuterTextParamBlocksChecked(ctInput)
	if paramsCT["content"] != "}" {
		t.Fatalf("P1-2 expected CLIENT_TOOL_TEXT content=\"}\", got %#v", paramsCT)
	}
	ctXML := "<arguments>{\"a\":[\"x\",\"y\"}</arguments>\nCLIENT_TOOL_TEXT content\n}\nEND_CLIENT_TOOL_TEXT"
	_, paramsXML, _ := extractOuterTextParamBlocksChecked(ctXML)
	if paramsXML["content"] != "}" {
		t.Fatalf("P1-2 XML expected CLIENT_TOOL_TEXT content=\"}\", got %#v", paramsXML)
	}

	// [R32-1 P1-3] checkPostCloseXMLBoundary must reject escaped quote, 8320B truncation, </inputs>, and </name>.
	casesInject := []struct {
		name string
		in   string
	}{
		{
			name: "escaped_quote_after_text_param",
			in:   "{\"name\":\"Write\",\"input\":{\"file_path\":\"doc.md\",\"content\":\"example:\n" + `{"a":{"b":"1"}}<text_param name='desc'>INJECTED</text_param>\" more"}}`,
		},
		{
			name: "closing_html_tag_after_text_param",
			in:   "{\"name\":\"Write\",\"input\":{\"file_path\":\"doc.md\",\"content\":\"example:\n" + `{"a":{"b":"1"}}<text_param name='desc'>INJECTED</text_param></p>"}}`,
		},
		{
			name: "truncated_long_text_param_window",
			in:   "{\"name\":\"Write\",\"input\":{\"file_path\":\"doc.md\",\"content\":\"example:\n" + `{"a":{"b":"1"}}<text_param name='desc'>` + strings.Repeat("x", 9000) + `</text_param>"}}`,
		},
		{
			name: "inputs_tag_at_window_boundary",
			in:   "{\"name\":\"Write\",\"input\":{\"file_path\":\"doc.xml\",\"content\":\"x\n" + `{"a":{"b":"1"}}` + strings.Repeat(" ", 8311) + `</inputs><text_param name='desc'>INJECTED</text_param>"}}`,
		},
		{
			name: "closing_name_tag_xml_doc",
			in:   "{\"name\":\"Write\",\"input\":{\"file_path\":\"doc.xml\",\"content\":\"<cfg>\n" + `<name>{"a":{"b":"1"}}</name>` + "\n<p><text_param name='desc'>INJECTED</text_param></p>\n</cfg>\"}}",
		},
		{
			name: "standalone_text_param_before_xml_close",
			in:   "{\"name\":\"Write\",\"input\":{\"file_path\":\"doc.xml\",\"content\":\"<cfg>\n<text_param name='desc'>INJECTED</text_param>\n</cfg>\"}}",
		},
	}
	for _, tc := range casesInject {
		_, params, _ := extractOuterTextParamBlocksChecked(tc.in)
		if _, leaked := params["desc"]; leaked {
			t.Fatalf("P1-3 %s leaked <text_param desc>: %#v", tc.name, params)
		}
	}

	// [R32-1 P2-4] `}`-on-`[` missing 1 trailing `}` must repair to valid JSON keeping subsequent key.
	rep1 := repairMalformedJSON(`{"a":["x","y"},"b":"hi"`)
	var m1 map[string]any
	if err := json.Unmarshal([]byte(rep1), &m1); err != nil || m1["b"] != "hi" {
		t.Fatalf("P2-4 expected repaired valid JSON with b=hi, got %q err=%v", rep1, err)
	}
	rep2 := repairMalformedJSON(`{"name":"Write","input":{"file_path":"a.md","tags":["x","y"},"desc":"hi"}`)
	var m2 map[string]any
	if err := json.Unmarshal([]byte(rep2), &m2); err != nil {
		t.Fatalf("P2-4 nested repair invalid JSON: %q err=%v", rep2, err)
	}
	inObj, _ := m2["input"].(map[string]any)
	if inObj["desc"] != "hi" {
		t.Fatalf("P2-4 nested desc lost: %#v", m2)
	}

	// [R32-1 P2-5] Repeated `"}<x` must skip 8320 B asciiLowerCopy allocation and stay fast.
	fastIn := `{"a":"` + strings.Repeat(`"}<x`, 30000)
	startFast := time.Now()
	scFast := newJSONSpanScanner(fastIn, asciiLowerCopy(fastIn))
	scFast.endAt(0)
	if dur := time.Since(startFast); dur > 2*time.Second {
		t.Fatalf("P2-5 repeated non-text_param tag took too long: %v", dur)
	}
}
