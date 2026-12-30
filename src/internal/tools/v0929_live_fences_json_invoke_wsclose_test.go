package tools

import (
	"strings"
	"testing"
	"time"
)

func TestV0929Round29ParserAndStreamFSM(t *testing.T) {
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
		{
			Name: "Read",
			InputSchema: []byte(`{
				"type":"object",
				"properties":{"file_path":{"type":"string"}},
				"required":["file_path"]
			}`),
		},
	}

	// [Auditor 1 P1-1A] Unclosed quote inside prior <text_param> must NOT desync protection
	// for a subsequent valid RFC 8259 JSON object containing single-quoted <text_param>.
	inputTP := `<client_tool_call>
<text_param name='note'>
function f() { const s = "
</text_param>
{"name":"Write","input":{"file_path":"a.md","desc":"<text_param name='content'>INJECTED</text_param>"}}
</client_tool_call>`
	sp := NewStreamParserForTools(decls)
	segs1, err1 := sp.FeedBytes([]byte(inputTP))
	if err1 != nil {
		t.Fatalf("P1-1A StreamParser.FeedBytes error: %v", err1)
	}
	segs2, _ := sp.Flush()
	var spCalls []ParsedToolCall
	for _, seg := range append(segs1, segs2...) {
		if seg.Kind == SegmentToolCall {
			spCalls = append(spCalls, seg.Call)
		}
	}
	if len(spCalls) != 1 || strings.Contains(string(spCalls[0].InputJSON), `"content":"INJECTED"`) || strings.Contains(string(spCalls[0].InputJSON), `"content": "INJECTED"`) {
		t.Fatalf("P1-1A StreamParser single-quoted <text_param> injected: calls=%+v", spCalls)
	}
	calls, ok := ParseClientToolCalls(strings.TrimPrefix(strings.TrimSuffix(inputTP, "</client_tool_call>"), "<client_tool_call>"), "c1", decls)
	if !ok || len(calls) != 1 {
		t.Fatalf("P1-1A expected 1 Write call, ok=%v calls=%+v", ok, calls)
	}
	if strings.Contains(string(calls[0].InputJSON), `"content":"INJECTED"`) || strings.Contains(string(calls[0].InputJSON), `"content": "INJECTED"`) {
		t.Fatalf("P1-1A single-quoted <text_param> injected from valid JSON: %s", string(calls[0].InputJSON))
	}
	if !strings.Contains(string(calls[0].InputJSON), "INJECTED") {
		t.Fatalf("P1-1A literal desc payload was stripped: %s", string(calls[0].InputJSON))
	}

	// [Auditor 1 P1-1B] Same for CLIENT_TOOL_TEXT prior block.
	inputCT := "CLIENT_TOOL_TEXT note\nfunction f() { const s = \"\nEND_CLIENT_TOOL_TEXT\n" +
		`{"name":"Write","input":{"file_path":"a.md","desc":"<text_param name='content'>INJECTED</text_param>"}}`
	callsCT, okCT := ParseClientToolCalls(inputCT, "c2", decls)
	if !okCT || len(callsCT) != 1 {
		t.Fatalf("P1-1B expected 1 Write call, ok=%v calls=%+v", okCT, callsCT)
	}
	if strings.Contains(string(callsCT[0].InputJSON), `"content":"INJECTED"`) || strings.Contains(string(callsCT[0].InputJSON), `"content": "INJECTED"`) {
		t.Fatalf("P1-1B single-quoted <text_param> injected after CLIENT_TOOL_TEXT: %s", string(callsCT[0].InputJSON))
	}

	// [Auditor 1 P1-1C] Keep Round 28 P1-1 protection: unescaped inner quote inside JSON envelope.
	inputR28 := `{"name":"Write","input":{"file_path":"a.md","note":"say "hi","docs":"<text_param name='content'>INJECTED</text_param>"}}`
	strippedR28, paramsR28, _ := extractOuterTextParamBlocksChecked(inputR28)
	if len(paramsR28) != 0 || strippedR28 != inputR28 {
		t.Fatalf("P1-1C R28 unescaped-quote JSON regressed: params=%v stripped=%q", paramsR28, strippedR28)
	}

	// [Auditor 1 P1-1D] Symmetric Pass B false swallow: broken JSON string with raw newline
	// must NOT swallow a genuine outer <text_param> line.
	inputSwallow := "{ \"x\": \"oops\n<text_param name=\"content\">REAL</text_param>\n{\"a\": 1}"
	strippedSwallow, paramsSwallow, _ := extractOuterTextParamBlocksChecked(inputSwallow)
	if paramsSwallow["content"] != "REAL" {
		t.Fatalf("P1-1D genuine outer <text_param> swallowed by Pass B: params=%v stripped=%q", paramsSwallow, strippedSwallow)
	}

	// [Auditor 1 P2-1] scanProtectedInvokeEnd must be linear O(N), not O(N^2), on 5000 self-closing
	// <parameter/> + </invoke> + <text_param> repetitions followed by </parameter></invoke>.
	perfInput := `<invoke name="a"><parameter name="x">` +
		strings.Repeat("<parameter name=\"k\"/>\n</invoke>\n<text_param name=\"z\"></text_param>\n", 5000) +
		`</parameter></invoke>`
	start := time.Now()
	end := scanProtectedInvokeEnd(perfInput, asciiLowerCopy(perfInput), []byte(perfInput), len(`<invoke name="a">`))
	elapsed := time.Since(start)
	if end != len(perfInput) {
		t.Fatalf("P2-1 expected end=%d, got %d", len(perfInput), end)
	}
	if elapsed > 250*time.Millisecond {
		t.Fatalf("P2-1 scanProtectedInvokeEnd too slow (%v) — suspected O(N^2) regression", elapsed)
	}

	// [Auditor 1 P2-2] scanProtectedInvokeEnd must stop at sibling <invoke> / </function_calls>
	// so outer <text_param> and sibling Read call are never swallowed.
	siblingInput := `<function_calls>
<invoke name="Write"><parameter name="file_path">doc.md</parameter><parameter name="note">literal <parameter name="x"> tag</parameter></invoke>
<text_param name="content">hello</text_param>
<invoke name="Read"><parameter name="file_path">b.md</parameter></invoke>
</function_calls>`
	strippedSib, paramsSib, hasDupSib := extractOuterTextParamBlocksChecked(siblingInput)
	if hasDupSib || paramsSib["content"] != "hello" {
		t.Fatalf("P2-2 outer <text_param> lost or dup: hasDup=%v params=%v stripped=%q", hasDupSib, paramsSib, strippedSib)
	}
	callsSib, okSib := ParseClientToolCalls(siblingInput, "c3", decls)
	if !okSib || len(callsSib) != 2 || callsSib[0].Name != "Write" || callsSib[1].Name != "Read" {
		t.Fatalf("P2-2 expected sibling Write+Read calls, ok=%v calls=%+v", okSib, callsSib)
	}

	// [Auditor 1 P2-3] Stray ``` inside prior <text_param> (or <invoke>) must NOT blind
	// subsequent real CommonMark code fence protection.
	fenceInput := "<text_param name=\"note\">\n```\n</text_param>\n```json\n<text_param name=\"content\">INJECTED_FROM_FENCE</text_param>\n```\n"
	strippedFence, paramsFence, _ := extractOuterTextParamBlocksChecked(fenceInput)
	if _, leaked := paramsFence["content"]; leaked {
		t.Fatalf("P2-3 real fence blinded by prior stray backticks: params=%v stripped=%q", paramsFence, strippedFence)
	}
	if paramsFence["note"] != "```" {
		t.Fatalf("P2-3 note param mismatch: %q", paramsFence["note"])
	}
	invokeFence := "<invoke name=\"Write\"><parameter name=\"note\">echo '\n```\n'</parameter></invoke>\n```json\n<text_param name=\"content\">INJECTED_FROM_FENCE</text_param>\n```\n"
	_, paramsInvFence, _ := extractOuterTextParamBlocksChecked(invokeFence)
	if len(paramsInvFence) != 0 {
		t.Fatalf("P2-3 real fence blinded by prior <invoke> backticks: params=%v", paramsInvFence)
	}

	// [Auditor 1 P2-4] StreamParser findClosingToolTag must accept XML whitespace inside
	// `< / text_param >` (matching parser.go:findTextParamCloseFrom).
	wsInput := "<client_tool_call>\n<tool_name>Write</tool_name>\n<arguments>{\"file_path\":\"a.md\"}</arguments>\n<text_param name=\"content\">hello </client_tool_call> world< / text_param >\n</client_tool_call>"
	spWS := NewStreamParserForTools(decls)
	wsSegs, wsErr := spWS.FeedBytes([]byte(wsInput))
	if wsErr != nil {
		t.Fatalf("P2-4 StreamParser.FeedBytes error: %v", wsErr)
	}
	var wsCalls []ParsedToolCall
	for _, seg := range wsSegs {
		if seg.Kind == SegmentToolCall {
			wsCalls = append(wsCalls, seg.Call)
		}
	}
	if len(wsCalls) != 1 || wsCalls[0].Name != "Write" {
		t.Fatalf("P2-4 stream_fsm blocked on `< / text_param >`: calls=%+v", wsCalls)
	}
	if !strings.Contains(string(wsCalls[0].InputJSON), "hello </client_tool_call> world") {
		t.Fatalf("P2-4 expected inner literal </client_tool_call> preserved: %s", string(wsCalls[0].InputJSON))
	}

	// Verify O(N) broken-quote handling in jsonSpanScanner.
	for _, tc := range []struct {
		name string
		in   string
	}{
		{"newline_broken_quote", strings.Repeat("{\"a\":\"x\n", 10000) + "}"},
		{"unclosed_broken_quote", strings.Repeat("{\"a\":\"x", 10000) + "}"},
	} {
		t0 := time.Now()
		_, _, _ = extractOuterTextParamBlocksChecked(tc.in)
		if d := time.Since(t0); d > 250*time.Millisecond {
			t.Fatalf("jsonSpanScanner %s too slow (%v) — suspected O(N^2) regression", tc.name, d)
		}
	}
}
