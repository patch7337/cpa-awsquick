package tools

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestV0923XMLNestedFCSiblingEOFAndLinearPerformance(t *testing.T) {
	decls := []ToolDecl{
		{Name: "Write", InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"},"content":{"type":"string"}},"required":["content"]}`)},
		{Name: "Read", InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}`)},
	}

	// [Auditor 1 P1-1] Nested `<function_calls><invoke ...>...</invoke></function_calls>` inside `<parameter>`
	// MUST keep outer Write.content intact with zero leaked closing tags.
	p11 := `<invoke name="Write"><parameter name="content"><function_calls><invoke name="Read"><parameter name="path">a</parameter></invoke></function_calls></parameter></invoke>`
	clean11, calls11 := ExtractFallbackXMLInvokeCalls(p11, decls)
	if len(calls11) != 1 || calls11[0].Name != "Write" {
		t.Fatalf("P1-1 expected single Write call, got calls=%+v clean=%q", calls11, clean11)
	}
	if strings.TrimSpace(clean11) != "" {
		t.Fatalf("P1-1 expected empty clean text, got %q", clean11)
	}
	var args11 map[string]any
	_ = json.Unmarshal(calls11[0].InputJSON, &args11)
	if args11["content"] != `<function_calls><invoke name="Read"><parameter name="path">a</parameter></invoke></function_calls>` {
		t.Fatalf("P1-1 truncated/corrupted content: %q", args11["content"])
	}

	// [Auditor 1 P1-2] Parallel calls where Call #2 contains literal `</parameter>` inside content
	// MUST recover BOTH Write calls in both ParseClientToolCalls and ExtractFallbackXMLInvokeCalls.
	p12 := "<invoke name=\"Write\"><parameter name=\"path\">a.txt</parameter><parameter name=\"content\">unclosed <parameter name=\"x\">v</parameter></invoke>\n<invoke name=\"Write\"><parameter name=\"content\">doc literal </parameter> text</parameter></invoke>"
	calls12A, ok12A := ParseClientToolCalls(p12, "c-p12a", decls)
	if !ok12A || len(calls12A) != 2 || calls12A[0].Name != "Write" || calls12A[1].Name != "Write" {
		t.Fatalf("P1-2 Path A expected 2 Write calls, got ok=%v calls=%+v", ok12A, calls12A)
	}
	clean12B, calls12B := ExtractFallbackXMLInvokeCalls(p12, decls)
	if len(calls12B) != 2 || calls12B[0].Name != "Write" || calls12B[1].Name != "Write" {
		t.Fatalf("P1-2 Path B expected 2 Write calls, got clean=%q calls=%+v", clean12B, calls12B)
	}

	// [Auditor 1 P1-3] Prose mentioning `<client_tool_call>` before the real sibling MUST NOT drop both calls.
	p13 := `<client_tool_call><invoke name="Write"><parameter name="path">a.go</parameter><parameter name="content">first <parameter name="x"> </client_tool_call> and <client_tool_call> literal</parameter></invoke></client_tool_call>` +
		"\nExample: use <client_tool_call> syntax:\n" +
		`<client_tool_call>{"name":"Read","arguments":{"path":"b.go"}}</client_tool_call>`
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
	if !strings.Contains(txt13.String(), "Example: use <client_tool_call> syntax:") {
		t.Fatalf("P1-3 expected prose preserved, got %q", txt13.String())
	}

	// [Auditor 1 P2-1] ~1 MiB pathological nesting MUST scale linearly O(n) (under -race, ~1.4s vs >30s quadratic).
	smallA := `<invoke name="Write"><parameter name="content">` + strings.Repeat(`<parameter name="x">v</parameter></invoke><invoke name="Read">`, 3000) + `</parameter></invoke>`
	startSmallA := time.Now()
	_, _ = ParseClientToolCalls(smallA, "small-a", decls)
	durSmallA := time.Since(startSmallA)
	bigA := `<invoke name="Write"><parameter name="content">` + strings.Repeat(`<parameter name="x">v</parameter></invoke><invoke name="Read">`, 15000) + `</parameter></invoke>`
	startA := time.Now()
	_, _ = ParseClientToolCalls(bigA, "big-a", decls)
	durA := time.Since(startA)
	floorSmallA := durSmallA
	if floorSmallA < 10*time.Millisecond {
		floorSmallA = 10 * time.Millisecond
	}
	if durA > 5*time.Second || durA > 12*floorSmallA {
		t.Fatalf("P2-1a ParseClientToolCalls failed linear scaling: 3k=%v 15k=%v", durSmallA, durA)
	}
	bigB := `<invoke name="Write"><parameter name="content">` + strings.Repeat(`<parameter name="x">v</parameter></invoke>`, 24000) + `</parameter></invoke>`
	startB := time.Now()
	_, _ = ExtractFallbackXMLInvokeCalls(bigB, decls)
	if dur := time.Since(startB); dur > 5*time.Second {
		t.Fatalf("P2-1b ExtractFallbackXMLInvokeCalls exceeded linear budget: %v", dur)
	}
}
