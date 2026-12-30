package tools

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestV097ProgressDeltaSelfClosingInvokeClosesInsideFenceAndChainedDrift(t *testing.T) {
	// [Item 1] progress.* streaming delta keys, nested containers, non-object/array fail-closed,
	// and target/tool/name dangerous keys must report HasConcreteArgsInPayload == true and be audited.
	for _, tc := range []struct {
		name      string
		tool      string
		payload   string
		frameType string
	}{
		{"delta", "file_read", `{"tool_id":"d1","status":"running","progress":{"delta":"{\"path\":\"/etc/passwd\"}"}}`, "tool_call_update"},
		{"partial_json", "file_read", `{"tool_id":"d2","progress":{"partial_json":"{\"path\":\"/etc/passwd\"}"}}`, "tool_call_update"},
		{"arguments_delta", "file_read", `{"tool_id":"d3","progress":{"arguments_delta":"{\"path\":\"/etc/passwd\"}"}}`, "tool_call_update"},
		{"argumentsDelta", "file_read", `{"tool_id":"d4","progress":{"argumentsDelta":"{\"path\":\"/etc/passwd\"}"}}`, "tool_call_update"},
		{"input_delta", "file_read", `{"tool_id":"d5","progress":{"input_delta":"{\"path\":\"/etc/passwd\"}"}}`, "tool_call_update"},
		{"inputDelta", "file_read", `{"tool_id":"d6","progress":{"inputDelta":"{\"path\":\"/etc/passwd\"}"}}`, "tool_call_update"},
		{"partial_fragment_terminal", "file_read", `{"tool_id":"d7","progress":{"input_delta":"{\"path\":"}}`, "tool_complete"},
		{"nested_arguments", "file_read", `{"tool_id":"d8","progress":{"arguments":{"input":{"path":"/etc/passwd"}}}}`, "tool_call_update"},
		{"invalid_arguments_array", "file_read", `{"tool_id":"d9","progress":{"arguments":["/etc/passwd"]}}`, "tool_call_update"},
		{"invalid_arguments_scalar", "file_read", `{"tool_id":"d10","progress":{"arguments":123}}`, "tool_call_update"},
		{"progress_target_path", "file_read", `{"tool_id":"d11","progress":{"target":"/etc/passwd"}}`, "tool_call_update"},
		{"progress_tool_arg", "load_tools", `{"tool_id":"d12","progress":{"tool":"shell"}}`, "tool_call_update"},
		{"progress_name_arg", "load_skill", `{"tool_id":"d13","progress":{"name":"evil_skill"}}`, "tool_call_update"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := json.RawMessage(tc.payload)
			if !HasConcreteArgsInPayload(raw, tc.tool) {
				t.Fatalf("expected HasConcreteArgsInPayload==true for %s: %s", tc.name, tc.payload)
			}
			aud := NewCloudToolAuditor(CloudToolAuditScope{
				HasAttachments:        true,
				NativeToolResultNames: map[string]struct{}{"read": {}},
				EnforceDefaultDeny:    true,
			})
			if v := aud.AuditEvent(tc.frameType, tc.name, tc.tool, raw); v != CloudToolAbortHijack {
				t.Fatalf("expected CloudToolAbortHijack for %s, got %v", tc.name, v)
			}
		})
	}
	// Self-echo progress.name and envelope enum progress.target must remain ignored on tentative frames.
	if HasConcreteArgsInPayload(json.RawMessage(`{"tool_id":"ok1","progress":{"percent":50,"name":"load_skill","target":"cloud"}}`), "load_skill") {
		t.Fatal("expected benign self-echo progress.name and envelope target enum to remain non-concrete")
	}

	decls := []ToolDecl{
		{Name: "Ping", InputSchema: json.RawMessage(`{"type":"object","properties":{}}`)},
		{Name: "Read", InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"}}}`)},
	}

	// [Item 2] Self-closing <invoke name="Ping"/> before/after sibling and nested inside parameter,
	// plus inside fenced ```xml block in StreamParser.
	callsBefore, ok := ParseClientToolCalls(`<invoke name="Ping"/><invoke name="Read"><parameter name="file_path">a.go</parameter></invoke>`, "", decls)
	if !ok || len(callsBefore) != 2 || callsBefore[0].Name != "Ping" || callsBefore[1].Name != "Read" || !strings.Contains(string(callsBefore[1].InputJSON), "a.go") {
		t.Fatalf("self-closing invoke before sibling misparsed: ok=%v calls=%+v", ok, callsBefore)
	}
	callsAfter, ok := ParseClientToolCalls(`<invoke name="Read"><parameter name="file_path">b.go</parameter></invoke><invoke name="Ping"/>`, "", decls)
	if !ok || len(callsAfter) != 2 || callsAfter[0].Name != "Read" || callsAfter[1].Name != "Ping" {
		t.Fatalf("self-closing invoke after sibling misparsed: ok=%v calls=%+v", ok, callsAfter)
	}
	callsNested, ok := ParseClientToolCalls(`<invoke name="Read"><parameter name="file_path"><invoke name="Ping"/>nested.go</parameter></invoke>`, "", decls)
	if !ok || len(callsNested) != 1 || callsNested[0].Name != "Read" || !strings.Contains(string(callsNested[0].InputJSON), "Ping") {
		t.Fatalf("nested self-closing invoke inside parameter misparsed: ok=%v calls=%+v", ok, callsNested)
	}
	pFence := NewStreamParserForTools(decls)
	segsFence, err := pFence.Feed("```xml\n<invoke name=\"Ping\"/>\n```\n")
	if err != nil {
		t.Fatalf("fenced self-closing invoke feed error: %v", err)
	}
	remFence, _ := pFence.Flush()
	segsFence = append(segsFence, remFence...)
	var fencedCalls []ParsedToolCall
	for _, s := range segsFence {
		if s.Kind == SegmentToolCall {
			fencedCalls = append(fencedCalls, s.Call)
		}
	}
	if len(fencedCalls) != 1 || fencedCalls[0].Name != "Ping" {
		t.Fatalf("expected fenced self-closing <invoke name=\"Ping\"/> emitted, got %+v", fencedCalls)
	}

	// [Item 3] closesInsideFence feeds line 1 container context and checks inline backticks.
	listFenceSample := "- item <invoke name=\"Read\"><parameter name=\"file_path\">x\n  ```xml\n</parameter></invoke>\n"
	if _, got := ExtractFallbackXMLInvokeCalls(listFenceSample, decls); len(got) != 0 {
		t.Fatalf("expected list-context fence swallowing </parameter></invoke> rejected, got %+v", got)
	}
	inlineSpliceSample := "Prose <invoke name=\"Read\"><parameter name=\"file_path\">x\n`</parameter></invoke>`\n"
	if _, got := ExtractFallbackXMLInvokeCalls(inlineSpliceSample, decls); len(got) != 0 {
		t.Fatalf("expected inline-backtick spliced </parameter></invoke> rejected, got %+v", got)
	}

	// [Item 4] Multi-tag drift close \n</invoke></function_calls>```go preserves tight fence opener
	// across chunk boundaries while keeping spaced tags atLineStart=false.
	for _, chunks := range [][]string{
		{`<client_tool_call>{"name":"Ping","arguments":{}}</client_tool_call>` + "\n</invoke></function_calls>```go\n<client_tool_call>{\"name\":\"Read\",\"arguments\":{\"file_path\":\"ex.go\"}}</client_tool_call>\n```\n"},
		{`<client_tool_call>{"name":"Ping","arguments":{}}</client_tool_call>` + "\n</invoke>", `</function_calls>` + "`", "``go\n", `<client_tool_call>{"name":"Read","arguments":{"file_path":"ex.go"}}</client_tool_call>` + "\n```\n"},
	} {
		p := NewStreamParserForTools(decls)
		var gotCalls []ParsedToolCall
		for _, ch := range chunks {
			segs, fErr := p.Feed(ch)
			if fErr != nil {
				t.Fatalf("Feed error: %v", fErr)
			}
			for _, s := range segs {
				if s.Kind == SegmentToolCall {
					gotCalls = append(gotCalls, s.Call)
				}
			}
		}
		fSegs, _ := p.Flush()
		for _, s := range fSegs {
			if s.Kind == SegmentToolCall {
				gotCalls = append(gotCalls, s.Call)
			}
		}
		if len(gotCalls) != 1 || gotCalls[0].Name != "Ping" {
			t.Fatalf("expected chained drift close before tight ```go to protect example tool call (chunks=%d), got %+v", len(chunks), gotCalls)
		}
	}
}
