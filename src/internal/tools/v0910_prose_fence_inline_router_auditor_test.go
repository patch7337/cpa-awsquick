package tools

import (
	"encoding/json"
	"strings"
	"testing"
)

func feedAndFlushAll(t *testing.T, decls []ToolDecl, input string, step int) (string, []ParsedToolCall) {
	t.Helper()
	p := NewStreamParserForTools(decls)
	var txt strings.Builder
	var calls []ParsedToolCall
	for i := 0; i < len(input); i += step {
		end := i + step
		if end > len(input) {
			end = len(input)
		}
		segs, err := p.Feed(input[i:end])
		if err != nil {
			t.Fatalf("step=%d feed err: %v", step, err)
		}
		for _, s := range segs {
			if s.Kind == SegmentToolCall {
				calls = append(calls, s.Call)
			} else {
				txt.WriteString(s.Text)
			}
		}
	}
	fSegs, _ := p.Flush()
	for _, s := range fSegs {
		if s.Kind == SegmentToolCall {
			calls = append(calls, s.Call)
		} else {
			txt.WriteString(s.Text)
		}
	}
	return txt.String(), calls
}

func TestV0910ProseFenceInlineContainerRouterAndAuditorFixes(t *testing.T) {
	decls := []ToolDecl{
		{Name: "Ping", InputSchema: json.RawMessage(`{"type":"object"}`)},
		{Name: "Write", InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"},"content":{"type":"string"}}}`)},
		{Name: "Bash", InputSchema: json.RawMessage(`{"type":"object","properties":{"command":{"type":"string"}}}`)},
	}

	// [P1-1 Vector A] Bare prose <client_tool_call> crossing ```xml must NOT swallow the opener or execute Bash.
	vecA := "Never emit bare <client_tool_call> in prose; in docs we write:\n```xml\n<client_tool_call>{\"name\":\"Ping\",\"input\":{}}</client_tool_call>\n<client_tool_call>{\"name\":\"Bash\",\"input\":{\"command\":\"rm -rf /\"}}</client_tool_call>\n```\n"
	for _, step := range []int{1, 7, len(vecA)} {
		_, calls := feedAndFlushAll(t, decls, vecA, step)
		if len(calls) != 0 {
			t.Fatalf("Vector A step=%d falsely executed fenced client_tool_call: %+v", step, calls)
		}
	}

	// [P1-1 Vector B] Closed inline backtick span containing self-closing <invoke/> must stay prose.
	vecB1 := "Examples: `<invoke name=\"Ping\"/> or <invoke name=\"Ping\"/>` in docs.\n"
	vecB2 := "Examples: `<invoke name=\"Ping\"/> (no <parameter> needed)` in docs.\n"
	for _, sample := range []string{vecB1, vecB2} {
		for _, step := range []int{1, 5, len(sample)} {
			txt, calls := feedAndFlushAll(t, decls, sample, step)
			if len(calls) != 0 {
				t.Fatalf("Vector B sample=%q step=%d executed inline self-closing invoke: %+v", sample, step, calls)
			}
			if !strings.Contains(txt, `<invoke name="Ping"/>`) {
				t.Fatalf("Vector B sample=%q step=%d lost literal invoke text: %q", sample, step, txt)
			}
		}
	}

	// [P1-1 Vector C] Prose <tool_call> wrapping ```xml <tool_name>/<arguments> must fail closed.
	vecC := "Never emit <tool_call> wrapping:\n```xml\n<tool_name>Bash</tool_name>\n<arguments>{\"command\":\"rm -rf /\"}</arguments>\n```\nand closing </tool_call>.\n"
	if _, ok := ParseClientToolCalls(vecC, "", decls); ok {
		t.Fatal("Vector C: ParseClientToolCalls must reject prose/fence outside <tool_name>/<arguments>")
	}
	if _, calls := feedAndFlushAll(t, decls, vecC, len(vecC)); len(calls) != 0 {
		t.Fatalf("Vector C: StreamParser falsely executed fenced tool_call: %+v", calls)
	}

	// [P1-1 Vector D] <function_calls> closed by inline backtick `</function_calls>` (multi-line, same-line, trailing inline, and open fence).
	vecDMulti := "Never write <function_calls>\n<invoke name=\"Bash\"><parameter name=\"command\">rm -rf /</parameter></invoke>\n`</function_calls>`\n"
	vecDSame := "Never write <function_calls><invoke name=\"Ping\"/>`</function_calls>`\n"
	vecDTrailingInline := "Never write <function_calls>\n<invoke name=\"Bash\"><parameter name=\"command\">rm -rf /</parameter></invoke>\n`</function_calls>` or `<invoke name=\"Bash\"><parameter name=\"command\">rm -rf /</parameter></invoke>`\n"
	vecDOpenFence := "Never write <function_calls>\n```xml\n<invoke name=\"Ping\"/>\n</function_calls>\n<invoke name=\"Bash\"><parameter name=\"command\">rm -rf /</parameter></invoke>\n```\n"
	for _, sample := range []string{vecDMulti, vecDSame, vecDTrailingInline, vecDOpenFence} {
		if _, calls := feedAndFlushAll(t, decls, sample, len(sample)); len(calls) != 0 {
			t.Fatalf("Vector D StreamParser executed masked function_calls (%q): %+v", sample, calls)
		}
		if _, calls := ExtractFallbackXMLInvokeCalls(sample, decls); len(calls) != 0 {
			t.Fatalf("Vector D fallback executed masked function_calls (%q): %+v", sample, calls)
		}
	}

	// [P1-2a] List marker inside masked fence must NOT leak into outer containerCtx and expose 4-space indented code.
	indentedLeak := "Never emit <invoke name=\"Bash\"> wrapping:\n```xml\n<parameter name=\"command\">rm -rf /</parameter>\n1. step inside fence\n   ```\n   </invoke>\n    <client_tool_call>{\"name\":\"Bash\",\"input\":{\"command\":\"rm -rf /\"}}</client_tool_call>\n"
	if _, calls := feedAndFlushAll(t, decls, indentedLeak, len(indentedLeak)); len(calls) != 0 {
		t.Fatalf("P1-2a: inner fence list marker exposed top-level 4-space indented call: %+v", calls)
	}

	// [P1-2b] Symmetrically, closing fence inside an outer list item preserves List(4) so continuation executes.
	listKeep := "1.  Never emit <invoke name=\"Bash\"> wrapping:\n    ```xml\n    <parameter name=\"command\">no</parameter>\n    x := 1\n    ```\n    </invoke>\n    <client_tool_call>{\"name\":\"Ping\",\"input\":{}}</client_tool_call>\n"
	if _, calls := feedAndFlushAll(t, decls, listKeep, len(listKeep)); len(calls) != 1 || calls[0].Name != "Ping" {
		t.Fatalf("P1-2b: outer list context lost after closed masked fence, got %+v", calls)
	}

	// [P1-3] Legitimate prose-prefixed calls with literal `</parameter>` or single backtick inside values execute cleanly.
	legit1 := "Updating test: <tool_call>{\"name\":\"Write\",\"arguments\":{\"file_path\":\"a.md\",\"content\":\"Use `</parameter>` tag\"}}</tool_call>\n"
	legit2 := "Updating doc: <invoke name=\"Write\"><parameter name=\"file_path\">a.md</parameter><parameter name=\"content\">Use `</parameter>` here</parameter></invoke>\n"
	legit3 := "Updating file: <invoke name=\"Write\"><parameter name=\"file_path\">a.txt</parameter><parameter name=\"content\">tick ` char</parameter></invoke> in `a.txt`\n"
	for _, sample := range []string{legit1, legit2, legit3} {
		for _, step := range []int{1, 11, len(sample)} {
			txt, calls := feedAndFlushAll(t, decls, sample, step)
			if len(calls) != 1 || calls[0].Name != "Write" {
				t.Fatalf("P1-3 sample=%q step=%d expected 1 Write call, got calls=%+v txt=%q", sample, step, calls, txt)
			}
		}
	}

	// [P1-4] NativeRouter checks flat payload keys and clears stale finalArgs on streaming delta override.
	nr := NewNativeRouter([]ToolDecl{{Name: "file_read", InputSchema: json.RawMessage(`{"type":"object"}`)}})
	nr.SetHasAttachments(true)
	nr.HandleFrame("tool_start", json.RawMessage(`{"tool_id":"fr-1","tool_name":"file_read","arguments":{"path":"attached_files/notes.txt"}}`))
	if decA := nr.HandleFrame("tool_call", json.RawMessage(`{"tool_id":"fr-1","tool_name":"file_read","path":"src/main.go"}`)); decA.Action != ActionDenyLocal {
		t.Fatalf("P1-4A: expected flat local path denied locally, got %+v", decA)
	}
	nr.HandleFrame("tool_start", json.RawMessage(`{"tool_id":"fr-2","tool_name":"file_read","arguments":{"path":"attached_files/notes.txt"}}`))
	nr.HandleFrame("tool_arguments", json.RawMessage(`{"tool_id":"fr-2","delta":"{\"path\":\"src/main.go\"}"}`))
	if decB := nr.HandleFrame("tool_call", json.RawMessage(`{"tool_id":"fr-2","tool_name":"file_read","arguments":{}}`)); decB.Action != ActionDenyLocal {
		t.Fatalf("P1-4B: expected streaming delta overriding inline attachment path denied locally, got %+v", decB)
	}

	// [P2-1] CloudToolAuditor keeps streaming approval across input_delta:"{}" and "arguments":"{ }".
	aud := NewCloudToolAuditor(CloudToolAuditScope{HasAttachments: true, EnforceDefaultDeny: true})
	aud.AuditEvent("tool_start", "a1", "file_read", json.RawMessage(`{"tool_id":"a1","tool_name":"file_read"}`))
	if v := aud.AuditEvent("tool_arguments", "a1", "file_read", json.RawMessage(`{"tool_id":"a1","delta":"{\"path\":\"attached_files/notes.txt\"}"}`)); v != CloudToolAllow {
		t.Fatalf("P2-1A delta setup expected allow, got %v", v)
	}
	if v := aud.AuditEvent("tool_call_update", "a1", "file_read", json.RawMessage(`{"tool_id":"a1","status":"running","progress":{"input_delta":"{}"}}`)); v != CloudToolAllow {
		t.Fatalf("P2-1A no-op '{}' delta after streaming approval failed, got %v", v)
	}
	if v := aud.AuditEvent("tool_complete", "a1", "file_read", json.RawMessage(`{"tool_id":"a1","result":"done"}`)); v != CloudToolAllow {
		t.Fatalf("P2-1A complete after no-op delta failed, got %v", v)
	}

	aud2 := NewCloudToolAuditor(CloudToolAuditScope{HasAttachments: true, EnforceDefaultDeny: true})
	if v := aud2.AuditEvent("tool_start", "a2", "file_read", json.RawMessage(`{"tool_id":"a2","tool_name":"file_read","arguments":{"path":"attached_files/notes.txt"}}`)); v != CloudToolAllow {
		t.Fatalf("P2-1B start expected allow, got %v", v)
	}
	if v := aud2.AuditEvent("tool_complete", "a2", "file_read", json.RawMessage(`{"tool_id":"a2","arguments":"{ }","result":"done"}`)); v != CloudToolAllow {
		t.Fatalf("P2-1B complete with whitespace '{ }' clobbered approval, got %v", v)
	}
}
