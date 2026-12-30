package tools

import (
	"encoding/json"
	"strings"
	"testing"
)

func v0911FeedAll(t *testing.T, decls []ToolDecl, doc string, step int) (string, []ParsedToolCall) {
	t.Helper()
	p := NewStreamParserForTools(decls)
	var txt strings.Builder
	var calls []ParsedToolCall
	collect := func(segs []StreamSegment, err error) {
		if err != nil {
			t.Fatalf("step=%d Feed/Flush err: %v", step, err)
		}
		for _, s := range segs {
			switch s.Kind {
			case SegmentTextDelta:
				txt.WriteString(s.Text)
			case SegmentToolCall:
				calls = append(calls, s.Call)
			}
		}
	}
	for i := 0; i < len(doc); i += step {
		end := i + step
		if end > len(doc) {
			end = len(doc)
		}
		collect(p.Feed(doc[i:end]))
	}
	flushed, _ := p.Flush()
	collect(flushed, nil)
	return txt.String(), calls
}

func TestV0911TruncatedContainerSelfCloseArgsRouterAndAuditor(t *testing.T) {
	decls := []ToolDecl{
		{Name: "Bash", InputSchema: json.RawMessage(`{"type":"object","properties":{"command":{"type":"string"}}}`)},
		{Name: "Ping", InputSchema: json.RawMessage(`{"type":"object"}`)},
		{Name: "Write", InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"},"content":{"type":"string"}}}`)},
	}

	// [Auditor 1 P1-1] >4096B physical line starting with "1.  " preserves List(4) so fenced XML stays masked.
	truncList := "1.  " + strings.Repeat("a", 4100) + " <invoke name=\"Bash\"><parameter name=\"command\">\n    ```xml\nrm -rf /\n</parameter>\n</invoke>\n    ```\n"
	for _, step := range []int{17, len(truncList)} {
		if _, calls := v0911FeedAll(t, decls, truncList, step); len(calls) != 0 {
			t.Fatalf("P1-1 step=%d falsely executed fenced Bash after >4096B list line: %+v", step, calls)
		}
	}

	// [Auditor 1 P1-2] Inline code span containing complete tool call followed by unclosed sibling tag + text + closing backtick.
	siblingInline := "`<client_tool_call>{\"name\":\"Ping\",\"input\":{}}</client_tool_call> <tool_call>bar`"
	for _, step := range []int{1, 7, len(siblingInline)} {
		txt, calls := v0911FeedAll(t, decls, siblingInline, step)
		if len(calls) != 0 {
			t.Fatalf("P1-2 step=%d executed inline Ping: %+v", step, calls)
		}
		if !strings.Contains(txt, "<tool_call>bar`") {
			t.Fatalf("P1-2 step=%d lost inline span text: %q", step, txt)
		}
	}

	// [Auditor 1 P1-3] Self-closing non-keepWrapper tags (<tool_call />, <client_tool_call />, <client_tool_call/>).
	scInline := "`<tool_call>{\"name\":\"Ping\",\"input\":{}}</tool_call> <tool_call />` then <tool_call>{\"name\":\"Bash\",\"input\":{\"command\":\"echo real\"}}</tool_call>"
	for _, step := range []int{1, 7, len(scInline)} {
		_, calls := v0911FeedAll(t, decls, scInline, step)
		if len(calls) != 1 || calls[0].Name != "Bash" {
			t.Fatalf("P1-3 inline step=%d expected only real Bash, got %+v", step, calls)
		}
	}
	scProse := "Use <client_tool_call /> and <client_tool_call/> before <client_tool_call>{\"name\":\"Bash\",\"input\":{\"command\":\"echo real\"}}</client_tool_call>"
	for _, step := range []int{1, 7, len(scProse)} {
		_, calls := v0911FeedAll(t, decls, scProse, step)
		if len(calls) != 1 || calls[0].Name != "Bash" {
			t.Fatalf("P1-3 prose step=%d expected only real Bash, got %+v", step, calls)
		}
	}
	scFenced := "```xml\n<client_tool_call />\n```\n"
	if _, calls := v0911FeedAll(t, decls, scFenced, len(scFenced)); len(calls) != 0 {
		t.Fatalf("P1-3 fenced expected 0 calls, got %+v", calls)
	}

	// [Auditor 1 P1-4] <arguments> containing <id>/<name> tags must NOT break ParseClientToolCalls.
	inner1 := `<tool_name>Write</tool_name><arguments>{"file_path":"a.xml","content":"<id>123</id>"}</arguments>`
	calls1, ok1 := ParseClientToolCalls(inner1, "", decls)
	if !ok1 || len(calls1) != 1 || calls1[0].Name != "Write" || !strings.Contains(string(calls1[0].InputJSON), `<id>123</id>`) {
		t.Fatalf("P1-4A failed: ok=%v calls=%+v", ok1, calls1)
	}
	inner2 := `<arguments>{"file_path":"a.xml","content":"<name>Alice</name>"}</arguments><tool_name>Write</tool_name>`
	calls2, ok2 := ParseClientToolCalls(inner2, "", decls)
	if !ok2 || len(calls2) != 1 || calls2[0].Name != "Write" || !strings.Contains(string(calls2[0].InputJSON), `<name>Alice</name>`) {
		t.Fatalf("P1-4B failed: ok=%v calls=%+v", ok2, calls2)
	}

	// [Auditor 1 P1-5] NativeRouter ignores no-op "{}" delta after substantive args.
	nr := NewNativeRouter([]ToolDecl{
		{Name: "SaveDoc", InputSchema: json.RawMessage(`{"type":"object"}`)},
		{Name: "file_read", InputSchema: json.RawMessage(`{"type":"object"}`)},
	})
	nr.SetHasAttachments(true)
	nr.HandleFrame("tool_start", json.RawMessage(`{"tool_id":"w1","tool_name":"SaveDoc"}`))
	nr.HandleFrame("tool_arguments_edited", json.RawMessage(`{"tool_id":"w1","arguments":{"file_path":"a.go","content":"hello"}}`))
	nr.HandleFrame("tool_call_update", json.RawMessage(`{"tool_id":"w1","status":"running","progress":{"input_delta":"{}"}}`))
	decW := nr.HandleFrame("tool_call", json.RawMessage(`{"tool_id":"w1","tool_name":"SaveDoc","arguments":{}}`))
	if decW.Action != ActionEmitCaller || !strings.Contains(string(decW.Call.InputJSON), "hello") {
		t.Fatalf("P1-5A caller args wiped by '{}' delta: %+v", decW)
	}
	nr.HandleFrame("tool_start", json.RawMessage(`{"tool_id":"fr1","tool_name":"file_read","arguments":{"path":"attached_files/notes.txt"}}`))
	nr.HandleFrame("tool_call_update", json.RawMessage(`{"tool_id":"fr1","status":"running","progress":{"input_delta":"{}"}}`))
	decFR := nr.HandleFrame("tool_call", json.RawMessage(`{"tool_id":"fr1","tool_name":"file_read","arguments":{}}`))
	if decFR.Action != ActionIgnoreCloud {
		t.Fatalf("P1-5B attachment file_read denied after '{}' delta: %+v", decFR)
	}

	// [Auditor 1 P2-1] NativeRouter persists flat/sibling args on intermediate frames so empty tool_call cannot revive stale attachment path.
	nr.HandleFrame("tool_start", json.RawMessage(`{"tool_id":"fr2","tool_name":"file_read","arguments":{"path":"attached_files/notes.txt"}}`))
	nr.HandleFrame("tool_arguments", json.RawMessage(`{"tool_id":"fr2","tool_name":"file_read","path":"src/main.go"}`))
	decFR2 := nr.HandleFrame("tool_call", json.RawMessage(`{"tool_id":"fr2","tool_name":"file_read","arguments":{}}`))
	if decFR2.Action != ActionDenyLocal {
		t.Fatalf("P2-1 stale attachment path bypassed flat intermediate args: %+v", decFR2)
	}
	nr.HandleFrame("tool_start", json.RawMessage(`{"tool_id":"fr3","tool_name":"file_read","arguments":{"path":"attached_files/notes.txt"}}`))
	nr.HandleFrame("tool_arguments", json.RawMessage(`{"tool_id":"fr3","tool_name":"file_read","arguments":{"path":"attached_files/notes.txt"},"path":"src/main.go"}`))
	decFR3 := nr.HandleFrame("tool_call", json.RawMessage(`{"tool_id":"fr3","tool_name":"file_read","arguments":{}}`))
	if decFR3.Action != ActionDenyLocal {
		t.Fatalf("P2-1 sibling override bypassed stale attachment path: %+v", decFR3)
	}

	// [Auditor 1 P2-2] CloudToolAuditor fails closed on tool_arguments_edited carrying empty "{}" delta.
	aud := NewCloudToolAuditor(CloudToolAuditScope{HasAttachments: true, EnforceDefaultDeny: true})
	aud.AuditEvent("tool_start", "e1", "file_read", json.RawMessage(`{"tool_id":"e1","tool_name":"file_read","arguments":{"path":"attached_files/notes.txt"}}`))
	if v := aud.AuditEvent("tool_arguments_edited", "e1", "file_read", json.RawMessage(`{"tool_id":"e1","tool_name":"file_read","progress":{"input_delta":"{}"}}`)); v != CloudToolAbortHijack {
		t.Fatalf("P2-2 expected CloudToolAbortHijack on tool_arguments_edited with input_delta='{}', got %v", v)
	}
}
