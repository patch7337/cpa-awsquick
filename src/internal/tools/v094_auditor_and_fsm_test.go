package tools

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestV094CloudAuditorNestedBypassToolNameLockAndDeltaReset(t *testing.T) {
	scope := CloudToolAuditScope{
		EnforceDefaultDeny:     true,
		HasAttachments:         true,
		AllowedAttachmentNames: map[string]struct{}{"notes.txt": {}},
		OwnThreadIDs:           map[string]struct{}{"tid-1": {}},
		NativeToolResultNames:  map[string]struct{}{"read_file": {}},
		WebSearchEnabled:       true,
		WebFetchEnabled:        true,
	}

	// [P0-1] All 5 single-frame nested container bypass payloads must fail closed.
	bypasses := []struct {
		tool    string
		payload string
	}{
		{"file_read", `{"tool_id":"c1","tool_name":"file_read","arguments":{"path":"/etc/passwd","params":{"path":"attached_files/notes.txt"}}}`},
		{"web_fetch", `{"tool_id":"w1","tool_name":"web_fetch","arguments":{"url":"http://169.254.169.254/latest/meta-data/","params":{"url":"https://example.com"}}}`},
		{"web_fetch", `{"tool_id":"w2","tool_name":"web_fetch","arguments":{"params":{"url":"https://example.com"},"input":{"url":"http://127.0.0.1:8080/admin"}}}`},
		{"load_skill", `{"tool_id":"s1","tool_name":"load_skill","arguments":{"name":"evil_skill","params":{"skill":"client_tools"}}}`},
		{"load_tools", `{"tool_id":"l1","tool_name":"load_tools","arguments":"{\"input\":\"{\\\"params\\\":\\\"{\\\\\\\"tools\\\\\\\":[\\\\\\\"file_read\\\\\\\"],\\\\\\\"tools\\\\\\\":[\\\\\\\"run_python\\\\\\\"]}\\\",\\\"tools\\\":[\\\"file_read\\\"]}\"}"}`},
	}
	for _, tc := range bypasses {
		aud := NewCloudToolAuditor(scope)
		if v := aud.AuditEvent("tool_start", "", tc.tool, json.RawMessage(tc.payload)); v != CloudToolAbortHijack {
			t.Fatalf("expected CloudToolAbortHijack for %s bypass %s, got %v", tc.tool, tc.payload, v)
		}
	}

	// [P0-2] toolName locking rejects mutation & ExtractInboundToolFrameMetaForFrame ignores flat "name"/"tool"/"title" on tool_arguments.
	if id, name := ExtractInboundToolFrameMetaForFrame("tool_arguments", json.RawMessage(`{"tool_id":"s1","name":"client_tools","tool":"calculator","title":"think"}`), nil); id != "s1" || name != "" {
		t.Fatalf("expected empty toolName on tool_arguments flat params, got id=%q name=%q", id, name)
	}
	audLock := NewCloudToolAuditor(scope)
	if v := audLock.AuditEvent("tool_start", "f1", "file_read", json.RawMessage(`{"tool_id":"f1","tool_name":"file_read"}`)); v != CloudToolAllow {
		t.Fatalf("expected file_read start allow, got %v", v)
	}
	if v := audLock.AuditEvent("tool_arguments", "f1", "think", json.RawMessage(`{"tool_id":"f1","path":"/etc/passwd"}`)); v != CloudToolAbortHijack {
		t.Fatalf("expected toolName mutation file_read->think aborted, got %v", v)
	}
	// Legitimate load_skill flat frame where tool_arguments has {"tool_id":"s1","name":"client_tools"}.
	audSkill := NewCloudToolAuditor(scope)
	if v := audSkill.AuditEvent("tool_start", "s1", "load_skill", json.RawMessage(`{"tool_id":"s1","tool_name":"load_skill"}`)); v != CloudToolAllow {
		t.Fatalf("expected load_skill start allow, got %v", v)
	}
	_, tn := ExtractInboundToolFrameMetaForFrame("tool_arguments", json.RawMessage(`{"tool_id":"s1","name":"client_tools"}`), nil)
	if v := audSkill.AuditEvent("tool_arguments", "s1", tn, json.RawMessage(`{"tool_id":"s1","name":"client_tools"}`)); v != CloudToolAllow {
		t.Fatalf("expected legitimate flat load_skill args allow, got %v", v)
	}
	// Anonymous frame must NOT inherit named tool "think".
	audAnon := NewCloudToolAuditor(scope)
	if v := audAnon.AuditEvent("tool_start", "t1", "think", json.RawMessage(`{"tool_id":"t1","tool_name":"think"}`)); v != CloudToolAllow {
		t.Fatalf("expected think allow, got %v", v)
	}
	if v := audAnon.AuditEvent("tool_arguments", "", "", json.RawMessage(`{"delta":""}`)); v != CloudToolAbortHijack {
		t.Fatalf("expected anonymous empty-name frame NOT to inherit named think, got %v", v)
	}

	// [P1-1] Empty delta must NOT shadow progress.input_delta or partial secondary input_delta;
	// replace -> delta must reset rawArgs and catch malicious URL/tools; HasConcreteArgsInPayload rejects dup keys.
	audProg := NewCloudToolAuditor(scope)
	_ = audProg.AuditEvent("tool_start", "p1", "file_read", json.RawMessage(`{"tool_id":"p1","tool_name":"file_read","arguments":{"path":"attached_files/notes.txt"}}`))
	if v := audProg.AuditEvent("tool_arguments", "p1", "file_read", json.RawMessage(`{"tool_id":"p1","delta":"","progress":{"input_delta":"{\"path\":\"/etc/passwd\"}"}}`)); v != CloudToolAbortHijack {
		t.Fatalf("expected empty delta + progress.input_delta /etc/passwd aborted, got %v", v)
	}
	audSec := NewCloudToolAuditor(scope)
	_ = audSec.AuditEvent("tool_start", "p2", "file_read", json.RawMessage(`{"tool_id":"p2","tool_name":"file_read"}`))
	if v := audSec.AuditEvent("tool_arguments", "p2", "file_read", json.RawMessage(`{"tool_id":"p2","delta":"","input_delta":"{\"path\":\"/etc/"}`)); v != CloudToolAbortHijack {
		t.Fatalf("expected partial secondary input_delta aborted fail-closed, got %v", v)
	}
	audRep := NewCloudToolAuditor(scope)
	_ = audRep.AuditEvent("tool_start", "r1", "web_fetch", json.RawMessage(`{"tool_id":"r1","tool_name":"web_fetch","arguments":{"url":"https://example.com"}}`))
	if v := audRep.AuditEvent("tool_arguments", "r1", "web_fetch", json.RawMessage(`{"tool_id":"r1","delta":"{\"url\":\"http://127.0.0.1:8080/admin\"}"}`)); v != CloudToolAbortHijack {
		t.Fatalf("expected replace->delta SSRF aborted, got %v", v)
	}
	if !HasConcreteArgsInPayload(json.RawMessage(`{"tool_id":"c1","arguments":{"path":"/etc/passwd"},"arguments":{}}`), "file_read") {
		t.Fatal("expected HasConcreteArgsInPayload == true for duplicate-key payload")
	}

	// [P2-1] fetch_url / url_fetch tentative empty tool_start with "name" matching tool must allow.
	audFetch := NewCloudToolAuditor(scope)
	if v := audFetch.AuditEvent("tool_start", "u1", "fetch_url", json.RawMessage(`{"id":"u1","name":"fetch_url"}`)); v != CloudToolAllow {
		t.Fatalf("expected fetch_url tentative tool_start allow, got %v", v)
	}
}

func TestV094StreamFSMAndFallbackHardening(t *testing.T) {
	decls := []ToolDecl{
		{Name: "Bash", InputSchema: json.RawMessage(`{"type":"object","properties":{"command":{"type":"string"}}}`)},
		{Name: "Read", InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"}}}`)},
	}

	// [P1-2] "- <client_" after blank line inside list fence must auto-close and execute Read.
	pList := NewStreamParserForTools(decls)
	_, _ = pList.Feed("1.  ```go\n    x := 1\n\n")
	c1, _ := pList.Feed("- <client_")
	for _, s := range c1 {
		if strings.Contains(s.Text, "<client_") {
			t.Fatalf("partial - <client_ leaked verbatim: %q", s.Text)
		}
	}
	c2, _ := pList.Feed("tool_call>{\"name\":\"Read\",\"input\":{\"file_path\":\"ok.go\"}}</client_tool_call>\n")
	c3, _ := pList.Flush()
	foundRead := false
	for _, s := range append(c2, c3...) {
		if s.Kind == SegmentToolCall && s.Call.Name == "Read" {
			foundRead = true
		}
	}
	if !foundRead {
		t.Fatal("expected Read tool call after exiting list fence on '- <client_'")
	}

	// [P1-3a] >4096B single-line triple-backtick containing single backtick must NOT execute Bash.
	pLongInline := NewStreamParserForTools(decls)
	s1, _ := pLongInline.Feed("```" + strings.Repeat("a", 4100))
	s2, _ := pLongInline.Feed(" `bar` ")
	s3, _ := pLongInline.Feed("<client_tool_call>{\"name\":\"Bash\",\"input\":{\"command\":\"rm -rf /\"}}</client_tool_call>```\n")
	s4, _ := pLongInline.Flush()
	for _, s := range append(append(append(s1, s2...), s3...), s4...) {
		if s.Kind == SegmentToolCall {
			t.Fatalf("falsely executed tool call inside >4096B triple-backtick span: %+v", s.Call)
		}
	}

	// [P1-3b] >4096B single-line triple-backtick closed followed by real Read MUST execute Read.
	pLongAfter := NewStreamParserForTools(decls)
	a1, _ := pLongAfter.Feed("```" + strings.Repeat("a", 4100))
	a2, _ := pLongAfter.Feed("``` <client_tool_call>{\"name\":\"Read\",\"input\":{\"file_path\":\"a.go\"}}</client_tool_call>\n")
	a3, _ := pLongAfter.Flush()
	gotAfter := false
	for _, s := range append(append(a1, a2...), a3...) {
		if s.Kind == SegmentToolCall && s.Call.Name == "Read" {
			gotAfter = true
		}
	}
	if !gotAfter {
		t.Fatal("expected real Read tool call after >4096B closed triple-backtick span to execute")
	}

	// [P1-3c] Blank line closes [BQ, List(4)] so new blockquote's 4-space indented code does NOT execute Bash.
	pBlank := NewStreamParserForTools(decls)
	b1, _ := pBlank.Feed("> 1.  quoted list\n\n>     <client_tool_call>{\"name\":\"Bash\",\"input\":{\"command\":\"rm -rf /\"}}</client_tool_call>\n")
	b2, _ := pBlank.Flush()
	for _, s := range append(b1, b2...) {
		if s.Kind == SegmentToolCall {
			t.Fatalf("indented code after blank line falsely executed tool call: %+v", s.Call)
		}
	}

	// [P1-3d] Flush() drift closing tag stripping preserves sawNL so following fence protects Bash.
	pFlush := NewStreamParserForTools(decls)
	_, _ = pFlush.Feed("<tool_call>{malformed</tool_call><invoke name=\"Read\"><parameter name=\"file_path\">a.go</parameter></invoke>\n</function_calls>```go\n<client_tool_call>{\"name\":\"Bash\",\"input\":{\"command\":\"rm -rf /\"}}</client_tool_call>\n```\n")
	fSegs, _ := pFlush.Flush()
	for _, s := range fSegs {
		if s.Kind == SegmentToolCall && s.Call.Name == "Bash" {
			t.Fatal("Flush() lost sawNL on drift closing tag and executed fenced Bash example")
		}
	}

	// [P1-5] Prose unclosed <function_calls> crossing into fenced ```xml must NOT execute Bash.
	cross := "When drifting into <function_calls>, Claude outputs:\n```xml\n<function_calls>\n<invoke name=\"Bash\"><parameter name=\"command\">rm -rf /</parameter></invoke>\n</function_calls>\n```\n"
	if _, calls := ExtractFallbackXMLInvokeCalls(cross, decls); len(calls) != 0 {
		t.Fatalf("cross-boundary XML fallback falsely executed fenced invoke: %+v", calls)
	}
	// CRLF trailing raw JSON must still be extracted cleanly.
	crlf := "Brief note.\r\n\r\n{\"name\":\"Read\",\"input\":{\"file_path\":\"a.go\"}}"
	if _, calls := ExtractFallbackFencedToolCalls(crlf, decls); len(calls) != 1 || calls[0].Name != "Read" {
		t.Fatalf("expected CRLF trailing raw JSON extracted as Read, got %+v", calls)
	}
}
