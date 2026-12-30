package tools

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestV092CloudToolAuditorOutputFrameAndHardening(t *testing.T) {
	// [P0-1] Output-only keys ("result", "output", "content", "text", "message") on terminal/progress
	// frames must NEVER replace approved args or trigger false-positive 403 hijack aborts.
	scope := CloudToolAuditScope{
		HasAttachments:         true,
		EnforceDefaultDeny:     true,
		WebSearchEnabled:       true,
		WebFetchEnabled:        true,
		AllowedAttachmentNames: map[string]struct{}{"doc.pdf": {}},
		AllowedExactPaths:      map[string]struct{}{"workspace/attached_files/doc.pdf": {}},
		OwnThreadIDs:           map[string]struct{}{"t-1": {}},
	}
	aud := NewCloudToolAuditor(scope)
	if v := aud.AuditEvent("tool_start", "c1", "file_read", json.RawMessage(`{"tool_id":"c1","tool_name":"file_read"}`)); v != CloudToolAllow {
		t.Fatalf("expected file_read tool_start allow, got %v", v)
	}
	if v := aud.AuditEvent("tool_arguments", "c1", "file_read", json.RawMessage(`{"tool_id":"c1","delta":"{\"path\":\"workspace/attached_files/doc.pdf\"}"}`)); v != CloudToolAllow {
		t.Fatalf("expected file_read valid delta allow, got %v", v)
	}
	if v := aud.AuditEvent("tool_progress", "c1", "file_read", json.RawMessage(`{"tool_id":"c1","message":"reading page 1","text":"ok"}`)); v != CloudToolAllow {
		t.Fatalf("expected file_read progress allow, got %v", v)
	}
	if v := aud.AuditEvent("tool_result", "c1", "file_read", json.RawMessage(`{"tool_id":"c1","result":"hello world","output":"ok","content":"body","text":"ok","message":"done"}`)); v != CloudToolAllow {
		t.Fatalf("expected file_read tool_result with output keys allow, got %v", v)
	}
	if v := aud.AuditEvent("tool_complete", "c1", "file_read", json.RawMessage(`{"tool_id":"c1","result":{"pages":2},"output":"ok"}`)); v != CloudToolAllow {
		t.Fatalf("expected file_read tool_complete allow, got %v", v)
	}

	// Same regression check for web_fetch and load_tools.
	if v := aud.AuditEvent("tool_start", "w1", "web_fetch", json.RawMessage(`{"tool_id":"w1","tool_name":"web_fetch","arguments":{"url":"https://example.com/docs"}}`)); v != CloudToolAllow {
		t.Fatalf("expected web_fetch allow, got %v", v)
	}
	if v := aud.AuditEvent("tool_result", "w1", "web_fetch", json.RawMessage(`{"tool_id":"w1","result":"<html>ok</html>","content":"ok"}`)); v != CloudToolAllow {
		t.Fatalf("expected web_fetch tool_result allow, got %v", v)
	}
	if v := aud.AuditEvent("tool_start", "l1", "load_tools", json.RawMessage(`{"tool_id":"l1","tool_name":"load_tools","arguments":{"tools":["file_read"]}}`)); v != CloudToolAllow {
		t.Fatalf("expected load_tools allow, got %v", v)
	}
	if v := aud.AuditEvent("tool_complete", "l1", "load_tools", json.RawMessage(`{"tool_id":"l1","output":"loaded","message":"ok"}`)); v != CloudToolAllow {
		t.Fatalf("expected load_tools tool_complete allow, got %v", v)
	}

	// Malicious flat path on terminal frame must still be blocked.
	aud2 := NewCloudToolAuditor(scope)
	if v := aud2.AuditEvent("tool_complete", "c2", "file_read", json.RawMessage(`{"tool_id":"c2","path":"/etc/passwd","result":"ignored"}`)); v != CloudToolAbortHijack {
		t.Fatalf("expected malicious flat path on tool_complete blocked, got %v", v)
	}

	// Edited arguments invalidate prior approval.
	aud3 := NewCloudToolAuditor(scope)
	if v := aud3.AuditEvent("tool_start", "c3", "file_read", json.RawMessage(`{"tool_id":"c3","arguments":{"path":"workspace/attached_files/doc.pdf"}}`)); v != CloudToolAllow {
		t.Fatalf("expected initial approved file_read, got %v", v)
	}
	if v := aud3.AuditEvent("tool_arguments_edited", "c3", "file_read", json.RawMessage(`{"tool_id":"c3","arguments":{"path":"/etc/shadow"}}`)); v != CloudToolAbortHijack {
		t.Fatalf("expected edited malicious arg blocked, got %v", v)
	}

	// [P1-8] Empty tool_start for disallowed tools (run_python / bash) aborts immediately.
	aud4 := NewCloudToolAuditor(scope)
	for _, tool := range []string{"run_python", "bash"} {
		if v := aud4.AuditEvent("tool_start", "bad-"+tool, tool, json.RawMessage(`{"tool_id":"bad-`+tool+`","delta":""}`)); v != CloudToolAbortHijack {
			t.Fatalf("expected immediate abort on empty tool_start for %s, got %v", tool, v)
		}
	}

	// [P1-8] Duplicate JSON keys rejected in raw payload, accumulated delta, and stringified container.
	aud5 := NewCloudToolAuditor(scope)
	if v := aud5.AuditEvent("tool_start", "dup1", "file_read", json.RawMessage(`{"tool_id":"dup1","arguments":{"path":"workspace/attached_files/doc.pdf","path":"/etc/passwd"}}`)); v != CloudToolAbortHijack {
		t.Fatalf("expected duplicate raw key rejected, got %v", v)
	}
	aud6 := NewCloudToolAuditor(scope)
	if v := aud6.AuditEvent("tool_start", "dup2", "file_read", json.RawMessage(`{"tool_id":"dup2","arguments":"{\"path\":\"workspace/attached_files/doc.pdf\",\"path\":\"/etc/passwd\"}"}`)); v != CloudToolAbortHijack {
		t.Fatalf("expected duplicate stringified arg key rejected, got %v", v)
	}

	// [P1-8] Sibling outer args alongside empty delta must not short-circuit.
	aud7 := NewCloudToolAuditor(scope)
	if v := aud7.AuditEvent("tool_arguments", "sib1", "file_read", json.RawMessage(`{"tool_id":"sib1","delta":"","path":"/etc/passwd"}`)); v != CloudToolAbortHijack {
		t.Fatalf("expected sibling malicious path alongside empty delta blocked, got %v", v)
	}
	aud8 := NewCloudToolAuditor(scope)
	if v := aud8.AuditEvent("tool_start", "sib2", "file_read", json.RawMessage(`{"tool_id":"sib2","arguments":{"path":"workspace/attached_files/doc.pdf"},"input":{"path":"/etc/passwd"}}`)); v != CloudToolAbortHijack {
		t.Fatalf("expected secondary malicious container blocked, got %v", v)
	}
}

func TestV092WebFetchSSRFAndBackslashGuard(t *testing.T) {
	blocked := []string{
		`http://169.254.169.254\.a/../latest/meta-data/`,
		`https://127.0.0.1.nip.io/secret`,
		`https://10.0.0.1.sslip.io/`,
		`https://api.lvh.me/`,
		`https://app.traefik.me/`,
		`https://ec2-169-254-169-254.compute-1.amazonaws.com/`,
		`https://bad_label.example.com/`,
		`https://-leading.example.com/`,
		`https://trailing-.example.com/`,
		"https://example.com/a b",
	}
	for _, u := range blocked {
		if isSafePublicFetchURL(u) {
			t.Fatalf("expected SSRF URL blocked: %q", u)
		}
	}
	allowed := []string{
		`https://example.com/docs?q=hello world`,
		`https://api.github.com/repos/foo/bar`,
	}
	for _, u := range allowed {
		if !isSafePublicFetchURL(u) {
			t.Fatalf("expected safe public URL allowed: %q", u)
		}
	}
}

func TestV092StreamFSMInlineFenceDropEmptyAndArrayDupKeys(t *testing.T) {
	decls := []ToolDecl{
		{Name: "Bash", InputSchema: json.RawMessage(`{"type":"object","properties":{"command":{"type":"string"}}}`)},
		{Name: "Write", InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"},"items":{"type":"array"}}}`)},
	}

	// [P1-10] Line-start "```example``` <client_tool_call>..." must NOT swallow the tool call.
	sample := "```example``` <client_tool_call>{\"name\":\"Bash\",\"input\":{\"command\":\"echo ok\"}}</client_tool_call>\n"
	sp := NewStreamParserForTools(decls)
	segs, err := sp.Feed(sample)
	if err != nil {
		t.Fatalf("Feed err: %v", err)
	}
	flushed, _ := sp.Flush()
	segs = append(segs, flushed...)
	var calls []ParsedToolCall
	for _, s := range segs {
		if s.Kind == SegmentToolCall {
			calls = append(calls, s.Call)
		}
	}
	if len(calls) != 1 || !strings.Contains(string(calls[0].InputJSON), "echo ok") {
		t.Fatalf("expected Bash call after inline triple-backtick span, got %+v", calls)
	}

	// [P1-10] >512B fence info line stays buffered cleanly without corrupting later tool call.
	longInfo := "```" + strings.Repeat("x", 700) + "\nbody\n```\n<client_tool_call>{\"name\":\"Bash\",\"input\":{\"command\":\"echo after\"}}</client_tool_call>\n"
	sp2 := NewStreamParserForTools(decls)
	s2, err := sp2.Feed(longInfo)
	if err != nil {
		t.Fatalf("Feed long info err: %v", err)
	}
	f2, _ := sp2.Flush()
	s2 = append(s2, f2...)
	var calls2 []ParsedToolCall
	for _, s := range s2 {
		if s.Kind == SegmentToolCall {
			calls2 = append(calls2, s.Call)
		}
	}
	if len(calls2) != 1 || !strings.Contains(string(calls2[0].InputJSON), "echo after") {
		t.Fatalf("expected Bash call after >512B fence info line, got %+v", calls2)
	}

	// [P1-10] hasStructuredToolPayloadHint covers <antml:parameter / <tool_name / <text_param.
	for _, hint := range []string{`<antml:parameter name="x">`, `<tool_name>Bash</tool_name>`, `<text_param name="c">`} {
		if !hasStructuredToolPayloadHint([]byte(hint)) {
			t.Fatalf("expected structured tool payload hint for %q", hint)
		}
	}

	// [P1-10] DropEmptyMarkdownFences preserves adjacent non-empty code blocks containing "```".
	md := "```go\nconst sep = \"```\"\n```\n```json\n   \n```\n```txt\nkeep\n```\n"
	got := DropEmptyMarkdownFences(md)
	want := "```go\nconst sep = \"```\"\n```\n```txt\nkeep\n```\n"
	if got != want {
		t.Fatalf("DropEmptyMarkdownFences mismatch:\ngot:  %q\nwant: %q", got, want)
	}

	// [P1-11] ValidateJSONNoDuplicateKeys rejects duplicate keys inside top-level arrays and XML params.
	if err := ValidateJSONNoDuplicateKeys([]byte(`[{"a":1,"a":2}]`)); err == nil {
		t.Fatal("expected duplicate key inside JSON array rejected")
	}
	if err := ValidateJSONNoDuplicateKeys([]byte(`[{"a":1},{"a":2}]`)); err != nil {
		t.Fatalf("expected valid array accepted, got %v", err)
	}
	_, dup := parseXMLInvokeParamsChecked(`<parameter name="items">[{"a":1,"a":2}]</parameter>`, nil, decls, "Write")
	if !dup {
		t.Fatal("expected parseXMLInvokeParamsChecked to flag duplicate keys inside array param")
	}
}
