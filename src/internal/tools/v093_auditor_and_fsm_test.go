package tools

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestV093CloudAuditorSequencesAndBypassClosure(t *testing.T) {
	scope := CloudToolAuditScope{
		EnforceDefaultDeny:     true,
		HasAttachments:         true,
		AllowedAttachmentNames: map[string]struct{}{"notes.txt": {}},
		OwnThreadIDs:           map[string]struct{}{"tid-1": {}},
		NativeToolResultNames:  map[string]struct{}{"read_file": {}},
		WebSearchEnabled:       true,
	}

	// [P0-2a] tool_call_update carrying ACP "content"/"output" must NOT overwrite approved args.
	aud := NewCloudToolAuditor(scope)
	if v := aud.AuditEvent("tool_start", "c1", "file_read", json.RawMessage(`{"tool_id":"c1","tool_name":"file_read","arguments":{"path":"attached_files/notes.txt"}}`)); v != CloudToolAllow {
		t.Fatalf("expected tool_start allow, got %v", v)
	}
	if v := aud.AuditEvent("tool_call_update", "c1", "file_read", json.RawMessage(`{"tool_id":"c1","status":"in_progress","content":"reading file","output":"ok","raw_output":"ok"}`)); v != CloudToolAllow {
		t.Fatalf("expected tool_call_update with output/raw_output allow, got %v", v)
	}

	// [P0-2b] tool_progress interleaved mid-multi-chunk tool_arguments must NOT 403-abort.
	aud2 := NewCloudToolAuditor(scope)
	if v := aud2.AuditEvent("tool_start", "c2", "file_read", json.RawMessage(`{"tool_id":"c2","tool_name":"file_read"}`)); v != CloudToolAllow {
		t.Fatalf("expected empty tool_start allow, got %v", v)
	}
	if v := aud2.AuditEvent("tool_arguments", "c2", "file_read", json.RawMessage(`{"tool_id":"c2","delta":"{\"path\":\"attached_"}`)); v != CloudToolAllow {
		t.Fatalf("expected delta chunk 1 allow, got %v", v)
	}
	if v := aud2.AuditEvent("tool_progress", "c2", "file_read", json.RawMessage(`{"tool_id":"c2","status":"running","progress_text":"streaming args"}`)); v != CloudToolAllow {
		t.Fatalf("expected mid-chunk tool_progress allow, got %v", v)
	}
	if v := aud2.AuditEvent("tool_arguments", "c2", "file_read", json.RawMessage(`{"tool_id":"c2","delta":"files/notes.txt\"}"}`)); v != CloudToolAllow {
		t.Fatalf("expected delta chunk 2 allow, got %v", v)
	}

	// [P0-2c] tool_progress / tool_call_update after empty tool_start before tool_arguments.
	aud3 := NewCloudToolAuditor(scope)
	if v := aud3.AuditEvent("tool_start", "c3", "file_read", json.RawMessage(`{"tool_id":"c3","tool_name":"file_read"}`)); v != CloudToolAllow {
		t.Fatalf("expected empty tool_start allow, got %v", v)
	}
	if v := aud3.AuditEvent("tool_progress", "c3", "file_read", json.RawMessage(`{"tool_id":"c3","status":"pending"}`)); v != CloudToolAllow {
		t.Fatalf("expected pre-args tool_progress allow, got %v", v)
	}
	if v := aud3.AuditEvent("tool_call_update", "c3", "file_read", json.RawMessage(`{"tool_id":"c3","status":"queued"}`)); v != CloudToolAllow {
		t.Fatalf("expected pre-args tool_call_update allow, got %v", v)
	}
	// Disallowed tool must still abort on pre-args tool_progress.
	if v := aud3.AuditEvent("tool_progress", "c-bad", "run_python", json.RawMessage(`{"tool_id":"c-bad","status":"pending"}`)); v != CloudToolAbortHijack {
		t.Fatalf("expected run_python pre-args tool_progress abort, got %v", v)
	}

	// [P0-2d] trailing tool_progress after tool_result cleared st.rawArgs.
	aud4 := NewCloudToolAuditor(scope)
	if v := aud4.AuditEvent("tool_start", "c4", "file_read", json.RawMessage(`{"tool_id":"c4","tool_name":"file_read","arguments":{"path":"attached_files/notes.txt"}}`)); v != CloudToolAllow {
		t.Fatalf("expected tool_start allow, got %v", v)
	}
	if v := aud4.AuditEvent("tool_result", "c4", "file_read", json.RawMessage(`{"tool_id":"c4","output":"done"}`)); v != CloudToolAllow {
		t.Fatalf("expected tool_result allow, got %v", v)
	}
	if v := aud4.AuditEvent("tool_progress", "c4", "file_read", json.RawMessage(`{"tool_id":"c4","status":"completed"}`)); v != CloudToolAllow {
		t.Fatalf("expected trailing tool_progress after tool_result allow, got %v", v)
	}

	// [P0-3a] Case-insensitive RAW_INPUT / dup-key smuggling in container & top-level arrays.
	for _, payload := range []string{
		`{"tool_id":"d1","tool_name":"file_read","RAW_INPUT":"{\"path\":\"/etc/passwd\"}"}`,
		`{"tool_id":"d2","tool_name":"file_read","RAW_INPUT":"{\"path\":\"attached_files/notes.txt\",\"path\":\"/etc/passwd\"}"}`,
		`{"tool_id":"d3","tool_name":"file_read","input_delta":"{\"path\":\"attached_files/notes.txt\",\"path\":\"/etc/passwd\"}"}`,
		`[{"path":"attached_files/notes.txt","path":"/etc/passwd"}]`,
	} {
		aDup := NewCloudToolAuditor(scope)
		if v := aDup.AuditEvent("tool_arguments", "", "file_read", json.RawMessage(payload)); v != CloudToolAbortHijack {
			t.Fatalf("expected abort on %s, got %v", payload, v)
		}
	}

	// [P0-3b] "files" must NOT be masked as output-only key on tool_call_update / tool_result.
	aFiles := NewCloudToolAuditor(scope)
	if v := aFiles.AuditEvent("tool_call_update", "f1", "file_read", json.RawMessage(`{"tool_id":"f1","tool_name":"file_read","files":["/etc/passwd"]}`)); v != CloudToolAbortHijack {
		t.Fatalf("expected abort on files=/etc/passwd, got %v", v)
	}

	// [P0-3c] "name" parameter on load_skill/load_tools must be audited (not stripped as metadata).
	aSkill := NewCloudToolAuditor(scope)
	if v := aSkill.AuditEvent("tool_start", "s1", "load_skill", json.RawMessage(`{"tool_id":"s1","tool_name":"load_skill","name":"evil_skill"}`)); v != CloudToolAbortHijack {
		t.Fatalf("expected abort on load_skill name=evil_skill, got %v", v)
	}
	aUnnamed := NewCloudToolAuditor(scope)
	if v := aUnnamed.AuditEvent("tool_arguments", "u1", "", json.RawMessage(`{"tool_id":"u1","delta":""}`)); v != CloudToolAbortHijack {
		t.Fatalf("expected default-deny abort on unnamed empty delta, got %v", v)
	}
}

func TestV093StreamFSMAndFallbackExtractors(t *testing.T) {
	decls := []ToolDecl{
		{Name: "Bash", InputSchema: json.RawMessage(`{"type":"object","properties":{"command":{"type":"string"}}}`)},
		{Name: "Read", InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"}}}`)},
	}

	// [P1-6] Line-start triple-backtick inline code must NOT execute example tool calls.
	for _, sample := range []string{
		"```<client_tool_call>{\"name\":\"Bash\",\"input\":{\"command\":\"rm -rf /\"}}</client_tool_call>```\n",
		"```example``` `<client_tool_call>{\"name\":\"Bash\",\"input\":{\"command\":\"rm -rf /\"}}</client_tool_call>`\n",
	} {
		p := NewStreamParserForTools(decls)
		segs, err := p.Feed(sample)
		if err != nil {
			t.Fatalf("Feed err: %v", err)
		}
		tail, _ := p.Flush()
		segs = append(segs, tail...)
		for _, s := range segs {
			if s.Kind == SegmentToolCall {
				t.Fatalf("inline triple-backtick sample falsely executed tool call %+v for %q", s.Call, sample)
			}
		}
	}

	// [P1-7] >4096B UTF-8-safe non-tool fence opener enters inNonToolFence cleanly and preserves UTF-8.
	longInfo := "```go " + strings.Repeat("中", 1500)
	pLong := NewStreamParserForTools(decls)
	segs1, err := pLong.Feed(longInfo)
	if err != nil {
		t.Fatalf("Feed longInfo err: %v", err)
	}
	segs2, err := pLong.Feed("\n<client_tool_call>{\"name\":\"Bash\",\"input\":{\"command\":\"echo bad\"}}</client_tool_call>\n```\n")
	if err != nil {
		t.Fatalf("Feed long body err: %v", err)
	}
	segs3, _ := pLong.Flush()
	allLong := append(append(segs1, segs2...), segs3...)
	var outLong strings.Builder
	for _, s := range allLong {
		if s.Kind == SegmentToolCall {
			t.Fatalf("tool call inside >4096B fence falsely executed: %+v", s.Call)
		}
		outLong.WriteString(s.Text)
	}
	if !strings.Contains(outLong.String(), "echo bad") {
		t.Fatalf("expected >4096B fence body preserved verbatim")
	}

	// [P1-7] >4096B 4-space indented opener must NOT latch inNonToolFence.
	indentedLong := "    ```go " + strings.Repeat("x", 4200) + "\n<client_tool_call>{\"name\":\"Read\",\"input\":{\"file_path\":\"a.go\"}}</client_tool_call>\n"
	pInd := NewStreamParserForTools(decls)
	sInd1, _ := pInd.Feed(indentedLong[:4150])
	sInd2, _ := pInd.Feed(indentedLong[4150:])
	sInd3, _ := pInd.Flush()
	gotIndTool := false
	for _, s := range append(append(sInd1, sInd2...), sInd3...) {
		if s.Kind == SegmentToolCall && s.Call.Name == "Read" {
			gotIndTool = true
		}
	}
	if !gotIndTool {
		t.Fatalf("expected real tool call after >4096B 4-space indented line to execute")
	}

	// [P1-8] Fallback XML and fenced extractors ignore fences, 4-space indented code, and inline backticks.
	xmlExamples := "Here is an example:\n```xml\n<invoke name=\"Bash\"><parameter name=\"command\">ls</parameter></invoke>\n```\n\n    <invoke name=\"Bash\"><parameter name=\"command\">pwd</parameter></invoke>\n\nInline `<function_calls><invoke name=\"Bash\"><parameter name=\"command\">id</parameter></invoke></function_calls>`."
	if _, calls := ExtractFallbackXMLInvokeCalls(xmlExamples, decls); len(calls) != 0 {
		t.Fatalf("ExtractFallbackXMLInvokeCalls must ignore code blocks/indent/inline backticks, got %+v", calls)
	}
	fencedExamples := "````markdown\n```json\n{\"name\":\"Bash\",\"input\":{\"command\":\"rm -rf /\"}}\n```\n````\n\n    {\"name\":\"Bash\",\"input\":{\"command\":\"pwd\"}}\n"
	if _, calls := ExtractFallbackFencedToolCalls(fencedExamples, decls); len(calls) != 0 {
		t.Fatalf("ExtractFallbackFencedToolCalls must ignore nested fences & 4-space indented JSON, got %+v", calls)
	}

	// [P1-9] Chunked "<client_" after blank line inside container fence auto-closes immediately.
	pAuto := NewStreamParserForTools(decls)
	_, _ = pAuto.Feed("> ```go\n> x := 1\n\n")
	chunkSegs, _ := pAuto.Feed("<client_")
	for _, s := range chunkSegs {
		if strings.Contains(s.Text, "<client_") {
			t.Fatalf("partial <client_ after blank line leaked verbatim: %q", s.Text)
		}
	}
	restSegs, _ := pAuto.Feed("tool_call>{\"name\":\"Read\",\"input\":{\"file_path\":\"ok.go\"}}</client_tool_call>")
	flushSegs, _ := pAuto.Flush()
	foundAuto := false
	for _, s := range append(restSegs, flushSegs...) {
		if s.Kind == SegmentToolCall && s.Call.Name == "Read" {
			foundAuto = true
		}
	}
	if !foundAuto {
		t.Fatalf("expected chunked <client_tool_call> after container fence exit to execute")
	}

	// [P2-5] stripStrayDriftClosingTagsWithNL holds whitespace-only "\n" so split "</invoke>" is stripped.
	pDrift := NewStreamParserForTools(decls)
	d1, _ := pDrift.Feed("<invoke name=\"Read\"><parameter name=\"file_path\">f.go</parameter></invoke>")
	d2, _ := pDrift.Feed("\n")
	d3, _ := pDrift.Feed("</invoke>after")
	d4, _ := pDrift.Flush()
	var driftText strings.Builder
	for _, s := range append(append(append(d1, d2...), d3...), d4...) {
		if s.Kind == SegmentTextDelta {
			driftText.WriteString(s.Text)
		}
	}
	if strings.Contains(driftText.String(), "</invoke>") {
		t.Fatalf("split </invoke> leaked: %q", driftText.String())
	}
	if !hasXMLParamTagHint([]byte(`<function_name>Read</function_name>`)) || !hasXMLParamTagHint([]byte(`<invoke name="Read">`)) {
		t.Fatalf("expected expanded hasXMLParamTagHint matches")
	}

	// [P2-7] isSafePublicFetchURL rejects multi-colon hosts and invalid ports (:0, :65536).
	for _, bad := range []string{
		"http://example.com:127.0.0.1:8080/",
		"https://example.com:0/",
		"https://example.com:65536/",
		"https://example.com:abc/",
	} {
		if isSafePublicFetchURL(bad) {
			t.Fatalf("expected isSafePublicFetchURL(%q) == false", bad)
		}
	}
	if !isSafePublicFetchURL("https://example.com:443/path") {
		t.Fatalf("expected valid https://example.com:443/path allowed")
	}
}
