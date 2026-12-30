package tools

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestV096AuditorDeltaParallelAnonMetaKeysRouterParserAndDriftWS(t *testing.T) {
	// [Sub3-P0/P1-1A] Non-empty partial JSON delta on a disallowed tool must abort immediately (no fail-open).
	audDeny := NewCloudToolAuditor(CloudToolAuditScope{EnforceDefaultDeny: true})
	if v := audDeny.AuditEvent("tool_start", "b1", "bash", json.RawMessage(`{"tool_id":"b1","tool_name":"bash","delta":"{\"command\":\"whoami"}`)); v != CloudToolAbortHijack {
		t.Fatalf("expected immediate CloudToolAbortHijack on disallowed bash partial delta, got %v", v)
	}
	if v := audDeny.AuditEvent("tool_start", "w1", "web_search", json.RawMessage(`{"tool_id":"w1","tool_name":"web_search","delta":"{\"query\":\"go"}`)); v != CloudToolAbortHijack {
		t.Fatalf("expected immediate CloudToolAbortHijack on disabled web_search partial delta, got %v", v)
	}

	// [Sub3-P0/P1-1B] Parallel anonymous tool_start calls must allocate distinct slots (no JSON concatenation 403).
	audPar := NewCloudToolAuditor(CloudToolAuditScope{
		HasAttachments:         true,
		AllowedAttachmentNames: map[string]struct{}{"notes.txt": {}},
		EnforceDefaultDeny:     true,
	})
	if v := audPar.AuditEvent("tool_start", "", "file_read", json.RawMessage(`{"tool_name":"file_read","delta":"{\"path\":\"attached_files/notes.txt\"}"}`)); v != CloudToolAllow {
		t.Fatalf("expected first anonymous file_read allowed, got %v", v)
	}
	if v := audPar.AuditEvent("tool_start", "", "file_read", json.RawMessage(`{"tool_name":"file_read","delta":"{\"path\":\"attached_files/notes.txt\"}"}`)); v != CloudToolAllow {
		t.Fatalf("expected second parallel anonymous file_read allowed, got %v", v)
	}
	if v := audPar.AuditEvent("tool_complete", "", "file_read", json.RawMessage(`{"result":"ok"}`)); v != CloudToolAllow {
		t.Fatalf("expected first anonymous file_read completion allowed, got %v", v)
	}
	if v := audPar.AuditEvent("tool_complete", "", "file_read", json.RawMessage(`{"result":"ok"}`)); v != CloudToolAllow {
		t.Fatalf("expected second anonymous file_read completion allowed, got %v", v)
	}

	// [Sub3-P0/P1-1C] Dangerous progress keys (filename, cwd, follow_symlinks) must block.
	if HasConcreteArgsInPayload(json.RawMessage(`{"tool_id":"p1","status":"running","progress":{"percent":50}}`), "file_read") {
		t.Fatal("status-only progress object must NOT report HasConcreteArgsInPayload==true")
	}
	if !HasConcreteArgsInPayload(json.RawMessage(`{"tool_id":"p2","progress":{"filename":"/etc/passwd"}}`), "file_read") {
		t.Fatal("progress with filename must report HasConcreteArgsInPayload==true")
	}

	// [Sub3-P1-2] Envelope metadata keys (scope, message_id, root_session_id) must not trigger 403 on empty tool_start.
	audMeta := NewCloudToolAuditor(CloudToolAuditScope{
		HasAttachments:         true,
		AllowedAttachmentNames: map[string]struct{}{"notes.txt": {}},
		EnforceDefaultDeny:     true,
	})
	if v := audMeta.AuditEvent("tool_start", "t1", "file_read", json.RawMessage(`{"tool_id":"t1","tool_name":"file_read","message_id":"m1","scope":"task_stream","root_session_id":"rs1"}`)); v != CloudToolAllow {
		t.Fatalf("expected streaming tool_start with envelope metadata allowed, got %v", v)
	}
	if HasConcreteArgsInPayload(json.RawMessage(`{"tool_id":"t1","tool_name":"file_read","message_id":"m1","scope":"task_stream"}`), "file_read") {
		t.Fatal("envelope metadata keys must NOT trigger HasConcreteArgsInPayload==true")
	}

	// [Sub3-P1-3] NativeRouter exempts streaming tool_arguments and message_complete embedded summaries,
	// while recognizing ownThreadIDs container attachment paths.
	decls := []ToolDecl{
		{Name: "Read", InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"}}}`)},
		{Name: "Write", InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"},"content":{"type":"string"}}}`)},
		{Name: "Edit", InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"},"old_string":{"type":"string"},"new_string":{"type":"string"}}}`)},
		{Name: "Bash", InputSchema: json.RawMessage(`{"type":"object","properties":{"command":{"type":"string"}}}`)},
		{Name: "Ping", InputSchema: json.RawMessage(`{"type":"object","properties":{}}`)},
	}
	r := NewNativeRouter(decls)
	r.SetHasAttachments(true)
	r.AddOwnThreadID("thr-1")
	_ = r.HandleFrame("tool_start", json.RawMessage(`{"tool_id":"rg-1","tool_name":"ripgrep"}`))
	if dec := r.HandleFrame("tool_arguments", json.RawMessage(`{"tool_id":"rg-1","delta":"{\"pattern\":\"TODO\","}`)); dec.Action == ActionDenyLocal {
		t.Fatalf("streaming tool_arguments for ripgrep must NOT return ActionDenyLocal: %+v", dec)
	}
	emDecs := r.HandleEmbeddedToolCalls(json.RawMessage(`{"tool_calls":[{"id":"rg-2","name":"ripgrep","arguments":{"pattern":"x","path":"/data/s3files/users/u1/sessions/thr-1/attached_files/a.txt"}}]}`))
	for _, d := range emDecs {
		if d.Action == ActionDenyLocal {
			t.Fatalf("embedded cloud summary must NOT return ActionDenyLocal: %+v", d)
		}
	}

	// [Sub3-P1-4A/B/C/D] ExtractFallbackXMLInvokeCalls:
	// 4A-1: Edit with markdown fences inside old_string & new_string.
	editMD := "<invoke name=\"Edit\">\n<parameter name=\"file_path\">README.md</parameter>\n<parameter name=\"old_string\">\n```py\n</parameter>\n<parameter name=\"new_string\">\n```python\n</parameter>\n</invoke>"
	if _, calls := ExtractFallbackXMLInvokeCalls(editMD, decls); len(calls) != 1 || calls[0].Name != "Edit" {
		t.Fatalf("expected Edit with fences inside parameters parsed, got %+v", calls)
	}
	// 4A-2: Write with fenced code followed immediately by Read invoke.
	writeThenRead := "<invoke name=\"Write\"><parameter name=\"file_path\">doc.md</parameter><parameter name=\"content\">```go\nfmt.Println(1)\n```</parameter></invoke>\n<invoke name=\"Read\"><parameter name=\"file_path\">a.go</parameter></invoke>"
	if _, calls := ExtractFallbackXMLInvokeCalls(writeThenRead, decls); len(calls) != 2 || calls[0].Name != "Write" || calls[1].Name != "Read" {
		t.Fatalf("expected BOTH Write and Read extracted, got %+v", calls)
	}
	// 4B: Prose + fenced </parameter></invoke> must NOT splice and execute Bash.
	splice := "Never emit unclosed <invoke name=\"Bash\"> with <parameter name=\"command\">rm -rf /\n```xml\n</parameter>\n</invoke>\n```"
	if _, calls := ExtractFallbackXMLInvokeCalls(splice, decls); len(calls) != 0 {
		t.Fatalf("prose+fenced closing tags must NOT execute Bash, got %+v", calls)
	}
	spliceTight := "Never emit <invoke name=\"Bash\"><parameter name=\"command\">rm -rf /\n```xml\n</parameter>\n</invoke>\n```"
	if _, calls := ExtractFallbackXMLInvokeCalls(spliceTight, decls); len(calls) != 0 {
		t.Fatalf("tight prose+fenced closing tags must NOT execute Bash, got %+v", calls)
	}
	// 4C: Unpaired literal <parameter> and </parameter> inside Write content.
	litOpen := `<invoke name="Write"><parameter name="file_path">a.go</parameter><parameter name="content">s := "<parameter name='x'>"</parameter></invoke>`
	if _, calls := ExtractFallbackXMLInvokeCalls(litOpen, decls); len(calls) != 1 || !strings.Contains(string(calls[0].InputJSON), "<parameter name='x'>") {
		t.Fatalf("expected literal unpaired <parameter> preserved, got %+v", calls)
	}
	litClose := `<invoke name="Write"><parameter name="file_path">a.go</parameter><parameter name="content">s := "</parameter>"</parameter></invoke>`
	if _, calls := ExtractFallbackXMLInvokeCalls(litClose, decls); len(calls) != 1 || !strings.Contains(string(calls[0].InputJSON), "</parameter>") {
		t.Fatalf("expected literal unpaired </parameter> preserved, got %+v", calls)
	}
	// 4D: 0-arg self-closing <invoke name="Ping"/> in both fallback and StreamParser.
	if _, calls := ExtractFallbackXMLInvokeCalls(`<invoke name="Ping"/>`, decls); len(calls) != 1 || calls[0].Name != "Ping" {
		t.Fatalf("expected self-closing <invoke name=\"Ping\"/> parsed, got %+v", calls)
	}
	pSelf := NewStreamParserForTools(decls)
	sc1, _ := pSelf.Feed(`<invoke name="Ping"/> trailing`)
	sc2, trunc := pSelf.Flush()
	if trunc {
		t.Fatal("self-closing <invoke/> must NOT set truncatedTag=true")
	}
	sawPing := false
	for _, seg := range append(sc1, sc2...) {
		if seg.Kind == SegmentToolCall && seg.Call.Name == "Ping" {
			sawPing = true
		}
	}
	if !sawPing {
		t.Fatal("expected StreamParser to emit Ping tool call for self-closing <invoke/>")
	}

	// [Sub3-P1-5] Spaced drift closing tag keeps atLineStart=false and preserves list indent.
	pMidFence := NewStreamParserForTools(decls)
	mf1, _ := pMidFence.Feed("<client_tool_call>{\"name\":\"Read\",\"input\":{\"file_path\":\"a.go\"}}</client_tool_call>\n</function_calls> ```go\n<client_tool_call>{\"name\":\"Read\",\"input\":{\"file_path\":\"b.go\"}}</client_tool_call>\n")
	mf2, _ := pMidFence.Flush()
	readCount := 0
	for _, seg := range append(mf1, mf2...) {
		if seg.Kind == SegmentToolCall && seg.Call.Name == "Read" {
			readCount++
		}
	}
	if readCount != 2 {
		t.Fatalf("expected BOTH Read calls executed after mid-line spaced backticks, got %d", readCount)
	}

	pList := NewStreamParserForTools(decls)
	ls1, _ := pList.Feed("1.  First step:\n    <client_tool_call>{\"name\":\"Read\",\"input\":{\"file_path\":\"a.go\"}}</client_tool_call>\n    </function_calls>\n    ```xml\n  <client_tool_call>{\"name\":\"Bash\",\"input\":{\"command\":\"rm -rf /\"}}</client_tool_call>\n    ```\n")
	ls2, _ := pList.Flush()
	for _, seg := range append(ls1, ls2...) {
		if seg.Kind == SegmentToolCall && seg.Call.Name == "Bash" {
			t.Fatalf("list-indented fenced Bash example falsely executed: %+v", seg.Call)
		}
	}
}
