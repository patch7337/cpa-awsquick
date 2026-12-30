package tools

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestV098DriftIndentJumpPastBlockNativeRouterAuditorAndFencedXML(t *testing.T) {
	decls := []ToolDecl{
		{Name: "Ping", InputSchema: json.RawMessage(`{"type":"object","properties":{}}`)},
		{Name: "Read", InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"}}}`)},
		{Name: "Bash", InputSchema: json.RawMessage(`{"type":"object","properties":{"command":{"type":"string"}}}`)},
	}

	// [1.2] List-indented chained drift close before tight ```go preserves [List(4)] so
	// indented closing fence closes properly and following real Read tool call executes.
	sample := "1.  <client_tool_call>{\"name\":\"Ping\",\"arguments\":{}}</client_tool_call>\n    </invoke></function_calls>```go\n    x := 1\n    ```\n<client_tool_call>{\"name\":\"Read\",\"arguments\":{\"file_path\":\"a.go\"}}</client_tool_call>\n"
	p := NewStreamParserForTools(decls)
	segs, err := p.Feed(sample)
	if err != nil {
		t.Fatalf("Feed err: %v", err)
	}
	fSegs, _ := p.Flush()
	var gotNames []string
	for _, s := range append(segs, fSegs...) {
		if s.Kind == SegmentToolCall {
			gotNames = append(gotNames, s.Call.Name)
		}
	}
	if len(gotNames) != 2 || gotNames[0] != "Ping" || gotNames[1] != "Read" {
		t.Fatalf("expected Ping then Read after list-indented drift close fence, got %v", gotNames)
	}

	// Protected ```xml example inside list after indented drift close must NOT execute Bash.
	sampleXML := "1.  <client_tool_call>{\"name\":\"Ping\",\"arguments\":{}}</client_tool_call>\n    </function_calls>```xml\n    <client_tool_call>{\"name\":\"Bash\",\"arguments\":{\"command\":\"rm -rf /\"}}</client_tool_call>\n   ```\n"
	pXML := NewStreamParserForTools(decls)
	s1, _ := pXML.Feed(sampleXML)
	s2, _ := pXML.Flush()
	for _, s := range append(s1, s2...) {
		if s.Kind == SegmentToolCall && s.Call.Name == "Bash" {
			t.Fatal("list-indented fenced xml example after drift close falsely executed Bash")
		}
	}

	// [1.3] Mid-line self-closing <invoke name="Ping"/> before prose + unclosed <invoke> entering
	// list-indented fence must preserve physical line start for closesInsideFence.
	midSample := "10. <invoke name=\"Ping\"/> Never emit <invoke name=\"Bash\"><parameter name=\"command\">rm -rf /\n    ```xml\n</parameter></invoke>\n    ```\n"
	_, midCalls := ExtractFallbackXMLInvokeCalls(midSample, decls)
	for _, c := range midCalls {
		if c.Name == "Bash" {
			t.Fatalf("mid-line jumpPastBlock bypassed closesInsideFence and executed Bash: %+v", midCalls)
		}
	}

	// [1.4] NativeRouter latches cloudIgnored for file_read attachment reads even when caller
	// declares file_read, and never lets empty {} overwrite accumulated delta args.
	nr := NewNativeRouter([]ToolDecl{
		{Name: "file_read", InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}}}`)},
		{Name: "custom_read", InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"}}}`)},
	})
	nr.SetHasAttachments(true)
	if dec := nr.HandleFrame("tool_start", json.RawMessage(`{"tool_id":"fr-1","tool_name":"file_read","arguments":{"path":"attached_files/ctx.txt"}}`)); dec.Action != ActionIgnoreCloud {
		t.Fatalf("expected file_read start ignored as cloud, got %+v", dec)
	}
	if dec := nr.HandleFrame("tool_complete", json.RawMessage(`{"tool_id":"fr-1","status":"completed","result":"ok"}`)); dec.Action != ActionIgnoreCloud {
		t.Fatalf("expected file_read complete to stay cloudIgnored, got %+v", dec)
	}
	if drained := nr.DrainPendingCallerCalls(); len(drained) != 0 {
		t.Fatalf("expected zero drained caller calls for cloudIgnored file_read, got %+v", drained)
	}

	_ = nr.HandleFrame("tool_start", json.RawMessage(`{"tool_id":"r-1","tool_name":"custom_read","progress":{"argumentsDelta":"{\"file_path\":"}}`))
	_ = nr.HandleFrame("tool_arguments", json.RawMessage(`{"tool_id":"r-1","delta":"\"ok.go\"}"}`))
	_ = nr.HandleFrame("tool_call_update", json.RawMessage(`{"tool_id":"r-1","arguments":{}}`))
	decR := nr.HandleFrame("tool_complete", json.RawMessage(`{"tool_id":"r-1","arguments":"{}"}`))
	if decR.Action != ActionEmitCaller || !strings.Contains(string(decR.Call.InputJSON), "ok.go") {
		t.Fatalf("empty {} placeholder clobbered accumulated delta args: %+v", decR)
	}

	// [1.6] CloudToolAuditor skips empty map delta objects and treats non-empty map deltas as replace.
	aud := NewCloudToolAuditor(CloudToolAuditScope{
		HasAttachments:     true,
		EnforceDefaultDeny: true,
	})
	if v := aud.AuditEvent("tool_start", "a1", "file_read", json.RawMessage(`{"tool_id":"a1","tool_name":"file_read","arguments":{"path":"attached_files/notes.txt"}}`)); v != CloudToolAllow {
		t.Fatalf("expected initial file_read allowed, got %v", v)
	}
	if v := aud.AuditEvent("tool_call_update", "a1", "file_read", json.RawMessage(`{"tool_id":"a1","status":"running","progress":{"input_delta":{}}}`)); v != CloudToolAllow {
		t.Fatalf("expected empty progress.input_delta {} ignored on approved call, got %v", v)
	}
	if v := aud.AuditEvent("tool_call_update", "a1", "file_read", json.RawMessage(`{"tool_id":"a1","progress":{"input_delta":{"path":"attached_files/notes.txt"}}}`)); v != CloudToolAllow {
		t.Fatalf("expected non-empty map input_delta treated as replace, got %v", v)
	}

	// [1.7] Undeclared <tool_call> and <antml:invoke> inside ```xml fence stay verbatim prose.
	undec := "Example:\n```xml\n<tool_call>{\"name\":\"get_weather\",\"arguments\":{\"city\":\"Tokyo\"}}</tool_call>\n```\n"
	pUndec := NewStreamParserForTools([]ToolDecl{{Name: "Read", InputSchema: json.RawMessage(`{"type":"object"}`)}})
	u1, _ := pUndec.Feed(undec)
	u2, _ := pUndec.Flush()
	var textOut strings.Builder
	for _, s := range append(u1, u2...) {
		if s.Kind == SegmentToolCall {
			t.Fatalf("undeclared fenced xml tool falsely emitted: %+v", s.Call)
		}
		textOut.WriteString(s.Text)
	}
	if !strings.Contains(textOut.String(), "get_weather") {
		t.Fatalf("expected undeclared fenced <tool_call> preserved verbatim, got %q", textOut.String())
	}
}
