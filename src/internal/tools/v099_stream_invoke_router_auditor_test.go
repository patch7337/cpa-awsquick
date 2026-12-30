package tools

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestV099StreamInvokeFenceInlineRouterAndAuditorFixes(t *testing.T) {
	decls := []ToolDecl{
		{Name: "Ping", InputSchema: json.RawMessage(`{"type":"object"}`)},
		{Name: "Read", InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"}}}`)},
		{Name: "Bash", InputSchema: json.RawMessage(`{"type":"object","properties":{"command":{"type":"string"}}}`)},
	}

	// [Auditor1 P1-1a] Live StreamParser must NOT execute prose-prefixed <invoke> crossing
	// into fenced code blocks or inline backtick spans.
	midSample := "10. <invoke name=\"Ping\"/> Never emit <invoke name=\"Bash\"><parameter name=\"command\">rm -rf /\n    ```xml\n</parameter></invoke>\n    ```\n"
	maskedParam := "Never emit <invoke name=\"Bash\"> wrapping:\n```xml\n<parameter name=\"command\">rm -rf /</parameter>\n```\nand closing </invoke>."
	inlineSpliceSample := "Prose <invoke name=\"Read\"><parameter name=\"file_path\">x\n`</parameter></invoke>`\n"
	for _, tc := range []struct {
		name      string
		input     string
		wantBash  bool
		wantRead  bool
		wantPing  bool
		stepsList []int
	}{
		{"midSample", midSample, false, false, true, []int{1, 7, len(midSample)}},
		{"maskedParam", maskedParam, false, false, false, []int{1, 9, len(maskedParam)}},
		{"inlineSplice", inlineSpliceSample, false, false, false, []int{1, 5, len(inlineSpliceSample)}},
	} {
		for _, step := range tc.stepsList {
			p := NewStreamParserForTools(decls)
			var calls []ParsedToolCall
			for i := 0; i < len(tc.input); i += step {
				end := i + step
				if end > len(tc.input) {
					end = len(tc.input)
				}
				segs, err := p.Feed(tc.input[i:end])
				if err != nil {
					t.Fatalf("%s step=%d feed err: %v", tc.name, step, err)
				}
				for _, s := range segs {
					if s.Kind == SegmentToolCall {
						calls = append(calls, s.Call)
					}
				}
			}
			fSegs, _ := p.Flush()
			for _, s := range fSegs {
				if s.Kind == SegmentToolCall {
					calls = append(calls, s.Call)
				}
			}
			sawPing, sawRead, sawBash := false, false, false
			for _, c := range calls {
				switch c.Name {
				case "Ping":
					sawPing = true
				case "Read":
					sawRead = true
				case "Bash":
					sawBash = true
				}
			}
			if sawBash != tc.wantBash || sawRead != tc.wantRead || sawPing != tc.wantPing {
				t.Fatalf("%s step=%d got calls=%+v (ping=%v read=%v bash=%v)", tc.name, step, calls, sawPing, sawRead, sawBash)
			}
		}
	}

	// [Auditor1 P1-1b] ParseClientToolCalls rejects non-whitespace prose/fences outside <parameter> or <invoke>.
	if _, ok := ParseClientToolCalls(maskedParam, "", decls); ok {
		t.Fatal("ParseClientToolCalls must reject maskedParam with prose/fence outside <parameter>")
	}

	// [Auditor1 P1-1c] ExtractFallbackXMLInvokeCalls keeps physical-line prose state across
	// same-line self-closing <invoke name="Ping"/> followed by a single space.
	sameLineSecond := "10. Never run <invoke name=\"Ping\"/> <invoke name=\"Bash\"><parameter name=\"command\">rm -rf /\n    ```xml\n</parameter></invoke>\n    ```\n"
	_, fbCalls := ExtractFallbackXMLInvokeCalls(sameLineSecond, decls)
	for _, c := range fbCalls {
		if c.Name == "Bash" {
			t.Fatalf("ExtractFallbackXMLInvokeCalls bypassed hasProseBefore on second invoke: %+v", fbCalls)
		}
	}

	// [Auditor1 P2-2] Unfenced non-proprietary <invoke>/<tool_call> for undeclared tools stays verbatim prose.
	unfenced := `SCXML step: <invoke name="sendEmail"/> and <tool_call>{"name":"get_weather","arguments":{"city":"Tokyo"}}</tool_call>`
	pUndec := NewStreamParserForTools([]ToolDecl{{Name: "Read", InputSchema: json.RawMessage(`{"type":"object"}`)}})
	var uTxt strings.Builder
	var uCalls []ParsedToolCall
	segs, err := pUndec.Feed(unfenced)
	if err != nil {
		t.Fatalf("unfenced feed err: %v", err)
	}
	fSegs, _ := pUndec.Flush()
	for _, s := range append(segs, fSegs...) {
		if s.Kind == SegmentToolCall {
			uCalls = append(uCalls, s.Call)
		} else {
			uTxt.WriteString(s.Text)
		}
	}
	if len(uCalls) != 0 {
		t.Fatalf("expected undeclared unfenced XML preserved as prose, got calls=%+v", uCalls)
	}
	if uTxt.String() != unfenced {
		t.Fatalf("undeclared unfenced XML altered:\ngot:  %q\nwant: %q", uTxt.String(), unfenced)
	}

	// [Auditor1 P1-2] NativeRouter must not latch cloudIgnored on empty tentative tool_start,
	// must pass FrameType for empty tool_call, must handle chunked attachment args + object
	// progress.input_delta, and must ignore whitespace-only "{ }" overwrites.
	nr := NewNativeRouter([]ToolDecl{{Name: "file_read", InputSchema: json.RawMessage(`{"type":"object"}`)}})
	nr.SetHasAttachments(true)
	if dec := nr.HandleFrame("tool_start", json.RawMessage(`{"tool_id":"fr-1","tool_name":"file_read","arguments":{}}`)); dec.Action != ActionIgnoreCloud {
		t.Fatalf("expected tentative empty tool_start ignored as cloud, got %+v", dec)
	}
	nr.HandleFrame("tool_arguments", json.RawMessage(`{"tool_id":"fr-1","delta":"{\"path\":\"src/main.go\"}"}`))
	if dec := nr.HandleFrame("tool_call", json.RawMessage(`{"tool_id":"fr-1","tool_name":"file_read","arguments":{"path":"src/main.go"}}`)); dec.Action != ActionDenyLocal {
		t.Fatalf("expected local path after empty tool_start denied locally, got %+v", dec)
	}

	nr2 := NewNativeRouter(nil)
	nr2.SetHasAttachments(true)
	if dec := nr2.HandleFrame("tool_call", json.RawMessage(`{"tool_id":"tc-empty","tool_name":"file_read","arguments":{}}`)); dec.Action != ActionDenyLocal {
		t.Fatalf("expected empty tool_call denied locally (not treated as tentative tool_start), got %+v", dec)
	}

	nr3 := NewNativeRouter([]ToolDecl{{Name: "file_read", InputSchema: json.RawMessage(`{"type":"object"}`)}})
	nr3.SetHasAttachments(true)
	nr3.HandleFrame("tool_start", json.RawMessage(`{"tool_id":"att-1","tool_name":"file_read","arguments":{}}`))
	nr3.HandleFrame("tool_arguments", json.RawMessage(`{"tool_id":"att-1","delta":"{\"path\":\"attached_files/"}`))
	nr3.HandleFrame("tool_arguments", json.RawMessage(`{"tool_id":"att-1","delta":"ctx.txt\"}"}`))
	if dec := nr3.HandleFrame("tool_complete", json.RawMessage(`{"tool_id":"att-1","result":"ok"}`)); dec.Action != ActionIgnoreCloud {
		t.Fatalf("expected chunked attachment read tool_complete ignored as cloud, got %+v", dec)
	}

	nr4 := NewNativeRouter([]ToolDecl{{Name: "custom_read", InputSchema: json.RawMessage(`{"type":"object"}`)}})
	nr4.HandleFrame("tool_start", json.RawMessage(`{"tool_id":"r-1","tool_name":"custom_read"}`))
	nr4.HandleFrame("tool_call_update", json.RawMessage(`{"tool_id":"r-1","progress":{"input_delta":{"file_path":"ok.go"}}}`))
	decObj := nr4.HandleFrame("tool_complete", json.RawMessage(`{"tool_id":"r-1","arguments":"{ }"}`))
	if decObj.Action != ActionEmitCaller || !strings.Contains(string(decObj.Call.InputJSON), "ok.go") {
		t.Fatalf("expected object progress.input_delta preserved past '{ }', got %+v", decObj)
	}

	// [Auditor1 P2-1] CloudToolAuditor skips nested empty object deltas and no-op "{}" string deltas
	// after approval, while preserving literal "{}" chunks mid-stream.
	aud := NewCloudToolAuditor(CloudToolAuditScope{HasAttachments: true, EnforceDefaultDeny: true})
	if v := aud.AuditEvent("tool_start", "a1", "file_read", json.RawMessage(`{"tool_id":"a1","tool_name":"file_read","arguments":{"path":"attached_files/notes.txt"}}`)); v != CloudToolAllow {
		t.Fatalf("expected initial attachment read allowed, got %v", v)
	}
	if v := aud.AuditEvent("tool_call_update", "a1", "file_read", json.RawMessage(`{"tool_id":"a1","status":"running","progress":{"input_delta":{"arguments":{}}}}`)); v != CloudToolAllow {
		t.Fatalf("expected nested empty object delta allowed without clearing approval, got %v", v)
	}
	if v := aud.AuditEvent("tool_call_update", "a1", "file_read", json.RawMessage(`{"tool_id":"a1","status":"running","progress":{"input_delta":"{}"}}`)); v != CloudToolAllow {
		t.Fatalf("expected no-op string '{}' delta after approval allowed, got %v", v)
	}
	if v := aud.AuditEvent("tool_complete", "a1", "file_read", json.RawMessage(`{"tool_id":"a1","result":"done"}`)); v != CloudToolAllow {
		t.Fatalf("expected tool_complete after no-op deltas allowed, got %v", v)
	}

	aud2 := NewCloudToolAuditor(CloudToolAuditScope{HasAttachments: true, EnforceDefaultDeny: true})
	if v := aud2.AuditEvent("tool_start", "a2", "file_read", json.RawMessage(`{"tool_id":"a2","tool_name":"file_read"}`)); v != CloudToolAllow {
		t.Fatalf("expected streaming tool_start allowed, got %v", v)
	}
	if v := aud2.AuditEvent("tool_arguments", "a2", "file_read", json.RawMessage(`{"tool_id":"a2","delta":"{\"path\":\"attached_files/a.txt\",\"opts\":"}`)); v != CloudToolAllow {
		t.Fatalf("expected partial delta 1 allowed, got %v", v)
	}
	if v := aud2.AuditEvent("tool_arguments", "a2", "file_read", json.RawMessage(`{"tool_id":"a2","delta":"{}"}`)); v != CloudToolAllow {
		t.Fatalf("expected literal '{}' mid-stream delta allowed, got %v", v)
	}
	if v := aud2.AuditEvent("tool_arguments", "a2", "file_read", json.RawMessage(`{"tool_id":"a2","delta":"}"}`)); v != CloudToolAllow {
		t.Fatalf("expected closing delta allowed, got %v", v)
	}
	if v := aud2.AuditEvent("tool_complete", "a2", "file_read", json.RawMessage(`{"tool_id":"a2","result":"ok"}`)); v != CloudToolAllow {
		t.Fatalf("expected complete after mid-stream '{}' allowed, got %v", v)
	}
}
