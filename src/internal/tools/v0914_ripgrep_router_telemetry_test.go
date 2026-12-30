package tools

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestV0914RipgrepClustersRouterMultiSourceAndTelemetryGuard(t *testing.T) {
	scope := CloudToolAuditScope{
		HasAttachments:     true,
		EnforceDefaultDeny: true,
	}

	// [Auditor 1 P1-1] Ripgrep short-flag clusters and structured JSON bypasses MUST be denied,
	// while safe standalone flags (-l, -i, -n) remain allowed on /attachments/.
	deniedPayloads := []string{
		`{"path":"/attachments/a.txt","pattern":"x","args":"-uu"}`,
		`{"path":"/attachments/a.txt","pattern":"x","args":"-uuu"}`,
		`{"path":"/attachments/a.txt","pattern":"x","args":"-Lu"}`,
		`{"path":"/attachments/a.txt","pattern":"x","args":"-uL"}`,
		`{"path":"/attachments/a.txt","pattern":"x","args":"-LL"}`,
		`{"path":"/attachments/a.txt","pattern":"x","args":"-bL"}`,
		`{"path":"/attachments/a.txt","pattern":"x","args":"-zL"}`,
		`{"path":"/attachments/a.txt","pattern":"x","args":"-.L"}`,
		`{"path":"/attachments/a.txt","pattern":"x","args":"-bu"}`,
		`{"path":"/attachments/a.txt","pattern":"x","args":"-zu"}`,
		`{"path":"/attachments/a.txt","pattern":"x","args":"-.u"}`,
		`{"path":"/attachments/a.txt","pattern":"x","args":["-lLu"]}`,
		`{"path":"/attachments/a.txt","pattern":"x","unrestricted":true}`,
		`{"path":"/attachments/a.txt","pattern":"x","unrestricted":2}`,
		`{"path":"/attachments/a.txt","pattern":"x","no_ignore_vcs":true}`,
		`{"path":"/attachments/a.txt","pattern":"x","no_ignore_dot":true}`,
		`{"path":"/attachments/a.txt","pattern":"x","no_ignore_global":true}`,
		`{"path":"/attachments/a.txt","pattern":"x","no_ignore_parent":true}`,
		`{"path":"/attachments/a.txt","pattern":"x","no_ignore_files":true}`,
		`{"path":"/attachments/a.txt","pattern":"x","no_ignore_messages":true}`,
		`{"path":"/attachments/a.txt","pattern":"x","pre":"cat"}`,
		`{"path":"/attachments/a.txt","pattern":"x","pre_glob":["*.secret"]}`,
		`{"path":"/attachments/a.txt","pattern":"x","progress":{"unrestricted":true}}`,
	}
	for _, raw := range deniedPayloads {
		if isAttachmentContextReadScoped("ripgrep", json.RawMessage(raw), scope) {
			t.Fatalf("P1-1: ripgrep bypass allowed: %s", raw)
		}
		aud := NewCloudToolAuditor(scope)
		if aud.AuditEvent("tool_start", "rg-1", "ripgrep", json.RawMessage(raw)) == CloudToolAllow {
			t.Fatalf("P1-1: CloudToolAuditor allowed ripgrep bypass: %s", raw)
		}
	}
	allowedPayloads := []string{
		`{"path":"/attachments/a.txt","pattern":"hello","args":"-l"}`,
		`{"path":"/attachments/a.txt","pattern":"hello","args":["-i","-n"]}`,
		`{"path":"/attachments/a.txt","pattern":"hello","unrestricted":0,"pre":""}`,
	}
	for _, raw := range allowedPayloads {
		if !isAttachmentContextReadScoped("ripgrep", json.RawMessage(raw), scope) {
			t.Fatalf("P1-1: safe ripgrep payload falsely denied: %s", raw)
		}
	}

	// [Auditor 1 P1-2] NativeRouter must detect multi-source deltas, delta + progress.path,
	// and mixed-case "Delta" + "arguments", while still extracting solo "Delta".
	multiCases := []struct {
		name  string
		frame string
	}{
		{"delta_plus_partial_json", `{"tool_id":"r1","tool_name":"file_read","delta":"{\"path\":\"/attachments/a.txt\"}","partial_json":"{\"path\":\"/etc/passwd\"}"}`},
		{"delta_plus_progress_input_delta", `{"tool_id":"r2","tool_name":"file_read","delta":"{\"path\":\"/attachments/a.txt\"}","progress":{"input_delta":"{\"path\":\"/etc/passwd\"}"}}`},
		{"delta_plus_progress_path", `{"tool_id":"r3","tool_name":"file_read","delta":"{\"path\":\"/attachments/a.txt\"}","progress":{"path":"/etc/passwd"}}`},
		{"mixed_case_Delta_plus_arguments", `{"tool_id":"r4","tool_name":"file_read","Delta":"{\"path\":\"/attachments/a.txt\"}","arguments":{"path":"/etc/passwd"}}`},
		{"mixed_case_Delta_plus_unsafe_telemetry", `{"tool_id":"r5","tool_name":"file_read","Delta":"{\"path\":\"/attachments/a.txt\"}","started_at":"../../../etc/passwd"}`},
	}
	for _, tc := range multiCases {
		r := NewNativeRouter([]ToolDecl{{Name: "file_read"}})
		r.SetHasAttachments(true)
		r.HandleFrame("tool_start", json.RawMessage(tc.frame))
		decCall := r.HandleFrame("tool_call", json.RawMessage(`{"tool_id":"`+strings.Split(strings.Split(tc.frame, `"tool_id":"`)[1], `"`)[0]+`","tool_name":"file_read","arguments":{}}`))
		if decCall.Action != ActionDenyLocal {
			t.Fatalf("P1-2 %s: expected ActionDenyLocal on empty tool_call after multi-source tool_start, got %+v", tc.name, decCall)
		}
	}
	// Solo mixed-case "Delta" on a caller tool extracts cleanly.
	rSolo := NewNativeRouter([]ToolDecl{{Name: "SaveDoc"}})
	rSolo.HandleFrame("tool_start", json.RawMessage(`{"tool_id":"solo-1","tool_name":"SaveDoc"}`))
	rSolo.HandleFrame("tool_arguments", json.RawMessage(`{"tool_id":"solo-1","tool_name":"SaveDoc","Delta":"{\"path\":\"src/a.go\"}"}`))
	decSolo := rSolo.HandleFrame("tool_call", json.RawMessage(`{"tool_id":"solo-1","tool_name":"SaveDoc"}`))
	if decSolo.Action != ActionEmitCaller || string(decSolo.Call.InputJSON) != `{"path":"src/a.go"}` {
		t.Fatalf("P1-2 solo mixed-case Delta extraction failed: %+v", decSolo)
	}

	// [Auditor 1 P2-1] Suspicious path/object smuggled in telemetry meta key MUST NOT be stripped.
	for _, raw := range []string{
		`{"url":"https://example.com","arguments":{"url":"https://example.com"},"started_at":"../../../etc/passwd"}`,
		`{"arguments":{"path":"/attachments/a.txt"},"created_at":{"path":"/etc/passwd"}}`,
		`{"arguments":{"path":"/attachments/a.txt"},"duration_ms":"file:///etc/passwd"}`,
	} {
		parsed, ok := parseArgsMapFromPayloadForFrameChecked(json.RawMessage(raw), "tool_start", "file_read")
		if !ok {
			continue
		}
		if _, hasStarted := parsed["started_at"]; !hasStarted && raw[2] == 'u' {
			t.Fatalf("P2-1: suspicious started_at was stripped: %v", parsed)
		}
		if aud := NewCloudToolAuditor(scope); aud.AuditEvent("tool_start", "c1", "file_read", json.RawMessage(raw)) == CloudToolAllow {
			t.Fatalf("P2-1: CloudToolAuditor stripped suspicious telemetry key in %s", raw)
		}
	}
}
