package tools

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestV0916RipgrepHostnameBinNestedMapsAndRouterCI(t *testing.T) {
	scope := CloudToolAuditScope{
		HasAttachments:     true,
		EnforceDefaultDeny: true,
	}

	// [Auditor 1 P1-1] ripgrep --hostname-bin / hostname_bin / hostnamebin and /bin/ /sbin/ /lib/ /lib64/ system dirs.
	p11Denied := []string{
		`{"path":"/attachments/a.txt","pattern":"x","hostname_bin":"/tmp/evil"}`,
		`{"path":"/attachments/a.txt","pattern":"x","hostname-bin":"sh"}`,
		`{"path":"/attachments/a.txt","pattern":"x","hostnamebin":"sh"}`,
		`{"path":"/attachments/a.txt","pattern":"x","--hostname-bin":"sh"}`,
		`{"path":"/attachments/a.txt","pattern":"x","args":"--hostname-bin=sh"}`,
		`{"path":"/attachments/a.txt","pattern":"x","progress":{"hostname_bin":"sh"}}`,
		`{"path":"/attachments/a.txt","pattern":"x","note":"/bin/sh"}`,
		`{"path":"/attachments/a.txt","pattern":"x","note":"/sbin/nologin"}`,
		`{"path":"/attachments/a.txt","pattern":"x","note":"/lib/x86_64-linux-gnu/libc.so.6"}`,
		`{"path":"/attachments/a.txt","pattern":"x","note":"/lib64/ld-linux-x86-64.so.2"}`,
	}
	for _, raw := range p11Denied {
		if isAttachmentContextReadScoped("ripgrep", json.RawMessage(raw), scope) {
			t.Fatalf("P1-1: ripgrep bypass allowed: %s", raw)
		}
		aud := NewCloudToolAuditor(scope)
		if aud.AuditEvent("tool_start", "rg-p11", "ripgrep", json.RawMessage(raw)) == CloudToolAllow {
			t.Fatalf("P1-1: CloudToolAuditor allowed ripgrep bypass: %s", raw)
		}
		nr := NewNativeRouter([]ToolDecl{{Name: "ripgrep"}})
		nr.SetHasAttachments(true)
		nr.HandleFrame("tool_start", json.RawMessage(`{"tool_id":"nr-p11","tool_name":"ripgrep","arguments":`+raw+`}`))
		if dec := nr.HandleFrame("tool_call", json.RawMessage(`{"tool_id":"nr-p11","tool_name":"ripgrep","arguments":{}}`)); dec.Action != ActionDenyLocal {
			t.Fatalf("P1-1: NativeRouter failed to deny dangerous ripgrep on tool_call: %s -> %+v", raw, dec)
		}
	}

	// [Auditor 1 P1-2] Nested map keys inside non-unwrapped containers (options/flags/config)
	// and progress.options / progress.flags protection.
	p12Denied := []struct {
		tool string
		raw  string
	}{
		{"ripgrep", `{"path":"/attachments/a.txt","pattern":"x","options":{"pre":"sh"}}`},
		{"ripgrep", `{"path":"/attachments/a.txt","pattern":"x","flags":{"follow":true}}`},
		{"ripgrep", `{"path":"/attachments/a.txt","pattern":"x","options":{"--follow":true}}`},
		{"ripgrep", `{"path":"/attachments/a.txt","pattern":"x","config":{"--hostname-bin":"sh"}}`},
		{"ripgrep", `{"path":"/attachments/a.txt","pattern":"x","options":{"path":"/etc/passwd"}}`},
		{"file_read", `{"path":"/attachments/a.txt","options":{"path":"/etc/passwd"}}`},
		{"ripgrep", `{"path":"/attachments/a.txt","pattern":"x","progress":{"options":{"no_ignore":true}}}`},
		{"ripgrep", `{"path":"/attachments/a.txt","pattern":"x","progress":{"flags":{"hostname_bin":"sh"}}}`},
	}
	for _, tc := range p12Denied {
		if isAttachmentContextReadScoped(tc.tool, json.RawMessage(tc.raw), scope) {
			t.Fatalf("P1-2: nested bypass allowed for %s: %s", tc.tool, tc.raw)
		}
		aud := NewCloudToolAuditor(scope)
		if aud.AuditEvent("tool_start", "p12", tc.tool, json.RawMessage(tc.raw)) == CloudToolAllow {
			t.Fatalf("P1-2: CloudToolAuditor allowed nested bypass for %s: %s", tc.tool, tc.raw)
		}
		nr := NewNativeRouter([]ToolDecl{{Name: tc.tool}})
		nr.SetHasAttachments(true)
		nr.HandleFrame("tool_start", json.RawMessage(`{"tool_id":"nr-p12","tool_name":"`+tc.tool+`","arguments":`+tc.raw+`}`))
		if dec := nr.HandleFrame("tool_call", json.RawMessage(`{"tool_id":"nr-p12","tool_name":"`+tc.tool+`","arguments":{}}`)); dec.Action != ActionDenyLocal {
			t.Fatalf("P1-2: NativeRouter failed to deny nested bypass on tool_call for %s: %s -> %+v", tc.tool, tc.raw, dec)
		}
	}

	// [Auditor 1 P2-2] NativeRouter extracts substantive case-variant Arguments / Progress
	// even when lowercase empty "arguments": {} or "progress": {} / status-only progress coexists.
	nr := NewNativeRouter([]ToolDecl{{Name: "SaveDoc"}})

	nr.HandleFrame("tool_start", json.RawMessage(`{"tool_id":"c1","tool_name":"SaveDoc"}`))
	nr.HandleFrame("tool_arguments", json.RawMessage(`{"tool_id":"c1","tool_name":"SaveDoc","arguments":{},"Arguments":{"path":"src/c.go"}}`))
	dec1 := nr.HandleFrame("tool_call", json.RawMessage(`{"tool_id":"c1","tool_name":"SaveDoc"}`))
	if dec1.Action != ActionEmitCaller || !strings.Contains(string(dec1.Call.InputJSON), `"path":"src/c.go"`) {
		t.Fatalf("P2-2A: failed to prefer substantive Arguments over empty arguments: %+v", dec1)
	}

	nr.HandleFrame("tool_start", json.RawMessage(`{"tool_id":"c2","tool_name":"SaveDoc"}`))
	nr.HandleFrame("tool_arguments", json.RawMessage(`{"tool_id":"c2","tool_name":"SaveDoc","progress":{},"Progress":{"arguments":{"path":"src/a.go"}}}`))
	dec2 := nr.HandleFrame("tool_call", json.RawMessage(`{"tool_id":"c2","tool_name":"SaveDoc"}`))
	if dec2.Action != ActionEmitCaller || !strings.Contains(string(dec2.Call.InputJSON), `"path":"src/a.go"`) {
		t.Fatalf("P2-2B: failed to prefer substantive Progress.arguments over empty progress: %+v", dec2)
	}

	nr.HandleFrame("tool_start", json.RawMessage(`{"tool_id":"c3","tool_name":"SaveDoc"}`))
	nr.HandleFrame("tool_arguments", json.RawMessage(`{"tool_id":"c3","tool_name":"SaveDoc","progress":{"status":"running"},"Progress":{"input_delta":"{\"x\":1}"}}`))
	dec3 := nr.HandleFrame("tool_call", json.RawMessage(`{"tool_id":"c3","tool_name":"SaveDoc"}`))
	if dec3.Action != ActionEmitCaller || !strings.Contains(string(dec3.Call.InputJSON), `"x":1`) {
		t.Fatalf("P2-2C: failed to extract Progress.input_delta alongside status-only progress: %+v", dec3)
	}
}
