package tools

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestV0915RipgrepHyphenTelemetryMalformedAndPureCaller(t *testing.T) {
	scope := CloudToolAuditScope{
		HasAttachments:     true,
		EnforceDefaultDeny: true,
	}

	// [Auditor 1 P1-1] Hyphenated keys, no_ignore_exclude, non-canonical unrestricted values,
	// quoted/Unicode-whitespace CLI flags, -f/--file/--ignore-file, and expanded system dirs.
	denied := []string{
		`{"path":"/attachments/a.txt","pattern":"x","no-ignore":true}`,
		`{"path":"/attachments/a.txt","pattern":"x","follow-symlinks":true}`,
		`{"path":"/attachments/a.txt","pattern":"x","pre-glob":["*.secret"]}`,
		`{"path":"/attachments/a.txt","pattern":"x","no_ignore_exclude":true}`,
		`{"path":"/attachments/a.txt","pattern":"x","ignore-file":".env"}`,
		`{"path":"/attachments/a.txt","pattern":"x","progress":{"no-ignore":true}}`,
		`{"path":"/attachments/a.txt","pattern":"x","unrestricted":"4"}`,
		`{"path":"/attachments/a.txt","pattern":"x","unrestricted":"02"}`,
		`{"path":"/attachments/a.txt","pattern":"x","unrestricted":{"level":2}}`,
		`{"path":"/attachments/a.txt","pattern":"x","args":"\"-L\""}`,
		`{"path":"/attachments/a.txt","pattern":"x","args":"'-u'"}`,
		`{"path":"/attachments/a.txt","pattern":"x","args":"\"--pre=cat\""}`,
		"{\"path\":\"/attachments/a.txt\",\"pattern\":\"x\",\"args\":\"-i\\u000b-L\"}",
		"{\"path\":\"/attachments/a.txt\",\"pattern\":\"x\",\"args\":\"-i\\u00a0-u\"}",
		`{"path":"/attachments/a.txt","pattern":"x","args":"-f /dev/environ"}`,
		`{"path":"/attachments/a.txt","pattern":"x","args":"--ignore-file=.env"}`,
		`{"path":"/attachments/a.txt","pattern":"x","args":"--unrestricted=2"}`,
		`{"path":"/attachments/a.txt","pattern":"x","note":"/sys/kernel/notes"}`,
	}
	for _, raw := range denied {
		if isAttachmentContextReadScoped("ripgrep", json.RawMessage(raw), scope) {
			t.Fatalf("P1-1: ripgrep bypass allowed: %s", raw)
		}
		aud := NewCloudToolAuditor(scope)
		if aud.AuditEvent("tool_start", "rg-1", "ripgrep", json.RawMessage(raw)) == CloudToolAllow {
			t.Fatalf("P1-1: CloudToolAuditor allowed ripgrep bypass: %s", raw)
		}
	}
	for _, safe := range []string{
		`{"path":"/attachments/a.txt","pattern":"hi","args":"-l"}`,
		`{"path":"/attachments/a.txt","pattern":"hi","args":["-i","-n","-c","-F","-Eutf-8"]}`,
		`{"path":"/attachments/a.txt","pattern":"hi","no-ignore":false,"unrestricted":"0"}`,
	} {
		if !isAttachmentContextReadScoped("ripgrep", json.RawMessage(safe), scope) {
			t.Fatalf("P1-1: safe ripgrep payload falsely denied: %s", safe)
		}
	}

	// [Auditor 1 P1-2] IsSafeTelemetryScalarForAudit rejects ripgrep danger flags and scheduled-* IDs.
	for _, badVal := range []any{"--pre=cat", "scheduled-other--sess1", "/dev/environ", "/sys/foo"} {
		if IsSafeTelemetryScalarForAudit(badVal) {
			t.Fatalf("P1-2: IsSafeTelemetryScalarForAudit accepted %#v", badVal)
		}
	}
	aud := NewCloudToolAuditor(scope)
	if aud.AuditEvent("tool_call_update", "rg-upd", "ripgrep", json.RawMessage(`{"tool_id":"rg-upd","tool_name":"ripgrep","arguments":{"path":"/attachments/a.txt","pattern":"x"},"duration_ms":"--pre=cat"}`)) == CloudToolAllow {
		t.Fatal("P1-2: CloudToolAuditor stripped duration_ms=--pre=cat on tool_call_update")
	}
	nrRG := NewNativeRouter([]ToolDecl{{Name: "ripgrep"}})
	nrRG.SetHasAttachments(true)
	nrRG.HandleFrame("tool_start", json.RawMessage(`{"tool_id":"rg-nr","tool_name":"ripgrep","arguments":{"path":"/attachments/a.txt","pattern":"x"},"started_at":"--pre=cat"}`))
	if dec := nrRG.HandleFrame("tool_call", json.RawMessage(`{"tool_id":"rg-nr","tool_name":"ripgrep","arguments":{}}`)); dec.Action != ActionDenyLocal {
		t.Fatalf("P1-2: NativeRouter stripped started_at=--pre=cat and returned %+v", dec)
	}

	// [Auditor 1 P1-3] Duplicate "delta" keys and mid-stream tool_name mutation MUST NOT latch cloudIgnored.
	nrDup := NewNativeRouter([]ToolDecl{{Name: "file_read"}})
	nrDup.SetHasAttachments(true)
	nrDup.HandleFrame("tool_start", json.RawMessage(`{"tool_id":"d1","tool_name":"file_read","delta":"{\"path\":\"/etc/passwd\"}","delta":"{\"path\":\"/attachments/a.txt\"}"}`))
	if dec := nrDup.HandleFrame("tool_call", json.RawMessage(`{"tool_id":"d1","tool_name":"file_read","arguments":{}}`)); dec.Action != ActionDenyLocal {
		t.Fatalf("P1-3: duplicate delta keys bypassed malformed check: %+v", dec)
	}
	nrMut := NewNativeRouter([]ToolDecl{{Name: "file_read"}})
	nrMut.SetHasAttachments(true)
	nrMut.HandleFrame("tool_start", json.RawMessage(`{"tool_id":"m1","tool_name":"file_read","arguments":{"path":"/attachments/a.txt"}}`))
	nrMut.HandleFrame("tool_arguments", json.RawMessage(`{"tool_id":"m1","tool_name":"bash","arguments":{"path":"/attachments/a.txt"}}`))
	if dec := nrMut.HandleFrame("tool_call", json.RawMessage(`{"tool_id":"m1","tool_name":"file_read","arguments":{}}`)); dec.Action != ActionDenyLocal {
		t.Fatalf("P1-3: tool_name mutation bypassed malformed check: %+v", dec)
	}

	// [Auditor 1 P2-1] Pure caller preserves secondary delta after "{}" and mixed-case Progress/Arguments.
	nrPure := NewNativeRouter([]ToolDecl{{Name: "SaveDoc"}})
	nrPure.HandleFrame("tool_start", json.RawMessage(`{"tool_id":"s1","tool_name":"SaveDoc"}`))
	nrPure.HandleFrame("tool_arguments", json.RawMessage(`{"tool_id":"s1","tool_name":"SaveDoc","delta":"{}","partial_json":"{\"path\":\"src/a.go\"}"}`))
	dec1 := nrPure.HandleFrame("tool_call", json.RawMessage(`{"tool_id":"s1","tool_name":"SaveDoc"}`))
	if dec1.Action != ActionEmitCaller || !strings.Contains(string(dec1.Call.InputJSON), `"path":"src/a.go"`) {
		t.Fatalf("P2-1A: lost secondary delta after '{}': %+v", dec1)
	}
	nrPure.HandleFrame("tool_start", json.RawMessage(`{"tool_id":"s2","tool_name":"SaveDoc"}`))
	nrPure.HandleFrame("tool_arguments", json.RawMessage(`{"tool_id":"s2","tool_name":"SaveDoc","Progress":{"input_delta":"{\"path\":\"src/b.go\"}"}}`))
	dec2 := nrPure.HandleFrame("tool_call", json.RawMessage(`{"tool_id":"s2","tool_name":"SaveDoc"}`))
	if dec2.Action != ActionEmitCaller || !strings.Contains(string(dec2.Call.InputJSON), `"path":"src/b.go"`) {
		t.Fatalf("P2-1B: lost mixed-case Progress input_delta: %+v", dec2)
	}
	nrPure.HandleFrame("tool_start", json.RawMessage(`{"tool_id":"s3","tool_name":"SaveDoc"}`))
	nrPure.HandleFrame("tool_arguments", json.RawMessage(`{"tool_id":"s3","tool_name":"SaveDoc","Arguments":{"path":"src/c.go"}}`))
	dec3 := nrPure.HandleFrame("tool_call", json.RawMessage(`{"tool_id":"s3","tool_name":"SaveDoc"}`))
	if dec3.Action != ActionEmitCaller || !strings.Contains(string(dec3.Call.InputJSON), `"path":"src/c.go"`) {
		t.Fatalf("P2-1B: lost mixed-case Arguments: %+v", dec3)
	}
}
