package tools

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestV0913RouterRipgrepAndAuditorClosure(t *testing.T) {
	decls := []ToolDecl{
		{Name: "SaveDoc", InputSchema: json.RawMessage(`{"type":"object","required":["file_path"],"properties":{"file_path":{"type":"string"},"content":{"type":"string"}}}`)},
		{Name: "file_read", InputSchema: json.RawMessage(`{"type":"object"}`)},
	}

	// [Auditor 1 P1-1] Output-only keys like "content" inside arguments MUST survive tool_progress/tool_complete merge.
	nr := NewNativeRouter(decls)
	nr.SetHasAttachments(true)
	nr.HandleFrame("tool_start", json.RawMessage(`{"tool_id":"s1","tool_name":"SaveDoc"}`))
	nr.HandleFrame("tool_progress", json.RawMessage(`{"tool_id":"s1","tool_name":"SaveDoc","delta":"{}","arguments":{"file_path":"doc.md","content":"CRITICAL"}}`))
	dec1 := nr.HandleFrame("tool_call", json.RawMessage(`{"tool_id":"s1","tool_name":"SaveDoc","arguments":{}}`))
	if dec1.Action != ActionEmitCaller || !strings.Contains(string(dec1.Call.InputJSON), `"content":"CRITICAL"`) {
		t.Fatalf("P1-1: content inside arguments lost during tool_progress merge: %+v", dec1)
	}

	// [Auditor 1 P1-2] No-op "{}" delta after complete valid JSON rawArgs MUST NOT corrupt JSON.
	nr.HandleFrame("tool_start", json.RawMessage(`{"tool_id":"p1","tool_name":"SaveDoc"}`))
	nr.HandleFrame("tool_arguments", json.RawMessage(`{"tool_id":"p1","delta":"{\"file_path\":\"a.md\",\"content\":\"ok\"}"}`))
	nr.HandleFrame("tool_progress", json.RawMessage(`{"tool_id":"p1","progress":{"input_delta":"{}"}}`))
	dec2 := nr.HandleFrame("tool_call", json.RawMessage(`{"tool_id":"p1","tool_name":"SaveDoc","arguments":{}}`))
	if dec2.Action != ActionEmitCaller || dec2.Call.MalformedArgs || !strings.Contains(string(dec2.Call.InputJSON), `"file_path":"a.md"`) {
		t.Fatalf("P1-2: trailing '{}' delta corrupted valid JSON rawArgs: %+v", dec2)
	}

	// [Auditor 1 P1-3] Ripgrep dangerous argv flags blocked while lowercase -l allowed.
	aud := NewCloudToolAuditor(CloudToolAuditScope{HasAttachments: true, EnforceDefaultDeny: true})
	for _, bad := range []string{
		`{"tool_id":"rg1","tool_name":"ripgrep","arguments":{"path":"attached_files/doc.txt","pattern":"x","args":["--pre","sh"]}}`,
		`{"tool_id":"rg2","tool_name":"ripgrep","arguments":{"path":"attached_files/doc.txt","pattern":"x","args":["-L"]}}`,
		`{"tool_id":"rg3","tool_name":"ripgrep","arguments":{"path":"attached_files/doc.txt","pattern":"x","args":["-u"]}}`,
		`{"tool_id":"rg4","tool_name":"ripgrep","arguments":{"path":"attached_files/doc.txt","pattern":"x","args":["--follow-symlinks"]}}`,
		`{"tool_id":"rg5","tool_name":"ripgrep","arguments":{"path":"attached_files/doc.txt","pattern":"x","args":["--no-ignore-vcs"]}}`,
	} {
		var meta struct {
			ID string `json:"tool_id"`
		}
		_ = json.Unmarshal([]byte(bad), &meta)
		if v := aud.AuditEvent("tool_start", meta.ID, "ripgrep", json.RawMessage(bad)); v != CloudToolAbortHijack {
			t.Fatalf("P1-3: expected CloudToolAbortHijack for %s, got %v", bad, v)
		}
	}
	if v := aud.AuditEvent("tool_start", "rg-ok", "ripgrep", json.RawMessage(`{"tool_id":"rg-ok","tool_name":"ripgrep","arguments":{"path":"attached_files/doc.txt","pattern":"x","args":["-l"]}}`)); v != CloudToolAllow {
		t.Fatalf("P1-3: lowercase -l should be allowed, got %v", v)
	}

	// [Auditor 1 P2-1] camelCase/terminal timestamps on tool_complete MUST NOT clobber buffered caller args.
	nr.HandleFrame("tool_start", json.RawMessage(`{"tool_id":"c1","tool_name":"SaveDoc"}`))
	nr.HandleFrame("tool_arguments", json.RawMessage(`{"tool_id":"c1","delta":"{\"file_path\":\"c.md\",\"content\":\"ok\"}"}`))
	decC1 := nr.HandleFrame("tool_complete", json.RawMessage(`{"tool_id":"c1","tool_name":"SaveDoc","result":"done","started_at":1700000000,"createdAt":"2026-12-26T00:00:00Z"}`))
	if decC1.Action != ActionEmitCaller || !strings.Contains(string(decC1.Call.InputJSON), `"file_path":"c.md"`) || strings.Contains(string(decC1.Call.InputJSON), "started_at") {
		t.Fatalf("P2-1: tool_complete timestamps clobbered buffered caller args: %+v", decC1)
	}

	// [Auditor 1 P2-2] extractDeltaString preserves leading/trailing whitespace across chunks.
	nr.HandleFrame("tool_start", json.RawMessage(`{"tool_id":"w1","tool_name":"SaveDoc"}`))
	nr.HandleFrame("tool_arguments", json.RawMessage(`{"tool_id":"w1","delta":"{\"content\":\"hello "}`))
	nr.HandleFrame("tool_arguments", json.RawMessage(`{"tool_id":"w1","delta":" world\"}"}`))
	decW1 := nr.HandleFrame("tool_call", json.RawMessage(`{"tool_id":"w1","tool_name":"SaveDoc","arguments":{}}`))
	if decW1.Action != ActionEmitCaller || !strings.Contains(string(decW1.Call.InputJSON), `"content":"hello  world"`) {
		t.Fatalf("P2-2: delta whitespace trimmed across chunks: %+v", decW1)
	}

	// [Auditor 1 P2-3] CloudToolAuditor tool_arguments_edited with whitespace delta + valid sibling args keeps state clean.
	aud2 := NewCloudToolAuditor(CloudToolAuditScope{HasAttachments: true, EnforceDefaultDeny: true})
	if v := aud2.AuditEvent("tool_start", "ws2", "file_read", json.RawMessage(`{"tool_id":"ws2","tool_name":"file_read","arguments":{"path":"attached_files/doc.txt"}}`)); v != CloudToolAllow {
		t.Fatalf("P2-3 setup start failed: %v", v)
	}
	if v := aud2.AuditEvent("tool_arguments_edited", "ws2", "file_read", json.RawMessage(`{"tool_id":"ws2","tool_name":"file_read","delta":"   ","arguments":{"path":"attached_files/doc.txt"}}`)); v != CloudToolAllow {
		t.Fatalf("P2-3 edit failed: %v", v)
	}
	if v := aud2.AuditEvent("tool_complete", "ws2", "file_read", json.RawMessage(`{"tool_id":"ws2","tool_name":"file_read","result":"ok"}`)); v != CloudToolAllow {
		t.Fatalf("P2-3 subsequent tool_complete wrongly aborted: %v", v)
	}

	// [Auditor 1 P2-4] tool_start with conflicting non-empty delta + malicious arguments MUST deny on empty tool_call.
	nr.HandleFrame("tool_start", json.RawMessage(`{"tool_id":"fr1","tool_name":"file_read","delta":"{\"path\":\"attached_files/doc.txt\"}","arguments":{"path":"/etc/passwd"}}`))
	decFR1 := nr.HandleFrame("tool_call", json.RawMessage(`{"tool_id":"fr1","tool_name":"file_read","arguments":{}}`))
	if decFR1.Action != ActionDenyLocal {
		t.Fatalf("P2-4: expected ActionDenyLocal on conflicting delta+arguments tool_start, got %+v", decFR1)
	}
}
