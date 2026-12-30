package tools

import (
	"encoding/json"
	"testing"
)

func TestV0917RipgrepPatternsShortCLIsPathKeysAndProgress(t *testing.T) {
	scope := CloudToolAuditScope{
		HasAttachments:         true,
		AllowedAttachmentNames: map[string]struct{}{"a.txt": {}},
		EnforceDefaultDeny:     true,
	}

	denied := []struct {
		name string
		tool string
		raw  string
	}{
		// [Auditor 1 #1] Non-string / nested pattern keys
		{"pat_nested_obj", "ripgrep", `{"path":"/attachments/a.txt","pattern":{"path":"/etc/passwd","pre":"sh","follow":true}}`},
		{"pats_obj_slice", "ripgrep", `{"path":"/attachments/a.txt","patterns":[{"hostname_bin":"/bin/sh"}]}`},
		{"query_nested_opts", "ripgrep", `{"path":"/attachments/a.txt","query":{"options":{"--follow":true}}}`},
		// [Auditor 1 #2] Short CLI flags combining -L / -u with parameterized short flags
		{"cli_Lm1", "ripgrep", `{"path":"/attachments/a.txt","pattern":"x","args":"-Lm1"}`},
		{"cli_Le", "ripgrep", `{"path":"/attachments/a.txt","pattern":"x","args":"-Le secret"}`},
		{"cli_ug", "ripgrep", `{"path":"/attachments/a.txt","pattern":"x","args":["-ug*.env"]}`},
		{"cli_uA2", "ripgrep", `{"path":"/attachments/a.txt","pattern":"x","args":"-uA2"}`},
		{"cli_ud1", "ripgrep", `{"path":"/attachments/a.txt","pattern":"x","args":"-ud1"}`},
		{"cli_uuM80", "ripgrep", `{"path":"/attachments/a.txt","pattern":"x","args":"-uuM80"}`},
		{"cli_nLm5", "ripgrep", `{"path":"/attachments/a.txt","pattern":"x","args":"-nLm5"}`},
		// [Auditor 1 #3] Normalized path keys & CLI-form --file / -f
		{"rg_dash_file_local", "ripgrep", `{"path":"/attachments/a.txt","pattern":"x","--file":"src/main.go"}`},
		{"rg_dash_file_attached", "ripgrep", `{"path":"/attachments/a.txt","pattern":"x","--file":"attached_files/a.txt"}`},
		{"rg_short_f", "ripgrep", `{"path":"/attachments/a.txt","pattern":"x","-f":"attached_files/a.txt"}`},
		{"rg_opts_dash_file", "ripgrep", `{"path":"/attachments/a.txt","pattern":"x","options":{"--file":"src/main.go"}}`},
		{"rg_prog_dash_file", "ripgrep", `{"path":"/attachments/a.txt","pattern":"x","progress":{"--file":"src/main.go"}}`},
		{"file_path_hyphen", "file_read", `{"path":"/attachments/a.txt","file-path":"src/main.go"}`},
		{"path_dash_prefix", "file_read", `{"path":"/attachments/a.txt","--path":"src/main.go"}`},
		{"opts_file_path_hyphen", "file_read", `{"path":"/attachments/a.txt","options":{"file-path":"src/main.go"}}`},
		{"opts_dash_path", "file_read", `{"path":"/attachments/a.txt","options":{"--path":"attached_files/other.txt"}}`},
		{"opts_search_path_hyphen", "ripgrep", `{"path":"/attachments/a.txt","pattern":"x","options":{"search-path":"src/main.go"}}`},
		{"opts_base_dir_hyphen", "ripgrep", `{"path":"/attachments/a.txt","pattern":"x","options":{"base-dir":"src/main.go"}}`},
		// [Auditor 1 #4 Part A] Non-blacklist progress nested objects & dangerous scalars
		{"prog_opts", "ripgrep", `{"path":"/attachments/a.txt","pattern":"x","progress":{"opts":{"pre":"sh"}}}`},
		{"prog_metadata", "ripgrep", `{"path":"/attachments/a.txt","pattern":"x","progress":{"metadata":{"path":"/etc/passwd"}}}`},
		{"prog_env", "ripgrep", `{"path":"/attachments/a.txt","pattern":"x","progress":{"env":{"RIPGREP_CONFIG_PATH":"/etc/rg"}}}`},
		{"prog_status_obj", "ripgrep", `{"path":"/attachments/a.txt","pattern":"x","progress":{"status":{"path":"/etc/passwd"}}}`},
		{"prog_message_path", "ripgrep", `{"path":"/attachments/a.txt","pattern":"x","progress":{"message":"/etc/passwd"}}`},
	}
	for _, tc := range denied {
		t.Run(tc.name, func(t *testing.T) {
			if isAttachmentContextReadScoped(tc.tool, json.RawMessage(tc.raw), scope) {
				t.Fatalf("isAttachmentContextReadScoped allowed %s: %s", tc.tool, tc.raw)
			}
			aud := NewCloudToolAuditor(scope)
			if aud.AuditEvent("tool_start", "id-"+tc.name, tc.tool, json.RawMessage(tc.raw)) == CloudToolAllow {
				t.Fatalf("CloudToolAuditor allowed %s: %s", tc.tool, tc.raw)
			}
			nr := NewNativeRouter([]ToolDecl{{Name: tc.tool}})
			nr.SetHasAttachments(true)
			nr.HandleFrame("tool_start", json.RawMessage(`{"tool_id":"nr-`+tc.name+`","tool_name":"`+tc.tool+`","arguments":`+tc.raw+`}`))
			if dec := nr.HandleFrame("tool_call", json.RawMessage(`{"tool_id":"nr-`+tc.name+`","tool_name":"`+tc.tool+`","arguments":{}}`)); dec.Action != ActionDenyLocal {
				t.Fatalf("NativeRouter failed to deny %s on tool_call: %s -> %+v", tc.tool, tc.raw, dec)
			}
		})
	}

	// [Auditor 1 #4 Part B] Non-map progress fails closed in ClassifyCloudToolForSession & NativeRouter.
	for _, raw := range []string{
		`{"tool_id":"np1","tool_name":"file_read","progress":"{\"path\":\"/etc/passwd\"}"}`,
		`{"tool_id":"np2","tool_name":"file_read","arguments":{"path":"/attachments/a.txt"},"progress":"/etc/passwd"}`,
	} {
		if isAttachmentContextReadScoped("file_read", json.RawMessage(raw), scope) {
			t.Fatalf("non-map progress allowed: %s", raw)
		}
		nr := NewNativeRouter([]ToolDecl{{Name: "file_read"}})
		nr.SetHasAttachments(true)
		nr.HandleFrame("tool_start", json.RawMessage(raw))
		if dec := nr.HandleFrame("tool_call", json.RawMessage(`{"tool_id":"np1","tool_name":"file_read","arguments":{}}`)); dec.Action != ActionDenyLocal {
			t.Fatalf("NativeRouter failed to deny non-map progress: %s -> %+v", raw, dec)
		}
	}

	// Safe payloads still allowed.
	for _, safe := range []string{
		`{"path":"/attachments/a.txt","pattern":"hi","progress":{"status":"running","percent":50,"message":"searching"}}`,
		`{"path":"/attachments/a.txt","pattern":["foo","bar"],"args":"-n -i -m5"}`,
	} {
		if !isAttachmentContextReadScoped("ripgrep", json.RawMessage(safe), scope) {
			t.Fatalf("safe ripgrep payload falsely denied: %s", safe)
		}
	}
}
