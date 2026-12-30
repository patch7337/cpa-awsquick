package tools

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestV0918StreamFSMInvokeXMLRipgrepAndEscape(t *testing.T) {
	decls := []ToolDecl{
		{Name: "Write", InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"},"content":{"type":"string"}},"required":["file_path","content"]}`)},
		{Name: "Read", InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}`)},
	}

	// [Auditor 1 #1 P0] <invoke><parameter> bodies containing JSON arrays, fenced ```json,
	// unbalanced quotes inside [{...}], or literal </client_tool_call> MUST parse cleanly
	// in both whole-chunk and byte-by-byte streaming modes with zero XML leak or hang.
	xmlCases := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "array_in_param",
			raw:  `<client_tool_call><invoke name="Write"><parameter name="file_path">a.py</parameter><parameter name="content">x = [{"a": 1}]</parameter></invoke></client_tool_call>`,
			want: `x = [{"a": 1}]`,
		},
		{
			name: "fenced_json_in_param",
			raw:  "<client_tool_call><invoke name=\"Write\"><parameter name=\"file_path\">doc.md</parameter><parameter name=\"content\">\n```json\n{\"a\": 1}\n```\n</parameter></invoke></client_tool_call>",
			want: `"a": 1`,
		},
		{
			name: "unbalanced_quote_array_in_param",
			raw:  "<client_tool_call><invoke name=\"Write\"><parameter name=\"file_path\">a.go</parameter><parameter name=\"content\">cases := [{\"s\": \"\\\"\"}]</parameter></invoke></client_tool_call>",
			want: `cases :=`,
		},
		{
			name: "literal_close_tag_in_param",
			raw:  `<client_tool_call><invoke name="Write"><parameter name="file_path">test.txt</parameter><parameter name="content">example </client_tool_call> here</parameter></invoke></client_tool_call>`,
			want: `</client_tool_call>`,
		},
	}

	for _, tc := range xmlCases {
		for _, step := range []int{len(tc.raw), 1} {
			mode := "whole"
			if step == 1 {
				mode = "byte_by_byte"
			}
			t.Run(tc.name+"_"+mode, func(t *testing.T) {
				p := NewStreamParserForTools(decls)
				var calls []ParsedToolCall
				var text strings.Builder
				raw := []byte(tc.raw)
				for i := 0; i < len(raw); i += step {
					end := i + step
					if end > len(raw) {
						end = len(raw)
					}
					segs, err := p.FeedBytes(raw[i:end])
					if err != nil {
						t.Fatalf("P0 FeedBytes err: %v", err)
					}
					for _, seg := range segs {
						if seg.Kind == SegmentToolCall {
							calls = append(calls, seg.Call)
						} else if seg.Kind == SegmentTextDelta {
							text.WriteString(seg.Text)
						}
					}
				}
				segs, _ := p.Flush()
				for _, seg := range segs {
					if seg.Kind == SegmentToolCall {
						calls = append(calls, seg.Call)
					} else if seg.Kind == SegmentTextDelta {
						text.WriteString(seg.Text)
					}
				}
				if len(calls) != 1 || calls[0].Name != "Write" {
					t.Fatalf("P0 expected 1 Write call, got calls=%+v leaked=%q", calls, text.String())
				}
				var gotArgs map[string]string
				if err := json.Unmarshal(calls[0].InputJSON, &gotArgs); err != nil {
					t.Fatalf("P0 failed to unmarshal call input %s: %v", string(calls[0].InputJSON), err)
				}
				if !strings.Contains(gotArgs["content"], tc.want) {
					t.Fatalf("P0 call content %q missing %q", gotArgs["content"], tc.want)
				}
				if strings.Contains(text.String(), "</parameter>") || strings.Contains(text.String(), "</invoke>") {
					t.Fatalf("P0 leaked raw XML into prose: %q", text.String())
				}
			})
		}
	}

	// Verify non-XML JSON followed by drifted <invoke> still splits cleanly into 2 calls.
	hybrid := `<client_tool_call>{"name":"Read","arguments":{"path":"a.go"}}<invoke name="Write"><parameter name="file_path">b.go</parameter><parameter name="content">ok</parameter></invoke>`
	ph := NewStreamParserForTools(decls)
	var hCalls []ParsedToolCall
	if segs, err := ph.FeedBytes([]byte(hybrid)); err != nil {
		t.Fatalf("hybrid FeedBytes err: %v", err)
	} else {
		for _, seg := range segs {
			if seg.Kind == SegmentToolCall {
				hCalls = append(hCalls, seg.Call)
			}
		}
	}
	if segs, _ := ph.Flush(); len(segs) > 0 {
		for _, seg := range segs {
			if seg.Kind == SegmentToolCall {
				hCalls = append(hCalls, seg.Call)
			}
		}
	}
	if len(hCalls) != 2 || hCalls[0].Name != "Read" || hCalls[1].Name != "Write" {
		t.Fatalf("expected hybrid drift recovery to emit [Read, Write], got %+v", hCalls)
	}

	// [Auditor 1 #2 P1] Compound short flags combining -u/-L with boolean + parameterized short flags.
	scope := CloudToolAuditScope{HasAttachments: true, EnforceDefaultDeny: true}
	for _, flag := range []string{"-unm5", "-Lnm5", "-ung*.env", "-unA2", "-unB2", "-unC2", "-und1", "-unePAT", "-unM80", "-untgo", "-uiA2"} {
		raw := `{"path":"/attachments/a.txt","pattern":"x","args":"` + flag + `"}`
		if isAttachmentContextReadScoped("ripgrep", json.RawMessage(raw), scope) {
			t.Fatalf("P1: ripgrep allowed compound flag %q", flag)
		}
		aud := NewCloudToolAuditor(scope)
		if aud.AuditEvent("tool_start", "rg-"+flag, "ripgrep", json.RawMessage(raw)) == CloudToolAllow {
			t.Fatalf("P1: CloudToolAuditor allowed compound flag %q", flag)
		}
	}
	for _, safeFlag := range []string{"-nm5", "-iA2"} {
		raw := `{"path":"/attachments/a.txt","pattern":"x","args":"` + safeFlag + `"}`
		if !isAttachmentContextReadScoped("ripgrep", json.RawMessage(raw), scope) {
			t.Fatalf("P1: safe ripgrep flag %q falsely denied", safeFlag)
		}
	}

	// [Auditor 1 #3 P2] EscapeBridgeXMLTags escapes antml:function_calls and antml:parameter.
	for _, tag := range []string{"<antml:function_calls>", "</antml:function_calls>", "<antml:parameter>", "</antml:parameter>"} {
		esc := EscapeBridgeXMLTags(tag)
		if esc == tag || !strings.HasPrefix(esc, "&lt;") {
			t.Fatalf("P2: EscapeBridgeXMLTags failed to escape %q -> %q", tag, esc)
		}
	}
}
