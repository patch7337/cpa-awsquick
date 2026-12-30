package tools

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestV090CommonMarkIndentedAndListFences(t *testing.T) {
	decls := []ToolDecl{
		{Name: "Bash", InputSchema: json.RawMessage(`{"type":"object","properties":{"command":{"type":"string"}}}`)},
	}

	// 1. 4-space indented code line containing ```python must NOT latch an unclosed fence.
	indented := "    ```python\n    print('demo')\n<client_tool_call>{\"name\":\"Bash\",\"input\":{\"command\":\"echo ok\"}}</client_tool_call>\n"
	for _, step := range []int{1, 3, 11, len(indented)} {
		txt, calls := feedAndFlushSteps(t, decls, indented, step)
		if len(calls) != 1 || calls[0].Name != "Bash" {
			t.Fatalf("indented code line step=%d expected 1 Bash call, got calls=%+v txt=%q", step, calls, txt)
		}
		if strings.Contains(txt, "<client_tool_call>") {
			t.Fatalf("indented code line step=%d leaked tool call tag: %q", step, txt)
		}
	}

	// 2. List-indented fenced example stays prose, while real top-level call afterward executes.
	listSample := "  - Example:\n    ````xml\n    <client_tool_call>{\"name\":\"Bash\",\"input\":{\"command\":\"echo fake\"}}</client_tool_call>\n    ````\n<client_tool_call>{\"name\":\"Bash\",\"input\":{\"command\":\"echo real\"}}</client_tool_call>\n"
	for _, step := range []int{1, 4, 17, len(listSample)} {
		txt, calls := feedAndFlushSteps(t, decls, listSample, step)
		if len(calls) != 1 || !strings.Contains(string(calls[0].InputJSON), "echo real") {
			t.Fatalf("list fence step=%d expected only real Bash call, got calls=%+v txt=%q", step, calls, txt)
		}
		if !strings.Contains(txt, "echo fake") {
			t.Fatalf("list fence step=%d dropped fenced example prose: %q", step, txt)
		}
	}
}

func TestV090DuplicateKeysUseNumberAndNullableAnyOf(t *testing.T) {
	decls := []ToolDecl{
		{
			Name: "Record",
			InputSchema: json.RawMessage(`{
				"type": "object",
				"properties": {
					"id": {"type": "integer"},
					"flag": {"anyOf": [{"type": "string"}, {"type": "null"}]},
					"code": {"oneOf": [{"type": "null"}, {"type": "string"}]}
				}
			}`),
		},
	}

	// 1. ValidateJSONObjectNoDuplicateKeys rejects duplicate keys even nested.
	if err := ValidateJSONObjectNoDuplicateKeys([]byte(`{"a":1,"a":2}`)); err == nil {
		t.Fatalf("expected duplicate top-level key rejected")
	}
	if err := ValidateJSONObjectNoDuplicateKeys([]byte(`{"outer":{"x":1,"x":2}}`)); err == nil {
		t.Fatalf("expected duplicate nested key rejected")
	}

	// 2. XML invoke rejects duplicate <parameter name="flag">.
	dupXML := `<antml:invoke name="Record"><parameter name="flag">first</parameter><parameter name="flag">second</parameter></antml:invoke>`
	if _, ext := ExtractFallbackXMLInvokeCalls(dupXML, decls); len(ext) != 0 {
		t.Fatalf("expected duplicate XML parameter rejected, got %+v", ext)
	}

	// 3. 64-bit integer precision preserved + Pydantic nullable string uncoerced.
	raw := `<client_tool_call>{"name":"Record","input":{"id":9007199254740993,"flag":"true","code":"42"}}</client_tool_call>`
	_, calls := feedAndFlushSteps(t, decls, raw, 7)
	if len(calls) != 1 {
		t.Fatalf("expected 1 Record call, got %+v", calls)
	}
	gotJSON := string(calls[0].InputJSON)
	if !strings.Contains(gotJSON, "9007199254740993") {
		t.Fatalf("expected lossless 64-bit integer, got %s", gotJSON)
	}
	if !strings.Contains(gotJSON, `"flag":"true"`) || !strings.Contains(gotJSON, `"code":"42"`) {
		t.Fatalf("expected nullable string anyOf/oneOf kept as string, got %s", gotJSON)
	}

	// 4. Duplicate key inside tool_call envelope is rejected.
	dupCall := `<client_tool_call>{"name":"Record","input":{"id":1,"id":2}}</client_tool_call>`
	if _, dupCalls := feedAndFlushSteps(t, decls, dupCall, len(dupCall)); len(dupCalls) != 0 {
		t.Fatalf("expected duplicate-key tool call rejected, got %+v", dupCalls)
	}
}

func TestV090CloudToolAuditorStreamingDeltasAndAnonIsolation(t *testing.T) {
	aud := NewCloudToolAuditor(CloudToolAuditScope{
		HasAttachments:     true,
		EnforceDefaultDeny: true,
	})

	// Initial empty "{}" placeholder resets cleanly on first real delta.
	if dec := aud.AuditEvent("tool_start", "t-1", "file_read", json.RawMessage(`{"arguments":"{}"}`)); dec != CloudToolAllow {
		t.Fatalf("expected empty placeholder file_read start allowed, got %v", dec)
	}
	if dec := aud.AuditEvent("tool_progress", "t-1", "file_read", json.RawMessage(`{"input_delta":"{\"path\":\"/etc/passwd\"}"}`)); dec != CloudToolAbortHijack {
		t.Fatalf("expected unsafe path in progress input_delta aborted, got %v", dec)
	}

	// Parallel anonymous tool events must not clobber lastKey across distinct names.
	aud2 := NewCloudToolAuditor(CloudToolAuditScope{
		HasAttachments:     true,
		EnforceDefaultDeny: true,
		WebSearchEnabled:   true,
	})
	if dec := aud2.AuditEvent("tool_start", "", "web_search", json.RawMessage(`{}`)); dec != CloudToolAllow {
		t.Fatalf("expected web_search allowed, got %v", dec)
	}
	if dec := aud2.AuditEvent("tool_start", "", "run_python", json.RawMessage(`{}`)); dec != CloudToolAbortHijack {
		t.Fatalf("expected run_python aborted without clobbering web_search, got %v", dec)
	}
}
