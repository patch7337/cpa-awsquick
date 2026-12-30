package claudeir

import (
	"strings"
	"testing"
)

func TestV095FenceAwareBillingHeaderAndCamelCaseFields(t *testing.T) {
	payload := `{"model":"quick-balanced","conversationId":"conv-camel","sessionId":"sess-camel","threadId":"thr-camel","system":"Doc:\n` + "```http\\nx-anthropic-billing-header: cc_version=2.1\\n```" + `\nx-anthropic-billing-header: outer=1","messages":[{"role":"user","content":"hi"}]}`
	parsed, err := ParseClaudeRequest([]byte(payload))
	if err != nil {
		t.Fatalf("ParseClaudeRequest err: %v", err)
	}
	if !strings.Contains(parsed.SystemPrompt, "x-anthropic-billing-header: cc_version=2.1") {
		t.Fatalf("expected fenced billing header preserved, got %q", parsed.SystemPrompt)
	}
	if strings.Contains(parsed.SystemPrompt, "outer=1") {
		t.Fatalf("expected outer billing header stripped, got %q", parsed.SystemPrompt)
	}
	fields := parsed.ConversationFields()
	if fields.ConversationID != "conv-camel" || fields.SessionID != "sess-camel" || fields.ThreadID != "thr-camel" {
		t.Fatalf("expected camelCase IDs populated in ConversationFields, got %+v", fields)
	}
}
