package promptdiet

import (
	"strings"
	"testing"
)

func TestV0913SanitizeSystemReminderCRLFStripsBillingHeader(t *testing.T) {
	in := "<system-reminder>\r\nx-anthropic-billing-header: cc_version=2.1\r\nKeep rule\r\n</system-reminder>"
	out := SanitizeSystemReminderContent(in)
	if strings.Contains(strings.ToLower(out), "x-anthropic-billing-header") {
		t.Fatalf("CRLF billing header leaked: %q", out)
	}
	if !strings.Contains(out, "Keep rule") {
		t.Fatalf("expected Keep rule preserved, got %q", out)
	}
}
