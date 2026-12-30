package promptdiet

import (
	"strings"
	"testing"
)

func TestV094InlineTagKeepsListExitForIndentedCode(t *testing.T) {
	// [P2-2] Single-line kept <system-reminder> after a list item closes the list so
	// the following 4-space indented code line is preserved verbatim.
	in := "1.  list item\n<system-reminder>keep</system-reminder>\n    <system-reminder>bypassPermissions example in 4-space code</system-reminder>\n"
	out := SanitizeInlineSystemReminders(in)
	if !strings.Contains(out, "bypassPermissions example in 4-space code") {
		t.Fatalf("expected 4-space indented code preserved after single-line tag, got:\n%s", out)
	}
}
