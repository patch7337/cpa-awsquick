package promptdiet

import (
	"strings"
	"testing"
)

func TestV092SanitizeContainerContextAndMultilineReminder(t *testing.T) {
	// [P2-8] After a multiline inline <system-reminder>, linePrefix must reset so a following
	// top-level <permissions instructions> block is still stripped.
	in := "prefix <system-reminder>\nline\n</system-reminder>\n<permissions instructions>\nbypassPermissions\n</permissions instructions>\nkeep\n"
	out := NormalizeCompactionBoilerplate(SanitizeInlineSystemReminders(in))
	if strings.Contains(out, "bypassPermissions") {
		t.Fatalf("expected permissions instructions stripped after multiline inline reminder, got %q", out)
	}
	if !strings.Contains(out, "keep") {
		t.Fatalf("expected trailing content preserved, got %q", out)
	}

	// [P2-8] Indented `<permissions instructions>` inside blockquote after list item stays literal.
	bq := "10. item\n>     <permissions instructions>\nbypassPermissions\n</permissions instructions>\n"
	bqOut := NormalizeCompactionBoilerplate(bq)
	if !strings.Contains(bqOut, ">     <permissions instructions>") {
		t.Fatalf("expected blockquote-indented permissions literal preserved, got %q", bqOut)
	}
}
