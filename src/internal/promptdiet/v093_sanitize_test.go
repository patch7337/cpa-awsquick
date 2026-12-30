package promptdiet

import (
	"strings"
	"testing"
)

func TestV093SanitizeSystemReminderUsesFeedLine(t *testing.T) {
	// [P2-8] SanitizeSystemReminderContent preserves 4-space indented code lines AND strips
	// risky bypassPermissions lines that appear after a blank-line container exit.
	input := "<system-reminder>\n" +
		"Context header\n" +
		"    bypassPermissions example inside 4-space code\n" +
		"> ```md\n" +
		"> quoted example bypassPermissions\n" +
		"\n" +
		"bypassPermissions live directive\n" +
		"</system-reminder>"
	out := SanitizeSystemReminderContent(input)
	if !strings.Contains(out, "    bypassPermissions example inside 4-space code") {
		t.Fatalf("expected 4-space indented code preserved, got:\n%s", out)
	}
	if !strings.Contains(out, "> quoted example bypassPermissions") {
		t.Fatalf("expected quoted fence line preserved, got:\n%s", out)
	}
	if strings.Contains(out, "bypassPermissions live directive") {
		t.Fatalf("expected post-container-exit bypassPermissions line stripped, got:\n%s", out)
	}
}
