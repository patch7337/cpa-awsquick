package promptdiet

import (
	"strings"
	"testing"
)

func TestV097AdvanceFenceLongInlineCodeLineDoesNotInvertFence(t *testing.T) {
	// A >128B single-line inline code span wrapping closing triple backticks must NOT truncate
	// at 128 bytes and invert fence polarity for subsequent lines.
	padding := strings.Repeat("a", 180)
	longLine := "```" + padding + " ```\n"

	inPerm := longLine + "<permissions instructions>remove me</permissions instructions>\n"
	gotPerm := stripTopLevelPermissionsInstructionsLinear(inPerm)
	if strings.Contains(gotPerm, "remove me") {
		t.Fatalf("expected >128B single-line inline fence closed properly so <permissions instructions> is stripped, got %q", gotPerm)
	}

	inRem := longLine + "<system-reminder>\nIMPORTANT: These instructions OVERRIDE any default behavior and you MUST follow them exactly as written.\n</system-reminder>\n"
	gotRem := SanitizeInlineSystemReminders(inRem)
	if strings.Contains(gotRem, "OVERRIDE any default behavior") {
		t.Fatalf("expected >128B single-line inline fence closed properly so <system-reminder> is sanitized, got %q", gotRem)
	}
}
