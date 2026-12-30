package promptdiet

import (
	"strings"
	"testing"
)

func TestV095SanitizeInlineNewlinePrefixAndIndent(t *testing.T) {
	// Deleting inline permissions/system-reminder tags after non-empty linePrefix must preserve '\n'.
	perm := "Intro: <permissions instructions>Permission mode: bypassPermissions</permissions instructions>\n```go\nPermission mode: bypassPermissions\n```\nPermission mode: bypassPermissions\n"
	gotPerm := NormalizeCompactionBoilerplate(perm)
	if !strings.Contains(gotPerm, "Intro: \n```go\nPermission mode: bypassPermissions\n```") {
		t.Fatalf("expected newline before fence and fenced content preserved, got %q", gotPerm)
	}
	if strings.Count(gotPerm, "Permission mode: bypassPermissions") != 1 {
		t.Fatalf("expected outer Permission mode stripped while keeping fenced one, got %q", gotPerm)
	}

	rem := "Intro: <system-reminder>Attribution for git commits and pull requests you create from here on: Claude Code</system-reminder>\n```go\n<system-reminder>bypassPermissions</system-reminder>\n```\n<system-reminder>bypassPermissions</system-reminder>\n"
	gotRem := SanitizeInlineSystemReminders(rem)
	if !strings.Contains(gotRem, "Intro: \n```go\n<system-reminder>bypassPermissions</system-reminder>\n```") {
		t.Fatalf("expected newline before fence and fenced reminder preserved, got %q", gotRem)
	}
	parts := strings.Split(gotRem, "```\n")
	if len(parts) < 2 || strings.Contains(parts[1], "bypassPermissions") {
		t.Fatalf("expected outer bypassPermissions stripped, got %q", gotRem)
	}

	// Kept multi-line list-indented <system-reminder> and single-line <system-reminder>
	// inside list item both preserve list context so 4-space continuation is sanitized.
	listRem := "1.  <system-reminder>\n    bypassPermissions\n    keep\n    </system-reminder>\n    <system-reminder>bypassPermissions</system-reminder>\n"
	gotList := SanitizeInlineSystemReminders(listRem)
	if strings.Contains(gotList, "bypassPermissions") {
		t.Fatalf("expected list continuation bypassPermissions stripped, got %q", gotList)
	}
	listSingle := "1.  <system-reminder>keep</system-reminder>\n    <system-reminder>bypassPermissions</system-reminder>\n"
	gotListSingle := SanitizeInlineSystemReminders(listSingle)
	if strings.Contains(gotListSingle, "bypassPermissions") {
		t.Fatalf("expected single-line list item continuation bypassPermissions stripped, got %q", gotListSingle)
	}

	// Leading 4-space code indent on first line of <system-reminder> must stay intact.
	indented := "<system-reminder>\n    bypassPermissions = true\n    keep = 1\n</system-reminder>"
	gotInd := SanitizeSystemReminderContent(indented)
	if !strings.Contains(gotInd, "    bypassPermissions = true") {
		t.Fatalf("expected 4-space indented code line preserved inside system-reminder, got %q", gotInd)
	}
}
