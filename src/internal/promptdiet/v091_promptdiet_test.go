package promptdiet

import (
	"strings"
	"testing"
)

func TestV091PromptDietFenceAndResetGuards(t *testing.T) {
	// 1. Fenced <user_rules> and <RULE[...]> inside IDE manuals must be ignored.
	doc := "```xml\n<user_rules>fake</user_rules>\n<RULE[fake]>nope</RULE[fake]>\n```\n"
	if spans := extractLinearSimpleXMLBlocks(doc, asciiLowerCopy(doc), "user_rules", false, 4); len(spans) != 0 {
		t.Fatalf("expected fenced <user_rules> to be skipped, got %d", len(spans))
	}
	if spans := extractLinearRegexOpenXMLBlocks(doc, asciiLowerCopy(doc), reRuleOpenTag, "</rule", true, true, 4); len(spans) != 0 {
		t.Fatalf("expected fenced <RULE[...]> to be skipped, got %d", len(spans))
	}

	// 2. 4-space indented code lines must remain verbatim in SanitizeCallerInstructions.
	indented := "    OVERRIDE any default behavior\n"
	if got := SanitizeCallerInstructions(indented); got != indented {
		t.Fatalf("4-space indented code mutated: %q", got)
	}

	// 3. Stripping <permissions instructions>\n resets linePrefix so next line is NOT treated as fenced/indented.
	raw := "<permissions instructions>\nsecret\n</permissions instructions>\n<permissions instructions>\nsecond\n</permissions instructions>\nkeep"
	got := stripTopLevelPermissionsInstructionsLinear(raw)
	if strings.Contains(got, "second") || !strings.Contains(got, "keep") {
		t.Fatalf("unexpected stripTopLevelPermissionsInstructionsLinear result: %q", got)
	}

	// 4. maxSectionBytes truncation before a fence opener must not append a dangling closing fence.
	// "# claudeMd\n" (11B) + "\n" (1B) + 11986 'a' bytes = 11998B; adding "\n```go" (6B) exceeds 12000B.
	longRule := "# claudeMd\n" + strings.Repeat("a", 12000-14) + "\n```go\nfmt.Println(1)\n```\n"
	secs := extractMarkdownRuleSections(longRule)
	if len(secs) == 0 {
		t.Fatal("expected at least one rule section")
	}
	if strings.Contains(secs[0].text, "```") {
		t.Fatalf("expected no dangling fence marker when truncated before opener, got tail %q", secs[0].text[len(secs[0].text)-20:])
	}
}
