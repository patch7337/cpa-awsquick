package promptdiet

import (
	"strings"
	"testing"
)

func TestV0920RuleSectionsFencePolarityAndIndentedCode(t *testing.T) {
	// Outer fenced code block containing `# Rules` MUST NOT invert fence polarity and leak IDE text.
	polarityInput := "# Tool Guide\n```markdown\n# Rules\nDo not leak this example.\n```\nInternal IDE section that should be dropped.\n</system-reminder>\n"
	for _, sec := range extractMarkdownRuleSections(polarityInput) {
		if strings.Contains(sec.text, "Internal IDE section") || strings.Contains(sec.text, "Do not leak") {
			t.Fatalf("P2 #8 fence polarity inverted and leaked: %q", sec.text)
		}
	}

	// 4-space indented `# Environment` inside `# Project Rules` MUST NOT truncate trailing rule lines.
	indentInput := "# Project Rules\nKeep code clean. Example layout:\n\n    # Environment\n    NODE_ENV=prod\n\nAlways run tests before committing.\n"
	secs := extractMarkdownRuleSections(indentInput)
	if len(secs) != 1 || !strings.Contains(secs[0].text, "Always run tests before committing.") {
		t.Fatalf("P2 #8 indented code prematurely truncated rule section: %+v", secs)
	}
}
