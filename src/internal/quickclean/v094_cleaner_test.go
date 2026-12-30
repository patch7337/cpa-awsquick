package quickclean

import (
	"strings"
	"testing"
)

func TestV094CleanerLongBacktickPartialExitAndBlankLine(t *testing.T) {
	// [P1-2] "- <decis" after blank line inside list fence auto-closes and strips both tags.
	cList := New()
	_ = cList.Feed("1.  ```go\n    x := 1\n\n")
	p1 := cList.Feed("- <decis")
	p2 := cList.Feed("ion>drop</decision>\n<decision>also_drop</decision>") + cList.Flush()
	if strings.Contains(p1+p2, "<decision>") {
		t.Fatalf("expected decision tags stripped after '- <decis' exit, got %q", p1+p2)
	}

	// [P1-4a] >4096B backtick fence opener preserves inner tag across blank line and strips outside tag.
	cLong := New()
	_ = cLong.Feed("```go " + strings.Repeat("a", 4100))
	out := cLong.Feed("\n\n<decision>inside_code</decision>\n```\n<decision>outside_ui</decision>") + cLong.Flush()
	if !strings.Contains(out, "<decision>inside_code</decision>") {
		t.Fatalf("expected inner code tag preserved in >4096B backtick fence, got %q", out)
	}
	if strings.Contains(out, "<decision>outside_ui</decision>") {
		t.Fatalf("expected outer UI tag stripped after >4096B backtick fence close, got %q", out)
	}

	// [P1-4b] Blank line resets [BQ, List(4)] so new blockquote's 4-space indented code stays intact.
	cBlank := New()
	outBlank := cBlank.Feed("> 1.  quoted list\n\n>     <decision>code_example</decision>\n") + cBlank.Flush()
	if !strings.Contains(outBlank, "<decision>code_example</decision>") {
		t.Fatalf("expected 4-space code inside new blockquote preserved after blank line, got %q", outBlank)
	}
}
