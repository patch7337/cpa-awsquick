package quickclean

import (
	"strings"
	"testing"
)

func TestV092CleanerFlushSegmentEOFIndentAndBlankReset(t *testing.T) {
	// [P2-8] FlushSegment rewrites bare qw-file:// URI appearing mid-segment (not just at index 0).
	c := New()
	out := c.Feed("See qw-file://workspace/a.txt") + c.FlushSegment()
	if strings.Contains(out, "qw-file://") {
		t.Fatalf("expected FlushSegment to rewrite mid-segment bare qw-file:// URI, got %q", out)
	}

	// [P2-8] EOF nl<0 indented code preserves `    <decision>...</decision>`.
	c2 := New()
	in := "    <decision>keep me</decision>"
	got := c2.Feed(in) + c2.Flush()
	if got != in {
		t.Fatalf("expected EOF indented code preserved verbatim, got %q want %q", got, in)
	}

	// [P2-8] Whitespace/blockquote-only blank line resets stray unclosed inline backtick.
	c3 := New()
	cleaned := c3.Feed("stray `tick\n> \n<decision id=\"1\">drop</decision>\n") + c3.Flush()
	if strings.Contains(cleaned, "<decision") {
		t.Fatalf("expected blockquote blank line to reset inline code and strip <decision>, got %q", cleaned)
	}
}
