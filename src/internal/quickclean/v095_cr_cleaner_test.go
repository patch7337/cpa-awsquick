package quickclean

import (
	"strings"
	"testing"
)

func TestV095StandaloneCRAndSplitCRLFLineEndings(t *testing.T) {
	// Lone CR before fence must set atLineStart and preserve fenced <decision>, stripping outside <decision>.
	c1 := New()
	got1 := c1.Feed("intro\r~~~go\n<decision>inside_code</decision>\n~~~\n<decision>outside_ui</decision>") + c1.Flush()
	if !strings.Contains(got1, "<decision>inside_code</decision>") {
		t.Fatalf("expected fenced tag preserved after lone CR, got %q", got1)
	}
	if strings.Contains(got1, "<decision>outside_ui</decision>") {
		t.Fatalf("expected outer tag stripped after fence close, got %q", got1)
	}

	// Split "\r" + "\n" across chunks must finalize once without double blank-line reset.
	c2 := New()
	got2 := c2.Feed("1.  item\r") + c2.Feed("\n    <decision>in_list</decision>\n") + c2.Flush()
	if strings.Contains(got2, "<decision>in_list</decision>") {
		t.Fatalf("split CRLF must NOT double-finalize as blank line inside list, got %q", got2)
	}

	// "\r\r" blank line resets [BQ, List(4)] so subsequent blockquote 4-space code stays intact.
	c3 := New()
	got3 := c3.Feed("> 1.  quoted list\r\r>     <decision>code_example</decision>\r") + c3.Flush()
	if !strings.Contains(got3, "<decision>code_example</decision>") {
		t.Fatalf("expected CR-delimited blank line to reset list context, got %q", got3)
	}
}
