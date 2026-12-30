package quickclean

import (
	"testing"
	"unicode/utf8"
)

func TestV0910FlushSegmentBareQuickURIIncompleteUTF8(t *testing.T) {
	c := New()
	p1 := c.FeedBytes([]byte("See qw-file://workspace/报告\xe4"))
	p2 := c.FlushSegment()
	if !utf8.ValidString(p1) || !utf8.ValidString(p2) {
		t.Fatalf("FlushSegment broke UTF-8 inside bare Quick URI: p1=%q p2=%q", p1, p2)
	}
	p3 := c.FeedBytes([]byte("\xb8\xad.pdf")) + c.Flush()
	if got := p1 + p2 + p3; got != "See 报告中.pdf" {
		t.Fatalf("unexpected rewritten URI output: got=%q want=%q", got, "See 报告中.pdf")
	}
}
