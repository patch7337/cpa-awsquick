package quickclean

import (
	"strings"
	"testing"
)

func TestV098InlineCodeSplitCRLFAndFlushSegmentIncompletePrefixes(t *testing.T) {
	// [1.5a] Split \r + \n inside CommonMark multi-line inline code span across FlushSegment
	// must keep inInlineCode=true and preserve code literal while stripping external artifact.
	c := New()
	got := c.Feed("`line1\r")
	got += c.FlushSegment()
	got += c.Feed("\n<decision>keep</decision>`\r\n<decision>strip</decision>")
	got += c.Flush()
	if !strings.Contains(got, "<decision>keep</decision>") {
		t.Fatalf("expected multi-line inline code span preserved across split CRLF, got %q", got)
	}
	if strings.Contains(got, "<decision>strip</decision>") {
		t.Fatalf("expected external <decision> stripped after closing inline code backtick, got %q", got)
	}

	// [1.5b] FlushSegment holds 1..3 byte artifact tag prefixes, incomplete markdown links,
	// and incomplete fence openers instead of leaking raw internal syntax.
	cTag := New()
	outTag := cTag.Feed("Hello <de")
	outTag += cTag.FlushSegment()
	outTag += cTag.Feed("cision>internal</decision> world")
	outTag += cTag.Flush()
	if strings.Contains(outTag, "internal") || strings.Contains(outTag, "<decision>") {
		t.Fatalf("expected partial <de held by FlushSegment and stripped, got %q", outTag)
	}

	cLink := New()
	outLink := cLink.Feed("[doc](qw-file://workspace/a.pdf")
	outLink += cLink.FlushSegment()
	outLink += cLink.Feed(")")
	outLink += cLink.Flush()
	if strings.Contains(outLink, "qw-file://") {
		t.Fatalf("expected incomplete qw-file:// markdown link held by FlushSegment and rewritten, got %q", outLink)
	}

	cFence := New()
	outFence := cFence.Feed("```go")
	outFence += cFence.FlushSegment()
	outFence += cFence.Feed("\n<decision>code</decision>\n```\n")
	outFence += cFence.Flush()
	if !strings.Contains(outFence, "<decision>code</decision>") {
		t.Fatalf("expected incomplete fence opener held by FlushSegment so code stays protected, got %q", outFence)
	}
}
