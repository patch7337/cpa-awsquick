package quickclean

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestV099FlushSegmentLinkSchemeUTF8AndInlineCRFixes(t *testing.T) {
	// [1] Markdown link whose label contains ')' must not flush prematurely and leak qw-file://.
	cLink := New()
	outLink := cLink.Feed("[API (v2)](qw-f") + cLink.FlushSegment() + cLink.Feed("ile://workspace/a.pdf)") + cLink.Flush()
	if strings.Contains(outLink, "qw-file://") || outLink != "API (v2)" {
		t.Fatalf("expected link with ')' in label held and rewritten, got %q", outLink)
	}

	// [2] Bare Quick URI scheme prefix split across FlushSegment must be held and stripped.
	cBare := New()
	outBare := cBare.Feed("See qw-f") + cBare.FlushSegment() + cBare.Feed("ile://workspace/a.pdf") + cBare.Flush()
	if strings.Contains(outBare, "qw-file://") || outBare != "See a.pdf" {
		t.Fatalf("expected split bare qw-file:// URI held and stripped, got %q", outBare)
	}

	// [3] Trailing incomplete multi-byte UTF-8 sequence must stay buffered across FlushSegment.
	cUTF8 := New()
	p1 := cUTF8.FeedBytes([]byte("你好\xe4"))
	p2 := cUTF8.FlushSegment()
	if !utf8.ValidString(p1) || !utf8.ValidString(p2) {
		t.Fatalf("FlushSegment emitted invalid UTF-8: p1=%q p2=%q", p1, p2)
	}
	p3 := cUTF8.FeedBytes([]byte("\xb8\xad")) + cUTF8.Flush()
	if p1+p2+p3 != "你好中" {
		t.Fatalf("expected intact UTF-8 across FlushSegment, got %q", p1+p2+p3)
	}

	// [4] Single-line triple-backtick span followed by unclosed inline backtick + '\r' across
	// FlushSegment must keep inInlineCode=true so <decision> remains verbatim.
	cCR := New()
	gotCR := cCR.Feed("```a``` `line1\r") + cCR.FlushSegment() + cCR.Feed("\n<decision>keep</decision>`\r\n") + cCR.Flush()
	if !strings.Contains(gotCR, "<decision>keep</decision>") {
		t.Fatalf("expected inline code preserved across split \\r + \\n FlushSegment, got %q", gotCR)
	}
}
