package quickclean

import (
	"strings"
	"testing"
)

func TestV097FlushSegmentCRAndBlankCtxPreservation(t *testing.T) {
	// [Item 7a] FlushSegment on trailing '\r' must finalize line, set atLineStart=true,
	// and preserve split CRLF without creating a spurious blank line inside a container fence.
	c := New()
	out := c.Feed("> ```go\r\n> code\r")
	out += c.FlushSegment()
	out += c.Feed("\n>     still_in_fence\n> ```\n")
	out += c.Flush()
	if !c.atLineStart {
		t.Fatal("expected atLineStart=true after FlushSegment on complete line")
	}
	if !strings.Contains(out, "> code\r\n>     still_in_fence\n> ```\n") {
		t.Fatalf("unexpected split CRLF fence output: %q", out)
	}

	// [Item 7b] FlushSegment on bare '\r' prose followed by quick artifact on next line.
	c2 := New()
	got2 := c2.Feed("hello\r")
	got2 += c2.FlushSegment()
	got2 += c2.Feed("```go\n<decision>keep_code</decision>\n```\n")
	got2 += c2.Flush()
	if !strings.Contains(got2, "<decision>keep_code</decision>") {
		t.Fatalf("expected bare \\r FlushSegment to set atLineStart=true so ```go fence opens and preserves code, got %q", got2)
	}

	// [Item 7c] Split CR/LF across indentedCodeLine and inInlineCode.
	c3 := New()
	got3 := c3.Feed("    code\r")
	got3 += c3.FlushSegment()
	got3 += c3.Feed("\n```go\n<decision>keep</decision>\n```\n")
	got3 += c3.Flush()
	if !strings.Contains(got3, "<decision>keep</decision>") {
		t.Fatalf("expected indented code split CRLF to reopen fence cleanly, got %q", got3)
	}

	// [Item 5] Cleaner preserves outer [BQ, List(4)] across quoted blank line inside inner BQ fence.
	c4 := New()
	got4 := c4.Feed("> 10. > ```go\n>\n>     ```xml\n>     <decision>in_fence</decision>\n>     ```\n")
	got4 += c4.Flush()
	if !strings.Contains(got4, "<decision>in_fence</decision>") {
		t.Fatalf("expected outer [BQ, List(4)] preserved after quoted blank line so new fence protects <decision>, got %q", got4)
	}
}
