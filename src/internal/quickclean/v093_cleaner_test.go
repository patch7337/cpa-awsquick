package quickclean

import (
	"strings"
	"testing"
)

func TestV093CleanerPartialExitAndLongTildeOpener(t *testing.T) {
	// [P1-9] Chunked "<decis" after blank line inside container fence auto-closes immediately.
	c := New()
	_ = c.Feed("> ```go\n> x := 1\n\n")
	part := c.Feed("<decis")
	if strings.Contains(part, "<decis") {
		t.Fatalf("expected partial <decis tag held after auto-close, got %q", part)
	}
	rest := c.Feed("ion>drop</decision>keep")
	flushed := c.Flush()
	combined := part + rest + flushed
	if strings.Contains(combined, "<decision>") || !strings.Contains(combined, "keep") {
		t.Fatalf("expected <decision> stripped after partial auto-close, got %q", combined)
	}

	// [P2-6] >4096B "> ~~~" opener inside blockquote must keep blockquote context.
	c2 := New()
	longOpen := "> ~~~text " + strings.Repeat("a", 4100)
	_ = c2.Feed(longOpen)
	body := c2.Feed("\n> <decision>inside_fence</decision>\n\n")
	after := c2.Feed("<decision>outside</decision>done") + c2.Flush()
	if !strings.Contains(body, "<decision>inside_fence</decision>") {
		t.Fatalf("expected >4096B container tilde fence to preserve inner tag, got %q", body)
	}
	if strings.Contains(after, "<decision>outside</decision>") || !strings.Contains(after, "done") {
		t.Fatalf("expected tag after container exit stripped, got %q", after)
	}
}
