package quickclean

import (
	"strings"
	"testing"
)

func TestV096LoneCRIndentedCodeAndFenceBoundaries(t *testing.T) {
	// [Sub3-P2-6A] Indented code line terminated by lone '\r' must NOT leak following <decision>.
	c1 := New()
	out1 := c1.Feed("> 1.  quoted list\r\r>     <decision>code_example</decision>\r<decision>outside_ui</decision>") + c1.Flush()
	if !strings.Contains(out1, "<decision>code_example</decision>") {
		t.Fatalf("expected indented code example preserved, got %q", out1)
	}
	if strings.Contains(out1, "outside_ui") {
		t.Fatalf("expected <decision>outside_ui</decision> stripped after lone CR, got %q", out1)
	}

	// [Sub3-P2-6B] Fenced block separated by lone '\r' must preserve interior tag and strip exterior tag.
	c2 := New()
	out2 := c2.Feed("intro\r~~~go\r<decision>inside_code</decision>\r~~~\r<decision>outside_ui</decision>") + c2.Flush()
	if !strings.Contains(out2, "<decision>inside_code</decision>") {
		t.Fatalf("expected tag inside lone-CR fence preserved, got %q", out2)
	}
	if strings.Contains(out2, "outside_ui") {
		t.Fatalf("expected tag outside lone-CR fence stripped, got %q", out2)
	}

	// Split chunk boundary between '\r' and '\n' inside indented code line.
	c3 := New()
	part := c3.Feed("    <decision>code_ex</decision>\r") + c3.Feed("\n<decision>strip_me</decision>") + c3.Flush()
	if !strings.Contains(part, "<decision>code_ex</decision>") || strings.Contains(part, "strip_me") {
		t.Fatalf("split CRLF inside indented code line misbehaved: %q", part)
	}
}
