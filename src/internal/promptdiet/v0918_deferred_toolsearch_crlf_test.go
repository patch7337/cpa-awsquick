package promptdiet

import (
	"strings"
	"testing"
)

func TestV0918DeferredToolSearchCRLFBoundary(t *testing.T) {
	input := "The following deferred tools are now available via ToolSearch:\r\n- ToolA\r\n\r\n# Huge Manual\r\nDo X\r\n"
	matches := reDeferredToolSearch.FindAllStringSubmatch(input, -1)
	if len(matches) != 1 {
		t.Fatalf("expected 1 deferred ToolSearch match, got %d (%v)", len(matches), matches)
	}
	got := matches[0][1]
	if strings.Contains(got, "# Huge Manual") || strings.Contains(got, "Do X") {
		t.Fatalf("reDeferredToolSearch swallowed subsequent CRLF section: %q", got)
	}
	if !strings.Contains(got, "- ToolA") {
		t.Fatalf("expected - ToolA retained, got %q", got)
	}
}
