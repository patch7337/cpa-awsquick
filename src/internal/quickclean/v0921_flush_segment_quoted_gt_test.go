package quickclean

import (
	"strings"
	"testing"
)

func TestV0921FlushSegmentHoldsQuotedGreaterThanArtifactHeader(t *testing.T) {
	c := New()
	s1 := c.Feed(`<artifact title="a>b`)
	s2 := c.FlushSegment()
	s3 := c.Feed(`">secret</artifact>`) + c.Flush()
	combined := s1 + s2 + s3
	if strings.Contains(combined, "<artifact") || strings.Contains(combined, "secret") || strings.Contains(combined, "</artifact>") {
		t.Fatalf("P2-4 FlushSegment leaked artifact with quoted '>': s1=%q s2=%q s3=%q", s1, s2, s3)
	}
}
