package quickclean

import (
	"strings"
	"testing"
)

func TestV0919BareURIAdjacentEmptyScheme(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  string
	}{
		{"adjacent_empty_then_local", "qw-file://qw-file:///Users/alice/a.go", "`/Users/alice/a.go`"},
		{"sentence_adjacent_empty", "open qw-file://qw-file:///Users/alice/a.go now", "open `/Users/alice/a.go` now"},
		{"filename_starts_with_q", "open qw-file://quality.go now", "open quality.go now"},
	}
	for _, tc := range cases {
		t.Run(tc.name+"_non_streaming", func(t *testing.T) {
			c := New()
			got := c.Feed(tc.input) + c.Flush()
			if strings.Contains(got, "qw-file://") || got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
		t.Run(tc.name+"_byte_by_byte", func(t *testing.T) {
			c := New()
			var b strings.Builder
			raw := []byte(tc.input)
			for i := 0; i < len(raw); i++ {
				b.WriteString(c.FeedBytes(raw[i : i+1]))
			}
			b.WriteString(c.Flush())
			got := b.String()
			if strings.Contains(got, "qw-file://") || got != tc.want {
				t.Fatalf("byte-by-byte got %q, want %q", got, tc.want)
			}
		})
	}
}
