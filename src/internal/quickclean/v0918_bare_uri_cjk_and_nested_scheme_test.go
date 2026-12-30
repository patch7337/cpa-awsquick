package quickclean

import (
	"strings"
	"testing"
)

func TestV0918BareURICJKAndNestedSchemeTermination(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  string
	}{
		{"paren_nested", "see qw-file://workspace/a.txt(ref qw-file://workspace/b.txt) end", "see a.txt(ref b.txt) end"},
		{"ideographic_comma", "see qw-file://workspace/a.txt、qw-file://workspace/b.txt", "see a.txt、b.txt"},
		{"fullwidth_colon", "see qw-file://workspace/a.txt：qw-file://workspace/b.txt", "see a.txt：b.txt"},
		{"smart_quote", "see qw-file://workspace/a.txt”qw-file://workspace/b.txt", "see a.txt”b.txt"},
		{"adjacent_no_sep", "see qw-file://workspace/a.txtqw-file://workspace/b.txt end", "see a.txtb.txt end"},
	}

	for _, tc := range cases {
		t.Run(tc.name+"_non_streaming", func(t *testing.T) {
			c := New()
			got := c.Feed(tc.input) + c.Flush()
			if strings.Contains(got, "qw-file://") {
				t.Fatalf("leaked qw-file:// in %q", got)
			}
			if got != tc.want {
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
			if strings.Contains(got, "qw-file://") {
				t.Fatalf("byte-by-byte leaked qw-file:// in %q", got)
			}
			if got != tc.want {
				t.Fatalf("byte-by-byte got %q, want %q", got, tc.want)
			}
		})
	}
}
