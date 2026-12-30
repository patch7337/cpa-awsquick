package quickclean

import (
	"strings"
	"testing"
)

func TestV0916BareURITerminatesBeforeXMLTag(t *testing.T) {
	cases := []struct {
		name      string
		input     string
		want      string
		forbidden []string
	}{
		{
			name:      "qw_file_before_decision",
			input:     "see qw-file://workspace/a.txt<decision>secret</decision> end",
			want:      "see a.txt end",
			forbidden: []string{"<decision>", "secret", "</decision>", "qw-file://"},
		},
		{
			name:      "qw_file_before_sources",
			input:     `open qw-file:///workspace/b.go<sources><source id="1">hidden</source></sources>!`,
			want:      "open workspace/b.go!",
			forbidden: []string{"<sources>", "hidden", "</sources>", "qw-file://"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name+"_non_streaming", func(t *testing.T) {
			c := New()
			got := c.Feed(tc.input) + c.Flush()
			for _, f := range tc.forbidden {
				if strings.Contains(got, f) {
					t.Fatalf("non-streaming leaked %q in %q (input=%q)", f, got, tc.input)
				}
			}
			if !strings.Contains(got, tc.want) {
				t.Fatalf("non-streaming got %q, want %q", got, tc.want)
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
			for _, f := range tc.forbidden {
				if strings.Contains(got, f) {
					t.Fatalf("byte-by-byte leaked %q in %q (input=%q)", f, got, tc.input)
				}
			}
			if !strings.Contains(got, tc.want) {
				t.Fatalf("byte-by-byte got %q, want %q", got, tc.want)
			}
		})
	}
}
