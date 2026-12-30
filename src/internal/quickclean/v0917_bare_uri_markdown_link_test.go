package quickclean

import (
	"strings"
	"testing"
)

func TestV0917BareURITerminatesBeforeMarkdownLink(t *testing.T) {
	cases := []struct {
		name      string
		input     string
		want      string
		forbidden []string
	}{
		{
			name:      "qw_file_before_agent_link",
			input:     "see qw-file://workspace/a.txt[docs](agent://abc) end",
			want:      "see a.txtdocs end",
			forbidden: []string{"qw-file://", "agent://"},
		},
		{
			name:      "qw_file_before_kg_link",
			input:     "ref qw-file://workspace/b.go[node](kg://node/1)!",
			want:      "ref b.gonode!",
			forbidden: []string{"qw-file://", "kg://"},
		},
		{
			name:      "qw_file_before_conversation_link",
			input:     "log qw-file://workspace/c.md[chat](conversation://123)",
			want:      "log c.mdchat",
			forbidden: []string{"qw-file://", "conversation://"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name+"_non_streaming", func(t *testing.T) {
			c := New()
			got := c.Feed(tc.input) + c.Flush()
			for _, f := range tc.forbidden {
				if strings.Contains(got, f) {
					t.Fatalf("non-streaming leaked %q in %q", f, got)
				}
			}
			if got != tc.want {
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
					t.Fatalf("byte-by-byte leaked %q in %q", f, got)
				}
			}
			if got != tc.want {
				t.Fatalf("byte-by-byte got %q, want %q", got, tc.want)
			}
		})
	}
}
