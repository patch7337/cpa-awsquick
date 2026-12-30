package quickclean

import (
	"strings"
	"testing"
)

func TestV0920BareURIEmptyRestAndWorkspaceParity(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  string
	}{
		{"root_slash", "open qw-file:/// now", "open  now"},
		{"workspace_slash", "open qw-file://workspace/ now", "open  now"},
		{"workspace_no_slash", "open qw-file://workspace now", "open  now"},
		{"workspace_file", "open qw-file://workspace/a.txt now", "open a.txt now"},
		{"triple_slash_workspace_preserved", "open qw-file:///workspace/b.go now", "open workspace/b.go now"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := New()
			got := c.Feed(tc.input) + c.Flush()
			if strings.Contains(got, "qw-file://") || got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}
