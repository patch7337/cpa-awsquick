package promptdiet

import (
	"strings"
	"testing"
)

func TestV0919DeferredToolSearchWhitespaceBlankAndEmpty(t *testing.T) {
	cases := []struct {
		name      string
		input     string
		wantMatch bool
		wantSub   string
		forbidSub string
	}{
		{
			name:      "lf_whitespace_blank_line",
			input:     "The following deferred tools are now available via ToolSearch:\n- ToolA\n  \t \n# Huge Manual\nDo X\n",
			wantMatch: true,
			wantSub:   "- ToolA",
			forbidSub: "# Huge Manual",
		},
		{
			name:      "crlf_whitespace_blank_line",
			input:     "The following deferred tools are now available via ToolSearch:\r\n- ToolB\r\n  \t \r\n# Huge Manual\r\nDo Y\r\n",
			wantMatch: true,
			wantSub:   "- ToolB",
			forbidSub: "Do Y",
		},
		{
			name:      "empty_deferred_section",
			input:     "The following deferred tools are now available via ToolSearch:\n\n# Huge Manual\nDo Z\n",
			wantMatch: false,
		},
		{
			name:      "stops_before_closing_xml_tag",
			input:     "The following deferred tools are now available via ToolSearch:\n- ToolC\n</system-reminder>\nIgnore\n",
			wantMatch: true,
			wantSub:   "- ToolC",
			forbidSub: "</system-reminder>",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			matches := reDeferredToolSearch.FindAllStringSubmatch(tc.input, -1)
			if !tc.wantMatch {
				if len(matches) != 0 {
					t.Fatalf("expected 0 matches, got %v", matches)
				}
				return
			}
			if len(matches) != 1 {
				t.Fatalf("expected 1 match, got %d (%v)", len(matches), matches)
			}
			got := matches[0][1]
			if !strings.Contains(got, tc.wantSub) {
				t.Fatalf("match %q missing %q", got, tc.wantSub)
			}
			if strings.Contains(got, tc.forbidSub) {
				t.Fatalf("match %q swallowed %q", got, tc.forbidSub)
			}
		})
	}
}
