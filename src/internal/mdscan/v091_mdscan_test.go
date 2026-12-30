package mdscan

import (
	"bytes"
	"strings"
	"testing"
)

func TestV091CommonMarkContainerAndListRules(t *testing.T) {
	// 1. `> 10. ` followed by `>     ```xml` (6 visual columns = blockquote `> ` 2 + 4 spaces).
	listCols, ok := DetectListItemContentIndent([]byte("> 10. "))
	if !ok || listCols != 6 {
		t.Fatalf("DetectListItemContentIndent(`> 10. `) = (%d, %v), want (6, true)", listCols, ok)
	}
	ch, n, info, inCont, indentCols, ok := ParseFenceOpenWithIndent([]byte(">     ```xml"), listCols)
	if !ok || ch != '`' || n != 3 || info != "xml" || !inCont || indentCols != 6 {
		t.Fatalf("ParseFenceOpenWithIndent(`>     ```xml`, 6) = (%q,%d,%q,%v,%d,%v)", ch, n, info, inCont, indentCols, ok)
	}
	if IsIndentedCodeLine([]byte(">     ```xml"), listCols) {
		t.Fatal("expected list-continuation fence inside blockquote NOT to be indented code")
	}

	// 2. CommonMark §5.2 Rule 3: >=5 spaces after list marker yields markerCols + 1.
	rule3Cols, ok := DetectListItemContentIndent([]byte("1.     code"))
	if !ok || rule3Cols != 3 {
		t.Fatalf("DetectListItemContentIndent(`1.     code`) = (%d, %v), want (3, true)", rule3Cols, ok)
	}
	if !IsIndentedCodeLine([]byte("1.     ```xml"), rule3Cols) {
		t.Fatal("expected `1.     ```xml` (>=5 spaces after marker) to remain indented code")
	}

	// 3. Blockquote 4-space indented code line (`>     <client_tool_call>`).
	if !IsIndentedCodeLine([]byte(">     <client_tool_call>"), 0) {
		t.Fatal("expected `>     <client_tool_call>` to be recognized as indented code")
	}
	var ft FenceTracker
	if !ft.FeedLine(">     <RULE[example]>") {
		t.Fatal("expected FenceTracker.FeedLine to mark `>     <RULE[example]>` as code line")
	}
	if ft.Inside() {
		t.Fatal("indented code line must not latch FenceTracker.Inside()")
	}

	// 4. LinePrefixTracker tracks >64B whitespace without truncation undercount.
	var tr LinePrefixTracker
	tr.FeedBytes(bytes.Repeat([]byte{' '}, 80))
	tr.FeedBytes([]byte("<client_tool_call>"))
	if tr.LeadingCols() != 80 {
		t.Fatalf("LeadingCols = %d, want 80", tr.LeadingCols())
	}
	if !tr.IsIndentedCode(0) {
		t.Fatal("expected 80-space leading line to be indented code")
	}
	tr.Reset()
	tr.FeedBytes([]byte(strings.Repeat(" ", 2)))
	tr.FeedBytes([]byte("text"))
	if tr.IsIndentedCode(0) {
		t.Fatal("expected 2-space indented prose NOT to be indented code")
	}
}
