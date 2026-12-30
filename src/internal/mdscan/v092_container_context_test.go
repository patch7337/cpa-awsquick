package mdscan

import "testing"

func TestV092ContainerContextAndCommonMarkRules(t *testing.T) {
	// [P1-9a] Top-level fence never strips newly introduced '>' or '- '; container fence ignores deeper '>>'.
	var ft FenceTracker
	ft.FeedLine("```markdown")
	if !ft.Inside() {
		t.Fatal("expected top-level fence open")
	}
	for _, fake := range []string{"> ```", "- ```", "1. ```"} {
		ft.FeedLine(fake)
		if !ft.Inside() {
			t.Fatalf("top-level fence must ignore fake close %q", fake)
		}
	}
	ft.FeedLine("```")
	if ft.Inside() {
		t.Fatal("expected top-level fence closed")
	}

	ft.FeedLine("> ```markdown")
	if !ft.Inside() {
		t.Fatal("expected blockquote fence open")
	}
	ft.FeedLine(">> ```")
	if !ft.Inside() {
		t.Fatal("blockquote fence must ignore deeper `>> ``` `")
	}
	ft.FeedLine("> ```")
	if ft.Inside() {
		t.Fatal("expected blockquote fence closed")
	}

	// [P1-9b] List indent must NOT leak across blockquote depth change.
	ctx := UpdateContainerContext(ContainerContext{}, []byte("10. item"))
	if !IsIndentedCodeInContext([]byte(">     <client_tool_call>"), ctx) {
		t.Fatal("expected `>     <client_tool_call>` after `10. item` to be indented code")
	}

	// [P1-9c] Unclosed container fence auto-closes after a blank line followed by a non-container line.
	ft.Reset()
	ft.FeedLine("> ```go")
	ft.FeedLine("> code")
	ft.FeedLine("")
	if !ft.Inside() {
		t.Fatal("blank line alone inside container fence should wait for next line")
	}
	if ft.FeedLine("<client_tool_call>real</client_tool_call>") {
		t.Fatal("expected top-level line after blank line to auto-close container fence and parse as non-code")
	}
	if ft.Inside() {
		t.Fatal("expected unclosed container fence auto-closed after blank line exit")
	}

	// [P1-9d] CommonMark §5.1: `>\t` consumes only 1 separator column (leaving 2 cols).
	if IsIndentedCodeInContext([]byte(">\tprose"), ContainerContext{}) {
		t.Fatal("expected `>\\tprose` (2 remaining cols) NOT to be indented code")
	}
	if !IsIndentedCodeInContext([]byte(">\t\tcode"), ContainerContext{}) {
		t.Fatal("expected `>\\t\\tcode` (6 remaining cols) to be indented code")
	}
}
