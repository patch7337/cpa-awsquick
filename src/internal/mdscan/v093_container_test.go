package mdscan

import (
	"bytes"
	"strings"
	"testing"
)

func TestV093LooseListPartialExitAndLinePrefixOverflow(t *testing.T) {
	// [P2-6a] Blank line inside blockquote (`> `) preserves enclosing loose list indent.
	var ctx ContainerContext
	ctx = UpdateContainerContext(ctx, []byte("> 1.  first item"))
	if !ctx.HasContainer() || ctx.ListIndentCols != 4 {
		t.Fatalf("expected [BQ, List(4)], got %+v", ctx)
	}
	ctx = UpdateContainerContext(ctx, []byte("> "))
	if ctx.ListIndentCols != 4 {
		t.Fatalf("expected loose list indent 4 preserved on blank '> ' line, got %+v", ctx)
	}
	if !IsIndentedCodeInContext([]byte(">         code"), ctx) {
		t.Fatalf("expected 8-col indented line inside '> 1.  ' (ListIndentCols=4) to be indented code")
	}

	// [P1-9] FenceTracker preserves outer list indent when exiting inner blockquote after blank line.
	var ft FenceTracker
	ft.FeedLine("10. > ```go\n")
	ft.FeedLine("10. > x := 1\n")
	ft.FeedLine("\n")
	isCode := ft.FeedLine("    still_list_body\n")
	if isCode {
		t.Fatalf("expected 4-col line inside outer 10. list item NOT to be indented code")
	}
	if ft.ContainerCtx().ListIndentCols != 4 {
		t.Fatalf("expected outer List(4) preserved after exiting inner blockquote, got %+v", ft.ContainerCtx())
	}

	// [P1-9] CheckPartialOpenFenceLineAfterBlank exits on "<client_" / "<decis" while holding whitespace.
	openCtx := UpdateContainerContext(ContainerContext{}, []byte("> ```go"))
	if !CheckPartialOpenFenceLineAfterBlank([]byte("<client_"), openCtx, true) {
		t.Fatal("expected <client_ after blank line to auto-close blockquote fence")
	}
	if !CheckPartialOpenFenceLineAfterBlank([]byte("<decis"), openCtx, true) {
		t.Fatal("expected <decis after blank line to auto-close blockquote fence")
	}
	if CheckPartialOpenFenceLineAfterBlank([]byte("  "), openCtx, true) {
		t.Fatal("expected whitespace-only partial line to keep waiting")
	}

	// [P2-6b] LinePrefixTracker.wsOverflow must NOT trigger on 200 spaces? No: non-WS bytes >= 256 total.
	var lp LinePrefixTracker
	lp.FeedBytes([]byte("  " + strings.Repeat("a", 280)))
	if lp.wsOverflow {
		t.Fatal("wsOverflow must remain false when leading whitespace < maxLinePrefixWSBuf")
	}
	if lp.IsIndentedCodeInContext(ContainerContext{}) {
		t.Fatal("2 leading spaces + 280 chars must NOT be misclassified as indented code")
	}
	lp.Reset()
	lp.FeedBytes(bytes.Repeat([]byte(" "), 260))
	lp.FeedBytes([]byte("x"))
	if !lp.wsOverflow || !lp.IsIndentedCodeInContext(ContainerContext{}) {
		t.Fatal("expected wsOverflow=true and indented code for 260 leading spaces")
	}
}
