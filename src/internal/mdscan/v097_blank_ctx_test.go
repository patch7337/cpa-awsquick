package mdscan

import "testing"

func TestV097BlankCtxPreservesOuterListInsideBlockquote(t *testing.T) {
	// Outer BQ -> List(4) -> Inner BQ fence, then quoted blank line ">\n",
	// then ">     ```xml" must auto-close inner fence while preserving [BQ, List(4)].
	var ft FenceTracker
	if !ft.FeedLine("> 10. > ```go\n") {
		t.Fatal("expected nested fence opener to be masked")
	}
	if !ft.FeedLine(">\n") {
		t.Fatal("expected quoted blank line inside fence to stay masked before exit")
	}
	if ft.FeedLine(">     ```xml\n") {
		// Opening a new fence under [BQ, List(4)] IS masked as a fence opener!
	}
	if !ft.Inside() {
		t.Fatal("expected >     ```xml to open a fence under preserved [BQ, List(4)]")
	}
	ctx := ft.ContainerCtx()
	if ctx.BlockquoteDepth != 1 || ctx.ListIndentCols != 4 {
		t.Fatalf("expected preserved outer [BQ(1), List(4)], got %+v", ctx)
	}

	// Double blank (quoted blank then wholly blank) clears outer containers too.
	var ft2 FenceTracker
	ft2.FeedLine("> 10. > ```go\n")
	ft2.FeedLine(">\n")
	ft2.FeedLine("\n")
	ft2.FeedLine("    ```xml\n")
	if ft2.Inside() {
		t.Fatal("expected wholly blank line to close outer [BQ, List(4)] so 4-space line is indented code, not fence")
	}
	if ft2.ContainerCtx().HasContainer() {
		t.Fatalf("expected empty ContainerContext after wholly blank line, got %+v", ft2.ContainerCtx())
	}
}
