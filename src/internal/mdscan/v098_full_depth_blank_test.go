package mdscan

import "testing"

func TestV098FullDepthContainerBlankLineAutoClosesFence(t *testing.T) {
	// Single-level blockquote fence followed by quoted blank line ">\n" must set sawBlank=true
	// so exiting the blockquote closes the fence.
	var ft FenceTracker
	if !ft.FeedLine("> ```go\n") {
		t.Fatal("expected blockquote fence opener masked")
	}
	if !ft.FeedLine(">\n") {
		t.Fatal("expected quoted blank line inside fence masked")
	}
	if ft.FeedLine("<client_tool_call>{}</client_tool_call>\n") {
		t.Fatal("expected fence auto-closed after full-depth quoted blank line on container exit")
	}
	if ft.Inside() {
		t.Fatal("expected tracker outside fence after container exit")
	}

	// Nested list + blockquote fence with full-depth "    >\n" blank line.
	var ft2 FenceTracker
	ft2.FeedLine("10. > ```go\n")
	ft2.FeedLine("    >\n")
	if ft2.FeedLine("    <client_tool_call>{}</client_tool_call>\n") {
		t.Fatal("expected nested fence auto-closed after full-depth list+blockquote blank line")
	}
	if ft2.Inside() {
		t.Fatal("expected tracker outside nested fence after inner blockquote exit")
	}
}
