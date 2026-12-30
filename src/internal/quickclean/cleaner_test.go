package quickclean

import (
	"strings"
	"testing"
)

func TestCleanerByteByByteAndCodePreservation(t *testing.T) {
	input := strings.Join([]string{
		"结果已写入 [pelican.html](qw-file:///D:/Workspace/pelican.html) 和 [cloud.md](qw-file://workspace/cloud.md)。",
		"另外可参考 [知识节点](kg://node/42) 与 [日程](qw-task://t-1) 以及裸链 qw-file:///C:/Users/Test/my%20file.txt。",
		"行内代码保留 `<decision question=\"x\"><option>y</option></decision>` 与 `qw-file:///D:/keep.txt`。",
		"```xml",
		"<decision question=\"inside fence\">",
		"<option>MUST_KEEP</option>",
		"</decision>",
		"[keep](qw-file:///D:/fence.html)",
		"```",
		"<sources><source id=\"1\">foo</source></sources>",
		"<artifact id=\"a1\" title=\"demo\"/>",
		"<link_guidance>internal</link_guidance>",
		"<pdf_check>ok</pdf_check>",
		"<collab_guidance>note</collab_guidance>",
		"<coding_agent_turn_notes>note</coding_agent_turn_notes>",
		"<calendar_hint>hint</calendar_hint>",
		"正文结束。",
		"",
		"<decision question=\"接下来？\">",
		"<option description=\"打开预览\">启动预览</option>",
		"<option>完成</option>",
		"</invoke></decision>",
		"",
	}, "\n")

	c := New()
	var out strings.Builder
	raw := []byte(input)
	for i := 0; i < len(raw); i++ {
		chunk := c.FeedBytes(raw[i : i+1])
		if chunk != "" {
			out.WriteString(chunk)
		}
	}
	out.WriteString(c.Flush())
	got := out.String()

	for _, want := range []string{
		"`D:/Workspace/pelican.html`",
		"和 cloud.md。",
		"参考 知识节点 与 日程",
		"`C:/Users/Test/my file.txt`",
		"`<decision question=\"x\"><option>y</option></decision>`",
		"`qw-file:///D:/keep.txt`",
		"<decision question=\"inside fence\">\n<option>MUST_KEEP</option>\n</decision>\n[keep](qw-file:///D:/fence.html)",
		"正文结束。",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing expected output %q\nfull output:\n%s", want, got)
		}
	}
	for _, forbidden := range []string{
		"接下来？",
		"启动预览",
		"<sources>",
		"<artifact",
		"<link_guidance>",
		"<pdf_check>",
		"<collab_guidance>",
		"<coding_agent_turn_notes>",
		"<calendar_hint>",
		"qw-file://workspace/",
		"kg://node/",
		"qw-task://",
	} {
		if strings.Contains(got, forbidden) {
			t.Fatalf("leaked forbidden artifact %q\nfull output:\n%s", forbidden, got)
		}
	}
	if strings.HasSuffix(got, "\n\n") {
		t.Fatalf("expected trailing blank lines after stripped EOF <decision> collapsed, got suffix %q", got[len(got)-6:])
	}
	stats := c.Stats()
	if stats.StrippedBlocks < 8 || stats.RewrittenLinks < 5 {
		t.Fatalf("unexpected cleaner stats: %+v", stats)
	}
}

func TestCleanerPreservesNormalBracketsMathAndLinks(t *testing.T) {
	input := "比较 a < b && c > d，查看 [官网](https://example.com/a?x=1&y=2) 和注释 [1] 以及末尾 x <"
	c := New()
	var out strings.Builder
	for i := 0; i < len(input); i++ {
		out.WriteString(c.Feed(input[i : i+1]))
	}
	out.WriteString(c.Flush())
	if out.String() != input {
		t.Fatalf("normal prose altered:\ngot:  %q\nwant: %q", out.String(), input)
	}
	if stats := c.Stats(); stats.StrippedBlocks != 0 || stats.RewrittenLinks != 0 {
		t.Fatalf("expected zero cleaner hits on normal prose, got %+v", stats)
	}
}

func TestCleanerSelfClosingArtifactQuotedAngleBracket(t *testing.T) {
	qc := New()
	cleaned := qc.Feed(`Before <artifact title="a > b" /> After`) + qc.Flush()
	if !strings.Contains(cleaned, "Before") || !strings.Contains(cleaned, "After") {
		t.Fatalf("Cleaner swallowed prose after quoted '>' attribute: %q", cleaned)
	}
}
