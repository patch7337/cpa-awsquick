package promptdiet

import (
	"strings"
	"testing"
)

func TestStripClientIdentityDisclosures(t *testing.T) {
	t.Run("unknown chinese workspace client", func(t *testing.T) {
		in := "你是\"Witan 智能工作台助手\"，专注于帮助用户管理本地代码库。\n当前模型是\"quick-opus55\"。\n工作目录: /workspace/aws-quick2api\n请始终用简洁中文回答。"
		got := StripClientIdentityDisclosures(in)
		for _, gone := range []string{"Witan 智能工作台助手", "quick-opus55"} {
			if strings.Contains(got, gone) {
				t.Fatalf("expected %q stripped, got:\n%s", gone, got)
			}
		}
		for _, kept := range []string{"/workspace/aws-quick2api", "请始终用简洁中文回答"} {
			if !strings.Contains(got, kept) {
				t.Fatalf("expected %q preserved, got:\n%s", kept, got)
			}
		}
	})

	t.Run("unknown english and chinese coding clients", func(t *testing.T) {
		in := "You are the AcmeFlow Workspace Assistant helping engineers ship faster.\nCurrent model: claude-opus-5.5\nModel ID: quick-opus55\n你是星火编程助手，负责本地代码修改。\nAlways run npm test before finishing."
		got := StripClientIdentityDisclosures(in)
		for _, gone := range []string{"AcmeFlow Workspace Assistant", "claude-opus-5.5", "quick-opus55", "星火编程助手"} {
			if strings.Contains(got, gone) {
				t.Fatalf("expected %q stripped, got:\n%s", gone, got)
			}
		}
		if !strings.Contains(got, "Always run npm test before finishing.") {
			t.Fatalf("expected user rule preserved, got:\n%s", got)
		}
	})

	t.Run("claude code model disclosure", func(t *testing.T) {
		in := "You are Claude Code, Anthropic's official CLI for Claude.\nYou are powered by the model named Opus 5.5. The exact model ID is claude-opus-5-5.\n\nAlways answer in Chinese."
		got := StripClientIdentityDisclosures(in)
		for _, gone := range []string{"Claude Code", "Opus 5.5", "claude-opus-5-5"} {
			if strings.Contains(got, gone) {
				t.Fatalf("expected %q stripped, got:\n%s", gone, got)
			}
		}
		if got != "Always answer in Chinese." {
			t.Fatalf("unexpected cleaned prompt: %q", got)
		}
	})

	business := []string{
		"你是一位资深财务审计专家，同时你是一个有帮助的助手。你是客服助手，请协助核对季度税务报表。",
		"You are a senior database architect reviewing PostgreSQL query plans. You are a helpful assistant.",
		"Project rules:\n- Use pnpm.\n- Model names in code must match config.",
	}
	for _, in := range business {
		if got := StripClientIdentityDisclosures(in); got != in {
			t.Fatalf("business/domain prompt must stay byte-identical:\nin:  %q\ngot: %q", in, got)
		}
	}
	if got := StripClientIdentityDisclosures("  "); got != "  " {
		t.Fatalf("blank input must be returned unchanged, got %q", got)
	}
}
