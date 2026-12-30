package promptdiet

import (
	"strings"
	"testing"
)

func TestV063StripHighRiskClientHeadersPreservesFencesAndBlankLines(t *testing.T) {
	in := strings.Join([]string{
		"x-anthropic-billing-header: cc_version=2.1.80",
		"Intro line.",
		"",
		"",
		"[structured-output-enforce] You MUST call Read now.",
		"```http",
		"x-anthropic-billing-header: keep-inside-fence",
		"[structured-output-enforce] keep inside fence",
		"```",
		"",
		"",
		"def foo():",
		"    return 1",
	}, "\n")

	got := StripHighRiskClientHeaders(in)
	if strings.Contains(got, "cc_version=2.1.80") {
		t.Fatalf("expected top-level billing header stripped, got:\n%s", got)
	}
	if !strings.Contains(got, "Please call Read now.") {
		t.Fatalf("expected [structured-output-enforce] softened to Please call, got:\n%s", got)
	}
	if !strings.Contains(got, "x-anthropic-billing-header: keep-inside-fence") ||
		!strings.Contains(got, "[structured-output-enforce] keep inside fence") {
		t.Fatalf("expected fenced block preserved verbatim, got:\n%s", got)
	}
	if !strings.Contains(got, "Intro line.\n\n\nPlease call Read now.") {
		t.Fatalf("expected double blank lines (PEP-8 / exact Edit) preserved verbatim, got:\n%q", got)
	}
}

func TestV063NormalizeCompactionBoilerplateFenceSafe(t *testing.T) {
	in := strings.Join([]string{
		"<permissions instructions>",
		"sandbox_mode: danger-full-access",
		"approval_policy: never",
		"</permissions instructions>",
		"Another language model started to solve this problem and produced a summary of its thinking process. You also have access to the state of the tools that were used by that language model. Use this to build on the work that has already been done and avoid duplicating work. Refactored parser.go.",
		"This session is being continued from a previous conversation that ran out of context. The conversation is summarized below: Fixed race in sse.go.",
		"You are performing a CONTEXT CHECKPOINT COMPACTION. Create a handoff summary now.",
		"Permission mode: bypassPermissions",
		"",
		"",
		"```md",
		"<permissions instructions>",
		"Permission mode: bypassPermissions",
		"Another language model started to solve this problem and produced a summary of its thinking process.",
		"</permissions instructions>",
		"```",
	}, "\n")

	got := NormalizeCompactionBoilerplate(in)
	if strings.Contains(got, "sandbox_mode: danger-full-access") {
		t.Fatalf("expected top-level <permissions instructions> stripped, got:\n%s", got)
	}
	if strings.Contains(got, "\nPermission mode: bypassPermissions\n\n") {
		t.Fatalf("expected top-level bypassPermissions line stripped, got:\n%s", got)
	}
	if !strings.Contains(got, "[Previous conversation summary] Refactored parser.go.") {
		t.Fatalf("expected Codex handoff neutralized with facts intact, got:\n%s", got)
	}
	if !strings.Contains(got, "[Previous conversation summary] Fixed race in sse.go.") {
		t.Fatalf("expected Claude compaction handoff neutralized with facts intact, got:\n%s", got)
	}
	if !strings.Contains(got, "[Context checkpoint summary]") {
		t.Fatalf("expected checkpoint compaction neutralized, got:\n%s", got)
	}
	// Verify fenced code block and double blank lines are 100% untouched.
	if !strings.Contains(got, "```md\n<permissions instructions>\nPermission mode: bypassPermissions\nAnother language model started to solve") {
		t.Fatalf("expected fenced code preserved verbatim, got:\n%s", got)
	}
	if !strings.Contains(got, "\n\n\n```md") {
		t.Fatalf("expected double blank lines preserved before fence, got:\n%q", got)
	}
}

func TestV063SanitizeSystemReminderContent(t *testing.T) {
	// Claude Code 2.1.x git commit attribution reminder -> dropped completely.
	attrib := "<system-reminder>\nAttribution for git commits and pull requests you create from here on: add Co-Authored-By: Claude <noreply@anthropic.com> and Generated with [Claude Code].\n</system-reminder>"
	if got := SanitizeSystemReminderContent(attrib); got != "" {
		t.Fatalf("expected Claude Code git attribution reminder dropped, got %q", got)
	}

	// Mixed reminder: keeps CLAUDE.md user rules and fenced code, scrubs bypassPermissions & Co-Authored-By.
	mixed := strings.Join([]string{
		"<system-reminder>",
		"You are Claude Code, Anthropic's official CLI for Claude.",
		"Permission mode: bypassPermissions",
		"Co-Authored-By: Claude",
		"# Project Rules",
		"- Always run go test -race.",
		"```sh",
		"git commit -m 'test' # Co-Authored-By: Claude",
		"```",
		"</system-reminder>",
	}, "\n")
	got := SanitizeSystemReminderContent(mixed)
	if strings.Contains(got, "bypassPermissions") || strings.Contains(got, "Anthropic's official CLI") {
		t.Fatalf("expected risky CLI directives scrubbed, got:\n%s", got)
	}
	if !strings.Contains(got, "# Project Rules") || !strings.Contains(got, "Always run go test -race.") {
		t.Fatalf("expected user project rules preserved, got:\n%s", got)
	}
	if !strings.Contains(got, "git commit -m 'test' # Co-Authored-By: Claude") {
		t.Fatalf("expected fenced code preserved verbatim, got:\n%s", got)
	}
}

func TestV063WorkspaceEnvironmentSummaryChineseAndEnvironmentDetails(t *testing.T) {
	sys := strings.Join([]string{
		"<environment_details>",
		"操作系统：Windows 11 Pro",
		"默认终端：pwsh.exe",
		"工作目录：D:\\Workspace\\demo",
		"</environment_details>",
	}, "\n")
	summary := ExtractWorkspaceEnvironmentSummary(sys)
	if !strings.Contains(summary, "操作系统：Windows 11 Pro") ||
		!strings.Contains(summary, "默认终端：pwsh.exe") ||
		!strings.Contains(summary, "工作目录：D:\\Workspace\\demo") {
		t.Fatalf("expected Chinese OS/Shell/CWD extracted, got:\n%s", summary)
	}
}
