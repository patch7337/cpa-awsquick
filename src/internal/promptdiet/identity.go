package promptdiet

import (
	"regexp"
	"strings"
)

// identityReplacement is one ordered rewrite rule of the client identity / model-ID stripper.
type identityReplacement struct {
	re   *regexp.Regexp
	repl string
}

// sentenceTail consumes the rest of a sentence on the same line. Upstream (JS) uses the
// lookahead `\.(?=\d|[a-z0-9-]+\.[a-z]{2,})` so dots inside versions ("Opus 5.5") or domains
// ("api.example.com") do not end the sentence; RE2 has no lookahead, so the continuation is
// consumed instead, which matches the same sentences.
const sentenceTail = `(?:[^\n.]|\.\d|\.[a-z0-9-]+\.[a-z]{2,})*\.?`

const backtick = "`"

// clientIdentityReplacements port aws-quick2api sanitizeClientSystemPromptForQuick identity and
// model-disclosure rules (v0.1.32, incl. f8f1118 bilingual unknown-client workspace shells).
// They run ONLY on tool turns: third-party client personas ("You are X Workspace Assistant",
// "你是星火编程助手") and "current model = X" lines conflict with Quick's own identity and are a
// leading cause of persona/protocol soft refusals. Domain/business personas are untouched.
var clientIdentityReplacements = []identityReplacement{
	{regexp.MustCompile(`(?i)\bYou are (?:Claude Code|Codex|Cline|Roo Code|Roo|Kilo Code|Kilo|Cursor|OpenCode|OpenChamber|Hermes|Antigravity|ZCode|Windsurf|Cascade|Codeium|Aider|Augment|Trae|DeepSeek Harness|Witan|Devin|Goose|Continue|GitHub Copilot|Copilot|Supermaven|Tabnine|Bolt|Lovable)\b` + sentenceTail + `[ \t]*`), ""},
	{regexp.MustCompile(`\bYou are [A-Z][\w.-]{1,32},\s+(?:an?\s+)?(?:(?:powerful|helpful|expert|highly\s+skilled|skilled|capable|versatile|intelligent|advanced)\s+)*(?:AI|autonomous|agentic)(?:\s+(?:AI|coding|software|developer|interactive|pair[\s-]programming))*\s+(?:agent|assistant|CLI|IDE|tool|copilot|harness|engineer|programmer)\b` + sentenceTail + `[ \t]*`), ""},
	{regexp.MustCompile(`\bYou are (?:the\s+)?[A-Z][\w.-]{1,32}\s+(?:(?:AI|Smart|Intelligent)\s+)?(?:Workspace|Coding|Code|Developer|Desktop|Terminal|IDE|CLI)\s+(?:Assistant|Agent|Copilot)\b` + sentenceTail + `[ \t]*`), ""},
	{regexp.MustCompile(`(?i)\bYou are (?:an?\s+)?(?:(?:powerful|helpful|expert|highly\s+skilled|skilled|capable|versatile|intelligent|advanced)\s+)*(?:AI|autonomous|agentic|coding|software|developer|interactive)(?:\s+(?:AI|autonomous|agentic|coding|software|developer|interactive|pair[\s-]programming))*\s+(?:agent|assistant|CLI|IDE|tool|copilot|harness|engineer|programmer)\b(?:[^\n.]|\.\d|\.[a-z0-9-]+\.[a-z]{2,})*?\b(?:powered by|built by|created by|made by|developed by|designed by|running in(?:side)?|operating in(?:side)?|from\s+(?:Anthropic|OpenAI|Cursor|Codeium|Sourcegraph|GitHub|Google|DeepSeek|Amazon|AWS|Microsoft))\b` + sentenceTail + `[ \t]*`), ""},
	{regexp.MustCompile(`(?i)(^|\n|[ \t]+)You (?:are (?:running|operating) inside|operate (?:exclusively\s+|directly\s+)?in(?:side)?)\s+[^\n.]*?\b(?:Cursor|Windsurf|Cascade|VS\s*Code|environment|harness|orchestration|agent|CLI|IDE|editor)\b` + sentenceTail + `[ \t]*`), "${1}"},
	{regexp.MustCompile(`(?i)\bYou are Claude,\s+Anthropic's` + sentenceTail + `[ \t]*`), ""},
	{regexp.MustCompile(`(?i)\bYou are a Claude agent,\s+built on Anthropic's` + sentenceTail + `[ \t]*`), ""},
	{regexp.MustCompile(`(?i)\bYou are powered by the model(?:\s+named)?\b` + sentenceTail + `(?:[ \t]*The exact model ID is\b` + sentenceTail + `)?[ \t]*`), ""},
	{regexp.MustCompile(`(?i)\bYou are (?:running on|currently using|backed by)\s+(?:the\s+)?model\b` + sentenceTail + `[ \t]*`), ""},
	{regexp.MustCompile(`(?im)^[ \t]*(?:[-*][ \t]*)?(?:Current\s+model|Active\s+model|Model\s+ID|Model\s+name|Running\s+model|Underlying\s+model)[ \t]*[:=][ \t]*["'` + backtick + `]?[A-Za-z0-9._:/()\[\]-]{2,64}["'` + backtick + `]?[ \t]*\.?[ \t]*\r?$`), ""},
	{regexp.MustCompile(`(?im)^IMPORTANT:\s*Assist with authorized security testing,\s*defensive security,\s*CTF challenges,\s*and educational contexts\.[^\n]*defensive use cases\.[ \t]*\r?$`), ""},
	{regexp.MustCompile(`(?im)^[ \t]*-[ \t]*The system may send updates,\s*reminders,\s*or modifications to rules via mid-conversation system turns\.[^\n]*\r?\n?`), ""},
	{regexp.MustCompile(`(?im)^[ \t]*-[ \t]*The most recent Claude models are the Claude \d+ family\.[^\n]*\r?\n?`), ""},
	{regexp.MustCompile(`(?im)^[ \t]*-[ \t]*Claude Code is available as a CLI in the terminal[^\n]*\r?\n?`), ""},
	{regexp.MustCompile(`(?im)^[ \t]*-[ \t]*Fast mode for Claude Code gives faster output[^\n]*\r?\n?`), ""},
	{regexp.MustCompile(`(?i)\bThe exact model ID is\s+[a-z0-9._-]+(?:\s*\([^)]*\))?\.?[ \t]*`), ""},
	{regexp.MustCompile(`(?i)\bYou are assisting a developer (?:through an external coding client|working in (?:a|their) local (?:coding environment|workspace)|using an interactive CLI client)\.?[ \t]*`), ""},
	{regexp.MustCompile(`(?i)\bYou are an interactive (?:CLI tool|agent)(?: that helps users with software engineering tasks)?\.?[ \t]*`), ""},
	{regexp.MustCompile(`(?i)\bYou are a coding agent running in` + sentenceTail + `[ \t]*`), ""},
	{regexp.MustCompile(`(?i)(^|\n)(?:Identity|Persona):\s*[^\n.]*?\b(?:CLI|IDE|harness|Claude|Codex|DeepSeek|Cursor|OpenCode|Antigravity|Kilo|Cline|Roo|Windsurf|ZCode)\b` + sentenceTail + `[ \t]*`), "${1}"},
	{regexp.MustCompile(`(^|\n)你是[^\n。]{1,28}(?:研发|开发|打造|推出)的[^\n。]{0,28}(?:代理|助手|智能体|工具)[^\n。]*。?[ \t]*`), "${1}"},
	{regexp.MustCompile(`(?i)(?:你是|你作为|你的身份是)\s*[“"'「『]?(?:(?:[A-Za-z0-9_.\-]{2,24}\s*(?:智能|AI|人工智能)?|(?:[^\n。，,；;！？!?\s]{1,12}\s*)?)(?:智能工作台|AI\s*工作台|编程|代码|编码|开发|桌面|终端|IDE|CLI)\s*(?:工作台|编程|代码|编码|开发|桌面|终端|IDE|CLI|智能|AI)?\s*(?:助手|智能体|代理|Agent|Copilot)|(?:Claude|Codex|Cursor|Kilo|Cline|Roo|Windsurf|Trae|OpenCode|Antigravity|Aider|Copilot|Devin)\s*(?:智能|AI|人工智能)?\s*(?:助手|智能体|代理|Agent|Copilot))[”"'」』]?(?:[^\n。，,；;！？!?]{0,80})?[。，,；;！？!?]?[ \t]*`), ""},
	{regexp.MustCompile(`(?im)(?:[-*][ \t]*)?(?:你(?:当前)?(?:使用的|运行的|基于的)?(?:底层)?模型|当前(?:使用的)?模型(?:ID|名称|版本)?|底层模型(?:ID|名称)?|模型[ \t]*ID)[ \t]*(?:是|为|[:：=])[ \t]*[“"'「『` + backtick + `]?[A-Za-z0-9._:/()\[\]-]{2,64}[”"'」』` + backtick + `]?(?:[。；;，,]?[ \t]*\r?$|[。；;，,][ \t]*)`), ""},
}

var (
	excessBlankLinesRe = regexp.MustCompile(`\n[ \t]*\n(?:[ \t]*\n)+`)
	leadingNewlinesRe  = regexp.MustCompile(`^\n+`)
)

// StripClientIdentityDisclosures removes third-party client identity sentences and model-ID
// disclosures from caller system text while preserving Markdown fenced code blocks verbatim.
// Callers must apply it only when client tools are active; plain chat is left untouched.
func StripClientIdentityDisclosures(text string) string {
	if strings.TrimSpace(text) == "" {
		return text
	}
	var (
		fence   markdownFenceTracker
		out     strings.Builder
		prose   strings.Builder
		changed bool
	)
	flushProse := func() {
		if prose.Len() == 0 {
			return
		}
		seg := prose.String()
		prose.Reset()
		cleaned := seg
		for _, rule := range clientIdentityReplacements {
			cleaned = rule.re.ReplaceAllString(cleaned, rule.repl)
		}
		if cleaned != seg {
			changed = true
			cleaned = excessBlankLinesRe.ReplaceAllString(cleaned, "\n\n")
		}
		out.WriteString(cleaned)
	}

	pos := 0
	for pos < len(text) {
		nl := strings.IndexByte(text[pos:], '\n')
		var line string
		if nl < 0 {
			line = text[pos:]
			pos = len(text)
		} else {
			line = text[pos : pos+nl+1]
			pos += nl + 1
		}
		if fence.feedLine(line) {
			flushProse()
			out.WriteString(line)
			continue
		}
		prose.WriteString(line)
	}
	flushProse()
	if !changed {
		return text
	}
	res := leadingNewlinesRe.ReplaceAllString(out.String(), "")
	return strings.TrimSpace(res)
}
