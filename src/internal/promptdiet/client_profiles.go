package promptdiet

import (
	"regexp"
	"strings"
)

// ClientProfile describes a third-party coding IDE / CLI agent's system prompt
// fingerprints and user-authored rule file patterns.
type ClientProfile struct {
	ID                string
	Label             string
	PersonaPatterns   []string
	BrandPatterns     []string
	RuleFilePatterns  []string
	StructuralMarkers []*regexp.Regexp
}

const genericPersonaSuffix = `(?:[,.]|\s+(?:an?|the)\s+(?:AI|coding|agentic|software|powerful|best)\b)`

var builtinClientProfiles = []ClientProfile{
	{
		ID:              "claude-code",
		Label:           "Claude Code / Agent SDK",
		PersonaPatterns: []string{`You are Claude Code\b`, `Anthropic's official CLI\b`},
		BrandPatterns:   []string{`Claude Code`, `Claude Agent SDK`},
		RuleFilePatterns: []string{
			`claude\.md`,
			`claude\.local\.md`,
			`\.claude[/\\]rules`,
			`memory\.md`,
		},
		StructuralMarkers: []*regexp.Regexp{
			regexp.MustCompile(`\bbypassPermissions\b`),
			regexp.MustCompile(`\bdangerously-skip-permissions\b`),
			regexp.MustCompile(`\bToolSearch\b`),
			regexp.MustCompile(`(?im)^(?:\s*[-*•]\s*)?Primary working directory:`),
			regexp.MustCompile(`(?im)^#{1,3}\s*claudeMd\b`),
			regexp.MustCompile(`\bTodoWrite\b`),
		},
	},
	{
		ID:              "codex-cli",
		Label:           "OpenAI Codex CLI",
		PersonaPatterns: []string{`You are Codex` + genericPersonaSuffix, `powered by GPT-5\b`},
		BrandPatterns:   []string{`Codex CLI`},
		RuleFilePatterns: []string{
			`agents\.md`,
			`agents\.override\.md`,
		},
		StructuralMarkers: []*regexp.Regexp{
			regexp.MustCompile(`\bapply_patch\b`),
			regexp.MustCompile(`(?i)<environment_context>`),
			regexp.MustCompile(`\bexec_command\b`),
			regexp.MustCompile(`\bwrite_stdin\b`),
		},
	},
	{
		ID:              "cursor",
		Label:           "Cursor IDE / Agent",
		PersonaPatterns: []string{`You operate exclusively in Cursor\b`, `You are Cursor` + genericPersonaSuffix},
		BrandPatterns:   []string{`Cursor\s+(?:IDE|Agent)`},
		RuleFilePatterns: []string{
			`\.cursor[/\\]rules`,
			`\.cursorrules`,
		},
		StructuralMarkers: []*regexp.Regexp{
			regexp.MustCompile(`(?i)pair programming with a USER`),
			regexp.MustCompile(`(?i)<(?:project_rules|cursor_rules_context)>`),
		},
	},
	{
		ID:              "windsurf",
		Label:           "Windsurf / Cascade",
		PersonaPatterns: []string{`You are (?:Cascade|Windsurf)` + genericPersonaSuffix},
		BrandPatterns:   []string{`Windsurf\s+(?:IDE|Editor|Cascade)`},
		RuleFilePatterns: []string{
			`\.windsurf[/\\]rules`,
			`\.windsurfrules`,
			`global_rules\.md`,
		},
		StructuralMarkers: []*regexp.Regexp{
			regexp.MustCompile(`(?i)<workspace_rules>`),
		},
	},
	{
		ID:              "cline",
		Label:           "Cline",
		PersonaPatterns: []string{`You are Cline` + genericPersonaSuffix},
		RuleFilePatterns: []string{
			`\.clinerules`,
			`\.cline[/\\]rules`,
		},
		StructuralMarkers: []*regexp.Regexp{
			regexp.MustCompile(`(?i)====\s*USER'S CUSTOM INSTRUCTIONS`),
			regexp.MustCompile(`(?i)\bTOOL USE\s*\(`),
		},
	},
	{
		ID:              "roo-code",
		Label:           "Roo Code",
		PersonaPatterns: []string{`You are Roo Code` + genericPersonaSuffix},
		BrandPatterns:   []string{`Roo Code`},
		RuleFilePatterns: []string{
			`\.roo[/\\]rules`,
			`\.roorules`,
		},
		StructuralMarkers: []*regexp.Regexp{
			regexp.MustCompile(`(?i)<mode_instructions>`),
		},
	},
	{
		ID:              "kilo-code",
		Label:           "Kilo Code",
		PersonaPatterns: []string{`You are Kilo Code` + genericPersonaSuffix},
		BrandPatterns:   []string{`Kilo Code`},
		RuleFilePatterns: []string{
			`\.kilo[/\\]rules`,
			`\.kilocode[/\\]rules`,
		},
	},
	{
		ID:              "opencode",
		Label:           "OpenCode",
		PersonaPatterns: []string{`You are OpenCode` + genericPersonaSuffix},
		BrandPatterns:   []string{`OpenCode\s+(?:CLI|Agent)`},
		RuleFilePatterns: []string{
			`agents\.md`,
			`claude\.md`,
		},
	},
	{
		ID:              "zcode",
		Label:           "ZCode",
		PersonaPatterns: []string{`You are ZCode` + genericPersonaSuffix},
		BrandPatterns:   []string{`ZCode\s+(?:IDE|CLI|Agent)`},
		RuleFilePatterns: []string{
			`agents\.md`,
			`claude\.md`,
		},
	},
	{
		ID:              "deepseek-harness",
		Label:           "DeepSeek Harness (DSH)",
		PersonaPatterns: []string{`powered by DeepSeek Harness\b`, `You are DeepSeek Harness` + genericPersonaSuffix},
		BrandPatterns:   []string{`DeepSeek Harness`},
		RuleFilePatterns: []string{
			`agents\.md`,
			`agents\.local\.md`,
			`claude\.md`,
			`claude\.local\.md`,
		},
	},
	{
		ID:    "antigravity",
		Label: "Antigravity / Gemini CLI / GitHub Copilot",
		PersonaPatterns: []string{
			`You are Antigravity` + genericPersonaSuffix,
			`You are (?:GitHub Copilot|Gemini CLI)` + genericPersonaSuffix,
		},
		BrandPatterns: []string{`Gemini CLI`, `GitHub Copilot`},
		RuleFilePatterns: []string{
			`gemini\.md`,
			`\.agents[/\\]rules`,
			`\.agent[/\\]rules`,
			`\.github[/\\]copilot-instructions\.md`,
			`\.github[/\\]instructions`,
			`copilot\.md`,
		},
		StructuralMarkers: []*regexp.Regexp{
			regexp.MustCompile(`(?i)<workspace_context>`),
			regexp.MustCompile(`(?i)<user_information>`),
			regexp.MustCompile(`(?i)<mcp_servers>`),
			regexp.MustCompile(`(?i)<custom_instructions>`),
		},
	},
}

var (
	commonIDECorroborators = []*regexp.Regexp{
		regexp.MustCompile(`(?im)^(?:\s*[-*•]\s*)?(?:Working directory|Current working directory|Primary working directory):`),
		regexp.MustCompile(`(?im)^Instructions from:[ \t]*\S+`),
		regexp.MustCompile(`(?im)^Contents of [^\n]{1,300}\b(?:CLAUDE|AGENTS|GEMINI|MEMORY|rules|copilot-instructions)`),
		regexp.MustCompile(`(?im)^#{1,2}[ \t]+(?:Doing tasks|Using your tools|Output efficiency|Tone and style|Executing actions)[ \t]*$`),
	}

	reCompiledIDEPersona    *regexp.Regexp
	reCompiledIDEBrand      *regexp.Regexp
	reCompiledRuleFile      *regexp.Regexp
	allIDEStructuralMarkers []*regexp.Regexp
	reContentsOfLine        = regexp.MustCompile(`(?im)^Contents of ([^\n]{1,512})$`)
)

func init() {
	var personas []string
	var brands []string
	ruleSeen := make(map[string]struct{})
	var rules []string

	for _, p := range builtinClientProfiles {
		for _, frag := range p.PersonaPatterns {
			if frag != "" {
				personas = append(personas, frag)
			}
		}
		for _, frag := range p.BrandPatterns {
			if frag != "" {
				brands = append(brands, frag)
			}
		}
		for _, frag := range p.RuleFilePatterns {
			if frag != "" {
				if _, ok := ruleSeen[frag]; !ok {
					ruleSeen[frag] = struct{}{}
					rules = append(rules, frag)
				}
			}
		}
		allIDEStructuralMarkers = append(allIDEStructuralMarkers, p.StructuralMarkers...)
	}

	if len(personas) > 0 {
		reCompiledIDEPersona = regexp.MustCompile(`(?i)\b(?:` + strings.Join(personas, "|") + `)`)
	}
	if len(brands) > 0 {
		reCompiledIDEBrand = regexp.MustCompile(`(?i)\b(?:` + strings.Join(brands, "|") + `)\b`)
	}
	if len(rules) > 0 {
		reCompiledRuleFile = regexp.MustCompile(`(?i)(?:` + strings.Join(rules, "|") + `)`)
	}
}

func matchesKnownRuleFileHeader(headerLine string) bool {
	if reCompiledRuleFile == nil {
		return false
	}
	return reCompiledRuleFile.MatchString(headerLine)
}

// LooksLikeForeignCodingIDESystemPrompt distinguishes heavy third-party coding IDE/CLI wrappers
// (Claude Code, Codex CLI, Cursor, Windsurf, Cline, Roo Code, Kilo Code, OpenCode, ZCode,
// DeepSeek Harness, Antigravity/Gemini CLI/GitHub Copilot) from bespoke API/business prompts:
//   - Requires length >= 240 bytes, AND one of:
//     1. High-confidence IDE self-identification persona (`You are Claude Code...`);
//     2. Whole-word brand match (`Claude Code`, `GitHub Copilot`, `Roo Code`, ...) PLUS at least
//     1 corroborating IDE structural marker or rule-file header (so bespoke business prompts
//     merely mentioning "Unlike GitHub Copilot or Claude Code..." are NEVER misclassified);
//     3. >= 2 distinct IDE structural markers.
func LooksLikeForeignCodingIDESystemPrompt(raw string) bool {
	if len(raw) < 240 {
		return false
	}
	scan := raw
	if len(scan) > maxWhitelistScanBytes {
		scan = cutUTF8Prompt(scan, maxWhitelistScanBytes)
	}
	if reCompiledIDEPersona != nil && reCompiledIDEPersona.MatchString(scan) {
		return true
	}

	brandHit := reCompiledIDEBrand != nil && reCompiledIDEBrand.MatchString(scan)
	hits := 0
	for _, re := range allIDEStructuralMarkers {
		if re.MatchString(scan) {
			hits++
			if brandHit || hits >= 2 {
				return true
			}
		}
	}
	if brandHit {
		for _, re := range commonIDECorroborators {
			if re.MatchString(scan) {
				return true
			}
		}
		if reCompiledRuleFile != nil {
			for _, m := range reContentsOfLine.FindAllStringSubmatch(scan, 16) {
				if len(m) >= 2 && reCompiledRuleFile.MatchString(m[1]) {
					return true
				}
			}
		}
	}
	return false
}
