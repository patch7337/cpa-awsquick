package promptdiet

import "strings"

// CompileOptions configures the single idempotent system prompt compilation pipeline
// shared by XML and Native Outpost execution engines.
type CompileOptions struct {
	Mode                string // "off", "whitelist", or "strip"
	HasActiveTools      bool
	WorkspaceEnvSummary string // Compact OS/Shell/CWD summary preserved in "strip" mode
}

// CompiledResult holds the sanitized system prompt and metadata about whether diet was applied.
type CompiledResult struct {
	Text              string
	SystemDietApplied bool
}

// CompileSystemPrompt runs the unified system-prompt pipeline in deterministic order:
//  1. Diet ("off" | "whitelist" | "strip")
//  2. StripHighRiskClientHeaders
//  3. NormalizeCompactionBoilerplate
//  4. SanitizeCallerInstructions (fence-aware)
//  5. StripClientIdentityDisclosures (when HasActiveTools is true)
//
// Guarantees "whitelist" and "strip" modes share the exact same sanitization stages.
func CompileSystemPrompt(raw string, opts CompileOptions) CompiledResult {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" && strings.TrimSpace(opts.WorkspaceEnvSummary) == "" {
		return CompiledResult{}
	}
	mode := strings.ToLower(strings.TrimSpace(opts.Mode))
	text := trimmed
	applied := false

	switch mode {
	case "strip":
		if opts.HasActiveTools {
			env := strings.TrimSpace(opts.WorkspaceEnvSummary)
			if env == "" {
				return CompiledResult{Text: "", SystemDietApplied: true}
			}
			text = env
			applied = true
		}
	case "whitelist":
		if opts.HasActiveTools && text != "" {
			if dietText, ok := ApplyWhitelistSystemPromptDiet(text); ok {
				text = dietText
				applied = true
			}
		}
	}

	if strings.TrimSpace(text) == "" {
		return CompiledResult{Text: "", SystemDietApplied: applied}
	}
	text = StripHighRiskClientHeaders(text)
	text = NormalizeCompactionBoilerplate(text)
	text = SanitizeCallerInstructions(text)
	if opts.HasActiveTools {
		text = StripClientIdentityDisclosures(text)
	}
	return CompiledResult{
		Text:              strings.TrimSpace(text),
		SystemDietApplied: applied,
	}
}
