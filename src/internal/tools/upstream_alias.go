package tools

import (
	"regexp"
	"strings"
)

// upstreamCollidingToolNameRe matches client tool names that collide with AWS Quick's own
// server-side tools (web_search, where Quick's system prompt explicitly forbids calling it,
// and Write, which collides with Quick's cloud workspace Write tool). Such tools are renamed
// to client_<name> on the way upstream and transparently mapped back on tool_use emission.
var upstreamCollidingToolNameRe = regexp.MustCompile(`(?i)^(?:web[_-]?search|write)$`)

// upstreamAliasedToolNameRe matches the aliased form the model emits back.
var upstreamAliasedToolNameRe = regexp.MustCompile(`(?i)^client_(web[_-]?search|write)$`)

const upstreamToolAliasPrefix = "client_"

// UpstreamToolAliases returns original->aliased names for declared tools that collide with
// Quick's server tools. The FULL declared set is the collision scope: a tool is never aliased
// when client_<name> is itself declared (case-insensitively), even if tool_choice filters it.
func UpstreamToolAliases(decls []ToolDecl) map[string]string {
	if len(decls) == 0 {
		return nil
	}
	declared := make(map[string]bool, len(decls))
	for _, d := range decls {
		if n := strings.TrimSpace(d.Name); n != "" {
			declared[strings.ToLower(n)] = true
		}
	}
	var aliases map[string]string
	for _, d := range decls {
		name := strings.TrimSpace(d.Name)
		if !upstreamCollidingToolNameRe.MatchString(name) {
			continue
		}
		alias := upstreamToolAliasPrefix + name
		if declared[strings.ToLower(alias)] {
			continue
		}
		if aliases == nil {
			aliases = make(map[string]string)
		}
		aliases[name] = alias
	}
	return aliases
}

// AliasToolNameForUpstream maps an original tool name to its upstream alias (identity if none).
func AliasToolNameForUpstream(name string, aliases map[string]string) string {
	if len(aliases) == 0 {
		return name
	}
	if alias, ok := aliases[strings.TrimSpace(name)]; ok {
		return alias
	}
	return name
}

// AliasDeclsForUpstream returns copies of decls with colliding names aliased for rendering.
// The input slice is never mutated.
func AliasDeclsForUpstream(decls []ToolDecl, aliases map[string]string) []ToolDecl {
	if len(aliases) == 0 || len(decls) == 0 {
		return decls
	}
	out := make([]ToolDecl, len(decls))
	for i, d := range decls {
		d.Name = AliasToolNameForUpstream(d.Name, aliases)
		out[i] = d
	}
	return out
}

// AliasToolChoiceForUpstream returns a copy of choice whose pinned name is aliased.
func AliasToolChoiceForUpstream(choice *ToolChoiceSpec, aliases map[string]string) *ToolChoiceSpec {
	if choice == nil || len(aliases) == 0 {
		return choice
	}
	cp := *choice
	cp.Name = AliasToolNameForUpstream(choice.Name, aliases)
	return &cp
}

// resolveUpstreamAliasedToolName maps a model-emitted client_web_search back to the declared
// colliding tool. Exact declarations of the aliased name win earlier in ResolveToolName.
func resolveUpstreamAliasedToolName(decls []ToolDecl, rawName string) (string, bool) {
	m := upstreamAliasedToolNameRe.FindStringSubmatch(strings.TrimSpace(rawName))
	if m == nil {
		return "", false
	}
	target := m[1]
	exact := ""
	folded := ""
	foldedCount := 0
	for _, d := range decls {
		cand := strings.TrimSpace(d.Name)
		if cand == target {
			exact = cand
		}
		if strings.EqualFold(cand, target) || normalizeToolKey(cand) == normalizeToolKey(target) {
			folded = cand
			foldedCount++
		}
	}
	if exact != "" {
		return exact, true
	}
	if foldedCount == 1 {
		return folded, true
	}
	return "", false
}
