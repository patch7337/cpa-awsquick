package promptdiet

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
	"sync"
)

const (
	maxWhitelistScanBytes     = 512 * 1024
	maxWhitelistKeptBlocks    = 64
	maxWhitelistMatchesPerTag = 16
	maxWhitelistCacheEntries  = 64
)

var (
	reDeferredToolSearch    = regexp.MustCompile(`(?im)(?:^|\r?\n)(The following deferred tools are now available via ToolSearch[^\r\n]*(?:\r?\n[ \t]*[^#\r\n<\s][^\r\n]*)+)`)
	reGenericIDEBoilerplate = regexp.MustCompile(`(?i)\b(?:apply_patch|bypassPermissions|You are Codex|You are Claude Code)\b`)
	reSkillEntry            = regexp.MustCompile(`(?m)^\s*-\s+([A-Za-z0-9_.:/\-]+)(?:\s*\(([^)\n]{1,260})\))?\s*:\s*([^\n]{1,360})`)
	reRuleOpenTag           = regexp.MustCompile(`(?i)<RULE\[[^\]]{0,512}\]>`)
	reAgentsMDInstructOpen  = regexp.MustCompile(`(?im)^#{1,3}\s*AGENTS\.md instructions for [^\n]{1,512}\r?\n`)

	builtInMetaSkillNames = map[string]struct{}{
		"agy-customizations": {},
		"antigravity-guide":  {},
		"run-workflow":       {},
		"swarm_monitor":      {},
		"swarm_pane":         {},
		"keybindings-help":   {},
		"claude-api":         {},
		"update-config":      {},
		"simplify":           {},
		"loop":               {},
		"schedule":           {},
	}

	dietEnvKeyPrefixes = []string{
		"primary working directory:",
		"additional working directories:",
		"working directory:",
		"current working directory:",
		"command working directory:",
		"workspace root:",
		"project root:",
		"home directory:",
		"cwd:",
		"is a git repository:",
		"is directory a git repo:",
		"git repository:",
		"git branch:",
		"current branch:",
		"default branch:",
		"platform:",
		"default shell:",
		"shell:",
		"os version:",
		"operating system:",
		"os:",
		"today's date:",
		"current date:",
		"操作系统:",
		"操作系统：",
		"默认终端:",
		"默认终端：",
		"默认shell:",
		"默认shell：",
		"工作目录:",
		"工作目录：",
		"当前工作目录:",
		"当前工作目录：",
	}
)

type whitelistDietCacheEntry struct {
	text    string
	applied bool
}

var (
	whitelistCacheMu    sync.Mutex
	whitelistCache      = make(map[[32]byte]whitelistDietCacheEntry, maxWhitelistCacheEntries)
	whitelistCacheOrder = make([][32]byte, 0, maxWhitelistCacheEntries)
)

func getWhitelistCache(sum [32]byte) (whitelistDietCacheEntry, bool) {
	whitelistCacheMu.Lock()
	defer whitelistCacheMu.Unlock()
	ent, ok := whitelistCache[sum]
	return ent, ok
}

func putWhitelistCache(sum [32]byte, ent whitelistDietCacheEntry) {
	whitelistCacheMu.Lock()
	defer whitelistCacheMu.Unlock()
	if _, exists := whitelistCache[sum]; exists {
		whitelistCache[sum] = ent
		return
	}
	if len(whitelistCacheOrder) >= maxWhitelistCacheEntries {
		evict := whitelistCacheOrder[0]
		whitelistCacheOrder = whitelistCacheOrder[1:]
		delete(whitelistCache, evict)
	}
	whitelistCache[sum] = ent
	whitelistCacheOrder = append(whitelistCacheOrder, sum)
}

// asciiLowerCopy converts only ASCII 'A'..'Z' to 'a'..'z', guaranteeing 1:1 byte-offset parity
// with the original UTF-8 string (even when multi-byte Unicode characters like Turkish 'İ' exist).
func asciiLowerCopy(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 'a' - 'A'
		}
	}
	return string(b)
}

type xmlSpan struct {
	start   int
	end     int
	content string
}

func computeCodeRanges(text string) [][2]int {
	var fence markdownFenceTracker
	var codeRanges [][2]int
	off := 0
	for off < len(text) {
		nl := strings.IndexByte(text[off:], '\n')
		end := len(text)
		if nl >= 0 {
			end = off + nl + 1
		}
		if fence.feedLine(text[off:end]) {
			if len(codeRanges) > 0 && codeRanges[len(codeRanges)-1][1] == off {
				codeRanges[len(codeRanges)-1][1] = end
			} else {
				codeRanges = append(codeRanges, [2]int{off, end})
			}
		}
		off = end
	}
	return codeRanges
}

func offsetInCodeRanges(codeRanges [][2]int, idx int) (bool, int) {
	for _, r := range codeRanges {
		if idx < r[0] {
			return false, 0
		}
		if idx >= r[0] && idx < r[1] {
			return true, r[1]
		}
	}
	return false, 0
}

// extractLinearSimpleXMLBlocks extracts `<tag>...</tag>` (and `<tag attr="...">...</tag>`)
// blocks in strictly O(n) linear time while ignoring tags inside fenced/indented code blocks.
func extractLinearSimpleXMLBlocks(text, lower, tag string, wholeMatch bool, maxMatches int) []xmlSpan {
	openPrefix := "<" + tag
	closeTag := "</" + tag + ">"
	if !strings.Contains(lower, closeTag) {
		return nil
	}
	codeRanges := computeCodeRanges(text)
	inCode := func(idx int) (bool, int) {
		return offsetInCodeRanges(codeRanges, idx)
	}

	var out []xmlSpan
	pos := 0
	for pos < len(lower) && len(out) < maxMatches {
		relOpen := strings.Index(lower[pos:], openPrefix)
		if relOpen < 0 {
			break
		}
		start := pos + relOpen
		if inside, skipTo := inCode(start); inside {
			pos = skipTo
			continue
		}
		afterName := start + len(openPrefix)
		if afterName >= len(lower) {
			break
		}
		ch := lower[afterName]
		var bodyStart int
		if ch == '>' {
			bodyStart = afterName + 1
		} else if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
			gt := strings.IndexByte(lower[afterName:], '>')
			if gt < 0 {
				break
			}
			bodyStart = afterName + gt + 1
		} else {
			pos = afterName
			continue
		}
		searchClose := bodyStart
		closeStart := -1
		for searchClose < len(lower) {
			relClose := strings.Index(lower[searchClose:], closeTag)
			if relClose < 0 {
				break
			}
			cand := searchClose + relClose
			if inside, skipTo := inCode(cand); inside {
				searchClose = skipTo
				continue
			}
			closeStart = cand
			break
		}
		if closeStart < 0 {
			break
		}
		end := closeStart + len(closeTag)
		content := text[bodyStart:closeStart]
		if wholeMatch {
			content = text[start:end]
		}
		out = append(out, xmlSpan{start: start, end: end, content: content})
		pos = end
	}
	return out
}

// extractLinearRegexOpenXMLBlocks extracts blocks opened by openRe and closed by closePrefix
// (optionally allowing attributes/brackets before `>`, e.g., `</RULE[...]>`) in O(n) time,
// skipping tags inside fenced or 4-space indented code blocks.
func extractLinearRegexOpenXMLBlocks(text, lower string, openRe *regexp.Regexp, closeLowerPrefix string, wholeMatch, closeRequiresGt bool, maxMatches int) []xmlSpan {
	if !strings.Contains(lower, closeLowerPrefix) {
		return nil
	}
	codeRanges := computeCodeRanges(text)
	var out []xmlSpan
	pos := 0
	for pos < len(text) && len(out) < maxMatches {
		loc := openRe.FindStringIndex(text[pos:])
		if loc == nil {
			break
		}
		start := pos + loc[0]
		if inside, skipTo := offsetInCodeRanges(codeRanges, start); inside {
			pos = skipTo
			continue
		}
		bodyStart := pos + loc[1]
		searchPos := bodyStart
		closeStart := -1
		end := -1
		for searchPos < len(lower) {
			rel := strings.Index(lower[searchPos:], closeLowerPrefix)
			if rel < 0 {
				break
			}
			idx := searchPos + rel
			if inside, skipTo := offsetInCodeRanges(codeRanges, idx); inside {
				searchPos = skipTo
				continue
			}
			if closeRequiresGt {
				after := idx + len(closeLowerPrefix)
				if after >= len(lower) || (lower[after] != '>' && lower[after] != '[') {
					searchPos = after
					continue
				}
				gtRel := strings.IndexByte(text[after:], '>')
				if gtRel < 0 {
					break
				}
				if gtRel > 540 {
					searchPos = after
					continue
				}
				closeStart = idx
				end = after + gtRel + 1
				break
			}
			closeStart = idx
			end = idx + len(closeLowerPrefix)
			break
		}
		if closeStart < 0 || end < 0 {
			break
		}
		content := text[bodyStart:closeStart]
		if wholeMatch {
			content = text[start:end]
		}
		out = append(out, xmlSpan{start: start, end: end, content: content})
		pos = end
	}
	return out
}

// ApplyWhitelistSystemPromptDiet applies the opt-in whitelist IDE system-prompt diet:
//   - Ordinary business/API prompts are returned untouched (applied=false).
//   - Heavy foreign coding IDE/CLI wrappers drop redundant persona/tool manuals and retain ONLY:
//     1. Workspace environment (cwd, Platform, Shell, OS, <environment_context>, <user_info>, <user_information>, <workspace_context>)
//     2. User-authored rules (CLAUDE.md, CLAUDE.local.md, .claude/rules, AGENTS.md, AGENTS.override.md,
//     MEMORY.md, .cursor/rules, .cursorrules, .windsurf/rules, .windsurfrules, global_rules.md,
//     .clinerules, .roo/rules, .kilo/rules, .github/copilot-instructions.md, Instructions from:,
//     # AGENTS.md instructions for ..., <user_rules>, <project_rules>, <workspace_rules>,
//     <cursor_rules_context>, <custom_instructions>, <RULE[...]>, <mode_instructions>, <memories>,
//     <claude-mem-context>, USER'S CUSTOM INSTRUCTIONS, # claudeMd, custom # Rules)
//     3. Deferred ToolSearch index (if present)
//     4. Compact custom user skills (filtering out verbose built-in IDE meta-skills)
func ApplyWhitelistSystemPromptDiet(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return raw, false
	}
	sum := sha256.Sum256([]byte(trimmed))
	if cached, ok := getWhitelistCache(sum); ok {
		if !cached.applied {
			return raw, false
		}
		return cached.text, true
	}

	if !LooksLikeForeignCodingIDESystemPrompt(trimmed) {
		putWhitelistCache(sum, whitelistDietCacheEntry{applied: false})
		return raw, false
	}

	scanText := trimmed
	if len(scanText) > maxWhitelistScanBytes {
		scanText = cutUTF8Prompt(scanText, maxWhitelistScanBytes)
	}
	scanLower := asciiLowerCopy(scanText)

	var kept []string
	seen := make(map[string]struct{})
	pushUnique := func(block string) {
		if len(kept) >= maxWhitelistKeptBlocks {
			return
		}
		clean := strings.TrimSpace(block)
		if clean == "" {
			return
		}
		norm := strings.ReplaceAll(clean, "\r\n", "\n")
		h := sha256.Sum256([]byte(strings.ToLower(norm)))
		key := hex.EncodeToString(h[:16])
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		kept = append(kept, clean)
	}

	// 1. Workspace environment (linear XML blocks + key-value lines).
	for _, tag := range []string{"environment_context", "environment_details", "user_info", "user_information", "workspace_context"} {
		for _, sp := range extractLinearSimpleXMLBlocks(scanText, scanLower, tag, true, 4) {
			blk := strings.TrimSpace(sp.content)
			if len(blk) > 3000 {
				blk = truncateAtLineBoundaryUTF8(blk, 3000)
			}
			if blk != "" {
				pushUnique(blk)
			}
		}
	}
	if envLines := extractDietEnvironmentLines(scanText); len(envLines) > 0 {
		pushUnique("## Workspace Environment\n" + strings.Join(envLines, "\n"))
	}

	// 2. User-authored project/global rule blocks.
	// Track kept XML spans so nested containers (e.g. <user_rules> wrapping <RULE[...]> wrapping
	// <claude-mem-context> wrapping # Memory) are emitted once instead of duplicated 4x.
	type byteSpan struct{ start, end int }
	var keptRuleSpans []byteSpan
	isCoveredByRuleSpan := func(start, end int) bool {
		for _, sp := range keptRuleSpans {
			if start >= sp.start && end <= sp.end {
				return true
			}
		}
		return false
	}
	for _, spec := range []struct {
		tag        string
		maxBytes   int
		wholeMatch bool
	}{
		{tag: "user_rules", maxBytes: 12000},
		{tag: "project_rules", maxBytes: 12000},
		{tag: "workspace_rules", maxBytes: 12000},
		{tag: "cursor_rules_context", maxBytes: 12000},
		{tag: "custom_instructions", maxBytes: 12000},
		{tag: "claude-mem-context", maxBytes: 12000},
		{tag: "mode_instructions", maxBytes: 8000},
		{tag: "memories", maxBytes: 8000},
	} {
		for _, sp := range extractLinearSimpleXMLBlocks(scanText, scanLower, spec.tag, spec.wholeMatch, maxWhitelistMatchesPerTag) {
			if isCoveredByRuleSpan(sp.start, sp.end) {
				continue
			}
			blk := truncateAtLineBoundaryUTF8(sp.content, spec.maxBytes)
			if blk != "" {
				pushUnique(blk)
				keptRuleSpans = append(keptRuleSpans, byteSpan{start: sp.start, end: sp.end})
			}
		}
	}
	for _, sp := range extractLinearRegexOpenXMLBlocks(scanText, scanLower, reRuleOpenTag, "</rule", true, true, maxWhitelistMatchesPerTag) {
		if isCoveredByRuleSpan(sp.start, sp.end) {
			continue
		}
		if blk := truncateAtLineBoundaryUTF8(sp.content, 12000); blk != "" {
			pushUnique(blk)
			keptRuleSpans = append(keptRuleSpans, byteSpan{start: sp.start, end: sp.end})
		}
	}
	for _, sp := range extractLinearRegexOpenXMLBlocks(scanText, scanLower, reAgentsMDInstructOpen, "</instructions>", true, false, maxWhitelistMatchesPerTag) {
		if isCoveredByRuleSpan(sp.start, sp.end) {
			continue
		}
		if blk := truncateAtLineBoundaryUTF8(sp.content, 12000); blk != "" {
			pushUnique(blk)
			keptRuleSpans = append(keptRuleSpans, byteSpan{start: sp.start, end: sp.end})
		}
	}
	for _, sec := range extractMarkdownRuleSections(scanText) {
		if sec.end > sec.start && isCoveredByRuleSpan(sec.start, sec.end) {
			continue
		}
		if sec.isExplicitUserFile || !reGenericIDEBoilerplate.MatchString(sec.text) {
			pushUnique(sec.text)
		}
	}

	// 3. Deferred ToolSearch index.
	if m := reDeferredToolSearch.FindStringSubmatch(scanText); len(m) >= 2 {
		if blk := truncateAtLineBoundaryUTF8(m[1], 4800); blk != "" {
			pushUnique(blk)
		}
	}

	// 4. Compact custom user skills.
	if skillsBlock := extractCompactCustomSkills(scanText, scanLower); skillsBlock != "" {
		pushUnique(skillsBlock)
	}

	joined := strings.TrimSpace(strings.Join(kept, "\n\n"))
	if joined == "" {
		// Never wipe a prompt to empty string when no whitelist sections matched
		// (prevents false-positive brand matches from erasing custom system prompts).
		putWhitelistCache(sum, whitelistDietCacheEntry{applied: false})
		return raw, false
	}
	joined = strings.TrimSpace(SanitizeCallerInstructions(joined))
	if joined == "" || len(joined) >= len(trimmed) {
		putWhitelistCache(sum, whitelistDietCacheEntry{applied: false})
		return raw, false
	}
	putWhitelistCache(sum, whitelistDietCacheEntry{text: joined, applied: true})
	return joined, true
}

func truncateAtLineBoundaryUTF8(s string, maxBytes int) string {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) <= maxBytes || maxBytes <= 0 {
		return trimmed
	}
	sliced := cutUTF8Prompt(trimmed, maxBytes)
	if lastNL := strings.LastIndexByte(sliced, '\n'); lastNL > maxBytes/2 {
		sliced = strings.TrimRight(sliced[:lastNL], " \t\r\n")
	} else {
		sliced = strings.TrimRight(sliced, " \t\r\n")
	}
	// Close any unclosed Markdown code fence left behind by truncation so subsequent
	// system prompt sections never get swallowed inside a dangling fence.
	var ft markdownFenceTracker
	for _, line := range strings.Split(sliced, "\n") {
		ft.updateLine(line)
	}
	if suf := ft.closeSuffix(); suf != "" {
		sliced += suf
	}
	return sliced
}

func extractDietEnvironmentLines(raw string) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, line := range strings.Split(raw, "\n") {
		if len(out) >= 24 {
			break
		}
		t := strings.TrimSpace(line)
		if t == "" || len(t) > 300 {
			continue
		}
		stripped := strings.TrimSpace(strings.TrimLeft(t, "-*• \t"))
		lower := strings.ToLower(stripped)
		if strings.HasPrefix(lower, "<cwd>") && strings.HasSuffix(lower, "</cwd>") {
			if _, dup := seen[lower]; !dup {
				seen[lower] = struct{}{}
				out = append(out, "- "+stripped)
			}
			continue
		}
		for _, pfx := range dietEnvKeyPrefixes {
			if strings.HasPrefix(lower, pfx) {
				if val := strings.TrimSpace(stripped[len(pfx):]); val != "" {
					key := strings.ToLower(stripped)
					if _, dup := seen[key]; !dup {
						seen[key] = struct{}{}
						out = append(out, "- "+stripped)
					}
				}
				break
			}
		}
	}
	return out
}

type markdownRuleSection struct {
	start              int
	end                int
	text               string
	isExplicitUserFile bool
}

func isMarkdownFenceDelimiterLine(trimmed string) bool {
	if !strings.HasPrefix(trimmed, "```") {
		return false
	}
	// Single-line fenced spans like ```inline``` open and close on the same line.
	rest := trimmed[3:]
	return !strings.Contains(rest, "```")
}

func markdownHeadingLevel(trimmed string) int {
	n := 0
	for n < len(trimmed) && trimmed[n] == '#' {
		n++
	}
	if n == 0 || n >= len(trimmed) || trimmed[n] != ' ' {
		return 0
	}
	return n
}

func isKnownIDESiblingHeading(trimmed string) bool {
	lvl := markdownHeadingLevel(trimmed)
	if lvl == 0 || lvl > 2 {
		return false
	}
	heading := strings.ToLower(strings.TrimSpace(trimmed[lvl:]))
	switch heading {
	case "environment", "doing tasks", "executing actions", "using your tools",
		"tone and style", "tool usage", "tool guidelines", "tool definitions",
		"available tools", "output efficiency", "how you work", "agents.md spec",
		"task management", "system":
		return true
	default:
		return false
	}
}

// extractMarkdownRuleSections scans line-by-line for user-authored rule headings
// (# claudeMd, Contents of <known rule file>, Instructions from:, ==== USER'S CUSTOM INSTRUCTIONS,
// and generic # Project Rules / ## Workspace Conventions / # Memory / # Rules).
// Explicit file sections preserve internal # / ## subheadings until an outer IDE wrapper boundary
// or maxSectionBytes is reached.
func extractMarkdownRuleSections(raw string) []markdownRuleSection {
	lines := strings.Split(raw, "\n")
	lineStarts := make([]int, len(lines))
	off := 0
	for idx, ln := range lines {
		lineStarts[idx] = off
		off += len(ln) + 1
	}
	var sections []markdownRuleSection
	const maxSectionBytes = 12000

	isFileRuleStart := func(line string) bool {
		t := strings.TrimSpace(line)
		lt := strings.ToLower(t)
		if lvl := markdownHeadingLevel(t); lvl > 0 {
			heading := strings.ToLower(strings.TrimSpace(t[lvl:]))
			if heading == "claudemd" || strings.HasPrefix(heading, "claudemd ") || strings.HasPrefix(heading, "claudemd:") {
				return true
			}
		}
		if strings.HasPrefix(lt, "contents of ") && matchesKnownRuleFileHeader(t) {
			return true
		}
		if strings.HasPrefix(lt, "instructions from:") && strings.TrimSpace(t[len("instructions from:"):]) != "" {
			return true
		}
		if strings.HasPrefix(t, "====") && strings.Contains(lt, "user's custom instructions") {
			return true
		}
		return false
	}

	isGenericRuleHeading := func(line string) (bool, int) {
		t := strings.TrimSpace(line)
		lvl := markdownHeadingLevel(t)
		if lvl == 0 {
			return false, 0
		}
		heading := strings.ToLower(strings.TrimSpace(t[lvl:]))
		for _, kw := range []string{"project rules", "workspace conventions", "memory", "rules"} {
			if heading == kw || strings.HasPrefix(heading, kw+" ") || strings.HasPrefix(heading, kw+":") {
				return true, lvl
			}
		}
		return false, 0
	}

	isOuterWrapperBoundary := func(line string) bool {
		t := strings.TrimSpace(line)
		if t == "" {
			return false
		}
		lt := strings.ToLower(t)
		if strings.HasPrefix(lt, "</system-reminder>") ||
			strings.HasPrefix(lt, "</user_rules>") ||
			strings.HasPrefix(lt, "</project_rules>") ||
			strings.HasPrefix(lt, "</workspace_rules>") ||
			strings.HasPrefix(lt, "</claude-mem-context>") ||
			strings.HasPrefix(lt, "</instructions>") ||
			strings.HasPrefix(lt, "</user_instructions>") ||
			strings.HasPrefix(lt, "</project_instructions>") ||
			strings.HasPrefix(lt, "</workspace_instructions>") ||
			strings.HasPrefix(lt, "</context>") ||
			strings.HasPrefix(lt, "</claude_md>") ||
			strings.HasPrefix(t, "====") {
			return true
		}
		if strings.HasPrefix(lt, "the following deferred tools") || strings.HasPrefix(lt, "the following skills") {
			return true
		}
		if isKnownIDESiblingHeading(t) {
			return true
		}
		if strings.HasPrefix(t, "<") && strings.HasSuffix(t, ">") && !strings.HasPrefix(t, "</") && !strings.Contains(t, " ") {
			tag := strings.ToLower(strings.Trim(t, "<>"))
			switch tag {
			case "skills", "skills_instructions", "mcp_servers", "tools", "identity",
				"guidelines", "communication_style", "slash_commands", "artifacts",
				"environment_context", "environment_details", "user_info", "user_information", "workspace_context",
				"user_rules", "project_rules", "workspace_rules", "cursor_rules_context",
				"custom_instructions", "mode_instructions", "memories", "claude-mem-context",
				"system-reminder":
				return true
			}
		}
		return false
	}

	lineIsCode := make([]bool, len(lines))
	fenceAtLine := make([]markdownFenceTracker, len(lines))
	var scanFence markdownFenceTracker
	for k, ln := range lines {
		lineIsCode[k] = scanFence.feedLine(ln)
		fenceAtLine[k] = scanFence
	}

	for i := 0; i < len(lines); i++ {
		if lineIsCode[i] {
			continue
		}
		explicitFile := isFileRuleStart(lines[i])
		genericStart, startLevel := false, 0
		if !explicitFile {
			genericStart, startLevel = isGenericRuleHeading(lines[i])
		}
		if !explicitFile && !genericStart {
			continue
		}

		var b strings.Builder
		b.WriteString(lines[i])
		j := i + 1
		for ; j < len(lines); j++ {
			t := strings.TrimSpace(lines[j])
			if !lineIsCode[j] {
				if isOuterWrapperBoundary(lines[j]) {
					break
				}
				if explicitFile {
					// A nested "Contents of .../CLAUDE.md" line immediately after "# claudeMd" belongs
					// to the same block; a later "Contents of ..." / "Instructions from:" starts a separate rule section.
					lt := strings.ToLower(t)
					if (strings.HasPrefix(lt, "contents of ") || strings.HasPrefix(lt, "instructions from:")) && j > i+2 && isFileRuleStart(lines[j]) {
						break
					}
				} else if lvl := markdownHeadingLevel(t); lvl > 0 && lvl <= startLevel {
					isNextRule, _ := isGenericRuleHeading(lines[j])
					if !isNextRule || isFileRuleStart(lines[j]) {
						break
					}
				}
			}
			if b.Len()+len(lines[j])+1 > maxSectionBytes {
				break
			}
			b.WriteByte('\n')
			b.WriteString(lines[j])
		}
		if sec := strings.TrimSpace(b.String()); sec != "" {
			if suf := fenceAtLine[j-1].closeSuffix(); suf != "" {
				sec += suf
			}
			secEnd := lineStarts[j-1] + len(lines[j-1])
			sections = append(sections, markdownRuleSection{
				start:              lineStarts[i],
				end:                secEnd,
				text:               sec,
				isExplicitUserFile: explicitFile,
			})
		}
		i = j - 1
	}
	return sections
}

func extractCompactCustomSkills(raw, lower string) string {
	var searchTargets []string
	for _, sp := range extractLinearSimpleXMLBlocks(raw, lower, "skills", false, 4) {
		searchTargets = append(searchTargets, sp.content)
	}
	for _, marker := range []string{"available skills:", "the following skills are available for use with the skill tool"} {
		if idx := strings.Index(lower, marker); idx >= 0 {
			end := idx + 12000
			if end > len(raw) {
				end = len(raw)
			}
			searchTargets = append(searchTargets, raw[idx:end])
		}
	}
	if len(searchTargets) == 0 {
		return ""
	}
	seen := make(map[string]struct{})
	var entries []string
	for _, target := range searchTargets {
		for _, m := range reSkillEntry.FindAllStringSubmatch(target, 40) {
			if len(m) < 4 {
				continue
			}
			name := strings.TrimSpace(m[1])
			loc := strings.TrimSpace(m[2])
			desc := strings.TrimSpace(m[3])
			lowerName := strings.ToLower(name)
			if _, builtin := builtInMetaSkillNames[lowerName]; builtin {
				continue
			}
			if strings.Contains(strings.ToLower(loc), "builtin\\skills") || strings.Contains(strings.ToLower(loc), "builtin/skills") {
				continue
			}
			if _, dup := seen[lowerName]; dup {
				continue
			}
			seen[lowerName] = struct{}{}
			desc = truncateUTF8Suffix(strings.Join(strings.Fields(desc), " "), 160, "...")
			if loc != "" {
				entries = append(entries, "- "+name+" ("+loc+"): "+desc)
			} else {
				entries = append(entries, "- "+name+": "+desc)
			}
			if len(entries) >= 24 {
				break
			}
		}
	}
	if len(entries) == 0 {
		return ""
	}
	return "## Workspace Skills\n" + strings.Join(entries, "\n")
}

var workspaceEnvXMLTags = []struct {
	open  string
	close string
	label string
}{
	{open: "<cwd>", close: "</cwd>", label: "Working directory"},
	{open: "<shell>", close: "</shell>", label: "Shell"},
	{open: "<platform>", close: "</platform>", label: "Platform"},
	{open: "<os>", close: "</os>", label: "OS"},
}

// staticWorkspaceAnchorPrefixes contains ONLY cross-turn stable workspace identity keys
// (root paths and OS/platform — excluding volatile git branch names and dates that change
// mid-session after local tool calls like `git checkout -b`).
var staticWorkspaceAnchorPrefixes = []string{
	"primary working directory:",
	"additional working directories:",
	"working directory:",
	"current working directory:",
	"command working directory:",
	"workspace root:",
	"project root:",
	"home directory:",
	"cwd:",
	"platform:",
	"default shell:",
	"shell:",
	"os version:",
	"operating system:",
	"os:",
	"操作系统:",
	"操作系统：",
	"默认终端:",
	"默认终端：",
	"默认shell:",
	"默认shell：",
	"工作目录:",
	"工作目录：",
	"当前工作目录:",
	"当前工作目录：",
}

// ExtractStaticWorkspaceAnchor extracts a stable workspace/OS anchor (including `<cwd>`, `<shell>`,
// `<platform>`, `<os>` XML tags, immune to dynamic timestamps and Git branch switches) for
// cross-turn native_outpost session scoping.
func ExtractStaticWorkspaceAnchor(blocks ...string) string {
	return extractWorkspaceSummaryWithPrefixes(blocks, staticWorkspaceAnchorPrefixes, true)
}

// ExtractWorkspaceEnvironmentSummary extracts a compact (~300-700 byte) inline header of
// core local workspace metadata (Primary working directory, Platform, Shell, OS, Git status)
// from system/reminder blocks using the shared canonical dietEnvKeyPrefixes table so offloading
// bulky context to context_part_1.txt never leaves the model blind to the user's working directory.
func ExtractWorkspaceEnvironmentSummary(blocks ...string) string {
	return extractWorkspaceSummaryWithPrefixes(blocks, dietEnvKeyPrefixes, true)
}

func extractWorkspaceSummaryWithPrefixes(blocks []string, prefixes []string, includeXMLTags bool) string {
	const (
		maxLines      = 10
		maxLineBytes  = 180
		maxTotalBytes = 700
	)
	seen := make(map[string]struct{}, maxLines)
	var lines []string
	totalBytes := 0

	addLine := func(entry string) bool {
		if len(lines) >= maxLines {
			return false
		}
		clean := strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(entry), "-*• \t"))
		if clean == "" {
			return true
		}
		if len(clean) > maxLineBytes {
			clean = cutUTF8Prompt(clean, maxLineBytes-3) + "..."
		}
		key := strings.ToLower(clean)
		if _, dup := seen[key]; dup {
			return true
		}
		if totalBytes+len(clean)+4 > maxTotalBytes {
			return false
		}
		seen[key] = struct{}{}
		lines = append(lines, "- "+clean)
		totalBytes += len(clean) + 4
		return true
	}

	for _, blk := range blocks {
		if strings.TrimSpace(blk) == "" {
			continue
		}
		for _, rawLine := range strings.Split(blk, "\n") {
			if len(lines) >= maxLines {
				break
			}
			trimmed := strings.TrimSpace(rawLine)
			if trimmed == "" || len(trimmed) > 512 {
				continue
			}
			// 1:1 byte-length ASCII lowercasing avoids panics on multi-byte case-folding runes (e.g. 'İ').
			lowerTrim := asciiLowerCopy(trimmed)
			matchedXML := false
			if includeXMLTags {
				for _, tag := range workspaceEnvXMLTags {
					startIdx := strings.Index(lowerTrim, tag.open)
					if startIdx < 0 {
						continue
					}
					afterOpen := startIdx + len(tag.open)
					endRel := strings.Index(lowerTrim[afterOpen:], tag.close)
					if endRel > 0 {
						val := strings.TrimSpace(trimmed[afterOpen : afterOpen+endRel])
						if val != "" {
							matchedXML = true
							if !addLine(tag.label + ": " + val) {
								break
							}
						}
					}
				}
			}
			if matchedXML {
				continue
			}

			stripped := strings.TrimSpace(strings.TrimLeft(trimmed, "-*• \t"))
			lowerStripped := asciiLowerCopy(stripped)
			for _, pfx := range prefixes {
				if strings.HasPrefix(lowerStripped, pfx) {
					if val := strings.TrimSpace(stripped[len(pfx):]); val != "" {
						_ = addLine(stripped)
					}
					break
				}
			}
		}
	}

	if len(lines) == 0 {
		return ""
	}
	return "[Local Client Workspace Environment]\n" + strings.Join(lines, "\n")
}
