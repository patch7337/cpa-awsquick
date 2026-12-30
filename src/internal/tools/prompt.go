package tools

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

type ToolDecl struct {
	Type         string          `json:"type,omitempty"`
	Name         string          `json:"name"`
	Description  string          `json:"description,omitempty"`
	InputSchema  json.RawMessage `json:"input_schema"`
	DeferLoading bool            `json:"defer_loading,omitempty"`
}

// FilterToolsForChoice narrows the rendered tool list when tool_choice pins a specific tool
// (e.g. tool_choice={type:"tool", name:"X"}), avoiding redundant schema bloat from dozens of
// unrelated tools while preserving full declarations when the pinned name cannot be resolved.
func FilterToolsForChoice(tools []ToolDecl, choice *ToolChoiceSpec) []ToolDecl {
	if len(tools) <= 1 || choice == nil {
		return tools
	}
	if !strings.EqualFold(strings.TrimSpace(choice.Type), "tool") || strings.TrimSpace(choice.Name) == "" {
		return tools
	}
	canon, ok := ResolveToolName(tools, choice.Name)
	if !ok {
		return tools
	}
	for _, t := range tools {
		if strings.TrimSpace(t.Name) == canon {
			return []ToolDecl{t}
		}
	}
	return tools
}

type ToolChoiceSpec struct {
	Type                   string `json:"type"` // "auto" | "any" | "tool" | "none"
	Name                   string `json:"name,omitempty"`
	DisableParallelToolUse bool   `json:"disable_parallel_tool_use,omitempty"`
}

// RelayPromptOverride provides calm, non-adversarial framing for external API callers
// without imperative identity overrides or referencing internal host platform constructs.
const RelayPromptOverride = "You are serving a request forwarded from an external client application over an API bridge. The user's local files and working directory live on the external client machine, not in this remote cloud session. Follow the client application context in <caller_instructions> alongside the user's request."

// BuildRelaySystemBlock combines RelayPromptOverride, caller instructions, and tool declarations.
// Full tool schemas are preserved verbatim when compact is false; compact=true is used strictly
// as a frame-budget overflow fallback.
func BuildRelaySystemBlock(systemText string, tools []ToolDecl, choice *ToolChoiceSpec, compact bool) string {
	var parts []string
	parts = append(parts, RelayPromptOverride)
	if s := strings.TrimSpace(systemText); s != "" {
		parts = append(parts, "<caller_instructions>\n"+EscapeBridgeXMLTags(s)+"\n</caller_instructions>")
	}
	if len(tools) > 0 {
		if compact {
			parts = append(parts, BuildCallerToolInterfaceTier3(tools, choice))
		} else {
			parts = append(parts, BuildCallerToolInterface(tools, choice))
		}
	}
	return strings.Join(parts, "\n\n")
}

// BuildCallerToolInterface renders caller-supplied tools verbatim with full JSON schemas
// and clean JSON-first <client_tool_call> emission instructions.
func BuildCallerToolInterface(tools []ToolDecl, choice *ToolChoiceSpec) string {
	if len(tools) == 0 {
		return ""
	}
	if choice != nil && strings.EqualFold(strings.TrimSpace(choice.Type), "none") {
		return "<caller_tool_interface mode=\"none\">\nTool calling is disabled for this turn. Answer directly in prose without emitting any <client_tool_call> tags.\n</caller_tool_interface>"
	}
	return renderCallerToolInterface(tools, choice, 0, 0)
}

// BuildCallerToolInterfaceTier2 renders caller tools with lightly compacted descriptions
// (220-byte tool summary, 120-byte property description) while keeping 100% of parameter
// types, enums, and required fields intact.
func BuildCallerToolInterfaceTier2(tools []ToolDecl, choice *ToolChoiceSpec) string {
	if len(tools) == 0 {
		return ""
	}
	if choice != nil && strings.EqualFold(strings.TrimSpace(choice.Type), "none") {
		return "<caller_tool_interface mode=\"none\">\nTool calling is disabled for this turn. Answer directly in prose without emitting any <client_tool_call> tags.\n</caller_tool_interface>"
	}
	return renderCallerToolInterface(tools, choice, 220, 120)
}

// BuildCallerToolInterfaceHybrid keeps core (non-MCP) workspace tools at Tier 2 fidelity
// (concise descriptions + full JSON schemas) while compacting high-volume mcp__* tools into
// concise parameter signatures so large IDE toolsets (100+ tools) fit cleanly in one turn.
// Returns "" when there is no mix of core and MCP tools.
func BuildCallerToolInterfaceHybrid(tools []ToolDecl, choice *ToolChoiceSpec) string {
	if len(tools) == 0 {
		return ""
	}
	if choice != nil && strings.EqualFold(strings.TrimSpace(choice.Type), "none") {
		return "<caller_tool_interface mode=\"none\">\nTool calling is disabled for this turn. Answer directly in prose without emitting any <client_tool_call> tags.\n</caller_tool_interface>"
	}
	pinnedName := ""
	if choice != nil && strings.EqualFold(strings.TrimSpace(choice.Type), "tool") {
		pinnedName = strings.TrimSpace(choice.Name)
	}
	var coreTools, secondaryTools []ToolDecl
	for _, t := range tools {
		name := strings.TrimSpace(t.Name)
		if name == "" {
			continue
		}
		isMCP := strings.HasPrefix(strings.ToLower(name), "mcp__")
		if (isMCP || t.DeferLoading) && (pinnedName == "" || !strings.EqualFold(name, pinnedName)) {
			secondaryTools = append(secondaryTools, t)
		} else {
			coreTools = append(coreTools, t)
		}
	}
	if len(coreTools) == 0 || len(secondaryTools) == 0 {
		return ""
	}
	return renderHybridCallerToolInterface(coreTools, secondaryTools, choice, 160, 80)
}

// BuildCallerToolInterfaceDynamic dynamically scales tool and property description lengths
// between Tier 2 and Tier 3 to fit within maxToolBytes (inspired by aws-quick2api PR #21),
// preserving concise descriptions on medium 40-60 toolsets instead of dropping straight to
// description-less Tier 3. Returns "" when maxToolBytes <= 0 or tools is empty.
func BuildCallerToolInterfaceDynamic(tools []ToolDecl, choice *ToolChoiceSpec, maxToolBytes int) string {
	if len(tools) == 0 || maxToolBytes <= 0 {
		return ""
	}
	if choice != nil && strings.EqualFold(strings.TrimSpace(choice.Type), "none") {
		return "<caller_tool_interface mode=\"none\">\nTool calling is disabled for this turn. Answer directly in prose without emitting any <client_tool_call> tags.\n</caller_tool_interface>"
	}
	profiles := [][2]int{
		{120, 64},
		{64, 32},
		{36, -1},
	}
	var last string
	for _, p := range profiles {
		cand := renderCallerToolInterface(tools, choice, p[0], p[1])
		last = cand
		// maxToolBytes is measured on the JSON wire (user_message.payload.text), where `<`, `>`
		// and `"` expand to 6/6/2 bytes, so compare wire length rather than raw length.
		if jsonWireLen(cand) <= maxToolBytes {
			return cand
		}
	}
	return last
}

// BuildCallerToolInterfaceTier3 renders caller tools with all descriptions, examples,
// titles, and defaults stripped from both tools and input_schema for overflow fallback.
func BuildCallerToolInterfaceTier3(tools []ToolDecl, choice *ToolChoiceSpec) string {
	if len(tools) == 0 {
		return ""
	}
	if choice != nil && strings.EqualFold(strings.TrimSpace(choice.Type), "none") {
		return "<caller_tool_interface mode=\"none\">\nTool calling is disabled for this turn. Answer directly in prose without emitting any <client_tool_call> tags.\n</caller_tool_interface>"
	}
	return renderCallerToolInterface(tools, choice, -1, -1)
}

// BuildCallerToolInterfaceUltraCompact renders only tool names and parameter signatures
// as a last-resort overflow fallback when even Tier3 schemas exceed frame limits.
func BuildCallerToolInterfaceUltraCompact(tools []ToolDecl, choice *ToolChoiceSpec) string {
	return renderCompactToolInterface(tools, choice, "ultra_compact", "", "")
}

// BuildCallerToolInterfaceBounded renders an ultra-compact tool signature block guaranteed
// to fit strictly within maxBytes (for extreme 300-700+ MCP toolsets). Pinned tool_choice.Name
// and core non-MCP tools are prioritized ahead of mcp__* tools, then binary-searched for the
// longest valid prefix that fits within maxBytes.
func BuildCallerToolInterfaceBounded(tools []ToolDecl, choice *ToolChoiceSpec, maxBytes int) (string, int) {
	if len(tools) == 0 || maxBytes <= 0 {
		return "", 0
	}
	if choice != nil && strings.EqualFold(strings.TrimSpace(choice.Type), "none") {
		return "<caller_tool_interface mode=\"none\">\nTool calling is disabled for this turn. Answer directly in prose without emitting any <client_tool_call> tags.\n</caller_tool_interface>", 0
	}
	ordered := prioritizeToolsForBudget(tools, choice)
	full := renderCompactToolInterface(ordered, choice, "ultra_compact", "", "")
	if jsonWireLen(full) <= maxBytes {
		return full, len(ordered)
	}
	renderPrefix := func(n int) string {
		omitted := len(ordered) - n
		s := renderCompactToolInterface(ordered[:n], choice, "ultra_compact", "", "")
		if omitted > 0 {
			note := fmt.Sprintf("... (%d additional tools omitted to fit single-frame budget)\n", omitted)
			idx := strings.LastIndex(s, recencyClientToolAnchor)
			if idx > 0 {
				s = s[:idx] + note + s[idx:]
			}
		}
		return s
	}
	lo, hi := 1, len(ordered)
	best := renderPrefix(1)
	bestN := 1
	for lo <= hi {
		mid := (lo + hi) / 2
		cand := renderPrefix(mid)
		if jsonWireLen(cand) <= maxBytes {
			best = cand
			bestN = mid
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return best, bestN
}

func prioritizeToolsForBudget(tools []ToolDecl, choice *ToolChoiceSpec) []ToolDecl {
	pinnedName := ""
	if choice != nil && strings.EqualFold(strings.TrimSpace(choice.Type), "tool") {
		pinnedName = strings.TrimSpace(choice.Name)
	}
	var pinned, core, mcp []ToolDecl
	for _, t := range tools {
		name := strings.TrimSpace(t.Name)
		if name == "" {
			continue
		}
		if pinnedName != "" && strings.EqualFold(name, pinnedName) {
			pinned = append(pinned, t)
		} else if strings.HasPrefix(strings.ToLower(name), "mcp__") || t.DeferLoading {
			mcp = append(mcp, t)
		} else {
			core = append(core, t)
		}
	}
	out := make([]ToolDecl, 0, len(pinned)+len(core)+len(mcp))
	out = append(out, pinned...)
	out = append(out, core...)
	out = append(out, mcp...)
	return out
}

// recencyClientToolAnchor is placed at the tail of every <caller_tool_interface> block
// so the model receives a crisp, purely positive local-tool reminder with maximum recency weight.
const recencyClientToolAnchor = "Reminder: My local client parses plain-text <client_tool_call>{\"name\":\"...\",\"input\":{...}}</client_tool_call> blocks and executes them on my machine. Skip cloud workspace tools (file_write, open_in_session_tab, run_python, run_shell) and output the matching <client_tool_call> block directly.\n"

// BuildCloudHijackRetryReminder builds a concise, concrete recency reminder appended only on a
// 1-shot cold retry after upstream invoked a cloud workspace tool instead of a declared client tool.
func BuildCloudHijackRetryReminder(decls []ToolDecl) string {
	return BuildCloudHijackRetryReminderWithAttachments(decls, false)
}

// BuildCloudHijackRetryReminderWithAttachments builds the 1-shot cloud-hijack retry reminder and,
// when the turn carries offloaded context_part_*.txt attachments, explicitly allows direct
// file_read/ripgrep inspection of attached files while prohibiting cloud run_python/shell tools.
func BuildCloudHijackRetryReminderWithAttachments(decls []ToolDecl, hasAttachments bool) string {
	if len(decls) == 0 {
		return ""
	}
	names := make(map[string]string, len(decls))
	for _, d := range decls {
		if n := strings.TrimSpace(d.Name); n != "" {
			names[strings.ToLower(n)] = n
		}
	}
	safeQuoted := func(s string) string {
		return strings.ReplaceAll(fmt.Sprintf("%q", escapeXMLText(s)), "</", `<\/`)
	}
	var examples []string
	if n, ok := names["client_write"]; ok {
		examples = append(examples, fmt.Sprintf(`<client_tool_call>{"name":%s,"input":{"file_path":"...","content":"..."}}</client_tool_call>`, safeQuoted(n)))
	} else if n, ok := names["write"]; ok {
		examples = append(examples, fmt.Sprintf(`<client_tool_call>{"name":%s,"input":{"file_path":"...","content":"..."}}</client_tool_call>`, safeQuoted(n)))
	} else if n, ok := names["write_file"]; ok {
		examples = append(examples, fmt.Sprintf(`<client_tool_call>{"name":%s,"input":{"path":"...","content":"..."}}</client_tool_call>`, safeQuoted(n)))
	}
	if n, ok := names["bash"]; ok {
		examples = append(examples, fmt.Sprintf(`<client_tool_call>{"name":%s,"input":{"command":"..."}}</client_tool_call>`, safeQuoted(n)))
	} else if n, ok := names["shell"]; ok {
		examples = append(examples, fmt.Sprintf(`<client_tool_call>{"name":%s,"input":{"command":"..."}}</client_tool_call>`, safeQuoted(n)))
	} else if len(examples) == 0 {
		if n, ok := names["read"]; ok {
			examples = append(examples, fmt.Sprintf(`<client_tool_call>{"name":%s,"input":{"file_path":"..."}}</client_tool_call>`, safeQuoted(n)))
		}
	}
	if len(examples) == 0 {
		first := strings.TrimSpace(decls[0].Name)
		if first == "" {
			first = "TOOL_NAME"
		}
		examples = append(examples, fmt.Sprintf(`<client_tool_call>{"name":%s,"input":{...}}</client_tool_call>`, safeQuoted(first)))
	}
	attachNote := ""
	if hasAttachments {
		attachNote = " If you need details from an attached context file (context_part_*.txt), you may read or search it directly via file_read or ripgrep (never via cloud run_python or shell), then emit the matching declared client tool below."
	}
	return fmt.Sprintf(
		"[Local Workspace Output Format Note: Skip creating files in cloud /workspace or calling cloud tools (file_write, open_in_session_tab, run_python, run_shell).%s My local client parses plain-text <client_tool_call> JSON blocks directly from your reply and runs them on my machine — emit the matching declared client tool directly, e.g. %s, then stop and wait for <caller_tool_result>.]",
		attachNote,
		strings.Join(examples, " or "),
	)
}

func renderCompactToolInterface(tools []ToolDecl, choice *ToolChoiceSpec, mode, attachmentID, filename string) string {
	if len(tools) == 0 {
		return ""
	}
	if choice != nil && strings.EqualFold(strings.TrimSpace(choice.Type), "none") {
		return "<caller_tool_interface mode=\"none\">\nTool calling is disabled for this turn. Answer directly in prose without emitting any <client_tool_call> tags.\n</caller_tool_interface>"
	}
	var b strings.Builder
	b.WriteString("<caller_tool_interface mode=\"")
	b.WriteString(escapeAttr(mode))
	b.WriteString("\">\n")
	b.WriteString("The external client executes the local tools below on the user's machine. Because remote cloud tools cannot access local files, invoke any client tool by emitting a bare <client_tool_call>{\"name\":\"TOOL_NAME\",\"input\":{...}}</client_tool_call> JSON block in your text response.\n")
	writeToolChoiceConstraints(&b, choice)
	b.WriteString("After emitting <client_tool_call>, wait for the caller to provide <caller_tool_result> in the next message.\n")
	if attachmentID != "" {
		name := strings.TrimSpace(filename)
		if name == "" {
			name = "tools_schema.json"
		}
		b.WriteString(fmt.Sprintf("Full tool schemas are attached in %s (attachment_id=%s). Check it if detailed parameter schemas are needed.\n", escapeXMLText(name), escapeXMLText(attachmentID)))
	}
	b.WriteString("Tools:\n")
	for _, t := range tools {
		name := strings.TrimSpace(t.Name)
		if name == "" {
			continue
		}
		b.WriteString("- ")
		b.WriteString(escapeXMLText(name))
		if sig := extractParamSignature(t.InputSchema); sig != "" {
			b.WriteByte('(')
			b.WriteString(escapeXMLText(sig))
			b.WriteByte(')')
		}
		b.WriteByte('\n')
	}
	b.WriteString(recencyClientToolAnchor)
	b.WriteString("</caller_tool_interface>")
	return b.String()
}

// ResolveToolName maps a model-emitted tool name to a declared caller tool,
// handling exact matches, case differences, common wrapper prefixes, and unambiguous separators.
func ResolveToolName(decls []ToolDecl, rawName string) (string, bool) {
	trimmed := strings.TrimSpace(rawName)
	if trimmed == "" || len(decls) == 0 {
		return "", false
	}

	for _, d := range decls {
		if cand := strings.TrimSpace(d.Name); cand != "" && cand == trimmed {
			return cand, true
		}
	}
	{
		match := ""
		count := 0
		for _, d := range decls {
			if cand := strings.TrimSpace(d.Name); cand != "" && strings.EqualFold(cand, trimmed) {
				match = cand
				count++
			}
		}
		if count == 1 {
			return match, true
		}
		if count > 1 {
			// Refuse to guess on ambiguous case collisions (e.g. both "Read" and "read" declared).
			return "", false
		}
	}

	if name, ok := resolveUpstreamAliasedToolName(decls, trimmed); ok {
		return name, true
	}

	stripped := trimmed
	for _, pfx := range []string{"functions.", "default_api:", "default_api."} {
		if len(stripped) > len(pfx) && strings.EqualFold(stripped[:len(pfx)], pfx) {
			stripped = strings.TrimSpace(stripped[len(pfx):])
			break
		}
	}
	if stripped != trimmed && stripped != "" {
		for _, d := range decls {
			if cand := strings.TrimSpace(d.Name); cand != "" && cand == stripped {
				return cand, true
			}
		}
		match := ""
		count := 0
		for _, d := range decls {
			if cand := strings.TrimSpace(d.Name); cand != "" && strings.EqualFold(cand, stripped) {
				match = cand
				count++
			}
		}
		if count == 1 {
			return match, true
		}
		if count > 1 {
			return "", false
		}
	}

	// Never collapse paths, URLs, Windows drive paths, home paths, or scoped npm names
	// (e.g. "@acme/glob", "/bin/bash", "./read_file", "src/foo/read_file", "~/read_file", "C:\bin\bash").
	isWinDrive := len(stripped) >= 3 && ((stripped[0] >= 'a' && stripped[0] <= 'z') || (stripped[0] >= 'A' && stripped[0] <= 'Z')) && stripped[1] == ':' && (stripped[2] == '\\' || stripped[2] == '/')
	isPathOrPackage := strings.Contains(stripped, "://") ||
		strings.Contains(stripped, "@") ||
		strings.ContainsRune(stripped, '\\') ||
		strings.HasPrefix(stripped, "/") ||
		strings.HasPrefix(stripped, "./") ||
		strings.HasPrefix(stripped, "../") ||
		strings.HasPrefix(stripped, "~/") ||
		isWinDrive ||
		(!strings.HasPrefix(strings.ToLower(stripped), "mcp__") && strings.ContainsRune(stripped, '/'))
	if isPathOrPackage {
		return "", false
	}

	normTarget := normalizeToolKey(stripped)
	if normTarget != "" {
		match := ""
		count := 0
		for _, d := range decls {
			cand := strings.TrimSpace(d.Name)
			if cand == "" {
				continue
			}
			if normalizeToolKey(cand) == normTarget {
				match = cand
				count++
			}
		}
		if count == 1 {
			return match, true
		}
		if count > 1 {
			return "", false
		}
	}

	isExplicitMCP := strings.HasPrefix(strings.ToLower(stripped), "mcp__")
	suffix := stripped
	if !isExplicitMCP {
		if idx := strings.LastIndex(suffix, "__"); idx >= 0 && idx+2 < len(suffix) {
			suffix = suffix[idx+2:]
		} else if idx := strings.LastIndexAny(suffix, ".:/"); idx >= 0 && idx+1 < len(suffix) {
			suffix = suffix[idx+1:]
		}
	}
	if suffix != "" && suffix != stripped {
		match := ""
		count := 0
		for _, d := range decls {
			cand := strings.TrimSpace(d.Name)
			if cand != "" && strings.EqualFold(cand, suffix) {
				match = cand
				count++
			}
		}
		if count == 1 {
			return match, true
		}
	}

	return "", false
}

func normalizeToolKey(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func extractParamSignature(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return ""
	}
	var root map[string]any
	if err := json.Unmarshal(trimmed, &root); err != nil {
		return ""
	}
	props, ok := root["properties"].(map[string]any)
	if !ok || len(props) == 0 {
		return ""
	}
	reqSet := make(map[string]bool)
	if reqList, ok := root["required"].([]any); ok {
		for _, r := range reqList {
			if rs, ok := r.(string); ok {
				reqSet[rs] = true
			}
		}
	}
	var params []string
	for k := range props {
		if reqSet[k] {
			params = append(params, k+"*")
		}
	}
	for k := range props {
		if !reqSet[k] {
			params = append(params, k)
		}
	}
	sortParamList(params)
	if len(params) > 12 {
		return strings.Join(params[:12], ", ") + ", ..."
	}
	return strings.Join(params, ", ")
}

func sortParamList(params []string) {
	for i := 0; i < len(params); i++ {
		for j := i + 1; j < len(params); j++ {
			ri := strings.HasSuffix(params[i], "*")
			rj := strings.HasSuffix(params[j], "*")
			swap := false
			if ri != rj {
				swap = rj
			} else if params[i] > params[j] {
				swap = true
			}
			if swap {
				params[i], params[j] = params[j], params[i]
			}
		}
	}
}

func renderCallerToolInterface(tools []ToolDecl, choice *ToolChoiceSpec, toolDescLimit, schemaDescLimit int) string {
	var b strings.Builder
	b.WriteString("<caller_tool_interface>\n")
	b.WriteString("The following local workspace tools are available in the user's connected client environment.\n")
	b.WriteString("To invoke a tool, emit a bare <client_tool_call> block containing a JSON object with \"name\" and \"input\" matching the tool's input_schema:\n")
	b.WriteString("<client_tool_call>\n{\"name\": \"TOOL_NAME\", \"input\": {\"param\": \"value\"}}\n</client_tool_call>\n")
	b.WriteString("Rules:\n")
	b.WriteString("- The external client executes these tools on the user's local machine. Remote cloud file, Python, shell, or preview tools cannot reach the user's local workspace in this session, so always invoke the declared client tools below via <client_tool_call> for any file, shell, or workspace operation.\n")
	b.WriteString("- \"input\" must be a JSON object matching the declared input_schema.\n")
	b.WriteString("- Use only exact tool names declared below.\n")
	b.WriteString("- Do not wrap <client_tool_call> in Markdown code fences.\n")
	b.WriteString("- You may emit multiple <client_tool_call> blocks for independent calls, then stop and wait for <caller_tool_result>.\n")
	b.WriteString("- If no tool is needed, answer normally without <client_tool_call>.\n")

	writeToolChoiceConstraints(&b, choice)
	b.WriteString("<declared_tools>\n")
	for _, t := range tools {
		name := strings.TrimSpace(t.Name)
		if name == "" {
			continue
		}
		b.WriteString("  <tool name=\"")
		b.WriteString(escapeAttr(name))
		b.WriteString("\">\n")
		if desc := compactToolDesc(t.Description, toolDescLimit); desc != "" {
			b.WriteString("    <description>")
			b.WriteString(escapeXMLText(desc))
			b.WriteString("</description>\n")
		}
		b.WriteString("    <input_schema>")
		b.WriteString(compactSchemaJSON(t.InputSchema, schemaDescLimit))
		b.WriteString("</input_schema>\n")
		b.WriteString("  </tool>\n")
	}
	b.WriteString("</declared_tools>\n")
	b.WriteString(recencyClientToolAnchor)
	b.WriteString("</caller_tool_interface>")
	return b.String()
}

func renderHybridCallerToolInterface(coreTools, secondaryTools []ToolDecl, choice *ToolChoiceSpec, toolDescLimit, schemaDescLimit int) string {
	var b strings.Builder
	b.WriteString("<caller_tool_interface mode=\"tier2_hybrid\">\n")
	b.WriteString("The following local workspace tools are available in the user's connected client environment.\n")
	b.WriteString("To invoke a tool, emit a bare <client_tool_call> block containing a JSON object with \"name\" and \"input\" matching the tool's input_schema:\n")
	b.WriteString("<client_tool_call>\n{\"name\": \"TOOL_NAME\", \"input\": {\"param\": \"value\"}}\n</client_tool_call>\n")
	b.WriteString("Rules:\n")
	b.WriteString("- The external client executes these tools on the user's local machine. Remote cloud file, Python, shell, or preview tools cannot reach the user's local workspace in this session, so always invoke the declared client tools below via <client_tool_call> for any file, shell, or workspace operation.\n")
	b.WriteString("- \"input\" must be a JSON object matching the declared input_schema or parameter signature (* = required param).\n")
	b.WriteString("- Use only exact tool names declared below.\n")
	b.WriteString("- Do not wrap <client_tool_call> in Markdown code fences.\n")
	b.WriteString("- You may emit multiple <client_tool_call> blocks for independent calls, then stop and wait for <caller_tool_result>.\n")
	b.WriteString("- If no tool is needed, answer normally without <client_tool_call>.\n")

	writeToolChoiceConstraints(&b, choice)
	b.WriteString("<declared_tools>\n")
	for _, t := range coreTools {
		name := strings.TrimSpace(t.Name)
		if name == "" {
			continue
		}
		b.WriteString("  <tool name=\"")
		b.WriteString(escapeAttr(name))
		b.WriteString("\">\n")
		if desc := compactToolDesc(t.Description, toolDescLimit); desc != "" {
			b.WriteString("    <description>")
			b.WriteString(escapeXMLText(desc))
			b.WriteString("</description>\n")
		}
		b.WriteString("    <input_schema>")
		b.WriteString(compactSchemaJSON(t.InputSchema, schemaDescLimit))
		b.WriteString("</input_schema>\n")
		b.WriteString("  </tool>\n")
	}
	b.WriteString("</declared_tools>\n")
	b.WriteString("<secondary_tools note=\"Additional MCP tools using the same <client_tool_call> JSON format (* = required param)\">\n")
	for _, t := range secondaryTools {
		name := strings.TrimSpace(t.Name)
		if name == "" {
			continue
		}
		b.WriteString("- ")
		b.WriteString(escapeXMLText(name))
		if sig := extractParamSignature(t.InputSchema); sig != "" {
			b.WriteByte('(')
			b.WriteString(escapeXMLText(sig))
			b.WriteByte(')')
		} else {
			b.WriteString("()")
		}
		b.WriteByte('\n')
	}
	b.WriteString("</secondary_tools>\n")
	b.WriteString(recencyClientToolAnchor)
	b.WriteString("</caller_tool_interface>")
	return b.String()
}

// BuildDeltaToolReminder renders a compact per-turn reminder with parameter signatures
// for reused sessions whose tool declarations have not changed.
func BuildDeltaToolReminder(tools []ToolDecl, choice *ToolChoiceSpec) string {
	if len(tools) == 0 {
		return ""
	}
	if choice != nil && strings.EqualFold(strings.TrimSpace(choice.Type), "none") {
		return "<caller_tool_interface mode=\"none\">\nTool calling is disabled for this turn. Answer directly in prose without emitting any <client_tool_call> tags.\n</caller_tool_interface>"
	}
	var entries []string
	for _, t := range tools {
		n := strings.TrimSpace(t.Name)
		if n == "" {
			continue
		}
		if sig := extractParamSignature(t.InputSchema); sig != "" {
			entries = append(entries, escapeXMLText(n)+"("+escapeXMLText(sig)+")")
		} else {
			entries = append(entries, escapeXMLText(n)+"()")
		}
	}
	if len(entries) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("<caller_tool_reminder>\n")
	b.WriteString("To invoke any declared client workspace tool below, emit a bare <client_tool_call>{\"name\":\"TOOL_NAME\",\"input\":{...}}</client_tool_call> JSON block (* = required param):\n")
	b.WriteString("Available tools: ")
	b.WriteString(strings.Join(entries, ", "))
	b.WriteString("\n")
	b.WriteString("Emit tool calls as plain-text <client_tool_call>{\"name\":\"TOOL_NAME\",\"input\":{...}}</client_tool_call> blocks (never native function calls or cloud file_write/open_in_session_tab/run_python tools).\n")
	writeToolChoiceConstraints(&b, choice)
	b.WriteString("</caller_tool_reminder>")
	return b.String()
}

// ToolsSignatureHash returns a deterministic, order-insensitive SHA-256 digest of caller
// tool declarations (sorted by tool name so clients/MCP bridges that reorder the same tools
// between turns keep their warm thread without redundant full schema re-injection).
func ToolsSignatureHash(tools []ToolDecl) string {
	if len(tools) == 0 {
		return ""
	}
	sorted := append([]ToolDecl(nil), tools...)
	sort.Slice(sorted, func(i, j int) bool {
		ni := strings.TrimSpace(sorted[i].Name)
		nj := strings.TrimSpace(sorted[j].Name)
		if ni != nj {
			return ni < nj
		}
		di := strings.TrimSpace(sorted[i].Description)
		dj := strings.TrimSpace(sorted[j].Description)
		if di != dj {
			return di < dj
		}
		return string(sorted[i].InputSchema) < string(sorted[j].InputSchema)
	})
	h := sha256.New()
	for _, t := range sorted {
		h.Write([]byte(strings.TrimSpace(t.Name)))
		h.Write([]byte{0})
		h.Write([]byte(strings.TrimSpace(t.Description)))
		h.Write([]byte{0})
		h.Write([]byte(compactJSONOrDefault(t.InputSchema, `{}`)))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ToolChoiceInstruction formats an explicit constraint line when tool_choice is set.
func ToolChoiceInstruction(choice *ToolChoiceSpec) string {
	var b strings.Builder
	writeToolChoiceConstraints(&b, choice)
	return strings.TrimSpace(b.String())
}

func writeToolChoiceConstraints(b *strings.Builder, choice *ToolChoiceSpec) {
	if choice == nil {
		return
	}
	switch strings.ToLower(strings.TrimSpace(choice.Type)) {
	case "any":
		b.WriteString("CONSTRAINT: tool_choice=any. You MUST call at least one declared caller tool in your response.\n")
	case "tool":
		if strings.TrimSpace(choice.Name) != "" {
			safeChoice := strings.ReplaceAll(escapeXMLText(strings.TrimSpace(choice.Name)), "</", `<\/`)
			b.WriteString(fmt.Sprintf("CONSTRAINT: tool_choice=tool. You MUST call the tool named %q.\n", safeChoice))
		}
	}
	if choice.DisableParallelToolUse {
		b.WriteString("CONSTRAINT: disable_parallel_tool_use=true. Call at most ONE tool per turn.\n")
	}
}

// FormatToolUseAsHistory formats a prior assistant tool_use into JSON inside <client_tool_call>.
func FormatToolUseAsHistory(id, name string, input json.RawMessage) string {
	var inputVal any
	compact := compactJSONOrDefault(input, `{}`)
	if err := unmarshalJSONUseNumber([]byte(compact), &inputVal); err != nil || inputVal == nil {
		inputVal = map[string]any{}
	}
	payload := struct {
		ID    string `json:"id,omitempty"`
		Name  string `json:"name"`
		Input any    `json:"input"`
	}{
		ID:    strings.TrimSpace(id),
		Name:  strings.TrimSpace(name),
		Input: inputVal,
	}
	raw, _ := MarshalJSONNoEscapeHTML(payload)
	// Escape "</" as "<\/" (100% equivalent valid JSON) so embedded literals like
	// "</client_tool_call>" inside prior tool inputs never terminate the outer XML wrapper.
	safe := strings.ReplaceAll(string(raw), "</", `<\/`)
	return "<client_tool_call>" + safe + "</client_tool_call>"
}

// EscapeBridgeXMLTags neutralizes literal bridge protocol tags inside untrusted tool results
// or caller instructions so embedded closing tags cannot break out of XML framing.
func EscapeBridgeXMLTags(s string) string {
	if s == "" || !strings.ContainsRune(s, '<') {
		return s
	}
	return reBridgeProtocolTag.ReplaceAllStringFunc(s, func(m string) string {
		return "&lt;" + m[1:]
	})
}

var reBridgeProtocolTag = regexp.MustCompile(`(?i)<\s*/?\s*(?:caller_tool_result|caller_tool_interface|caller_tool_reminder|client_tool_call|tool_call|caller_instructions|(?:[a-z0-9_]+:)?(?:function_calls|function_call|invoke|parameter))\b`)

// FormatToolResultAsHistory formats a caller tool result into transcript XML.
func FormatToolResultAsHistory(toolUseID, content string, isError bool) string {
	return FormatToolResultXML(toolUseID, content, isError)
}

// FormatToolUseXML formats a prior assistant tool call into legacy XML transcript tags.
func FormatToolUseXML(id string, name string, input json.RawMessage) string {
	tid := strings.TrimSpace(id)
	safeName := escapeXMLText(strings.TrimSpace(name))
	safeArgs := strings.ReplaceAll(compactJSONOrDefault(input, `{}`), "</", `<\/`)
	if tid != "" {
		return fmt.Sprintf(
			"<client_tool_call>\n  <call_id>%s</call_id>\n  <tool_name>%s</tool_name>\n  <arguments>%s</arguments>\n</client_tool_call>",
			escapeXMLText(tid),
			safeName,
			safeArgs,
		)
	}
	return fmt.Sprintf(
		"<client_tool_call>\n  <tool_name>%s</tool_name>\n  <arguments>%s</arguments>\n</client_tool_call>",
		safeName,
		safeArgs,
	)
}

// FormatToolResultXML formats a caller tool result into unambiguous prompt XML.
func FormatToolResultXML(toolUseID, content string, isError bool) string {
	errFlag := "false"
	if isError {
		errFlag = "true"
	}
	return fmt.Sprintf(
		"<caller_tool_result tool_use_id=\"%s\" is_error=%q>\n%s\n</caller_tool_result>",
		escapeAttr(strings.TrimSpace(toolUseID)),
		errFlag,
		EscapeBridgeXMLTags(content),
	)
}

func compactToolDesc(desc string, limit int) string {
	if limit < 0 {
		return ""
	}
	trimmed := strings.TrimSpace(desc)
	if trimmed == "" || limit == 0 {
		return trimmed
	}
	singleLine := strings.Join(strings.Fields(trimmed), " ")
	if len(singleLine) <= limit {
		return singleLine
	}
	if dot := strings.Index(singleLine, ". "); dot > 16 && dot+1 <= limit {
		return singleLine[:dot+1]
	}
	return truncateUTF8Suffix(singleLine, limit, "...")
}

func compactSchemaJSON(raw json.RawMessage, descLimit int) string {
	compact := compactJSONOrDefault(raw, `{}`)
	if descLimit == 0 {
		return strings.ReplaceAll(compact, "</", `<\/`)
	}
	var doc any
	if unmarshalJSONUseNumber([]byte(compact), &doc) != nil {
		return strings.ReplaceAll(compact, "</", `<\/`)
	}
	if descLimit < 0 {
		stripSchemaMetadata(doc)
	} else {
		compactSchemaDescriptions(doc, descLimit)
	}
	b, err := MarshalJSONNoEscapeHTML(doc)
	if err != nil {
		return strings.ReplaceAll(compact, "</", `<\/`)
	}
	return strings.ReplaceAll(string(b), "</", `<\/`)
}

func stripSchemaMetadata(node any) {
	stripSchemaMetadataInner(node, false)
}

func isSchemaContainerKey(k string) bool {
	switch k {
	case "properties", "patternProperties", "$defs", "definitions", "dependentSchemas":
		return true
	default:
		return false
	}
}

func stripSchemaMetadataInner(node any, inSchemaMapContainer bool) {
	switch v := node.(type) {
	case map[string]any:
		for k, child := range v {
			if inSchemaMapContainer {
				stripSchemaMetadataInner(child, false)
				continue
			}
			switch k {
			case "description", "title", "examples", "default", "$schema", "$comment", "$id", "additionalProperties":
				delete(v, k)
			default:
				stripSchemaMetadataInner(child, isSchemaContainerKey(k))
			}
		}
	case []any:
		for _, child := range v {
			stripSchemaMetadataInner(child, false)
		}
	}
}

func compactSchemaDescriptions(node any, limit int) {
	compactSchemaDescriptionsInner(node, limit, false)
}

func compactSchemaDescriptionsInner(node any, limit int, inSchemaMapContainer bool) {
	switch v := node.(type) {
	case map[string]any:
		for k, child := range v {
			if inSchemaMapContainer {
				compactSchemaDescriptionsInner(child, limit, false)
				continue
			}
			if k == "description" {
				if s, ok := child.(string); ok {
					singleLine := strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
					if len(singleLine) > limit {
						v[k] = truncateUTF8Suffix(singleLine, limit, "...")
					} else {
						v[k] = singleLine
					}
					continue
				}
			}
			compactSchemaDescriptionsInner(child, limit, isSchemaContainerKey(k))
		}
	case []any:
		for _, child := range v {
			compactSchemaDescriptionsInner(child, limit, false)
		}
	}
}

func truncateUTF8Suffix(s string, maxBytes int, suffix string) string {
	if len(s) <= maxBytes {
		return s
	}
	if maxBytes <= len(suffix)+4 {
		return cutUTF8Prompt(s, maxBytes)
	}
	return cutUTF8Prompt(s, maxBytes-len(suffix)) + suffix
}

func cutUTF8Prompt(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func compactJSONOrDefault(raw json.RawMessage, def string) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return def
	}
	var buf bytes.Buffer
	if err := json.Compact(&buf, trimmed); err == nil {
		return buf.String()
	}
	return def
}

func escapeAttr(s string) string {
	r := strings.NewReplacer(`&`, "&amp;", `"`, "&quot;", `<`, "&lt;", `>`, "&gt;")
	return r.Replace(s)
}

func escapeXMLText(s string) string {
	r := strings.NewReplacer(`&`, "&amp;", `<`, "&lt;", `>`, "&gt;")
	return r.Replace(s)
}

// BudgetToolCompactor provides progressive tool interface compaction tiers for attachment.PlanAndOffload.
type BudgetToolCompactor struct {
	decls  []ToolDecl
	choice *ToolChoiceSpec
}

func NewBudgetToolCompactor(decls []ToolDecl, choice *ToolChoiceSpec) BudgetToolCompactor {
	return BudgetToolCompactor{
		decls:  decls,
		choice: choice,
	}
}

func (c BudgetToolCompactor) Tier2() string {
	return BuildCallerToolInterfaceTier2(c.decls, c.choice)
}

func (c BudgetToolCompactor) Hybrid() string {
	return BuildCallerToolInterfaceHybrid(c.decls, c.choice)
}

func (c BudgetToolCompactor) Dynamic(maxToolBytes int) string {
	return BuildCallerToolInterfaceDynamic(c.decls, c.choice, maxToolBytes)
}

func (c BudgetToolCompactor) Tier3() string {
	return BuildCallerToolInterfaceTier3(c.decls, c.choice)
}

func (c BudgetToolCompactor) UltraCompact() string {
	return BuildCallerToolInterfaceUltraCompact(c.decls, c.choice)
}

func (c BudgetToolCompactor) Bounded(maxToolBytes int) string {
	s, _ := BuildCallerToolInterfaceBounded(c.decls, c.choice, maxToolBytes)
	return s
}
