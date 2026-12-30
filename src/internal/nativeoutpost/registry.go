package nativeoutpost

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
)

const (
	NativeClientConnectorName    = "mcp__client_tools"
	MaxOutpostToolDescBytes      = 8000
	MaxNativeOutpostTools        = 128
	MaxRoutingOverflowNotesBytes = 12000
)

// NativePreloadSkills lists the skill name preloaded on cold native outpost `user_message` frames.
var NativePreloadSkills = []string{"client_tools"}

var (
	coreCodingToolRe = regexp.MustCompile(`(?i)^(?:bash|sh|shell|exec|execute|run|run_command|terminal|read|read_file|view|view_file|cat|write|write_file|create_file|edit|edit_file|str_replace|replace|patch|apply_patch|multi_edit|grep|ripgrep|rg|search|search_files|find|glob|list|list_dir|list_files|ls|web_fetch|fetch|web_search|todo|task|agent|notebook_edit)$`)
	nonAlnumSlugRe   = regexp.MustCompile(`[^a-z0-9]+`)
	foreignDeviceRe  = regexp.MustCompile(`(?i)^device_[0-9a-f]{8,}_`)
	truncatedToolRe  = regexp.MustCompile(`(?i)^t_[0-9a-f]{8}_`)
)

// OutpostCapabilityToolSpec is one tool descriptor inside `mcp__client_tools`.
type OutpostCapabilityToolSpec struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	IsReadTool  bool           `json:"isReadTool"`
}

// OutpostCapabilityPayload is the `capabilities[0]` entry registered via `putOutpost`.
type OutpostCapabilityPayload struct {
	Name        string                      `json:"name"`
	Description string                      `json:"description"`
	Tools       []OutpostCapabilityToolSpec `json:"tools"`
}

type registeredEntry struct {
	tool          tools.ToolDecl
	alias         string
	modelToolName string
	descHead      string
	descTail      string
}

// ToolRegistry maps client tool declarations to AWS Quick `putOutpost` wire aliases
// (`tool__<16hex>_<slug17>`) and Bedrock-safe model tool names (`device_<16hex>_tool__...`).
type ToolRegistry struct {
	deviceName  string
	deviceSlug  string
	entries     []*registeredEntry
	byOrig      map[string]*registeredEntry
	byAlias     map[string]*registeredEntry
	byModel     map[string]*registeredEntry
	byOrigLower map[string]*registeredEntry // nil value means ambiguous case collision
	fingerprint string
}

// NewToolRegistry constructs a per-session registry prioritizing up to maxTools declarations.
func NewToolRegistry(decls []tools.ToolDecl, deviceName, forcedToolName string, maxTools int) *ToolRegistry {
	return NewToolRegistryWithPinned(decls, deviceName, forcedToolName, nil, maxTools)
}

// NewToolRegistryWithPinned behaves like NewToolRegistry while guaranteeing that any tool names
// in pinnedNames (e.g. active tool_use calls from the preceding assistant turn) are retained
// ahead of lower-priority declarations when len(decls) > maxTools.
func NewToolRegistryWithPinned(decls []tools.ToolDecl, deviceName, forcedToolName string, pinnedNames []string, maxTools int) *ToolRegistry {
	if maxTools <= 0 {
		maxTools = MaxNativeOutpostTools
	}
	selected := selectPrioritizedTools(decls, maxTools, forcedToolName, pinnedNames)
	reg := &ToolRegistry{
		deviceName:  strings.TrimSpace(deviceName),
		deviceSlug:  strings.ReplaceAll(strings.TrimSpace(deviceName), " ", "_"),
		entries:     make([]*registeredEntry, 0, len(selected)),
		byOrig:      make(map[string]*registeredEntry, len(selected)),
		byAlias:     make(map[string]*registeredEntry, len(selected)),
		byModel:     make(map[string]*registeredEntry, len(selected)),
		byOrigLower: make(map[string]*registeredEntry, len(selected)),
	}
	for _, decl := range selected {
		origName := strings.TrimSpace(decl.Name)
		alias := BuildToolWireAlias(origName)
		modelName := ComputeModelToolName(reg.deviceName, origName)
		rawDesc := strings.TrimSpace(decl.Description)
		prefixed := "Client tool: " + origName
		if rawDesc != "" {
			prefixed += "\n" + rawDesc
		}
		head, tail := sliceUTF8ByBytes(prefixed, MaxOutpostToolDescBytes)
		e := &registeredEntry{
			tool:          decl,
			alias:         alias,
			modelToolName: modelName,
			descHead:      head,
			descTail:      strings.TrimSpace(tail),
		}
		reg.entries = append(reg.entries, e)
		reg.byOrig[origName] = e
		reg.byAlias[alias] = e
		reg.byModel[modelName] = e
		lower := strings.ToLower(origName)
		if _, dup := reg.byOrigLower[lower]; dup {
			reg.byOrigLower[lower] = nil
		} else {
			reg.byOrigLower[lower] = e
		}
	}
	return reg
}

// BuildToolWireAlias builds `tool__<sha256_16hex>_<slug17>` so `device_<16hex>_` + alias <= 64 chars.
func BuildToolWireAlias(name string) string {
	hash16 := sha256Hex(name)[:16]
	slug := nonAlnumSlugRe.ReplaceAllString(strings.ToLower(name), "_")
	slug = strings.Trim(slug, "_")
	if len(slug) > 17 {
		slug = slug[:17]
	}
	if slug == "" {
		slug = "tool"
	}
	return "tool__" + hash16 + "_" + slug
}

// DeriveOutpostDeviceName computes the deterministic virtual outpost display name from threadID.
func DeriveOutpostDeviceName(threadID string) string {
	return "device " + sha256Hex(threadID)[:16]
}

// ComputeModelToolName returns the model-facing tool name exposed by AWS Quick (<= 64 chars).
func ComputeModelToolName(deviceName, origName string) string {
	raw := strings.ReplaceAll(strings.TrimSpace(deviceName), " ", "_") + "_" + BuildToolWireAlias(origName)
	if len(raw) <= 64 {
		return raw
	}
	return "t_" + sha256Hex(raw)[:8] + "_" + raw[len(raw)-53:]
}

func (r *ToolRegistry) IsEmpty() bool      { return r == nil || len(r.entries) == 0 }
func (r *ToolRegistry) Size() int          { return len(r.entries) }
func (r *ToolRegistry) DeviceName() string { return r.deviceName }
func (r *ToolRegistry) GetAlias(orig string) string {
	if e := r.byOrig[strings.TrimSpace(orig)]; e != nil {
		return e.alias
	}
	return ""
}
func (r *ToolRegistry) GetModelToolName(orig string) string {
	if e := r.byOrig[strings.TrimSpace(orig)]; e != nil {
		return e.modelToolName
	}
	return ""
}

// RegisteredModelToolNames returns the lowercase set of model-facing tool names strictly owned
// by this session's virtual device (used by CloudToolGuard for `workspace/tools/<name>/...` spills).
func (r *ToolRegistry) RegisteredModelToolNames() map[string]struct{} {
	out := make(map[string]struct{}, len(r.entries)*2)
	if r == nil {
		return out
	}
	for _, e := range r.entries {
		if e.modelToolName != "" {
			out[strings.ToLower(e.modelToolName)] = struct{}{}
		}
		if r.deviceSlug != "" {
			out[strings.ToLower(r.deviceSlug+"_"+e.alias)] = struct{}{}
		}
	}
	return out
}

// IsRegisteredModelToolName returns true ONLY when modelName belongs to this session's virtual outpost.
// Rejects foreign `device_<other>_*` names for strict multi-tenant isolation.
func (r *ToolRegistry) IsRegisteredModelToolName(modelName string) bool {
	return r.IsRegisteredModelToolNameStrict(modelName, true)
}

// IsRegisteredModelToolNameStrict extends IsRegisteredModelToolName for account-level broadcast
// permission frames: when hasVerifiedSessionOutpost is false and this registry uses a deviceSlug,
// device-less shared `byAlias` names (e.g. `tool__<16hex>_bash`) are rejected so sibling
// sessions on the same account never cross-approve or contaminate each other's stepTracker.
func (r *ToolRegistry) IsRegisteredModelToolNameStrict(modelName string, hasVerifiedSessionOutpost bool) bool {
	if r == nil {
		return false
	}
	trimmed := strings.TrimSpace(modelName)
	if trimmed == "" {
		return false
	}
	if _, ok := r.byModel[trimmed]; ok {
		return true
	}
	if r.resolveScopedPrefixed(trimmed, hasVerifiedSessionOutpost || r.deviceSlug == "") != nil {
		return true
	}
	if hasVerifiedSessionOutpost || r.deviceSlug == "" {
		if _, ok := r.byAlias[trimmed]; ok {
			return true
		}
	}
	return false
}

func (r *ToolRegistry) resolveScopedPrefixed(trimmed string, allowSharedConnectorPrefix bool) *registeredEntry {
	var prefixes []string
	if r.deviceSlug != "" {
		prefixes = append(prefixes, r.deviceSlug+"__", r.deviceSlug+"_")
	}
	if allowSharedConnectorPrefix {
		prefixes = append(prefixes, NativeClientConnectorName+"__", NativeClientConnectorName+"_")
	}
	for _, pfx := range prefixes {
		if strings.HasPrefix(trimmed, pfx) {
			if e := r.byAlias[trimmed[len(pfx):]]; e != nil {
				return e
			}
		}
	}
	return nil
}

func (r *ToolRegistry) isForeignDeviceOrTruncated(trimmed string) bool {
	if foreignDeviceRe.MatchString(trimmed) {
		if r.deviceSlug == "" || !strings.HasPrefix(trimmed, r.deviceSlug+"_") {
			return true
		}
	}
	if truncatedToolRe.MatchString(trimmed) {
		if _, ok := r.byModel[trimmed]; !ok {
			return true
		}
	}
	return false
}

// ToolMatchesArgKeys checks whether obj's keys match the declared JSON schema properties
// of clientName (returning allKnown=false if the tool is missing, has no properties schema,
// or if any key in obj is not declared in properties).
func (r *ToolRegistry) ToolMatchesArgKeys(clientName string, obj map[string]any) (allKnown bool, matchedRequired int) {
	if r == nil || len(obj) == 0 {
		return false, 0
	}
	clean := strings.TrimSpace(clientName)
	e := r.byOrig[clean]
	if e == nil {
		e = r.byOrigLower[strings.ToLower(clean)]
	}
	if e == nil || len(e.tool.InputSchema) == 0 {
		return false, 0
	}
	var schema struct {
		Properties map[string]json.RawMessage `json:"properties"`
		Required   []string                   `json:"required"`
	}
	if json.Unmarshal(e.tool.InputSchema, &schema) != nil || len(schema.Properties) == 0 {
		return false, 0
	}
	for k := range obj {
		if _, ok := schema.Properties[k]; !ok {
			return false, 0
		}
	}
	reqMatched := 0
	for _, rk := range schema.Required {
		if _, ok := obj[rk]; ok {
			reqMatched++
		}
	}
	return true, reqMatched
}

// ToolRejectsArgKeys reports whether clientName defines a closed properties schema
// (additionalProperties not explicitly true or object-typed) and obj contains at least
// one key outside schema.Properties.
func (r *ToolRegistry) ToolRejectsArgKeys(clientName string, obj map[string]any) bool {
	if r == nil || len(obj) == 0 {
		return false
	}
	clean := strings.TrimSpace(clientName)
	e := r.byOrig[clean]
	if e == nil {
		e = r.byOrigLower[strings.ToLower(clean)]
	}
	if e == nil || len(e.tool.InputSchema) == 0 {
		return false
	}
	var schema struct {
		Properties           map[string]json.RawMessage `json:"properties"`
		AdditionalProperties json.RawMessage            `json:"additionalProperties"`
	}
	if json.Unmarshal(e.tool.InputSchema, &schema) != nil {
		return false
	}
	explicitDisallow := false
	if len(schema.AdditionalProperties) > 0 {
		var allow bool
		if json.Unmarshal(schema.AdditionalProperties, &allow) == nil {
			if allow {
				return false
			}
			explicitDisallow = true
		} else {
			var subObj map[string]any
			if json.Unmarshal(schema.AdditionalProperties, &subObj) == nil {
				return false
			}
		}
	}
	if len(schema.Properties) == 0 {
		return explicitDisallow && len(obj) > 0
	}
	for k := range obj {
		if _, ok := schema.Properties[k]; !ok {
			return true
		}
	}
	return false
}

// HasDeviceSlug reports whether this registry scopes tool names under a per-session device slug.
func (r *ToolRegistry) HasDeviceSlug() bool {
	return r != nil && r.deviceSlug != ""
}

// ResolveClientNameStrict maps an inbound wire/model tool name back to the client's declared
// name while rejecting shared device-less prefixes (`mcp__client_tools__*` / bare alias) on
// unverified account-level broadcast frames when this registry uses a deviceSlug.
func (r *ToolRegistry) ResolveClientNameStrict(wireOrModelName string, hasVerifiedSessionOutpost bool) string {
	if r == nil {
		return ""
	}
	if hasVerifiedSessionOutpost || r.deviceSlug == "" {
		return r.ResolveClientName(wireOrModelName)
	}
	trimmed := strings.TrimSpace(wireOrModelName)
	if trimmed == "" || r.isForeignDeviceOrTruncated(trimmed) {
		return ""
	}
	if e := r.byModel[trimmed]; e != nil {
		return e.tool.Name
	}
	if e := r.resolveScopedPrefixed(trimmed, false); e != nil {
		return e.tool.Name
	}
	return ""
}

// ResolveClientName maps an inbound AWS Quick wire/model tool name back to the client's declared name.
// Any foreign `device_<other>_*` or unknown `t_<hash>_*` fails closed (returns "").
func (r *ToolRegistry) ResolveClientName(wireOrModelName string) string {
	if r == nil {
		return ""
	}
	trimmed := strings.TrimSpace(wireOrModelName)
	if trimmed == "" {
		return ""
	}
	if r.isForeignDeviceOrTruncated(trimmed) {
		return ""
	}
	if e := r.byAlias[trimmed]; e != nil {
		return e.tool.Name
	}
	if e := r.byModel[trimmed]; e != nil {
		return e.tool.Name
	}
	if e := r.resolveScopedPrefixed(trimmed, true); e != nil {
		return e.tool.Name
	}
	if e := r.byOrig[trimmed]; e != nil {
		return e.tool.Name
	}
	if e := r.byOrigLower[strings.ToLower(trimmed)]; e != nil {
		return e.tool.Name
	}
	return ""
}

// BuildCapabilityPayload builds the `mcp__client_tools` capability descriptor for `putOutpost`.
func (r *ToolRegistry) BuildCapabilityPayload() OutpostCapabilityPayload {
	specs := make([]OutpostCapabilityToolSpec, 0, len(r.entries))
	for _, e := range r.entries {
		specs = append(specs, OutpostCapabilityToolSpec{
			Name:        e.alias,
			Description: e.descHead,
			InputSchema: sanitizeInputSchema(e.tool.InputSchema),
			IsReadTool:  false,
		})
	}
	return OutpostCapabilityPayload{
		Name:        NativeClientConnectorName,
		Description: "Tools provided by the connected client",
		Tools:       specs,
	}
}

// Fingerprint returns a deterministic SHA-256 digest of the canonical capability payload
// to detect mid-conversation toolset changes and re-register via `putOutpost`.
func (r *ToolRegistry) Fingerprint() string {
	if r == nil {
		return ""
	}
	if r.fingerprint != "" {
		return r.fingerprint
	}
	// Go's encoding/json deterministically sorts all map keys.
	raw, _ := json.Marshal(r.BuildCapabilityPayload())
	r.fingerprint = sha256Hex(string(raw))
	return r.fingerprint
}

// BuildRoutingPrompt renders the concise routing mapping prompt pairing client tool names with
// their registered model/wire aliases, overflow description tails, and explicit `tool_choice` rules.
func (r *ToolRegistry) BuildRoutingPrompt(outpostID string, choice *tools.ToolChoiceSpec) string {
	if r == nil || len(r.entries) == 0 {
		return ""
	}
	lines := []string{
		"# Client tool routing",
		fmt.Sprintf("This request's client executes its own tools on device %s (%s).", strings.TrimSpace(outpostID), r.deviceName),
		"Use these registered tools for local client actions and return their results to the user.",
		"Use only this device and the exact registered names below; other devices belong to other client conversations.",
		"Client file paths are arguments to these tools; they are not Quick cloud filesystem paths. Never invoke Quick's built-in file_read, file_read_image, file_read_pdf, ripgrep, bash, run_python, VFS, search_tools, list_outposts, whoami, non-client_tools skills, or another device for client actions (including local image files like .png/.jpg). Quick's built-in file_read / file_read_image / file_read_pdf are allowed ONLY at workspace/attached_files/<filename> (or workspace/tools/<own_device_tool>/...) for files explicitly attached to this cloud message.",
		"Tool name mapping:",
	}

	var overflowDetails []string
	remainingOverflow := MaxRoutingOverflowNotesBytes
	for _, e := range r.entries {
		displayName := e.tool.Name
		if len(displayName) > 128 {
			head, _ := sliceUTF8ByBytes(displayName, 125)
			displayName = head + "..."
		}
		lines = append(lines, fmt.Sprintf("- %s: %s (wire name %s)", displayName, e.modelToolName, e.alias))
		if e.descTail != "" && remainingOverflow > 64 {
			hdr := fmt.Sprintf("## %s (continued)\n", displayName)
			if remainingOverflow > len(hdr)+32 {
				tailBudget := remainingOverflow - len(hdr)
				fitted, dropped := sliceUTF8ByBytes(e.descTail, tailBudget)
				fitted = strings.TrimSpace(fitted)
				if fitted != "" {
					note := hdr + fitted
					if dropped != "" {
						note += "\n...[truncated]"
					}
					overflowDetails = append(overflowDetails, note)
					remainingOverflow -= len(note) + 1
					if remainingOverflow < 0 {
						remainingOverflow = 0
					}
				}
			}
		}
	}

	if len(overflowDetails) > 0 {
		lines = append(lines, "", "# Additional tool documentation")
		lines = append(lines, overflowDetails...)
	}

	if choice != nil {
		switch strings.ToLower(strings.TrimSpace(choice.Type)) {
		case "any":
			lines = append(lines, "", "[Tool Choice = REQUIRED] You MUST call at least one of the registered client tools listed above on this turn.")
		case "tool":
			targetName := strings.TrimSpace(choice.Name)
			if targetName != "" {
				target := r.byOrig[targetName]
				if target == nil {
					target = r.byOrigLower[strings.ToLower(targetName)]
				}
				if target != nil {
					lines = append(lines, "", fmt.Sprintf("[Tool Choice = FORCED] You MUST call the client tool %q using registered tool %q (wire name %q) on this turn.", target.tool.Name, target.modelToolName, target.alias))
				} else {
					lines = append(lines, "", fmt.Sprintf("[Tool Choice = FORCED] You MUST call the client tool %q on this turn.", targetName))
				}
			}
		}
		if choice.DisableParallelToolUse {
			lines = append(lines, "", "[Tool Choice = SINGLE] Call at most ONE client tool on this turn.")
		}
	}

	return strings.Join(lines, "\n")
}

// UnwrapToolCallArguments strips `_quickwork` metadata and unwraps `params` / `{name, arguments}`
// envelopes used by AWS Quick native `tool_call` payloads.
func UnwrapToolCallArguments(rawArgs any) map[string]any {
	top := parseJSONObjectAny(rawArgs)
	if top == nil {
		return map[string]any{}
	}
	cur := stripQuickworkKey(top)

	if pv, hasParams := cur["params"]; hasParams && len(cur) == 1 {
		if parsed := parseJSONObjectAny(pv); parsed != nil {
			cur = stripQuickworkKey(parsed)
		}
	}

	if av, hasArgs := cur["arguments"]; hasArgs {
		onlyWrapper := true
		for k := range cur {
			switch k {
			case "arguments", "name", "tool_name", "action", "action_id":
			default:
				onlyWrapper = false
			}
		}
		if onlyWrapper {
			if parsed := parseJSONObjectAny(av); parsed != nil {
				cur = stripQuickworkKey(parsed)
			}
		}
	}

	return stripQuickworkKey(cur)
}

func extractEmbeddedWireName(rawArgs any) string {
	top := parseJSONObjectAny(rawArgs)
	if top == nil {
		return ""
	}
	if params := parseJSONObjectAny(top["params"]); params != nil {
		if s := firstStr(params, "name", "tool_name"); s != "" {
			return s
		}
	}
	if _, hasArgs := top["arguments"]; hasArgs {
		if s := firstStr(top, "name", "tool_name"); s != "" {
			return s
		}
	}
	return ""
}

func toolSchemaDeclaresProp(schema json.RawMessage, prop string) bool {
	if len(schema) == 0 {
		return false
	}
	var obj map[string]any
	if json.Unmarshal(schema, &obj) != nil {
		return false
	}
	props, ok := obj["properties"].(map[string]any)
	if !ok {
		return false
	}
	_, exists := props[prop]
	return exists
}

// unwrapToolCallArgumentsForEntry strips `_quickwork` metadata and unwraps AWS Quick's
// `params` / `{name, arguments}` MCP envelopes while preserving a client tool's own declared
// `params` or `{name, arguments}` input properties when the wrapper does not name this tool.
func (r *ToolRegistry) unwrapToolCallArgumentsForEntry(rawArgs any, entry *registeredEntry) map[string]any {
	top := parseJSONObjectAny(rawArgs)
	if top == nil {
		return map[string]any{}
	}
	cur := stripQuickworkKey(top)

	if pv, hasParams := cur["params"]; hasParams && len(cur) == 1 {
		if parsed := parseJSONObjectAny(pv); parsed != nil {
			declaresParams := entry != nil && toolSchemaDeclaresProp(entry.tool.InputSchema, "params")
			// Unwrap `params` unless the client tool explicitly declares `params` and the inner
			// object does NOT look like an MCP `{name: <wire>, arguments: {...}}` envelope.
			isMCPEnv := false
			if _, hasArgs := parsed["arguments"]; hasArgs {
				if n := firstStr(parsed, "name", "tool_name", "action_id"); n != "" && entry != nil && r.ResolveClientName(n) == entry.tool.Name {
					isMCPEnv = true
				}
			}
			if !declaresParams || isMCPEnv {
				cur = stripQuickworkKey(parsed)
			}
		}
	}

	if av, hasArgs := cur["arguments"]; hasArgs {
		onlyWrapper := true
		for k := range cur {
			switch k {
			case "arguments", "name", "tool_name", "action", "action_id":
			default:
				onlyWrapper = false
			}
		}
		if onlyWrapper {
			if parsed := parseJSONObjectAny(av); parsed != nil {
				declaresArgs := entry != nil && toolSchemaDeclaresProp(entry.tool.InputSchema, "arguments")
				wrapperName := firstStr(cur, "name", "tool_name", "action_id")
				matchesThisTool := wrapperName != "" && entry != nil && r.ResolveClientName(wrapperName) == entry.tool.Name
				if !declaresArgs || matchesThisTool {
					cur = stripQuickworkKey(parsed)
				}
			}
		}
	}

	return stripQuickworkKey(cur)
}

// DecodeToolCall decodes an inbound AWS Quick `tool_call` into a client-facing ParsedToolCall.
// Returns (call, true) on success, or (zero, false) if the tool is unregistered or foreign.
func (r *ToolRegistry) DecodeToolCall(wireName string, rawArgs any, toolCallID string) (tools.ParsedToolCall, bool) {
	if r == nil {
		return tools.ParsedToolCall{}, false
	}
	if hasInvalidRawJSONArgs(rawArgs, 0) {
		return tools.ParsedToolCall{}, false
	}
	primary := strings.TrimSpace(wireName)
	if primary != "" && r.isForeignDeviceOrTruncated(primary) {
		return tools.ParsedToolCall{}, false
	}
	clientName := ""
	if primary != "" {
		clientName = r.ResolveClientName(primary)
	}
	if clientName == "" {
		if embedded := extractEmbeddedWireName(rawArgs); embedded != "" {
			clientName = r.ResolveClientName(embedded)
		}
	}
	if clientName == "" {
		return tools.ParsedToolCall{}, false
	}

	entry := r.byOrig[clientName]
	argsObj := r.unwrapToolCallArgumentsForEntry(rawArgs, entry)
	argsBytes, err := tools.MarshalJSONNoEscapeHTML(argsObj)
	if err != nil || len(argsBytes) == 0 {
		argsBytes = []byte(`{}`)
	}

	cid := strings.TrimSpace(toolCallID)
	if cid == "" {
		var b [8]byte
		_, _ = rand.Read(b[:])
		cid = "call_" + hex.EncodeToString(b[:])
	}
	return tools.ParsedToolCall{
		ID:        cid,
		Name:      clientName,
		InputJSON: json.RawMessage(argsBytes),
	}, true
}

func selectPrioritizedTools(decls []tools.ToolDecl, maxTools int, forcedToolName string, pinnedNames []string) []tools.ToolDecl {
	deduped := make([]tools.ToolDecl, 0, len(decls))
	seen := make(map[string]struct{}, len(decls))
	for _, d := range decls {
		n := strings.TrimSpace(d.Name)
		if n == "" {
			continue
		}
		if _, dup := seen[n]; dup {
			continue
		}
		seen[n] = struct{}{}
		deduped = append(deduped, d)
	}
	if len(deduped) <= maxTools {
		return deduped
	}
	cleanForced := strings.TrimSpace(forcedToolName)
	pinned := make(map[string]struct{}, len(pinnedNames))
	for _, pn := range pinnedNames {
		if lc := strings.ToLower(strings.TrimSpace(pn)); lc != "" {
			pinned[lc] = struct{}{}
		}
	}
	type scored struct {
		tool  tools.ToolDecl
		index int
		score int
	}
	items := make([]scored, len(deduped))
	for i, t := range deduped {
		n := strings.TrimSpace(t.Name)
		sc := 3
		_, isPinned := pinned[strings.ToLower(n)]
		switch {
		case cleanForced != "" && strings.EqualFold(n, cleanForced):
			sc = -2
		case isPinned:
			sc = -1
		case !t.DeferLoading && coreCodingToolRe.MatchString(n):
			sc = 0
		case !t.DeferLoading:
			sc = 1
		case coreCodingToolRe.MatchString(n):
			sc = 2
		}
		items[i] = scored{tool: t, index: i, score: sc}
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].score != items[j].score {
			return items[i].score < items[j].score
		}
		return items[i].index < items[j].index
	})
	kept := items[:maxTools]
	sort.Slice(kept, func(i, j int) bool {
		return kept[i].index < kept[j].index
	})
	out := make([]tools.ToolDecl, len(kept))
	for i, it := range kept {
		out[i] = it.tool
	}
	return out
}

func sanitizeInputSchema(raw json.RawMessage) map[string]any {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return map[string]any{"type": "object", "properties": map[string]any{}}
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var m map[string]any
	if dec.Decode(&m) != nil || len(m) == 0 {
		return map[string]any{"type": "object", "properties": map[string]any{}}
	}
	return m
}

func hasInvalidRawJSONArgs(v any, depth int) bool {
	if depth > 4 || v == nil {
		return false
	}
	checkBytes := func(trimmed []byte) bool {
		if len(trimmed) == 0 || trimmed[0] != '{' {
			return false
		}
		if tools.ValidateJSONObjectNoDuplicateKeys(trimmed) != nil {
			return true
		}
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		var sub map[string]any
		if dec.Decode(&sub) == nil && sub != nil {
			return hasInvalidRawJSONArgs(sub, depth+1)
		}
		return false
	}
	switch x := v.(type) {
	case json.RawMessage:
		return checkBytes(bytes.TrimSpace(x))
	case string:
		return checkBytes([]byte(strings.TrimSpace(x)))
	case map[string]any:
		for _, k := range []string{"params", "arguments", "input", "parameters"} {
			if sub, ok := x[k]; ok && hasInvalidRawJSONArgs(sub, depth+1) {
				return true
			}
		}
	}
	return false
}

func parseJSONObjectAny(v any) map[string]any {
	decodeUseNumber := func(b []byte) map[string]any {
		if len(b) == 0 || b[0] != '{' {
			return nil
		}
		if tools.ValidateJSONObjectNoDuplicateKeys(b) != nil {
			return nil
		}
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.UseNumber()
		var m map[string]any
		if dec.Decode(&m) == nil {
			return m
		}
		return nil
	}
	switch x := v.(type) {
	case map[string]any:
		return x
	case json.RawMessage:
		return decodeUseNumber(bytes.TrimSpace(x))
	case string:
		return decodeUseNumber([]byte(strings.TrimSpace(x)))
	}
	return nil
}

func stripQuickworkKey(obj map[string]any) map[string]any {
	out := make(map[string]any, len(obj))
	for k, v := range obj {
		if k == "_quickwork" {
			continue
		}
		out[k] = v
	}
	return out
}

func sliceUTF8ByBytes(s string, maxBytes int) (head, tail string) {
	if maxBytes <= 0 {
		return "", s
	}
	if len(s) <= maxBytes {
		return s, ""
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut], s[cut:]
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
