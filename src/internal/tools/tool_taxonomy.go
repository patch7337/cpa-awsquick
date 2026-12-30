package tools

import (
	"encoding/json"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
)

// harmlessCloudUtilityTools enumerates truly stateless, side-effect-free Quick utilities
// (zero filesystem, workspace, corporate space, or network access).
var harmlessCloudUtilityTools = map[string]struct{}{
	"get_current_time": {},
	"convert_timezone": {},
	"convert_time":     {},
	"calculator":       {},
	"think":            {},
	"ephemeral_react":  {},
}

// publicCloudWebSearchTools enumerates public internet search tools built into AWS Quick.
var publicCloudWebSearchTools = map[string]struct{}{
	"web_search": {},
	"search_web": {},
}

// knownCloudTools enumerates legacy Quick cloud-side tool names kept for non-strict
// classification compatibility (when EnforceDefaultDeny is false). Strict Default-Deny
// sessions (allow_cloud_sandbox_tools=false) only auto-allow harmlessCloudUtilityTools and
// publicCloudWebSearchTools, routing all attachment & web_fetch tools through explicit audit.
var knownCloudTools = map[string]struct{}{
	"web_search":                   {},
	"quick_search":                 {},
	"search_web":                   {},
	"code_interpreter":             {},
	"read_attachment":              {},
	"fetch_attachment":             {},
	"attachment_reader":            {},
	"ephemeral_react":              {},
	"analyze_data":                 {},
	"calculator":                   {},
	"think":                        {},
	"get_current_time":             {},
	"convert_timezone":             {},
	"convert_time":                 {},
	"file_read_image":              {},
	"file_read_pdf":                {},
	"file_get_page_raster":         {},
	"file_get_pages_raster":        {},
	"render_slides_for_inspection": {},
	"file_read_docx":               {},
	"file_read_pptx":               {},
	"file_type":                    {},
}

var cloudAttachmentReadTools = map[string]struct{}{
	"file_read":                    {},
	"read_file":                    {},
	"file_read_image":              {},
	"file_read_pdf":                {},
	"file_get_page_raster":         {},
	"file_get_pages_raster":        {},
	"render_slides_for_inspection": {},
	"file_read_docx":               {},
	"file_read_pptx":               {},
	"file_type":                    {},
	"ripgrep":                      {},
}

var cloudWebFetchTools = map[string]struct{}{
	"web_fetch": {},
	"fetch_url": {},
	"url_fetch": {},
}

var clientWebFetchToolNameRe = regexp.MustCompile(`(?i)^(?:web[_-]?fetch|fetch[_-]?url|url[_-]?fetch|fetch|http[_-]?fetch|fetch[_-]?webpage|read[_-]?url[_-]?content|browse[_-]?url)$`)

// cloudLocalHijackTools enumerates AWS Quick cloud/sandbox file, shell, and preview tools
// that hijack local IDE/CLI client workflows when the caller declared local tools.
var cloudLocalHijackTools = map[string]struct{}{
	"file_write":            {},
	"write_file":            {},
	"create_file":           {},
	"file_edit":             {},
	"edit_file":             {},
	"file_read":             {},
	"read_file":             {},
	"folder_list":           {},
	"list_files":            {},
	"list_directory":        {},
	"directory_tree":        {},
	"ripgrep":               {},
	"fdfind":                {},
	"file_rag_search":       {},
	"file_matches":          {},
	"file_search":           {},
	"list_outposts":         {},
	"whoami":                {},
	"search_tools":          {},
	"workspace_search":      {},
	"workspace_read":        {},
	"workspace_write":       {},
	"open_in_session_tab":   {},
	"run_python":            {},
	"run_python_with_files": {},
	"run_shell":             {},
	"run_bash":              {},
	"shell_exec":            {},
	"run_javascript":        {},
	"bash":                  {},
	"shell":                 {},
	"run_command":           {},
	"execute_command":       {},
	"coding_agent":          {},
}

// localClientOnlyTools enumerates additional client/Outpost-only tool names beyond
// cloudLocalHijackTools that must receive immediate capability_denied on Track B.
var localClientOnlyTools = map[string]struct{}{
	"terminal":      {},
	"read":          {},
	"write":         {},
	"edit":          {},
	"delete_file":   {},
	"search_files":  {},
	"glob":          {},
	"grep":          {},
	"find_files":    {},
	"notebook_edit": {},
}

var localToolPrefixes = []string{
	"outpost_",
	"local_",
	"desktop_",
	"fs_",
	"computer_",
}

var cloudHijackReplySubstrings = []string{
	"unknown tool: write",
	"unknown tool: edit",
	"unknown tool: read",
	"unknown tool: bash",
	"unknown tool: grep",
	"unknown tool: glob",
	"unknown tool: shell",
	"not found on any connected device",
	"not reachable from this cloud session",
	"/outposts/backend/",
	"aws quick 桌面端",
	"没有连接可用的设备",
	"任何已连接设备上都找不到",
	"当前会话里没有可访问的本地设备",
}

type CloudToolPolicy int

const (
	CloudToolAllow CloudToolPolicy = iota
	CloudToolDenyLocal
	CloudToolAbortHijack
)

// CloudToolAuditScope carries per-turn session metadata for path-audited attachment reads,
// native outpost spilled tool_result paths (`workspace/tools/<ownModelToolName>/...`),
// dynamic PDF/PPTX raster PNG paths (`file_get_page_raster` -> `file_read_image`),
// client WebFetch preference, and session-scoped `load_tools`/`load_skill` validation (v0.1.47).
type CloudToolAuditScope struct {
	HasAttachments         bool
	AllowedAttachmentNames map[string]struct{} // lowercase basenames
	AllowedExactPaths      map[string]struct{} // normalized exact server paths
	DynamicRasterPaths     map[string]struct{} // normalized same-session raster PNG/JPG/WEBP paths
	SawRasterTool          bool                // true after file_get_page_raster / render_slides_for_inspection ran in this session
	OwnThreadIDs           map[string]struct{}
	NativeToolResultNames  map[string]struct{} // lowercase registered native model tool names
	WebSearchEnabled       bool
	WebFetchEnabled        bool
	PreferClientWebFetch   bool
	// FrameType identifies the inbound WS event type ("tool_start", "tool_arguments",
	// "tool_arguments_edited", "tool_call_update"). Empty is treated as "tool_start" for
	// backwards compatibility. Only tool_start with no inline arguments may be tentatively
	// allowed; tool_arguments / tool_arguments_edited / tool_call_update fail closed.
	FrameType string
	// EnforceDefaultDeny enables strict Default-Deny multi-tenant auditing (blocking
	// unlisted cloud tools, quick_search, code_interpreter, unverified web_fetch URLs,
	// and unaudited attachment tools).
	EnforceDefaultDeny bool
}

// IsCloudRasterRenderTool reports whether name renders attached PDF/PPTX pages into raster
// images for subsequent `file_read_image` visual inspection.
func IsCloudRasterRenderTool(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "file_get_page_raster", "file_get_pages_raster", "render_slides_for_inspection":
		return true
	default:
		return false
	}
}

// IsCloudWebFetchTool reports whether name is an AWS Quick built-in URL fetch tool.
func IsCloudWebFetchTool(name string) bool {
	_, ok := cloudWebFetchTools[strings.ToLower(strings.TrimSpace(name))]
	return ok
}

// HasClientWebFetchTool reports whether the caller declared its own WebFetch-class tool
// (e.g. Claude Code's WebFetch or mcp__fetch__fetch), intentionally excluding unrelated tools
// such as git_fetch.
func HasClientWebFetchTool(decls []ToolDecl) bool {
	for _, d := range decls {
		raw := strings.TrimSpace(d.Name)
		if raw == "" {
			continue
		}
		base := raw
		if strings.HasPrefix(strings.ToLower(raw), "mcp__") {
			if idx := strings.LastIndex(raw, "__"); idx >= 0 && idx+2 < len(raw) {
				base = raw[idx+2:]
			}
		}
		if clientWebFetchToolNameRe.MatchString(base) {
			return true
		}
	}
	return false
}

// IsCloudAttachmentReadTool reports whether name is one of AWS Quick's read-only cloud
// attachment inspection tools (file_read, file_read_image, file_read_pdf, ripgrep, etc.).
func IsCloudAttachmentReadTool(name string) bool {
	_, ok := cloudAttachmentReadTools[strings.ToLower(strings.TrimSpace(name))]
	return ok
}

func isCloudBuiltinTool(lowerName string) bool {
	if _, ok := knownCloudTools[lowerName]; ok {
		return true
	}
	return strings.HasPrefix(lowerName, "quick_") || strings.HasPrefix(lowerName, "quicksight_")
}

func isKnownLocalOrHijackTool(lowerName string) bool {
	if _, ok := localClientOnlyTools[lowerName]; ok {
		return true
	}
	if _, ok := cloudLocalHijackTools[lowerName]; ok {
		return true
	}
	return false
}

var pathArgKeys = map[string]struct{}{
	"path":          {},
	"paths":         {},
	"file_path":     {},
	"filepath":      {},
	"file":          {},
	"files":         {},
	"filename":      {},
	"file_name":     {},
	"image_path":    {},
	"pdf_path":      {},
	"document_path": {},
	"target":        {},
	"uri":           {},
	"url":           {},
	"dir":           {},
	"directory":     {},
	"folder":        {},
	"root":          {},
	"cwd":           {},
	"base_dir":      {},
	"search_path":   {},
	"search_paths":  {},
}

func isPathArgKey(k string) bool {
	under, compact := normAuditFlagKey(k)
	if _, ok := pathArgKeys[under]; ok {
		return true
	}
	_, ok := pathArgKeys[compact]
	return ok
}

func isWebFetchURLArgKey(k string) bool {
	under, compact := normAuditFlagKey(k)
	if _, ok := webFetchURLArgKeys[under]; ok {
		return true
	}
	_, ok := webFetchURLArgKeys[compact]
	return ok
}

var webFetchURLArgKeys = map[string]struct{}{
	"url":         {},
	"urls":        {},
	"uri":         {},
	"uris":        {},
	"href":        {},
	"link":        {},
	"target":      {},
	"endpoint":    {},
	"webpage_url": {},
	"webpageurl":  {},
	"page_url":    {},
	"pageurl":     {},
}

func isTentativeToolStartFrame(frameType string) bool {
	ft := strings.ToLower(strings.TrimSpace(frameType))
	return ft == "" || ft == "tool_start"
}

func findMapKeyCI(m map[string]any, want string) (actualKey string, val any, ok bool) {
	if v, exists := m[want]; exists {
		return want, v, true
	}
	lw := strings.ToLower(strings.TrimSpace(want))
	for k, v := range m {
		if strings.ToLower(strings.TrimSpace(k)) == lw {
			return k, v, true
		}
	}
	return "", nil, false
}

var nestedContainerKeySet = map[string]struct{}{
	"arguments":  {},
	"params":     {},
	"parameters": {},
	"input":      {},
	"args":       {},
	"rawinput":   {},
	"raw_input":  {},
}

var rootArgContainerKeySet = map[string]struct{}{
	"arguments":       {},
	"input":           {},
	"parameters":      {},
	"args":            {},
	"params":          {},
	"rawinput":        {},
	"raw_input":       {},
	"delta":           {},
	"arguments_delta": {},
	"argumentsdelta":  {},
	"partial_json":    {},
	"input_delta":     {},
	"inputdelta":      {},
}

func isPrimitiveStringSlice(arr []any) bool {
	if len(arr) == 0 {
		return false
	}
	for _, item := range arr {
		if _, ok := item.(string); !ok {
			return false
		}
	}
	return true
}

func sortedMapKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func isEnvelopeTargetMeta(lk string, v any) bool {
	if lk != "target" {
		return false
	}
	s, ok := v.(string)
	if !ok {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "cloud", "client", "desktop", "local", "outpost", "server":
		return true
	}
	return false
}

func extractDangerousArgsFromProgressObj(v any, normTool string) (map[string]any, bool) {
	if v == nil {
		return nil, false
	}
	pm, ok := v.(map[string]any)
	if !ok {
		return nil, true
	}
	if len(pm) == 0 {
		return nil, false
	}
	var found map[string]any
	addArg := func(k string, val any) {
		if found == nil {
			found = make(map[string]any)
		}
		mergeAuditArgValue(found, k, val)
	}
	for _, k := range sortedMapKeys(pm) {
		lk := strings.ToLower(strings.TrimSpace(k))
		val := pm[k]
		isDelta := isCloudAuditorDeltaKey(lk)
		_, isCont := nestedContainerKeySet[lk]
		if (isCont || isDelta) && val != nil {
			switch x := val.(type) {
			case map[string]any:
				if len(x) == 0 {
					continue
				}
				unwrapped, uOK := unwrapNestedArgsMap(x, normTool, 0)
				if !uOK {
					return nil, true
				}
				for _, ik := range sortedMapKeys(unwrapped) {
					addArg(ik, unwrapped[ik])
				}
			case string:
				ts := strings.TrimSpace(x)
				if ts == "" || isEmptyJSONObject(ts) {
					continue
				}
				if strings.HasPrefix(ts, "{") {
					if ValidateJSONNoDuplicateKeys([]byte(ts)) != nil {
						return nil, true
					}
					var sub map[string]any
					if unmarshalJSONUseNumber([]byte(ts), &sub) != nil {
						return nil, true
					}
					unwrapped, uOK := unwrapNestedArgsMap(sub, normTool, 0)
					if !uOK {
						return nil, true
					}
					for _, ik := range sortedMapKeys(unwrapped) {
						addArg(ik, unwrapped[ik])
					}
				} else if isDelta {
					addArg(k, val)
				} else if lk == "args" && !strings.HasPrefix(ts, "[") {
					addArg(k, val)
				} else {
					return nil, true
				}
			case []any:
				if lk == "args" && isPrimitiveStringSlice(x) {
					addArg(k, val)
				} else if lk == "args" && len(x) == 0 {
					continue
				} else {
					return nil, true
				}
			default:
				return nil, true
			}
			continue
		}
		if isCloudAuditorProgressDangerousKey(lk) || !isSafeScalarTelemetryValue(val) {
			if lk == "name" {
				if s, ok := val.(string); ok && normTool != "" && strings.EqualFold(strings.TrimSpace(s), normTool) {
					continue
				}
			}
			if isEnvelopeTargetMeta(lk, val) {
				continue
			}
			addArg(k, val)
		}
	}
	return found, false
}

func payloadHasInlineArgContainer(payload json.RawMessage) bool {
	return payloadHasInlineArgContainerForTool(payload, "")
}

func payloadHasInlineArgContainerForTool(payload json.RawMessage, normTool string) bool {
	if len(payload) == 0 {
		return false
	}
	var root map[string]any
	if json.Unmarshal(payload, &root) != nil {
		return true
	}
	for k, v := range root {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk == "progress" && v != nil {
			if dang, bad := extractDangerousArgsFromProgressObj(v, normTool); bad || len(dang) > 0 {
				return true
			}
			continue
		}
		if _, isCont := rootArgContainerKeySet[lk]; !isCont || v == nil {
			continue
		}
		switch x := v.(type) {
		case string:
			trimmed := strings.TrimSpace(x)
			if trimmed == "" {
				continue
			}
			// Treat stringified empty JSON objects ("{}") identically to empty maps ({}) so
			// tentative tool_start frames before streaming tool_arguments do not fail closed.
			if strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}") {
				var sub map[string]any
				if json.Unmarshal([]byte(trimmed), &sub) == nil && len(sub) == 0 {
					continue
				}
			}
			return true
		case map[string]any:
			if len(x) > 0 {
				return true
			}
		default:
			return true
		}
	}
	return false
}

// HasConcreteArgsInPayload reports whether payload carries non-empty audited arguments
// (used to distinguish concrete tool_start/tool_arguments frames from status-only tool_call_update frames).
func HasConcreteArgsInPayload(payload json.RawMessage, normTool string) bool {
	if hasDuplicateJSONKeysInPayload(payload) {
		return true
	}
	return payloadHasInlineArgContainerForTool(payload, normTool) || len(parseArgsMapFromPayload(payload, normTool)) > 0
}

var ripgrepPatternArgKeys = map[string]struct{}{
	"pattern":  {},
	"patterns": {},
	"regex":    {},
	"query":    {},
	"search":   {},
	"text":     {},
}

var ripgrepForbiddenBoolFlags = map[string]struct{}{
	"follow":             {},
	"follow_symlinks":    {},
	"followsymlinks":     {},
	"no_ignore":          {},
	"noignore":           {},
	"unrestricted":       {},
	"no_ignore_vcs":      {},
	"noignorevcs":        {},
	"no_ignore_dot":      {},
	"noignoredot":        {},
	"no_ignore_global":   {},
	"noignoreglobal":     {},
	"no_ignore_parent":   {},
	"noignoreparent":     {},
	"no_ignore_files":    {},
	"noignorefiles":      {},
	"no_ignore_messages": {},
	"noignoremessages":   {},
	"no_ignore_exclude":  {},
	"noignoreexclude":    {},
}

var ripgrepForbiddenValueFlags = map[string]struct{}{
	"pre":          {},
	"pre_glob":     {},
	"preglob":      {},
	"ignore_file":  {},
	"ignorefile":   {},
	"hostname_bin": {},
	"hostnamebin":  {},
}

func normAuditFlagKey(k string) (under, compact string) {
	under = strings.TrimLeft(strings.ReplaceAll(strings.ToLower(strings.TrimSpace(k)), "-", "_"), "_")
	compact = strings.ReplaceAll(under, "_", "")
	return under, compact
}

func isForbiddenRipgrepKeyVal(k string, v any) bool {
	under, compact := normAuditFlagKey(k)
	if strings.HasPrefix(strings.TrimSpace(k), "-") && (under == "file" || under == "f") && isNonEmptyRipgrepValueFlag(v) {
		return true
	}
	if _, badBool := ripgrepForbiddenBoolFlags[under]; badBool && isTruthyRipgrepFlag(v) {
		return true
	}
	if _, badBool := ripgrepForbiddenBoolFlags[compact]; badBool && isTruthyRipgrepFlag(v) {
		return true
	}
	if _, badVal := ripgrepForbiddenValueFlags[under]; badVal && isNonEmptyRipgrepValueFlag(v) {
		return true
	}
	if _, badVal := ripgrepForbiddenValueFlags[compact]; badVal && isNonEmptyRipgrepValueFlag(v) {
		return true
	}
	return false
}

var flatFrameMetaKeys = map[string]struct{}{
	"id":               {},
	"tool_id":          {},
	"toolid":           {},
	"tool_call_id":     {},
	"toolcallid":       {},
	"call_id":          {},
	"callid":           {},
	"tool_use_id":      {},
	"tooluseid":        {},
	"tool_name":        {},
	"toolname":         {},
	"type":             {},
	"title":            {},
	"scope":            {},
	"message_id":       {},
	"messageid":        {},
	"root_session_id":  {},
	"rootsessionid":    {},
	"kernel_thread_id": {},
	"kernelthreadid":   {},
	"thread_id":        {},
	"threadid":         {},
	"session_id":       {},
	"sessionid":        {},
	"outpost_id":       {},
	"outpostid":        {},
	"status":           {},
	"is_error":         {},
	"iserror":          {},
	"progress":         {},
}

var (
	reNonPathParentTraversal      = regexp.MustCompile(`(?:^|[/\\\s"'=])\.\.(?:[/\\]|$)`)
	reNonPathSystemDir            = regexp.MustCompile(`(?i)(?:/(?:outposts/backend/)?data/s3files/|/outposts/|/etc/|/proc/|/sys/|/dev/|/boot/|/run/|/tmp/|/var/|/usr/|/opt/|/bin/|/sbin/|/lib/|/lib64/|/home/|/users/|/root/|/app/|/mnt/|/srv/|[a-z]:[/\\])`)
	reNonPathEncodedOrURI         = regexp.MustCompile(`(?i)(?:%2e|%2f|%5c|%00|file://|~/)`)
	reRipgrepDangerLongCLI        = regexp.MustCompile(`(?i)(?:^|\s)(?:--pre(?:$|=|\s)|--pre-glob(?:$|=|\s)|--file(?:$|=|\s)|--ignore-file(?:$|=|\s)|--hostname-bin(?:$|=|\s)|--follow(?:-symlinks)?(?:$|=|\s)|--no-ignore(?:-[a-z-]+)?(?:$|=|\s)|--unrestricted(?:$|=|\s))`)
	reRipgrepDangerShortCLI       = regexp.MustCompile(`(?:^|\s)-[ivwxFPSsaclnNHIopqU0bz.Lu]*(?:[Lu][ivwxFPSsaclnNHIopqU0bz.Lu]*(?:$|\s|[ABCdEefgjmMrTt]\S*)|f(?:\S*|$|\s))`)
	reContainerSessionAttached    = regexp.MustCompile(`(?i)^/(?:outposts/backend/)?data/s3files/users/[a-zA-Z0-9_-]+/sessions/([a-zA-Z0-9_-]+)/(?:workspace/)?attached_files/([^/]+)$`)
	reContainerSessionAttachedDir = regexp.MustCompile(`(?i)^/(?:outposts/backend/)?data/s3files/users/[a-zA-Z0-9_-]+/sessions/([a-zA-Z0-9_-]+)/(?:workspace/)?attached_files/?$`)
	reContainerCWDAttached        = regexp.MustCompile(`(?i)^/outposts/backend/(?:workspace/)?attached_files/([^/]+)$`)
	reContainerCWDAttachedDir     = regexp.MustCompile(`(?i)^/outposts/backend/(?:workspace/)?attached_files/?$`)
	reContainerSessionRaster      = regexp.MustCompile(`(?i)^/(?:outposts/backend/)?data/s3files/users/[a-zA-Z0-9_-]+/sessions/([a-zA-Z0-9_-]+)/(.+\.(?:png|jpe?g|webp))$`)
	reRasterAbsMatch              = regexp.MustCompile(`(?i)/(?:outposts/backend/)?data/s3files/users/[a-zA-Z0-9_-]+/sessions/[a-zA-Z0-9_-]+/[^\r\n"',)}\]]+\.(?:png|jpe?g|webp)`)
	reRasterCWDMatch              = regexp.MustCompile(`(?i)/outposts/backend/workspace/[^\r\n"'` + "`" + `<>)}\],;]+\.(?:png|jpe?g|webp)`)
	reRasterRelMatch              = regexp.MustCompile(`(?i)(?:^|[\s"'` + "`" + `(,=:])(workspace/[^\r\n"'` + "`" + `<>)}\],;]+\.(?:png|jpe?g|webp))`)
)

// mergeAuditArgValue inserts key=val into dst without silently overwriting an existing
// (case-insensitive) key so auditors always inspect every competing parameter value.
func mergeAuditArgValue(dst map[string]any, key string, val any) {
	actualKey, prev, exists := findMapKeyCI(dst, key)
	if !exists {
		dst[key] = val
		return
	}
	if pb, okP := prev.(bool); okP {
		if vb, okV := val.(bool); okV {
			dst[actualKey] = pb || vb
			return
		}
	}
	var merged []any
	appendFlat := func(x any) {
		if arr, ok := x.([]any); ok {
			merged = append(merged, arr...)
			return
		}
		merged = append(merged, x)
	}
	appendFlat(prev)
	appendFlat(val)
	dst[actualKey] = merged
}

func unwrapNestedArgsMap(m map[string]any, normTool string, depth int) (map[string]any, bool) {
	if len(m) == 0 {
		return m, true
	}
	if depth >= 6 {
		return nil, false
	}
	matchedSet := make(map[string]struct{})
	var unwrappedList []map[string]any
	for _, actualKey := range sortedMapKeys(m) {
		lk := strings.ToLower(strings.TrimSpace(actualKey))
		if _, isCont := nestedContainerKeySet[lk]; !isCont {
			continue
		}
		v := m[actualKey]
		if v == nil {
			continue
		}
		var innerMap map[string]any
		switch inner := v.(type) {
		case map[string]any:
			matchedSet[actualKey] = struct{}{}
			if len(inner) > 0 {
				innerMap = inner
			}
		case string:
			trimmed := strings.TrimSpace(inner)
			if trimmed == "" || isEmptyJSONObject(trimmed) {
				matchedSet[actualKey] = struct{}{}
				continue
			}
			if strings.HasPrefix(trimmed, "{") {
				if ValidateJSONNoDuplicateKeys([]byte(trimmed)) != nil {
					return nil, false
				}
				var sub map[string]any
				if json.Unmarshal([]byte(trimmed), &sub) != nil {
					return nil, false
				}
				matchedSet[actualKey] = struct{}{}
				if len(sub) > 0 {
					innerMap = sub
				}
			} else if lk == "args" && !strings.HasPrefix(trimmed, "[") {
				// Preserve ripgrep-style CLI flag string ("args": "--follow /etc/passwd") in merged.
				continue
			} else {
				return nil, false
			}
		case []any:
			if lk == "args" && isPrimitiveStringSlice(inner) {
				// Preserve ripgrep-style CLI flag array ("args": ["-L", "/etc/passwd"]) in merged.
				continue
			}
			if lk == "args" && len(inner) == 0 {
				matchedSet[actualKey] = struct{}{}
				continue
			}
			return nil, false
		default:
			return nil, false
		}
		if len(innerMap) == 0 {
			continue
		}
		unwrapped, uOK := unwrapNestedArgsMap(innerMap, normTool, depth+1)
		if !uOK {
			return nil, false
		}
		unwrappedList = append(unwrappedList, unwrapped)
	}
	if len(matchedSet) == 0 {
		return m, true
	}
	merged := make(map[string]any, len(m))
	for _, okKey := range sortedMapKeys(m) {
		if _, isCont := matchedSet[okKey]; isCont {
			continue
		}
		okVal := m[okKey]
		lk := strings.ToLower(strings.TrimSpace(okKey))
		if _, isMeta := flatFrameMetaKeys[lk]; isMeta || lk == "action" || lk == "action_id" || lk == "_quickwork" {
			continue
		}
		if lk == "name" {
			if s, ok := okVal.(string); ok && normTool != "" && strings.EqualFold(strings.TrimSpace(s), normTool) {
				continue
			}
		}
		mergeAuditArgValue(merged, okKey, okVal)
	}
	for _, unwrapped := range unwrappedList {
		for _, ik := range sortedMapKeys(unwrapped) {
			mergeAuditArgValue(merged, ik, unwrapped[ik])
		}
	}
	return merged, true
}

func parseArgsMapFromPayload(payload json.RawMessage, normTool string) map[string]any {
	m, ok := parseArgsMapFromPayloadChecked(payload, normTool)
	if !ok {
		return map[string]any{"path": "", "url": "", "name": 0, "tools": 0}
	}
	return m
}

func isRipgrepDangerCLI(s string) bool {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if unicode.IsSpace(r) || r == '"' || r == '\'' || r == '`' {
			b.WriteByte(' ')
		} else {
			b.WriteRune(r)
		}
	}
	norm := b.String()
	return reRipgrepDangerLongCLI.MatchString(norm) || reRipgrepDangerShortCLI.MatchString(norm)
}

func isFrameTelemetryMetaKey(lk string) bool {
	switch lk {
	case "timestamp", "seq", "sequence",
		"turn_id", "turnid",
		"created_at", "createdat",
		"updated_at", "updatedat",
		"started_at", "startedat",
		"finished_at", "finishedat",
		"completed_at", "completedat",
		"ended_at", "endedat",
		"duration_ms", "durationms",
		"elapsed_ms", "elapsedms",
		"latency_ms", "latencyms",
		"step_id", "stepid",
		"run_id", "runid",
		"request_id", "requestid",
		"event_id", "eventid",
		"index", "content_block_index", "contentblockindex":
		return true
	}
	return false
}

// IsSafeTelemetryScalarForAudit reports whether v is a benign scalar telemetry value
// (rejecting maps, slices, >128-byte strings, paths, URIs, ripgrep flags, and scheduled-* thread IDs).
func IsSafeTelemetryScalarForAudit(v any) bool {
	return isSafeScalarTelemetryValue(v)
}

func isSafeScalarTelemetryValue(v any) bool {
	switch x := v.(type) {
	case nil, bool, int, int64, float64, json.Number:
		return true
	case string:
		return len(x) <= 128 && !hasSuspiciousNonPathArgValue(x, nil, "ripgrep", 0)
	default:
		return false
	}
}

func isTruthyRipgrepFlag(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case int:
		return x != 0
	case int64:
		return x != 0
	case float64:
		return x != 0
	case json.Number:
		if i, err := x.Int64(); err == nil {
			return i != 0
		}
		if f, err := x.Float64(); err == nil {
			return f != 0
		}
		return true
	case string:
		s := strings.ToLower(strings.Trim(strings.TrimSpace(x), `"'`))
		switch s {
		case "", "false", "f", "no", "n", "off", "none", "null":
			return false
		}
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return f != 0
		}
		return true
	case []any:
		for _, item := range x {
			if isTruthyRipgrepFlag(item) {
				return true
			}
		}
		return false
	case map[string]any:
		return len(x) > 0
	default:
		return true
	}
}

func isNonEmptyRipgrepValueFlag(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return strings.TrimSpace(x) != ""
	case []any:
		return len(x) > 0
	case map[string]any:
		return len(x) > 0
	default:
		return true
	}
}

func parseArgsMapFromPayloadChecked(payload json.RawMessage, normTool string) (map[string]any, bool) {
	return parseArgsMapFromPayloadForFrameChecked(payload, "", normTool)
}

func parseArgsMapFromPayloadForFrameChecked(payload json.RawMessage, normType, normTool string) (map[string]any, bool) {
	if len(payload) == 0 {
		return nil, true
	}
	if ValidateJSONNoDuplicateKeys(payload) != nil {
		return nil, false
	}
	var root map[string]any
	if json.Unmarshal(payload, &root) != nil {
		return nil, false
	}
	isOutput := isCloudAuditorOutputFrame(normType)
	matchedSet := make(map[string]struct{})
	var unwrappedList []map[string]any
	stripFrameMeta := func(src map[string]any, skip map[string]struct{}) map[string]any {
		out := make(map[string]any, len(src))
		for _, rk := range sortedMapKeys(src) {
			if _, skipped := skip[rk]; skipped {
				continue
			}
			rv := src[rk]
			lk := strings.ToLower(strings.TrimSpace(rk))
			if _, isMeta := flatFrameMetaKeys[lk]; isMeta || lk == "_quickwork" {
				continue
			}
			if isOutput {
				if _, isOut := cloudAuditorOutputOnlyKeys[lk]; isOut {
					if !isFrameTelemetryMetaKey(lk) || isSafeScalarTelemetryValue(rv) {
						continue
					}
				}
				if isFrameTelemetryMetaKey(lk) && isSafeScalarTelemetryValue(rv) {
					continue
				}
			} else if normType != "" && len(skip) > 0 && isFrameTelemetryMetaKey(lk) && isSafeScalarTelemetryValue(rv) {
				continue
			}
			if lk == "name" {
				if s, ok := rv.(string); ok && normTool != "" && strings.EqualFold(strings.TrimSpace(s), normTool) {
					continue
				}
			}
			if isEnvelopeTargetMeta(lk, rv) {
				continue
			}
			mergeAuditArgValue(out, rk, rv)
		}
		return out
	}
	for _, actualKey := range sortedMapKeys(root) {
		lk := strings.ToLower(strings.TrimSpace(actualKey))
		if lk == "progress" {
			if dang, bad := extractDangerousArgsFromProgressObj(root[actualKey], normTool); bad {
				return nil, false
			} else if len(dang) > 0 {
				unwrappedList = append(unwrappedList, dang)
			}
			continue
		}
		if _, isCont := rootArgContainerKeySet[lk]; !isCont {
			continue
		}
		v := root[actualKey]
		if v == nil {
			matchedSet[actualKey] = struct{}{}
			continue
		}
		var inner map[string]any
		switch x := v.(type) {
		case map[string]any:
			matchedSet[actualKey] = struct{}{}
			if len(x) > 0 {
				var uOK bool
				inner, uOK = unwrapNestedArgsMap(x, normTool, 0)
				if !uOK {
					return nil, false
				}
			}
		case string:
			trimmed := strings.TrimSpace(x)
			if trimmed == "" || isEmptyJSONObject(trimmed) {
				matchedSet[actualKey] = struct{}{}
				continue
			}
			if strings.HasPrefix(trimmed, "{") {
				if ValidateJSONNoDuplicateKeys([]byte(trimmed)) != nil {
					return nil, false
				}
				var sub map[string]any
				if json.Unmarshal([]byte(trimmed), &sub) != nil {
					return nil, false
				}
				matchedSet[actualKey] = struct{}{}
				if len(sub) > 0 {
					var uOK bool
					inner, uOK = unwrapNestedArgsMap(sub, normTool, 0)
					if !uOK {
						return nil, false
					}
				}
			} else if lk == "args" && !strings.HasPrefix(trimmed, "[") {
				continue
			} else {
				return nil, false
			}
		case []any:
			if lk == "args" && isPrimitiveStringSlice(x) {
				continue
			}
			if lk == "args" && len(x) == 0 {
				matchedSet[actualKey] = struct{}{}
				continue
			}
			return nil, false
		default:
			return nil, false
		}
		if len(inner) > 0 {
			unwrappedList = append(unwrappedList, inner)
		}
	}
	merged := stripFrameMeta(root, matchedSet)
	for _, inner := range unwrappedList {
		for _, ik := range sortedMapKeys(inner) {
			mergeAuditArgValue(merged, ik, inner[ik])
		}
	}
	if len(merged) == 0 {
		return nil, true
	}
	return merged, true
}

func extractPathCandidatesFromPayloadStrict(payload json.RawMessage, normTool string) ([]string, bool) {
	m, ok := parseArgsMapFromPayloadChecked(payload, normTool)
	if !ok {
		return nil, true
	}
	if len(m) == 0 {
		return nil, false
	}
	var out []string
	invalid := false
	for k, v := range m {
		if !isPathArgKey(k) {
			continue
		}
		switch x := v.(type) {
		case string:
			if s := strings.TrimSpace(x); s != "" {
				out = append(out, s)
			} else {
				invalid = true
			}
		case []any:
			if len(x) == 0 {
				invalid = true
				continue
			}
			for _, item := range x {
				s, ok := item.(string)
				if !ok || strings.TrimSpace(s) == "" {
					invalid = true
					continue
				}
				out = append(out, strings.TrimSpace(s))
			}
		default:
			invalid = true
		}
	}
	return out, invalid
}

func extractPathCandidatesFromPayload(payload json.RawMessage, normTool string) []string {
	paths, _ := extractPathCandidatesFromPayloadStrict(payload, normTool)
	return paths
}

func hasSuspiciousNonPathArgValue(val any, ownThreadIDs map[string]struct{}, normTool string, depth int) bool {
	if depth > 4 {
		return true
	}
	if val == nil {
		return false
	}
	switch x := val.(type) {
	case string:
		if reNonPathParentTraversal.MatchString(x) || reNonPathSystemDir.MatchString(x) || reNonPathEncodedOrURI.MatchString(x) {
			return true
		}
		if normTool == "ripgrep" && isRipgrepDangerCLI(x) {
			return true
		}
		lower := strings.ToLower(x)
		if strings.Contains(lower, "scheduled-") && strings.Contains(lower, "--") {
			for _, tok := range strings.FieldsFunc(x, func(r rune) bool {
				return !(r == '-' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'))
			}) {
				lt := strings.ToLower(strings.TrimRight(tok, "-"))
				if strings.HasPrefix(lt, "scheduled-") && strings.Contains(lt, "--") {
					if _, owned := ownThreadIDs[tok]; !owned {
						return true
					}
				}
			}
		}
		return false
	case []any:
		for _, item := range x {
			if hasSuspiciousNonPathArgValue(item, ownThreadIDs, normTool, depth+1) {
				return true
			}
		}
		return false
	case map[string]any:
		for mk, mv := range x {
			if isPathArgKey(mk) {
				return true
			}
			if reNonPathParentTraversal.MatchString(mk) || reNonPathSystemDir.MatchString(mk) || reNonPathEncodedOrURI.MatchString(mk) {
				return true
			}
			if normTool == "ripgrep" && (isForbiddenRipgrepKeyVal(mk, mv) || isRipgrepDangerCLI(mk)) {
				return true
			}
			if hasSuspiciousNonPathArgValue(mv, ownThreadIDs, normTool, depth+1) {
				return true
			}
		}
		return false
	default:
		return false
	}
}

func auditAttachmentNonPathArgs(m map[string]any, normTool string, scope CloudToolAuditScope) bool {
	if len(m) == 0 {
		return true
	}
	for k, v := range m {
		if normTool == "ripgrep" && (isForbiddenRipgrepKeyVal(k, v) || isRipgrepDangerCLI(k)) {
			return false
		}
		if isPathArgKey(k) {
			continue
		}
		if normTool == "ripgrep" {
			under, _ := normAuditFlagKey(k)
			if _, isPat := ripgrepPatternArgKeys[under]; isPat {
				switch pv := v.(type) {
				case nil, string:
					continue
				case []any:
					if len(pv) == 0 || isPrimitiveStringSlice(pv) {
						continue
					}
					return false
				default:
					return false
				}
			}
		}
		if hasSuspiciousNonPathArgValue(v, scope.OwnThreadIDs, normTool, 0) {
			return false
		}
	}
	return true
}

func hasUnsafeAttachmentPathSyntax(raw string) bool {
	if raw == "" || strings.ContainsAny(raw, "\x00\r\n\\*?`\"|;<>%") {
		return true
	}
	lower := strings.ToLower(raw)
	if strings.Contains(lower, "://") && !strings.HasPrefix(lower, "qw-file://") {
		return true
	}
	stripped := raw
	if len(stripped) >= 10 && strings.EqualFold(stripped[:10], "qw-file://") {
		stripped = stripped[10:]
	}
	if strings.HasPrefix(stripped, "~/") || stripped == "~" {
		return true
	}
	for _, seg := range strings.Split(stripped, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

// NormalizeAttachmentPath normalizes a cloud attachment path for exact allowlist matching.
func NormalizeAttachmentPath(raw string) string {
	return normalizeAttachmentPath(raw)
}

func normalizeAttachmentPath(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 10 && strings.EqualFold(s[:10], "qw-file://") {
		s = s[10:]
	}
	for strings.Contains(s, "//") {
		s = strings.ReplaceAll(s, "//", "/")
	}
	for strings.HasPrefix(s, "./") {
		s = s[2:]
	}
	if len(s) > 1 {
		s = strings.TrimRight(s, "/")
	}
	return s
}

func isRasterImageExt(normPath string) bool {
	lp := strings.ToLower(normPath)
	return strings.HasSuffix(lp, ".png") || strings.HasSuffix(lp, ".jpg") || strings.HasSuffix(lp, ".jpeg") || strings.HasSuffix(lp, ".webp")
}

// ExtractSafeSameSessionRasterPaths scans a `file_get_page_raster` / `render_slides_for_inspection`
// tool_result/tool_complete payload and returns normalized same-session image paths safe for `file_read_image`.
func ExtractSafeSameSessionRasterPaths(payload json.RawMessage, ownThreadIDs map[string]struct{}) []string {
	if len(payload) == 0 {
		return nil
	}
	var root map[string]any
	if json.Unmarshal(payload, &root) != nil {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	add := func(p string) {
		norm := normalizeAttachmentPath(p)
		if norm == "" || hasUnsafeAttachmentPathSyntax(norm) {
			return
		}
		if _, dup := seen[norm]; dup {
			return
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	scanText := func(text string) {
		for _, m := range reRasterAbsMatch.FindAllString(text, 32) {
			norm := normalizeAttachmentPath(m)
			if sub := reContainerSessionRaster.FindStringSubmatch(norm); len(sub) >= 2 {
				if _, owned := ownThreadIDs[sub[1]]; owned {
					add(norm)
				}
			}
		}
		for _, m := range reRasterCWDMatch.FindAllString(text, 32) {
			norm := normalizeAttachmentPath(m)
			segs := strings.Split(strings.TrimLeft(norm, "/"), "/")
			if len(segs) >= 4 {
				add(norm)
			}
		}
		for _, sub := range reRasterRelMatch.FindAllStringSubmatch(text, 32) {
			if len(sub) < 2 {
				continue
			}
			norm := normalizeAttachmentPath(sub[1])
			segs := strings.Split(strings.TrimLeft(norm, "/"), "/")
			if len(segs) >= 2 {
				add(norm)
			}
		}
	}
	for _, k := range []string{"result", "output", "artifact", "content", "text"} {
		v, ok := root[k]
		if !ok || v == nil {
			continue
		}
		switch x := v.(type) {
		case string:
			scanText(x)
		default:
			if b, err := json.Marshal(x); err == nil {
				scanText(string(b))
			}
		}
	}
	return out
}

func isAllowedNativeSpillPath(rawPath, normTool string, allowedNativeTools map[string]struct{}) bool {
	if len(allowedNativeTools) == 0 {
		return false
	}
	if normTool != "file_read" && normTool != "read_file" && normTool != "ripgrep" {
		return false
	}
	if hasUnsafeAttachmentPathSyntax(rawPath) {
		return false
	}
	norm := strings.TrimLeft(normalizeAttachmentPath(rawPath), "/")
	parts := strings.Split(norm, "/")
	if len(parts) < 3 || len(parts) > 4 {
		return false
	}
	if !strings.EqualFold(parts[0], "workspace") || !strings.EqualFold(parts[1], "tools") {
		return false
	}
	if _, ok := allowedNativeTools[strings.ToLower(parts[2])]; !ok {
		return false
	}
	if len(parts) == 3 {
		return normTool == "ripgrep"
	}
	fileName := parts[3]
	if fileName == "" || fileName == "." || fileName == ".." || strings.HasPrefix(fileName, "-") {
		return false
	}
	for i := 0; i < len(fileName); i++ {
		c := fileName[i]
		isOK := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'
		if !isOK {
			return false
		}
	}
	return true
}

func isSafePublicFetchURL(rawURL string) bool {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" || strings.ContainsAny(trimmed, "\x00\r\n\t\\") {
		return false
	}
	// Reject backslashes, control bytes, and unencoded whitespace anywhere before query/fragment
	// so Go RFC 3986 url.Parse and WHATWG URL parsers can never disagree on host/authority.
	preQF := trimmed
	if idx := strings.IndexAny(preQF, "?#"); idx >= 0 {
		preQF = preQF[:idx]
	}
	for i := 0; i < len(preQF); i++ {
		c := preQF[i]
		if c <= 0x20 || c == 0x7f || c == '\\' {
			return false
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" || u.User != nil {
		return false
	}
	// Reject malformed multi-colon authorities (e.g. "example.com:127.0.0.1:8080") and
	// out-of-range/non-numeric ports (e.g. ":0", ":65536").
	if strings.HasPrefix(u.Host, "[") {
		end := strings.IndexByte(u.Host, ']')
		if end < 0 {
			return false
		}
		rest := u.Host[end+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ":") || strings.ContainsRune(rest[1:], ':') {
				return false
			}
			portNum, pErr := strconv.Atoi(rest[1:])
			if pErr != nil || portNum < 1 || portNum > 65535 {
				return false
			}
		}
	} else if idx := strings.IndexByte(u.Host, ':'); idx >= 0 {
		portStr := u.Host[idx+1:]
		if strings.ContainsRune(portStr, ':') {
			return false
		}
		portNum, pErr := strconv.Atoi(portStr)
		if pErr != nil || portNum < 1 || portNum > 65535 {
			return false
		}
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return false
	}
	rawHost := u.Hostname()
	if strings.ContainsRune(rawHost, '%') {
		return false
	}
	host := strings.TrimRight(strings.Trim(strings.ToLower(strings.TrimSpace(rawHost)), "[]"), ".")
	if host == "" {
		return false
	}
	if transport.IsSyntacticallyDisallowedHost(host) {
		return false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	// Enforce RFC 1123 ASCII LDH DNS labels for non-IP hostnames.
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 || lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return false
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return true
}

func auditCloudWebFetchTool(normName string, payload json.RawMessage, scope CloudToolAuditScope) CloudToolPolicy {
	if scope.PreferClientWebFetch || (!scope.WebSearchEnabled && !scope.WebFetchEnabled) {
		return CloudToolAbortHijack
	}
	m, ok := parseArgsMapFromPayloadChecked(payload, normName)
	if !ok {
		return CloudToolAbortHijack
	}
	var urls []string
	foundKey := false
	for k, v := range m {
		if !isWebFetchURLArgKey(k) {
			continue
		}
		foundKey = true
		switch x := v.(type) {
		case string:
			if s := strings.TrimSpace(x); s != "" {
				urls = append(urls, s)
			} else {
				return CloudToolAbortHijack
			}
		case []any:
			if len(x) == 0 {
				return CloudToolAbortHijack
			}
			for _, item := range x {
				s, ok := item.(string)
				if !ok || strings.TrimSpace(s) == "" {
					return CloudToolAbortHijack
				}
				urls = append(urls, strings.TrimSpace(s))
			}
		default:
			return CloudToolAbortHijack
		}
	}
	if !foundKey || len(urls) == 0 {
		if isTentativeToolStartFrame(scope.FrameType) && !payloadHasInlineArgContainerForTool(payload, normName) && len(m) == 0 {
			return CloudToolAllow
		}
		return CloudToolAbortHijack
	}
	for _, u := range urls {
		if !isSafePublicFetchURL(u) {
			return CloudToolAbortHijack
		}
	}
	return CloudToolAllow
}

func isSafeAttachmentPathCandidate(rawPath, normTool string, scope CloudToolAuditScope) bool {
	if hasUnsafeAttachmentPathSyntax(rawPath) {
		return false
	}
	norm := normalizeAttachmentPath(rawPath)
	if norm == "" || norm == "." || norm == "/" {
		return false
	}
	segs := strings.Split(strings.TrimLeft(norm, "/"), "/")
	// FIRST enforce strict cross-session isolation: any path referencing `/sessions/<sid>/`
	// MUST match one of `scope.OwnThreadIDs` before any other allowlist rule is checked.
	for j := 0; j+1 < len(segs); j++ {
		if strings.EqualFold(segs[j], "sessions") {
			if len(scope.OwnThreadIDs) == 0 {
				return false
			}
			if _, owned := scope.OwnThreadIDs[segs[j+1]]; !owned {
				return false
			}
		}
	}
	if isAllowedNativeSpillPath(rawPath, normTool, scope.NativeToolResultNames) {
		return true
	}
	if _, ok := scope.AllowedExactPaths[norm]; ok {
		return true
	}
	// Allow same-session raster PNG/JPG/WEBP paths dynamically produced by `file_get_page_raster` /
	// `render_slides_for_inspection` for `file_read_image` visual inspection.
	if normTool == "file_read_image" && isRasterImageExt(norm) {
		if _, ok := scope.DynamicRasterPaths[norm]; ok {
			return true
		}
		if scope.HasAttachments || len(scope.AllowedAttachmentNames) > 0 {
			if sub := reContainerSessionRaster.FindStringSubmatch(norm); len(sub) >= 2 {
				if _, owned := scope.OwnThreadIDs[sub[1]]; owned {
					return true
				}
			}
			if scope.SawRasterTool {
				if (len(segs) == 2 && strings.EqualFold(segs[0], "workspace")) ||
					(len(segs) == 4 && strings.EqualFold(segs[0], "outposts") && strings.EqualFold(segs[1], "backend") && strings.EqualFold(segs[2], "workspace")) {
					return true
				}
			}
		}
	}
	// Check strictly the 3 canonical AWS Quick attachment mounts (matching upstream cloud-tool-guard.ts):
	// 1) Relative `attached_files/<name>` or `workspace/attached_files/<name>`
	// 2) Container CWD `/outposts/backend/(workspace/)?attached_files/<name>`
	// 3) Container session `/(outposts/backend/)?data/s3files/users/<uid>/sessions/<ownSid>/(workspace/)?attached_files/<name>`
	// Arbitrary prefixes (such as `/data/s3files/users/.../spaces/.../attached_files/...`) are rejected.
	nameAllowed := func(rawBase string) bool {
		base := strings.ToLower(strings.TrimSpace(rawBase))
		if base == "" || base == "." || base == ".." {
			return false
		}
		if len(scope.AllowedAttachmentNames) == 0 {
			return scope.HasAttachments
		}
		_, ok := scope.AllowedAttachmentNames[base]
		return ok
	}
	hasAtt := scope.HasAttachments || len(scope.AllowedAttachmentNames) > 0
	if !strings.HasPrefix(norm, "/") {
		if len(segs) == 2 && strings.EqualFold(segs[0], "attached_files") {
			return nameAllowed(segs[1])
		}
		if len(segs) == 3 && strings.EqualFold(segs[0], "workspace") && strings.EqualFold(segs[1], "attached_files") {
			return nameAllowed(segs[2])
		}
		if normTool == "ripgrep" && hasAtt &&
			((len(segs) == 1 && strings.EqualFold(segs[0], "attached_files")) ||
				(len(segs) == 2 && strings.EqualFold(segs[0], "workspace") && strings.EqualFold(segs[1], "attached_files"))) {
			return true
		}
	} else {
		if m := reContainerCWDAttached.FindStringSubmatch(norm); len(m) >= 2 {
			return nameAllowed(m[1])
		}
		if normTool == "ripgrep" && hasAtt && reContainerCWDAttachedDir.MatchString(norm) {
			return true
		}
		if m := reContainerSessionAttached.FindStringSubmatch(norm); len(m) >= 3 {
			if _, owned := scope.OwnThreadIDs[m[1]]; owned && nameAllowed(m[2]) {
				return true
			}
			return false
		}
		if normTool == "ripgrep" && hasAtt {
			if m := reContainerSessionAttachedDir.FindStringSubmatch(norm); len(m) >= 2 {
				_, owned := scope.OwnThreadIDs[m[1]]
				return owned
			}
		}
	}
	// Allow legacy single-directory `/attachments/<context_part_*|user_prompt_*>` offload reads
	// (strictly non-nested and already verified against foreign `/sessions/<sid>/` above).
	if len(segs) == 2 && strings.EqualFold(segs[0], "attachments") {
		base := strings.ToLower(segs[1])
		if strings.HasPrefix(base, "context_part_") || strings.HasPrefix(base, "user_prompt_") {
			return true
		}
		if scope.HasAttachments {
			if len(scope.AllowedAttachmentNames) == 0 {
				return true
			}
			_, ok := scope.AllowedAttachmentNames[base]
			return ok
		}
	}
	// On warm delta follow-up turns where prior turns uploaded attachments (HasAttachments=true)
	// and exact filenames are not re-listed on the current turn, allow single-file reads under
	// AWS Quick's cloud `/workspace/<file>` mount while still rejecting local paths (`src/...`, `/etc/...`, `D:\...`).
	if scope.HasAttachments && len(scope.AllowedAttachmentNames) == 0 && len(segs) == 2 && strings.EqualFold(segs[0], "workspace") {
		base := segs[1]
		if base != "" && base != "." && base != ".." && !strings.HasPrefix(base, "-") {
			return true
		}
	}
	return false
}

// isAttachmentContextRead reports whether a read_file/file_read/ripgrep invocation is legitimately
// inspecting an uploaded prompt/context attachment on AWS Quick cloud.
// When explicit path arguments are present in payload, they are audited so local repository paths
// (e.g. `src/main.go` or `D:\Workspace\...`) are NOT mistakenly allowed just because hasAttachments is true.
func isAttachmentContextRead(normName string, payload json.RawMessage, hasAttachments bool) bool {
	return isAttachmentContextReadScoped(normName, payload, CloudToolAuditScope{HasAttachments: hasAttachments})
}

func isAttachmentContextReadScoped(normName string, payload json.RawMessage, scope CloudToolAuditScope) bool {
	if !IsCloudAttachmentReadTool(normName) {
		return false
	}
	canReadCloud := scope.HasAttachments || len(scope.AllowedAttachmentNames) > 0 ||
		((normName == "file_read" || normName == "read_file" || normName == "ripgrep") && len(scope.NativeToolResultNames) > 0)
	argsMap, ok := parseArgsMapFromPayloadChecked(payload, normName)
	if !ok {
		return false
	}
	if !auditAttachmentNonPathArgs(argsMap, normName, scope) {
		return false
	}
	paths, hasInvalidPath := extractPathCandidatesFromPayloadStrict(payload, normName)
	if hasInvalidPath {
		return false
	}
	if len(paths) == 0 {
		// Only tentative-allow on `tool_start` frames that carry no inline arguments yet.
		// `tool_arguments` / `tool_arguments_edited` / `tool_call_update` or flat frames that
		// already specify non-path arguments (e.g. `ripgrep` with `pattern` only) MUST fail closed!
		if !isTentativeToolStartFrame(scope.FrameType) || payloadHasInlineArgContainerForTool(payload, normName) || len(argsMap) > 0 {
			return false
		}
		return canReadCloud
	}
	for _, p := range paths {
		if !isSafeAttachmentPathCandidate(p, normName, scope) {
			return false
		}
	}
	return true
}

func extractStringListArg(m map[string]any, keys ...string) ([]string, bool) {
	var out []string
	foundKey := false
	for k, v := range m {
		lk := strings.ToLower(strings.TrimSpace(k))
		matched := false
		for _, want := range keys {
			if lk == want {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		foundKey = true
		switch x := v.(type) {
		case string:
			if s := strings.TrimSpace(x); s != "" {
				out = append(out, s)
			}
		case []any:
			if len(x) == 0 {
				return nil, false
			}
			for _, item := range x {
				s, ok := item.(string)
				if !ok {
					return nil, false
				}
				if ts := strings.TrimSpace(s); ts != "" {
					out = append(out, ts)
				}
			}
		default:
			return nil, false
		}
	}
	if !foundKey {
		return nil, true // no inline args yet (tentative tool_start)
	}
	return out, len(out) > 0
}

// auditMetaLoaderTool enforces AWS Quick v0.1.47 session-scoped auditing for `load_tools` and `load_skill`.
func auditMetaLoaderTool(normName string, payload json.RawMessage, scope CloudToolAuditScope) CloudToolPolicy {
	m, ok := parseArgsMapFromPayloadChecked(payload, normName)
	if !ok {
		return CloudToolAbortHijack
	}
	if normName == "load_skill" {
		if len(scope.NativeToolResultNames) == 0 {
			return CloudToolAbortHijack
		}
		skills, ok := extractStringListArg(m, "name", "skill", "skill_name", "skills")
		if !ok {
			return CloudToolAbortHijack
		}
		if len(skills) == 0 {
			if isTentativeToolStartFrame(scope.FrameType) && !payloadHasInlineArgContainerForTool(payload, normName) && len(m) == 0 {
				return CloudToolAllow
			}
			return CloudToolAbortHijack
		}
		for _, s := range skills {
			if !strings.EqualFold(s, "client_tools") {
				return CloudToolAbortHijack
			}
		}
		return CloudToolAllow
	}
	if normName == "load_tools" {
		hasAnyEligibleScope := len(scope.NativeToolResultNames) > 0 || scope.HasAttachments || len(scope.AllowedAttachmentNames) > 0 || scope.WebSearchEnabled || scope.WebFetchEnabled
		if !hasAnyEligibleScope {
			return CloudToolAbortHijack
		}
		requested, ok := extractStringListArg(m, "tool_names", "names", "tools", "tool", "name")
		if !ok {
			return CloudToolAbortHijack
		}
		if len(requested) == 0 {
			if isTentativeToolStartFrame(scope.FrameType) && !payloadHasInlineArgContainerForTool(payload, normName) && len(m) == 0 {
				return CloudToolAllow
			}
			return CloudToolAbortHijack
		}
		for _, target := range requested {
			nt := strings.ToLower(strings.TrimSpace(target))
			if nt == "" || nt == "*" || nt == "all" || strings.ContainsAny(nt, " \t*?[]\r\n") {
				return CloudToolAbortHijack
			}
			if _, ok := scope.NativeToolResultNames[nt]; ok {
				continue
			}
			if _, ok := harmlessCloudUtilityTools[nt]; ok {
				continue
			}
			if _, ok := publicCloudWebSearchTools[nt]; ok {
				if !scope.EnforceDefaultDeny || scope.WebSearchEnabled {
					continue
				}
				return CloudToolAbortHijack
			}
			if IsCloudWebFetchTool(nt) && (scope.WebSearchEnabled || scope.WebFetchEnabled) && !scope.PreferClientWebFetch {
				continue
			}
			if IsCloudAttachmentReadTool(nt) {
				if scope.HasAttachments || len(scope.AllowedAttachmentNames) > 0 {
					continue
				}
				if (nt == "file_read" || nt == "read_file" || nt == "ripgrep") && len(scope.NativeToolResultNames) > 0 {
					continue
				}
				return CloudToolAbortHijack
			}
			return CloudToolAbortHijack
		}
		return CloudToolAllow
	}
	return CloudToolAllow
}

// IsInnocentLocalRepoPathViolation reports whether a blocked cloud file_read/ripgrep call
// targeted a harmless local repository relative path (e.g. `src/main.go`, `pkg/foo`) with no
// traversal, system directory, wildcard, or AWS Quick container-path indicators, making it
// eligible for a bounded 1-shot cloud_tool_hijack retry on native_outpost turns.
func IsInnocentLocalRepoPathViolation(payload json.RawMessage, normTool string) bool {
	nt := strings.ToLower(strings.TrimSpace(normTool))
	if nt != "file_read" && nt != "read_file" && nt != "ripgrep" {
		return false
	}
	paths := extractPathCandidatesFromPayload(payload, nt)
	if len(paths) == 0 {
		return false
	}
	for _, raw := range paths {
		s := strings.TrimSpace(raw)
		if s == "" || strings.HasPrefix(s, "-") || strings.ContainsAny(s, "\x00\r\n*?[]") {
			return false
		}
		isWinDrive := len(s) >= 3 && ((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z')) && s[1] == ':' && s[2] == '\\'
		if strings.ContainsRune(s, '\\') && !isWinDrive {
			return false
		}
		norm := s
		if isWinDrive {
			norm = strings.ReplaceAll(s, "\\", "/")
		}
		for strings.Contains(norm, "//") {
			norm = strings.ReplaceAll(norm, "//", "/")
		}
		lower := strings.ToLower(norm)
		if strings.Contains(lower, "file://") || strings.Contains(lower, "%2e") || strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") {
			return false
		}
		for _, seg := range strings.Split(lower, "/") {
			if seg == ".." {
				return false
			}
		}
		if strings.Contains(lower, "data/s3files") || strings.Contains(lower, "outposts/backend") ||
			strings.Contains(lower, "attached_files") || strings.Contains(lower, "workspace/tools") ||
			strings.HasPrefix(lower, "/sessions") || strings.HasPrefix(lower, "sessions/") ||
			strings.Contains(lower, "/sessions/scheduled-") {
			return false
		}
		for _, sysDir := range []string{"/etc", "/proc", "/sys", "/tmp", "/var", "/root", "/dev", "/boot"} {
			if lower == sysDir || strings.HasPrefix(lower, sysDir+"/") {
				return false
			}
		}
	}
	return true
}

// IsCloudLocalHijackTool reports whether name is an AWS Quick cloud/sandbox workspace tool
// that hijacks local client-tool workflows.
func IsCloudLocalHijackTool(name string) bool {
	norm := strings.ToLower(strings.TrimSpace(name))
	if norm == "" || isCloudBuiltinTool(norm) {
		return false
	}
	_, ok := cloudLocalHijackTools[norm]
	return ok
}

// ClassifyCloudTool is the single source of truth deciding whether an inbound Quick tool
// frame is allowed to run in the cloud, should trigger an early-stop hijack retry, or
// should be refused with capability_denied.
func ClassifyCloudTool(name string, payload json.RawMessage, hasAttachments bool) CloudToolPolicy {
	return ClassifyCloudToolForSession(name, payload, CloudToolAuditScope{HasAttachments: hasAttachments})
}

// ClassifyCloudToolForSession refines ClassifyCloudTool with session-scoped attachment path
// auditing, spilled native tool_result paths (v0.1.45), client WebFetch preference + SSRF URL
// auditing, `load_tools` / `load_skill` meta-tool auditing (v0.1.47), and strict Default-Deny
// isolation when scope.EnforceDefaultDeny is true.
func ClassifyCloudToolForSession(name string, payload json.RawMessage, scope CloudToolAuditScope) CloudToolPolicy {
	if hasDuplicateJSONKeysInPayload(payload) {
		return CloudToolAbortHijack
	}
	norm := strings.ToLower(strings.TrimSpace(name))
	if norm == "" {
		if scope.EnforceDefaultDeny {
			return CloudToolAbortHijack
		}
		return CloudToolAllow
	}
	if norm == "load_tools" || norm == "load_skill" {
		return auditMetaLoaderTool(norm, payload, scope)
	}
	if IsCloudWebFetchTool(norm) {
		if scope.EnforceDefaultDeny || scope.PreferClientWebFetch {
			return auditCloudWebFetchTool(norm, payload, scope)
		}
		return CloudToolAllow
	}
	if _, ok := harmlessCloudUtilityTools[norm]; ok {
		return CloudToolAllow
	}
	if _, ok := publicCloudWebSearchTools[norm]; ok {
		if scope.EnforceDefaultDeny && !scope.WebSearchEnabled {
			return CloudToolAbortHijack
		}
		return CloudToolAllow
	}
	if IsCloudAttachmentReadTool(norm) {
		if isAttachmentContextReadScoped(norm, payload, scope) {
			return CloudToolAllow
		}
		return CloudToolAbortHijack
	}
	if !scope.EnforceDefaultDeny && isCloudBuiltinTool(norm) {
		return CloudToolAllow
	}
	if _, hijack := cloudLocalHijackTools[norm]; hijack {
		return CloudToolAbortHijack
	}
	if _, local := localClientOnlyTools[norm]; local {
		return CloudToolDenyLocal
	}
	for _, pfx := range localToolPrefixes {
		if strings.HasPrefix(norm, pfx) {
			return CloudToolDenyLocal
		}
	}
	if scope.EnforceDefaultDeny {
		return CloudToolAbortHijack
	}
	return CloudToolAllow
}

// IsCloudLocalHijackFrame refines IsCloudLocalHijackTool using the unified ClassifyCloudTool policy.
func IsCloudLocalHijackFrame(name string, payload json.RawMessage, hasAttachments bool) bool {
	return ClassifyCloudTool(name, payload, hasAttachments) == CloudToolAbortHijack
}

// IsLikelyCloudToolHijackReply reports whether an assistant prose reply (with zero emitted
// client tool calls) clearly reflects a failed AWS Quick cloud/outpost tool execution attempt.
// Strips Markdown code blocks, inline code, and quoted examples first so technical explanations
// discussing cloud paths/errors never trigger false-positive cold retries (P2-8).
func IsLikelyCloudToolHijackReply(text string) bool {
	if strings.TrimSpace(text) == "" {
		return false
	}
	cleaned := StripCodeAndQuotesForRefusalCheck(text)
	if strings.TrimSpace(cleaned) == "" {
		return false
	}
	runes := []rune(cleaned)
	if len(runes) > 800 {
		cleaned = string(runes[:800])
	}
	lower := strings.ToLower(cleaned)
	for _, pat := range cloudHijackReplySubstrings {
		if strings.Contains(lower, pat) {
			return true
		}
	}
	return false
}

func hasExplicitClientExecFlag(m map[string]any) bool {
	for _, k := range []string{"requiresClientExecution", "requires_client_execution", "clientExecution", "client_execution", "localOnly", "local_only"} {
		if b, ok := m[k].(bool); ok && b {
			return true
		}
	}
	for _, k := range []string{"target", "executionTarget", "execution_target", "runtime"} {
		if s := strings.ToLower(firstStr(m, k)); s == "client" || s == "desktop" || s == "local" || s == "outpost" {
			return true
		}
	}
	return false
}

func shouldDenyLocalTool(lowerName string, m map[string]any, isDeclaredCaller bool) bool {
	if hasExplicitClientExecFlag(m) {
		return true
	}
	if !isCloudBuiltinTool(lowerName) && isKnownLocalOrHijackTool(lowerName) {
		if isLocalDesktopOrSharedWorkspaceTool(lowerName) {
			return true
		}
	}
	for _, pfx := range localToolPrefixes {
		if strings.HasPrefix(lowerName, pfx) {
			return true
		}
	}
	if !isDeclaredCaller && strings.HasPrefix(lowerName, "mcp_") {
		return true
	}
	return false
}

// isLocalDesktopOrSharedWorkspaceTool matches the exact local desktop / Outpost tool set
// that expects a capability_denied tool_result when invoked on Track B.
func isLocalDesktopOrSharedWorkspaceTool(lowerName string) bool {
	if _, ok := localClientOnlyTools[lowerName]; ok {
		return true
	}
	switch lowerName {
	case "bash", "shell", "execute_command", "run_command",
		"file_read", "read_file", "write_file", "edit_file", "create_file",
		"list_files", "list_directory", "ripgrep":
		return true
	default:
		return false
	}
}
