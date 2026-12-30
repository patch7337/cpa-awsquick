package tools

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
)

type cloudToolAuditState struct {
	toolName       string
	rawArgs        strings.Builder
	approved       bool
	blocked        bool
	anonSeq        bool
	anonOrder      uint64
	completed      bool
	lastWasReplace bool
}

// ExtractInboundToolFrameMeta extracts (toolID, toolName) consistently across
// AIDP/Gateway wire variants (tool_use_id, toolUseId, tool_id, toolId, id, call_id, callId).
func ExtractInboundToolFrameMeta(payload, raw json.RawMessage) (toolID, toolName string) {
	return ExtractInboundToolFrameMetaForFrame("", payload, raw)
}

// ExtractInboundToolFrameMetaForFrame extracts (toolID, toolName) strictly respecting frameType:
// parameter frames (`tool_arguments`, `tool_call_update`, `tool_progress`, `tool_complete`,
// `tool_result`, etc.) only read `tool_name`/`toolName`, never flat parameter keys `"name"`/`"tool"`
// or display `"title"`.
func ExtractInboundToolFrameMetaForFrame(frameType string, payload, raw json.RawMessage) (toolID, toolName string) {
	ft := strings.ToLower(strings.TrimSpace(frameType))
	allowNameFallback := ft == "" || ft == "tool_start" || ft == "tool_call"
	decodeObj := func(data json.RawMessage) map[string]any {
		if len(data) == 0 {
			return nil
		}
		var m map[string]any
		if json.Unmarshal(data, &m) != nil || len(m) == 0 {
			return nil
		}
		return m
	}
	pm := decodeObj(payload)
	rm := decodeObj(raw)
	pick := func(keys ...string) string {
		for _, m := range []map[string]any{pm, rm} {
			if len(m) == 0 {
				continue
			}
			for _, k := range keys {
				if s, ok := m[k].(string); ok && strings.TrimSpace(s) != "" {
					return strings.TrimSpace(s)
				}
			}
		}
		return ""
	}
	// Two-pass extraction ensures canonical tool_id/tool_name in outer raw always beat
	// fallback payload["id"]/payload["name"]/payload["title"] (fixes v0.9.5 P1-1).
	toolID = pick("tool_use_id", "toolUseId", "tool_id", "toolId", "call_id", "callId", "tool_call_id", "toolCallId")
	if toolID == "" {
		toolID = pick("id")
	}
	toolName = pick("tool_name", "toolName")
	if toolName == "" && allowNameFallback {
		toolName = pick("name", "tool", "title")
	}
	return toolID, toolName
}

// CloudToolAuditor tracks streaming cloud-tool lifecycles per tool_id across
// tool_start, tool_arguments, tool_arguments_edited, tool_progress, tool_call_update,
// tool_complete, and tool_result, buffering partial JSON argument deltas before running
// strict session-scoped path/URL/meta-loader audits (fixes P0-3 & P1-9).
type CloudToolAuditor struct {
	mu          sync.Mutex
	baseScope   CloudToolAuditScope
	entries     map[string]*cloudToolAuditState
	lastKey     string
	anonCounter uint64
	rasterPaths map[string]struct{}
	sawRaster   bool
}

// NewCloudToolAuditor constructs a stateful per-turn auditor initialized with baseScope.
func NewCloudToolAuditor(baseScope CloudToolAuditScope) *CloudToolAuditor {
	return &CloudToolAuditor{
		baseScope:   baseScope,
		entries:     make(map[string]*cloudToolAuditState),
		rasterPaths: make(map[string]struct{}),
	}
}

// UpdateScope updates mutable scope fields (e.g. newly discovered thread IDs or attachments).
func (a *CloudToolAuditor) UpdateScope(fn func(s *CloudToolAuditScope)) {
	if a == nil || fn == nil {
		return
	}
	a.mu.Lock()
	fn(&a.baseScope)
	a.mu.Unlock()
}

// RecordToolName records an announced tool_id -> toolName mapping (e.g. from tool_start).
func (a *CloudToolAuditor) RecordToolName(toolID, toolName string) {
	if a == nil {
		return
	}
	id := strings.TrimSpace(toolID)
	name := strings.TrimSpace(toolName)
	if name == "" {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	key := id
	if key == "" {
		a.anonCounter++
		key = fmt.Sprintf("__anon_%d__", a.anonCounter)
	}
	st, ok := a.entries[key]
	if !ok {
		if len(a.entries) >= maxTrackedCloudToolIDs {
			return
		}
		st = &cloudToolAuditState{anonSeq: id == ""}
		if st.anonSeq {
			st.anonOrder = a.anonCounter
		}
		a.entries[key] = st
	}
	if st.toolName == "" {
		st.toolName = name
	} else if !strings.EqualFold(st.toolName, name) {
		st.blocked = true
		st.rawArgs = strings.Builder{}
		return
	}
	a.lastKey = key
}

// ToolName returns the last observed tool name for toolID.
func (a *CloudToolAuditor) ToolName(toolID string) string {
	if a == nil {
		return ""
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if st, ok := a.entries[strings.TrimSpace(toolID)]; ok && st != nil {
		return st.toolName
	}
	return ""
}

func (a *CloudToolAuditor) findEarliestActiveAnonKeyLocked(name string) string {
	var bestKey string
	var bestOrder uint64
	for k, st := range a.entries {
		if st == nil || !st.anonSeq || st.completed || st.blocked {
			continue
		}
		if name != "" && st.toolName != "" && !strings.EqualFold(st.toolName, name) {
			continue
		}
		if bestKey == "" || st.anonOrder < bestOrder {
			bestKey = k
			bestOrder = st.anonOrder
		}
	}
	return bestKey
}

// MarkCompleted marks an announced tool call (named or active anonymous) as completed
// when a terminal frame such as `tool_error` bypasses `AuditEvent`.
func (a *CloudToolAuditor) MarkCompleted(toolID, toolName string) {
	if a == nil {
		return
	}
	id := strings.TrimSpace(toolID)
	name := strings.TrimSpace(toolName)
	a.mu.Lock()
	defer a.mu.Unlock()
	if id != "" {
		if st, ok := a.entries[id]; ok && st != nil {
			st.completed = true
		}
		return
	}
	if a.lastKey != "" {
		if st, ok := a.entries[a.lastKey]; ok && st != nil && st.anonSeq && !st.completed && !st.blocked &&
			(name == "" || st.toolName == "" || strings.EqualFold(st.toolName, name)) {
			st.completed = true
			return
		}
	}
	if k := a.findEarliestActiveAnonKeyLocked(name); k != "" {
		if st := a.entries[k]; st != nil {
			st.completed = true
		}
	}
}

// ResolveToolName returns explicitName when non-empty, else the recorded name for toolID,
// else the last (or earliest) active anonymous entry's name (never inheriting from a named tool entry).
func (a *CloudToolAuditor) ResolveToolName(toolID, explicitName string) string {
	if n := strings.TrimSpace(explicitName); n != "" {
		return n
	}
	if a == nil {
		return ""
	}
	id := strings.TrimSpace(toolID)
	a.mu.Lock()
	defer a.mu.Unlock()
	if id != "" {
		if st, ok := a.entries[id]; ok && st != nil {
			return st.toolName
		}
		return ""
	}
	if a.lastKey != "" {
		if st, ok := a.entries[a.lastKey]; ok && st != nil && st.anonSeq && !st.completed && !st.blocked {
			return st.toolName
		}
	}
	if k := a.findEarliestActiveAnonKeyLocked(""); k != "" {
		if st := a.entries[k]; st != nil {
			return st.toolName
		}
	}
	return ""
}

// HasActiveAnonymous reports whether at least one uncompleted, unblocked anonymous
// cloud-tool entry is currently active in this auditor.
func (a *CloudToolAuditor) HasActiveAnonymous() bool {
	if a == nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.lastKey != "" {
		if st, ok := a.entries[a.lastKey]; ok && st != nil && st.anonSeq && !st.completed && !st.blocked {
			return true
		}
	}
	return a.findEarliestActiveAnonKeyLocked("") != ""
}

// RecordRasterOutput extracts and whitelists same-session raster image paths returned by
// file_get_page_raster / file_get_pages_raster / render_slides_for_inspection.
func (a *CloudToolAuditor) RecordRasterOutput(toolName string, payload json.RawMessage) {
	if a == nil {
		return
	}
	norm := strings.ToLower(strings.TrimSpace(toolName))
	if norm != "file_get_page_raster" && norm != "file_get_pages_raster" && norm != "render_slides_for_inspection" {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.sawRaster = true
	a.baseScope.SawRasterTool = true
	paths := ExtractSafeSameSessionRasterPaths(payload, a.baseScope.OwnThreadIDs)
	for _, p := range paths {
		a.rasterPaths[p] = struct{}{}
	}
	if len(a.rasterPaths) > 0 {
		merged := make(map[string]struct{}, len(a.baseScope.DynamicRasterPaths)+len(a.rasterPaths))
		for k := range a.baseScope.DynamicRasterPaths {
			merged[k] = struct{}{}
		}
		for k := range a.rasterPaths {
			merged[k] = struct{}{}
		}
		a.baseScope.DynamicRasterPaths = merged
	}
}

const (
	maxCloudAuditorArgBytes = 256 * 1024
	maxTrackedCloudToolIDs  = 256
)

var cloudAuditorMetaKeys = map[string]struct{}{
	"tool_id": {}, "toolid": {}, "tool_call_id": {}, "toolcallid": {},
	"call_id": {}, "callid": {}, "id": {}, "tool_use_id": {}, "tooluseid": {},
	"tool_name": {}, "toolname": {}, "title": {}, "type": {},
	"status": {}, "scope": {}, "thread_id": {}, "threadid": {},
	"session_id": {}, "sessionid": {}, "kernel_thread_id": {}, "kernelthreadid": {},
	"root_session_id": {}, "rootsessionid": {}, "outpost_id": {}, "outpostid": {},
	"message_id": {}, "messageid": {}, "progress": {}, "is_error": {}, "iserror": {},
}

// cloudAuditorOutputOnlyKeys lists result/status/output envelope fields emitted by AWS Quick
// on terminal (`tool_complete`, `tool_result`, `tool_error`) and `tool_progress` frames so they
// are never misclassified as replacement argument objects (fixes v0.9.2 P0-1).
var cloudAuditorOutputOnlyKeys = map[string]struct{}{
	"result": {}, "results": {}, "output": {}, "outputs": {},
	"content": {}, "contents": {}, "text": {}, "message": {},
	"error": {}, "error_message": {}, "errormessage": {},
	"stdout": {}, "stderr": {}, "exit_code": {}, "exitcode": {},
	"artifacts": {}, "data": {}, "response": {}, "body": {},
	"summary": {}, "markdown": {}, "html": {},
	"metadata": {}, "meta": {}, "mime_type": {}, "mimetype": {},
	"size": {}, "bytes": {}, "total_bytes": {}, "totalbytes": {},
	"duration_ms": {}, "durationms": {}, "elapsed_ms": {}, "elapsedms": {},
	"timestamp": {}, "created_at": {}, "updated_at": {},
	"success": {}, "ok": {}, "completed": {}, "done": {},
	"pages": {}, "images": {}, "items": {},
	"citations": {}, "sources": {}, "snippets": {}, "chunks": {},
	"raw_result": {}, "raw_output": {}, "rawoutput": {}, "tool_output": {}, "tool_result": {}, "tool_response": {},
	"display": {}, "ui": {}, "icon": {}, "label": {},
	"description": {}, "subtitle": {}, "progress_text": {}, "progresstext": {},
	"stage": {}, "phase": {}, "percent": {}, "percentage": {},
	"truncated": {}, "is_truncated": {}, "istruncated": {},
	"total": {}, "count": {}, "page_count": {}, "pagecount": {},
}

var cloudAuditorArgContainerKeys = []string{"arguments", "input", "parameters", "params", "args", "rawInput", "raw_input"}

func isCloudAuditorOutputFrame(ft string) bool {
	return ft == "tool_complete" || ft == "tool_result" || ft == "tool_error" || ft == "tool_progress" || ft == "tool_call_update"
}

func isCloudAuditorContainerOrDeltaKey(lk string) bool {
	switch lk {
	case "arguments", "input", "parameters", "params", "args", "rawinput", "raw_input",
		"delta", "partial_json", "arguments_delta", "argumentsdelta", "input_delta", "inputdelta":
		return true
	}
	return false
}

func hasDuplicateJSONKeysInPayload(payload json.RawMessage) bool {
	trimmed := strings.TrimSpace(string(payload))
	if trimmed == "" || (!strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[")) {
		return false
	}
	if ValidateJSONNoDuplicateKeys([]byte(trimmed)) != nil {
		return true
	}
	var root any
	if unmarshalJSONUseNumber([]byte(trimmed), &root) != nil || root == nil {
		return false
	}
	var checkNested func(v any, depth int, insideContainer bool) bool
	checkNested = func(v any, depth int, insideContainer bool) bool {
		if depth > 8 || v == nil {
			return false
		}
		switch x := v.(type) {
		case string:
			if !insideContainer {
				return false
			}
			ts := strings.TrimSpace(x)
			if strings.HasPrefix(ts, "{") || strings.HasPrefix(ts, "[") {
				if json.Valid([]byte(ts)) {
					if ValidateJSONNoDuplicateKeys([]byte(ts)) != nil {
						return true
					}
					var nested any
					if unmarshalJSONUseNumber([]byte(ts), &nested) == nil && nested != nil {
						return checkNested(nested, depth+1, false)
					}
				}
			}
		case map[string]any:
			for k, sub := range x {
				lk := strings.ToLower(strings.TrimSpace(k))
				if isCloudAuditorContainerOrDeltaKey(lk) {
					if checkNested(sub, depth+1, true) {
						return true
					}
				} else if depth == 0 && lk == "progress" {
					if checkNested(sub, depth+1, false) {
						return true
					}
				} else if _, isObj := sub.(map[string]any); isObj {
					if checkNested(sub, depth+1, false) {
						return true
					}
				} else if _, isArr := sub.([]any); isArr {
					if checkNested(sub, depth+1, false) {
						return true
					}
				}
			}
		case []any:
			for _, elem := range x {
				if checkNested(elem, depth+1, false) {
					return true
				}
			}
		}
		return false
	}
	return checkNested(root, 0, false)
}

// AuditEvent evaluates one inbound cloud-tool frame (`tool_start`, `tool_arguments`,
// `tool_arguments_edited`, `tool_progress`, `tool_call_update`, `tool_complete`, `tool_result`).
func (a *CloudToolAuditor) AuditEvent(frameType, toolID, toolName string, payload json.RawMessage) CloudToolPolicy {
	if a == nil {
		return ClassifyCloudToolForSession(toolName, payload, CloudToolAuditScope{FrameType: frameType})
	}
	ft := strings.ToLower(strings.TrimSpace(frameType))
	id := strings.TrimSpace(toolID)
	name := strings.TrimSpace(toolName)

	a.mu.Lock()
	defer a.mu.Unlock()

	key := id
	var newAnonOrder uint64
	if key == "" {
		if ft != "tool_start" {
			if a.lastKey != "" {
				if prev := a.entries[a.lastKey]; prev != nil && prev.anonSeq && !prev.completed && !prev.blocked &&
					(name == "" || prev.toolName == "" || strings.EqualFold(prev.toolName, name)) {
					key = a.lastKey
				}
			}
			if key == "" {
				key = a.findEarliestActiveAnonKeyLocked(name)
			}
		}
		if key == "" {
			a.anonCounter++
			newAnonOrder = a.anonCounter
			key = fmt.Sprintf("__anon_%d__", a.anonCounter)
		}
	}
	st, ok := a.entries[key]
	if !ok {
		if len(a.entries) >= maxTrackedCloudToolIDs {
			return CloudToolAbortHijack
		}
		st = &cloudToolAuditState{anonSeq: id == "", anonOrder: newAnonOrder}
		a.entries[key] = st
	}
	if st.blocked {
		return CloudToolAbortHijack
	}
	// Lock toolName once bound for a tool_id: reject mid-stream toolName mutation (fixes v0.9.4 P0-2).
	if name != "" {
		if st.toolName == "" {
			st.toolName = name
		} else if !strings.EqualFold(st.toolName, name) {
			st.blocked = true
			st.rawArgs = strings.Builder{}
			return CloudToolAbortHijack
		}
	} else {
		name = st.toolName
	}
	a.lastKey = key
	if ft == "tool_complete" || ft == "tool_result" || ft == "tool_error" {
		st.completed = true
	}

	if hasDuplicateJSONKeysInPayload(payload) {
		st.blocked = true
		st.rawArgs = strings.Builder{}
		return CloudToolAbortHijack
	}

	isOutputFrame := isCloudAuditorOutputFrame(ft)
	normTool := strings.ToLower(strings.TrimSpace(name))
	// Accumulate streaming partial JSON fragments (delta / partial_json / arguments_delta / argumentsDelta / input_delta / inputDelta / progress.*).
	deltaStr, hasDelta, fullArgBytes, isReplace, extraArgs, invalidExtra := extractStreamingArgFragmentForFrame(payload, isOutputFrame, normTool)
	if invalidExtra {
		st.blocked = true
		st.rawArgs = strings.Builder{}
		return CloudToolAbortHijack
	}
	if ft == "tool_arguments_edited" {
		// An edited-arguments frame invalidates any prior approval; if no replacement container
		// was extracted (or delta is an empty "{}" placeholder), drop stale buffered args and
		// audit raw payload directly (fail closed).
		st.approved = false
		st.lastWasReplace = false
		st.rawArgs.Reset()
		if (!hasDelta || strings.TrimSpace(deltaStr) == "" || isEmptyJSONObject(deltaStr)) && !isReplace {
			scope := a.baseScope
			scope.FrameType = ft
			verdict := ClassifyCloudToolForSession(name, payload, scope)
			if verdict == CloudToolAbortHijack {
				st.blocked = true
			} else if verdict == CloudToolAllow {
				st.approved = true
			}
			return verdict
		}
	}
	if isReplace {
		st.approved = false
		st.lastWasReplace = true
		st.rawArgs.Reset()
		if len(fullArgBytes) > 0 {
			if len(fullArgBytes) > maxCloudAuditorArgBytes {
				st.blocked = true
				st.rawArgs = strings.Builder{}
				return CloudToolAbortHijack
			}
			st.rawArgs.Write(fullArgBytes)
		} else if hasDelta {
			if len(deltaStr) > maxCloudAuditorArgBytes {
				st.blocked = true
				st.rawArgs = strings.Builder{}
				return CloudToolAbortHijack
			}
			st.rawArgs.WriteString(deltaStr)
		}
	} else if hasDelta && deltaStr != "" {
		// Treat empty JSON object string deltas (e.g. "input_delta": "{}") as no-op placeholders
		// when replacing/empty/already-approved, while keeping literal '{}' mid-stream fragments.
		if (isEmptyJSONObject(deltaStr) || strings.TrimSpace(deltaStr) == "") && (st.approved || st.lastWasReplace || st.rawArgs.Len() == 0 || isEmptyJSONObject(st.rawArgs.String()) || isCompleteJSONObjectStr(st.rawArgs.String())) {
			deltaStr = ""
		} else {
			// Reset any prior complete replace object or empty `{}` placeholder before appending streaming delta fragments.
			st.approved = false
			if st.lastWasReplace || isEmptyJSONObject(st.rawArgs.String()) {
				st.rawArgs.Reset()
				st.lastWasReplace = false
			}
			if st.rawArgs.Len()+len(deltaStr) > maxCloudAuditorArgBytes {
				st.blocked = true
				st.rawArgs = strings.Builder{}
				return CloudToolAbortHijack
			}
			st.rawArgs.WriteString(deltaStr)
		}
	}

	isTerminal := ft == "tool_complete" || ft == "tool_result" || ft == "permission_request" || ft == "approval_requested"
	normName := strings.ToLower(strings.TrimSpace(name))
	_, isPublicWebSearch := publicCloudWebSearchTools[normName]
	isWebFetch := IsCloudWebFetchTool(normName)
	_, isUtility := harmlessCloudUtilityTools[normName]

	effectivePayload := payload
	if len(extraArgs) > 0 {
		// Fail closed immediately on sibling outer args or secondary arg containers (e.g.
		// {"delta":"","path":"/etc/passwd"} or {"arguments":{...},"input":{"path":"/etc/passwd"}}).
		if extraBytes, err := MarshalJSONNoEscapeHTML(map[string]any{
			"name":      name,
			"arguments": extraArgs,
		}); err == nil {
			extraScope := a.baseScope
			extraScope.FrameType = ft
			if ClassifyCloudToolForSession(name, extraBytes, extraScope) == CloudToolAbortHijack {
				st.blocked = true
				st.rawArgs = strings.Builder{}
				return CloudToolAbortHijack
			}
		}
	}

	if st.rawArgs.Len() > 0 {
		accum := strings.TrimSpace(st.rawArgs.String())
		if !json.Valid([]byte(accum)) {
			if !isTerminal && hasDelta && !isReplace {
				if !st.approved {
					probeScope := a.baseScope
					probeScope.FrameType = "tool_start"
					if ClassifyCloudToolForSession(name, json.RawMessage(`{}`), probeScope) == CloudToolAbortHijack {
						st.blocked = true
						st.rawArgs = strings.Builder{}
						return CloudToolAbortHijack
					}
				}
				lc := strings.ToLower(accum)
				// Never abort public web_search/web_fetch on `..` / `...` / `%2f` in queries or compare URLs!
				if isWebFetch || isPublicWebSearch || isUtility {
					if isWebFetch && (strings.Contains(lc, "file://") || strings.Contains(lc, "169.254.") || strings.Contains(lc, "metadata.google.internal")) {
						st.blocked = true
						st.rawArgs = strings.Builder{}
						return CloudToolAbortHijack
					}
					return CloudToolAllow
				}
				if strings.Contains(lc, "..") ||
					strings.Contains(lc, "/etc/") ||
					strings.Contains(lc, "/proc/") ||
					strings.Contains(lc, "file://") ||
					strings.Contains(lc, "%2e") ||
					strings.Contains(lc, "%2f") ||
					strings.Contains(lc, "%5c") {
					st.blocked = true
					st.rawArgs = strings.Builder{}
					return CloudToolAbortHijack
				}
				return CloudToolAllow
			}
			if !isTerminal && !hasDelta && !isReplace && len(extraArgs) == 0 && (ft == "tool_progress" || ft == "tool_call_update") {
				return CloudToolAllow
			}
			// Terminal frame with still-invalid accumulated JSON fails closed unless already approved.
		} else {
			if hasDuplicateJSONKeysInPayload(json.RawMessage(accum)) {
				st.blocked = true
				st.rawArgs = strings.Builder{}
				return CloudToolAbortHijack
			}
			mergedArgs := json.RawMessage(accum)
			if len(extraArgs) > 0 && strings.HasPrefix(accum, "{") {
				var accumObj map[string]any
				if unmarshalJSONUseNumber([]byte(accum), &accumObj) == nil && accumObj != nil {
					for ek, ev := range extraArgs {
						mergeAuditArgValue(accumObj, ek, ev)
					}
					if mb, err := MarshalJSONNoEscapeHTML(accumObj); err == nil {
						mergedArgs = mb
					}
				}
			}
			if wrapped, err := json.Marshal(map[string]any{
				"name":      name,
				"arguments": mergedArgs,
			}); err == nil {
				effectivePayload = wrapped
			}
		}
	} else if !isTerminal && hasDelta && !isReplace && deltaStr == "" && len(extraArgs) == 0 {
		// Allow empty delta chunks when already approved or awaiting remaining JSON chunks;
		// when rawArgs is empty, probe eligibility with tool_start semantics so disallowed tools
		// abort immediately without false-positiving eligible streaming tools (fixes v0.9.5 P1-2).
		if st.approved {
			return CloudToolAllow
		}
		if st.rawArgs.Len() > 0 && !json.Valid([]byte(strings.TrimSpace(st.rawArgs.String()))) {
			return CloudToolAllow
		}
		scope := a.baseScope
		scope.FrameType = "tool_start"
		if ClassifyCloudToolForSession(name, json.RawMessage(`{}`), scope) == CloudToolAbortHijack {
			st.blocked = true
			st.rawArgs = strings.Builder{}
			return CloudToolAbortHijack
		}
		return CloudToolAllow
	} else if !isTerminal && !hasDelta && !isReplace && len(extraArgs) == 0 && (ft == "tool_progress" || ft == "tool_call_update") {
		// Intermediate progress/status frames carry no replacement args:
		// 1) mid-chunked streaming args (not yet valid JSON) -> allow while awaiting remaining chunks;
		// 2) trailing status after approved/completed call -> allow;
		// 3) status after empty tool_start before tool_arguments -> probe with tool_start semantics.
		if st.approved {
			return CloudToolAllow
		}
		if st.rawArgs.Len() > 0 && !json.Valid([]byte(strings.TrimSpace(st.rawArgs.String()))) {
			return CloudToolAllow
		}
		if st.rawArgs.Len() == 0 {
			scope := a.baseScope
			scope.FrameType = "tool_start"
			if ClassifyCloudToolForSession(name, json.RawMessage(`{}`), scope) == CloudToolAbortHijack {
				st.blocked = true
				st.rawArgs = strings.Builder{}
				return CloudToolAbortHijack
			}
			return CloudToolAllow
		}
	} else if isTerminal && st.approved && !hasDelta && !isReplace && len(extraArgs) == 0 {
		st.rawArgs = strings.Builder{}
		return CloudToolAllow
	}

	// If an output-only terminal frame arrives without new args after valid args were already approved, allow it.
	if isTerminal && st.approved && !hasDelta && !isReplace && len(extraArgs) == 0 && (ft == "tool_complete" || ft == "tool_result") && st.rawArgs.Len() > 0 && json.Valid([]byte(strings.TrimSpace(st.rawArgs.String()))) {
		st.rawArgs = strings.Builder{}
		return CloudToolAllow
	}

	scope := a.baseScope
	scope.FrameType = ft
	verdict := ClassifyCloudToolForSession(name, effectivePayload, scope)
	if verdict == CloudToolAbortHijack {
		st.blocked = true
		st.rawArgs = strings.Builder{}
	} else if verdict == CloudToolAllow {
		if st.rawArgs.Len() > 0 && json.Valid([]byte(strings.TrimSpace(st.rawArgs.String()))) && !isEmptyJSONObject(st.rawArgs.String()) {
			st.approved = true
		} else if isTerminal {
			st.approved = true
		}
		if isTerminal {
			st.rawArgs = strings.Builder{}
		}
	}
	return verdict
}

func isEmptyJSONObject(s string) bool {
	t := strings.TrimSpace(s)
	if len(t) < 2 || t[0] != '{' || t[len(t)-1] != '}' {
		return false
	}
	return strings.TrimSpace(t[1:len(t)-1]) == ""
}

var cloudAuditorProgressDangerousKeys = map[string]struct{}{
	"path": {}, "paths": {}, "file_path": {}, "filepath": {},
	"file": {}, "files": {}, "filename": {}, "file_name": {},
	"image_path": {}, "pdf_path": {}, "document_path": {},
	"dir": {}, "directory": {}, "folder": {}, "root": {}, "cwd": {}, "base_dir": {},
	"search_path": {}, "search_paths": {},
	"url": {}, "urls": {}, "uri": {}, "uris": {},
	"href": {}, "link": {}, "endpoint": {}, "webpage_url": {}, "page_url": {},
	"command": {}, "cmd": {}, "code": {}, "script": {},
	"tools": {}, "tool_names": {}, "names": {},
	"skill": {}, "skills": {}, "skill_name": {},
	"target": {}, "tool": {}, "name": {},
	"follow": {}, "follow_symlinks": {}, "followsymlinks": {},
	"no_ignore": {}, "noignore": {},
	"unrestricted":  {},
	"no_ignore_vcs": {}, "noignorevcs": {},
	"no_ignore_dot": {}, "noignoredot": {},
	"no_ignore_global": {}, "noignoreglobal": {},
	"no_ignore_parent": {}, "noignoreparent": {},
	"no_ignore_files": {}, "noignorefiles": {},
	"no_ignore_messages": {}, "noignoremessages": {},
	"no_ignore_exclude": {}, "noignoreexclude": {},
	"pre": {}, "pre_glob": {}, "preglob": {},
	"ignore_file": {}, "ignorefile": {},
	"hostname_bin": {}, "hostnamebin": {},
	"options": {}, "flags": {}, "config": {}, "settings": {},
	"rg_flags": {}, "rgflags": {}, "ripgrep_flags": {}, "ripgrepflags": {},
	"cli_args": {}, "cliargs": {}, "extra_args": {}, "extraargs": {},
}

func isCloudAuditorProgressDangerousKey(pk string) bool {
	under, compact := normAuditFlagKey(pk)
	if _, ok := cloudAuditorProgressDangerousKeys[under]; ok {
		return true
	}
	_, ok := cloudAuditorProgressDangerousKeys[compact]
	return ok
}

func isCloudAuditorDeltaKey(lk string) bool {
	switch lk {
	case "delta", "partial_json", "arguments_delta", "argumentsdelta", "input_delta", "inputdelta":
		return true
	}
	return false
}

func extractStreamingArgFragmentForFrame(payload json.RawMessage, isOutputFrame bool, normTool string) (delta string, hasDelta bool, fullBytes []byte, isReplace bool, extraArgs map[string]any, invalidExtra bool) {
	if len(payload) == 0 {
		return "", false, nil, false, nil, false
	}
	var m map[string]any
	if unmarshalJSONUseNumber(payload, &m) != nil || len(m) == 0 {
		return "", false, nil, false, nil, false
	}
	isNameMeta := func(lk string, v any) bool {
		if lk != "name" {
			return false
		}
		s, ok := v.(string)
		return ok && normTool != "" && strings.EqualFold(strings.TrimSpace(s), normTool)
	}
	topKeys := sortedMapKeys(m)
	collectExtra := func(skipTopKey, skipProgOuterKey, skipProgInnerKey string) (map[string]any, bool) {
		var extras map[string]any
		bad := false
		addExtra := func(k string, v any) {
			if extras == nil {
				extras = make(map[string]any)
			}
			mergeAuditArgValue(extras, k, v)
		}
		absorbSubContainer := func(lk string, rawVal any) {
			switch xv := rawVal.(type) {
			case map[string]any:
				if len(xv) == 0 {
					return
				}
				unwrapped, uOK := unwrapNestedArgsMap(xv, normTool, 0)
				if !uOK {
					bad = true
					return
				}
				for _, sk := range sortedMapKeys(unwrapped) {
					addExtra(sk, unwrapped[sk])
				}
			case string:
				ts := strings.TrimSpace(xv)
				if ts == "" || isEmptyJSONObject(ts) {
					return
				}
				if strings.HasPrefix(ts, "{") {
					if ValidateJSONNoDuplicateKeys([]byte(ts)) != nil {
						bad = true
						return
					}
					var sub map[string]any
					if unmarshalJSONUseNumber([]byte(ts), &sub) != nil {
						bad = true
						return
					}
					unwrapped, uOK := unwrapNestedArgsMap(sub, normTool, 0)
					if !uOK {
						bad = true
						return
					}
					for _, sk := range sortedMapKeys(unwrapped) {
						addExtra(sk, unwrapped[sk])
					}
					return
				}
				if lk == "args" && !strings.HasPrefix(ts, "[") {
					addExtra(lk, xv)
					return
				}
				bad = true
			case []any:
				if lk == "args" && isPrimitiveStringSlice(xv) {
					addExtra(lk, xv)
					return
				}
				if lk == "args" && len(xv) == 0 {
					return
				}
				bad = true
			case nil:
			default:
				bad = true
			}
		}
		for _, k := range topKeys {
			if k == skipTopKey {
				continue
			}
			v := m[k]
			lk := strings.ToLower(strings.TrimSpace(k))
			if lk == "progress" {
				if v == nil {
					continue
				}
				prog, ok := v.(map[string]any)
				if !ok {
					bad = true
					continue
				}
				for _, pk := range sortedMapKeys(prog) {
					if k == skipProgOuterKey && pk == skipProgInnerKey {
						continue
					}
					lpk := strings.ToLower(strings.TrimSpace(pk))
					if isCloudAuditorContainerOrDeltaKey(lpk) {
						absorbSubContainer(lpk, prog[pk])
					} else if isCloudAuditorProgressDangerousKey(lpk) || !isSafeScalarTelemetryValue(prog[pk]) {
						if isNameMeta(lpk, prog[pk]) || isEnvelopeTargetMeta(lpk, prog[pk]) {
							continue
						}
						addExtra(pk, prog[pk])
					}
				}
				continue
			}
			if _, isMeta := cloudAuditorMetaKeys[lk]; isMeta || lk == "_quickwork" || isNameMeta(lk, v) {
				continue
			}
			if isOutputFrame {
				if _, isOut := cloudAuditorOutputOnlyKeys[lk]; isOut {
					if !isFrameTelemetryMetaKey(lk) || isSafeScalarTelemetryValue(v) {
						continue
					}
				}
			}
			if isCloudAuditorContainerOrDeltaKey(lk) {
				absorbSubContainer(lk, v)
				continue
			}
			addExtra(k, v)
		}
		return extras, bad
	}
	sawEmptyDelta := false
	emptyTopKey := ""
	emptyProgOuterKey := ""
	emptyProgInnerKey := ""
	// 1. Top-level delta keys (case-insensitive across all keys).
	for _, actualKey := range topKeys {
		lk := strings.ToLower(strings.TrimSpace(actualKey))
		if !isCloudAuditorDeltaKey(lk) {
			continue
		}
		raw := m[actualKey]
		if raw == nil {
			continue
		}
		switch x := raw.(type) {
		case string:
			if x == "" {
				if !sawEmptyDelta {
					sawEmptyDelta = true
					emptyTopKey = actualKey
				}
				continue
			}
			extras, bad := collectExtra(actualKey, "", "")
			return x, true, nil, false, extras, bad
		case map[string]any:
			if len(x) == 0 {
				if !sawEmptyDelta {
					sawEmptyDelta = true
					emptyTopKey = actualKey
				}
				continue
			}
			unwrapped, uOK := unwrapNestedArgsMap(x, normTool, 0)
			if !uOK {
				return "", false, nil, false, nil, true
			}
			if len(unwrapped) == 0 {
				if !sawEmptyDelta {
					sawEmptyDelta = true
					emptyTopKey = actualKey
				}
				continue
			}
			if b, err := MarshalJSONNoEscapeHTML(unwrapped); err == nil {
				extras, bad := collectExtra(actualKey, "", "")
				return string(b), true, b, true, extras, bad
			}
		default:
			return "", false, nil, false, nil, true
		}
	}
	// 2. progress.* inner delta keys (case-insensitive across all progress maps).
	for _, progKey := range topKeys {
		if strings.ToLower(strings.TrimSpace(progKey)) != "progress" {
			continue
		}
		rawProg := m[progKey]
		if rawProg == nil {
			continue
		}
		prog, ok := rawProg.(map[string]any)
		if !ok {
			return "", false, nil, false, nil, true
		}
		for _, pk := range sortedMapKeys(prog) {
			lpk := strings.ToLower(strings.TrimSpace(pk))
			if !isCloudAuditorDeltaKey(lpk) {
				continue
			}
			raw := prog[pk]
			if raw == nil {
				continue
			}
			switch x := raw.(type) {
			case string:
				if x == "" {
					if !sawEmptyDelta {
						sawEmptyDelta = true
						emptyProgOuterKey = progKey
						emptyProgInnerKey = pk
					}
					continue
				}
				extras, bad := collectExtra("", progKey, pk)
				return x, true, nil, false, extras, bad
			case map[string]any:
				if len(x) == 0 {
					if !sawEmptyDelta {
						sawEmptyDelta = true
						emptyProgOuterKey = progKey
						emptyProgInnerKey = pk
					}
					continue
				}
				unwrapped, uOK := unwrapNestedArgsMap(x, normTool, 0)
				if !uOK {
					return "", false, nil, false, nil, true
				}
				if len(unwrapped) == 0 {
					if !sawEmptyDelta {
						sawEmptyDelta = true
						emptyProgOuterKey = progKey
						emptyProgInnerKey = pk
					}
					continue
				}
				if b, err := MarshalJSONNoEscapeHTML(unwrapped); err == nil {
					extras, bad := collectExtra("", progKey, pk)
					return string(b), true, b, true, extras, bad
				}
			default:
				return "", false, nil, false, nil, true
			}
		}
	}
	// 3. Top-level argument containers (fail closed on non-object/non-args-CLI containers).
	for _, actualKey := range topKeys {
		lk := strings.ToLower(strings.TrimSpace(actualKey))
		if _, isCont := nestedContainerKeySet[lk]; !isCont {
			continue
		}
		raw := m[actualKey]
		if raw == nil {
			continue
		}
		switch x := raw.(type) {
		case string:
			trimmed := strings.TrimSpace(x)
			if trimmed == "" || isEmptyJSONObject(trimmed) {
				continue
			}
			if !strings.HasPrefix(trimmed, "{") && lk == "args" && !strings.HasPrefix(trimmed, "[") {
				continue
			}
			extras, bad := collectExtra(actualKey, "", "")
			return x, true, nil, true, extras, bad
		case map[string]any:
			if len(x) == 0 {
				continue
			}
			unwrapped, uOK := unwrapNestedArgsMap(x, normTool, 0)
			if !uOK {
				return "", false, nil, false, nil, true
			}
			if len(unwrapped) == 0 {
				continue
			}
			if b, err := MarshalJSONNoEscapeHTML(unwrapped); err == nil {
				extras, bad := collectExtra(actualKey, "", "")
				return string(b), true, b, true, extras, bad
			}
		case []any:
			if lk == "args" && (len(x) == 0 || isPrimitiveStringSlice(x)) {
				continue
			}
			return "", false, nil, false, nil, true
		default:
			return "", false, nil, false, nil, true
		}
	}
	// 4. progress.* inner argument containers (e.g. progress.arguments).
	for _, progKey := range topKeys {
		if strings.ToLower(strings.TrimSpace(progKey)) != "progress" {
			continue
		}
		prog, ok := m[progKey].(map[string]any)
		if !ok || len(prog) == 0 {
			continue
		}
		for _, pk := range sortedMapKeys(prog) {
			lpk := strings.ToLower(strings.TrimSpace(pk))
			if _, isCont := nestedContainerKeySet[lpk]; !isCont {
				continue
			}
			raw := prog[pk]
			if raw == nil {
				continue
			}
			switch x := raw.(type) {
			case string:
				trimmed := strings.TrimSpace(x)
				if trimmed == "" || isEmptyJSONObject(trimmed) {
					continue
				}
				if !strings.HasPrefix(trimmed, "{") && lpk == "args" && !strings.HasPrefix(trimmed, "[") {
					continue
				}
				extras, bad := collectExtra("", progKey, pk)
				return x, true, nil, true, extras, bad
			case map[string]any:
				if len(x) == 0 {
					continue
				}
				unwrapped, uOK := unwrapNestedArgsMap(x, normTool, 0)
				if !uOK {
					return "", false, nil, false, nil, true
				}
				if len(unwrapped) == 0 {
					continue
				}
				if b, err := MarshalJSONNoEscapeHTML(unwrapped); err == nil {
					extras, bad := collectExtra("", progKey, pk)
					return string(b), true, b, true, extras, bad
				}
			case []any:
				if lpk == "args" && (len(x) == 0 || isPrimitiveStringSlice(x)) {
					continue
				}
				return "", false, nil, false, nil, true
			default:
				return "", false, nil, false, nil, true
			}
		}
	}
	if sawEmptyDelta {
		extras, bad := collectExtra(emptyTopKey, emptyProgOuterKey, emptyProgInnerKey)
		return "", true, nil, false, extras, bad
	}
	// Flat parameter frame fallback: include any non-metadata/non-output top-level keys
	// AND any dangerous keys inside progress.
	extras, bad := collectExtra("", "", "")
	if bad {
		return "", false, nil, false, extras, true
	}
	if len(extras) > 0 {
		if b, err := MarshalJSONNoEscapeHTML(extras); err == nil {
			return string(b), true, b, true, nil, false
		}
	}
	return "", false, nil, false, nil, false
}
