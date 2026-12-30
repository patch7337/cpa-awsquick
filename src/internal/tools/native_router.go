package tools

import (
	"encoding/json"
	"strings"
)

type RouteAction int

const (
	ActionIgnore RouteAction = iota
	ActionEmitCaller
	ActionIgnoreCloud
	ActionDenyLocal
)

type RouteDecision struct {
	Action      RouteAction
	Call        ParsedToolCall
	DenyPayload map[string]any // vx() envelope when Action == ActionDenyLocal
}

const (
	maxPendingNativeTools  = 256
	maxPendingRawArgsBytes = 1 << 20
)

type nativePendingCall struct {
	id           string
	name         string
	rawArgs      strings.Builder
	finalArgs    string
	hasArgs      bool
	emitted      bool
	denied       bool
	cloudIgnored bool
	malformed    bool
}

// NativeRouter tracks AIDP Track B native tool frames (tool_call / tool_start /
// tool_arguments / tool_arguments_edited) for a single turn and decides whether
// each tool routes to the Claude caller, is ignored as a cloud tool, or must be
// refused immediately with Quick's vx() capability_denied tool_result.
type NativeRouter struct {
	decls          []ToolDecl
	callerTools    map[string]string // lower(name) -> canonical declared name
	hasAttachments bool
	ownThreadIDs   map[string]struct{}
	pending        map[string]*nativePendingCall
	order          []string
}

func NewNativeRouter(decls []ToolDecl) *NativeRouter {
	ct := make(map[string]string, len(decls))
	for _, d := range decls {
		name := strings.TrimSpace(d.Name)
		if name != "" {
			ct[strings.ToLower(name)] = name
		}
	}
	return &NativeRouter{
		decls:       append([]ToolDecl(nil), decls...),
		callerTools: ct,
		pending:     make(map[string]*nativePendingCall),
	}
}

// SetHasAttachments informs the router whether the turn/thread has uploaded attachments so
// cloud-side attachment reads (file_read / read_file) are consistently allowed rather than
// contradicted by capability_denied.
func (r *NativeRouter) SetHasAttachments(has bool) {
	if r != nil {
		r.hasAttachments = has
	}
}

// AddOwnThreadID registers a session thread ID owned by this turn so container-scoped
// attachment reads (/data/s3files/.../sessions/<ownThreadID>/attached_files/...) are
// consistently recognized as legitimate cloud attachment reads.
func (r *NativeRouter) AddOwnThreadID(tid string) {
	if r == nil {
		return
	}
	clean := strings.TrimSpace(tid)
	if clean == "" {
		return
	}
	if r.ownThreadIDs == nil {
		r.ownThreadIDs = make(map[string]struct{})
	}
	r.ownThreadIDs[clean] = struct{}{}
}

func (r *NativeRouter) resolveCallerTool(raw string) (string, bool) {
	if r == nil || len(r.decls) == 0 {
		return "", false
	}
	if canon, ok := ResolveToolName(r.decls, raw); ok {
		return canon, true
	}
	canon, ok := r.callerTools[strings.ToLower(strings.TrimSpace(raw))]
	return canon, ok
}

// HandleFrame processes one inbound Track B native tool event.
func (r *NativeRouter) HandleFrame(frameType string, payload json.RawMessage) RouteDecision {
	if len(payload) == 0 {
		return RouteDecision{Action: ActionIgnore}
	}
	dupErr := ValidateJSONObjectNoDuplicateKeys(payload)
	var m map[string]any
	if unmarshalJSONUseNumber(payload, &m) != nil || m == nil {
		return RouteDecision{Action: ActionIgnore}
	}

	normType := strings.ToLower(strings.TrimSpace(frameType))
	callID := firstStr(m, "tool_call_id", "toolCallId", "call_id", "callId", "tool_id", "toolId", "tool_use_id", "toolUseId")
	if callID == "" {
		callID = firstStr(m, "id")
	}
	canonicalName := firstStr(m, "tool_name", "toolName")
	name := canonicalName
	if name == "" && (normType == "" || normType == "tool_start" || normType == "tool_call" || normType == "embedded_tool_call") {
		name = firstStr(m, "name", "title")
	}
	if callID == "" && name == "" {
		return RouteDecision{Action: ActionIgnore}
	}
	if callID == "" {
		callID = NewToolCallID()
	}

	entry, exists := r.pending[callID]
	if !exists {
		if len(r.pending) >= maxPendingNativeTools {
			return RouteDecision{Action: ActionIgnore}
		}
		entry = &nativePendingCall{id: callID}
		r.pending[callID] = entry
		r.order = append(r.order, callID)
	}
	if dupErr != nil {
		entry.malformed = true
	}
	if entry.name == "" && name != "" {
		entry.name = name
	} else if entry.name != "" && canonicalName != "" && !strings.EqualFold(strings.TrimSpace(entry.name), strings.TrimSpace(canonicalName)) {
		entry.malformed = true
	}

	noopDelta := false
	switch normType {
	case "tool_arguments_edited":
		entry.rawArgs.Reset()
		entry.finalArgs = ""
		entry.cloudIgnored = false
		entry.hasArgs = true
		if delta := extractDeltaString(m); delta != "" {
			if isNoopPlaceholderDelta(delta) {
				noopDelta = true
				if argsStr, ok := extractArgsString(m); ok {
					entry.finalArgs = argsStr
					if len(argsStr) > maxPendingRawArgsBytes {
						entry.malformed = true
					}
				}
			} else if len(delta) > maxPendingRawArgsBytes {
				entry.malformed = true
			} else {
				entry.rawArgs.WriteString(delta)
			}
		} else if argsStr, ok := extractArgsString(m); ok {
			entry.finalArgs = argsStr
			if len(argsStr) > maxPendingRawArgsBytes {
				entry.malformed = true
			}
		}
	case "tool_arguments", "tool_progress", "tool_call_update":
		if delta := extractDeltaString(m); delta != "" {
			if isNoopPlaceholderDelta(delta) && (isSubstantiveArgsStr(entry.finalArgs) || entry.rawArgs.Len() == 0 || isEmptyJSONObject(entry.rawArgs.String()) || isCompleteJSONObjectStr(entry.rawArgs.String())) {
				noopDelta = true
				entry.hasArgs = true
				if argsStr, ok := extractArgsString(m); ok {
					if isSubstantiveArgsStr(argsStr) {
						entry.rawArgs.Reset()
						entry.finalArgs = argsStr
					} else if entry.rawArgs.Len() == 0 && !isSubstantiveArgsStr(entry.finalArgs) {
						entry.finalArgs = argsStr
					}
					if len(argsStr) > maxPendingRawArgsBytes {
						entry.malformed = true
					}
				}
			} else {
				entry.finalArgs = ""
				if isEmptyJSONObject(entry.rawArgs.String()) {
					entry.rawArgs.Reset()
				}
				if entry.rawArgs.Len()+len(delta) > maxPendingRawArgsBytes {
					entry.malformed = true
				} else {
					entry.rawArgs.WriteString(delta)
				}
				entry.hasArgs = true
			}
		} else if argsStr, ok := extractArgsString(m); ok {
			if isSubstantiveArgsStr(argsStr) {
				entry.rawArgs.Reset()
				entry.finalArgs = argsStr
			} else if entry.rawArgs.Len() == 0 && !isSubstantiveArgsStr(entry.finalArgs) {
				entry.finalArgs = argsStr
			}
			entry.hasArgs = true
			if len(argsStr) > maxPendingRawArgsBytes {
				entry.malformed = true
			}
		}
	case "tool_start":
		if delta := extractDeltaString(m); delta != "" {
			if isNoopPlaceholderDelta(delta) && (isSubstantiveArgsStr(entry.finalArgs) || entry.rawArgs.Len() == 0 || isEmptyJSONObject(entry.rawArgs.String()) || isCompleteJSONObjectStr(entry.rawArgs.String())) {
				noopDelta = true
				entry.hasArgs = true
				if argsStr, ok := extractArgsString(m); ok && isSubstantiveArgsStr(argsStr) {
					entry.rawArgs.Reset()
					entry.finalArgs = argsStr
					if len(argsStr) > maxPendingRawArgsBytes {
						entry.malformed = true
					}
				}
			} else {
				entry.finalArgs = ""
				if isEmptyJSONObject(entry.rawArgs.String()) {
					entry.rawArgs.Reset()
				}
				if entry.rawArgs.Len()+len(delta) > maxPendingRawArgsBytes {
					entry.malformed = true
				} else {
					entry.rawArgs.WriteString(delta)
				}
				entry.hasArgs = true
			}
		} else if argsStr, ok := extractArgsString(m); ok && isSubstantiveArgsStr(argsStr) {
			entry.rawArgs.Reset()
			entry.finalArgs = argsStr
			entry.hasArgs = true
			if len(argsStr) > maxPendingRawArgsBytes {
				entry.malformed = true
			}
		}
	default:
		if argsStr, ok := extractArgsString(m); ok {
			if isSubstantiveArgsStr(argsStr) {
				entry.rawArgs.Reset()
				entry.finalArgs = argsStr
			} else if entry.rawArgs.Len() == 0 && !isSubstantiveArgsStr(entry.finalArgs) {
				entry.finalArgs = argsStr
			}
			entry.hasArgs = true
			if len(argsStr) > maxPendingRawArgsBytes {
				entry.malformed = true
			}
		}
	}

	effectiveName := strings.TrimSpace(entry.name)
	if effectiveName == "" {
		return RouteDecision{Action: ActionIgnore}
	}
	lowerName := strings.ToLower(effectiveName)
	canonicalCaller, isCaller := r.resolveCallerTool(effectiveName)

	curHasSubstantive := HasConcreteArgsInPayload(payload, lowerName)
	isPureCaller := isCaller && !shouldDenyLocalTool(lowerName, m, isCaller) && !isCloudBuiltinTool(lowerName)
	if dupErr != nil && !isPureCaller {
		entry.rawArgs.Reset()
		entry.finalArgs = `{"path":"","url":"","name":0,"tools":0}`
		entry.hasArgs = true
	}
	if curHasSubstantive && ((extractDeltaString(m) == "" || noopDelta) || (!isPureCaller && hasMultipleOrConflictingArgSources(m, normType, lowerName))) && payloadNeedsMergedArgPersistence(m, normType, lowerName, isPureCaller) {
		parsedMap, okArgs := parseArgsMapFromPayloadForFrameChecked(payload, normType, lowerName)
		if !okArgs {
			entry.malformed = true
			if isPureCaller {
				cStr, okC := extractArgsString(m)
				entry.rawArgs.Reset()
				if okC && strings.TrimSpace(cStr) != "" && !json.Valid([]byte(strings.TrimSpace(cStr))) {
					entry.finalArgs = cStr
				} else {
					entry.finalArgs = "{__malformed_payload__"
				}
				entry.hasArgs = true
			} else {
				parsedMap = parseArgsMapFromPayload(payload, lowerName)
			}
		}
		if (!isPureCaller || okArgs) && len(parsedMap) > 0 {
			if mergedBytes, err := MarshalJSONNoEscapeHTML(parsedMap); err == nil {
				if len(mergedBytes) > maxPendingRawArgsBytes {
					entry.malformed = true
				} else {
					entry.finalArgs = string(mergedBytes)
					entry.rawArgs.Reset()
				}
				entry.hasArgs = true
			}
		}
	}

	auditPayload := payload
	latestArgs := ""
	hasSubstantiveLatest := false
	if isSubstantiveArgsStr(entry.finalArgs) {
		latestArgs = entry.finalArgs
		hasSubstantiveLatest = true
	} else if isSubstantiveArgsStr(entry.rawArgs.String()) {
		latestArgs = entry.rawArgs.String()
		hasSubstantiveLatest = true
	}
	if !curHasSubstantive && hasSubstantiveLatest {
		var argVal any = latestArgs
		trimmedLatest := strings.TrimSpace(latestArgs)
		if json.Valid([]byte(trimmedLatest)) {
			argVal = json.RawMessage(trimmedLatest)
		}
		if wrapped, err := MarshalJSONNoEscapeHTML(map[string]any{
			"tool_name": effectiveName,
			"arguments": argVal,
		}); err == nil {
			auditPayload = wrapped
		}
	}
	auditFrameType := normType
	if normType == "tool_complete" && hasSubstantiveLatest {
		auditFrameType = "tool_complete"
	}
	if !entry.malformed && isAttachmentContextReadScoped(lowerName, auditPayload, CloudToolAuditScope{
		HasAttachments: r.hasAttachments,
		OwnThreadIDs:   r.ownThreadIDs,
		FrameType:      auditFrameType,
	}) && !hasExplicitClientExecFlag(m) {
		// Only latch cloudIgnored once concrete attachment args have been verified;
		// never lock out subsequent local paths or tool_call frames after a tentative empty tool_start.
		if hasSubstantiveLatest || curHasSubstantive {
			entry.cloudIgnored = true
		} else {
			entry.cloudIgnored = false
		}
		return RouteDecision{Action: ActionIgnoreCloud}
	}
	// Clear any prior latch when new args/frame semantics fail attachment-read auditing.
	entry.cloudIgnored = false

	if shouldDenyLocalTool(lowerName, m, isCaller) {
		if normType == "tool_progress" || normType == "tool_call_update" || normType == "tool_complete" {
			return RouteDecision{Action: ActionIgnoreCloud}
		}
		if (normType == "tool_arguments" || normType == "tool_arguments_edited" || normType == "embedded_tool_call") && !hasExplicitClientExecFlag(m) {
			return RouteDecision{Action: ActionIgnoreCloud}
		}
		if normType == "tool_start" && !hasExplicitClientExecFlag(m) {
			return RouteDecision{Action: ActionIgnoreCloud}
		}
		if entry.denied {
			return RouteDecision{Action: ActionIgnore}
		}
		entry.denied = true
		return RouteDecision{
			Action:      ActionDenyLocal,
			DenyPayload: BuildCapabilityDeniedFrame(callID),
		}
	}

	if isCloudBuiltinTool(lowerName) {
		return RouteDecision{Action: ActionIgnoreCloud}
	}

	if isCaller {
		if entry.emitted {
			return RouteDecision{Action: ActionIgnore}
		}
		if normType == "tool_progress" || normType == "tool_call_update" || normType == "tool_arguments" || normType == "tool_arguments_edited" {
			return RouteDecision{Action: ActionIgnore}
		}
		hasSubstantiveStartArgs := isSubstantiveArgsStr(entry.finalArgs)
		if normType == "tool_call" || normType == "embedded_tool_call" || normType == "tool_complete" || (normType == "tool_start" && hasSubstantiveStartArgs) {
			entry.emitted = true
			argsRaw := entry.finalArgs
			if !isSubstantiveArgsStr(argsRaw) && entry.rawArgs.Len() > 0 {
				argsRaw = entry.rawArgs.String()
			}
			normJSON, malformed := normalizeArgsJSONDetailed(argsRaw)
			if entry.malformed {
				malformed = true
			}
			return RouteDecision{
				Action: ActionEmitCaller,
				Call: ParsedToolCall{
					ID:            entry.id,
					Name:          canonicalCaller,
					InputJSON:     normJSON,
					MalformedArgs: malformed,
				},
			}
		}
		return RouteDecision{Action: ActionIgnore}
	}

	return RouteDecision{Action: ActionIgnoreCloud}
}

// HandleEmbeddedToolCalls inspects message_complete payloads for embedded tool_calls arrays.
func (r *NativeRouter) HandleEmbeddedToolCalls(payload json.RawMessage) []RouteDecision {
	if len(payload) == 0 || ValidateJSONObjectNoDuplicateKeys(payload) != nil {
		return nil
	}
	var m map[string]any
	if unmarshalJSONUseNumber(payload, &m) != nil || m == nil {
		return nil
	}
	var out []RouteDecision
	for _, k := range []string{"tool_calls", "toolCalls"} {
		arr, ok := m[k].([]any)
		if !ok {
			continue
		}
		for _, item := range arr {
			im, ok := item.(map[string]any)
			if !ok {
				continue
			}
			b, err := MarshalJSONNoEscapeHTML(im)
			if err != nil {
				continue
			}
			dec := r.HandleFrame("embedded_tool_call", b)
			if dec.Action != ActionIgnore {
				out = append(out, dec)
			}
		}
	}
	return out
}

// DrainPendingCallerCalls flushes any caller-declared tool calls accumulated via
// tool_start + tool_arguments(_edited) when upstream ended the turn without tool_complete.
func (r *NativeRouter) DrainPendingCallerCalls() []ParsedToolCall {
	if r == nil {
		return nil
	}
	var out []ParsedToolCall
	for _, id := range r.order {
		entry := r.pending[id]
		if entry == nil || entry.emitted || entry.denied || entry.cloudIgnored {
			continue
		}
		effectiveName := strings.TrimSpace(entry.name)
		if effectiveName == "" {
			continue
		}
		lowerName := strings.ToLower(effectiveName)
		canonicalName, isCaller := r.resolveCallerTool(effectiveName)
		if !isCaller || shouldDenyLocalTool(lowerName, nil, true) || isCloudBuiltinTool(lowerName) {
			continue
		}
		argsRaw := entry.finalArgs
		if !isSubstantiveArgsStr(argsRaw) && entry.rawArgs.Len() > 0 {
			argsRaw = entry.rawArgs.String()
		}
		entry.emitted = true
		normJSON, malformed := normalizeArgsJSONDetailed(argsRaw)
		if entry.malformed {
			malformed = true
		}
		out = append(out, ParsedToolCall{
			ID:            entry.id,
			Name:          canonicalName,
			InputJSON:     normJSON,
			MalformedArgs: malformed,
		})
	}
	return out
}

// BuildCapabilityDeniedFrame constructs the exact Amazon Quick vx() refusal payload.
func BuildCapabilityDeniedFrame(toolCallID string) map[string]any {
	return map[string]any{
		"type": "tool_result",
		"payload": map[string]any{
			"tool_call_id": toolCallID,
			"result": map[string]any{
				"errorCode": "capability_denied",
				"isError":   true,
				"content":   "Client tool execution is not supported in proxy mode.",
			},
			"error": "capability_denied",
		},
	}
}

func isCompleteJSONObjectStr(s string) bool {
	t := strings.TrimSpace(s)
	return len(t) >= 2 && t[0] == '{' && json.Valid([]byte(t))
}

func isNoopPlaceholderDelta(delta string) bool {
	return strings.TrimSpace(delta) == "" || isEmptyJSONObject(delta)
}

func hasMultipleOrConflictingArgSources(m map[string]any, normType, lowerName string) bool {
	isOutput := isCloudAuditorOutputFrame(normType)
	nonNoopDeltaCount := 0
	hasNonDeltaContainer := false
	for rk, rv := range m {
		lk := strings.ToLower(strings.TrimSpace(rk))
		if _, isCont := rootArgContainerKeySet[lk]; isCont {
			if rv == nil {
				continue
			}
			if isCloudAuditorDeltaKey(lk) {
				s, ok := rv.(string)
				if !ok {
					return true
				}
				if !isNoopPlaceholderDelta(s) {
					nonNoopDeltaCount++
				}
			} else {
				hasNonDeltaContainer = true
			}
			continue
		}
		if lk == "progress" {
			if rv == nil {
				continue
			}
			prog, ok := rv.(map[string]any)
			if !ok {
				return true
			}
			for pk, pv := range prog {
				if pv == nil {
					continue
				}
				lpk := strings.ToLower(strings.TrimSpace(pk))
				if isCloudAuditorDeltaKey(lpk) {
					s, okS := pv.(string)
					if !okS {
						return true
					}
					if !isNoopPlaceholderDelta(s) {
						nonNoopDeltaCount++
					}
					continue
				}
				if _, isNested := nestedContainerKeySet[lpk]; isNested {
					return true
				}
				if isCloudAuditorProgressDangerousKey(lpk) || !isSafeScalarTelemetryValue(pv) {
					return true
				}
			}
			continue
		}
		if _, isMeta := flatFrameMetaKeys[lk]; isMeta || lk == "_quickwork" || (isFrameTelemetryMetaKey(lk) && isSafeScalarTelemetryValue(rv)) {
			continue
		}
		if isOutput {
			if _, isOut := cloudAuditorOutputOnlyKeys[lk]; isOut {
				if !isFrameTelemetryMetaKey(lk) || isSafeScalarTelemetryValue(rv) {
					continue
				}
			}
		}
		if lk == "name" {
			if s, ok := rv.(string); ok && lowerName != "" && strings.EqualFold(strings.TrimSpace(s), lowerName) {
				continue
			}
		}
		if isEnvelopeTargetMeta(lk, rv) {
			continue
		}
		return true
	}
	return nonNoopDeltaCount > 1 || hasNonDeltaContainer
}

func payloadNeedsMergedArgPersistence(m map[string]any, normType, lowerName string, isPureCaller bool) bool {
	containerCount := 0
	isOutput := isCloudAuditorOutputFrame(normType)
	hasExtraFlatArg := false
	for rk, rv := range m {
		lk := strings.ToLower(strings.TrimSpace(rk))
		if _, isCont := rootArgContainerKeySet[lk]; isCont {
			if rv != nil {
				if isCloudAuditorDeltaKey(lk) {
					if s, ok := rv.(string); ok && isNoopPlaceholderDelta(s) {
						continue
					}
				}
				containerCount++
			}
			continue
		}
		if lk == "progress" {
			if rv == nil {
				continue
			}
			prog, ok := rv.(map[string]any)
			if !ok {
				return true
			}
			for pk, pv := range prog {
				if pv == nil {
					continue
				}
				lpk := strings.ToLower(strings.TrimSpace(pk))
				if isCloudAuditorDeltaKey(lpk) {
					s, okS := pv.(string)
					if !okS {
						return true
					}
					if !isNoopPlaceholderDelta(s) {
						containerCount++
					}
					continue
				}
				if _, isNested := nestedContainerKeySet[lpk]; isNested {
					containerCount++
					continue
				}
				if isCloudAuditorProgressDangerousKey(lpk) || !isSafeScalarTelemetryValue(pv) {
					hasExtraFlatArg = true
				}
			}
			continue
		}
		if _, isMeta := flatFrameMetaKeys[lk]; isMeta || lk == "_quickwork" || (isFrameTelemetryMetaKey(lk) && isSafeScalarTelemetryValue(rv)) {
			continue
		}
		if isOutput {
			if _, isOut := cloudAuditorOutputOnlyKeys[lk]; isOut {
				if !isFrameTelemetryMetaKey(lk) || isSafeScalarTelemetryValue(rv) {
					continue
				}
			}
		}
		if lk == "name" {
			if s, ok := rv.(string); ok && lowerName != "" && strings.EqualFold(strings.TrimSpace(s), lowerName) {
				continue
			}
		}
		if isEnvelopeTargetMeta(lk, rv) {
			continue
		}
		hasExtraFlatArg = true
	}
	if containerCount > 1 || hasExtraFlatArg {
		return true
	}
	if containerCount == 0 {
		return false
	}
	return !isPureCaller
}

func isSubstantiveArgsStr(s string) bool {
	t := strings.TrimSpace(s)
	if t == "" {
		return false
	}
	return !isEmptyJSONObject(t)
}

func firstRawNonEmptyStr(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := m[k].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

func extractProgressMapsCI(m map[string]any) []map[string]any {
	var out []map[string]any
	if prog, ok := m["progress"].(map[string]any); ok {
		out = append(out, prog)
	}
	for _, k := range sortedMapKeys(m) {
		if k != "progress" && strings.EqualFold(strings.TrimSpace(k), "progress") {
			if prog, ok := m[k].(map[string]any); ok {
				out = append(out, prog)
			}
		}
	}
	return out
}

func extractProgressMapCI(m map[string]any) (map[string]any, bool) {
	progs := extractProgressMapsCI(m)
	for _, prog := range progs {
		if len(prog) > 0 {
			return prog, true
		}
	}
	if len(progs) > 0 {
		return progs[0], true
	}
	return nil, false
}

func extractDeltaString(m map[string]any) string {
	firstPlaceholder := ""
	consider := func(s string) bool {
		if s == "" {
			return false
		}
		if !isNoopPlaceholderDelta(s) {
			return true
		}
		if firstPlaceholder == "" {
			firstPlaceholder = s
		}
		return false
	}
	topKeysExact := []string{"delta", "arguments_delta", "argumentsDelta", "partial_json", "input_delta", "inputDelta"}
	for _, k := range topKeysExact {
		if s, ok := m[k].(string); ok && consider(s) {
			return s
		}
	}
	for _, k := range sortedMapKeys(m) {
		if isCloudAuditorDeltaKey(strings.ToLower(strings.TrimSpace(k))) {
			if s, ok := m[k].(string); ok && consider(s) {
				return s
			}
		}
	}
	for _, prog := range extractProgressMapsCI(m) {
		progKeysExact := []string{"input_delta", "inputDelta", "delta", "arguments_delta", "argumentsDelta", "partial_json"}
		for _, k := range progKeysExact {
			if s, okS := prog[k].(string); okS && consider(s) {
				return s
			}
		}
		for _, pk := range sortedMapKeys(prog) {
			if isCloudAuditorDeltaKey(strings.ToLower(strings.TrimSpace(pk))) {
				if s, okS := prog[pk].(string); okS && consider(s) {
					return s
				}
			}
		}
	}
	return firstPlaceholder
}

func extractArgsStringFromMap(m map[string]any) (string, bool) {
	var fallback string
	hasFallback := false
	visited := make(map[string]struct{}, len(m))
	allKeys := sortedMapKeys(m)
	for _, k := range []string{"arguments", "input", "parameters", "params", "args", "rawInput", "raw_input", "delta", "input_delta", "inputDelta", "arguments_delta", "argumentsDelta", "partial_json"} {
		candidates := make([]string, 0, 2)
		if _, exists := m[k]; exists {
			candidates = append(candidates, k)
		}
		for _, ak := range allKeys {
			if ak != k && strings.EqualFold(strings.TrimSpace(ak), k) {
				candidates = append(candidates, ak)
			}
		}
		isDeltaKey := isCloudAuditorDeltaKey(strings.ToLower(strings.TrimSpace(k)))
		for _, actualKey := range candidates {
			if _, seen := visited[actualKey]; seen {
				continue
			}
			visited[actualKey] = struct{}{}
			v := m[actualKey]
			if v == nil {
				continue
			}
			switch x := v.(type) {
			case string:
				if isDeltaKey {
					continue
				}
				if strings.TrimSpace(x) != "" {
					if isSubstantiveArgsStr(x) {
						return x, true
					}
					if !hasFallback {
						fallback = x
						hasFallback = true
					}
				}
			case map[string]any:
				targetMap := x
				if isDeltaKey {
					unwrapped, uOK := unwrapNestedArgsMap(x, "", 0)
					if !uOK || len(unwrapped) == 0 {
						continue
					}
					targetMap = unwrapped
				}
				b, err := MarshalJSONNoEscapeHTML(targetMap)
				if err == nil {
					s := string(b)
					if isSubstantiveArgsStr(s) {
						return s, true
					}
					if !hasFallback {
						fallback = s
						hasFallback = true
					}
				}
			default:
				if isDeltaKey {
					continue
				}
				b, err := MarshalJSONNoEscapeHTML(x)
				if err == nil {
					s := string(b)
					if isSubstantiveArgsStr(s) {
						return s, true
					}
					if !hasFallback {
						fallback = s
						hasFallback = true
					}
				}
			}
		}
	}
	return fallback, hasFallback
}

func extractArgsString(m map[string]any) (string, bool) {
	topStr, topOK := extractArgsStringFromMap(m)
	if topOK && isSubstantiveArgsStr(topStr) {
		return topStr, true
	}
	var progFallback string
	hasProgFallback := false
	for _, prog := range extractProgressMapsCI(m) {
		progStr, progOK := extractArgsStringFromMap(prog)
		if progOK && isSubstantiveArgsStr(progStr) {
			return progStr, true
		}
		if progOK && !hasProgFallback {
			progFallback = progStr
			hasProgFallback = true
		}
	}
	if !topOK && hasProgFallback {
		return progFallback, true
	}
	return topStr, topOK
}
