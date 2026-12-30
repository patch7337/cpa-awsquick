package session

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
)

// explicitThreadHeaders identify a single conversation thread (1 header value = 1 thread,
// permitting Turn-1 edit_message branching).
var explicitThreadHeaders = []string{
	"X-Conversation-Id",
	"Conversation-Id",
	"X-Thread-Id",
	"X-Claude-Conversation-Id",
	"X-Anthropic-Conversation-Id",
}

// explicitSessionHeaders identify a multi-request client/CLI session (e.g. Claude Code
// terminal session) where main chat, background `tools: []` title/classifier side-calls,
// and parallel subagents share one header value. Mapped to `cc_sess:<id>` so scheduler
// keeps account affinity while ScopeConversationKeyForThread isolates hot threads.
var explicitSessionHeaders = []string{
	"X-Claude-Code-Session-Id",
	"X-Session-Id",
	"Session-Id",
	"Session_id",
}

// CallerScopeMetadataKey matches CLIProxyAPI coreexecutor.CallerScopeMetadataKey ("caller_scope")
// so distinct downstream APIKeys never share session affinity, threads, or parked native pools.
const CallerScopeMetadataKey = "caller_scope"

var (
	callerScopeReplacer = strings.NewReplacer(
		"%", "%25",
		":", "%3A",
		"/", "%2F",
	)
)

// ExtractCallerScope returns the normalized downstream caller_scope metadata value if present.
func ExtractCallerScope(metadata map[string]any) string {
	return extractCallerScope(metadata)
}

func extractCallerScope(metadata map[string]any) string {
	return stringMeta(metadata, CallerScopeMetadataKey)
}

func encodeCallerScopeSegment(scope string) string {
	s := strings.TrimSpace(scope)
	if s == "" {
		return ""
	}
	return callerScopeReplacer.Replace(s)
}

func applyCallerScopeToConvKey(key, callerScope string) string {
	k := strings.TrimSpace(key)
	scope := encodeCallerScopeSegment(callerScope)
	if k == "" || scope == "" {
		return k
	}
	if colon := strings.IndexByte(k, ':'); colon > 0 {
		prefix := k[:colon+1]
		rest := k[colon+1:]
		if strings.HasPrefix(rest, scope+"/") {
			return k
		}
		return prefix + scope + "/" + rest
	}
	return "cs:" + scope + "/" + k
}

var explicitThreadMetaKeys = []string{
	"conversation_id",
	"conversationId",
	"conversationID",
	"thread_id",
	"threadId",
	"threadID",
}

var explicitSessionMetaKeys = []string{
	"session_id",
	"sessionId",
	"sessionID",
}

// ParsedConversationFields carries pre-parsed Claude request fields so Executor never
// re-unmarshals rawPayload a second or third time to compute conversation identity.
type ParsedConversationFields struct {
	ConversationID      string
	SessionID           string
	ThreadID            string
	BodyMetadata        map[string]any
	RawSystemJSON       json.RawMessage
	FirstUserRawJSON    json.RawMessage
	FirstMessageRole    string
	FirstMessageRawJSON json.RawMessage
	SystemPrompt        string
	FirstTurnCanonical  string
	HasTurns            bool
}

// IsExplicitConversationKey reports whether convKey originated from an explicit
// client conversation/session/thread identifier rather than a generic user ID or
// prompt fingerprint (used to guard native edit_message branching against cross-user collisions).
func IsExplicitConversationKey(convKey string) bool {
	k := strings.TrimSpace(convKey)
	if k == "" || strings.Contains(k, ":t0:") || strings.HasPrefix(k, "fp:") {
		return false
	}
	return strings.HasPrefix(k, "hdr:") ||
		strings.HasPrefix(k, "meta:") ||
		strings.HasPrefix(k, "body:") ||
		strings.HasPrefix(k, "cc_sess:")
}

// ScopeConversationKeyForThread refines a Claude Code session key (`cc_sess:<sid>`) with the
// normalized Turn-1 anchor and declared tool-bucket so background side-requests (`tools: []`
// title/topic/classifier calls) and parallel Task subagents sharing the same `metadata.user_id`
// never serialize against or evict the main conversation's warm Shadow Transcript.
// Non-explicit fingerprint/user keys (`fp:`, `:t0:`) also receive `:tb:<bucket>` so tool-bearing
// and `tools: []` requests never share a `session.Manager` entry under different lock keys.
// Explicit single-thread headers (`hdr:<id>`, `body:<conv_id>`) are returned unchanged.
func ScopeConversationKeyForThread(baseConvKey string, firstUserRaw json.RawMessage, firstTurnCanonical, toolBucket string) string {
	k := strings.TrimSpace(baseConvKey)
	bucket := strings.TrimSpace(toolBucket)
	if bucket == "" {
		bucket = "notools"
	}
	if !strings.HasPrefix(k, "cc_sess:") {
		if k != "" && !IsExplicitConversationKey(k) {
			return k + ":tb:" + bucket
		}
		return k
	}
	firstSeed := ""
	if fp := computeRawFingerprintDigest(nil, firstUserRaw); fp != "" {
		firstSeed = fp[:16]
	} else if canon := strings.TrimSpace(firstTurnCanonical); canon != "" {
		sum := sha256.Sum256([]byte(canon))
		firstSeed = hex.EncodeToString(sum[:8])
	}
	if firstSeed == "" {
		return k + ":tb:" + bucket
	}
	return k + ":tb:" + bucket + ":f0:" + firstSeed
}

// ExtractConversationKeyFromOptions extracts explicit conversation continuity keys
// from HTTP headers and CPA Scheduler/Executor metadata. Generic non-session `user_id`
// values are intentionally skipped so distinct concurrent threads of the same user do not
// pin onto a single upstream account.
func ExtractConversationKeyFromOptions(headers map[string][]string, metadata map[string]any) string {
	hdr := http.Header{}
	for k, vals := range headers {
		for _, v := range vals {
			hdr.Add(k, v)
		}
	}
	key, explicit := resolveHeaderOrMetaKey(hdr, metadata)
	if !explicit {
		return ""
	}
	return applyCallerScopeToConvKey(key, extractCallerScope(metadata))
}

func resolveBodyConversationIdentity(convID, sessID, threadID string, bodyMeta map[string]any) (explicitKey string, genericBodyUID string) {
	var nested map[string]any
	if bodyMeta != nil {
		nested, _ = bodyMeta["metadata"].(map[string]any)
	}
	for _, candidate := range []string{
		convID,
		threadID,
		stringMeta(bodyMeta, "conversation_id"),
		stringMeta(bodyMeta, "conversationId"),
		stringMeta(bodyMeta, "conversationID"),
		stringMeta(bodyMeta, "thread_id"),
		stringMeta(bodyMeta, "threadId"),
		stringMeta(bodyMeta, "threadID"),
		stringMeta(nested, "conversation_id"),
		stringMeta(nested, "conversationId"),
		stringMeta(nested, "conversationID"),
		stringMeta(nested, "thread_id"),
		stringMeta(nested, "threadId"),
		stringMeta(nested, "threadID"),
	} {
		if v := strings.TrimSpace(candidate); v != "" {
			return "body:" + v, ""
		}
	}
	for _, candidate := range []string{
		sessID,
		stringMeta(bodyMeta, "session_id"),
		stringMeta(bodyMeta, "sessionId"),
		stringMeta(bodyMeta, "sessionID"),
		stringMeta(nested, "session_id"),
		stringMeta(nested, "sessionId"),
		stringMeta(nested, "sessionID"),
	} {
		if v := strings.TrimSpace(candidate); v != "" {
			return "cc_sess:" + v, ""
		}
	}
	for _, uid := range []string{
		stringMeta(bodyMeta, "user_id"),
		stringMeta(bodyMeta, "userId"),
		stringMeta(nested, "user_id"),
		stringMeta(nested, "userId"),
	} {
		if uid == "" {
			continue
		}
		if sid := ExtractSessionIDFromUserID(uid); sid != "" {
			return "cc_sess:" + sid, ""
		}
		if genericBodyUID == "" {
			genericBodyUID = "body:" + uid
		}
	}
	return "", genericBodyUID
}

func firstNonEmptyConvID(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// ResolveConversationKey resolves a deterministic conversation identity across headers,
// metadata, Claude request JSON (metadata.user_id / conversation_id), or first user turn hash.
func ResolveConversationKey(headers http.Header, metadata map[string]any, payload []byte) string {
	callerScope := extractCallerScope(metadata)
	metaKey, explicit := resolveHeaderOrMetaKey(headers, metadata)
	if metaKey != "" && (explicit || len(payload) == 0) {
		return applyCallerScopeToConvKey(metaKey, callerScope)
	}

	if len(payload) == 0 {
		return applyCallerScopeToConvKey(metaKey, callerScope)
	}
	var body struct {
		ConversationID      string          `json:"conversation_id"`
		ConversationIDCamel string          `json:"conversationId"`
		ConversationIDUpper string          `json:"conversationID"`
		SessionID           string          `json:"session_id"`
		SessionIDCamel      string          `json:"sessionId"`
		SessionIDUpper      string          `json:"sessionID"`
		ThreadID            string          `json:"thread_id"`
		ThreadIDCamel       string          `json:"threadId"`
		ThreadIDUpper       string          `json:"threadID"`
		Metadata            map[string]any  `json:"metadata"`
		System              json.RawMessage `json:"system"`
		Messages            []struct {
			Role    string          `json:"role"`
			Content json.RawMessage `json:"content"`
		} `json:"messages"`
	}
	if json.Unmarshal(payload, &body) != nil {
		return applyCallerScopeToConvKey(metaKey, callerScope)
	}
	// Explicit body conversation/session/thread identifiers ALWAYS take precedence over a
	// generic non-session user_id in reqMeta so distinct threads of one user never collide.
	explicitBody, bodyGenericUID := resolveBodyConversationIdentity(
		firstNonEmptyConvID(body.ConversationID, body.ConversationIDCamel, body.ConversationIDUpper),
		firstNonEmptyConvID(body.SessionID, body.SessionIDCamel, body.SessionIDUpper),
		firstNonEmptyConvID(body.ThreadID, body.ThreadIDCamel, body.ThreadIDUpper),
		body.Metadata,
	)
	if explicitBody != "" {
		return applyCallerScopeToConvKey(explicitBody, callerScope)
	}

	baseKey := metaKey
	if baseKey == "" {
		baseKey = bodyGenericUID
	}

	var (
		firstUser    json.RawMessage
		firstMsgRole string
		firstMsgRaw  json.RawMessage
	)
	if len(body.Messages) > 0 {
		firstMsgRole = strings.TrimSpace(body.Messages[0].Role)
		if firstMsgRole == "" {
			firstMsgRole = "user"
		}
		firstMsgRaw = body.Messages[0].Content
	}
	for _, msg := range body.Messages {
		r := strings.TrimSpace(msg.Role)
		if r == "" || strings.EqualFold(r, "user") {
			firstUser = msg.Content
			break
		}
	}
	if baseKey != "" {
		if fp := computeRawFingerprintDigest(body.System, firstUser); fp != "" {
			return applyCallerScopeToConvKey(baseKey+":t0:"+fp[:16], callerScope)
		}
		if fallback := computeEmptyFPFallbackDigest(body.System, firstMsgRole, firstMsgRaw, "", "", len(body.Messages) > 0); fallback != "" {
			return applyCallerScopeToConvKey(baseKey+":t0:"+fallback[:16], callerScope)
		}
		return applyCallerScopeToConvKey(baseKey, callerScope)
	}
	fpKey := computeRawFingerprintKey(body.System, firstUser)
	if fpKey == "" {
		if fallback := computeEmptyFPFallbackDigest(body.System, firstMsgRole, firstMsgRaw, "", "", len(body.Messages) > 0); fallback != "" {
			fpKey = "hash:" + fallback[:12]
		}
	}
	if fpKey == "" && callerScope != "" {
		fpKey = "hash:empty"
	}
	return applyCallerScopeToConvKey(fpKey, callerScope)
}

// ResolveConversationKeyFromParsed computes the exact conversation key (including per-thread
// `:t0:<hash>` isolation for generic user_id callers) from an already-parsed Claude request
// with zero additional JSON unmarshaling.
func ResolveConversationKeyFromParsed(headers http.Header, reqMeta map[string]any, fields ParsedConversationFields) string {
	callerScope := extractCallerScope(reqMeta)
	metaKey, explicit := resolveHeaderOrMetaKey(headers, reqMeta)
	if metaKey != "" && explicit {
		return applyCallerScopeToConvKey(metaKey, callerScope)
	}

	// Explicit body conversation/session/thread IDs override a generic reqMeta user_id.
	explicitBody, bodyGenericUID := resolveBodyConversationIdentity(
		fields.ConversationID,
		fields.SessionID,
		fields.ThreadID,
		fields.BodyMetadata,
	)
	if explicitBody != "" {
		return applyCallerScopeToConvKey(explicitBody, callerScope)
	}

	baseKey := metaKey
	if baseKey == "" {
		baseKey = bodyGenericUID
	}
	if baseKey == "" {
		fpKey := computeRawFingerprintKey(fields.RawSystemJSON, fields.FirstUserRawJSON)
		if fpKey == "" {
			if fallback := computeEmptyFPFallbackDigest(fields.RawSystemJSON, fields.FirstMessageRole, fields.FirstMessageRawJSON, fields.SystemPrompt, fields.FirstTurnCanonical, fields.HasTurns); fallback != "" {
				fpKey = "hash:" + fallback[:12]
			}
		}
		if fpKey == "" && callerScope != "" {
			fpKey = "hash:empty"
		}
		return applyCallerScopeToConvKey(fpKey, callerScope)
	}
	if fp := computeRawFingerprintDigest(fields.RawSystemJSON, fields.FirstUserRawJSON); fp != "" {
		return applyCallerScopeToConvKey(baseKey+":t0:"+fp[:16], callerScope)
	}
	if fallback := computeEmptyFPFallbackDigest(fields.RawSystemJSON, fields.FirstMessageRole, fields.FirstMessageRawJSON, fields.SystemPrompt, fields.FirstTurnCanonical, fields.HasTurns); fallback != "" {
		return applyCallerScopeToConvKey(baseKey+":t0:"+fallback[:16], callerScope)
	}
	return applyCallerScopeToConvKey(baseKey, callerScope)
}

func computeEmptyFPFallbackDigest(rawSystem json.RawMessage, firstMsgRole string, firstMsgRaw json.RawMessage, systemPrompt string, firstTurnCanon string, hasTurns bool) string {
	role := strings.ToLower(strings.TrimSpace(firstMsgRole))
	if role == "" && (len(firstMsgRaw) > 0 || hasTurns) {
		role = "user"
	}
	if role != "" || len(firstMsgRaw) > 0 {
		h := sha256.New()
		if sysCanon := canonicalizeFingerprintJSON(rawSystem); len(sysCanon) > 0 && string(sysCanon) != "null" {
			h.Write(sysCanon)
			h.Write([]byte{0})
		}
		h.Write([]byte(role))
		h.Write([]byte{0})
		if msgCanon := canonicalizeFingerprintJSON(firstMsgRaw); len(msgCanon) > 0 && string(msgCanon) != "null" {
			h.Write(msgCanon)
		}
		return hex.EncodeToString(h.Sum(nil))
	}
	if !hasTurns && strings.TrimSpace(systemPrompt) == "" && firstTurnCanon == "" && len(rawSystem) == 0 {
		return ""
	}
	h := sha256.New()
	if sysCanon := canonicalizeFingerprintJSON(rawSystem); len(sysCanon) > 0 && string(sysCanon) != "null" {
		h.Write(sysCanon)
		h.Write([]byte{0})
	}
	if sp := strings.TrimSpace(systemPrompt); sp != "" {
		h.Write([]byte(sp))
		h.Write([]byte{0})
	}
	h.Write([]byte(firstTurnCanon))
	return hex.EncodeToString(h.Sum(nil))
}

// ExtractSessionIDFromUserID extracts a canonical per-session identifier from
// Claude Code metadata.user_id values, supporting both modern JSON format
// (`{"device_id":"...","session_id":"<uuid>"}`) and legacy `_session_<uuid>` strings.
func ExtractSessionIDFromUserID(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if strings.HasPrefix(trimmed, "{") {
		var obj map[string]any
		if json.Unmarshal([]byte(trimmed), &obj) == nil {
			for _, k := range []string{"session_id", "sessionId", "sessionID", "conversation_id", "conversationId", "conversationID", "thread_id", "threadId", "threadID"} {
				if s, ok := obj[k].(string); ok && strings.TrimSpace(s) != "" {
					return strings.TrimSpace(s)
				}
			}
		}
	}
	lower := strings.ToLower(trimmed)
	if idx := strings.LastIndex(lower, "_session_"); idx >= 0 {
		if sid := strings.TrimSpace(trimmed[idx+len("_session_"):]); sid != "" {
			return sid
		}
	}
	return ""
}

func resolveHeaderOrMetaKey(headers http.Header, metadata map[string]any) (key string, explicitSession bool) {
	for _, h := range explicitThreadHeaders {
		if v := strings.TrimSpace(headers.Get(h)); v != "" {
			return "hdr:" + v, true
		}
	}
	for _, h := range explicitSessionHeaders {
		if v := strings.TrimSpace(headers.Get(h)); v != "" {
			return "cc_sess:" + v, true
		}
	}
	for _, k := range explicitThreadMetaKeys {
		if v := stringMeta(metadata, k); v != "" {
			return "meta:" + v, true
		}
	}
	for _, k := range explicitSessionMetaKeys {
		if v := stringMeta(metadata, k); v != "" {
			return "cc_sess:" + v, true
		}
	}
	var outerGenericUID string
	if v := firstNonEmptyConvID(stringMeta(metadata, "user_id"), stringMeta(metadata, "userId")); v != "" {
		if sid := ExtractSessionIDFromUserID(v); sid != "" {
			return "cc_sess:" + sid, true
		}
		outerGenericUID = v
	}
	var nestedGenericUID string
	if nested, ok := metadata["metadata"].(map[string]any); ok {
		for _, k := range explicitThreadMetaKeys {
			if v := stringMeta(nested, k); v != "" {
				return "meta:" + v, true
			}
		}
		for _, k := range explicitSessionMetaKeys {
			if v := stringMeta(nested, k); v != "" {
				return "cc_sess:" + v, true
			}
		}
		if v := firstNonEmptyConvID(stringMeta(nested, "user_id"), stringMeta(nested, "userId")); v != "" {
			if sid := ExtractSessionIDFromUserID(v); sid != "" {
				return "cc_sess:" + sid, true
			}
			nestedGenericUID = v
		}
	}
	if outerGenericUID != "" {
		return "meta:" + outerGenericUID, false
	}
	if nestedGenericUID != "" {
		return "meta:" + nestedGenericUID, false
	}
	return "", false
}

func computeRawFingerprintDigest(rawSystem, firstUserContent json.RawMessage) string {
	h := sha256.New()
	hasSeed := false
	if sysCanon := canonicalizeFingerprintJSON(rawSystem); len(sysCanon) > 0 && string(sysCanon) != "null" {
		h.Write(sysCanon)
		h.Write([]byte{0})
		hasSeed = true
	}
	if msgCanon := canonicalizeFingerprintJSON(firstUserContent); len(msgCanon) > 0 && string(msgCanon) != "null" {
		h.Write(msgCanon)
		hasSeed = true
	}
	if !hasSeed {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

func computeRawFingerprintKey(rawSystem, firstUserContent json.RawMessage) string {
	digest := computeRawFingerprintDigest(rawSystem, firstUserContent)
	if digest == "" {
		return ""
	}
	return "hash:" + digest[:24]
}

func canonicalizeFingerprintJSON(raw json.RawMessage) []byte {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var doc any
	if json.Unmarshal(trimmed, &doc) != nil {
		return trimmed
	}
	cleaned, keep := stripFingerprintVolatile(doc)
	if !keep {
		return nil
	}
	out, err := json.Marshal(cleaned)
	if err != nil {
		return trimmed
	}
	return out
}

func stripFingerprintVolatile(node any) (any, bool) {
	switch v := node.(type) {
	case string:
		cleaned := stripBillingHeaderLines(v)
		if strings.TrimSpace(cleaned) == "" && strings.Contains(strings.ToLower(v), "x-anthropic-billing-header:") {
			return "", false
		}
		return cleaned, true
	case map[string]any:
		out := make(map[string]any, len(v))
		hadBillingText := false
		for k, child := range v {
			if k == "cache_control" {
				continue
			}
			if k == "text" {
				if s, ok := child.(string); ok && strings.Contains(strings.ToLower(s), "x-anthropic-billing-header:") {
					cleaned := stripBillingHeaderLines(s)
					if strings.TrimSpace(cleaned) == "" {
						hadBillingText = true
						continue
					}
					out[k] = cleaned
					continue
				}
			}
			if cChild, ok := stripFingerprintVolatile(child); ok {
				out[k] = cChild
			}
		}
		if hadBillingText {
			if _, hasText := out["text"]; !hasText {
				return nil, false
			}
		}
		return out, true
	case []any:
		out := make([]any, 0, len(v))
		for _, item := range v {
			if cItem, ok := stripFingerprintVolatile(item); ok {
				out = append(out, cItem)
			}
		}
		if len(out) == 0 {
			return nil, false
		}
		// Normalize single-text-block arrays `[{"type":"text","text":S}]` (commonly produced when
		// clients wrap a Turn-1 string in a content block to attach `cache_control` on Turn 2) to `S`
		// so `:f0:` / `:t0:` / `hash:` digests stay identical across turns.
		if len(out) == 1 {
			if blk, ok := out[0].(map[string]any); ok && len(blk) == 2 {
				if typ, okT := blk["type"].(string); okT && typ == "text" {
					if txt, okS := blk["text"].(string); okS {
						return txt, true
					}
				}
			}
		}
		return out, true
	default:
		return node, true
	}
}

func stripBillingHeaderLines(s string) string {
	if !strings.Contains(strings.ToLower(s), "x-anthropic-billing-header:") {
		return s
	}
	lines := strings.Split(s, "\n")
	kept := make([]string, 0, len(lines))
	for _, ln := range lines {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(ln)), "x-anthropic-billing-header:") {
			continue
		}
		kept = append(kept, ln)
	}
	return strings.TrimSpace(strings.Join(kept, "\n"))
}

func stringMeta(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if s, ok := m[key].(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}
