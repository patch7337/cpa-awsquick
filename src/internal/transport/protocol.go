package transport

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/google/uuid"
)

const (
	SocialAIDPWSPath        = config.DefaultAIDPWSPath
	DefaultHandshakeTimeout = 45 * time.Second

	maxChunkCount      = 512
	maxChunkAssemblies = 16
)

type AuthSnapshot struct {
	AuthID           string
	AccountEpoch     uint64
	Provider         string
	Stage            string
	IDToken          string
	ActorARN         string
	WSHost           string
	WSPath           string
	OutpostID        string
	ClientInstanceID string
	ProxyURL         string
}

func (s AuthSnapshot) NormalizedProvider() string {
	return config.NormalizeOAuthProvider(s.Provider)
}

func (s AuthSnapshot) IsGateway() bool {
	p := s.NormalizedProvider()
	return p == config.OAuthProviderGateway || p == config.OAuthProviderSocialGateway
}

func (s AuthSnapshot) IsEnterpriseDiscovery() bool {
	p := s.NormalizedProvider()
	return p == config.OAuthProviderEnterprise || p == config.OAuthProviderGateway
}

func (s AuthSnapshot) EffectiveWSPath(cfg config.Config) string {
	if p := strings.TrimSpace(s.WSPath); p != "" {
		return ensureLeadingSlash(p)
	}
	if p := strings.TrimSpace(cfg.WSPath); p != "" {
		return ensureLeadingSlash(p)
	}
	if s.IsGateway() {
		return config.DefaultGatewayWSPath
	}
	return config.DefaultAIDPWSPath
}

type Frame struct {
	Type      string          `json:"type"`
	Payload   json.RawMessage `json:"payload"`
	MessageID string          `json:"message_id,omitempty"`
	ThreadID  string          `json:"thread_id,omitempty"`
	SessionID string          `json:"session_id,omitempty"`
	Raw       json.RawMessage `json:"-"`
}

type InboundEvent struct {
	Frame Frame
	Err   error
}

type HandshakeError struct {
	StatusCode int
	Message    string
}

func (e *HandshakeError) Error() string {
	return fmt.Sprintf("ws handshake HTTP %d: %s", e.StatusCode, e.Message)
}

func normalizeWSHost(wsHost string) string {
	host := strings.TrimSpace(wsHost)
	if host == "" || strings.ContainsAny(host, " \t\r\n?#") {
		return ""
	}
	if !strings.Contains(host, "://") {
		host = "wss://" + host
	}
	u, err := url.Parse(host)
	if err != nil || strings.TrimSpace(u.Host) == "" || u.User != nil {
		return ""
	}
	return strings.TrimSpace(u.Host)
}

func ensureLeadingSlash(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		return "/" + p
	}
	return p
}

// WSHeaders constructs base Electron Upgrade headers (Origin + User-Agent).
func WSHeaders(cfg config.Config) http.Header {
	h := http.Header{}
	h.Set("Origin", "file://")
	h.Set("User-Agent", cfg.DesktopUserAgent())
	return h
}

// CapabilityFlags returns the 6 desktop capability flags.
func CapabilityFlags() map[string]any {
	return map[string]any{
		"acp_first_text":              1,
		"user_notification":           1,
		"subtask_progress":            1,
		"external_agent_sign_in":      1,
		"recents_promotion":           1,
		"self_registering_connectors": 1,
	}
}

// BuildWSConnection builds WebSocket URL, Upgrade headers, and wire format (CBOR vs JSON)
// for all 4 Amazon Quick provider modes: social, enterprise, gateway, social_gateway.
func BuildWSConnection(snap AuthSnapshot, cfg config.Config, workingSessionID string) (wsURL string, headers http.Header, isCBOR bool, err error) {
	host := normalizeWSHost(snap.WSHost)
	scheme := "wss"
	if config.HasInsecureWSOverride(snap.WSHost, cfg.AllowInsecureLocalTLS) ||
		(strings.TrimSpace(snap.WSHost) == "" && config.HasInsecureWSOverride(cfg.WSHost, cfg.AllowInsecureLocalTLS)) {
		scheme = "ws"
	}
	if host == "" {
		host = normalizeWSHost(cfg.WSHost)
	}
	if host == "" {
		return "", nil, false, errors.New("ws_host is required")
	}
	if strings.TrimSpace(workingSessionID) == "" {
		workingSessionID = uuid.NewString()
	}

	wsPath := snap.EffectiveWSPath(cfg)
	headers = WSHeaders(cfg)
	channel := strings.TrimSpace(snap.Stage)
	if channel == "" {
		channel = strings.TrimSpace(cfg.BuildStage)
	}
	if channel == "" {
		channel = config.DefaultChannel
	}

	if snap.IsGateway() {
		u := url.URL{
			Scheme: scheme,
			Host:   host,
			Path:   wsPath,
		}
		if tok := strings.TrimSpace(snap.IDToken); tok != "" {
			headers.Set("Authorization", "Bearer "+tok)
		}
		headers.Set("X-Surface-Type", config.DefaultSurfaceType)
		headers.Set("X-Agent-Service-Type", "UNIFIED_QUICK")
		headers.Set("X-Working-Session-Id", workingSessionID)
		headers.Set("X-Channel", channel)
		if outID := strings.TrimSpace(snap.OutpostID); outID != "" {
			headers.Set("X-Outpost-Id", outID)
		}
		return u.String(), headers, true, nil
	}

	if snap.IsEnterpriseDiscovery() {
		q := url.Values{}
		q.Set("surfaceType", config.DefaultSurfaceType)
		q.Set("workingSessionId", workingSessionID)
		q.Set("channel", channel)
		if outID := strings.TrimSpace(snap.OutpostID); outID != "" {
			q.Set("outpostId", outID)
		}
		u := url.URL{
			Scheme:   scheme,
			Host:     host,
			Path:     wsPath,
			RawQuery: q.Encode(),
		}
		if tok := strings.TrimSpace(snap.IDToken); tok != "" {
			headers.Set("Authorization", "Bearer "+tok)
		}
		headers.Set("X-Surface-Type", config.DefaultSurfaceType)
		headers.Set("X-Agent-Service-Type", "UNIFIED_QUICK")
		headers.Set("X-Working-Session-Id", workingSessionID)
		if outID := strings.TrimSpace(snap.OutpostID); outID != "" {
			headers.Set("X-Outpost-Id", outID)
		}
		return u.String(), headers, false, nil
	}

	// Default Social AIDP mode.
	q := url.Values{}
	q.Set("surfaceType", config.DefaultSurfaceType)
	q.Set("token", snap.IDToken)
	q.Set("outpostId", snap.OutpostID)
	q.Set("workingSessionId", workingSessionID)
	q.Set("channel", channel)
	u := url.URL{
		Scheme:   scheme,
		Host:     host,
		Path:     wsPath,
		RawQuery: q.Encode(),
	}
	return u.String(), headers, false, nil
}

// BuildSessionConnectFrame builds the wire-mode-appropriate session_connect message.
func BuildSessionConnectFrame(snap AuthSnapshot, cfg config.Config) map[string]any {
	if snap.IsGateway() {
		return map[string]any{
			"type":       "session_connect",
			"session_id": strings.TrimSpace(snap.OutpostID),
		}
	}

	appVer := strings.TrimSpace(cfg.ClientVersion)
	if appVer == "" {
		appVer = config.DefaultClientVersion
	}
	clientInstanceID := strings.TrimSpace(snap.ClientInstanceID)
	if clientInstanceID == "" {
		clientInstanceID = uuid.NewString()
	}
	outID := strings.TrimSpace(snap.OutpostID)
	payload := map[string]any{
		"actor_id":               snap.ActorARN,
		"surfaceType":            config.DefaultSurfaceType,
		"appVersion":             appVer,
		"clientInstanceId":       clientInstanceID,
		"external_agent_sign_in": 1,
		"recents_promotion":      1,
	}
	// Only attach outpostId and local desktop outpost RPC capabilities when an OutpostID is explicitly configured.
	if outID != "" {
		payload["outpostId"] = outID
		payload["acp_first_text"] = 1
		payload["user_notification"] = 1
		payload["subtask_progress"] = 1
		payload["self_registering_connectors"] = 1
	}
	return map[string]any{
		"type":    "session_connect",
		"payload": payload,
	}
}

// BuildThreadSessionConnectFrame attaches a specific thread/session ID on the WebSocket
// so upstream streams conversation events for threadID back to this connection.
func BuildThreadSessionConnectFrame(snap AuthSnapshot, cfg config.Config, threadID string, incognitoVal, includeIncognito bool) map[string]any {
	if snap.IsGateway() {
		return map[string]any{
			"type":       "session_connect",
			"session_id": threadID,
		}
	}
	appVer := strings.TrimSpace(cfg.ClientVersion)
	if appVer == "" {
		appVer = config.DefaultClientVersion
	}
	clientInstanceID := strings.TrimSpace(snap.ClientInstanceID)
	if clientInstanceID == "" {
		clientInstanceID = uuid.NewString()
	}
	outID := strings.TrimSpace(snap.OutpostID)
	payload := map[string]any{
		"session_id":             threadID,
		"focus_only":             true,
		"surfaceType":            config.DefaultSurfaceType,
		"appVersion":             appVer,
		"clientInstanceId":       clientInstanceID,
		"external_agent_sign_in": 1,
		"recents_promotion":      1,
	}
	if includeIncognito && incognitoVal {
		payload["incognito"] = true
	}
	if outID != "" {
		payload["outpostId"] = outID
		payload["acp_first_text"] = 1
		payload["user_notification"] = 1
		payload["subtask_progress"] = 1
		payload["self_registering_connectors"] = 1
	}
	return map[string]any{
		"type":    "session_connect",
		"payload": payload,
	}
}

// BuildFederateStatusFrame builds federate_status.
func BuildFederateStatusFrame() map[string]any {
	return map[string]any{
		"type":    "federate_status",
		"payload": map[string]any{},
	}
}

// BuildSessionCreateFrame builds session_create with upstream-required session_id and sanitized title.
func BuildSessionCreateFrame(threadID, title string) map[string]any {
	t := strings.TrimSpace(title)
	if t == "" {
		t = "Amazon Quick"
	}
	runes := []rune(t)
	if len(runes) > 80 {
		t = string(runes[:80])
	}
	return map[string]any{
		"type": "session_create",
		"payload": map[string]any{
			"session_id": threadID,
			"title":      t,
		},
	}
}

const (
	maxChunkAssemblyBytes = 32 << 20 // 32 MiB per chunked frame / assembler ceiling
	chunkEntryTTL         = 60 * time.Second
)

type chunkEntry struct {
	total          int
	bytes          int
	createdAt      time.Time
	originVerified bool
	chunks         map[int]string
}

// ChunkAssembler buffers and reassembles Quick `_chunked_frame` fragments into complete Frames.
type ChunkAssembler struct {
	mu         sync.Mutex
	entries    map[string]*chunkEntry
	order      []string
	totalBytes int
}

func NewChunkAssembler() *ChunkAssembler {
	return &ChunkAssembler{
		entries: make(map[string]*chunkEntry),
	}
}

// Reset discards any incomplete buffered chunk fragments (called on idle pool transition / drain).
func (a *ChunkAssembler) Reset() {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.entries = make(map[string]*chunkEntry)
	a.order = nil
	a.totalBytes = 0
}

// HasPendingChunks reports whether any non-expired, origin-verified incomplete `_chunked_frame`
// assembly is buffered (preventing unattributed sibling broadcast fragments from triggering false 502s).
func (a *ChunkAssembler) HasPendingChunks() bool {
	if a == nil {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pruneExpiredLocked(time.Now())
	for _, e := range a.entries {
		if e != nil && e.originVerified {
			return true
		}
	}
	return false
}

func (a *ChunkAssembler) pruneExpiredLocked(now time.Time) {
	if len(a.entries) == 0 {
		return
	}
	kept := a.order[:0]
	for _, id := range a.order {
		e := a.entries[id]
		if e == nil || now.Sub(e.createdAt) > chunkEntryTTL {
			if e != nil {
				a.totalBytes -= e.bytes
			}
			delete(a.entries, id)
			continue
		}
		kept = append(kept, id)
	}
	a.order = kept
	if a.totalBytes < 0 {
		a.totalBytes = 0
	}
}

// Feed checks whether f is a `_chunked_frame`; when the final chunk arrives, returns the
// assembled Frame with completed=true. Returns handled=true whenever f was a chunked fragment.
func (a *ChunkAssembler) Feed(f Frame) (assembled Frame, handled bool, completed bool, err error) {
	return a.FeedWithOrigin(f, true)
}

// FeedWithOrigin behaves like Feed while tracking whether the outer `_chunked_frame` carried
// verified own-session ownership metadata (preventing sibling account-level broadcast fragments
// without an outer thread_id from failing HasPendingChunks() on completed turns).
func (a *ChunkAssembler) FeedWithOrigin(f Frame, originVerified bool) (assembled Frame, handled bool, completed bool, err error) {
	return a.feedCore(f, originVerified, nil, nil)
}

// FeedWithOriginCheck inspects both outer `_chunked_frame` ownership and chunk 0's inner JSON
// prefix via originFn(outer, chunk0Data) -> (verifiedOwn, provenForeign). When provenForeign is
// true, any buffered fragments for that chunkID are immediately dropped and ignored.
func (a *ChunkAssembler) FeedWithOriginCheck(
	f Frame,
	originFn func(outer Frame, chunk0Data string) (verifiedOwn bool, provenForeign bool),
) (assembled Frame, handled bool, completed bool, err error) {
	return a.feedCore(f, false, originFn, nil)
}

func (a *ChunkAssembler) feedCore(
	f Frame,
	initialOriginVerified bool,
	originFn func(outer Frame, chunk0Data string) (verifiedOwn bool, provenForeign bool),
	outVerified *bool,
) (assembled Frame, handled bool, completed bool, err error) {
	if strings.TrimSpace(f.Type) != "_chunked_frame" {
		return Frame{}, false, false, nil
	}

	obj := extractFrameMap(f)
	chunkID := firstMapString(obj, "chunk_id", "chunkId", "id")
	totalChunks := firstMapInt(obj, "total_chunks", "totalChunks")
	chunkIndex := firstMapInt(obj, "chunk_index", "chunkIndex")
	data, _ := obj["data"].(string)

	if chunkID == "" || totalChunks <= 0 || totalChunks > maxChunkCount || chunkIndex < 0 || chunkIndex >= totalChunks {
		return Frame{}, true, false, fmt.Errorf("invalid _chunked_frame metadata chunk_id=%q index=%d total=%d", chunkID, chunkIndex, totalChunks)
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	now := time.Now()
	a.pruneExpiredLocked(now)

	entry, ok := a.entries[chunkID]
	originVerified := initialOriginVerified
	if originFn != nil {
		chunk0 := ""
		if chunkIndex == 0 {
			chunk0 = data
		} else if ok {
			chunk0 = entry.chunks[0]
		}
		verifiedOwn, provenForeign := originFn(f, chunk0)
		if provenForeign {
			if ok {
				a.totalBytes -= entry.bytes
				delete(a.entries, chunkID)
				a.removeOrderLocked(chunkID)
			}
			return Frame{}, true, false, nil
		}
		originVerified = verifiedOwn
	}
	if ok && entry != nil && entry.originVerified {
		originVerified = true
	}
	if outVerified != nil {
		*outVerified = originVerified
	}

	if len(data) > maxChunkAssemblyBytes {
		if ok && entry != nil {
			a.totalBytes -= entry.bytes
			delete(a.entries, chunkID)
			a.removeOrderLocked(chunkID)
		}
		return Frame{}, true, false, fmt.Errorf("_chunked_frame %s exceeds max assembly size (%d bytes)", chunkID, maxChunkAssemblyBytes)
	}
	if ok && entry != nil && entry.total != totalChunks {
		a.totalBytes -= entry.bytes
		delete(a.entries, chunkID)
		a.removeOrderLocked(chunkID)
		return Frame{}, true, false, fmt.Errorf("inconsistent total_chunks for %s: %d vs %d", chunkID, entry.total, totalChunks)
	}

	// Precheck global byte-budget feasibility before evicting any slot so a rejected chunk
	// never destroys existing verified or unverified assemblies.
	prevLen := 0
	curEntryBytes := 0
	if ok && entry != nil {
		prevLen = len(entry.chunks[chunkIndex])
		curEntryBytes = entry.bytes
	}
	delta := len(data) - prevLen
	evictable := 0
	if originVerified {
		for _, cid := range a.order {
			if cid == chunkID {
				continue
			}
			if cand := a.entries[cid]; cand != nil && !cand.originVerified {
				evictable += cand.bytes
			}
		}
	}
	if curEntryBytes+delta > maxChunkAssemblyBytes || a.totalBytes+delta-evictable > maxChunkAssemblyBytes {
		if ok && entry != nil {
			a.totalBytes -= entry.bytes
			delete(a.entries, chunkID)
			a.removeOrderLocked(chunkID)
		}
		return Frame{}, true, false, fmt.Errorf("_chunked_frame %s exceeds max assembly size (%d bytes)", chunkID, maxChunkAssemblyBytes)
	}

	if !ok {
		if len(a.entries) >= maxChunkAssemblies && len(a.order) > 0 {
			// Prefer evicting the oldest unverified broadcast fragment before any verified own assembly.
			victimIdx := -1
			for idx, cid := range a.order {
				if cand := a.entries[cid]; cand != nil && !cand.originVerified {
					victimIdx = idx
					break
				}
			}
			if victimIdx < 0 {
				if !originVerified {
					// All slots hold verified own assemblies: ignore incoming unverified fragment.
					return Frame{}, true, false, nil
				}
				victimIdx = 0
			}
			oldest := a.order[victimIdx]
			copy(a.order[victimIdx:], a.order[victimIdx+1:])
			a.order[len(a.order)-1] = ""
			a.order = a.order[:len(a.order)-1]
			if old := a.entries[oldest]; old != nil {
				a.totalBytes -= old.bytes
			}
			delete(a.entries, oldest)
		}
		entry = &chunkEntry{
			total:          totalChunks,
			createdAt:      now,
			originVerified: originVerified,
			chunks:         make(map[int]string, totalChunks),
		}
		a.entries[chunkID] = entry
		a.order = append(a.order, chunkID)
	} else if originVerified {
		entry.originVerified = true
	}

	if originVerified && entry.bytes+delta <= maxChunkAssemblyBytes && a.totalBytes+delta > maxChunkAssemblyBytes {
		// Evict oldest unverified broadcast fragments (excluding this assembly) before rejecting
		// a verified own-session chunk under shared byte-budget pressure.
		for i := 0; i < len(a.order) && a.totalBytes+delta > maxChunkAssemblyBytes; {
			cid := a.order[i]
			if cid == chunkID {
				i++
				continue
			}
			cand := a.entries[cid]
			if cand != nil && !cand.originVerified {
				a.totalBytes -= cand.bytes
				delete(a.entries, cid)
				copy(a.order[i:], a.order[i+1:])
				a.order[len(a.order)-1] = ""
				a.order = a.order[:len(a.order)-1]
				continue
			}
			i++
		}
	}
	if entry.bytes+delta > maxChunkAssemblyBytes || a.totalBytes+delta > maxChunkAssemblyBytes {
		a.totalBytes -= entry.bytes
		delete(a.entries, chunkID)
		a.removeOrderLocked(chunkID)
		return Frame{}, true, false, fmt.Errorf("_chunked_frame %s exceeds max assembly size (%d bytes)", chunkID, maxChunkAssemblyBytes)
	}
	entry.chunks[chunkIndex] = data
	entry.bytes += delta
	a.totalBytes += delta
	if len(entry.chunks) < entry.total {
		return Frame{}, true, false, nil
	}

	var buf bytes.Buffer
	for i := 0; i < entry.total; i++ {
		part, exists := entry.chunks[i]
		if !exists {
			return Frame{}, true, false, fmt.Errorf("missing chunk %d/%d for %s", i, entry.total, chunkID)
		}
		buf.WriteString(part)
	}
	a.totalBytes -= entry.bytes
	delete(a.entries, chunkID)
	a.removeOrderLocked(chunkID)

	rawBytes := buf.Bytes()
	var full Frame
	if err := json.Unmarshal(rawBytes, &full); err != nil {
		return Frame{}, true, true, fmt.Errorf("unmarshal assembled chunk %s: %w", chunkID, err)
	}
	full.Raw = append(json.RawMessage(nil), rawBytes...)
	return full, true, true, nil
}

// scanChunkEnvelopeStrings extracts frame-routing string keys from the first <=4096 bytes
// of a possibly-truncated JSON chunk payload while tracking brace depth, parent scope kind,
// and up to maxRoutingUnwrapDepth layers of stringified JSON objects (`_quickwork`, `_sncs`,
// `_acp`, `arguments`). Nested business keys inside user/tool payload maps (`arguments.thread_id`,
// `arguments.outpost_id`) and non-root `type` keys are ignored.
type envelopeScopeKind uint8

const (
	scopeNone envelopeScopeKind = iota
	scopeRoot
	scopeQuickwork
	scopeSNCS
	scopeACP
)

func scanChunkEnvelopeStrings(prefix string) map[string]string {
	out, _, _ := scanChunkEnvelope(prefix)
	return out
}

func scanChunkEnvelope(prefix string) (map[string]string, []string, []string) {
	out := make(map[string]string, 4)
	var chatThreads []string
	var offloadIDs []string
	firstOutpost := ""
	scanChunkEnvelopeStringsDepth(prefix, true, scopeRoot, 0, 0, out, &firstOutpost, &chatThreads, &offloadIDs)
	return out, chatThreads, offloadIDs
}

func scanChunkEnvelopeStringsDepth(prefix string, isOuterRaw bool, initScope envelopeScopeKind, initArgDepth int, unwrapDepth int, out map[string]string, firstOutpost *string, chatThreads *[]string, offloadIDs *[]string) {
	if unwrapDepth > maxRoutingUnwrapDepth || len(prefix) == 0 {
		return
	}
	if len(prefix) > 4096 {
		prefix = prefix[:4096]
	}
	type frameCtx struct {
		isObj     bool
		parentKey string
		lastKey   string
		expectVal bool
		scope     envelopeScopeKind
		argDepth  int
	}
	isArgContainer := func(k string) bool {
		return k == "arguments" || k == "params" || k == "input" || k == "parameters"
	}
	recordScopedKV := func(scope envelopeScopeKind, k, s string) {
		if scope == scopeNone || s == "" {
			return
		}
		switch k {
		case "type":
			if scope != scopeRoot {
				return
			}
			if _, exists := out[k]; !exists {
				out[k] = s
			}
		case "outpost_id", "outpostId":
			if *firstOutpost == "" {
				*firstOutpost = s
			} else if *firstOutpost != s {
				out["__outpost_conflict__"] = "1"
			}
			if _, exists := out[k]; !exists {
				out[k] = s
			}
		case "offloadSessionId", "offload_session_id":
			if offloadIDs != nil {
				*offloadIDs = append(*offloadIDs, s)
			}
			if _, exists := out[k]; !exists {
				out[k] = s
			}
		case "sessionId", "session_id":
			switch scope {
			case scopeQuickwork:
				if offloadIDs != nil {
					*offloadIDs = append(*offloadIDs, s)
				}
				if _, exists := out["offloadSessionId"]; !exists {
					out["offloadSessionId"] = s
				}
			case scopeRoot, scopeACP:
				if chatThreads != nil {
					*chatThreads = append(*chatThreads, s)
				}
				if _, exists := out[k]; !exists {
					out[k] = s
				}
			case scopeSNCS:
				// Connector session IDs are intentionally excluded from chat thread ownership checks.
			}
		case "thread_id", "threadId", "root_session_id", "rootSessionId":
			if scope == scopeRoot || scope == scopeACP || scope == scopeSNCS {
				if chatThreads != nil {
					*chatThreads = append(*chatThreads, s)
				}
				if _, exists := out[k]; !exists {
					out[k] = s
				}
			}
		}
	}
	unescapeTruncatedJSONStringPrefix := func(raw string) string {
		var b strings.Builder
		b.Grow(len(raw))
		for i := 0; i < len(raw); i++ {
			c := raw[i]
			if c != '\\' {
				b.WriteByte(c)
				continue
			}
			if i+1 >= len(raw) {
				break
			}
			i++
			switch raw[i] {
			case '"', '\\', '/':
				b.WriteByte(raw[i])
			case 'b':
				b.WriteByte('\b')
			case 'f':
				b.WriteByte('\f')
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case 'u':
				if i+4 < len(raw) {
					u1, err := strconv.ParseUint(raw[i+1:i+5], 16, 32)
					if err == nil {
						r1 := rune(u1)
						if utf16.IsSurrogate(r1) {
							if r1 >= 0xD800 && r1 <= 0xDBFF {
								remAfter := raw[i+5:]
								if len(remAfter) >= 6 && remAfter[0] == '\\' && remAfter[1] == 'u' {
									if u2, err2 := strconv.ParseUint(remAfter[2:6], 16, 32); err2 == nil && rune(u2) >= 0xDC00 && rune(u2) <= 0xDFFF {
										b.WriteRune(utf16.DecodeRune(r1, rune(u2)))
										i += 10
										continue
									}
									b.WriteRune(utf8.RuneError)
									i += 4
									continue
								}
								if len(remAfter) < 6 && (len(remAfter) == 0 || (remAfter[0] == '\\' && (len(remAfter) == 1 || remAfter[1] == 'u'))) {
									// Truncated surrogate pair straddling the 4096 B window boundary.
									return b.String()
								}
							}
							b.WriteRune(utf8.RuneError)
						} else {
							b.WriteRune(r1)
						}
					}
					i += 4
				} else {
					return b.String()
				}
			default:
				b.WriteByte(raw[i])
			}
		}
		return b.String()
	}

	readJSONString := func(pos int) (val string, nextPos int, ok bool) {
		if pos >= len(prefix) || prefix[pos] != '"' {
			return "", pos, false
		}
		start := pos
		pos++
		escaped := false
		for pos < len(prefix) {
			ch := prefix[pos]
			pos++
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == '"' {
				var decoded string
				if json.Unmarshal([]byte(prefix[start:pos]), &decoded) == nil {
					return strings.TrimSpace(decoded), pos, true
				}
				return strings.TrimSpace(prefix[start+1 : pos-1]), pos, true
			}
		}
		return "", len(prefix), false
	}

	var stack []frameCtx
	i := 0
	for i < len(prefix) {
		ch := prefix[i]
		switch ch {
		case ' ', '\t', '\r', '\n':
			i++
		case '{':
			if len(stack) == 0 {
				stack = append(stack, frameCtx{isObj: true, scope: initScope, argDepth: initArgDepth})
				i++
				continue
			}
			parent := stack[len(stack)-1]
			parentKey := ""
			childScope := scopeNone
			nextArgDepth := 0
			if parent.isObj && parent.expectVal {
				parentKey = parent.lastKey
				parentAllowed := parent.scope != scopeNone
				switch {
				case strings.EqualFold(parentKey, "payload") && isOuterRaw && len(stack) == 1 && unwrapDepth == 0:
					childScope = scopeRoot
				case parentKey == "_sncs" && parentAllowed && len(stack) <= 6:
					childScope = scopeSNCS
				case parentKey == "_acp" && parentAllowed && len(stack) <= 6:
					childScope = scopeACP
				case parentKey == "_quickwork" && (parentAllowed || parent.argDepth > 0) && len(stack) <= 8:
					childScope = scopeQuickwork
				case isArgContainer(parentKey) && (parentAllowed || (parent.argDepth > 0 && parent.argDepth < 3)) && len(stack) <= 8:
					nextArgDepth = parent.argDepth + 1
				}
				stack[len(stack)-1].expectVal = false
			}
			stack = append(stack, frameCtx{isObj: true, parentKey: parentKey, scope: childScope, argDepth: nextArgDepth})
			i++
		case '[':
			if len(stack) > 0 && stack[len(stack)-1].isObj && stack[len(stack)-1].expectVal {
				stack[len(stack)-1].expectVal = false
			}
			stack = append(stack, frameCtx{isObj: false})
			i++
		case '}':
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			i++
		case ']':
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			i++
		case ':':
			if len(stack) > 0 && stack[len(stack)-1].isObj {
				stack[len(stack)-1].expectVal = true
			}
			i++
		case ',':
			if len(stack) > 0 && stack[len(stack)-1].isObj {
				stack[len(stack)-1].expectVal = false
				stack[len(stack)-1].lastKey = ""
			}
			i++
		case '"':
			s, next, ok := readJSONString(i)
			if !ok {
				// Best-effort scan of truncated stringified routable containers straddling the 4096 B window.
				if len(stack) > 0 && stack[len(stack)-1].isObj && stack[len(stack)-1].expectVal {
					top := stack[len(stack)-1]
					k := top.lastKey
					parentAllowed := top.scope != scopeNone
					var (
						childScope envelopeScopeKind
						childArg   int
						routable   bool
					)
					switch {
					case strings.EqualFold(k, "payload") && isOuterRaw && len(stack) == 1 && unwrapDepth == 0:
						childScope, routable = scopeRoot, true
					case k == "_sncs" && parentAllowed && len(stack) <= 6:
						childScope, routable = scopeSNCS, true
					case k == "_acp" && parentAllowed && len(stack) <= 6:
						childScope, routable = scopeACP, true
					case k == "_quickwork" && (parentAllowed || top.argDepth > 0) && len(stack) <= 8:
						childScope, routable = scopeQuickwork, true
					case isArgContainer(k) && (parentAllowed || (top.argDepth > 0 && top.argDepth < 3)) && len(stack) <= 8:
						childScope, childArg, routable = scopeNone, top.argDepth+1, true
					}
					if routable && i+1 < len(prefix) {
						dec := strings.TrimSpace(unescapeTruncatedJSONStringPrefix(prefix[i+1:]))
						if strings.HasPrefix(dec, "{") {
							if unwrapDepth >= maxRoutingUnwrapDepth {
								out["__unwrap_overflow__"] = "1"
							} else {
								scanChunkEnvelopeStringsDepth(dec, false, childScope, childArg, unwrapDepth+1, out, firstOutpost, chatThreads, offloadIDs)
							}
						}
					}
				}
				return
			}
			if len(stack) > 0 && stack[len(stack)-1].isObj {
				top := &stack[len(stack)-1]
				if !top.expectVal {
					top.lastKey = s
				} else {
					k := top.lastKey
					parentAllowed := top.scope != scopeNone
					if strings.HasPrefix(s, "{") {
						var (
							childScope envelopeScopeKind
							childArg   int
							routable   bool
						)
						switch {
						case strings.EqualFold(k, "payload") && isOuterRaw && len(stack) == 1 && unwrapDepth == 0:
							childScope, routable = scopeRoot, true
						case k == "_sncs" && parentAllowed && len(stack) <= 6:
							childScope, routable = scopeSNCS, true
						case k == "_acp" && parentAllowed && len(stack) <= 6:
							childScope, routable = scopeACP, true
						case k == "_quickwork" && (parentAllowed || top.argDepth > 0) && len(stack) <= 8:
							childScope, routable = scopeQuickwork, true
						case isArgContainer(k) && (parentAllowed || (top.argDepth > 0 && top.argDepth < 3)) && len(stack) <= 8:
							childScope, childArg, routable = scopeNone, top.argDepth+1, true
						}
						if routable {
							if unwrapDepth >= maxRoutingUnwrapDepth {
								out["__unwrap_overflow__"] = "1"
							} else {
								scanChunkEnvelopeStringsDepth(s, false, childScope, childArg, unwrapDepth+1, out, firstOutpost, chatThreads, offloadIDs)
							}
						} else if parentAllowed && s != "" {
							recordScopedKV(top.scope, k, s)
						}
					} else if parentAllowed && s != "" {
						recordScopedKV(top.scope, k, s)
					}
					top.expectVal = false
				}
			}
			i = next
		default:
			i++
		}
	}
}

func isStreamingContentFrameType(ft string) bool {
	switch strings.ToLower(strings.TrimSpace(ft)) {
	case "text_delta", "text_complete", "thinking_delta", "thought_delta", "reasoning_delta", "content_block_delta", "message_start", "message_delta", "tool_start", "tool_arguments", "tool_progress":
		return true
	default:
		return false
	}
}

// ClassifyChunkOrigin determines whether an incoming `_chunked_frame` belongs to the active
// session (verifiedOwn) or is provably from a sibling session/outpost (provenForeign),
// inspecting both outer envelope metadata and up to the first 4096 bytes of chunk 0's inner JSON
// envelope (never returning verifiedOwn before inspecting chunk0Data for conflicts).
func ClassifyChunkOrigin(
	outer Frame,
	chunk0Data string,
	ownThreads map[string]struct{},
	ownOutpost string,
	dedicatedOutpost bool,
) (verifiedOwn bool, provenForeign bool) {
	ownOut := strings.TrimSpace(ownOutpost)
	outerIDs := collectAllFrameOutpostIDs(outer)
	outerOutMatched := false
	if len(outerIDs) > 0 {
		for _, oid := range outerIDs {
			if ownOut == "" || oid != ownOut {
				return false, true
			}
		}
		outerOutMatched = true
	}
	// Only inspect explicit chat thread/session IDs (strictly excluding `_sncs.sessionId` and
	// `_acp.acp_session_id` via collectExplicitChatThreadIDs).
	outerExplicitThreads := collectExplicitChatThreadIDs(outer)
	outerSessMatched := false
	if len(ownThreads) > 0 && len(outerExplicitThreads) > 0 {
		for _, tid := range outerExplicitThreads {
			if _, ok := ownThreads[tid]; !ok {
				return false, true
			}
		}
		outerSessMatched = true
	}

	if chunk0Data == "" {
		if outerSessMatched || (outerOutMatched && len(ownThreads) == 0 && ownOut != "") {
			return true, false
		}
		if len(ownThreads) == 0 && ownOut == "" {
			return true, false
		}
		return false, false
	}

	prefix := chunk0Data
	if len(prefix) > 4096 {
		prefix = prefix[:4096]
	}
	env, chatThreads, offloadIDs := scanChunkEnvelope(prefix)
	if env["__outpost_conflict__"] != "" {
		return false, true
	}
	sawMatchedOutpost := false
	for _, okKey := range []string{"outpost_id", "outpostId"} {
		if outID := env[okKey]; outID != "" {
			if ownOut == "" || outID != ownOut {
				return false, true
			}
			sawMatchedOutpost = true
		}
	}
	hasChatThreadKey := false
	chatThreadMatched := false
	hasForeignChatThread := false
	distinctChat := make(map[string]struct{}, len(chatThreads))
	for _, tid := range chatThreads {
		if tid == "" {
			continue
		}
		hasChatThreadKey = true
		distinctChat[tid] = struct{}{}
		if len(ownThreads) > 0 {
			if _, match := ownThreads[tid]; match {
				chatThreadMatched = true
			} else {
				hasForeignChatThread = true
			}
		} else if ownOut == "" {
			chatThreadMatched = true
		}
	}
	if len(distinctChat) > 1 && hasForeignChatThread {
		// True multi-source / conflicting chat thread IDs inside chunk0: on dedicated
		// native_outpost sockets defer verification until reassembly; on non-dedicated
		// sockets reject immediately as provenForeign.
		if dedicatedOutpost && ownOut != "" {
			return false, false
		}
		return false, true
	}
	hasOffloadKey := false
	offloadMatched := false
	hasForeignOffload := false
	distinctOffload := make(map[string]struct{}, len(offloadIDs))
	for _, oid := range offloadIDs {
		if oid == "" {
			continue
		}
		hasOffloadKey = true
		distinctOffload[oid] = struct{}{}
		if len(ownThreads) > 0 {
			if _, match := ownThreads[oid]; match {
				offloadMatched = true
			} else {
				hasForeignOffload = true
			}
		} else if ownOut == "" {
			offloadMatched = true
		}
	}
	if len(distinctOffload) > 1 && hasForeignOffload {
		if dedicatedOutpost && ownOut != "" {
			return false, false
		}
		return false, true
	}
	envSessMatched := chatThreadMatched || offloadMatched
	if hasChatThreadKey && !chatThreadMatched {
		// On a dedicated native_outpost socket, defer final ownership verification until the
		// frame finishes reassembly when no matching outpost_id was seen in chunk0 itself
		// (never mark an unverified frame originVerified=true on outerOutMatched alone or
		// when unwrap depth overflowed).
		if dedicatedOutpost && ownOut != "" {
			if env["__unwrap_overflow__"] == "" && sawMatchedOutpost {
				return true, false
			}
			return false, false
		}
		// Non-dedicated socket: an explicit conflicting chat thread_id must never be masked
		// by outerSessMatched.
		return false, true
	}
	if hasOffloadKey && !offloadMatched && !chatThreadMatched && !outerSessMatched && !sawMatchedOutpost {
		if (dedicatedOutpost || outerOutMatched) && ownOut != "" {
			return false, false
		}
		return false, true
	}
	if env["__unwrap_overflow__"] != "" {
		return false, false
	}
	if sawMatchedOutpost && dedicatedOutpost {
		return true, false
	}
	if envSessMatched || outerSessMatched || (sawMatchedOutpost && ownOut != "") || (outerOutMatched && len(ownThreads) == 0 && ownOut != "") {
		return true, false
	}
	if innerType := env["type"]; innerType != "" && isStreamingContentFrameType(innerType) {
		return true, false
	}
	if len(ownThreads) == 0 && ownOut == "" {
		return true, false
	}
	// When session ownership filters are active and chunk 0 did not reveal a matching
	// thread/outpost identifier within the prefix window, defer verification until reassembly.
	return false, false
}

// FeedWithOriginCheckDetailed behaves like FeedWithOriginCheck and also reports whether
// the failing chunk assembly was verified to belong to this connection.
func (a *ChunkAssembler) FeedWithOriginCheckDetailed(
	f Frame,
	originFn func(outer Frame, chunk0Data string) (verifiedOwn bool, provenForeign bool),
) (assembled Frame, handled bool, completed bool, err error, originVerified bool) {
	var verified bool
	assembled, handled, completed, err = a.feedCore(f, false, originFn, &verified)
	return assembled, handled, completed, err, verified
}

func (a *ChunkAssembler) removeOrderLocked(chunkID string) {
	for i, id := range a.order {
		if id == chunkID {
			copy(a.order[i:], a.order[i+1:])
			a.order[len(a.order)-1] = ""
			a.order = a.order[:len(a.order)-1]
			return
		}
	}
}

func parseNestedJSONObjectTracked(raw any) (map[string]any, bool) {
	switch x := raw.(type) {
	case map[string]any:
		return x, false
	case string:
		trimmed := strings.TrimSpace(x)
		if trimmed == "" || !strings.HasPrefix(trimmed, "{") {
			return nil, false
		}
		var m map[string]any
		if json.Unmarshal([]byte(trimmed), &m) == nil {
			return m, true
		}
	}
	return nil, false
}

func parseNestedJSONObject(raw any) map[string]any {
	m, _ := parseNestedJSONObjectTracked(raw)
	return m
}

func parseNestedJSONObjectPayload(raw json.RawMessage) map[string]any {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil
	}
	if trimmed[0] == '{' {
		var m map[string]any
		if json.Unmarshal(trimmed, &m) == nil {
			return m
		}
		return nil
	}
	if trimmed[0] == '"' {
		var s string
		if json.Unmarshal(trimmed, &s) == nil {
			return parseNestedJSONObject(s)
		}
	}
	return nil
}

// extractNestedQuickworkMeta searches top-level, `_sncs`, `_acp`, and up to 3 nested
// `arguments`/`params`/`input`/`parameters` containers (bounded by maxRoutingUnwrapDepth
// stringified JSON unwraps) for `_quickwork` ownership fields. Bare
// `offload_session_id`/`offloadSessionId`/`outpost_id`/`outpostId` are read strictly at argDepth 0
// so business fields inside tool arguments never trigger foreign-frame rejection.
func extractNestedQuickworkMeta(obj map[string]any) (offloadSessID, outpostID string) {
	return extractNestedQuickworkMetaWithDepth(obj, 0)
}

func extractNestedQuickworkMetaWithDepth(obj map[string]any, initUnwrapDepth int) (offloadSessID, outpostID string) {
	if len(obj) == 0 {
		return "", ""
	}
	var walk func(cur map[string]any, argDepth, unwrapDepth int)
	walk = func(cur map[string]any, argDepth, unwrapDepth int) {
		if len(cur) == 0 || unwrapDepth > maxRoutingUnwrapDepth || (offloadSessID != "" && outpostID != "") {
			return
		}
		if qw, wasStr := parseNestedJSONObjectTracked(cur["_quickwork"]); qw != nil && (!wasStr || unwrapDepth < maxRoutingUnwrapDepth) {
			if offloadSessID == "" {
				offloadSessID = firstMapString(qw, "offloadSessionId", "offload_session_id", "sessionId", "session_id")
			}
			if outpostID == "" {
				outpostID = firstMapString(qw, "outpostId", "outpost_id")
			}
		}
		if argDepth == 0 {
			if offloadSessID == "" {
				offloadSessID = firstMapString(cur, "offload_session_id", "offloadSessionId")
			}
			if outpostID == "" {
				outpostID = firstMapString(cur, "outpost_id", "outpostId")
			}
			for _, envKey := range []string{"_sncs", "_acp"} {
				if sub, wasStr := parseNestedJSONObjectTracked(cur[envKey]); sub != nil {
					nextUnwrap := unwrapDepth
					if wasStr {
						if unwrapDepth >= maxRoutingUnwrapDepth {
							continue
						}
						nextUnwrap++
					}
					walk(sub, 0, nextUnwrap)
				}
			}
		}
		if argDepth >= 3 || (offloadSessID != "" && outpostID != "") {
			return
		}
		for _, k := range []string{"arguments", "params", "input", "parameters"} {
			if sub, wasStr := parseNestedJSONObjectTracked(cur[k]); sub != nil {
				nextUnwrap := unwrapDepth
				if wasStr {
					if unwrapDepth >= maxRoutingUnwrapDepth {
						continue
					}
					nextUnwrap++
				}
				walk(sub, argDepth+1, nextUnwrap)
			}
		}
	}
	walk(obj, 0, initUnwrapDepth)
	return strings.TrimSpace(offloadSessID), strings.TrimSpace(outpostID)
}

const (
	maxRoutingUnwrapDepth     = 5
	maxTotalStringUnwrapBytes = maxRoutingUnwrapDepth * 64 * 1024 * 1024
)

// scanRoutingTokens performs a single-pass, zero-copy streaming JSON token walk across r with
// bounded nesting/unwrap depth (unwrapDepth <= maxRoutingUnwrapDepth), a shared 320 MiB
// frame-wide string-unwrap budget (with fail-closed budgetExhausted reporting), and early
// bool termination when onToolName returns true.
func scanRoutingTokens(
	r io.Reader,
	isOuterRaw bool,
	initDirect, initConnector, initTool bool,
	initArgDepth int,
	unwrapDepth int,
	remBudget *int,
	budgetExhausted *bool,
	onOutpost func(string),
	onToolName func(string) bool,
) bool {
	return scanRoutingTokensWithCoverage(r, nil, nil, nil, isOuterRaw, initDirect, initConnector, initTool, initArgDepth, unwrapDepth, remBudget, budgetExhausted, onOutpost, onToolName)
}

func scanRoutingTokensWithCoverage(
	r io.Reader,
	rawSlice []byte,
	expectedPayload []byte,
	rawCoveredPayload *bool,
	isOuterRaw bool,
	initDirect, initConnector, initTool bool,
	initArgDepth int,
	unwrapDepth int,
	remBudget *int,
	budgetExhausted *bool,
	onOutpost func(string),
	onToolName func(string) bool,
) bool {
	if unwrapDepth > maxRoutingUnwrapDepth {
		return false
	}
	type tokScope struct {
		isObj          bool
		expectKey      bool
		key            string
		allowDirect    bool
		allowConnector bool
		allowToolName  bool
		argDepth       int
	}
	isArgContainer := func(k string) bool {
		return k == "arguments" || k == "params" || k == "input" || k == "parameters"
	}
	isNameKey := func(k string, allowConnector, allowTool bool) bool {
		switch k {
		case "tool_name", "toolName", "name", "action_id", "actionId":
			return allowTool
		case "connector_id", "connectorId":
			return allowConnector
		default:
			return false
		}
	}
	childScopeForKey := func(parent tokScope, key string, stackLen int) (allowDirect, allowConnector, allowTool bool, argDepth int, shouldUnwrap bool) {
		switch {
		case strings.EqualFold(key, "payload") && isOuterRaw && stackLen == 1 && unwrapDepth == 0:
			return true, true, true, 0, true
		case (key == "_sncs" || key == "_acp") && parent.allowDirect && stackLen <= 6:
			return true, true, true, 0, true
		case key == "_quickwork" && (parent.allowDirect || (parent.argDepth > 0 && parent.argDepth <= 3)) && stackLen <= 8:
			return true, false, false, 0, true
		case isArgContainer(key) && (parent.allowDirect || (parent.argDepth > 0 && parent.argDepth < 3)) && stackLen <= 8:
			nd := parent.argDepth + 1
			return false, false, nd <= 2, nd, true
		default:
			return false, false, false, 0, false
		}
	}

	trackCoverage := rawCoveredPayload != nil && len(rawSlice) > 0 && len(expectedPayload) > 0 && isOuterRaw && unwrapDepth == 0
	topPayloadCount := 0
	topPayloadMatched := false
	capturingPayload := false
	captureValStart := 0
	captureDepth := 0
	pendingTopPayload := false

	dec := json.NewDecoder(r)
	var stack []tokScope
	for {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{':
				if len(stack) == 0 {
					stack = append(stack, tokScope{
						isObj:          true,
						expectKey:      true,
						allowDirect:    initDirect,
						allowConnector: initConnector,
						allowToolName:  initTool,
						argDepth:       initArgDepth,
					})
					continue
				}
				top := &stack[len(stack)-1]
				if pendingTopPayload {
					pendingTopPayload = false
					capturingPayload = true
					captureDepth = len(stack)
				}
				var ad, ac, at bool
				var nextArg int
				if top.isObj {
					ad, ac, at, nextArg, _ = childScopeForKey(*top, top.key, len(stack))
					top.key = ""
					top.expectKey = true
				}
				stack = append(stack, tokScope{
					isObj:          true,
					expectKey:      true,
					allowDirect:    ad,
					allowConnector: ac,
					allowToolName:  at,
					argDepth:       nextArg,
				})
			case '[':
				if pendingTopPayload {
					pendingTopPayload = false
				}
				if len(stack) > 0 && stack[len(stack)-1].isObj {
					stack[len(stack)-1].key = ""
					stack[len(stack)-1].expectKey = true
				}
				stack = append(stack, tokScope{isObj: false})
			case '}', ']':
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
				if capturingPayload && len(stack) == captureDepth {
					valEnd := int(dec.InputOffset())
					if captureValStart >= 0 && valEnd <= len(rawSlice) && captureValStart <= valEnd {
						topPayloadMatched = bytes.Equal(bytes.TrimSpace(rawSlice[captureValStart:valEnd]), expectedPayload)
					}
					capturingPayload = false
				}
				if len(stack) == 0 {
					if trackCoverage && (budgetExhausted == nil || !*budgetExhausted) && topPayloadCount == 1 && topPayloadMatched && len(bytes.TrimSpace(rawSlice[int(dec.InputOffset()):])) == 0 {
						*rawCoveredPayload = true
					}
					return false
				}
			}
			continue
		}
		if len(stack) == 0 {
			return false
		}
		top := &stack[len(stack)-1]
		if !top.isObj {
			continue
		}
		if top.expectKey {
			if k, ok := tok.(string); ok {
				top.key = k
				if trackCoverage && len(stack) == 1 && strings.EqualFold(k, "payload") {
					topPayloadCount++
					pendingTopPayload = true
					off := int(dec.InputOffset())
					for off < len(rawSlice) && (rawSlice[off] == ' ' || rawSlice[off] == '\t' || rawSlice[off] == '\r' || rawSlice[off] == '\n') {
						off++
					}
					if off < len(rawSlice) && rawSlice[off] == ':' {
						off++
					}
					for off < len(rawSlice) && (rawSlice[off] == ' ' || rawSlice[off] == '\t' || rawSlice[off] == '\r' || rawSlice[off] == '\n') {
						off++
					}
					captureValStart = off
				}
			} else {
				top.key = ""
			}
			top.expectKey = false
			continue
		}
		k := top.key
		top.key = ""
		top.expectKey = true
		if pendingTopPayload {
			pendingTopPayload = false
			valEnd := int(dec.InputOffset())
			if captureValStart >= 0 && valEnd <= len(rawSlice) && captureValStart <= valEnd {
				topPayloadMatched = bytes.Equal(bytes.TrimSpace(rawSlice[captureValStart:valEnd]), expectedPayload)
			}
		}
		s, isStr := tok.(string)
		if !isStr || s == "" {
			continue
		}
		if onOutpost != nil && top.allowDirect && (k == "outpost_id" || k == "outpostId") {
			onOutpost(s)
		}
		if onToolName != nil && isNameKey(k, top.allowConnector, top.allowToolName) {
			if onToolName(s) {
				return true
			}
		}
		if ad, ac, at, nextArg, shouldUnwrap := childScopeForKey(*top, k, len(stack)); shouldUnwrap {
			trimmed := strings.TrimSpace(s)
			if strings.HasPrefix(trimmed, "{") {
				if unwrapDepth >= maxRoutingUnwrapDepth || (remBudget != nil && *remBudget < len(s)) {
					if remBudget != nil {
						*remBudget = 0
					}
					if budgetExhausted != nil {
						*budgetExhausted = true
					}
					return true
				}
				if remBudget != nil {
					*remBudget -= len(s)
				}
				subOuter := strings.EqualFold(k, "payload") && isOuterRaw && len(stack) == 1 && unwrapDepth == 0
				if scanRoutingTokens(strings.NewReader(trimmed), subOuter, ad, ac, at, nextArg, unwrapDepth+1, remBudget, budgetExhausted, onOutpost, onToolName) {
					return true
				}
			}
		}
	}
}

func scanFramePayloadTokens(
	pl []byte,
	budget *int,
	exhausted *bool,
	onOutpost func(string),
	onToolName func(string) bool,
) bool {
	if *exhausted || len(pl) == 0 {
		return false
	}
	if pl[0] == '{' {
		return scanRoutingTokens(bytes.NewReader(pl), false, true, true, true, 0, 0, budget, exhausted, onOutpost, onToolName)
	}
	if pl[0] == '"' {
		var s string
		if json.Unmarshal(pl, &s) == nil {
			trimmed := strings.TrimSpace(s)
			if strings.HasPrefix(trimmed, "{") {
				if *budget < len(s) {
					*budget = 0
					*exhausted = true
					return true
				}
				*budget -= len(s)
				return scanRoutingTokens(strings.NewReader(trimmed), false, true, true, true, 0, 1, budget, exhausted, onOutpost, onToolName)
			}
		}
	}
	return false
}

// collectAllFrameOutpostIDs performs lossless single-pass streaming token scanning across
// f.Raw and f.Payload (skipping redundant f.Payload rescans only when top-level payload in
// f.Raw matched f.Payload verbatim without error, and short-circuiting fail-closed on
// budget/unwrap-depth overflow).
func collectAllFrameOutpostIDs(f Frame) []string {
	var out []string
	add := func(s string) {
		if t := strings.TrimSpace(s); t != "" {
			out = append(out, t)
		}
	}
	budget := maxTotalStringUnwrapBytes
	exhausted := false
	rawCovered := false
	raw := bytes.TrimSpace(f.Raw)
	pl := bytes.TrimSpace(f.Payload)
	if len(raw) > 0 && raw[0] == '{' {
		scanRoutingTokensWithCoverage(bytes.NewReader(raw), raw, pl, &rawCovered, true, true, true, true, 0, 0, &budget, &exhausted, add, nil)
	}
	if !exhausted && !rawCovered {
		scanFramePayloadTokens(pl, &budget, &exhausted, add, nil)
	}
	if exhausted {
		out = append(out, "__budget_exhausted__")
	}
	return out
}

// FrameMatchesDedicatedOutpost reports whether f contains at least one outpost_id/outpostId
// across Raw, Payload, _sncs, _acp, and nested _quickwork containers and every single one
// matches ownOutpost without conflict.
func FrameMatchesDedicatedOutpost(f Frame, ownOutpost string) bool {
	own := strings.TrimSpace(ownOutpost)
	if own == "" {
		return false
	}
	ids := collectAllFrameOutpostIDs(f)
	if len(ids) == 0 {
		return false
	}
	for _, id := range ids {
		if id != own {
			return false
		}
	}
	return true
}

// HasAnyVirtualOutpostToolName reports whether any routing/tool-name field anywhere in
// f.Raw, f.Payload, _sncs, _acp, or nested params/arguments/input/parameters (argDepth <= 2,
// covering `_sncs.params.name`) identifies a virtual native_outpost MCP client tool.
func HasAnyVirtualOutpostToolName(f Frame) bool {
	found := false
	check := func(s string) bool {
		if IsVirtualOutpostToolName(s) {
			found = true
			return true
		}
		return false
	}
	budget := maxTotalStringUnwrapBytes
	exhausted := false
	rawCovered := false
	raw := bytes.TrimSpace(f.Raw)
	pl := bytes.TrimSpace(f.Payload)
	if len(raw) > 0 && raw[0] == '{' {
		scanRoutingTokensWithCoverage(bytes.NewReader(raw), raw, pl, &rawCovered, true, true, true, true, 0, 0, &budget, &exhausted, nil, check)
	}
	if !found && !exhausted && !rawCovered {
		scanFramePayloadTokens(pl, &budget, &exhausted, nil, check)
	}
	return found || exhausted
}

// ShouldAutoRefuseOnSessionlessSocket reports whether a session-less socket (Dial handshake
// or background agent WS publish) may safely auto-refuse an inbound blocking RPC frame
// without risking aborting a sibling active turn on a shared outpost.
func ShouldAutoRefuseOnSessionlessSocket(f Frame, ownOutpost string, isDedicatedOutpost bool) bool {
	ft := strings.ToLower(strings.TrimSpace(f.Type))
	if ft == "tool_call" {
		return false
	}
	if HasAnyVirtualOutpostToolName(f) {
		return false
	}
	if HasAnyForeignSessionIdentity(f, ownOutpost) {
		return false
	}
	return isDedicatedOutpost && strings.TrimSpace(ownOutpost) != "" && FrameMatchesDedicatedOutpost(f, ownOutpost)
}

// IsVirtualOutpostToolName reports whether a connector/tool name belongs strictly to a
// virtual `native_outpost` MCP client tool (`mcp__client_tools*`, `device_<hex>_tool__*`,
// or `tool__<16hex>_*`).
func IsVirtualOutpostToolName(name string) bool {
	ln := strings.ToLower(strings.TrimSpace(name))
	if ln == "" {
		return false
	}
	if ln == "mcp__client_tools" || strings.HasPrefix(ln, "mcp__client_tools") {
		return true
	}
	if strings.HasPrefix(ln, "device_") && strings.Contains(ln, "_tool__") {
		return true
	}
	if strings.HasPrefix(ln, "tool__") && len(ln) > 23 {
		hexPart := ln[6:22]
		if ln[22] == '_' {
			allHex := true
			for i := 0; i < len(hexPart); i++ {
				c := hexPart[i]
				if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
					allHex = false
					break
				}
			}
			if allHex {
				return true
			}
		}
	}
	if strings.HasPrefix(ln, "t_") && len(ln) > 11 && ln[10] == '_' {
		allHex := true
		for i := 2; i < 10; i++ {
			c := ln[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				allHex = false
				break
			}
		}
		if allHex && strings.Contains(ln[11:], "tool__") {
			return true
		}
	}
	return false
}

type frameSource struct {
	obj         map[string]any
	unwrapDepth int
}

// parseFrameSources decodes f.Raw in a single deterministic streaming pass (preserving wire
// order and every duplicate exact/case-folded `payload` or top-level routing key without map
// overwriting) plus f.Payload when not already covered verbatim by an identical raw entry.
func parseFrameSources(f Frame) []frameSource {
	var sources []frameSource
	var rawObj map[string]any
	var dupTopSources []frameSource
	var payloadSources []frameSource
	rawTrim := bytes.TrimSpace(f.Raw)
	plTrim := bytes.TrimSpace(f.Payload)
	plMatchedRaw := false
	if len(rawTrim) > 0 && rawTrim[0] == '{' {
		dec := json.NewDecoder(bytes.NewReader(rawTrim))
		if tok, err := dec.Token(); err == nil {
			if delim, ok := tok.(json.Delim); ok && delim == '{' {
				rawObj = make(map[string]any)
				for dec.More() {
					kTok, err := dec.Token()
					if err != nil {
						break
					}
					k, ok := kTok.(string)
					if !ok {
						break
					}
					var rawVal json.RawMessage
					if err := dec.Decode(&rawVal); err != nil {
						break
					}
					vt := bytes.TrimSpace(rawVal)
					if strings.EqualFold(k, "payload") {
						if len(plTrim) > 0 && bytes.Equal(vt, plTrim) {
							plMatchedRaw = true
						}
						if len(vt) == 0 {
							continue
						}
						if vt[0] == '{' {
							var m map[string]any
							if json.Unmarshal(vt, &m) == nil && len(m) > 0 {
								payloadSources = append(payloadSources, frameSource{obj: m, unwrapDepth: 0})
							}
						} else if vt[0] == '"' {
							var s string
							if json.Unmarshal(vt, &s) == nil {
								if m := parseNestedJSONObject(s); len(m) > 0 {
									payloadSources = append(payloadSources, frameSource{obj: m, unwrapDepth: 1})
								}
							}
						}
						continue
					}
					var v any
					if json.Unmarshal(vt, &v) != nil {
						continue
					}
					if _, exists := rawObj[k]; exists {
						dupTopSources = append(dupTopSources, frameSource{obj: map[string]any{k: v}, unwrapDepth: 0})
					} else {
						rawObj[k] = v
					}
				}
			}
		}
	}
	if len(rawObj) > 0 {
		sources = append(sources, frameSource{obj: rawObj, unwrapDepth: 0})
	}
	if len(dupTopSources) > 0 {
		sources = append(sources, dupTopSources...)
	}
	if len(payloadSources) > 0 {
		sources = append(sources, payloadSources...)
	}
	if len(plTrim) > 0 && !plMatchedRaw {
		if plTrim[0] == '{' {
			var m map[string]any
			if json.Unmarshal(plTrim, &m) == nil && len(m) > 0 {
				sources = append(sources, frameSource{obj: m, unwrapDepth: 0})
			}
		} else if plTrim[0] == '"' {
			var s string
			if json.Unmarshal(plTrim, &s) == nil {
				if m := parseNestedJSONObject(s); len(m) > 0 {
					sources = append(sources, frameSource{obj: m, unwrapDepth: 1})
				}
			}
		}
	}
	return sources
}

type envMetaNodeKind uint8

const (
	envNodeRoot envMetaNodeKind = iota
	envNodeACP
	envNodeSNCS
)

// walkEnvelopeMeta recursively walks root, `_acp`, and `_sncs` envelopes up to maxDepth.
// When includeConnectorSession is false, connector session IDs (`_sncs.sessionId`/`session_id`)
// and internal `_acp.acp_session_id`/`acpSessionId` are strictly excluded.
func walkEnvelopeMeta(
	m map[string]any,
	includeConnectorSession bool,
	maxDepth int,
	onThread func(string),
	onOutpost func(string),
	onConnector func(string),
) {
	var walk func(cur map[string]any, kind envMetaNodeKind, depth int)
	walk = func(cur map[string]any, kind envMetaNodeKind, depth int) {
		if len(cur) == 0 || depth > maxDepth {
			return
		}
		if onThread != nil {
			switch kind {
			case envNodeRoot, envNodeACP:
				for _, k := range []string{"thread_id", "threadId", "session_id", "sessionId", "root_session_id", "rootSessionId"} {
					if v := firstMapString(cur, k); v != "" {
						onThread(v)
					}
				}
				if includeConnectorSession {
					for _, k := range []string{"acp_session_id", "acpSessionId"} {
						if v := firstMapString(cur, k); v != "" {
							onThread(v)
						}
					}
				}
			case envNodeSNCS:
				if includeConnectorSession {
					for _, k := range []string{"sessionId", "session_id"} {
						if v := firstMapString(cur, k); v != "" {
							onThread(v)
						}
					}
				}
				for _, k := range []string{"thread_id", "threadId", "root_session_id", "rootSessionId"} {
					if v := firstMapString(cur, k); v != "" {
						onThread(v)
					}
				}
			}
		}
		if onOutpost != nil {
			if v := firstMapString(cur, "outpost_id", "outpostId"); v != "" {
				onOutpost(v)
			}
		}
		if onConnector != nil && (kind == envNodeRoot || kind == envNodeSNCS) {
			if v := firstMapString(cur, "connector_id", "connectorId"); v != "" {
				onConnector(v)
			}
		}
		if depth >= maxDepth {
			return
		}
		if subSNCS := parseNestedJSONObject(cur["_sncs"]); subSNCS != nil {
			walk(subSNCS, envNodeSNCS, depth+1)
		}
		if subACP := parseNestedJSONObject(cur["_acp"]); subACP != nil {
			walk(subACP, envNodeACP, depth+1)
		}
	}
	walk(m, envNodeRoot, 0)
}

func collectExplicitChatThreadIDsFromSources(f Frame, sources []frameSource) (threadIDs []string, firstOutpostID string) {
	addID := func(s string) {
		if t := strings.TrimSpace(s); t != "" {
			threadIDs = append(threadIDs, t)
		}
	}
	addOut := func(s string) {
		if firstOutpostID == "" {
			if t := strings.TrimSpace(s); t != "" {
				firstOutpostID = t
			}
		}
	}
	addID(f.ThreadID)
	addID(f.SessionID)
	for _, src := range sources {
		walkEnvelopeMeta(src.obj, false, 4, addID, addOut, nil)
		qwSess, qwOut := extractNestedQuickworkMetaWithDepth(src.obj, src.unwrapDepth)
		addID(qwSess)
		addOut(qwOut)
	}
	return threadIDs, firstOutpostID
}

func scanChatThreadTokensWithCoverage(
	r io.Reader,
	rawSlice []byte,
	expectedPayload []byte,
	rawCoveredPayload *bool,
	isOuterRaw bool,
	initKind envMetaNodeKind,
	initArgDepth int,
	unwrapDepth int,
	includeConnectorSession bool,
	remBudget *int,
	budgetExhausted *bool,
	addID func(string),
) {
	if unwrapDepth > maxRoutingUnwrapDepth {
		return
	}
	type thrScope struct {
		isObj     bool
		expectKey bool
		key       string
		kind      envMetaNodeKind
		argDepth  int
	}
	isArgContainer := func(k string) bool {
		return k == "arguments" || k == "params" || k == "input" || k == "parameters"
	}
	childFor := func(parent thrScope, k string, stackLen int) (envMetaNodeKind, int, bool) {
		parentAllowed := parent.kind == envNodeRoot || parent.kind == envNodeSNCS || parent.kind == envNodeACP
		switch {
		case strings.EqualFold(k, "payload") && isOuterRaw && stackLen == 1 && unwrapDepth == 0:
			return envNodeRoot, 0, true
		case k == "_sncs" && parent.argDepth == 0 && parentAllowed && stackLen <= 6:
			return envNodeSNCS, 0, true
		case k == "_acp" && parent.argDepth == 0 && parentAllowed && stackLen <= 6:
			return envNodeACP, 0, true
		case k == "_quickwork" && (parentAllowed || (parent.argDepth > 0 && parent.argDepth <= 3)) && stackLen <= 8:
			return envMetaNodeKind(255), 0, true // quickwork sentinel
		case isArgContainer(k) && (parentAllowed || (parent.argDepth > 0 && parent.argDepth < 3)) && stackLen <= 8:
			return envMetaNodeKind(254), parent.argDepth + 1, true // args container sentinel
		default:
			return 0, 0, false
		}
	}
	recordKV := func(kind envMetaNodeKind, k, s string) {
		switch kind {
		case envNodeRoot, envNodeACP:
			switch k {
			case "thread_id", "threadId", "session_id", "sessionId", "root_session_id", "rootSessionId", "offload_session_id", "offloadSessionId":
				addID(s)
			case "acp_session_id", "acpSessionId":
				if includeConnectorSession {
					addID(s)
				}
			}
		case envNodeSNCS:
			switch k {
			case "thread_id", "threadId", "root_session_id", "rootSessionId", "offload_session_id", "offloadSessionId":
				addID(s)
			case "sessionId", "session_id":
				// Connector `_sncs.sessionId`/`session_id` excluded unless includeConnectorSession is true.
				if includeConnectorSession {
					addID(s)
				}
			}
		case envMetaNodeKind(255): // _quickwork
			switch k {
			case "offloadSessionId", "offload_session_id", "sessionId", "session_id":
				addID(s)
			}
		}
	}

	trackCoverage := rawCoveredPayload != nil && len(rawSlice) > 0 && len(expectedPayload) > 0 && isOuterRaw && unwrapDepth == 0
	topPayloadCount := 0
	topPayloadMatched := false
	capturingPayload := false
	captureValStart := 0
	captureDepth := 0
	pendingTopPayload := false

	dec := json.NewDecoder(r)
	var stack []thrScope
	for {
		tok, err := dec.Token()
		if err != nil {
			return
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{':
				if len(stack) == 0 {
					stack = append(stack, thrScope{isObj: true, expectKey: true, kind: initKind, argDepth: initArgDepth})
					continue
				}
				top := &stack[len(stack)-1]
				if pendingTopPayload {
					pendingTopPayload = false
					capturingPayload = true
					captureDepth = len(stack)
				}
				ck := envMetaNodeKind(253) // ignored business object
				cArg := 0
				if top.isObj {
					if nk, na, okC := childFor(*top, top.key, len(stack)); okC {
						ck, cArg = nk, na
					}
					top.key = ""
					top.expectKey = true
				}
				stack = append(stack, thrScope{isObj: true, expectKey: true, kind: ck, argDepth: cArg})
			case '[':
				if pendingTopPayload {
					pendingTopPayload = false
				}
				if len(stack) > 0 && stack[len(stack)-1].isObj {
					stack[len(stack)-1].key = ""
					stack[len(stack)-1].expectKey = true
				}
				stack = append(stack, thrScope{isObj: false})
			case '}', ']':
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
				if capturingPayload && len(stack) == captureDepth {
					valEnd := int(dec.InputOffset())
					if captureValStart >= 0 && valEnd <= len(rawSlice) && captureValStart <= valEnd {
						topPayloadMatched = bytes.Equal(bytes.TrimSpace(rawSlice[captureValStart:valEnd]), expectedPayload)
					}
					capturingPayload = false
				}
				if len(stack) == 0 {
					if trackCoverage && (budgetExhausted == nil || !*budgetExhausted) && topPayloadCount == 1 && topPayloadMatched && len(bytes.TrimSpace(rawSlice[int(dec.InputOffset()):])) == 0 {
						*rawCoveredPayload = true
					}
					return
				}
			}
			continue
		}
		if len(stack) == 0 {
			return
		}
		top := &stack[len(stack)-1]
		if !top.isObj {
			continue
		}
		if top.expectKey {
			if k, ok := tok.(string); ok {
				top.key = k
				if trackCoverage && len(stack) == 1 && strings.EqualFold(k, "payload") {
					topPayloadCount++
					pendingTopPayload = true
					off := int(dec.InputOffset())
					for off < len(rawSlice) && (rawSlice[off] == ' ' || rawSlice[off] == '\t' || rawSlice[off] == '\r' || rawSlice[off] == '\n') {
						off++
					}
					if off < len(rawSlice) && rawSlice[off] == ':' {
						off++
					}
					for off < len(rawSlice) && (rawSlice[off] == ' ' || rawSlice[off] == '\t' || rawSlice[off] == '\r' || rawSlice[off] == '\n') {
						off++
					}
					captureValStart = off
				}
			} else {
				top.key = ""
			}
			top.expectKey = false
			continue
		}
		k := top.key
		top.key = ""
		top.expectKey = true
		if pendingTopPayload {
			pendingTopPayload = false
			valEnd := int(dec.InputOffset())
			if captureValStart >= 0 && valEnd <= len(rawSlice) && captureValStart <= valEnd {
				topPayloadMatched = bytes.Equal(bytes.TrimSpace(rawSlice[captureValStart:valEnd]), expectedPayload)
			}
		}
		s, isStr := tok.(string)
		if !isStr || s == "" {
			continue
		}
		if ck, cArg, okC := childFor(*top, k, len(stack)); okC {
			trimmed := strings.TrimSpace(s)
			if strings.HasPrefix(trimmed, "{") {
				if unwrapDepth >= maxRoutingUnwrapDepth || (remBudget != nil && *remBudget < len(s)) {
					if remBudget != nil {
						*remBudget = 0
					}
					if budgetExhausted != nil {
						*budgetExhausted = true
					}
					return
				}
				if remBudget != nil {
					*remBudget -= len(s)
				}
				scanChatThreadTokensWithCoverage(strings.NewReader(trimmed), nil, nil, nil, false, ck, cArg, unwrapDepth+1, includeConnectorSession, remBudget, budgetExhausted, addID)
				if budgetExhausted != nil && *budgetExhausted {
					return
				}
				continue
			}
		}
		recordKV(top.kind, k, s)
	}
}

// collectAllFrameChatThreadIDsWithMode performs lossless streaming token scanning across f.Raw
// and f.Payload (skipping redundant f.Payload rescans when covered verbatim by f.Raw, and
// failing closed on budget/unwrap-depth overflow) so duplicate keys inside nested
// `payload`/`_sncs`/`_acp`/`_quickwork` objects are never overwritten by json.Unmarshal.
func collectAllFrameChatThreadIDsWithMode(f Frame, includeConnectorSession bool) []string {
	var out []string
	addID := func(s string) {
		if t := strings.TrimSpace(s); t != "" {
			out = append(out, t)
		}
	}
	addID(f.ThreadID)
	addID(f.SessionID)
	budget := maxTotalStringUnwrapBytes
	exhausted := false
	rawCovered := false
	raw := bytes.TrimSpace(f.Raw)
	pl := bytes.TrimSpace(f.Payload)
	if len(raw) > 0 && raw[0] == '{' {
		scanChatThreadTokensWithCoverage(bytes.NewReader(raw), raw, pl, &rawCovered, true, envNodeRoot, 0, 0, includeConnectorSession, &budget, &exhausted, addID)
	}
	if !exhausted && !rawCovered && len(pl) > 0 {
		if pl[0] == '{' {
			scanChatThreadTokensWithCoverage(bytes.NewReader(pl), nil, nil, nil, false, envNodeRoot, 0, 0, includeConnectorSession, &budget, &exhausted, addID)
		} else if pl[0] == '"' {
			var s string
			if json.Unmarshal(pl, &s) == nil {
				trimmed := strings.TrimSpace(s)
				if strings.HasPrefix(trimmed, "{") {
					if budget < len(s) {
						budget = 0
						exhausted = true
					} else {
						budget -= len(s)
						scanChatThreadTokensWithCoverage(strings.NewReader(trimmed), nil, nil, nil, false, envNodeRoot, 0, 1, includeConnectorSession, &budget, &exhausted, addID)
					}
				}
			}
		}
	}
	if exhausted {
		out = append(out, "__budget_exhausted__")
	}
	return out
}

func collectExplicitChatThreadIDs(f Frame) []string {
	return collectAllFrameChatThreadIDsWithMode(f, false)
}

// ExtractFrameSessionOwnership extracts session/thread ID, outpost ID, and connector ID
// from an inbound WS frame (inspecting Raw, all Raw payload variants, and Payload independently
// so nested containers are never overwritten or dropped).
func ExtractFrameSessionOwnership(f Frame) (sessionID, outpostID, connectorID string) {
	sources := parseFrameSources(f)
	onThread := func(v string) {
		if sessionID == "" {
			sessionID = v
		}
	}
	onOut := func(v string) {
		if outpostID == "" {
			outpostID = v
		}
	}
	onConn := func(v string) {
		if connectorID == "" {
			connectorID = v
		}
	}
	for _, src := range sources {
		walkEnvelopeMeta(src.obj, true, 4, onThread, onOut, onConn)
		qwSess, qwOutpost := extractNestedQuickworkMetaWithDepth(src.obj, src.unwrapDepth)
		if sessionID == "" && qwSess != "" {
			sessionID = qwSess
		}
		if outpostID == "" && qwOutpost != "" {
			outpostID = qwOutpost
		}
		if connectorID == "" {
			connectorID = firstMapString(src.obj, "tool_name", "toolName", "name", "action_id", "actionId")
		}
	}
	sessionID = firstNonEmptyStr(sessionID, f.SessionID, f.ThreadID)
	return strings.TrimSpace(sessionID), strings.TrimSpace(outpostID), strings.TrimSpace(connectorID)
}

// HasAnyForeignSessionIdentity reports whether a frame carries any chat session/thread ID,
// virtual-outpost tool name, or non-matching outpost ID (used by session-less sockets such
// as Dial handshake and background agent publish loops).
func HasAnyForeignSessionIdentity(f Frame, ownOutpostID string) bool {
	sessID, frameOutpostID, _ := ExtractFrameSessionOwnership(f)
	ownOut := strings.TrimSpace(ownOutpostID)
	if sessID != "" {
		return true
	}
	if frameOutpostID != "" && (ownOut == "" || frameOutpostID != ownOut) {
		return true
	}
	for _, oid := range collectAllFrameOutpostIDs(f) {
		if ownOut == "" || oid != ownOut {
			return true
		}
	}
	if len(collectAllFrameChatThreadIDsWithMode(f, true)) > 0 {
		return true
	}
	if HasAnyVirtualOutpostToolName(f) {
		return true
	}
	return false
}

// IsForeignBroadcastFrame reports whether an inbound WS frame explicitly belongs to a
// sibling session or sibling virtual outpost on the same AWS Quick account.
func IsForeignBroadcastFrame(f Frame, ownThreadID, ownOutpostID string) bool {
	ownTID := strings.TrimSpace(ownThreadID)
	if ownTID == "" {
		return IsForeignBroadcastFrameMulti(f, nil, ownOutpostID)
	}
	return IsForeignBroadcastFrameMulti(f, map[string]struct{}{ownTID: {}}, ownOutpostID)
}

// IsForeignBroadcastFrameMulti extends IsForeignBroadcastFrame with a set of owned thread IDs
// (supporting root thread + kernel_thread_id sub-threads on native_outpost turns).
func IsForeignBroadcastFrameMulti(f Frame, ownThreadIDs map[string]struct{}, ownOutpostID string) bool {
	ownOut := strings.TrimSpace(ownOutpostID)

	// 1. Streaming token scan across Raw, all Raw payload variants, and Payload (preserving
	// duplicate nested thread keys while strictly excluding `_sncs.sessionId`/`session_id`
	// and internal `_acp.acp_session_id`).
	if len(ownThreadIDs) > 0 {
		streamIDs := collectAllFrameChatThreadIDsWithMode(f, false)
		if len(streamIDs) > 0 {
			matchedOwn := false
			for _, id := range streamIDs {
				if id == "__budget_exhausted__" {
					return true
				}
				if _, ok := ownThreadIDs[id]; ok {
					matchedOwn = true
					break
				}
			}
			if !matchedOwn {
				return true
			}
		}
	}

	// 2. Check explicit outpost ownership independently across Raw, Payload, top-level,
	// _sncs, _acp, and nested _quickwork.outpost_id plus virtual outpost tool routing.
	sources := parseFrameSources(f)
	_, frameOutpostID := collectExplicitChatThreadIDsFromSources(f, sources)
	if frameOutpostID != "" && (ownOut == "" || frameOutpostID != ownOut) {
		return true
	}
	for _, oid := range collectAllFrameOutpostIDs(f) {
		if ownOut == "" || oid != ownOut {
			return true
		}
	}
	if ownOut == "" && HasAnyVirtualOutpostToolName(f) {
		return true
	}
	return false
}

// AutoRefusalResponse produces the exact protocol refusal reply for native local/desktop blocking
// RPC frames so the upstream cloud agent never blocks 300s-600s waiting for a desktop prompt.
func AutoRefusalResponse(f Frame) (resp map[string]any, desc string, handled bool) {
	return AutoRefusalResponseForSession(f, "")
}

// AutoRefusalResponseForSession extends AutoRefusalResponse with an explicit fallback session/thread ID
// and unwraps interactive approval/permission/auth prompts embedded inside `type == "status"` frames.
// When a prompt is already resolved (e.g. non-pending `auto_install_request`), handled=true with resp=nil.
func AutoRefusalResponseForSession(f Frame, fallbackSessionID string) (resp map[string]any, desc string, handled bool) {
	ft := strings.ToLower(strings.TrimSpace(f.Type))
	if ft == "status" {
		obj := extractFrameMap(f)
		subType := strings.ToLower(firstMapString(obj, "type"))
		switch subType {
		case "permission_request", "approval_requested", "task_awaiting_approval",
			"auto_install_request", "graph_auth_request", "acp_permission_request":
			ft = subType
		default:
			return nil, "", false
		}
	}

	fallbackSessionID = strings.TrimSpace(fallbackSessionID)
	switch ft {
	case "tool_call":
		obj := extractFrameMap(f)
		callID := firstMapString(obj, "tool_call_id", "toolCallId", "id")
		toolName := firstMapString(obj, "tool_name", "toolName", "name")
		return map[string]any{
			"type": "tool_result",
			"payload": map[string]any{
				"tool_call_id": callID,
				"error":        "capability_denied",
				"result": map[string]any{
					"errorCode": "capability_denied",
					"isError":   true,
					"content":   "Local desktop tool execution is unavailable in API proxy mode. Respond using standard text or the requested output format directly.",
				},
			},
		}, "tool_call:" + toolName, true

	case "credential_request":
		obj := extractFrameMap(f)
		reqID := firstMapString(obj, "request_id", "requestId", "id")
		return map[string]any{
			"type": "credential_response",
			"payload": map[string]any{
				"request_id": reqID,
				"available":  false,
				"error":      "No local credentials available in API proxy mode",
			},
		}, "credential_request:" + reqID, true

	case "permission_request":
		obj := extractMergedFrameMap(f)
		sessionID := firstNonEmptyStr(firstMapString(obj, "session_id", "sessionId", "thread_id", "threadId"), f.SessionID, f.ThreadID, fallbackSessionID)
		reply := map[string]any{
			"type":        "permission_denied",
			"connectorId": firstMapString(obj, "connector_id", "connectorId"),
			"actionId":    firstMapString(obj, "action_id", "actionId"),
			"sessionId":   sessionID,
		}
		if v := firstMapString(obj, "params_hash", "paramsHash"); v != "" {
			reply["paramsHash"] = v
		}
		if v := firstMapString(obj, "agent_id", "agentId"); v != "" {
			reply["agentId"] = v
		}
		if v := firstMapString(obj, "conversation_id", "conversationId"); v != "" {
			reply["conversationId"] = v
		}
		if v := firstMapString(obj, "call_tool_use_id", "callToolUseId", "tool_use_id", "toolUseId"); v != "" {
			reply["toolUseId"] = v
		}
		if params, hasParams := obj["params"]; hasParams {
			reply["params"] = params
		}
		return reply, "permission_request:" + firstMapString(obj, "action_id", "actionId", "connector_id", "connectorId"), true

	case "approval_requested", "task_awaiting_approval":
		obj := extractMergedFrameMap(f)
		if sncs := parseNestedJSONObject(obj["_sncs"]); sncs != nil {
			reply := map[string]any{
				"type":        "permission_denied",
				"connectorId": firstMapString(sncs, "connectorId", "connector_id"),
				"actionId":    firstMapString(sncs, "actionId", "action_id"),
				"sessionId":   firstMapString(sncs, "sessionId", "session_id"),
			}
			if reply["sessionId"] == "" {
				reply["sessionId"] = firstNonEmptyStr(f.SessionID, f.ThreadID, firstMapString(obj, "session_id", "sessionId"), fallbackSessionID)
			}
			if params, hasParams := sncs["params"]; hasParams {
				reply["params"] = params
			}
			return reply, ft + ":sncs", true
		}
		if acp := parseNestedJSONObject(obj["_acp"]); acp != nil {
			return buildACPPermissionDecision(acp, f, fallbackSessionID), ft + ":acp", true
		}
		approvalID := firstMapString(obj, "approval_id", "approvalId", "request_id", "requestId", "id")
		sessionID := firstNonEmptyStr(firstMapString(obj, "session_id", "sessionId"), f.SessionID, f.ThreadID, fallbackSessionID)
		pl := map[string]any{
			"approval_id": approvalID,
			"decision":    "denied",
			"session_id":  sessionID,
		}
		if tid := firstNonEmptyStr(firstMapString(obj, "thread_id", "threadId"), f.ThreadID, fallbackSessionID); tid != "" {
			pl["thread_id"] = tid
		}
		return map[string]any{
			"type":    "approval_decision",
			"payload": pl,
		}, ft + ":" + approvalID, true

	case "acp_permission_request":
		obj := extractMergedFrameMap(f)
		return buildACPPermissionDecision(obj, f, fallbackSessionID), "acp_permission_request", true

	case "auto_install_request":
		obj := extractFrameMap(f)
		resolvedDecision := strings.ToLower(firstMapString(obj, "decision"))
		if resolvedDecision != "" && resolvedDecision != "pending" {
			return nil, "auto_install_request:resolved", true
		}
		pl := map[string]any{
			"session_id": firstNonEmptyStr(firstMapString(obj, "session_id", "sessionId"), f.SessionID, f.ThreadID, fallbackSessionID),
			"approved":   false,
		}
		if reqID := firstMapString(obj, "request_id", "requestId", "id"); reqID != "" {
			pl["request_id"] = reqID
		}
		for _, k := range []string{"agent_id", "connectors", "skills", "unavailable_connectors", "signature"} {
			if v, ok := obj[k]; ok {
				pl[k] = v
			}
		}
		return map[string]any{
			"type":    "auto_install_decision",
			"payload": pl,
		}, "auto_install_request", true

	case "graph_auth_request":
		obj := extractFrameMap(f)
		reqID := firstMapString(obj, "request_id", "requestId", "id")
		if reqID == "" {
			return nil, "graph_auth_request:empty", true
		}
		return map[string]any{
			"type": "graph_auth_response",
			"payload": map[string]any{
				"request_id": reqID,
				"session_id": firstNonEmptyStr(firstMapString(obj, "session_id", "sessionId"), f.SessionID, f.ThreadID, fallbackSessionID),
				"error":      "cancelled",
			},
		}, "graph_auth_request:" + reqID, true

	default:
		return nil, "", false
	}
}

func buildACPPermissionDecision(m map[string]any, f Frame, fallbackSessionID string) map[string]any {
	optID := pickRejectOptionID(m["options"])
	pl := map[string]any{
		"thread_id":      firstNonEmptyStr(firstMapString(m, "thread_id", "threadId"), f.ThreadID, f.SessionID, fallbackSessionID),
		"acp_session_id": firstMapString(m, "acp_session_id", "acpSessionId", "session_id", "sessionId"),
		"request_id":     firstMapString(m, "request_id", "requestId", "id"),
		"option_id":      optID,
	}
	return map[string]any{
		"type":    "acp_permission_decision",
		"payload": pl,
	}
}

func pickRejectOptionID(rawOpts any) string {
	opts, ok := rawOpts.([]any)
	if !ok {
		return "reject_once"
	}
	var fallback string
	for _, item := range opts {
		om, ok := item.(map[string]any)
		if !ok {
			continue
		}
		kind := strings.ToLower(firstMapString(om, "kind", "type"))
		id := firstMapString(om, "option_id", "optionId", "id")
		if id == "" {
			continue
		}
		if strings.EqualFold(id, "reject_once") || kind == "reject_once" {
			return id
		}
		if fallback == "" && (strings.Contains(strings.ToLower(id), "reject") || strings.Contains(strings.ToLower(id), "deny") || strings.Contains(kind, "reject")) {
			fallback = id
		}
	}
	if fallback != "" {
		return fallback
	}
	return "reject_once"
}

func isIdentityMetaKey(k string) bool {
	switch k {
	case "thread_id", "threadId", "session_id", "sessionId",
		"root_session_id", "rootSessionId", "acp_session_id", "acpSessionId",
		"outpost_id", "outpostId", "offload_session_id", "offloadSessionId":
		return true
	default:
		return false
	}
}

func extractFrameMap(f Frame) map[string]any {
	out := make(map[string]any)
	var rawObj map[string]any
	if len(f.Raw) > 0 {
		if json.Unmarshal(f.Raw, &rawObj) == nil {
			for k, v := range rawObj {
				if k != "payload" {
					out[k] = v
				}
			}
		}
	}
	plObj := parseNestedJSONObjectPayload(f.Payload)
	if plObj == nil && len(f.Payload) == 0 && rawObj != nil {
		plObj = parseNestedJSONObject(rawObj["payload"])
	}
	for k, v := range plObj {
		if isIdentityMetaKey(k) {
			if existing, ok := out[k].(string); ok && strings.TrimSpace(existing) != "" {
				continue
			}
		}
		out[k] = v
	}
	return out
}

func extractMergedFrameMap(f Frame) map[string]any {
	return extractFrameMap(f)
}

func firstMapString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, okStr := v.(string); okStr && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func firstMapInt(m map[string]any, keys ...string) int {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			switch n := v.(type) {
			case float64:
				return int(n)
			case int64:
				return int(n)
			case int:
				return n
			}
		}
	}
	return -1
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
