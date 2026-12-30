package quickclean

import (
	"bytes"
	"encoding/json"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/cpa-awsquick/cpa-awsquick/internal/mdscan"
)

// AccountIdentity captures non-secret upstream Quick account identifiers that must not
// leak across multi-tenant API boundaries if echoed by the upstream model.
type AccountIdentity struct {
	Email        string
	AWSAccountID string
	ActorARN     string
}

type piiBoundary int

const (
	piiBoundaryNone piiBoundary = iota
	piiBoundaryDigit
	piiBoundaryEmail
)

type piiTarget struct {
	needleLower string
	replacement string
	boundary    piiBoundary
}

var (
	piiEmailRe     = regexp.MustCompile(`^[^\s@]+@[^\s@]+\.[^\s@]+$`)
	piiAccountIDRe = regexp.MustCompile(`^\d{12}$`)
)

// AccountPIIRedactor redacts pooled upstream account PII (email, 12-digit AWS account ID,
// actor ARN) across streaming chunk boundaries while strictly exempting any value that the
// caller explicitly supplied in their own prompt.
type AccountPIIRedactor struct {
	mu             sync.RWMutex
	enabled        bool
	callerHaystack string
	targets        []piiTarget
	maxTargetLen   int
	textPending    string
	thinkPending   string
	textPrev       byte
	thinkPrev      byte
	redactions     atomic.Int64
}

// asciiToLower delegates to mdscan.FoldLower for full Unicode case folding.
func asciiToLower(s string) string {
	return mdscan.FoldLower(s)
}

// NewAccountPIIRedactor constructs a streaming redactor for a single turn.
func NewAccountPIIRedactor(enabled bool, ident AccountIdentity, callerInputs ...string) *AccountPIIRedactor {
	r := &AccountPIIRedactor{enabled: enabled}
	if !enabled {
		return r
	}
	var callerLower strings.Builder
	for _, s := range callerInputs {
		if s != "" {
			callerLower.WriteString(asciiToLower(s))
			callerLower.WriteByte('\n')
		}
	}
	r.callerHaystack = callerLower.String()
	r.addIdentityLocked(ident)
	return r
}

// UpdateIdentity dynamically registers additional upstream account PII learned mid-connection
// (e.g. from WS `connected` / `session_established` frames on minimal StorageJSON credentials).
func (r *AccountPIIRedactor) UpdateIdentity(ident AccountIdentity) {
	if r == nil || !r.enabled {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.addIdentityLocked(ident)
}

func (r *AccountPIIRedactor) addIdentityLocked(ident AccountIdentity) {
	containsCaller := func(needle string, b piiBoundary) bool {
		if needle == "" {
			return false
		}
		if b == piiBoundaryNone {
			return strings.Contains(r.callerHaystack, needle)
		}
		pos := 0
		for pos < len(r.callerHaystack) {
			idx := strings.Index(r.callerHaystack[pos:], needle)
			if idx < 0 {
				return false
			}
			abs := pos + idx
			end := abs + len(needle)
			var prev, next byte
			if abs > 0 {
				prev = r.callerHaystack[abs-1]
			}
			if end < len(r.callerHaystack) {
				next = r.callerHaystack[end]
			}
			if b == piiBoundaryDigit && !isASCIIDigit(prev) && !isASCIIDigit(next) {
				return true
			}
			if b == piiBoundaryEmail && !isEmailPrefixWordByte(prev) && !isEmailSuffixWordByte(next, r.callerHaystack, end) {
				return true
			}
			pos = abs + 1
		}
		return false
	}
	seen := make(map[string]struct{}, len(r.targets)+4)
	for _, t := range r.targets {
		seen[t.needleLower] = struct{}{}
	}
	add := func(raw, repl string, b piiBoundary) {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return
		}
		lower := asciiToLower(trimmed)
		if _, dup := seen[lower]; dup || containsCaller(lower, b) {
			return
		}
		seen[lower] = struct{}{}
		r.targets = append(r.targets, piiTarget{
			needleLower: lower,
			replacement: repl,
			boundary:    b,
		})
	}

	acct := strings.TrimSpace(ident.AWSAccountID)
	if arn := strings.TrimSpace(ident.ActorARN); strings.HasPrefix(asciiToLower(arn), "arn:aws") && len(arn) >= 20 {
		add(arn, "[REDACTED_ARN]", piiBoundaryNone)
		if strings.ContainsRune(arn, '/') {
			add(strings.ReplaceAll(arn, "/", `\/`), "[REDACTED_ARN]", piiBoundaryNone)
		}
		if acct == "" {
			if parts := strings.Split(arn, ":"); len(parts) >= 5 && piiAccountIDRe.MatchString(parts[4]) {
				acct = parts[4]
			}
		}
	}
	if email := strings.TrimSpace(ident.Email); len(email) >= 6 && piiEmailRe.MatchString(email) {
		add(email, "[REDACTED_EMAIL]", piiBoundaryEmail)
	}
	if piiAccountIDRe.MatchString(acct) {
		add(acct, "[REDACTED_ACCOUNT_ID]", piiBoundaryDigit)
	}

	// Longest-first ordering ensures full ARN/email wins over nested 12-digit account ID.
	sort.Slice(r.targets, func(i, j int) bool {
		return len(r.targets[i].needleLower) > len(r.targets[j].needleLower)
	})
	r.maxTargetLen = 0
	for _, t := range r.targets {
		if len(t.needleLower) > r.maxTargetLen {
			r.maxTargetLen = len(t.needleLower)
		}
	}
}

// Redactions returns how many PII occurrences were redacted so far.
func (r *AccountPIIRedactor) Redactions() int {
	if r == nil {
		return 0
	}
	return int(r.redactions.Load())
}

// FeedText incrementally redacts outbound assistant text chunks.
func (r *AccountPIIRedactor) FeedText(chunk string) string {
	if r == nil || !r.enabled {
		return chunk
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.targets) == 0 {
		if chunk != "" {
			r.textPrev = chunk[len(chunk)-1]
		}
		return chunk
	}
	return r.feedChannelLocked(&r.textPending, &r.textPrev, chunk, false)
}

// FlushText flushes any held tail bytes on the text channel at EOF.
func (r *AccountPIIRedactor) FlushText() string {
	if r == nil || !r.enabled {
		return ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.targets) == 0 {
		return ""
	}
	return r.feedChannelLocked(&r.textPending, &r.textPrev, "", true)
}

// FeedThinking incrementally redacts outbound thinking deltas.
func (r *AccountPIIRedactor) FeedThinking(chunk string) string {
	if r == nil || !r.enabled {
		return chunk
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.targets) == 0 {
		if chunk != "" {
			r.thinkPrev = chunk[len(chunk)-1]
		}
		return chunk
	}
	return r.feedChannelLocked(&r.thinkPending, &r.thinkPrev, chunk, false)
}

// FlushThinking flushes any held tail bytes on the thinking channel at EOF.
func (r *AccountPIIRedactor) FlushThinking() string {
	if r == nil || !r.enabled {
		return ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.targets) == 0 {
		return ""
	}
	return r.feedChannelLocked(&r.thinkPending, &r.thinkPrev, "", true)
}

// RedactJSONValues safely redacts string values, numeric AWS account IDs, and object keys
// inside a JSON object/array while preserving int64 precision (UseNumber) and disabling HTML escaping.
func (r *AccountPIIRedactor) RedactJSONValues(rawJSON []byte) []byte {
	if r == nil || !r.enabled || len(rawJSON) == 0 {
		return rawJSON
	}
	r.mu.RLock()
	hasTargets := len(r.targets) > 0
	r.mu.RUnlock()
	if !hasTargets {
		return rawJSON
	}
	dec := json.NewDecoder(bytes.NewReader(rawJSON))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return rawJSON
	}
	changed := false
	redacted := r.redactJSONNode(doc, &changed)
	if !changed {
		return rawJSON
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(redacted); err != nil {
		return rawJSON
	}
	return bytes.TrimRight(buf.Bytes(), "\n")
}

func (r *AccountPIIRedactor) redactJSONNode(node any, changed *bool) any {
	switch v := node.(type) {
	case string:
		out := r.RedactString(v)
		if out != v {
			*changed = true
		}
		return out
	case json.Number:
		s := v.String()
		out := r.RedactString(s)
		if out != s {
			*changed = true
			return out
		}
		return v
	case []any:
		for i := range v {
			v[i] = r.redactJSONNode(v[i], changed)
		}
		return v
	case map[string]any:
		rekeyed := false
		for k := range v {
			if r.RedactString(k) != k {
				rekeyed = true
				break
			}
		}
		if rekeyed {
			*changed = true
			next := make(map[string]any, len(v))
			for k, val := range v {
				rk := r.RedactString(k)
				next[rk] = r.redactJSONNode(val, changed)
			}
			return next
		}
		for k, val := range v {
			v[k] = r.redactJSONNode(val, changed)
		}
		return v
	default:
		return node
	}
}

// RedactString applies one-shot redaction to a complete string (e.g. errors or plain text).
func (r *AccountPIIRedactor) RedactString(s string) string {
	if r == nil || !r.enabled || s == "" {
		return s
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if len(r.targets) == 0 {
		return s
	}
	var pend string
	var prev byte
	return r.feedChannelLocked(&pend, &prev, s, true)
}

func isASCIIDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

func isASCIIAlnum(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isEmailPrefixWordByte(b byte) bool {
	return isASCIIAlnum(b) || b == '_' || b == '-' || b == '+' || b == '%' || b == '.'
}

func isEmailSuffixWordByte(b byte, s string, idx int) bool {
	if isASCIIAlnum(b) || b == '_' || b == '-' || b == '+' || b == '%' {
		return true
	}
	if b == '.' && idx+1 < len(s) && isASCIIAlnum(s[idx+1]) {
		return true
	}
	return false
}

func (r *AccountPIIRedactor) feedChannelLocked(pending *string, prevByte *byte, chunk string, isEOF bool) string {
	buf := *pending + chunk
	*pending = ""
	if buf == "" {
		return ""
	}
	// Strip any incomplete trailing multibyte UTF-8 sequence BEFORE Unicode case-folding
	// so split runes (e.g. Greek/Cyrillic uppercase or 3-byte CJK) never emit U+FFFD or evade matching.
	var utf8Tail string
	if !isEOF {
		buf, utf8Tail = mdscan.SplitCompleteUTF8String(buf)
		if buf == "" {
			*pending = utf8Tail
			return ""
		}
	}

	lower, lowerToOrig := mdscan.FoldLowerWithByteMap(buf)
	origAt := func(lowerIdx int) int {
		if lowerIdx <= 0 {
			return 0
		}
		if lowerIdx >= len(lowerToOrig) {
			return len(buf)
		}
		return lowerToOrig[lowerIdx]
	}

	var out strings.Builder
	out.Grow(len(buf))
	cursor := 0
	for cursor < len(lower) {
		bestPos := -1
		var bestTarget piiTarget
		for _, t := range r.targets {
			idx := strings.Index(lower[cursor:], t.needleLower)
			if idx < 0 {
				continue
			}
			absPos := cursor + idx
			if bestPos < 0 || absPos < bestPos || (absPos == bestPos && len(t.needleLower) > len(bestTarget.needleLower)) {
				bestPos = absPos
				bestTarget = t
			}
		}
		if bestPos < 0 {
			break
		}

		// Prevent shorter nested targets (e.g. 12-digit AWSAccountID inside ActorARN) from
		// preempting a longer target that started at or before bestPos and is still split
		// across the current streaming chunk boundary.
		if !isEOF {
			if holdPos, shouldHold := r.findPreemptingPartialPrefix(lower, cursor, bestPos, len(bestTarget.needleLower)); shouldHold {
				origCursor := origAt(cursor)
				origHold := origAt(holdPos)
				if origHold > origCursor {
					seg := buf[origCursor:origHold]
					out.WriteString(seg)
					*prevByte = seg[len(seg)-1]
				}
				*pending = buf[origHold:] + utf8Tail
				return out.String()
			}
		}

		endPos := bestPos + len(bestTarget.needleLower)
		origCursor := origAt(cursor)
		origBest := origAt(bestPos)
		origEnd := origAt(endPos)
		// If boundary needs to inspect the next byte(s) and we are near buffer end before EOF, hold tail.
		if ((bestTarget.boundary == piiBoundaryDigit && origEnd == len(buf)) ||
			(bestTarget.boundary == piiBoundaryEmail && (origEnd == len(buf) || (origEnd+1 == len(buf) && buf[origEnd] == '.')))) && !isEOF {
			if origBest > origCursor {
				seg := buf[origCursor:origBest]
				out.WriteString(seg)
				*prevByte = seg[len(seg)-1]
			}
			*pending = buf[origBest:] + utf8Tail
			return out.String()
		}

		var before byte
		if origBest > origCursor {
			before = buf[origBest-1]
		} else if origBest == origCursor {
			before = *prevByte
		}
		var after byte
		if origEnd < len(buf) {
			after = buf[origEnd]
		}
		boundaryOK := bestTarget.boundary == piiBoundaryNone ||
			(bestTarget.boundary == piiBoundaryDigit && !isASCIIDigit(before) && !isASCIIDigit(after)) ||
			(bestTarget.boundary == piiBoundaryEmail && !isEmailPrefixWordByte(before) && !isEmailSuffixWordByte(after, buf, origEnd))
		if !boundaryOK {
			// Advance past bestPos (not cursor+1) so non-boundary digits stay strictly O(N * |targets|).
			nextCursor := bestPos + 1
			for nextCursor < len(lower) && origAt(nextCursor) == origBest {
				nextCursor++
			}
			origNext := origAt(nextCursor)
			seg := buf[origCursor:origNext]
			out.WriteString(seg)
			*prevByte = seg[len(seg)-1]
			cursor = nextCursor
			continue
		}

		if origBest > origCursor {
			out.WriteString(buf[origCursor:origBest])
		}
		out.WriteString(bestTarget.replacement)
		*prevByte = bestTarget.replacement[len(bestTarget.replacement)-1]
		r.redactions.Add(1)
		cursor = endPos
	}

	if cursor < len(lower) {
		origCursor := origAt(cursor)
		rem := buf[origCursor:]
		if isEOF {
			out.WriteString(rem)
			*prevByte = rem[len(rem)-1]
			return out.String()
		}
		// Hold only the longest suffix of rem that is a proper prefix of any redaction target,
		// avoiding unnecessary streaming latency and preserving ordering ahead of tool calls.
		hold := r.longestPartialPrefixSuffix(lower[cursor:])
		splitLower := len(lower) - hold
		splitAt := origAt(splitLower)
		if splitAt > origCursor {
			seg := buf[origCursor:splitAt]
			out.WriteString(seg)
			*prevByte = seg[len(seg)-1]
		}
		*pending = buf[splitAt:] + utf8Tail
		return out.String()
	}
	*pending = utf8Tail
	return out.String()
}

func (r *AccountPIIRedactor) findPreemptingPartialPrefix(lower string, cursor, bestPos, bestLen int) (int, bool) {
	earliest := -1
	for _, t := range r.targets {
		nLen := len(t.needleLower)
		if nLen <= 1 {
			continue
		}
		start := len(lower) - (nLen - 1)
		if start < cursor {
			start = cursor
		}
		for p := start; p <= bestPos; p++ {
			if p == bestPos && nLen <= bestLen {
				continue
			}
			remLen := len(lower) - p
			if remLen > 0 && remLen < nLen && lower[p:] == t.needleLower[:remLen] {
				if earliest < 0 || p < earliest {
					earliest = p
				}
				break
			}
		}
	}
	return earliest, earliest >= 0
}

func (r *AccountPIIRedactor) longestPartialPrefixSuffix(remLower string) int {
	best := 0
	for _, t := range r.targets {
		maxCheck := len(t.needleLower) - 1
		if maxCheck > len(remLower) {
			maxCheck = len(remLower)
		}
		for k := maxCheck; k > best; k-- {
			if remLower[len(remLower)-k:] == t.needleLower[:k] {
				best = k
				break
			}
		}
	}
	return best
}
