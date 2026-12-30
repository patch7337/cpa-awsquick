package tools

import (
	"bytes"
	"encoding/json"
	"sort"
	"strings"
)

const maxJSONKeyScanBytes = 8192

// MarshalJSONNoEscapeHTML encodes v as compact JSON without escaping '<', '>', or '&'
// so serialized tool arguments match Node.js JSON.stringify byte-for-byte on round-trip.
func MarshalJSONNoEscapeHTML(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func NormalizeToolArgsJSON(raw string) json.RawMessage {
	res, _ := normalizeArgsJSONDetailed(raw)
	return res
}

func normalizeArgsJSONWithTextParams(raw string, textParams map[string]string, hasExplicitArgs bool) (json.RawMessage, bool) {
	norm, malformed := normalizeArgsJSONDetailed(raw)
	if len(textParams) == 0 {
		return norm, malformed
	}
	if malformed && hasExplicitArgs && strings.TrimSpace(raw) != "" && strings.TrimSpace(raw) != "{}" {
		return norm, true
	}
	var obj map[string]any
	if err := unmarshalJSONUseNumber(norm, &obj); err != nil || obj == nil {
		obj = make(map[string]any)
	}
	existingLower := make(map[string]struct{}, len(obj))
	for k := range obj {
		existingLower[strings.ToLower(strings.TrimSpace(k))] = struct{}{}
	}
	collided := false
	for k, v := range textParams {
		lk := strings.ToLower(strings.TrimSpace(k))
		if _, dup := existingLower[lk]; dup {
			collided = true
		}
		existingLower[lk] = struct{}{}
		obj[k] = v
	}
	b, err := MarshalJSONNoEscapeHTML(obj)
	if err != nil {
		return norm, true
	}
	return json.RawMessage(b), collided
}

func normalizeArgsJSONDetailed(raw string) (json.RawMessage, bool) {
	clean := cleanJSONBlock(raw)
	if clean == "" {
		return json.RawMessage(`{}`), false
	}
	if json.Valid([]byte(clean)) && (strings.HasPrefix(clean, "{") || strings.HasPrefix(clean, "[")) && ValidateJSONNoDuplicateKeys([]byte(clean)) != nil {
		wrapped, _ := MarshalJSONNoEscapeHTML(map[string]string{"raw_arguments": clean})
		return json.RawMessage(wrapped), true
	}
	tryCompactObject := func(candidate string) (json.RawMessage, bool) {
		var compact bytes.Buffer
		if !json.Valid([]byte(candidate)) || json.Compact(&compact, []byte(candidate)) != nil {
			return nil, false
		}
		trimmed := bytes.TrimSpace(compact.Bytes())
		if bytes.HasPrefix(trimmed, []byte("{")) {
			if ValidateJSONObjectNoDuplicateKeys(trimmed) != nil {
				return nil, false
			}
			return json.RawMessage(trimmed), true
		}
		if bytes.HasPrefix(trimmed, []byte("[")) && ValidateJSONNoDuplicateKeys(trimmed) != nil {
			return nil, false
		}
		wrapped, _ := MarshalJSONNoEscapeHTML(map[string]any{"value": json.RawMessage(trimmed)})
		return json.RawMessage(wrapped), true
	}

	if out, ok := tryCompactObject(clean); ok {
		return out, false
	}
	if repaired := quoteInvalidStringEscapes(clean); repaired != clean {
		if out, ok := tryCompactObject(repaired); ok {
			return out, false
		}
	}
	if repaired := repairMalformedJSON(clean); repaired != clean {
		if out, ok := tryCompactObject(repaired); ok {
			return out, false
		}
	}
	wrapped, _ := MarshalJSONNoEscapeHTML(map[string]string{"raw_arguments": clean})
	return json.RawMessage(wrapped), true
}

// writeSanitizedJSONStringChar writes one non-quote character inside a JSON string literal,
// repairing invalid backslash escapes (such as regex "\s" or Windows paths) and raw control bytes.
func writeSanitizedJSONStringChar(out *strings.Builder, src string, idx *int) {
	i := *idx
	ch := src[i]
	switch ch {
	case '\\':
		if i+1 >= len(src) {
			out.WriteString(`\\`)
			return
		}
		next := src[i+1]
		switch next {
		case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
			out.WriteByte('\\')
			out.WriteByte(next)
			*idx = i + 1
		case 'u':
			if i+5 < len(src) && isASCIIHex4(src[i+2:i+6]) {
				out.WriteString(src[i : i+6])
				*idx = i + 5
			} else {
				out.WriteString(`\\`)
			}
		default:
			out.WriteString(`\\`)
		}
	case '\n':
		out.WriteString(`\n`)
	case '\r':
		out.WriteString(`\r`)
	case '\t':
		out.WriteString(`\t`)
	default:
		if ch < 0x20 {
			const hex = "0123456789abcdef"
			out.WriteString(`\u00`)
			out.WriteByte(hex[ch>>4])
			out.WriteByte(hex[ch&0x0f])
		} else {
			out.WriteByte(ch)
		}
	}
}

// quoteInvalidStringEscapes repairs invalid JSON backslash escapes and unescaped literal
// control characters inside JSON string literals without altering quote boundaries.
func quoteInvalidStringEscapes(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 16)
	inStr := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if !inStr {
			b.WriteByte(ch)
			if ch == '"' {
				inStr = true
			}
			continue
		}
		if ch == '"' {
			inStr = false
			b.WriteByte('"')
			continue
		}
		writeSanitizedJSONStringChar(&b, s, &i)
	}
	return b.String()
}

// repairMalformedJSON repairs common LLM JSON formatting defects strictly without mutating
// valid string payloads:
//  1. Unescaped inner double quotes inside prose, HTML attributes, or embedded JSON.
//  2. Invalid backslash escapes and literal control chars (via writeSanitizedJSONStringChar).
//  3. Trailing commas before `}` or `]` strictly outside string literals.
//  4. Up to 2 missing closing `}` or `]` delimiters on mildly truncated tail objects.
func repairMalformedJSON(input string) string {
	return repairMalformedJSONForProps(input, nil)
}

func extractSchemaTopLevelProps(schemaRaw json.RawMessage) map[string]struct{} {
	trimmed := bytes.TrimSpace(schemaRaw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var schema struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if json.Unmarshal(trimmed, &schema) != nil || len(schema.Properties) == 0 {
		return nil
	}
	out := make(map[string]struct{}, len(schema.Properties))
	for k := range schema.Properties {
		if tk := strings.TrimSpace(k); tk != "" {
			out[tk] = struct{}{}
		}
	}
	return out
}

func repairMalformedJSONForProps(input string, allowedProps map[string]struct{}) string {
	repaired, _ := repairMalformedJSONForPropsTracked(input, allowedProps)
	return repaired
}

func repairMalformedJSONForPropsTracked(input string, allowedProps map[string]struct{}) (string, bool) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return input, false
	}

	var escapedOut strings.Builder
	escapedOut.Grow(len(trimmed) + 32)
	inString := false
	bracketStack := make([]byte, 0, 16)
	expectingKeyStack := make([]bool, 0, 16)
	activeKeyStack := make([]string, 0, 16)
	curKeyStart := -1
	var curKeyBuf strings.Builder
	readingKey := false
	isEnvelope := false
	if len(allowedProps) > 0 && strings.HasPrefix(trimmed, "{") {
		lc := strings.ToLower(trimmed)
		if (strings.Contains(lc, `"name"`) || strings.Contains(lc, `"tool_name"`)) &&
			(strings.Contains(lc, `"input"`) || strings.Contains(lc, `"arguments"`) || strings.Contains(lc, `"parameters"`)) {
			isEnvelope = true
		}
	}
	envelopeKeys := map[string]struct{}{
		"id": {}, "tool_call_id": {}, "call_id": {}, "type": {},
		"name": {}, "tool_name": {}, "tool": {}, "function": {},
		"input": {}, "arguments": {}, "parameters": {}, "args": {},
	}
	allowedKeysAtCurrentDepth := func() map[string]struct{} {
		if len(allowedProps) == 0 {
			return nil
		}
		d := len(bracketStack)
		if isEnvelope {
			if d == 1 {
				return envelopeKeys
			}
			if d == 2 && len(activeKeyStack) >= 1 {
				pk := strings.ToLower(activeKeyStack[0])
				if pk == "input" || pk == "arguments" || pk == "parameters" || pk == "args" {
					return allowedProps
				}
			}
			return nil
		}
		if d == 1 {
			return allowedProps
		}
		return nil
	}

	// Precompute suffixNetClose0[k] == countNetUnquotedClosingBraces(trimmed[k:]) in O(n)
	// across the 3 (inStr, esc) automaton states, resetting the unquoted state at outer
	// closing boundaries so trailing prose/markers never skew bracket-typo checks.
	trimmedLower := asciiLowerCopy(trimmed)
	var tpCloses []textParamCloseSpan
	tpClosesBuilt := false
	findTPClose := func(from int) (int, bool) {
		if !tpClosesBuilt {
			tpCloses = buildTextParamClosePositions(trimmedLower)
			tpClosesBuilt = true
		}
		return lookupTextParamCloseFrom(tpCloses, from)
	}
	suffixNetClose0 := computeSuffixNetClose0(trimmed, trimmedLower, findTPClose)
	openBracesCount := 0
	forceCloseOuterAt := -1
	usedMissingClose := false

	for i := 0; i < len(trimmed); i++ {
		ch := trimmed[i]
		if !inString {
			switch ch {
			case '"':
				inString = true
				forceCloseOuterAt = -1
				readingKey = len(expectingKeyStack) > 0 && expectingKeyStack[len(expectingKeyStack)-1]
				if readingKey {
					curKeyStart = i + 1
					curKeyBuf.Reset()
				} else {
					curKeyStart = -1
				}
			case '{':
				forceCloseOuterAt = -1
				bracketStack = append(bracketStack, '{')
				expectingKeyStack = append(expectingKeyStack, true)
				activeKeyStack = append(activeKeyStack, "")
				openBracesCount++
			case '[':
				forceCloseOuterAt = -1
				bracketStack = append(bracketStack, '[')
				expectingKeyStack = append(expectingKeyStack, false)
				activeKeyStack = append(activeKeyStack, "")
			case ']':
				forceCloseOuterAt = -1
				if len(bracketStack) > 0 && bracketStack[len(bracketStack)-1] == '[' {
					bracketStack = bracketStack[:len(bracketStack)-1]
					expectingKeyStack = expectingKeyStack[:len(expectingKeyStack)-1]
					activeKeyStack = activeKeyStack[:len(activeKeyStack)-1]
				}
			case '}':
				hadTopArray := len(bracketStack) > 0 && bracketStack[len(bracketStack)-1] == '['
				for len(bracketStack) > 0 && bracketStack[len(bracketStack)-1] == '[' {
					bracketStack = bracketStack[:len(bracketStack)-1]
					expectingKeyStack = expectingKeyStack[:len(expectingKeyStack)-1]
					activeKeyStack = activeKeyStack[:len(activeKeyStack)-1]
					escapedOut.WriteByte(']')
				}
				forcedClose := i == forceCloseOuterAt
				forceCloseOuterAt = -1
				if hadTopArray && openBracesCount > 0 && !forcedClose {
					if openBracesCount <= suffixNetClose0[i+1] {
						// `}` was emitted as a typo for `]` (every `{` on stack already has its own matching `}` ahead): emit only `]`.
						continue
					}
					if openBracesCount <= suffixNetClose0[i+1]+2 {
						nextNonWs := skipJSONSpaces(trimmed, i+1)
						if nextNonWs < len(trimmed) && trimmed[nextNonWs] == ',' {
							kOff := skipJSONSpaces(trimmed, nextNonWs+1)
							lookEnd := kOff + maxJSONKeyScanBytes + 128
							if lookEnd > len(trimmed) {
								lookEnd = len(trimmed)
							}
							if kOff < len(trimmed) && trimmed[kOff] == '"' && scanCandidateJSONKeyAndValue(trimmed[kOff:lookEnd], 0, lookEnd == len(trimmed)) {
								// Missing 1-2 closing braces at EOF (Pass 2 appends them): treat `}` before `,"key":val` as `]`.
								// Only mark usedMissingClose when Pass 2 actually synthesizes missing closing brackets.
								continue
							}
						}
					}
				}
				if len(bracketStack) > 0 && bracketStack[len(bracketStack)-1] == '{' {
					bracketStack = bracketStack[:len(bracketStack)-1]
					expectingKeyStack = expectingKeyStack[:len(expectingKeyStack)-1]
					activeKeyStack = activeKeyStack[:len(activeKeyStack)-1]
					openBracesCount--
				}
			case ':':
				if len(expectingKeyStack) > 0 && bracketStack[len(bracketStack)-1] == '{' {
					expectingKeyStack[len(expectingKeyStack)-1] = false
				}
			case ',':
				if len(expectingKeyStack) > 0 && bracketStack[len(bracketStack)-1] == '{' {
					expectingKeyStack[len(expectingKeyStack)-1] = true
				}
			}
			escapedOut.WriteByte(ch)
			continue
		}

		if ch == '"' {
			topBracket := byte('{')
			if len(bracketStack) > 0 {
				topBracket = bracketStack[len(bracketStack)-1]
			}
			expectingKey := false
			if len(expectingKeyStack) > 0 {
				expectingKey = expectingKeyStack[len(expectingKeyStack)-1]
			}
			lookEnd := i + 1 + maxJSONKeyScanBytes + 128
			if lookEnd > len(trimmed) {
				lookEnd = len(trimmed)
			}
			opts := quoteLookaheadOpts{
				atEOF:               lookEnd == len(trimmed),
				allowMissingOuter:   true,
				fullText:            trimmed,
				fullLower:           trimmedLower,
				basePos:             i + 1,
				suffixNet:           suffixNetClose0,
				findTextParamEndAbs: findTPClose,
			}
			if closeQ, forceOuterOff := classifyJSONStringQuoteLookaheadForKeysEx(trimmed[i+1:lookEnd], opts, expectingKey, topBracket, bracketStack, allowedKeysAtCurrentDepth()); closeQ {
				inString = false
				if forceOuterOff >= 0 {
					forceCloseOuterAt = i + 1 + forceOuterOff
				} else {
					forceCloseOuterAt = -1
				}
				if readingKey && curKeyStart >= 0 && len(activeKeyStack) > 0 {
					activeKeyStack[len(activeKeyStack)-1] = curKeyBuf.String()
				}
				readingKey = false
				escapedOut.WriteByte('"')
			} else {
				if readingKey {
					curKeyBuf.WriteByte('"')
				}
				escapedOut.WriteString(`\"`)
			}
			continue
		}
		if readingKey {
			curKeyBuf.WriteByte(ch)
		}
		writeSanitizedJSONStringChar(&escapedOut, trimmed, &i)
	}

	pass1 := escapedOut.String()
	var finalOut strings.Builder
	finalOut.Grow(len(pass1) + 4)
	inString = false
	esc := false
	openBraces := make([]byte, 0, 16)
	for i := 0; i < len(pass1); i++ {
		ch := pass1[i]
		if inString {
			finalOut.WriteByte(ch)
			if esc {
				esc = false
			} else if ch == '\\' {
				esc = true
			} else if ch == '"' {
				inString = false
			}
			continue
		}
		if ch == '"' {
			inString = true
			finalOut.WriteByte(ch)
			continue
		}
		if ch == ',' {
			j := skipJSONSpaces(pass1, i+1)
			if j < len(pass1) && (pass1[j] == '}' || pass1[j] == ']') {
				continue
			}
		}
		if ch == '{' || ch == '[' {
			openBraces = append(openBraces, ch)
		} else if ch == '}' && len(openBraces) > 0 && openBraces[len(openBraces)-1] == '{' {
			openBraces = openBraces[:len(openBraces)-1]
		} else if ch == ']' && len(openBraces) > 0 && openBraces[len(openBraces)-1] == '[' {
			openBraces = openBraces[:len(openBraces)-1]
		}
		finalOut.WriteByte(ch)
	}
	if !inString && len(openBraces) > 0 && len(openBraces) <= 2 {
		usedMissingClose = true
		for k := len(openBraces) - 1; k >= 0; k-- {
			if openBraces[k] == '{' {
				finalOut.WriteByte('}')
			} else {
				finalOut.WriteByte(']')
			}
		}
	}
	return finalOut.String(), usedMissingClose
}

type quoteLookaheadOpts struct {
	atEOF               bool
	allowMissingOuter   bool
	fullText            string
	fullLower           string
	basePos             int
	suffixNet           []int
	findTextParamEndAbs func(valStartAbs int) (cEndAbs int, ok bool)
}

var outerCloseTagNames = []string{
	"client_tool_call", "tool_call", "function_call",
	"arguments", "input", "parameters", "parameter", "antml:parameter",
	"invoke", "antml:invoke", "function_calls", "antml:function_calls",
}

func matchOuterCloseTagAt(lower string, pos int, tags []string, allowTruncEOF bool) (end int, ok bool) {
	if pos >= len(lower) || lower[pos] != '<' {
		return -1, false
	}
	j := pos + 1
	for j < len(lower) && isXMLSpace(lower[j]) {
		j++
	}
	if j >= len(lower) || lower[j] != '/' {
		return -1, false
	}
	j++
	for j < len(lower) && isXMLSpace(lower[j]) {
		j++
	}
	rem := lower[j:]
	for _, tag := range tags {
		if !strings.HasPrefix(rem, tag) {
			continue
		}
		k := j + len(tag)
		if k == len(lower) {
			if allowTruncEOF {
				return k, true
			}
			continue
		}
		if lower[k] != '>' && !isXMLSpace(lower[k]) {
			continue
		}
		for k < len(lower) && isXMLSpace(lower[k]) {
			k++
		}
		if k < len(lower) && lower[k] == '>' {
			return k + 1, true
		}
		if k == len(lower) && allowTruncEOF {
			return k, true
		}
	}
	return -1, false
}

func hasOuterCloseBoundaryAt(lower string, pos int) bool {
	_, ok := matchOuterCloseTagAt(lower, pos, outerCloseTagNames, true)
	return ok
}

func computeSuffixNetClose0(s, lower string, findTPClose func(int) (int, bool)) []int {
	if findTPClose == nil {
		var tpCloses []textParamCloseSpan
		tpClosesBuilt := false
		findTPClose = func(from int) (int, bool) {
			if !tpClosesBuilt {
				tpCloses = buildTextParamClosePositions(lower)
				tpClosesBuilt = true
			}
			return lookupTextParamCloseFrom(tpCloses, from)
		}
	}
	n := len(s)
	arr := make([]int, n+1)
	var s0, s1, s2 int // s0=(!inStr), s1=(inStr,!esc), s2=(inStr,esc)
	for k := n - 1; k >= 0; k-- {
		c := s[k]
		var ns0, ns1, ns2 int
		switch c {
		case '"':
			ns0 = s1
			ns1 = s0
		case '{':
			ns0 = s0 - 1
			ns1 = s1
		case '}':
			ns0 = s0 + 1
			ns1 = s1
		case '\\':
			ns0 = s0
			ns1 = s2
		case '<':
			if hasOuterCloseBoundaryAt(lower, k) {
				ns0 = 0
			} else {
				ns0 = s0
			}
			ns1 = s1
		case '\n':
			if isOuterMarkerLineAtWithTP(s, lower, k+1, findTPClose) {
				ns0 = 0
			} else {
				ns0 = s0
			}
			ns1 = s1
		default:
			ns0 = s0
			ns1 = s1
		}
		ns2 = s1
		s0, s1, s2 = ns0, ns1, ns2
		arr[k] = s0
	}
	return arr
}

type textParamCloseSpan struct {
	start int
	end   int
}

// buildTextParamClosePositions performs a single-pass O(N) scan for validated
// `<\s*/\s*text_param\s*>` closing tags (matching findTextParamCloseFrom) so
// lookupTextParamCloseFrom runs in strict O(log M) without skipping invalid hits.
func buildTextParamClosePositions(lower string) []textParamCloseSpan {
	var out []textParamCloseSpan
	pos := 0
	for pos < len(lower) {
		rel := strings.IndexByte(lower[pos:], '<')
		if rel < 0 {
			break
		}
		idx := pos + rel
		j := idx + 1
		for j < len(lower) && isXMLSpace(lower[j]) {
			j++
		}
		if j < len(lower) && lower[j] == '/' {
			j++
			for j < len(lower) && isXMLSpace(lower[j]) {
				j++
			}
			if strings.HasPrefix(lower[j:], "text_param") {
				j += len("text_param")
				for j < len(lower) && isXMLSpace(lower[j]) {
					j++
				}
				if j < len(lower) && lower[j] == '>' {
					out = append(out, textParamCloseSpan{start: idx, end: j + 1})
					pos = j + 1
					continue
				}
			}
		}
		if j > idx+1 && j < len(lower) && lower[j] == '<' {
			pos = j
		} else {
			pos = idx + 1
		}
	}
	return out
}

func lookupTextParamCloseFrom(closes []textParamCloseSpan, valStart int) (int, bool) {
	if len(closes) == 0 {
		return -1, false
	}
	i := sort.Search(len(closes), func(k int) bool {
		return closes[k].start >= valStart
	})
	if i < len(closes) {
		return closes[i].end, true
	}
	return -1, false
}

func classifyJSONStringQuoteLookahead(lookahead string, atEOF bool, expectingKey bool, topBracket byte, bracketStack []byte) bool {
	ok, _ := classifyJSONStringQuoteLookaheadEx(lookahead, quoteLookaheadOpts{atEOF: atEOF}, expectingKey, topBracket, bracketStack)
	return ok
}

func classifyJSONStringQuoteLookaheadEx(lookahead string, opts quoteLookaheadOpts, expectingKey bool, topBracket byte, bracketStack []byte) (closeQuote bool, forceCloseOuterOff int) {
	forceCloseOuterOff = -1
	j := skipJSONSpaces(lookahead, 0)
	if j >= len(lookahead) {
		return opts.atEOF, -1
	}
	ch := lookahead[j]
	if expectingKey {
		return ch == ':', -1
	}

	if ch == '}' || ch == ']' {
		stack := bracketStack
		if len(stack) == 0 {
			stack = []byte{topBracket}
		}
		stackIdx := len(stack) - 1
		if ch == ']' && topBracket != '[' {
			return false, -1
		}
		if ch == '}' && topBracket != '{' {
			// Malformed string array before `}`: either `]` was omitted (`{"items":["a","b"}`)
			// or `}` was emitted as a typo for `]` (`{"items":["a","b"}}` or `{"items":["a","b"},"next":"ok"}`).
			for stackIdx >= 0 && stack[stackIdx] == '[' {
				stackIdx--
			}
			if stackIdx < 0 || stack[stackIdx] != '{' {
				return false, -1
			}
			nextNonWs := skipJSONSpaces(lookahead, j+1)
			openBracesInStack := 0
			for si := 0; si <= stackIdx; si++ {
				if stack[si] == '{' {
					openBracesInStack++
				}
			}
			consecutiveBraces := 1
			scanB := nextNonWs
			for scanB < len(lookahead) && lookahead[scanB] == '}' {
				consecutiveBraces++
				scanB = skipJSONSpaces(lookahead, scanB+1)
			}
			hasCommaAhead := nextNonWs < len(lookahead) && lookahead[nextNonWs] == ','
			isBracketTypoBeforeComma := false
			if hasCommaAhead {
				var netClose int
				if opts.suffixNet != nil && opts.basePos+nextNonWs < len(opts.suffixNet) {
					netClose = opts.suffixNet[opts.basePos+nextNonWs]
				} else {
					restAfterComma := lookahead[nextNonWs:]
					braceSlice := restAfterComma
					lowRest := asciiLowerCopy(restAfterComma)
					for closeIdx := 0; closeIdx < len(lowRest) && closeIdx < len(braceSlice); closeIdx++ {
						if lowRest[closeIdx] == '<' {
							if _, ok := matchOuterCloseTagAt(lowRest, closeIdx, outerCloseTagNames, true); ok {
								braceSlice = restAfterComma[:closeIdx]
								break
							}
						}
					}
					netClose = countNetUnquotedClosingBraces(braceSlice)
				}
				if netClose >= openBracesInStack {
					isBracketTypoBeforeComma = true
				} else if opts.allowMissingOuter && netClose+2 >= openBracesInStack {
					kOff := skipJSONSpaces(lookahead, nextNonWs+1)
					if kOff < len(lookahead) && lookahead[kOff] == '"' && scanCandidateJSONKeyAndValue(lookahead, kOff, opts.atEOF) {
						isBracketTypoBeforeComma = true
					}
				}
			}
			isBracketTypoBeforeExtraBrace := consecutiveBraces > openBracesInStack
			if !isBracketTypoBeforeComma && !isBracketTypoBeforeExtraBrace {
				stackIdx-- // `}` also closes the enclosing `{`
				forceCloseOuterOff = j
			}
		} else {
			stackIdx--
		}
		p := skipJSONSpaces(lookahead, j+1)
		for p < len(lookahead) && (lookahead[p] == '}' || lookahead[p] == ']') {
			if stackIdx < 0 {
				break
			}
			bc := lookahead[p]
			if bc == '}' && stack[stackIdx] == '[' {
				for stackIdx >= 0 && stack[stackIdx] == '[' {
					stackIdx--
				}
				if stackIdx < 0 {
					return false, -1
				}
			}
			want := byte('}')
			if stack[stackIdx] == '[' {
				want = ']'
			}
			if bc != want {
				return false, -1
			}
			stackIdx--
			p = skipJSONSpaces(lookahead, p+1)
		}
		if p >= len(lookahead) {
			return opts.atEOF, forceCloseOuterOff
		}
		after := lookahead[p]
		if after == ',' {
			k := skipJSONSpaces(lookahead, p+1)
			if k >= len(lookahead) {
				return opts.atEOF && stackIdx >= 0, forceCloseOuterOff
			}
			if stackIdx >= 0 {
				enclosing := stack[stackIdx]
				if enclosing == '{' {
					if lookahead[k] == '"' {
						return scanCandidateJSONKeyAndValue(lookahead, k, opts.atEOF), forceCloseOuterOff
					}
					if lookahead[k] == '}' {
						p2 := skipJSONSpaces(lookahead, k+1)
						return (p2 >= len(lookahead) && opts.atEOF) || (p2 < len(lookahead) && lookahead[p2] != '"' && lookahead[p2] != ':'), forceCloseOuterOff
					}
					return false, -1
				}
				if lookahead[k] == ']' {
					p2 := skipJSONSpaces(lookahead, k+1)
					return (p2 >= len(lookahead) && opts.atEOF) || (p2 < len(lookahead) && lookahead[p2] != '"' && lookahead[p2] != ':'), forceCloseOuterOff
				}
				return checkJSONValueStart(lookahead, k, opts.atEOF), forceCloseOuterOff
			}
			return false, -1
		}
		if after == '<' {
			if checkPostCloseXMLBoundaryWithOpts(lookahead, p, stackIdx < 0, opts) {
				return true, forceCloseOuterOff
			}
			return false, -1
		}
		return false, -1
	}

	if ch == ',' {
		k := skipJSONSpaces(lookahead, j+1)
		if k >= len(lookahead) {
			return opts.atEOF, -1
		}
		afterComma := lookahead[k]
		if topBracket == '{' {
			if afterComma == '}' {
				p2 := skipJSONSpaces(lookahead, k+1)
				return (p2 >= len(lookahead) && opts.atEOF) || (p2 < len(lookahead) && lookahead[p2] != '"' && lookahead[p2] != ':'), -1
			}
			if afterComma != '"' {
				return false, -1
			}
			return scanCandidateJSONKeyAndValue(lookahead, k, opts.atEOF), -1
		}
		if afterComma == ']' {
			p2 := skipJSONSpaces(lookahead, k+1)
			return (p2 >= len(lookahead) && opts.atEOF) || (p2 < len(lookahead) && lookahead[p2] != '"' && lookahead[p2] != ':'), -1
		}
		return checkJSONValueStart(lookahead, k, opts.atEOF), -1
	}

	return false, -1
}

func classifyJSONStringQuoteLookaheadForKeysEx(lookahead string, opts quoteLookaheadOpts, expectingKey bool, topBracket byte, bracketStack []byte, allowedKeys map[string]struct{}) (bool, int) {
	if !expectingKey && topBracket == '{' && len(allowedKeys) > 0 {
		j := skipJSONSpaces(lookahead, 0)
		if j < len(lookahead) && lookahead[j] == ',' {
			k := skipJSONSpaces(lookahead, j+1)
			if k < len(lookahead) && lookahead[k] == '"' {
				if key, ok := extractCandidateJSONKeyName(lookahead, k); ok {
					if _, declared := allowedKeys[key]; !declared {
						// Embedded JSON literal inside a string value (e.g. Write content containing
						// `{"name": "app", "env": "prod"}`): do NOT split unless the candidate key
						// is a declared top-level property of this tool's schema (P1-10).
						return false, -1
					}
				}
			}
		}
	}
	return classifyJSONStringQuoteLookaheadEx(lookahead, opts, expectingKey, topBracket, bracketStack)
}

func extractCandidateJSONKeyName(lookahead string, quoteIdx int) (string, bool) {
	m := quoteIdx + 1
	keyEsc := false
	limit := quoteIdx + maxJSONKeyScanBytes
	if limit > len(lookahead) {
		limit = len(lookahead)
	}
	for m < limit {
		kc := lookahead[m]
		if keyEsc {
			keyEsc = false
		} else if kc == '\\' {
			keyEsc = true
		} else if kc == '\n' || kc == '\r' {
			return "", false
		} else if kc == '"' {
			n := skipJSONSpaces(lookahead, m+1)
			if n < len(lookahead) && lookahead[n] == ':' {
				return lookahead[quoteIdx+1 : m], true
			}
			return "", false
		}
		m++
	}
	return "", false
}

func scanCandidateJSONKeyAndValue(lookahead string, quoteIdx int, atEOF bool) bool {
	m := quoteIdx + 1
	keyEsc := false
	limit := quoteIdx + maxJSONKeyScanBytes
	if limit > len(lookahead) {
		limit = len(lookahead)
	}
	for m < limit {
		kc := lookahead[m]
		if keyEsc {
			keyEsc = false
		} else if kc == '\\' {
			keyEsc = true
		} else if kc == '\n' || kc == '\r' {
			return false
		} else if kc == '"' {
			n := skipJSONSpaces(lookahead, m+1)
			if n >= len(lookahead) || lookahead[n] != ':' {
				return false
			}
			return checkJSONValueStart(lookahead, n+1, atEOF)
		}
		m++
	}
	return false
}

func checkJSONValueStart(lookahead string, startIdx int, atEOF bool) bool {
	v := skipJSONSpaces(lookahead, startIdx)
	if v >= len(lookahead) {
		return false
	}
	c := lookahead[v]
	if c == '"' || c == '{' || c == '[' || c == '-' || (c >= '0' && c <= '9') {
		return true
	}
	for _, kw := range []string{"true", "false", "null"} {
		if strings.HasPrefix(lookahead[v:], kw) {
			end := v + len(kw)
			if end == len(lookahead) {
				return atEOF
			}
			nx := lookahead[end]
			if !((nx >= 'a' && nx <= 'z') || (nx >= 'A' && nx <= 'Z') || (nx >= '0' && nx <= '9') || nx == '_' || nx == '$') {
				return true
			}
		}
	}
	return false
}

func isValidPostTextParamTail(src, lowSrc string, cEnd int) bool {
	q := cEnd
	sawNL := false
	for q < len(src) && isXMLSpace(src[q]) {
		if src[q] == '\n' {
			sawNL = true
		}
		q++
	}
	if q >= len(src) {
		return true
	}
	switch src[q] {
	case '{':
		p := skipJSONSpaces(src, q+1)
		return p < len(src) && (src[p] == '"' || src[p] == '}')
	case '[':
		p := skipJSONSpaces(src, q+1)
		return p < len(src) && (src[p] == '{' || src[p] == ']')
	case 'C':
		if sawNL && strings.HasPrefix(src[q:], "CLIENT_TOOL_TEXT") {
			_, _, ok := matchClientTextOpenBounded(src, q)
			return ok
		}
		return false
	case '<':
		if _, ok := matchOuterCloseTagAt(lowSrc, q, []string{
			"client_tool_call", "tool_call", "function_call",
			"invoke", "antml:invoke", "function_calls", "antml:function_calls",
			"arguments", "parameters", "input",
		}, false); ok {
			return true
		}
		j := q + 1
		for j < len(src) && isXMLSpace(src[j]) {
			j++
		}
		rem := lowSrc[j:]
		if len(rem) > 64 {
			rem = rem[:64]
		}
		for _, tag := range []string{
			"tool_name", "function_name", "call_id", "tool_call_id",
			"arguments", "parameters", "input",
		} {
			if strings.HasPrefix(rem, tag) {
				k := j + len(tag)
				for k < len(lowSrc) && isXMLSpace(lowSrc[k]) {
					k++
				}
				if k < len(lowSrc) && lowSrc[k] == '>' {
					return true
				}
			}
		}
		for _, tag := range []string{
			"text_param", "invoke", "antml:invoke", "function_calls", "antml:function_calls",
		} {
			if strings.HasPrefix(rem, tag) {
				end := len(tag)
				if end < len(rem) && (rem[end] == '>' || rem[end] == '/' || isXMLSpace(rem[end])) {
					return true
				}
			}
		}
		return false
	default:
		return false
	}
}

func checkPostCloseXMLBoundaryWithOpts(lookahead string, pos int, topClosed bool, opts quoteLookaheadOpts) bool {
	rem := lookahead[pos:]
	if len(rem) > 64 {
		rem = rem[:64]
	}
	remAtEOF := opts.atEOF && len(lookahead)-pos <= len(rem)
	low := asciiLowerCopy(rem)
	hasXMLTagBoundary := func(p string) bool {
		if !strings.HasPrefix(low, p) {
			return false
		}
		if len(low) == len(p) {
			return remAtEOF
		}
		return low[len(p)] == '>' || isXMLSpace(low[len(p)])
	}
	if _, ok := matchOuterCloseTagAt(low, 0, []string{
		"client_tool_call", "tool_call", "function_call",
		"parameter", "invoke", "antml:parameter", "antml:invoke",
		"function_calls", "antml:function_calls",
	}, remAtEOF); ok {
		return true
	}
	for _, pfx := range []string{"<invoke", "<antml:invoke"} {
		if hasXMLTagBoundary(pfx) {
			return true
		}
	}
	if !topClosed {
		return false
	}
	if _, ok := matchOuterCloseTagAt(low, 0, []string{"arguments", "input", "parameters"}, remAtEOF); ok {
		return true
	}
	for _, pfx := range []string{"<tool_name", "<function_name", "<call_id", "<tool_call_id"} {
		if hasXMLTagBoundary(pfx) {
			return true
		}
	}
	// Fast prefix reject on the <=64-byte slice to avoid allocating asciiLowerCopy(lookahead)
	// on non-<text_param tags.
	if len(low) == 0 || low[0] != '<' {
		return false
	}
	tpIdx := 1
	for tpIdx < len(low) && isXMLSpace(low[tpIdx]) {
		tpIdx++
	}
	if !strings.HasPrefix(low[tpIdx:], "text_param") {
		return false
	}
	if tpIdx+len("text_param") < len(low) {
		nx := low[tpIdx+len("text_param")]
		if !isXMLSpace(nx) && nx != '>' {
			return false
		}
	}

	var src, lowSrc string
	absPos := pos
	if opts.fullText != "" && opts.fullLower != "" {
		src = opts.fullText
		lowSrc = opts.fullLower
		absPos = opts.basePos + pos
	} else {
		src = lookahead[pos:]
		lowSrc = asciiLowerCopy(src)
		absPos = 0
	}
	k, valStart, okTP := matchTextParamOpenBounded(src, lowSrc, absPos)
	if !okTP || k == "" {
		return false
	}
	var cEnd int
	var okClose bool
	if opts.findTextParamEndAbs != nil && opts.fullText != "" {
		cEnd, okClose = opts.findTextParamEndAbs(valStart)
	} else {
		_, cEnd, okClose = findTextParamCloseFrom(lowSrc, valStart)
	}
	if !okClose {
		return false
	}
	return isValidPostTextParamTail(src, lowSrc, cEnd)
}

func countNetUnquotedClosingBraces(slice string) int {
	inStr := false
	esc := false
	netClose := 0
	for i := 0; i < len(slice); i++ {
		c := slice[i]
		if inStr {
			if esc {
				esc = false
			} else if c == '\\' {
				esc = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
		} else if c == '{' {
			netClose--
		} else if c == '}' {
			netClose++
		}
	}
	return netClose
}

func isJSONSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}

func skipJSONSpaces(s string, i int) int {
	for i < len(s) && isJSONSpace(s[i]) {
		i++
	}
	return i
}

func isASCIIHex4(s string) bool {
	if len(s) != 4 {
		return false
	}
	for i := 0; i < 4; i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func cleanInnerScalar(s string) string {
	s = strings.TrimSpace(s)
	if m := reCDATAWrap.FindStringSubmatch(s); len(m) == 2 {
		s = strings.TrimSpace(m[1])
	}
	return s
}

func cleanJSONBlock(s string) string {
	s = strings.TrimSpace(s)
	if m := reCDATAWrap.FindStringSubmatch(s); len(m) == 2 {
		s = strings.TrimSpace(m[1])
	}
	if m := reFenceWrap.FindStringSubmatch(s); len(m) == 2 {
		s = strings.TrimSpace(m[1])
	}
	return s
}

func firstStr(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := m[k].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}
