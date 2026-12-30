package tools

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"math"
	"regexp"
	"sort"
	"strings"

	"github.com/cpa-awsquick/cpa-awsquick/internal/mdscan"
)

type ParsedToolCall struct {
	ID            string
	Name          string
	InputJSON     json.RawMessage
	MalformedArgs bool
}

var (
	reToolName        = regexp.MustCompile(`(?is)<\s*(?:tool_name|name|function_name)\s*>(.*?)<\s*/\s*(?:tool_name|name|function_name)\s*>`)
	reCallIDTag       = regexp.MustCompile(`(?is)<\s*(?:call_id|id|tool_call_id)\s*>(.*?)<\s*/\s*(?:call_id|id|tool_call_id)\s*>`)
	reToolArgs        = regexp.MustCompile(`(?is)<\s*(?:arguments|input|parameters)\s*>(.*?)<\s*/\s*(?:arguments|input|parameters)\s*>`)
	reFuncCallsBlock  = regexp.MustCompile(`(?is)<\s*(?:[a-z0-9_]+:)?function_calls\s*>(.*?)<\s*/\s*(?:[a-z0-9_]+:)?function_calls\s*>`)
	reInvokeTag       = regexp.MustCompile(`(?is)<\s*(?:[a-z0-9_]+:)?invoke\s+[^>]*?name\s*=\s*["']([^"']+)["'][^>]*>(.*?)<\s*/\s*(?:[a-z0-9_]+:)?invoke\s*>`)
	reParamTag        = regexp.MustCompile(`(?is)<\s*(?:[a-z0-9_]+:)?parameter\s+[^>]*?name\s*=\s*["']([^"']+)["'][^>]*>(.*?)<\s*/\s*(?:[a-z0-9_]+:)?parameter\s*>`)
	reTextParamTag    = regexp.MustCompile(`(?is)<\s*text_param\s+(?:name|key)\s*=\s*["']([^"']+)["']\s*>(.*?)<\s*/\s*text_param\s*>`)
	reTextParamOpenAt = regexp.MustCompile(`(?is)^<\s*text_param\s+(?:name|key)\s*=\s*["']([^"']+)["']\s*>`)
	reTextParamClose  = regexp.MustCompile(`(?is)<\s*/\s*text_param\s*>`)
	reClientToolText  = regexp.MustCompile(`(?ms)(?:^|\r?\n)\s*CLIENT_TOOL_TEXT\s+(?:key\s*=\s*)?([A-Za-z0-9_.\-]+)\s*\r?\n(?:(.*?)\r?\n)?\s*END_CLIENT_TOOL_TEXT\s*(?:\r?\n|$)`)
	reClientTextOpen  = regexp.MustCompile(`^CLIENT_TOOL_TEXT[ \t]+(?:key[ \t]*=[ \t]*)?([A-Za-z0-9_.\-]+)[ \t]*\r?\n`)
	reClientTextEnd   = regexp.MustCompile(`(?m)\r?\n[ \t]*END_CLIENT_TOOL_TEXT[ \t]*(?:\r?\n|$)`)
	reFencedBlock     = regexp.MustCompile("(?is)```(?:json)?\\s*\\r?\\n(.*?)\\r?\\n\\s*```")
	reCDATAWrap       = regexp.MustCompile(`(?is)^\s*<!\[CDATA\[(.*?)\]\]>\s*$`)
	reFenceWrap       = regexp.MustCompile("(?is)^\\s*```(?:json)?\\s*(.*?)\\s*```\\s*$")
)

// NewToolCallID generates an Anthropic-compatible toolu_ identifier.
func NewToolCallID() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "toolu_fallback0001"
	}
	return "toolu_" + hex.EncodeToString(b[:])
}

// ParseClientToolCall parses a single Track A tool call (backwards-compatible wrapper over ParseClientToolCalls).
func ParseClientToolCall(inner string, fallbackID string) (ParsedToolCall, bool) {
	calls, ok := ParseClientToolCalls(inner, fallbackID, nil)
	if !ok || len(calls) == 0 {
		return ParsedToolCall{}, false
	}
	return calls[0], true
}

// ParseClientToolCalls parses Track A XML (<tool_name> + <arguments>), raw-literal text overrides
// (<text_param> / CLIENT_TOOL_TEXT), <invoke name="..."><parameter...>, and raw JSON tool envelopes
// including single objects, JSON arrays, and OpenAI wrapper shapes (tool_calls / tool_call / function_call / calls).
func ParseClientToolCalls(inner string, fallbackID string, decls []ToolDecl) ([]ParsedToolCall, bool) {
	trimmed := strings.TrimSpace(inner)
	if trimmed == "" {
		return nil, false
	}

	id := strings.TrimSpace(fallbackID)
	if id == "" {
		id = NewToolCallID()
	}

	stripped, textParams, dupTextParam := extractOuterTextParamBlocksChecked(trimmed)
	if stripped == "" {
		return nil, false
	}

	// Track A2: <tool_name> + optional <arguments|input|parameters> / <call_id>
	extractedArgs, aStart, aEnd, okArgs := extractMatchingXMLArgsTagWithBounds(stripped)
	outerSearch := stripped
	if okArgs && aStart >= 0 && aEnd > aStart && aEnd <= len(stripped) {
		// Mask the matched <arguments|input|parameters> span with equal-length spaces so
		// literal <tool_name>/<name>/<id>/<call_id> tags inside argument values never match
		// or overlap spans during onlyXMLWhitespaceOutsideSpans verification.
		outerSearch = stripped[:aStart] + strings.Repeat(" ", aEnd-aStart) + stripped[aEnd:]
	}
	if nameLoc := reToolName.FindStringSubmatchIndex(outerSearch); len(nameLoc) == 4 {
		name := cleanInnerScalar(stripped[nameLoc[2]:nameLoc[3]])
		if name == "" {
			return nil, false
		}
		spans := [][2]int{{nameLoc[0], nameLoc[1]}}
		rawArgs := "{}"
		hasExplicitArgs := false
		if okArgs {
			rawArgs = extractedArgs
			hasExplicitArgs = true
			spans = append(spans, [2]int{aStart, aEnd})
		}
		if cidLoc := reCallIDTag.FindStringSubmatchIndex(outerSearch); len(cidLoc) == 4 {
			if id == "" || strings.HasPrefix(id, "toolu_") {
				if cid := cleanInnerScalar(stripped[cidLoc[2]:cidLoc[3]]); cid != "" {
					id = cid
				}
			}
			spans = append(spans, [2]int{cidLoc[0], cidLoc[1]})
		}
		if onlyXMLWhitespaceOutsideSpans(stripped, spans) {
			normJSON, malformed := normalizeArgsJSONWithTextParams(rawArgs, textParams, hasExplicitArgs)
			return []ParsedToolCall{{
				ID:            id,
				Name:          name,
				InputJSON:     normJSON,
				MalformedArgs: malformed || dupTextParam,
			}}, true
		}
	}

	// Track A1: pure/outer-wrapped <invoke> (outer <text_param>/CLIENT_TOOL_TEXT already extracted).
	if invSource, okWrapper := unwrapOptionalFuncCallsWrapper(stripped); okWrapper {
		if invMatches := extractBalancedNamedTagBlocks(invSource, "invoke"); len(invMatches) > 0 && onlyXMLWhitespaceOutsideNamedBlocks(invSource, invMatches) {
			out := make([]ParsedToolCall, 0, len(invMatches))
			for idx, mInv := range invMatches {
				name := strings.TrimSpace(mInv.name)
				if name == "" {
					continue
				}
				callID := id
				if idx > 0 {
					callID = NewToolCallID()
				}
				params, dupParam := parseXMLInvokeParamsChecked(mInv.body, textParams, decls, name)
				if dupParam || dupTextParam {
					return nil, false
				}
				b, _ := MarshalJSONNoEscapeHTML(params)
				out = append(out, ParsedToolCall{
					ID:        callID,
					Name:      name,
					InputJSON: json.RawMessage(b),
				})
			}
			if len(out) > 0 {
				return out, true
			}
		}
	}

	clean := cleanJSONBlock(stripped)
	if calls, ok := parseJSONToolEnvelopes(clean, id, textParams, decls, false, false); ok {
		if dupTextParam {
			for i := range calls {
				calls[i].MalformedArgs = true
			}
		}
		return calls, true
	}

	return nil, false
}

var strictFallbackEnvelopeKeys = map[string]struct{}{
	"type": {}, "id": {}, "tool_call_id": {}, "call_id": {},
	"name": {}, "tool_name": {}, "tool": {}, "function": {},
	"input": {}, "arguments": {}, "parameters": {}, "args": {},
}

func isStrictFallbackWrapperObject(obj map[string]any, wrapperKey string) bool {
	if len(obj) == 0 {
		return false
	}
	wk := strings.ToLower(strings.TrimSpace(wrapperKey))
	for k := range obj {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk != wk && lk != "type" && lk != "id" {
			return false
		}
	}
	return true
}

func isStrictFallbackEnvelopeObject(obj map[string]any, decls []ToolDecl) bool {
	if len(obj) == 0 {
		return false
	}
	for k := range obj {
		if _, ok := strictFallbackEnvelopeKeys[strings.ToLower(strings.TrimSpace(k))]; !ok {
			return false
		}
	}
	if fnMap, ok := obj["function"].(map[string]any); ok {
		if firstStr(fnMap, "name", "tool_name") == "" {
			return false
		}
		for _, k := range []string{"arguments", "input", "parameters", "args"} {
			if v, exists := fnMap[k]; exists && isObjectOrJSONObjectString(v) {
				return true
			}
		}
		return false
	}
	typ := strings.ToLower(firstStr(obj, "type"))
	if typ == "tool_use" || firstStr(obj, "tool_name") != "" {
		return true
	}
	for _, k := range []string{"input", "arguments", "parameters"} {
		if v, exists := obj[k]; exists && isObjectOrJSONObjectString(v) {
			return true
		}
	}
	// Allow zero-argument declared tools (only envelope metadata keys, no required schema fields)
	// while still rejecting unrelated metadata objects such as package.json.
	for _, k := range []string{"input", "arguments", "parameters", "args"} {
		if _, exists := obj[k]; exists {
			return false
		}
	}
	if name := firstStr(obj, "name", "tool_name", "tool"); name != "" && len(decls) > 0 {
		if canon, ok := ResolveToolName(decls, name); ok && !hasMissingRequiredSchemaFields(canon, json.RawMessage("{}"), decls) {
			return true
		}
	}
	return false
}

func isObjectOrJSONObjectString(v any) bool {
	switch x := v.(type) {
	case map[string]any:
		return true
	case string:
		t := strings.TrimSpace(x)
		if t == "" {
			return true
		}
		var m map[string]any
		return strings.HasPrefix(t, "{") && json.Unmarshal([]byte(t), &m) == nil
	default:
		return false
	}
}

func inferPropsFromRawEnvelope(src string, decls []ToolDecl) map[string]struct{} {
	if len(decls) == 0 {
		return nil
	}
	if m := reEnvelopeToolNameHint.FindStringSubmatch(src); len(m) == 2 {
		if canon, ok := ResolveToolName(decls, m[1]); ok {
			return schemaPropertySetForTool(canon, decls)
		}
	}
	return nil
}

var reEnvelopeToolNameHint = regexp.MustCompile(`(?i)"(?:tool_name|name)"\s*:\s*"([^"\\]+)"`)

func unmarshalJSONUseNumber(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	return dec.Decode(dst)
}

func parseJSONToolEnvelopes(clean, fallbackID string, textParams map[string]string, decls []ToolDecl, requireDeclared bool, strictFallback bool) ([]ParsedToolCall, bool) {
	if !strings.HasPrefix(clean, "{") && !strings.HasPrefix(clean, "[") {
		return nil, false
	}
	tryDecodeWithParams := func(src string, tp map[string]string) ([]ParsedToolCall, bool) {
		rawSrc := []byte(src)
		if strings.HasPrefix(src, "[") {
			var rawElems []json.RawMessage
			if json.Unmarshal(rawSrc, &rawElems) != nil || len(rawElems) == 0 {
				return nil, false
			}
			out := make([]ParsedToolCall, 0, len(rawElems))
			for idx, rawItem := range rawElems {
				dupErr := validateJSONObjectNoDuplicateKeys(rawItem)
				var item map[string]any
				if unmarshalJSONUseNumber(rawItem, &item) != nil || item == nil {
					if requireDeclared {
						return nil, false
					}
					continue
				}
				fid := fallbackID
				if idx > 0 || fid == "" {
					fid = NewToolCallID()
				}
				if strictFallback && !isStrictFallbackEnvelopeObject(item, decls) {
					return nil, false
				}
				call, ok := parseToolCallObjectWithDecls(item, fid, tp, decls)
				if !ok {
					if requireDeclared {
						return nil, false
					}
					continue
				}
				if dupErr != nil {
					call.MalformedArgs = true
					return []ParsedToolCall{call}, false
				}
				if requireDeclared {
					canon, declOK := ResolveToolName(decls, call.Name)
					if !declOK {
						return nil, false
					}
					call.Name = canon
				}
				out = append(out, call)
			}
			return out, len(out) > 0
		}

		// Check duplicate keys on raw envelope JSON BEFORE decoding into map[string]any.
		dupEnvelopeErr := validateJSONObjectNoDuplicateKeys(rawSrc)
		var obj map[string]any
		if unmarshalJSONUseNumber(rawSrc, &obj) != nil || obj == nil {
			return nil, false
		}
		if dupEnvelopeErr != nil {
			return nil, false
		}
		for _, arrKey := range []string{"tool_calls", "toolCalls", "calls"} {
			if rawArr, ok := obj[arrKey].([]any); ok && len(rawArr) > 0 {
				if strictFallback && !isStrictFallbackWrapperObject(obj, arrKey) {
					return nil, false
				}
				out := make([]ParsedToolCall, 0, len(rawArr))
				for idx, elem := range rawArr {
					item, okMap := elem.(map[string]any)
					if !okMap {
						if requireDeclared || strictFallback {
							return nil, false
						}
						continue
					}
					if strictFallback && !isStrictFallbackEnvelopeObject(item, decls) {
						return nil, false
					}
					fid := fallbackID
					if idx > 0 || fid == "" {
						fid = NewToolCallID()
					}
					call, okCall := parseToolCallObjectWithDecls(item, fid, tp, decls)
					if !okCall {
						if requireDeclared || strictFallback {
							return nil, false
						}
						continue
					}
					if requireDeclared {
						canon, declOK := ResolveToolName(decls, call.Name)
						if !declOK {
							return nil, false
						}
						call.Name = canon
					}
					out = append(out, call)
				}
				if len(out) > 0 {
					return out, true
				}
			}
		}
		for _, objKey := range []string{"tool_call", "toolCall", "function_call", "functionCall"} {
			if sub, ok := obj[objKey].(map[string]any); ok {
				if strictFallback && (!isStrictFallbackWrapperObject(obj, objKey) || !isStrictFallbackEnvelopeObject(sub, decls)) {
					return nil, false
				}
				if call, okCall := parseToolCallObjectWithDecls(sub, fallbackID, tp, decls); okCall {
					if requireDeclared {
						canon, declOK := ResolveToolName(decls, call.Name)
						if !declOK {
							return nil, false
						}
						call.Name = canon
					}
					return []ParsedToolCall{call}, true
				}
			}
		}

		if call, ok := parseToolCallObjectWithDecls(obj, fallbackID, tp, decls); ok {
			if strictFallback && !isStrictFallbackEnvelopeObject(obj, decls) {
				return nil, false
			}
			if requireDeclared {
				canon, declOK := ResolveToolName(decls, call.Name)
				if !declOK {
					return nil, false
				}
				call.Name = canon
			}
			return []ParsedToolCall{call}, true
		}
		return nil, false
	}

	if calls, ok := tryDecodeWithParams(clean, textParams); ok {
		return calls, true
	}
	if repaired := quoteInvalidStringEscapes(clean); repaired != clean {
		if calls, ok := tryDecodeWithParams(repaired, textParams); ok {
			return calls, true
		}
	}
	if repaired, usedMissingClose := repairMalformedJSONForPropsTracked(clean, inferPropsFromRawEnvelope(clean, decls)); repaired != clean {
		// Never silently merge extracted <text_param> blocks into a truncated JSON envelope
		// that required Pass 2 missing-brace synthesis or allowMissingOuter repair.
		tp := textParams
		if usedMissingClose {
			tp = nil
		}
		if calls, ok := tryDecodeWithParams(repaired, tp); ok {
			if usedMissingClose && len(textParams) > 0 {
				for i := range calls {
					calls[i].MalformedArgs = true
				}
			}
			return calls, true
		}
	}
	return nil, false
}

type namedXMLTagBlock struct {
	name       string
	body       string
	startIndex int
	endIndex   int
	bodyStart  int
	bodyEnd    int
}

var (
	reInvokeOpen    = regexp.MustCompile(`(?is)<\s*(?:[a-z0-9_]+:)?invoke\s+[^>]*?name\s*=\s*["']([^"']+)["'][^>]*>`)
	reInvokeClose   = regexp.MustCompile(`(?is)<\s*/\s*(?:[a-z0-9_]+:)?invoke\s*>`)
	reParamOpen     = regexp.MustCompile(`(?is)<\s*(?:[a-z0-9_]+:)?parameter\s+[^>]*?name\s*=\s*["']([^"']+)["'][^>]*>`)
	reParamClose    = regexp.MustCompile(`(?is)<\s*/\s*(?:[a-z0-9_]+:)?parameter\s*>`)
	reParamCloseAny = regexp.MustCompile(`(?is)<\s*/\s*(?:[a-z0-9_]+:)?parameter\s*>`)

	reFuncCallsOpenAnchored  = regexp.MustCompile(`(?is)^<\s*(?:[a-z0-9_]+:)?function_calls\s*>`)
	reFuncCallsCloseAnchored = regexp.MustCompile(`(?is)^<\s*/\s*(?:[a-z0-9_]+:)?function_calls\s*>`)
	reFuncCallsClose         = regexp.MustCompile(`(?is)<\s*/\s*(?:[a-z0-9_]+:)?function_calls\s*>`)
	reInvokeOpenAnchored     = regexp.MustCompile(`(?is)^<\s*(?:[a-z0-9_]+:)?invoke\s+[^>]*?name\s*=\s*["']([^"']+)["'][^>]*?(\/?)\s*>`)
	reInvokeCloseAnchored    = regexp.MustCompile(`(?is)^<\s*/\s*(?:[a-z0-9_]+:)?invoke\s*>`)
	reParamOpenAnchored      = regexp.MustCompile(`(?is)^<\s*(?:[a-z0-9_]+:)?parameter\s+[^>]*?name\s*=\s*["']([^"']+)["'][^>]*>`)
	reParamCloseAnchored     = regexp.MustCompile(`(?is)^<\s*/\s*(?:[a-z0-9_]+:)?parameter\s*>`)
)

// extractBalancedNamedTagBlocks extracts `<tag name="...">...</tag>` blocks using
// the shared strict XML attribute scanner and nesting-depth tracking so paired
// `<parameter>` / `<invoke>` literals inside code strings cannot split an outer block
// or inject forged sibling parameters.
func extractBalancedNamedTagBlocks(s string, kind string) []namedXMLTagBlock {
	return extractBalancedNamedTagBlocksWithSchema(s, kind, nil)
}

type namedXMLTok struct {
	start       int
	end         int
	isOpen      bool
	isSelfClose bool
	name        string
}

func extractStrictSchemaBalancedTail(s string, toks []namedXMLTok, cursorStart int, schemaCanon map[string]string, usedNames map[string]struct{}) ([]namedXMLTagBlock, bool) {
	if len(toks) == 0 || len(schemaCanon) == 0 {
		return nil, false
	}
	var out []namedXMLTagBlock
	seen := make(map[string]struct{}, len(usedNames)+len(toks))
	for k := range usedNames {
		seen[k] = struct{}{}
	}
	cursor := cursorStart
	depth := 0
	curOpenIdx := -1
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		if t.isOpen {
			if t.isSelfClose {
				if depth == 0 {
					if t.start < cursor || !isASCIIXMLWS(s[cursor:t.start]) {
						return nil, false
					}
					lk := strings.ToLower(strings.TrimSpace(t.name))
					if _, inSchema := schemaCanon[lk]; !inSchema {
						return nil, false
					}
					if _, dup := seen[lk]; dup {
						return nil, false
					}
					seen[lk] = struct{}{}
					out = append(out, namedXMLTagBlock{
						name:       t.name,
						body:       "",
						startIndex: t.start,
						endIndex:   t.end,
						bodyStart:  t.end,
						bodyEnd:    t.end,
					})
					cursor = t.end
				}
				continue
			}
			if depth == 0 {
				if t.start < cursor || !isASCIIXMLWS(s[cursor:t.start]) {
					return nil, false
				}
				curOpenIdx = i
			}
			depth++
			continue
		}
		if depth == 0 {
			return nil, false
		}
		depth--
		if depth == 0 {
			openTok := toks[curOpenIdx]
			lk := strings.ToLower(strings.TrimSpace(openTok.name))
			if _, inSchema := schemaCanon[lk]; !inSchema {
				return nil, false
			}
			if _, dup := seen[lk]; dup {
				return nil, false
			}
			seen[lk] = struct{}{}
			out = append(out, namedXMLTagBlock{
				name:       openTok.name,
				body:       s[openTok.end:t.start],
				startIndex: openTok.start,
				endIndex:   t.end,
				bodyStart:  openTok.end,
				bodyEnd:    t.start,
			})
			cursor = t.end
			curOpenIdx = -1
		}
	}
	if depth != 0 || curOpenIdx >= 0 || len(out) == 0 || !isASCIIXMLWS(s[cursor:]) {
		return nil, false
	}
	return out, true
}

func extractBalancedNamedTagBlocksWithSchema(s string, kind string, schemaCanon map[string]string) []namedXMLTagBlock {
	if kind != "invoke" && kind != "parameter" {
		return nil
	}
	b := []byte(s)
	var toks []namedXMLTok
	if kind == "invoke" {
		toks = scanInvokeNamedXMLTokens(s, b)
	} else {
		for pos := 0; pos < len(b); {
			rel := bytes.IndexByte(b[pos:], '<')
			if rel < 0 {
				break
			}
			pos += rel
			if after, name, selfClosed, st := scanNamedXMLOpenTagAt(b, pos, kind); st == 2 {
				toks = append(toks, namedXMLTok{start: pos, end: after, isOpen: true, isSelfClose: selfClosed, name: name})
				pos = after
				continue
			}
			if after, st := matchNamedXMLCloseTagAt(b, pos, kind); st == 2 {
				toks = append(toks, namedXMLTok{start: pos, end: after, isOpen: false})
				pos = after
				continue
			}
			pos++
		}
	}
	if len(toks) == 0 {
		return nil
	}

	var out []namedXMLTagBlock
	seenNames := make(map[string]struct{})
	depth := 0
	curOpenIdx := -1
	lastDepthZeroClose := -1
	lastCloseIdx := -1
	flushCur := func() {
		if curOpenIdx < 0 {
			return
		}
		closeIdx := lastDepthZeroClose
		if closeIdx < 0 && lastCloseIdx > curOpenIdx {
			closeIdx = lastCloseIdx
		}
		if closeIdx >= 0 {
			seenNames[strings.ToLower(strings.TrimSpace(toks[curOpenIdx].name))] = struct{}{}
			out = append(out, namedXMLTagBlock{
				name:       toks[curOpenIdx].name,
				body:       s[toks[curOpenIdx].end:toks[closeIdx].start],
				startIndex: toks[curOpenIdx].start,
				endIndex:   toks[closeIdx].end,
				bodyStart:  toks[curOpenIdx].end,
				bodyEnd:    toks[closeIdx].start,
			})
		}
		curOpenIdx = -1
		lastDepthZeroClose = -1
		lastCloseIdx = -1
	}
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		if t.isOpen {
			if t.isSelfClose {
				if depth == 0 {
					flushCur()
					seenNames[strings.ToLower(strings.TrimSpace(t.name))] = struct{}{}
					out = append(out, namedXMLTagBlock{
						name:       t.name,
						body:       "",
						startIndex: t.start,
						endIndex:   t.end,
						bodyStart:  t.end,
						bodyEnd:    t.end,
					})
				}
				continue
			}
			if depth == 0 {
				flushCur()
				curOpenIdx = i
			}
			depth++
		} else {
			if curOpenIdx >= 0 {
				lastCloseIdx = i
			}
			if depth > 0 {
				depth--
				if depth == 0 {
					lastDepthZeroClose = i
				}
			} else if curOpenIdx >= 0 {
				// Extra literal close tag inside the current block before any next top-level open:
				// extend the current block's closing boundary to this later close tag.
				lastDepthZeroClose = i
			}
		}
	}
	// Only recover sibling parameters after an unpaired inner `<parameter name="x">` when the
	// ENTIRE remaining tail is strictly depth-balanced, whitespace-separated, declared in schemaCanon,
	// and disjoint from already seen parameter names.
	if curOpenIdx >= 0 && lastDepthZeroClose < 0 && lastCloseIdx > curOpenIdx && kind == "parameter" && len(schemaCanon) > 0 {
		usedNames := make(map[string]struct{}, len(seenNames)+1)
		for k := range seenNames {
			usedNames[k] = struct{}{}
		}
		usedNames[strings.ToLower(strings.TrimSpace(toks[curOpenIdx].name))] = struct{}{}
		for c := curOpenIdx + 1; c <= lastCloseIdx; c++ {
			if toks[c].isOpen || c+1 >= len(toks) || !toks[c+1].isOpen {
				continue
			}
			if !isASCIIXMLWS(s[toks[c].end:toks[c+1].start]) {
				continue
			}
			if tailBlocks, okTail := extractStrictSchemaBalancedTail(s, toks[c+1:], toks[c].end, schemaCanon, usedNames); okTail {
				out = append(out, namedXMLTagBlock{
					name:       toks[curOpenIdx].name,
					body:       s[toks[curOpenIdx].end:toks[c].start],
					startIndex: toks[curOpenIdx].start,
					endIndex:   toks[c].end,
					bodyStart:  toks[curOpenIdx].end,
					bodyEnd:    toks[c].start,
				})
				out = append(out, tailBlocks...)
				return out
			}
		}
	}
	flushCur()
	return out
}

type invokeScanKind uint8

const (
	invScanInvokeOpen invokeScanKind = iota
	invScanInvokeSelfClose
	invScanInvokeClose
	invScanParamOpen
	invScanParamSelfClose
	invScanParamClose
	invScanFuncClose
)

type invokeScanTok struct {
	kind  invokeScanKind
	start int
	end   int
	name  string
}

// scanInvokeNamedXMLTokens tokenizes `<invoke>`/`</invoke>`/`<parameter>`/`</parameter>`/`</function_calls>`
// in a single linear O(n) pass and precomputes `validSiblingTail` so recovery of an outer `</invoke>`
// across an unpaired nested `<parameter>` never penetrates sibling `<invoke>` bodies and never degrades to O(n^2).
func scanInvokeNamedXMLTokens(s string, b []byte) []namedXMLTok {
	var rawToks []invokeScanTok
	for pos := 0; pos < len(b); {
		rel := bytes.IndexByte(b[pos:], '<')
		if rel < 0 {
			break
		}
		pos += rel
		if after, _, selfClosed, st := scanNamedXMLOpenTagAt(b, pos, "parameter"); st == 2 {
			k := invScanParamOpen
			if selfClosed {
				k = invScanParamSelfClose
			}
			rawToks = append(rawToks, invokeScanTok{kind: k, start: pos, end: after})
			pos = after
			continue
		}
		if after, st := matchNamedXMLCloseTagAt(b, pos, "parameter"); st == 2 {
			rawToks = append(rawToks, invokeScanTok{kind: invScanParamClose, start: pos, end: after})
			pos = after
			continue
		}
		if after, name, selfClosed, st := scanNamedXMLOpenTagAt(b, pos, "invoke"); st == 2 {
			k := invScanInvokeOpen
			if selfClosed {
				k = invScanInvokeSelfClose
			}
			rawToks = append(rawToks, invokeScanTok{kind: k, start: pos, end: after, name: name})
			pos = after
			continue
		}
		if after, st := matchNamedXMLCloseTagAt(b, pos, "invoke"); st == 2 {
			rawToks = append(rawToks, invokeScanTok{kind: invScanInvokeClose, start: pos, end: after})
			pos = after
			continue
		}
		if after, st := matchNamedXMLCloseTagAt(b, pos, "function_calls"); st == 2 {
			rawToks = append(rawToks, invokeScanTok{kind: invScanFuncClose, start: pos, end: after})
			pos = after
			continue
		}
		pos++
	}
	if len(rawToks) == 0 {
		return nil
	}

	m := len(rawToks)
	matchInvClose := make([]int, m)
	for i := range matchInvClose {
		matchInvClose[i] = -1
	}
	type invFrame struct {
		tokIdx   int
		parDepth int
	}
	type specFrame struct {
		tokIdx int
		remPar int
	}
	var invStack []invFrame
	var specPopped []specFrame
	for i, rt := range rawToks {
		switch rt.kind {
		case invScanParamOpen:
			if len(invStack) > 0 {
				invStack[len(invStack)-1].parDepth++
			} else if len(specPopped) > 0 {
				specPopped[len(specPopped)-1].remPar++
			}
		case invScanParamClose:
			if len(invStack) > 0 {
				if invStack[len(invStack)-1].parDepth > 0 {
					invStack[len(invStack)-1].parDepth--
				}
			} else if len(specPopped) > 0 && specPopped[len(specPopped)-1].remPar > 0 {
				specPopped[len(specPopped)-1].remPar--
			}
		case invScanInvokeOpen:
			if len(invStack) == 0 || invStack[len(invStack)-1].parDepth == 0 {
				invStack = append(invStack, invFrame{tokIdx: i})
			}
		case invScanInvokeClose:
			prevParam := i > 0 &&
				(rawToks[i-1].kind == invScanParamClose || rawToks[i-1].kind == invScanParamSelfClose) &&
				isASCIIXMLWS(s[rawToks[i-1].end:rt.start])
			if len(invStack) > 0 {
				top := invStack[len(invStack)-1]
				structuralBoundary := top.parDepth == 0 ||
					(prevParam &&
						(i+1 == m ||
							(isASCIIXMLWS(s[rt.end:rawToks[i+1].start]) &&
								(rawToks[i+1].kind == invScanInvokeOpen ||
									rawToks[i+1].kind == invScanInvokeSelfClose ||
									rawToks[i+1].kind == invScanFuncClose))))
				if structuralBoundary {
					invStack = invStack[:len(invStack)-1]
					matchInvClose[top.tokIdx] = i
					if top.parDepth > 0 && len(invStack) == 0 {
						specPopped = append(specPopped, specFrame{tokIdx: top.tokIdx, remPar: top.parDepth})
					}
				}
			} else if prevParam && len(specPopped) > 0 {
				totalRem := 0
				for idx := range specPopped {
					totalRem += specPopped[idx].remPar
					if idx > 0 {
						matchInvClose[specPopped[idx].tokIdx] = -1
					}
				}
				matchInvClose[specPopped[0].tokIdx] = i
				if totalRem == 0 {
					specPopped = specPopped[:0]
				} else {
					specPopped[0].remPar = totalRem
					specPopped = specPopped[:1]
				}
			}
		}
	}

	afterPos := func(idx int) int {
		if idx == 0 {
			return 0
		}
		return rawToks[idx-1].end
	}
	validSiblingTail := make([]bool, m+1)
	validSiblingTail[m] = isASCIIXMLWS(s[afterPos(m):])
	for idx := m - 1; idx >= 0; idx-- {
		rt := rawToks[idx]
		switch rt.kind {
		case invScanFuncClose:
			validSiblingTail[idx] = isASCIIXMLWS(s[afterPos(idx):rt.start]) && idx+1 == m && isASCIIXMLWS(s[rt.end:])
		case invScanInvokeSelfClose:
			validSiblingTail[idx] = isASCIIXMLWS(s[afterPos(idx):rt.start]) && validSiblingTail[idx+1]
		case invScanInvokeOpen:
			c := matchInvClose[idx]
			if c <= idx || !validSiblingTail[c+1] || !isASCIIXMLWS(s[afterPos(idx):rt.start]) {
				validSiblingTail[idx] = false
				continue
			}
			// Intervals [idx, c] reaching validSiblingTail[c+1] == true are pairwise disjoint,
			// so this interior verification visits each token at most once across the full pass.
			pDepth := 0
			curParOpen := -1
			lastParClose := -1
			prevBlockEnd := rt.end
			okInterior := true
			for t := idx + 1; t < c; t++ {
				it := rawToks[t]
				if pDepth == 0 {
					switch it.kind {
					case invScanParamSelfClose:
						if curParOpen >= 0 {
							if lastParClose < 0 || !isASCIIXMLWS(s[rawToks[lastParClose].end:it.start]) {
								okInterior = false
								break
							}
							prevBlockEnd = rawToks[lastParClose].end
							curParOpen = -1
							lastParClose = -1
						} else if !isASCIIXMLWS(s[prevBlockEnd:it.start]) {
							okInterior = false
							break
						}
						prevBlockEnd = it.end
					case invScanParamOpen:
						if curParOpen >= 0 {
							if lastParClose < 0 || !isASCIIXMLWS(s[rawToks[lastParClose].end:it.start]) {
								okInterior = false
								break
							}
							prevBlockEnd = rawToks[lastParClose].end
							lastParClose = -1
						} else if !isASCIIXMLWS(s[prevBlockEnd:it.start]) {
							okInterior = false
							break
						}
						curParOpen = t
						pDepth = 1
					case invScanParamClose:
						if curParOpen < 0 {
							okInterior = false
							break
						}
						lastParClose = t
					default:
						if curParOpen < 0 {
							okInterior = false
							break
						}
					}
				} else {
					if it.kind == invScanParamOpen {
						pDepth++
					} else if it.kind == invScanParamClose {
						pDepth--
						if pDepth == 0 {
							lastParClose = t
						}
					}
				}
				if !okInterior {
					break
				}
			}
			if okInterior {
				if curParOpen >= 0 {
					okInterior = lastParClose >= 0 && isASCIIXMLWS(s[rawToks[lastParClose].end:rawToks[c].start])
				} else {
					okInterior = isASCIIXMLWS(s[prevBlockEnd:rawToks[c].start])
				}
			}
			validSiblingTail[idx] = okInterior
		default:
			validSiblingTail[idx] = false
		}
	}

	var toks []namedXMLTok
	paramDepth := 0
	for k, rt := range rawToks {
		if rt.kind == invScanParamOpen {
			paramDepth++
			continue
		}
		if rt.kind == invScanParamSelfClose {
			continue
		}
		if paramDepth > 0 {
			if rt.kind == invScanParamClose {
				paramDepth--
				continue
			}
			if rt.kind == invScanInvokeClose && k > 0 &&
				(rawToks[k-1].kind == invScanParamClose || rawToks[k-1].kind == invScanParamSelfClose) &&
				isASCIIXMLWS(s[rawToks[k-1].end:rt.start]) &&
				validSiblingTail[k+1] {
				paramDepth = 0
				toks = append(toks, namedXMLTok{start: rt.start, end: rt.end, isOpen: false})
			}
			continue
		}
		switch rt.kind {
		case invScanInvokeOpen:
			toks = append(toks, namedXMLTok{start: rt.start, end: rt.end, isOpen: true, isSelfClose: false, name: rt.name})
		case invScanInvokeSelfClose:
			toks = append(toks, namedXMLTok{start: rt.start, end: rt.end, isOpen: true, isSelfClose: true, name: rt.name})
		case invScanInvokeClose:
			toks = append(toks, namedXMLTok{start: rt.start, end: rt.end, isOpen: false})
		}
	}
	return toks
}

func schemaPropertyStringKind(decls []ToolDecl, toolName, paramName string) (forceString bool, nullable bool) {
	if len(decls) == 0 || strings.TrimSpace(paramName) == "" {
		return false, false
	}
	canon, ok := ResolveToolName(decls, toolName)
	target := toolName
	if ok {
		target = canon
	}
	var schemaRaw json.RawMessage
	for _, d := range decls {
		if strings.EqualFold(strings.TrimSpace(d.Name), strings.TrimSpace(target)) {
			schemaRaw = d.InputSchema
			break
		}
	}
	if len(schemaRaw) == 0 {
		return false, false
	}
	var root struct {
		Properties map[string]struct {
			Type  any `json:"type"`
			AnyOf []struct {
				Type string `json:"type"`
			} `json:"anyOf"`
			OneOf []struct {
				Type string `json:"type"`
			} `json:"oneOf"`
		} `json:"properties"`
	}
	if json.Unmarshal(schemaRaw, &root) != nil || len(root.Properties) == 0 {
		return false, false
	}
	prop, found := root.Properties[paramName]
	if !found {
		for k, v := range root.Properties {
			if strings.EqualFold(k, paramName) {
				prop = v
				found = true
				break
			}
		}
	}
	if !found {
		return false, false
	}
	if prop.Type == nil {
		// Support Pydantic / FastMCP nullable unions: anyOf/oneOf: [{"type":"string"},{"type":"null"}].
		branches := prop.AnyOf
		if len(branches) == 0 {
			branches = prop.OneOf
		}
		if len(branches) > 0 {
			hasStr := false
			hasNull := false
			for _, br := range branches {
				lt := strings.ToLower(strings.TrimSpace(br.Type))
				switch lt {
				case "string":
					hasStr = true
				case "null":
					hasNull = true
				default:
					return false, false
				}
			}
			return hasStr, hasNull
		}
		return false, false
	}
	switch t := prop.Type.(type) {
	case string:
		return strings.EqualFold(strings.TrimSpace(t), "string"), false
	case []any:
		hasStr := false
		hasNull := false
		for _, elem := range t {
			s, isStr := elem.(string)
			if !isStr {
				return false, false
			}
			ls := strings.ToLower(strings.TrimSpace(s))
			if ls == "string" {
				hasStr = true
			} else if ls == "null" {
				hasNull = true
			} else {
				return false, false
			}
		}
		return hasStr, hasNull
	default:
		return false, false
	}
}

func parseXMLInvokeParams(body string, textParams map[string]string, decls []ToolDecl, toolName string) map[string]any {
	params, _ := parseXMLInvokeParamsChecked(body, textParams, decls, toolName)
	return params
}

func onlyXMLWhitespaceOutsideNamedBlocks(s string, blocks []namedXMLTagBlock) bool {
	cursor := 0
	for _, blk := range blocks {
		if blk.startIndex < cursor || blk.endIndex > len(s) {
			return false
		}
		if !isASCIIXMLWS(s[cursor:blk.startIndex]) {
			return false
		}
		cursor = blk.endIndex
	}
	return isASCIIXMLWS(s[cursor:])
}

func unwrapOptionalFuncCallsWrapper(s string) (string, bool) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return "", false
	}
	if mOpen := reFuncCallsOpenAnchored.FindStringIndex(trimmed); mOpen != nil {
		inner := trimmed[mOpen[1]:]
		if locs := reFuncCallsClose.FindAllStringIndex(inner, -1); len(locs) > 0 {
			last := locs[len(locs)-1]
			if isASCIIXMLWS(inner[last[1]:]) {
				inner = inner[:last[0]]
			}
		}
		return inner, true
	}
	if locs := reFuncCallsClose.FindAllStringIndex(trimmed, -1); len(locs) > 0 {
		last := locs[len(locs)-1]
		if isASCIIXMLWS(trimmed[last[1]:]) {
			return trimmed[:last[0]], true
		}
	}
	return trimmed, true
}

func parseXMLInvokeParamsChecked(body string, textParams map[string]string, decls []ToolDecl, toolName string) (map[string]any, bool) {
	params := map[string]any{}
	seenLower := map[string]struct{}{}
	schemaCanon := map[string]string{}
	if len(decls) > 0 {
		canonTool, ok := ResolveToolName(decls, toolName)
		target := toolName
		if ok {
			target = canonTool
		}
		for _, d := range decls {
			if strings.EqualFold(strings.TrimSpace(d.Name), strings.TrimSpace(target)) {
				for prop := range extractSchemaTopLevelProps(d.InputSchema) {
					schemaCanon[strings.ToLower(prop)] = prop
				}
				break
			}
		}
	}
	canonKey := func(raw string) string {
		if c, ok := schemaCanon[strings.ToLower(raw)]; ok {
			return c
		}
		return raw
	}
	paramBlocks := extractBalancedNamedTagBlocksWithSchema(body, "parameter", schemaCanon)
	if !onlyXMLWhitespaceOutsideNamedBlocks(body, paramBlocks) {
		return nil, true
	}
	hasDup := false
	for _, pm := range paramBlocks {
		pkey := strings.TrimSpace(pm.name)
		if pkey == "" {
			continue
		}
		lk := strings.ToLower(pkey)
		if _, dup := seenLower[lk]; dup {
			hasDup = true
		}
		seenLower[lk] = struct{}{}
		pkey = canonKey(pkey)
		rawVal := trimSingleOuterNewlinePair(pm.body)
		trimmedVal := strings.TrimSpace(rawVal)
		if forceStr, nullable := schemaPropertyStringKind(decls, toolName, pkey); forceStr {
			if nullable && trimmedVal == "null" {
				params[pkey] = nil
			} else {
				params[pkey] = rawVal
			}
			continue
		}
		if trimmedVal != "" && (strings.HasPrefix(trimmedVal, "{") || strings.HasPrefix(trimmedVal, "[") ||
			trimmedVal == "true" || trimmedVal == "false" || trimmedVal == "null" ||
			isJSONNumberLiteral(trimmedVal)) {
			var decoded any
			if unmarshalJSONUseNumber([]byte(trimmedVal), &decoded) == nil {
				if (strings.HasPrefix(trimmedVal, "{") || strings.HasPrefix(trimmedVal, "[")) && ValidateJSONNoDuplicateKeys([]byte(trimmedVal)) != nil {
					hasDup = true
				}
				params[pkey] = decoded
				continue
			}
			if repaired := repairMalformedJSON(trimmedVal); repaired != trimmedVal && unmarshalJSONUseNumber([]byte(repaired), &decoded) == nil {
				if (strings.HasPrefix(repaired, "{") || strings.HasPrefix(repaired, "[")) && ValidateJSONNoDuplicateKeys([]byte(repaired)) != nil {
					hasDup = true
				}
				params[pkey] = decoded
				continue
			}
		}
		params[pkey] = rawVal
	}
	for k, v := range textParams {
		tk := strings.TrimSpace(k)
		lk := strings.ToLower(tk)
		if _, dup := seenLower[lk]; dup {
			hasDup = true
		}
		seenLower[lk] = struct{}{}
		params[canonKey(tk)] = v
	}
	return params, hasDup
}

func isJSONNumberLiteral(s string) bool {
	if s == "" {
		return false
	}
	c := s[0]
	if !(c == '-' || (c >= '0' && c <= '9')) {
		return false
	}
	var n json.Number
	return json.Unmarshal([]byte(s), &n) == nil
}

// markdownCodeByteMask marks bytes belonging to CommonMark fenced code blocks,
// 4+ column indented code lines, or single-line inline backtick code spans so fallback
// extractors never execute example XML/JSON tool invocations inside code documentation.
func markdownCodeByteMask(text string) []bool {
	mask := make([]bool, len(text))
	var ft mdscan.FenceTracker
	pos := 0
	for pos < len(text) {
		end := len(text)
		contentEnd := len(text)
		if nl := strings.IndexByte(text[pos:], '\n'); nl >= 0 {
			end = pos + nl + 1
			contentEnd = pos + nl
			if contentEnd > pos && text[contentEnd-1] == '\r' {
				contentEnd--
			}
		}
		if ft.FeedLine(text[pos:end]) {
			for i := pos; i < end; i++ {
				mask[i] = true
			}
		} else {
			line := text[pos:contentEnd]
			i := 0
			for i < len(line) {
				bt := strings.IndexByte(line[i:], '`')
				if bt < 0 {
					break
				}
				openStart := i + bt
				openEnd := openStart
				for openEnd < len(line) && line[openEnd] == '`' {
					openEnd++
				}
				tickLen := openEnd - openStart
				foundClose := -1
				scan := openEnd
				for scan < len(line) {
					rel := strings.IndexByte(line[scan:], '`')
					if rel < 0 {
						break
					}
					cs := scan + rel
					ce := cs
					for ce < len(line) && line[ce] == '`' {
						ce++
					}
					if ce-cs == tickLen {
						foundClose = ce
						break
					}
					scan = ce
				}
				if foundClose > openStart {
					for k := openStart; k < foundClose; k++ {
						mask[pos+k] = true
					}
					i = foundClose
				} else {
					i = openEnd
				}
			}
		}
		pos = end
	}
	return mask
}

func skipASCIIXMLWS(s string, idx int) int {
	for idx < len(s) {
		switch s[idx] {
		case ' ', '\t', '\r', '\n':
			idx++
		default:
			return idx
		}
	}
	return idx
}

func isASCIIXMLWS(s string) bool {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t', '\r', '\n':
		default:
			return false
		}
	}
	return true
}

const maxFBTagHeaderBytes = 2048

type fbXMLTokenKind uint8

const (
	tokFuncOpen fbXMLTokenKind = iota + 1
	tokFuncClose
	tokInvokeOpen
	tokInvokeSelfClose
	tokInvokeClose
	tokParamOpen
	tokParamSelfClose
	tokParamClose
)

type fbXMLToken struct {
	kind  fbXMLTokenKind
	start int
	end   int
	name  string
}

func scanFallbackXMLTokens(text string) []fbXMLToken {
	var toks []fbXMLToken
	for i := 0; i < len(text); {
		rel := strings.IndexByte(text[i:], '<')
		if rel < 0 {
			break
		}
		i += rel
		if i+1 >= len(text) {
			break
		}
		lim := i + maxFBTagHeaderBytes
		if lim > len(text) {
			lim = len(text)
		}
		sub := text[i:lim]
		if loc := reFuncCallsOpenAnchored.FindStringIndex(sub); loc != nil {
			toks = append(toks, fbXMLToken{kind: tokFuncOpen, start: i, end: i + loc[1]})
			i += loc[1]
			continue
		}
		if loc := reFuncCallsCloseAnchored.FindStringIndex(sub); loc != nil {
			toks = append(toks, fbXMLToken{kind: tokFuncClose, start: i, end: i + loc[1]})
			i += loc[1]
			continue
		}
		if after, name, selfClosed, st := scanNamedXMLOpenTagAt([]byte(sub), 0, "invoke"); st == 2 {
			kind := tokInvokeOpen
			if selfClosed {
				kind = tokInvokeSelfClose
			}
			toks = append(toks, fbXMLToken{kind: kind, start: i, end: i + after, name: name})
			i += after
			continue
		}
		if loc := reInvokeCloseAnchored.FindStringIndex(sub); loc != nil {
			toks = append(toks, fbXMLToken{kind: tokInvokeClose, start: i, end: i + loc[1]})
			i += loc[1]
			continue
		}
		if after, name, selfClosed, st := scanNamedXMLOpenTagAt([]byte(sub), 0, "parameter"); st == 2 {
			kind := tokParamOpen
			if selfClosed {
				kind = tokParamSelfClose
			}
			toks = append(toks, fbXMLToken{kind: kind, start: i, end: i + after, name: name})
			i += after
			continue
		}
		if loc := reParamCloseAnchored.FindStringIndex(sub); loc != nil {
			toks = append(toks, fbXMLToken{kind: tokParamClose, start: i, end: i + loc[1]})
			i += loc[1]
			continue
		}
		i++
	}
	return toks
}

func inlineBacktickRanges(line string) [][2]int {
	var ranges [][2]int
	i := 0
	for i < len(line) {
		bt := strings.IndexByte(line[i:], '`')
		if bt < 0 {
			break
		}
		openStart := i + bt
		openEnd := openStart
		for openEnd < len(line) && line[openEnd] == '`' {
			openEnd++
		}
		tickLen := openEnd - openStart
		foundClose := -1
		scan := openEnd
		for scan < len(line) {
			rel := strings.IndexByte(line[scan:], '`')
			if rel < 0 {
				break
			}
			cs := scan + rel
			ce := cs
			for ce < len(line) && line[ce] == '`' {
				ce++
			}
			if ce-cs == tickLen {
				foundClose = ce
				break
			}
			scan = ce
		}
		if foundClose > openStart {
			ranges = append(ranges, [2]int{openStart, foundClose})
			i = foundClose
		} else {
			i = openEnd
		}
	}
	return ranges
}

func inRanges(off int, ranges [][2]int) bool {
	for _, r := range ranges {
		if off >= r[0] && off < r[1] {
			return true
		}
	}
	return false
}

func lineBoundsAt(text string, pos int) (start, contentEnd, end int) {
	if pos < 0 {
		pos = 0
	}
	if pos > len(text) {
		pos = len(text)
	}
	start = strings.LastIndexByte(text[:pos], '\n') + 1
	end = len(text)
	if nl := strings.IndexByte(text[pos:], '\n'); nl >= 0 {
		end = pos + nl + 1
	}
	contentEnd = end
	if contentEnd > start && text[contentEnd-1] == '\n' {
		contentEnd--
	}
	if contentEnd > start && text[contentEnd-1] == '\r' {
		contentEnd--
	}
	return start, contentEnd, end
}

// closesInsideFence checks whether a prose-prefixed candidate invoke opened a Markdown code
// fence that swallows its closing </parameter> or </invoke> token.
func closesInsideFence(text string, ftBeforeLine mdscan.FenceTracker, physLineStart int, scanStart int, checkOffsets []int) bool {
	if len(checkOffsets) == 0 {
		return false
	}
	maxOff := checkOffsets[len(checkOffsets)-1]
	_, firstContentEnd, firstLineEnd := lineBoundsAt(text, physLineStart)
	if scanStart < physLineStart {
		scanStart = physLineStart
	}
	firstInline := inlineBacktickRanges(text[scanStart:firstContentEnd])
	for _, off := range checkOffsets {
		if off >= scanStart && off < firstLineEnd && inRanges(off-scanStart, firstInline) {
			return true
		}
	}
	if maxOff < firstLineEnd {
		return false
	}
	checkFT := ftBeforeLine
	checkFT.FeedLine(text[physLineStart:firstLineEnd])
	curPos := firstLineEnd
	for _, off := range checkOffsets {
		if off < curPos {
			continue
		}
		for curPos < len(text) {
			ls, ce, le := lineBoundsAt(text, curPos)
			if off < le {
				probeFT := checkFT
				if probeFT.FeedLine(text[ls:le]) {
					return true
				}
				if inRanges(off-ls, inlineBacktickRanges(text[ls:ce])) {
					return true
				}
				break
			}
			checkFT.FeedLine(text[ls:le])
			curPos = le
		}
	}
	return false
}

func precomputeFallbackOuterClose(text string, toks []fbXMLToken) []bool {
	n := len(toks)
	matchInvClose := make([]int, n)
	matchFuncClose := make([]int, n)
	for i := 0; i < n; i++ {
		matchInvClose[i] = -1
		matchFuncClose[i] = -1
	}
	type invFrame struct {
		tokIdx   int
		parDepth int
	}
	type specFrame struct {
		tokIdx int
		remPar int
	}
	var invStack []invFrame
	var specPopped []specFrame
	var funcStack []int
	for i, tk := range toks {
		switch tk.kind {
		case tokParamOpen:
			if len(invStack) > 0 {
				invStack[len(invStack)-1].parDepth++
			} else if len(specPopped) > 0 {
				specPopped[len(specPopped)-1].remPar++
			}
		case tokParamClose:
			if len(invStack) > 0 {
				if invStack[len(invStack)-1].parDepth > 0 {
					invStack[len(invStack)-1].parDepth--
				}
			} else if len(specPopped) > 0 && specPopped[len(specPopped)-1].remPar > 0 {
				specPopped[len(specPopped)-1].remPar--
			}
		case tokInvokeOpen:
			if len(invStack) == 0 || invStack[len(invStack)-1].parDepth == 0 {
				invStack = append(invStack, invFrame{tokIdx: i})
			}
		case tokInvokeClose:
			prevParam := i > 0 &&
				(toks[i-1].kind == tokParamClose || toks[i-1].kind == tokParamSelfClose) &&
				isASCIIXMLWS(text[toks[i-1].end:tk.start])
			if len(invStack) > 0 {
				top := invStack[len(invStack)-1]
				structuralBoundary := top.parDepth == 0 ||
					(prevParam &&
						(i+1 == n ||
							(isASCIIXMLWS(text[tk.end:toks[i+1].start]) &&
								(toks[i+1].kind == tokInvokeOpen ||
									toks[i+1].kind == tokInvokeSelfClose ||
									toks[i+1].kind == tokFuncClose))))
				if structuralBoundary {
					invStack = invStack[:len(invStack)-1]
					matchInvClose[top.tokIdx] = i
					if top.parDepth > 0 && len(invStack) == 0 {
						specPopped = append(specPopped, specFrame{tokIdx: top.tokIdx, remPar: top.parDepth})
					}
				}
			} else if prevParam && len(specPopped) > 0 {
				totalRem := 0
				for idx := range specPopped {
					totalRem += specPopped[idx].remPar
					if idx > 0 {
						matchInvClose[specPopped[idx].tokIdx] = -1
					}
				}
				matchInvClose[specPopped[0].tokIdx] = i
				if totalRem == 0 {
					specPopped = specPopped[:0]
				} else {
					specPopped[0].remPar = totalRem
					specPopped = specPopped[:1]
				}
			}
		case tokFuncOpen:
			funcStack = append(funcStack, i)
		case tokFuncClose:
			if len(funcStack) > 0 {
				top := funcStack[len(funcStack)-1]
				funcStack = funcStack[:len(funcStack)-1]
				matchFuncClose[top] = i
			}
		}
	}
	hasOuter := make([]bool, n+1)
	coverDiff := make([]int, n+2)
	for i := 0; i < n; i++ {
		if ic := matchInvClose[i]; ic > i {
			coverDiff[i+1]++
			coverDiff[ic+1]--
		}
	}
	active := 0
	for k := 0; k <= n; k++ {
		active += coverDiff[k]
		if active > 0 {
			hasOuter[k] = true
		}
	}
	return hasOuter
}

func parseInvokeFromTokens(text string, toks []fbXMLToken, hasOuterClose []bool, startIdx int, decls []ToolDecl) (call ParsedToolCall, nextTokIdx int, endByte int, closeOffsets []int, ok bool) {
	openTok := toks[startIdx]
	if openTok.kind != tokInvokeOpen && openTok.kind != tokInvokeSelfClose {
		return ParsedToolCall{}, 0, 0, nil, false
	}
	canon, okName := ResolveToolName(decls, openTok.name)
	if !okName {
		return ParsedToolCall{}, 0, 0, nil, false
	}
	if openTok.kind == tokInvokeSelfClose {
		return ParsedToolCall{
			ID:        NewToolCallID(),
			Name:      canon,
			InputJSON: json.RawMessage(`{}`),
		}, startIdx + 1, openTok.end, []int{openTok.end - 1}, true
	}

	schemaCanon := map[string]string{}
	for _, d := range decls {
		if strings.EqualFold(strings.TrimSpace(d.Name), strings.TrimSpace(canon)) {
			for prop := range extractSchemaTopLevelProps(d.InputSchema) {
				schemaCanon[strings.ToLower(prop)] = prop
			}
			break
		}
	}
	seenParamNames := map[string]struct{}{}

	var rebuiltParams strings.Builder
	ti := startIdx + 1
	cursor := openTok.end
	for ti < len(toks) {
		if !isASCIIXMLWS(text[cursor:toks[ti].start]) {
			return ParsedToolCall{}, 0, 0, nil, false
		}
		tk := toks[ti]
		if tk.kind == tokInvokeClose {
			params, hasDup := parseXMLInvokeParamsChecked(rebuiltParams.String(), nil, decls, canon)
			if hasDup {
				return ParsedToolCall{}, 0, 0, nil, false
			}
			b, _ := MarshalJSONNoEscapeHTML(params)
			closeOffsets = append(closeOffsets, tk.start)
			return ParsedToolCall{
				ID:        NewToolCallID(),
				Name:      canon,
				InputJSON: json.RawMessage(b),
			}, ti + 1, tk.end, closeOffsets, true
		}
		if tk.kind == tokParamSelfClose {
			if lk := strings.ToLower(strings.TrimSpace(tk.name)); lk != "" {
				seenParamNames[lk] = struct{}{}
			}
			rebuiltParams.WriteString(text[tk.start:tk.end])
			closeOffsets = append(closeOffsets, tk.end-1)
			cursor = tk.end
			ti++
			continue
		}
		if tk.kind != tokParamOpen {
			return ParsedToolCall{}, 0, 0, nil, false
		}
		curParamLower := strings.ToLower(strings.TrimSpace(tk.name))
		depth := 1
		innerFuncDepth := 0
		innerInvDepth := 0
		scan := ti + 1
		chosenClose := -1
		fallbackBeforeInvokeClose := -1
		for scan < len(toks) {
			st := toks[scan]
			switch st.kind {
			case tokFuncOpen:
				innerFuncDepth++
			case tokFuncClose:
				if innerFuncDepth > 0 {
					innerFuncDepth--
					break
				}
				if chosenClose >= 0 {
					goto matchedParam
				}
				if depth > 0 && scan+1 < len(hasOuterClose) && hasOuterClose[scan+1] {
					fallbackBeforeInvokeClose = -1
					break
				}
				if fallbackBeforeInvokeClose >= 0 {
					chosenClose = fallbackBeforeInvokeClose
					goto matchedParam
				}
				return ParsedToolCall{}, 0, 0, nil, false
			case tokInvokeOpen:
				innerInvDepth++
			case tokParamOpen:
				depth++
			case tokParamSelfClose:
				// Self-closing `<parameter .../>` never alters nesting depth.
			case tokParamClose:
				if depth > 0 {
					depth--
				}
				if scan+1 < len(toks) && isASCIIXMLWS(text[st.end:toks[scan+1].start]) {
					nxtKind := toks[scan+1].kind
					if nxtKind == tokInvokeClose {
						fallbackBeforeInvokeClose = scan
						if depth == 0 {
							chosenClose = scan
							goto matchedParam
						}
					} else if nxtKind == tokParamSelfClose {
						if depth == 0 {
							chosenClose = scan
							goto matchedParam
						}
						// Track fallback boundary only when schema is known and every trailing
						// whitespace-separated self-closing param before `</invoke>` is declared
						// and disjoint from current/seen/sibling parameter names.
						if len(schemaCanon) > 0 {
							peek := scan + 1
							peekSeen := map[string]struct{}{}
							allValid := true
							for peek < len(toks) && toks[peek].kind == tokParamSelfClose {
								pLower := strings.ToLower(strings.TrimSpace(toks[peek].name))
								if pLower == "" {
									allValid = false
									break
								}
								if _, declared := schemaCanon[pLower]; !declared {
									allValid = false
									break
								}
								if pLower == curParamLower {
									allValid = false
									break
								}
								if _, seen := seenParamNames[pLower]; seen {
									allValid = false
									break
								}
								if _, dup := peekSeen[pLower]; dup {
									allValid = false
									break
								}
								peekSeen[pLower] = struct{}{}
								if peek+1 < len(toks) && isASCIIXMLWS(text[toks[peek].end:toks[peek+1].start]) {
									peek++
									continue
								}
								peek = -1
								break
							}
							if allValid && peek >= 0 && peek < len(toks) && toks[peek].kind == tokInvokeClose {
								fallbackBeforeInvokeClose = scan
							}
						}
					} else if nxtKind == tokParamOpen && depth == 0 {
						chosenClose = scan
						goto matchedParam
					}
				}
			case tokInvokeClose:
				if chosenClose >= 0 {
					goto matchedParam
				}
				if innerInvDepth > 0 {
					innerInvDepth--
					fallbackBeforeInvokeClose = -1
					break
				}
				if depth > 0 && scan+1 < len(hasOuterClose) && hasOuterClose[scan+1] {
					fallbackBeforeInvokeClose = -1
					break
				}
				if fallbackBeforeInvokeClose >= 0 {
					chosenClose = fallbackBeforeInvokeClose
					goto matchedParam
				}
				return ParsedToolCall{}, 0, 0, nil, false
			}
			scan++
		}
	matchedParam:
		if chosenClose < 0 {
			if fallbackBeforeInvokeClose >= 0 {
				chosenClose = fallbackBeforeInvokeClose
			} else {
				return ParsedToolCall{}, 0, 0, nil, false
			}
		}
		if curParamLower != "" {
			seenParamNames[curParamLower] = struct{}{}
		}
		closeTok := toks[chosenClose]
		rebuiltParams.WriteString(text[tk.start:closeTok.end])
		closeOffsets = append(closeOffsets, closeTok.start)
		cursor = closeTok.end
		ti = chosenClose + 1
	}
	return ParsedToolCall{}, 0, 0, nil, false
}

// ExtractFallbackXMLInvokeCalls recovers Claude-style <function_calls>/<antml:function_calls>
// and standalone <invoke name="...">/<antml:invoke name="..."> (including 0-arg self-closing
// <invoke name="..."/>) blocks when the model drifts from <client_tool_call> into native XML
// tool syntax, running in linear O(n) time while ignoring Markdown fenced, 4-space indented,
// and inline-backtick code examples.
func ExtractFallbackXMLInvokeCalls(text string, decls []ToolDecl) (string, []ParsedToolCall) {
	if strings.TrimSpace(text) == "" || len(decls) == 0 {
		return text, nil
	}
	lower := strings.ToLower(text)
	if !strings.Contains(lower, "invoke") && !strings.Contains(lower, "function_calls") {
		return text, nil
	}

	toks := scanFallbackXMLTokens(text)
	if len(toks) == 0 {
		return text, nil
	}
	hasOuterClose := precomputeFallbackOuterClose(text, toks)

	var (
		ft                  mdscan.FenceTracker
		curPhysLineStart    int
		curLineStart        int
		curLineEnd          int
		curLineCStart       = -1
		curLineMasked       bool
		curPhysLineHadProse bool
		curInlineMarks      [][2]int
		ftBeforeLine        mdscan.FenceTracker
		calls               []ParsedToolCall
		cleanBuf            strings.Builder
		last                int
		changed             bool
	)

	syncLine := func(pos int) {
		for curLineEnd < len(text) && pos >= curLineEnd {
			ls, ce, le := lineBoundsAt(text, curLineEnd)
			ftBeforeLine = ft
			curPhysLineStart = ls
			curLineStart = ls
			curLineEnd = le
			curLineCStart = ce
			curPhysLineHadProse = false
			curLineMasked = ft.FeedLine(text[ls:le])
			if !curLineMasked {
				curInlineMarks = inlineBacktickRanges(text[ls:ce])
			} else {
				curInlineMarks = nil
			}
		}
		_ = curLineCStart
	}

	// Fast-forward ft cleanly past an accepted invoke/function_calls block without feeding
	// fenced code samples inside real <parameter> bodies into the outer FenceTracker.
	jumpPastBlock := func(endByte int, prevHadProse bool) {
		ls, ce, le := lineBoundsAt(text, endByte)
		if endByte > 0 && text[endByte-1] == '\n' {
			le = endByte
		}
		samePhysLine := le == curLineEnd
		if le > curLineEnd {
			ftBeforeLine = ft
			curPhysLineStart = ls
			curLineStart = le
			curLineEnd = le
			curLineCStart = -1
			curLineMasked = false
			curPhysLineHadProse = false
			curInlineMarks = nil
		}
		if endByte < le && endByte < len(text) {
			// Remaining bytes after closing tag on the same physical line:
			// keep tracker outside fence, preserve physical line start and prior prose flag
			// for closesInsideFence, and scan only the trailing slice for inline backticks.
			curPhysLineStart = ls
			curLineStart = endByte
			curLineEnd = le
			curLineCStart = ce
			curLineMasked = false
			if samePhysLine {
				curPhysLineHadProse = prevHadProse
			} else {
				curPhysLineHadProse = false
			}
			curInlineMarks = inlineBacktickRanges(text[endByte:ce])
		}
	}

	for ti := 0; ti < len(toks); {
		tk := toks[ti]
		if tk.kind != tokFuncOpen && tk.kind != tokInvokeOpen && tk.kind != tokInvokeSelfClose {
			ti++
			continue
		}
		syncLine(tk.start)
		if curLineMasked || inRanges(tk.start-curLineStart, curInlineMarks) {
			ti++
			continue
		}
		hasProseBefore := curPhysLineHadProse || !isASCIIXMLWS(text[curLineStart:tk.start])

		if tk.kind == tokFuncOpen {
			curTok := ti + 1
			curByte := tk.end
			var blockCalls []ParsedToolCall
			var allCloseOffs []int
			okBlock := false
			for curTok < len(toks) {
				if !isASCIIXMLWS(text[curByte:toks[curTok].start]) {
					break
				}
				if toks[curTok].kind == tokFuncClose {
					if len(blockCalls) > 0 {
						allCloseOffs = append(allCloseOffs, toks[curTok].start)
						okBlock = true
						curByte = toks[curTok].end
						curTok++
					}
					break
				}
				call, nxtTok, endByte, cOffs, ok := parseInvokeFromTokens(text, toks, hasOuterClose, curTok, decls)
				if !ok {
					break
				}
				blockCalls = append(blockCalls, call)
				allCloseOffs = append(allCloseOffs, cOffs...)
				curTok = nxtTok
				curByte = endByte
			}
			if okBlock {
				if !hasProseBefore || !closesInsideFence(text, ftBeforeLine, curPhysLineStart, curLineStart, allCloseOffs) {
					cleanBuf.WriteString(text[last:tk.start])
					calls = append(calls, blockCalls...)
					last = curByte
					changed = true
					ti = curTok
					jumpPastBlock(curByte, hasProseBefore)
					continue
				}
				// Rejected fenced/inline-masked wrapper: advance token index past </function_calls>
				// WITHOUT jumpPastBlock so syncLine feeds inner fences and full-line backticks accurately.
				ti = curTok
				continue
			}
			// Also skip a prose-prefixed <function_calls>...</function_calls> wrapper whose body
			// contained non-whitespace (e.g. a backtick before </function_calls>) when its matching
			// closing </function_calls> is masked by a fence or inline backticks.
			if hasProseBefore {
				depth := 1
				matchClose := -1
				for scan := ti + 1; scan < len(toks); scan++ {
					switch toks[scan].kind {
					case tokFuncOpen:
						depth++
					case tokFuncClose:
						depth--
						if depth == 0 {
							matchClose = scan
						}
					}
					if matchClose >= 0 {
						break
					}
				}
				if matchClose >= 0 && closesInsideFence(text, ftBeforeLine, curPhysLineStart, curLineStart, []int{toks[matchClose].start}) {
					ti = matchClose + 1
					continue
				}
			}
			ti++
			continue
		}

		call, nxtTok, endByte, cOffs, ok := parseInvokeFromTokens(text, toks, hasOuterClose, ti, decls)
		if ok && (!hasProseBefore || !closesInsideFence(text, ftBeforeLine, curPhysLineStart, curLineStart, cOffs)) {
			cleanBuf.WriteString(text[last:tk.start])
			calls = append(calls, call)
			last = endByte
			changed = true
			ti = nxtTok
			jumpPastBlock(endByte, hasProseBefore)
			continue
		}
		ti++
	}

	if !changed || len(calls) == 0 {
		return text, nil
	}
	cleanBuf.WriteString(text[last:])
	return DropEmptyMarkdownFences(strings.TrimSpace(cleanBuf.String())), calls
}

func parseToolCallObject(obj map[string]any, fallbackID string, textParams map[string]string) (ParsedToolCall, bool) {
	return parseToolCallObjectWithDecls(obj, fallbackID, textParams, nil)
}

func parseToolCallObjectWithDecls(obj map[string]any, fallbackID string, textParams map[string]string, decls []ToolDecl) (ParsedToolCall, bool) {
	if obj == nil {
		return ParsedToolCall{}, false
	}
	id := firstStr(obj, "id", "tool_call_id", "call_id")
	if id == "" {
		id = fallbackID
	}
	if fnMap, ok := obj["function"].(map[string]any); ok {
		if fnName := firstStr(fnMap, "name", "tool_name"); fnName != "" {
			var inputRaw any
			for _, k := range []string{"arguments", "input", "parameters", "args"} {
				if v, exists := fnMap[k]; exists {
					inputRaw = v
					break
				}
			}
			norm, malformed := coerceRawInput(inputRaw, textParams)
			return ParsedToolCall{ID: id, Name: fnName, InputJSON: norm, MalformedArgs: malformed}, true
		}
	}
	name := firstStr(obj, "tool_name", "name", "tool", "function")
	if name == "" {
		return ParsedToolCall{}, false
	}
	var inputRaw any
	hasArgs := false
	for _, k := range []string{"arguments", "input", "parameters", "args"} {
		if v, exists := obj[k]; exists {
			inputRaw = v
			hasArgs = true
			break
		}
	}
	if !hasArgs && len(textParams) == 0 {
		typ := strings.ToLower(firstStr(obj, "type"))
		isDeclared := false
		if len(decls) > 0 {
			_, isDeclared = ResolveToolName(decls, name)
		}
		if typ != "tool_use" && firstStr(obj, "tool_name") == "" && !isDeclared {
			return ParsedToolCall{}, false
		}
	}
	norm, malformed := coerceRawInput(inputRaw, textParams)
	return ParsedToolCall{ID: id, Name: name, InputJSON: norm, MalformedArgs: malformed}, true
}

func coerceRawInput(inputRaw any, textParams map[string]string) (json.RawMessage, bool) {
	switch x := inputRaw.(type) {
	case nil:
		return normalizeArgsJSONWithTextParams("{}", textParams, false)
	case string:
		return normalizeArgsJSONWithTextParams(x, textParams, true)
	default:
		b, _ := MarshalJSONNoEscapeHTML(x)
		return normalizeArgsJSONWithTextParams(string(b), textParams, true)
	}
}

func asciiLowerCopy(s string) string {
	b := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b[i] = c
	}
	return string(b)
}

func onlyXMLWhitespaceOutsideSpans(s string, spans [][2]int) bool {
	// Insertion sort spans by start offset (max 3 spans).
	for i := 1; i < len(spans); i++ {
		for j := i; j > 0 && spans[j][0] < spans[j-1][0]; j-- {
			spans[j], spans[j-1] = spans[j-1], spans[j]
		}
	}
	cursor := 0
	for _, sp := range spans {
		if sp[0] < cursor || sp[1] > len(s) {
			return false
		}
		if !isASCIIXMLWS(s[cursor:sp[0]]) {
			return false
		}
		cursor = sp[1]
	}
	return isASCIIXMLWS(s[cursor:])
}

func extractMatchingXMLArgsTag(s string) (string, bool) {
	body, _, _, ok := extractMatchingXMLArgsTagWithBounds(s)
	return body, ok
}

func extractMatchingXMLArgsTagWithBounds(s string) (body string, openIdx int, closeEnd int, ok bool) {
	lower := asciiLowerCopy(s)
	bestOpen := -1
	bestTag := ""
	bestBodyStart := -1
	for _, tag := range []string{"arguments", "input", "parameters"} {
		openPfx := "<" + tag
		pos := 0
		for pos < len(lower) {
			rel := strings.Index(lower[pos:], openPfx)
			if rel < 0 {
				break
			}
			idx := pos + rel
			j := idx + len(openPfx)
			for j < len(lower) && (lower[j] == ' ' || lower[j] == '\t' || lower[j] == '\n' || lower[j] == '\r') {
				j++
			}
			if j < len(lower) && lower[j] == '>' {
				if bestOpen < 0 || idx < bestOpen {
					bestOpen = idx
					bestTag = tag
					bestBodyStart = j + 1
				}
				break
			}
			pos = idx + len(openPfx)
		}
	}
	if bestOpen < 0 || bestTag == "" {
		return "", -1, -1, false
	}
	closePfx := "</" + bestTag
	lastClose := -1
	lastCloseEnd := -1
	pos := bestBodyStart
	for pos < len(lower) {
		rel := strings.Index(lower[pos:], closePfx)
		if rel < 0 {
			break
		}
		idx := pos + rel
		j := idx + len(closePfx)
		for j < len(lower) && (lower[j] == ' ' || lower[j] == '\t' || lower[j] == '\n' || lower[j] == '\r') {
			j++
		}
		if j < len(lower) && lower[j] == '>' {
			lastClose = idx
			lastCloseEnd = j + 1
		}
		pos = idx + len(closePfx)
	}
	if lastClose < bestBodyStart {
		return "", -1, -1, false
	}
	return s[bestBodyStart:lastClose], bestOpen, lastCloseEnd, true
}

func extractTextParamBlocks(inner string) (string, map[string]string) {
	cleaned, params, _ := extractTextParamBlocksChecked(inner)
	return cleaned, params
}

func extractTextParamBlocksChecked(inner string) (string, map[string]string, bool) {
	params := make(map[string]string)
	seenLower := make(map[string]struct{})
	hasDup := false
	cleaned := reTextParamTag.ReplaceAllStringFunc(inner, func(match string) string {
		sub := reTextParamTag.FindStringSubmatch(match)
		if len(sub) == 3 {
			k := strings.TrimSpace(sub[1])
			v := trimSingleOuterNewlinePair(sub[2])
			if k != "" {
				lk := strings.ToLower(k)
				if _, dup := seenLower[lk]; dup {
					hasDup = true
				}
				seenLower[lk] = struct{}{}
				params[k] = v
			}
		}
		return ""
	})
	cleaned = reClientToolText.ReplaceAllStringFunc(cleaned, func(match string) string {
		sub := reClientToolText.FindStringSubmatch(match)
		if len(sub) == 3 {
			k := strings.TrimSpace(sub[1])
			if k != "" {
				lk := strings.ToLower(k)
				if _, dup := seenLower[lk]; dup {
					hasDup = true
				}
				seenLower[lk] = struct{}{}
				params[k] = sub[2]
			}
		}
		return "\n"
	})
	if len(params) == 0 {
		return inner, nil, hasDup
	}
	return cleaned, params, hasDup
}

func matchXMLArgsOpenTagAt(lower string, pos int) (tagIdx int, tag string, bodyStart int, ok bool) {
	if pos >= len(lower) || lower[pos] != '<' {
		return -1, "", -1, false
	}
	names := [3]string{"arguments", "input", "parameters"}
	for ti, cand := range names {
		pfx := "<" + cand
		if !strings.HasPrefix(lower[pos:], pfx) {
			continue
		}
		j := pos + len(pfx)
		for j < len(lower) && (lower[j] == ' ' || lower[j] == '\t' || lower[j] == '\n' || lower[j] == '\r') {
			j++
		}
		if j < len(lower) && lower[j] == '>' {
			return ti, cand, j + 1, true
		}
	}
	return -1, "", -1, false
}

func matchXMLArgsCloseTagAt(lower string, pos int, tag string) (closeEnd int, ok bool) {
	if pos >= len(lower) || lower[pos] != '<' {
		return -1, false
	}
	pfx := "</" + tag
	if !strings.HasPrefix(lower[pos:], pfx) {
		return -1, false
	}
	j := pos + len(pfx)
	for j < len(lower) && (lower[j] == ' ' || lower[j] == '\t' || lower[j] == '\n' || lower[j] == '\r') {
		j++
	}
	if j < len(lower) && lower[j] == '>' {
		return j + 1, true
	}
	return -1, false
}

func matchTextParamOpenBounded(s, lower string, pos int) (key string, valStart int, ok bool) {
	if pos >= len(s) || s[pos] != '<' {
		return "", -1, false
	}
	limit := pos + maxNamedXMLOpenHeaderBytes
	if limit > len(s) {
		limit = len(s)
	}
	i := pos + 1
	for i < limit && isXMLSpace(s[i]) {
		i++
	}
	if !strings.HasPrefix(lower[i:limit], "text_param") {
		return "", -1, false
	}
	i += len("text_param")
	if i >= limit || !isXMLSpace(s[i]) {
		return "", -1, false
	}
	for i < limit && isXMLSpace(s[i]) {
		i++
	}
	if strings.HasPrefix(lower[i:limit], "name") {
		i += 4
	} else if strings.HasPrefix(lower[i:limit], "key") {
		i += 3
	} else {
		return "", -1, false
	}
	for i < limit && isXMLSpace(s[i]) {
		i++
	}
	if i >= limit || s[i] != '=' {
		return "", -1, false
	}
	i++
	for i < limit && isXMLSpace(s[i]) {
		i++
	}
	if i >= limit || (s[i] != '"' && s[i] != '\'') {
		return "", -1, false
	}
	quote := s[i]
	i++
	kStart := i
	for i < limit && s[i] != quote {
		i++
	}
	if i >= limit || s[i] != quote {
		return "", -1, false
	}
	key = strings.TrimSpace(s[kStart:i])
	if key == "" {
		return "", -1, false
	}
	i++
	for i < limit && isXMLSpace(s[i]) {
		i++
	}
	if i >= limit || s[i] != '>' {
		return "", -1, false
	}
	return key, i + 1, true
}

func matchClientTextOpenBounded(s string, q int) (key string, bodyStart int, ok bool) {
	if !strings.HasPrefix(s[q:], "CLIENT_TOOL_TEXT") {
		return "", -1, false
	}
	i := q + len("CLIENT_TOOL_TEXT")
	if i >= len(s) || (s[i] != ' ' && s[i] != '\t') {
		return "", -1, false
	}
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	// Optional `key=` prefix.
	if strings.HasPrefix(s[i:], "key") {
		j := i + 3
		for j < len(s) && (s[j] == ' ' || s[j] == '\t') {
			j++
		}
		if j < len(s) && s[j] == '=' {
			j++
			for j < len(s) && (s[j] == ' ' || s[j] == '\t') {
				j++
			}
			i = j
		}
	}
	kStart := i
	maxKey := i + 256
	if maxKey > len(s) {
		maxKey = len(s)
	}
	for i < maxKey {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-' {
			i++
			continue
		}
		break
	}
	if i == kStart {
		return "", -1, false
	}
	key = s[kStart:i]
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	if i < len(s) && s[i] == '\r' {
		i++
	}
	if i >= len(s) || s[i] != '\n' {
		return "", -1, false
	}
	return key, i + 1, true
}

func findTextParamCloseFrom(lower string, from int) (closeStart, closeEnd int, ok bool) {
	pos := from
	for pos < len(lower) {
		rel := strings.IndexByte(lower[pos:], '<')
		if rel < 0 {
			return -1, -1, false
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
					return idx, j + 1, true
				}
			}
		}
		pos = idx + 1
	}
	return -1, -1, false
}

func findClientTextEndFrom(s string, from int) (bodyEnd, markerEnd int, ok bool) {
	checkLine := func(lineStart int, bEnd int) (int, int, bool) {
		q := lineStart
		for q < len(s) && (s[q] == ' ' || s[q] == '\t') {
			q++
		}
		if strings.HasPrefix(s[q:], "END_CLIENT_TOOL_TEXT") {
			j := q + len("END_CLIENT_TOOL_TEXT")
			for j < len(s) && (s[j] == ' ' || s[j] == '\t') {
				j++
			}
			if j == len(s) {
				return bEnd, j, true
			}
			if s[j] == '\n' {
				return bEnd, j + 1, true
			}
			if s[j] == '\r' && j+1 < len(s) && s[j+1] == '\n' {
				return bEnd, j + 2, true
			}
		}
		return -1, -1, false
	}

	if bEnd, mEnd, okEnd := checkLine(from, from); okEnd {
		return bEnd, mEnd, true
	}
	pos := from
	for pos < len(s) {
		rel := strings.IndexByte(s[pos:], '\n')
		if rel < 0 {
			return -1, -1, false
		}
		nlPos := pos + rel
		bEnd := nlPos
		if bEnd > from && s[bEnd-1] == '\r' {
			bEnd--
		}
		if rEnd, mEnd, okEnd := checkLine(nlPos+1, bEnd); okEnd {
			return rEnd, mEnd, true
		}
		pos = nlPos + 1
	}
	return -1, -1, false
}

func isValidPostArgsBoundary(s, lower string, ce int) bool {
	k := ce
	sawNL := false
	for k < len(s) && isXMLSpace(s[k]) {
		if s[k] == '\n' {
			sawNL = true
		}
		k++
	}
	if k == len(s) {
		return true
	}
	if s[k] == '<' {
		if _, _, ok := matchTextParamOpenBounded(s, lower, k); ok {
			return true
		}
		for _, nxt := range []string{"<tool_name", "<name", "<function_name", "<call_id", "<id", "<tool_call_id"} {
			if strings.HasPrefix(lower[k:], nxt) {
				j := k + len(nxt)
				if j < len(lower) && (isXMLSpace(lower[j]) || lower[j] == '>') {
					return true
				}
			}
		}
		return false
	}
	if sawNL {
		if _, _, ok := matchClientTextOpenBounded(s, k); ok {
			return true
		}
	}
	return false
}

func precomputeArgsCloseIndices(s, lower string) (allCloses [3][]int, validCloses [3][]int) {
	tags := [3]string{"arguments", "input", "parameters"}
	for ti, tag := range tags {
		needle := "</" + tag
		if !strings.Contains(lower, needle) {
			continue
		}
		pos := 0
		for pos < len(lower) {
			rel := strings.Index(lower[pos:], needle)
			if rel < 0 {
				break
			}
			idx := pos + rel
			if ce, ok := matchXMLArgsCloseTagAt(lower, idx, tag); ok {
				allCloses[ti] = append(allCloses[ti], ce)
				if isValidPostArgsBoundary(s, lower, ce) {
					validCloses[ti] = append(validCloses[ti], ce)
				}
				pos = ce
				continue
			}
			pos = idx + 2
		}
	}
	return allCloses, validCloses
}

// matchCommonMarkOpenFenceLine checks whether s[ls:] (at line start) opens a strict
// CommonMark §4.5 code fence (0-3 ASCII spaces, 3+ backticks/tildes, no backtick in info string).
func matchCommonMarkOpenFenceLine(s string, ls int) (ch byte, fenceLen int, nextPos int, ok bool) {
	nl := strings.IndexByte(s[ls:], '\n')
	lineEnd := len(s)
	nextPos = len(s)
	if nl >= 0 {
		lineEnd = ls + nl
		nextPos = lineEnd + 1
	}
	contentEnd := lineEnd
	if contentEnd > ls && s[contentEnd-1] == '\r' {
		contentEnd--
	}
	spaces := 0
	for ls+spaces < contentEnd && s[ls+spaces] == ' ' {
		spaces++
	}
	if spaces > 3 || ls+spaces >= contentEnd {
		return 0, 0, nextPos, false
	}
	ch = s[ls+spaces]
	if ch != '`' && ch != '~' {
		return 0, 0, nextPos, false
	}
	cnt := 0
	for ls+spaces+cnt < contentEnd && s[ls+spaces+cnt] == ch {
		cnt++
	}
	if cnt < 3 {
		return 0, 0, nextPos, false
	}
	if ch == '`' && strings.IndexByte(s[ls+spaces+cnt:contentEnd], '`') >= 0 {
		return 0, 0, nextPos, false
	}
	return ch, cnt, nextPos, true
}

type closeFenceEntry struct {
	ls      int
	nextPos int
	ch      byte
	cnt     int
}

// fenceCloseIndex indexes all syntactically valid CommonMark §4.5 closing fence lines
// once lazily in O(N) time and answers findClose queries in strict O(log N) worst-case time
// using iterative max-segment trees (eliminating O(N^1.5) scans on decreasing unclosed runs).
type fenceCloseIndex struct {
	s         string
	built     bool
	entries   []closeFenceEntry
	size      int
	btTree    []int
	tildeTree []int
}

func newFenceCloseIndex(s string) *fenceCloseIndex {
	return &fenceCloseIndex{s: s}
}

func (fi *fenceCloseIndex) build() {
	fi.built = true
	s := fi.s
	if !strings.Contains(s, "```") && !strings.Contains(s, "~~~") {
		return
	}
	pos := 0
	for pos < len(s) {
		ls := pos
		nl := strings.IndexByte(s[pos:], '\n')
		lineEnd := len(s)
		nextPos := len(s)
		if nl >= 0 {
			lineEnd = pos + nl
			nextPos = lineEnd + 1
		}
		contentEnd := lineEnd
		if contentEnd > ls && s[contentEnd-1] == '\r' {
			contentEnd--
		}
		spaces := 0
		for ls+spaces < contentEnd && s[ls+spaces] == ' ' {
			spaces++
		}
		if spaces <= 3 && ls+spaces < contentEnd {
			ch := s[ls+spaces]
			if ch == '`' || ch == '~' {
				cnt := 0
				for ls+spaces+cnt < contentEnd && s[ls+spaces+cnt] == ch {
					cnt++
				}
				if cnt >= 3 {
					restOK := true
					for k := ls + spaces + cnt; k < contentEnd; k++ {
						if s[k] != ' ' && s[k] != '\t' {
							restOK = false
							break
						}
					}
					if restOK {
						fi.entries = append(fi.entries, closeFenceEntry{ls: ls, nextPos: nextPos, ch: ch, cnt: cnt})
					}
				}
			}
		}
		pos = nextPos
	}
	n := len(fi.entries)
	if n == 0 {
		return
	}
	sz := 1
	for sz < n {
		sz <<= 1
	}
	fi.size = sz
	fi.btTree = make([]int, sz*2)
	fi.tildeTree = make([]int, sz*2)
	for i, e := range fi.entries {
		if e.ch == '`' {
			fi.btTree[sz+i] = e.cnt
		} else {
			fi.tildeTree[sz+i] = e.cnt
		}
	}
	for i := sz - 1; i >= 1; i-- {
		if fi.btTree[i*2] >= fi.btTree[i*2+1] {
			fi.btTree[i] = fi.btTree[i*2]
		} else {
			fi.btTree[i] = fi.btTree[i*2+1]
		}
		if fi.tildeTree[i*2] >= fi.tildeTree[i*2+1] {
			fi.tildeTree[i] = fi.tildeTree[i*2]
		} else {
			fi.tildeTree[i] = fi.tildeTree[i*2+1]
		}
	}
}

func (fi *fenceCloseIndex) findClose(from int, fenceCh byte, fenceLen int) (afterClose int, ok bool) {
	if !fi.built {
		fi.build()
	}
	if len(fi.entries) == 0 {
		return len(fi.s), false
	}
	startIdx := sort.Search(len(fi.entries), func(i int) bool {
		return fi.entries[i].ls >= from
	})
	if startIdx >= len(fi.entries) {
		return len(fi.s), false
	}
	tree := fi.btTree
	if fenceCh == '~' {
		tree = fi.tildeTree
	}
	if tree[1] < fenceLen {
		return len(fi.s), false
	}
	var find func(node, l, r int) int
	find = func(node, l, r int) int {
		if r < startIdx || tree[node] < fenceLen {
			return -1
		}
		if l == r {
			return l
		}
		mid := (l + r) / 2
		if left := find(node*2, l, mid); left >= 0 {
			return left
		}
		return find(node*2+1, mid+1, r)
	}
	hit := find(1, 0, fi.size-1)
	if hit < 0 || hit >= len(fi.entries) {
		return len(fi.s), false
	}
	return fi.entries[hit].nextPos, true
}

func hasOuterToolXMLPrefixAt(lower string, q int) bool {
	if q >= len(lower) || lower[q] != '<' {
		return false
	}
	if _, ok := matchOuterCloseTagAt(lower, q, []string{
		"arguments", "parameters", "input",
		"tool_name", "function_name", "call_id", "tool_call_id",
		"invoke", "antml:invoke", "function_calls", "antml:function_calls",
		"client_tool_call", "tool_call", "function_call",
	}, false); ok {
		return true
	}
	for _, pfx := range []string{
		"<arguments", "<parameters",
		"<tool_name", "<function_name",
		"<call_id", "<tool_call_id",
		"<invoke", "<antml:invoke",
		"<function_calls", "<antml:function_calls",
	} {
		if strings.HasPrefix(lower[q:], pfx) {
			j := q + len(pfx)
			if j < len(lower) && (lower[j] == '>' || lower[j] == '/' || isXMLSpace(lower[j])) {
				return true
			}
		}
	}
	return false
}

func isOuterMarkerLineAt(s, lower string, lineStart int) bool {
	return isOuterMarkerLineAtWithTP(s, lower, lineStart, nil)
}

func isOuterMarkerLineAtWithTP(s, lower string, lineStart int, findTPClose func(int) (int, bool)) bool {
	lineEnd := len(s)
	if nl := strings.IndexByte(s[lineStart:], '\n'); nl >= 0 {
		lineEnd = lineStart + nl
	}
	if lineEnd > lineStart && s[lineEnd-1] == '\r' {
		lineEnd--
	}
	q := lineStart
	for q < lineEnd && (s[q] == ' ' || s[q] == '\t') {
		q++
	}
	if q >= lineEnd {
		return false
	}
	validTextParamAt := func(pos int) bool {
		_, valStart, ok := matchTextParamOpenBounded(s, lower, pos)
		if !ok {
			return false
		}
		var cEnd int
		var okClose bool
		if findTPClose != nil {
			cEnd, okClose = findTPClose(valStart)
		} else {
			_, cEnd, okClose = findTextParamCloseFrom(lower, valStart)
		}
		if !okClose {
			return false
		}
		return isValidPostTextParamTail(s, lower, cEnd)
	}
	if s[q] == '<' {
		if validTextParamAt(q) {
			return true
		}
		if hasOuterToolXMLPrefixAt(lower, q) {
			return true
		}
		// Never fall through into the inline scanner for non-tool HTML/XML tags (e.g. `<p><text_param...></p>`).
		return false
	}
	if strings.HasPrefix(s[q:], "CLIENT_TOOL_TEXT") {
		if _, _, ok := matchClientTextOpenBounded(s, q); ok {
			return true
		}
	}
	// Detect inline-prefixed outer <text_param> (e.g. `Note: <text_param name="x">`) strictly
	// before any quote character on the line while validating the closing tag tail.
	for i := q; i < lineEnd; i++ {
		c := s[i]
		if c == '"' || c == '\'' {
			break
		}
		if c == '<' && validTextParamAt(i) {
			return true
		}
	}
	return false
}

type bracketTrieEdge struct {
	parent int32
	ch     byte
}

func encodeRepairSyncKey(pos int, nodeID int32, expectingKey bool) (uint64, bool) {
	if nodeID <= 0 || uint64(nodeID) > 0x7fffffff || uint64(pos) > 0xffffffff {
		return 0, false
	}
	var expBit uint64
	if expectingKey {
		expBit = 1
	}
	return (uint64(pos) << 32) | (uint64(nodeID) << 1) | expBit, true
}

const (
	maxRepairTrieEntries     = 262144
	maxRepairDeadSyncEntries = 262144
)

type jsonSpanScanner struct {
	s                string
	lower            string
	lastCloseBrace   int
	lastCloseBracket int
	validEnds        map[int]int
	strictEnds       map[int]int
	unclosed         map[int]struct{}
	repairUnclosed   map[int]struct{}
	deadStrictSync   map[int]struct{}
	deadRepairSync   map[uint64]struct{}
	bracketTrie      map[bracketTrieEdge]int32
	nextTrieID       int32
	repairSteps      int
	repairStepLimit  int
	repairExhausted  bool
	suffixNetClose0  []int
	tpClosesBuilt    bool
	tpCloses         []textParamCloseSpan
}

func (sc *jsonSpanScanner) pushTrieNode(parent int32, ch byte) int32 {
	if sc.bracketTrie == nil {
		sc.bracketTrie = make(map[bracketTrieEdge]int32)
	}
	edge := bracketTrieEdge{parent: parent, ch: ch}
	if id, ok := sc.bracketTrie[edge]; ok {
		return id
	}
	if sc.nextTrieID == math.MaxInt32 || len(sc.bracketTrie) >= maxRepairTrieEntries {
		sc.repairExhausted = true
		return 0
	}
	sc.nextTrieID++
	sc.bracketTrie[edge] = sc.nextTrieID
	return sc.nextTrieID
}

func (sc *jsonSpanScanner) findTextParamEndAbs(valStart int) (int, bool) {
	if !sc.tpClosesBuilt {
		sc.tpCloses = buildTextParamClosePositions(sc.lower)
		sc.tpClosesBuilt = true
	}
	return lookupTextParamCloseFrom(sc.tpCloses, valStart)
}

func (sc *jsonSpanScanner) ensureSuffixNetClose0() []int {
	if sc.suffixNetClose0 != nil {
		return sc.suffixNetClose0
	}
	sc.suffixNetClose0 = computeSuffixNetClose0(sc.s, sc.lower, sc.findTextParamEndAbs)
	return sc.suffixNetClose0
}

func newJSONSpanScanner(s, lower string) *jsonSpanScanner {
	return &jsonSpanScanner{
		s:                s,
		lower:            lower,
		lastCloseBrace:   strings.LastIndexByte(s, '}'),
		lastCloseBracket: strings.LastIndexByte(s, ']'),
		repairStepLimit:  65536 + 8*len(s),
	}
}

func (sc *jsonSpanScanner) markUnclosed(pos int) {
	if sc.unclosed == nil {
		sc.unclosed = make(map[int]struct{})
	}
	sc.unclosed[pos] = struct{}{}
}

func (sc *jsonSpanScanner) markRepairUnclosed(pos int) {
	if sc.repairUnclosed == nil {
		sc.repairUnclosed = make(map[int]struct{})
	}
	sc.repairUnclosed[pos] = struct{}{}
}

func (sc *jsonSpanScanner) markDeadStrictSync(pos int) {
	if sc.deadStrictSync == nil {
		sc.deadStrictSync = make(map[int]struct{})
	}
	sc.deadStrictSync[pos] = struct{}{}
}

func (sc *jsonSpanScanner) markDeadRepairSync(key uint64) {
	if sc.deadRepairSync == nil {
		sc.deadRepairSync = make(map[uint64]struct{})
	}
	if len(sc.deadRepairSync) >= maxRepairDeadSyncEntries {
		sc.repairExhausted = true
		return
	}
	sc.deadRepairSync[key] = struct{}{}
}

func (sc *jsonSpanScanner) recordValid(open, end int) {
	if sc.validEnds == nil {
		sc.validEnds = make(map[int]int)
	}
	if end > sc.validEnds[open] {
		sc.validEnds[open] = end
	}
}

func (sc *jsonSpanScanner) recordStrictValid(open, end int) {
	if sc.strictEnds == nil {
		sc.strictEnds = make(map[int]int)
	}
	if end > sc.strictEnds[open] {
		sc.strictEnds[open] = end
	}
	sc.recordValid(open, end)
}

// endAt scans a JSON object/array starting at pos strictly outside earlier protected spans
// (fences, <text_param>, CLIENT_TOOL_TEXT, <invoke>). Pass A enforces RFC 8259 (aborting on raw
// unescaped newlines inside strings so broken prose quotes never swallow trailing <text_param>).
// Pass B uses classifyJSONStringQuoteLookahead (aligning with json_repair.go) and state-exact
// deadRepairSync keys (plus curStrQuotes) for guaranteed linear O(N) performance.
func (sc *jsonSpanScanner) endAt(pos int) (int, bool) {
	s := sc.s
	if pos >= len(s) {
		return -1, false
	}
	openCh := s[pos]
	if openCh == '{' && pos > sc.lastCloseBrace {
		return -1, false
	}
	if openCh == '[' && pos > sc.lastCloseBracket {
		return -1, false
	}
	if end, ok := sc.validEnds[pos]; ok {
		return end, true
	}
	if _, bad := sc.unclosed[pos]; !bad {
		if end, ok := sc.scanStrict(pos); ok {
			return end, true
		}
	}
	if !sc.repairExhausted {
		if _, bad := sc.repairUnclosed[pos]; !bad {
			if end, ok := sc.scanRepair(pos); ok {
				return end, true
			}
		}
	}
	return -1, false
}

func (sc *jsonSpanScanner) scanStrict(start int) (int, bool) {
	type brk struct {
		ch  byte
		pos int
	}
	type syncPt struct {
		pos    int
		height int
	}
	s := sc.s
	var stack []brk
	var syncPts []syncPt
	inStr := false
	esc := false
	for i := start; i < len(s); i++ {
		c := s[i]
		if inStr {
			if esc {
				esc = false
			} else if c == '\\' {
				esc = true
			} else if c == '"' {
				inStr = false
			} else if c == '\n' || c == '\r' {
				// RFC 8259 forbids raw unescaped newlines inside JSON strings; bail out
				// before a broken quote can pair with a quote in a later outer marker.
				sc.markUnclosed(start)
				for _, b := range stack {
					sc.markUnclosed(b.pos)
				}
				for _, sp := range syncPts {
					sc.markDeadStrictSync(sp.pos)
				}
				return -1, false
			}
			continue
		}
		switch c {
		case '"':
			if len(stack) > 0 {
				if _, dead := sc.deadStrictSync[i]; dead {
					for _, b := range stack {
						sc.markUnclosed(b.pos)
					}
					return -1, false
				}
				syncPts = append(syncPts, syncPt{pos: i, height: len(stack)})
			}
			inStr = true
		case '{', '[':
			stack = append(stack, brk{ch: c, pos: i})
		case '}':
			if len(stack) == 0 || stack[len(stack)-1].ch != '{' {
				for _, b := range stack {
					sc.markUnclosed(b.pos)
				}
				return -1, false
			}
			open := stack[len(stack)-1].pos
			stack = stack[:len(stack)-1]
			for len(syncPts) > 0 && syncPts[len(syncPts)-1].height > len(stack) {
				syncPts = syncPts[:len(syncPts)-1]
			}
			sc.recordStrictValid(open, i+1)
			if len(stack) == 0 {
				return i + 1, true
			}
		case ']':
			if len(stack) == 0 || stack[len(stack)-1].ch != '[' {
				for _, b := range stack {
					sc.markUnclosed(b.pos)
				}
				return -1, false
			}
			open := stack[len(stack)-1].pos
			stack = stack[:len(stack)-1]
			for len(syncPts) > 0 && syncPts[len(syncPts)-1].height > len(stack) {
				syncPts = syncPts[:len(syncPts)-1]
			}
			sc.recordStrictValid(open, i+1)
			if len(stack) == 0 {
				return i + 1, true
			}
		}
	}
	sc.markUnclosed(start)
	for _, b := range stack {
		sc.markUnclosed(b.pos)
	}
	for _, sp := range syncPts {
		sc.markDeadStrictSync(sp.pos)
	}
	return -1, false
}

func (sc *jsonSpanScanner) scanRepair(start int) (int, bool) {
	type brk struct {
		ch  byte
		pos int
	}
	type syncPt struct {
		key    uint64
		height int
	}
	s := sc.s
	var stack []brk
	var bracketStack []byte
	var expectKeyStack []bool
	var nodeIDStack []int32
	var syncPts []syncPt
	var curStrQuotes []uint64
	suffixNet := sc.ensureSuffixNetClose0()
	openBracesCount := 0
	forceCloseOuterAt := -1
	inStr := false
	esc := false
	for i := start; i < len(s); i++ {
		sc.repairSteps++
		if sc.repairExhausted || sc.repairSteps > sc.repairStepLimit {
			sc.repairExhausted = true
			return -1, false
		}
		c := s[i]
		if inStr {
			if esc {
				esc = false
			} else if c == '\\' {
				esc = true
			} else if c == '"' {
				topBracket := byte('{')
				if len(bracketStack) > 0 {
					topBracket = bracketStack[len(bracketStack)-1]
				}
				expectingKey := false
				if len(expectKeyStack) > 0 {
					expectingKey = expectKeyStack[len(expectKeyStack)-1]
				}
				var curNode int32
				if len(nodeIDStack) > 0 {
					curNode = nodeIDStack[len(nodeIDStack)-1]
				}
				lookEnd := i + 1 + maxJSONKeyScanBytes + 128
				if lookEnd > len(s) {
					lookEnd = len(s)
				}
				opts := quoteLookaheadOpts{
					atEOF:               lookEnd == len(s),
					fullText:            s,
					fullLower:           sc.lower,
					basePos:             i + 1,
					suffixNet:           suffixNet,
					findTextParamEndAbs: sc.findTextParamEndAbs,
				}
				if closeQ, forceOuterOff := classifyJSONStringQuoteLookaheadEx(s[i+1:lookEnd], opts, expectingKey, topBracket, bracketStack); closeQ {
					inStr = false
					if forceOuterOff >= 0 {
						forceCloseOuterAt = i + 1 + forceOuterOff
					} else {
						forceCloseOuterAt = -1
					}
					curStrQuotes = curStrQuotes[:0]
				} else if k, ok := encodeRepairSyncKey(i, curNode, expectingKey); ok {
					curStrQuotes = append(curStrQuotes, k)
				}
			} else if c == '\n' && isOuterMarkerLineAtWithTP(s, sc.lower, i+1, sc.findTextParamEndAbs) {
				// Never swallow a genuine outer marker line across an unclosed broken JSON string.
				sc.markRepairUnclosed(start)
				for _, b := range stack {
					sc.markRepairUnclosed(b.pos)
				}
				for _, sp := range syncPts {
					sc.markDeadRepairSync(sp.key)
				}
				for _, qk := range curStrQuotes {
					sc.markDeadRepairSync(qk)
				}
				return -1, false
			}
			continue
		}
		if (c == '{' || c == '[') && i > start {
			if end, ok := sc.strictEnds[i]; ok && end > i {
				// Reuse strictly balanced RFC 8259 sub-spans discovered by scanStrict (never scanRepair
				// spans that may have repaired `}` closing `[`) to skip repeated rescans.
				i = end - 1
				continue
			}
		}
		switch c {
		case '"':
			forceCloseOuterAt = -1
			expectingKey := false
			if len(expectKeyStack) > 0 {
				expectingKey = expectKeyStack[len(expectKeyStack)-1]
			}
			var curNode int32
			if len(nodeIDStack) > 0 {
				curNode = nodeIDStack[len(nodeIDStack)-1]
			}
			curStrQuotes = curStrQuotes[:0]
			if k, ok := encodeRepairSyncKey(i, curNode, expectingKey); ok {
				if _, dead := sc.deadRepairSync[k]; dead {
					for _, b := range stack {
						sc.markRepairUnclosed(b.pos)
					}
					return -1, false
				}
				syncPts = append(syncPts, syncPt{key: k, height: len(stack)})
				curStrQuotes = append(curStrQuotes, k)
			}
			inStr = true
		case '{':
			forceCloseOuterAt = -1
			var parentNode int32
			if len(nodeIDStack) > 0 {
				parentNode = nodeIDStack[len(nodeIDStack)-1]
			}
			nid := sc.pushTrieNode(parentNode, '{')
			if sc.repairExhausted {
				return -1, false
			}
			stack = append(stack, brk{ch: '{', pos: i})
			bracketStack = append(bracketStack, '{')
			expectKeyStack = append(expectKeyStack, true)
			nodeIDStack = append(nodeIDStack, nid)
			openBracesCount++
		case '[':
			forceCloseOuterAt = -1
			var parentNode int32
			if len(nodeIDStack) > 0 {
				parentNode = nodeIDStack[len(nodeIDStack)-1]
			}
			nid := sc.pushTrieNode(parentNode, '[')
			if sc.repairExhausted {
				return -1, false
			}
			stack = append(stack, brk{ch: '[', pos: i})
			bracketStack = append(bracketStack, '[')
			expectKeyStack = append(expectKeyStack, false)
			nodeIDStack = append(nodeIDStack, nid)
		case ':':
			if len(expectKeyStack) > 0 && bracketStack[len(bracketStack)-1] == '{' {
				expectKeyStack[len(expectKeyStack)-1] = false
			}
		case ',':
			if len(expectKeyStack) > 0 && bracketStack[len(bracketStack)-1] == '{' {
				expectKeyStack[len(expectKeyStack)-1] = true
			}
		case '}':
			forcedClose := i == forceCloseOuterAt
			forceCloseOuterAt = -1
			if len(stack) == 0 {
				return -1, false
			}
			if stack[len(stack)-1].ch == '[' {
				// Align with json_repair.go: treat `}` closing `[` as missing `]` or typo for `]`.
				lastArrOpen := -1
				for len(stack) > 0 && stack[len(stack)-1].ch == '[' {
					lastArrOpen = stack[len(stack)-1].pos
					stack = stack[:len(stack)-1]
					bracketStack = bracketStack[:len(bracketStack)-1]
					expectKeyStack = expectKeyStack[:len(expectKeyStack)-1]
					nodeIDStack = nodeIDStack[:len(nodeIDStack)-1]
				}
				for len(syncPts) > 0 && syncPts[len(syncPts)-1].height > len(stack) {
					syncPts = syncPts[:len(syncPts)-1]
				}
				if len(stack) == 0 {
					sc.recordValid(lastArrOpen, i+1)
					return i + 1, true
				}
				if !forcedClose && openBracesCount > 0 && openBracesCount <= suffixNet[i+1] {
					continue
				}
			}
			if len(stack) == 0 || stack[len(stack)-1].ch != '{' {
				for _, b := range stack {
					sc.markRepairUnclosed(b.pos)
				}
				return -1, false
			}
			open := stack[len(stack)-1].pos
			stack = stack[:len(stack)-1]
			bracketStack = bracketStack[:len(bracketStack)-1]
			expectKeyStack = expectKeyStack[:len(expectKeyStack)-1]
			nodeIDStack = nodeIDStack[:len(nodeIDStack)-1]
			openBracesCount--
			for len(syncPts) > 0 && syncPts[len(syncPts)-1].height > len(stack) {
				syncPts = syncPts[:len(syncPts)-1]
			}
			if len(stack) == 0 {
				sc.recordValid(open, i+1)
				return i + 1, true
			}
		case ']':
			if len(stack) == 0 || stack[len(stack)-1].ch != '[' {
				for _, b := range stack {
					sc.markRepairUnclosed(b.pos)
				}
				return -1, false
			}
			open := stack[len(stack)-1].pos
			stack = stack[:len(stack)-1]
			bracketStack = bracketStack[:len(bracketStack)-1]
			expectKeyStack = expectKeyStack[:len(expectKeyStack)-1]
			nodeIDStack = nodeIDStack[:len(nodeIDStack)-1]
			for len(syncPts) > 0 && syncPts[len(syncPts)-1].height > len(stack) {
				syncPts = syncPts[:len(syncPts)-1]
			}
			if len(stack) == 0 {
				sc.recordValid(open, i+1)
				return i + 1, true
			}
		}
	}
	sc.markRepairUnclosed(start)
	for _, b := range stack {
		sc.markRepairUnclosed(b.pos)
	}
	for _, sp := range syncPts {
		sc.markDeadRepairSync(sp.key)
	}
	if inStr {
		for _, qk := range curStrQuotes {
			sc.markDeadRepairSync(qk)
		}
	}
	return -1, false
}

// invokeLaterIndex lazily scans once across s (skipping fences, <text_param>, CLIENT_TOOL_TEXT,
// <arguments|input|parameters>, and JSON spans) and shares close/stop positions across every
// top-level <invoke> block in extractOuterTextParamBlocksChecked for global O(N) performance.
type invokeLaterIndex struct {
	s               string
	lower           string
	sBytes          []byte
	fences          *fenceCloseIndex
	jsonScanner     *jsonSpanScanner
	allArgsCloses   [3][]int
	validArgsCloses [3][]int
	built           bool
	closePositions  []int
	stopPositions   []int
}

func newInvokeLaterIndex(s, lower string, sBytes []byte, fences *fenceCloseIndex, jsonScanner *jsonSpanScanner, allArgsCloses, validArgsCloses [3][]int) *invokeLaterIndex {
	return &invokeLaterIndex{
		s:               s,
		lower:           lower,
		sBytes:          sBytes,
		fences:          fences,
		jsonScanner:     jsonScanner,
		allArgsCloses:   allArgsCloses,
		validArgsCloses: validArgsCloses,
	}
}

func findXMLArgsCloseWithJSON(
	s, lower string,
	jsonScanner *jsonSpanScanner,
	allArgsCloses, validArgsCloses [3][]int,
	allArgsIdx, validArgsIdx *[3]int,
	ti int, tag string, bodyStart int,
) (int, bool) {
	j := bodyStart
	for j < len(s) && isXMLSpace(s[j]) {
		j++
	}
	if j < len(s) && (s[j] == '{' || s[j] == '[') {
		if je, okJ := jsonScanner.endAt(j); okJ {
			k := je
			for k < len(s) && isXMLSpace(s[k]) {
				k++
			}
			if ce, okC := matchXMLArgsCloseTagAt(lower, k, tag); okC {
				return ce, true
			}
			// Verified JSON span [j, je) had no matching </tag> immediately after it:
			// never fall back to a literal </tag> inside [j, je).
			return -1, false
		}
	}
	vc := validArgsCloses[ti]
	for validArgsIdx[ti] < len(vc) && vc[validArgsIdx[ti]] <= bodyStart {
		validArgsIdx[ti]++
	}
	if validArgsIdx[ti] < len(vc) {
		return vc[validArgsIdx[ti]], true
	}
	ac := allArgsCloses[ti]
	for allArgsIdx[ti] < len(ac) && ac[allArgsIdx[ti]] <= bodyStart {
		allArgsIdx[ti]++
	}
	if allArgsIdx[ti] < len(ac) {
		return ac[allArgsIdx[ti]], true
	}
	return -1, false
}

func (idx *invokeLaterIndex) build(from int) {
	idx.built = true
	s := idx.s
	lower := idx.lower
	sBytes := idx.sBytes
	var allArgsIdx [3]int
	var validArgsIdx [3]int
	findArgsClose := func(ti int, tag string, bodyStart int) (int, bool) {
		return findXMLArgsCloseWithJSON(s, lower, idx.jsonScanner, idx.allArgsCloses, idx.validArgsCloses, &allArgsIdx, &validArgsIdx, ti, tag, bodyStart)
	}

	pos := from
	for pos < len(sBytes) {
		if pos == 0 || sBytes[pos-1] == '\n' {
			if fCh, fLen, bodyPos, okOpen := matchCommonMarkOpenFenceLine(s, pos); okOpen {
				if afterClose, okClose := idx.fences.findClose(bodyPos, fCh, fLen); okClose {
					pos = afterClose
					continue
				}
			}
		}
		c := sBytes[pos]
		if c == '<' {
			if k, valStart, okTP := matchTextParamOpenBounded(s, lower, pos); okTP && k != "" {
				if _, cEnd, okClose := findTextParamCloseFrom(lower, valStart); okClose {
					pos = cEnd
					continue
				}
				return
			}
			if tagIdx, tag, bodyStart, okOpen := matchXMLArgsOpenTagAt(lower, pos); okOpen {
				if closeEnd, foundAny := findArgsClose(tagIdx, tag, bodyStart); foundAny {
					pos = closeEnd
					continue
				}
			}
			if after, selfClosed, st := matchNamedXMLOpenTagAt(sBytes, pos, "invoke"); st == 2 {
				if !selfClosed {
					idx.stopPositions = append(idx.stopPositions, pos)
				}
				pos = after
				continue
			}
			if after, st := matchNamedXMLCloseTagAt(sBytes, pos, "function_calls"); st == 2 {
				idx.stopPositions = append(idx.stopPositions, pos)
				pos = after
				continue
			}
			if after, st := matchNamedXMLCloseTagAt(sBytes, pos, "parameter"); st == 2 {
				q := after
				for q < len(sBytes) && isXMLSpace(sBytes[q]) {
					q++
				}
				if _, stInv := matchNamedXMLCloseTagAt(sBytes, q, "invoke"); stInv == 2 {
					idx.closePositions = append(idx.closePositions, pos)
				}
				pos = after
				continue
			}
		} else if c == '{' || c == '[' {
			if end, okJ := idx.jsonScanner.endAt(pos); okJ && end > pos {
				pos = end
				continue
			}
		} else if pos == 0 || sBytes[pos-1] == '\n' {
			q := pos
			for q < len(sBytes) && (sBytes[q] == ' ' || sBytes[q] == '\t') {
				q++
			}
			if strings.HasPrefix(s[q:], "CLIENT_TOOL_TEXT") {
				if _, bodyStart, okCT := matchClientTextOpenBounded(s, q); okCT {
					if _, mEnd, okEnd := findClientTextEndFrom(s, bodyStart); okEnd {
						pos = mEnd
						continue
					}
					return
				}
			}
		}
		pos++
	}
}

func (idx *invokeLaterIndex) hasLaterParamInvokeClose(from int) bool {
	if !idx.built {
		idx.build(from)
	}
	ci := sort.SearchInts(idx.closePositions, from)
	if ci >= len(idx.closePositions) {
		return false
	}
	si := sort.SearchInts(idx.stopPositions, from)
	if si < len(idx.stopPositions) && idx.stopPositions[si] < idx.closePositions[ci] {
		return false
	}
	return true
}

func scanProtectedInvokeEnd(s string, lower string, sBytes []byte, afterOpen int) int {
	fences := newFenceCloseIndex(s)
	jsonScanner := newJSONSpanScanner(s, lower)
	allArgsCloses, validArgsCloses := precomputeArgsCloseIndices(s, lower)
	invLater := newInvokeLaterIndex(s, lower, sBytes, fences, jsonScanner, allArgsCloses, validArgsCloses)
	return scanProtectedInvokeEndWithIndex(s, lower, sBytes, afterOpen, invLater)
}

// scanProtectedInvokeEndWithIndex scans a top-level `<invoke>...</invoke>` span using a shared
// invokeLaterIndex; if an unclosed literal `<parameter>` left `parDepth > 0`, it still closes at
// `</invoke>` when immediately preceded by `</parameter>`/`<parameter .../>` and followed by a
// clear outer marker with no subsequent `</parameter>\s*</invoke>` outside protected payloads
// before any sibling `<invoke>` or `</function_calls>`.
func scanProtectedInvokeEndWithIndex(s string, lower string, sBytes []byte, afterOpen int, invLater *invokeLaterIndex) int {
	invDepth := 1
	parDepth := 0
	lastClosedParamEnd := -1
	pos := afterOpen
	for pos < len(sBytes) {
		if sBytes[pos] == '<' {
			if after, selfClosed, st := matchNamedXMLOpenTagAt(sBytes, pos, "parameter"); st == 2 {
				if !selfClosed {
					parDepth++
				} else {
					lastClosedParamEnd = after
				}
				pos = after
				continue
			}
			if parDepth > 0 {
				if after, st := matchNamedXMLCloseTagAt(sBytes, pos, "parameter"); st == 2 {
					parDepth--
					lastClosedParamEnd = after
					pos = after
					continue
				}
			}
			if parDepth == 0 {
				if after, selfClosed, st := matchNamedXMLOpenTagAt(sBytes, pos, "invoke"); st == 2 {
					if !selfClosed {
						invDepth++
					}
					pos = after
					continue
				}
			}
			if invDepth > 0 {
				if after, st := matchNamedXMLCloseTagAt(sBytes, pos, "invoke"); st == 2 {
					if parDepth == 0 {
						invDepth--
						if invDepth == 0 {
							return after
						}
						pos = after
						continue
					}
					if invDepth == 1 && lastClosedParamEnd >= 0 && isASCIIXMLWS(s[lastClosedParamEnd:pos]) {
						k := after
						sawNL := false
						for k < len(sBytes) && isXMLSpace(sBytes[k]) {
							if sBytes[k] == '\n' {
								sawNL = true
							}
							k++
						}
						outerAfter := k == len(sBytes)
						if !outerAfter && sBytes[k] == '<' {
							if _, _, okTP := matchTextParamOpenBounded(s, lower, k); okTP {
								outerAfter = true
							} else if _, stFC := matchNamedXMLCloseTagAt(sBytes, k, "function_calls"); stFC == 2 {
								outerAfter = true
							}
						} else if !outerAfter && sawNL {
							if _, _, okCT := matchClientTextOpenBounded(s, k); okCT {
								outerAfter = true
							}
						}
						if outerAfter && !invLater.hasLaterParamInvokeClose(after) {
							return after
						}
					}
					pos = after
					continue
				}
			}
		}
		pos++
	}
	return len(sBytes)
}

// extractOuterTextParamBlocksChecked scans s left-to-right in linear amortized O(N) time,
// tracking CommonMark §4.5 fences (O(log N) segment tree), protected JSON spans, and shared
// invokeLaterIndex strictly OUTSIDE earlier protected blocks so literal quotes or backticks
// inside one payload can never desync subsequent protection.
func extractOuterTextParamBlocksChecked(s string) (string, map[string]string, bool) {
	lower := asciiLowerCopy(s)
	sBytes := []byte(s)
	fences := newFenceCloseIndex(s)
	jsonScanner := newJSONSpanScanner(s, lower)
	allArgsCloses, validArgsCloses := precomputeArgsCloseIndices(s, lower)
	invLater := newInvokeLaterIndex(s, lower, sBytes, fences, jsonScanner, allArgsCloses, validArgsCloses)

	var allArgsIdx [3]int
	var validArgsIdx [3]int

	findArgsClose := func(ti int, tag string, bodyStart int) (int, bool) {
		return findXMLArgsCloseWithJSON(s, lower, jsonScanner, allArgsCloses, validArgsCloses, &allArgsIdx, &validArgsIdx, ti, tag, bodyStart)
	}

	params := make(map[string]string)
	seenLower := make(map[string]struct{})
	hasDup := false
	changed := false
	var out strings.Builder

	noMoreTPClose := false
	noMoreCTEnd := false

	pos := 0
	for pos < len(s) {
		if pos == 0 || s[pos-1] == '\n' {
			if fCh, fLen, bodyPos, okOpen := matchCommonMarkOpenFenceLine(s, pos); okOpen {
				if afterClose, okClose := fences.findClose(bodyPos, fCh, fLen); okClose {
					out.WriteString(s[pos:afterClose])
					pos = afterClose
					continue
				}
			}
		}
		c := s[pos]
		if c == '<' {
			if after, selfClosed, st := matchNamedXMLOpenTagAt(sBytes, pos, "invoke"); st == 2 {
				if selfClosed {
					out.WriteString(s[pos:after])
					pos = after
					continue
				}
				invEnd := scanProtectedInvokeEndWithIndex(s, lower, sBytes, after, invLater)
				out.WriteString(s[pos:invEnd])
				pos = invEnd
				continue
			}
			if tagIdx, tag, bodyStart, okOpen := matchXMLArgsOpenTagAt(lower, pos); okOpen {
				if closeEnd, foundAny := findArgsClose(tagIdx, tag, bodyStart); foundAny {
					out.WriteString(s[pos:closeEnd])
					pos = closeEnd
					continue
				}
			}
			if !noMoreTPClose {
				if k, valStart, okTP := matchTextParamOpenBounded(s, lower, pos); okTP {
					if cStart, cEnd, okClose := findTextParamCloseFrom(lower, valStart); okClose {
						v := trimSingleOuterNewlinePair(s[valStart:cStart])
						lk := strings.ToLower(k)
						if _, dup := seenLower[lk]; dup {
							hasDup = true
						}
						seenLower[lk] = struct{}{}
						params[k] = v
						changed = true
						pos = cEnd
						continue
					}
					noMoreTPClose = true
				}
			}
		} else if c == '{' || c == '[' {
			if end, okJ := jsonScanner.endAt(pos); okJ && end > pos {
				out.WriteString(s[pos:end])
				pos = end
				continue
			}
		} else if pos == 0 || s[pos-1] == '\n' {
			q := pos
			for q < len(s) && (s[q] == ' ' || s[q] == '\t') {
				q++
			}
			if !noMoreCTEnd && strings.HasPrefix(s[q:], "CLIENT_TOOL_TEXT") {
				if k, bodyStart, okCT := matchClientTextOpenBounded(s, q); okCT {
					if bEnd, mEnd, okEnd := findClientTextEndFrom(s, bodyStart); okEnd {
						lk := strings.ToLower(k)
						if _, dup := seenLower[lk]; dup {
							hasDup = true
						}
						seenLower[lk] = struct{}{}
						params[k] = s[bodyStart:bEnd]
						out.WriteByte('\n')
						changed = true
						pos = mEnd
						continue
					}
					noMoreCTEnd = true
				}
			}
		}
		out.WriteByte(c)
		pos++
	}
	if !changed || (len(params) == 0 && !hasDup) {
		return s, nil, hasDup
	}
	return out.String(), params, hasDup
}

func trimSingleOuterNewlinePair(s string) string {
	if strings.HasPrefix(s, "\r\n") {
		s = s[2:]
	} else if strings.HasPrefix(s, "\n") {
		s = s[1:]
	}
	if strings.HasSuffix(s, "\r\n") {
		s = s[:len(s)-2]
	} else if strings.HasSuffix(s, "\n") {
		s = s[:len(s)-1]
	}
	return s
}

// ExtractFallbackFencedToolCalls detects top-level non-indented Markdown fenced JSON tool
// invocations (or trailing raw JSON tool invocations outside fences, 4-space indented code,
// and inline backticks).
func ExtractFallbackFencedToolCalls(text string, decls []ToolDecl) (string, []ParsedToolCall) {
	if strings.TrimSpace(text) == "" || len(decls) == 0 {
		return text, nil
	}
	var calls []ParsedToolCall
	var out strings.Builder
	var ft mdscan.FenceTracker
	var (
		inCandidate   bool
		candStartPos  int
		candBodyStart int
		candCh        byte
		candLen       int
	)
	lastFlush := 0
	pos := 0
	for pos < len(text) {
		end := len(text)
		contentEnd := len(text)
		if nl := strings.IndexByte(text[pos:], '\n'); nl >= 0 {
			end = pos + nl + 1
			contentEnd = pos + nl
			if contentEnd > pos && text[contentEnd-1] == '\r' {
				contentEnd--
			}
		}
		lineBytes := []byte(text[pos:contentEnd])
		if inCandidate {
			closed, exited, _ := mdscan.CheckOpenFenceLineWithBlank(lineBytes, candCh, candLen, mdscan.ContainerContext{}, 0, false)
			ft.FeedLine(text[pos:end])
			if closed {
				inner := text[candBodyStart:pos]
				if matched, ok := parseFallbackToolJSONBlock(inner, decls); ok && len(matched) > 0 {
					out.WriteString(text[lastFlush:candStartPos])
					lastFlush = end
					calls = append(calls, matched...)
				}
				inCandidate = false
			} else if exited {
				inCandidate = false
			}
			pos = end
			continue
		}
		wasInside := ft.Inside()
		priorCtx := ft.ContainerCtx()
		ft.FeedLine(text[pos:end])
		if !wasInside && ft.Inside() && !priorCtx.HasContainer() && !mdscan.IsIndentedCodeInContext(lineBytes, priorCtx) {
			ch, fLen, info, openCtx, _, okOpen := mdscan.ParseFenceOpenInContext(lineBytes, priorCtx)
			normInfo := strings.ToLower(strings.TrimSpace(info))
			if okOpen && !openCtx.HasContainer() && ch == '`' && (normInfo == "" || normInfo == "json") {
				inCandidate = true
				candStartPos = pos
				candBodyStart = end
				candCh = ch
				candLen = fLen
			}
		}
		pos = end
	}
	if len(calls) > 0 {
		out.WriteString(text[lastFlush:])
		return strings.TrimSpace(out.String()), calls
	}

	// Trailing raw JSON fallback evaluated against the un-trimmed source so leading 4-space
	// indented code lines, open fences, and inline backticks are never misclassified as calls.
	trimmedEnd := len(strings.TrimRight(text, " \t\r\n"))
	if trimmedEnd == 0 {
		return text, nil
	}
	rawTrimmedRight := text[:trimmedEnd]
	candStart := 0
	prefix := ""
	idxLF := strings.LastIndex(rawTrimmedRight, "\n\n")
	idxCRLF := strings.LastIndex(rawTrimmedRight, "\r\n\r\n")
	if idxCRLF >= 0 && idxCRLF+4 > idxLF+2 {
		candStart = idxCRLF + 4
		prefix = strings.TrimSpace(rawTrimmedRight[:idxCRLF])
	} else if idxLF >= 0 {
		candStart = idxLF + 2
		prefix = strings.TrimSpace(rawTrimmedRight[:idxLF])
	}
	// Preserve leading spaces/tabs on candidate line so IsIndentedCodeInContext sees them.
	candSlice := rawTrimmedRight[candStart:]
	for strings.HasPrefix(candSlice, "\r\n") {
		candSlice = candSlice[2:]
		candStart += 2
	}
	for strings.HasPrefix(candSlice, "\n") {
		candSlice = candSlice[1:]
		candStart++
	}
	candidate := strings.TrimSpace(candSlice)
	if !strings.HasPrefix(candidate, "{") && !strings.HasPrefix(candidate, "[") {
		return text, nil
	}
	mask := markdownCodeByteMask(rawTrimmedRight)
	firstNonWS := candStart + (len(candSlice) - len(strings.TrimLeft(candSlice, " \t")))
	if firstNonWS < len(mask) && mask[firstNonWS] {
		return text, nil
	}
	if matched, ok := parseFallbackToolJSONBlock(candidate, decls); ok && len(matched) > 0 {
		return DropEmptyMarkdownFences(prefix), matched
	}
	return text, nil
}

// DropEmptyMarkdownFences removes empty Markdown code fences (```json\n\n```) left behind when a
// model wrapped a <client_tool_call> tag inside ```...```. Real non-empty code fences (including
// ones containing literal ``` substrings in code or strings) are preserved untouched.
func DropEmptyMarkdownFences(s string) string {
	if !strings.Contains(s, "```") && !strings.Contains(s, "~~~") {
		return s
	}
	nextLine := func(src string, pos int) (lineNoEOL string, fullLine string, nextPos int) {
		if nl := strings.IndexByte(src[pos:], '\n'); nl >= 0 {
			end := pos + nl + 1
			noLF := src[pos : pos+nl]
			if len(noLF) > 0 && noLF[len(noLF)-1] == '\r' {
				noLF = noLF[:len(noLF)-1]
			}
			return noLF, src[pos:end], end
		}
		noLF := src[pos:]
		if len(noLF) > 0 && noLF[len(noLF)-1] == '\r' {
			noLF = noLF[:len(noLF)-1]
		}
		return noLF, src[pos:], len(src)
	}
	parseOpen := func(lineNoEOL string) (ch byte, openLen int, ok bool) {
		spaces := 0
		for spaces < len(lineNoEOL) && lineNoEOL[spaces] == ' ' {
			spaces++
		}
		if spaces > 3 || spaces >= len(lineNoEOL) {
			return 0, 0, false
		}
		c := lineNoEOL[spaces]
		if c != '`' && c != '~' {
			return 0, 0, false
		}
		n := 0
		for spaces+n < len(lineNoEOL) && lineNoEOL[spaces+n] == c {
			n++
		}
		if n < 3 {
			return 0, 0, false
		}
		info := lineNoEOL[spaces+n:]
		if c == '`' && strings.IndexByte(info, '`') >= 0 {
			return 0, 0, false
		}
		return c, n, true
	}
	isClose := func(lineNoEOL string, fenceCh byte, openLen int) bool {
		spaces := 0
		for spaces < len(lineNoEOL) && lineNoEOL[spaces] == ' ' {
			spaces++
		}
		if spaces > 3 || spaces >= len(lineNoEOL) {
			return false
		}
		n := 0
		for spaces+n < len(lineNoEOL) && lineNoEOL[spaces+n] == fenceCh {
			n++
		}
		if n < openLen {
			return false
		}
		rest := lineNoEOL[spaces+n:]
		for i := 0; i < len(rest); i++ {
			if rest[i] != ' ' && rest[i] != '\t' {
				return false
			}
		}
		return true
	}

	var b strings.Builder
	pos := 0
	for pos < len(s) {
		lineStart := pos
		lineNoEOL, fullLine, nextPos := nextLine(s, pos)
		fenceCh, openLen, isOpen := parseOpen(lineNoEOL)
		if !isOpen {
			b.WriteString(fullLine)
			pos = nextPos
			continue
		}
		bodyStart := nextPos
		scan := nextPos
		foundClose := false
		closeStart := len(s)
		closeEnd := len(s)
		for scan < len(s) {
			cStart := scan
			cNoEOL, _, cNext := nextLine(s, scan)
			if isClose(cNoEOL, fenceCh, openLen) {
				foundClose = true
				closeStart = cStart
				closeEnd = cNext
				break
			}
			scan = cNext
		}
		if !foundClose {
			b.WriteString(s[lineStart:])
			break
		}
		if strings.TrimSpace(s[bodyStart:closeStart]) == "" {
			pos = closeEnd
			continue
		}
		b.WriteString(s[lineStart:closeEnd])
		pos = closeEnd
	}
	out := b.String()
	if strings.TrimSpace(out) == "" {
		return ""
	}
	return out
}

func parseFallbackToolJSONBlock(raw string, decls []ToolDecl) ([]ParsedToolCall, bool) {
	body := cleanJSONBlock(raw)
	if body == "" {
		return nil, false
	}
	return parseJSONToolEnvelopes(body, NewToolCallID(), nil, decls, true, true)
}
