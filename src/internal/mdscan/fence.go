package mdscan

import "strings"

// LeadingColumns returns the visual column width of leading spaces/tabs in line
// (CommonMark tab stop = 4 columns) and the byte length of that leading whitespace.
func LeadingColumns(line []byte) (cols int, byteLen int) {
	return leadingColumnsFrom(line, 0)
}

func leadingColumnsFrom(line []byte, startCol int) (cols int, byteLen int) {
	for byteLen < len(line) {
		switch line[byteLen] {
		case ' ':
			cols++
			byteLen++
		case '\t':
			cols += 4 - ((startCol + cols) % 4)
			byteLen++
		default:
			return cols, byteLen
		}
	}
	return cols, byteLen
}

// skipSpacesUpToCols advances at most maxCols visual columns of leading spaces/tabs
// starting at line[start], returning the new byte offset and visual columns consumed.
func skipSpacesUpToCols(line []byte, start, maxCols int) (offset int, cols int, hasMoreWS bool) {
	return skipSpacesUpToColsFrom(line, start, 0, maxCols)
}

func skipSpacesUpToColsFrom(line []byte, start, startCol, maxCols int) (offset int, cols int, hasMoreWS bool) {
	i := start
	if maxCols < 0 {
		return i, 0, i < len(line) && (line[i] == ' ' || line[i] == '\t')
	}
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		step := 1
		if line[i] == '\t' {
			step = 4 - ((startCol + cols) % 4)
		}
		if cols+step > maxCols {
			return i, cols, true
		}
		cols += step
		i++
	}
	return i, cols, false
}

const maxContainerSteps = 8

type containerStep struct {
	isBlockquote   bool
	listIndentCols int // relative visual columns for this list level (excluding outer steps)
}

// ContainerContext captures the active ordered CommonMark container stack (blockquotes and
// list items) so list indentation is scoped strictly to its owning container level and never
// leaks across blockquote boundaries (fixes v0.9.2 P1-9).
type ContainerContext struct {
	BlockquoteDepth int
	ListIndentCols  int // cumulative list indent columns for fast >256B LinePrefixTracker checks
	steps           [maxContainerSteps]containerStep
	depth           int
}

func (c ContainerContext) HasContainer() bool {
	return c.depth > 0 || c.BlockquoteDepth > 0 || c.ListIndentCols > 0
}

// ExtractContainerMarkerPrefix extracts only the leading CommonMark container marker prefix
// (e.g. "1.  ", "> 1.  ") from a truncated physical line and appends "x " so downstream
// FenceTracker checks preserve BlockquoteDepth/ListIndentCols without feeding truncated prose.
func ExtractContainerMarkerPrefix(rawLine []byte, prev ContainerContext) []byte {
	clean := rawLine
	for len(clean) > 0 && (clean[len(clean)-1] == '\r' || clean[len(clean)-1] == '\n') {
		clean = clean[:len(clean)-1]
	}
	_, rest, _ := parseLineContainers(clean, prev, false)
	prefixLen := len(clean) - len(rest)
	if prefixLen < 0 {
		prefixLen = 0
	} else if prefixLen > len(clean) {
		prefixLen = len(clean)
	}
	out := make([]byte, 0, prefixLen+2)
	out = append(out, clean[:prefixLen]...)
	out = append(out, 'x', ' ')
	return out
}

func (c *ContainerContext) syncSummary() {
	c.BlockquoteDepth = 0
	c.ListIndentCols = 0
	for i := 0; i < c.depth; i++ {
		if c.steps[i].isBlockquote {
			c.BlockquoteDepth++
		} else {
			c.ListIndentCols += c.steps[i].listIndentCols
		}
	}
}

// consumeBlockquoteMarker consumes a single '>' marker and its optional 1-column separator
// (' ' or 1 column of a '\t' per CommonMark §5.1), returning the next byte index, the next
// visual column, and any remaining indentation columns from a partially consumed '\t'.
func consumeBlockquoteMarker(line []byte, idx int, col int) (nextIdx int, nextCol int, remTabCols int) {
	i := idx + 1
	c := col + 1
	if i < len(line) {
		if line[i] == ' ' {
			return i + 1, c + 1, 0
		}
		if line[i] == '\t' {
			tw := 4 - (c % 4)
			return i + 1, c + 1, tw - 1
		}
	}
	return i, c, 0
}

// consumeListMarker detects a CommonMark list item opener at slice[0] (already preceded by
// leadCols <= 3 visual columns at visual column baseCol+leadCols), honoring §5.2 Rules 2 & 3.
func consumeListMarker(slice []byte, baseCol int, leadCols int) (listCols int, advBytes int, remTabCols int, ok bool) {
	if leadCols > 3 || len(slice) < 2 {
		return 0, 0, 0, false
	}
	c := slice[0]
	markerLen := -1
	if (c == '-' || c == '*' || c == '+') && (slice[1] == ' ' || slice[1] == '\t') {
		markerLen = 1
	} else if c >= '0' && c <= '9' {
		j := 0
		for j < len(slice) && slice[j] >= '0' && slice[j] <= '9' && j < 9 {
			j++
		}
		if j > 0 && j+1 < len(slice) && (slice[j] == '.' || slice[j] == ')') && (slice[j+1] == ' ' || slice[j+1] == '\t') {
			markerLen = j + 1
		}
	}
	if markerLen < 0 {
		return 0, 0, 0, false
	}
	markerEndCol := baseCol + leadCols + markerLen
	postCols := 0
	postBytes := 0
	for markerLen+postBytes < len(slice) {
		ch := slice[markerLen+postBytes]
		if ch == ' ' {
			postCols++
			postBytes++
		} else if ch == '\t' {
			postCols += 4 - ((markerEndCol + postCols) % 4)
			postBytes++
		} else {
			break
		}
	}
	k := markerLen + postBytes
	// CommonMark §5.2 Rules 2 & 3: blank after marker or >=5 columns yields markerCols + 1
	// and consumes only 1 separator column (preserving remaining >=4 columns as indented code).
	if k >= len(slice) || slice[k] == '\r' || slice[k] == '\n' || postCols >= 5 {
		listCols = leadCols + markerLen + 1
		if slice[markerLen] == '\t' {
			tw := 4 - (markerEndCol % 4)
			return listCols, markerLen + 1, tw - 1, true
		}
		return listCols, markerLen + 1, 0, true
	}
	return leadCols + markerLen + postCols, k, 0, true
}

func isBlankLine(line []byte) bool {
	for _, b := range line {
		if b != ' ' && b != '\t' && b != '\r' && b != '\n' {
			return false
		}
	}
	return true
}

// matchExistingSteps attempts to match the ordered container steps in ctx against line.
// When allowSameLevelListMarker is true, a matching list item opener with identical column
// width (e.g. `"- > ```"` closing `"- > ```xml"`) satisfies that list step.
func matchExistingSteps(line []byte, ctx ContainerContext, allowSameLevelListMarker bool) (matchedDepth int, nextIdx int, col int, remTab int) {
	i := 0
	col = 0
	remTab = 0
	n := len(line)
	for sIdx := 0; sIdx < ctx.depth; sIdx++ {
		st := ctx.steps[sIdx]
		if st.isBlockquote {
			leadCols := remTab
			wsEnd := i
			for wsEnd < n && (line[wsEnd] == ' ' || line[wsEnd] == '\t') {
				step := 1
				if line[wsEnd] == '\t' {
					step = 4 - ((col + leadCols) % 4)
				}
				if leadCols+step > 3 {
					return matchedDepth, i, col, remTab
				}
				leadCols += step
				wsEnd++
			}
			if wsEnd >= n || line[wsEnd] != '>' {
				return matchedDepth, i, col, remTab
			}
			i, col, remTab = consumeBlockquoteMarker(line, wsEnd, col+leadCols)
			matchedDepth = sIdx + 1
			continue
		}
		// List continuation step: consume exactly st.listIndentCols visual columns.
		if remTab >= st.listIndentCols {
			remTab -= st.listIndentCols
			col += st.listIndentCols
			matchedDepth = sIdx + 1
			continue
		}
		avail := remTab
		wsEnd := i
		consumedStep := false
		for wsEnd < n && (line[wsEnd] == ' ' || line[wsEnd] == '\t') {
			step := 1
			if line[wsEnd] == '\t' {
				step = 4 - ((col + avail) % 4)
			}
			if avail+step >= st.listIndentCols {
				remTab = (avail + step) - st.listIndentCols
				i = wsEnd + 1
				col += st.listIndentCols
				matchedDepth = sIdx + 1
				consumedStep = true
				break
			}
			avail += step
			wsEnd++
		}
		if consumedStep {
			continue
		}
		if allowSameLevelListMarker && avail <= 3 && wsEnd < n {
			if lCols, adv, rTab, ok := consumeListMarker(line[wsEnd:], col, avail); ok && lCols == st.listIndentCols {
				i = wsEnd + adv
				col += lCols
				remTab = rTab
				matchedDepth = sIdx + 1
				continue
			}
		}
		return matchedDepth, i, col, remTab
	}
	return matchedDepth, i, col, remTab
}

// parseLineContainers matches existing container steps from prev and consumes any additional
// nested '>' blockquote or list-item markers up to maxContainerSteps.
func parseLineContainers(rawLine []byte, prev ContainerContext, allowSameLevelListMarker bool) (next ContainerContext, rest []byte, leadCols int) {
	clean := rawLine
	for len(clean) > 0 && (clean[len(clean)-1] == '\r' || clean[len(clean)-1] == '\n') {
		clean = clean[:len(clean)-1]
	}
	matchedDepth, i, col, remTab := matchExistingSteps(clean, prev, allowSameLevelListMarker)
	for k := 0; k < matchedDepth; k++ {
		next.steps[k] = prev.steps[k]
	}
	next.depth = matchedDepth
	n := len(clean)
	for next.depth < maxContainerSteps {
		lCols := remTab
		wsEnd := i
		for wsEnd < n && (clean[wsEnd] == ' ' || clean[wsEnd] == '\t') {
			step := 1
			if clean[wsEnd] == '\t' {
				step = 4 - ((col + lCols) % 4)
			}
			lCols += step
			wsEnd++
		}
		if lCols >= 4 || wsEnd >= n {
			next.syncSummary()
			return next, clean[wsEnd:], lCols
		}
		if clean[wsEnd] == '>' {
			i, col, remTab = consumeBlockquoteMarker(clean, wsEnd, col+lCols)
			next.steps[next.depth] = containerStep{isBlockquote: true}
			next.depth++
			continue
		}
		if listCols, adv, rTab, ok := consumeListMarker(clean[wsEnd:], col, lCols); ok {
			i = wsEnd + adv
			col += listCols
			remTab = rTab
			next.steps[next.depth] = containerStep{listIndentCols: listCols}
			next.depth++
			continue
		}
		next.syncSummary()
		return next, clean[wsEnd:], lCols
	}
	lCols := remTab
	wsEnd := i
	for wsEnd < n && (clean[wsEnd] == ' ' || clean[wsEnd] == '\t') {
		step := 1
		if clean[wsEnd] == '\t' {
			step = 4 - ((col + lCols) % 4)
		}
		lCols += step
		wsEnd++
	}
	next.syncSummary()
	return next, clean[wsEnd:], lCols
}

// UpdateContainerContext advances ctx for a line outside an open code fence.
// On a blank line (either wholly blank or blank after matching outer containers such as `> `),
// any blockquote step and its inner steps are closed while enclosing list steps remain open
// so CommonMark loose lists inside blockquotes preserve their list indentation.
func UpdateContainerContext(cur ContainerContext, rawLine []byte) ContainerContext {
	clean := rawLine
	for len(clean) > 0 && (clean[len(clean)-1] == '\r' || clean[len(clean)-1] == '\n') {
		clean = clean[:len(clean)-1]
	}
	preserveListStepsAfterBlank := func(matchedDepth int) ContainerContext {
		var next ContainerContext
		limit := matchedDepth
		for k := 0; k < matchedDepth; k++ {
			next.steps[k] = cur.steps[k]
		}
		for k := matchedDepth; k < cur.depth; k++ {
			if cur.steps[k].isBlockquote {
				break
			}
			next.steps[k] = cur.steps[k]
			limit = k + 1
		}
		next.depth = limit
		next.syncSummary()
		return next
	}
	if isBlankLine(clean) {
		return preserveListStepsAfterBlank(0)
	}
	next, rest, _ := parseLineContainers(clean, cur, false)
	if isBlankLine(rest) && next.depth < cur.depth {
		return preserveListStepsAfterBlank(next.depth)
	}
	return next
}

// DetectListItemContentIndent detects a CommonMark list item opener (`- `, `* `, `+ `,
// `1. `, `1) `) with 0..3 columns of leading indent and returns its content column indent
// strictly honoring CommonMark §5.2 Rules 2 & 3 (blank or >=5 post-marker columns => +1).
func DetectListItemContentIndent(line []byte) (contentCols int, ok bool) {
	wsEnd, leadCols, exceeded := skipSpacesUpToColsFrom(line, 0, 0, 3)
	if exceeded || wsEnd >= len(line) {
		return 0, false
	}
	// Unwrap leading blockquote markers first if present (honoring CommonMark §5.1 1-col tab separator).
	i := wsEnd
	baseCol := leadCols
	remTab := 0
	for i < len(line) && line[i] == '>' {
		var nextRem int
		i, baseCol, nextRem = consumeBlockquoteMarker(line, i, baseCol)
		remTab = nextRem
		postCols := remTab
		remTab = 0
		nextEnd := i
		for nextEnd < len(line) && (line[nextEnd] == ' ' || line[nextEnd] == '\t') {
			step := 1
			if line[nextEnd] == '\t' {
				step = 4 - ((baseCol + postCols) % 4)
			}
			if postCols+step > 3 {
				return 0, false
			}
			postCols += step
			nextEnd++
		}
		if nextEnd >= len(line) {
			return 0, false
		}
		i = nextEnd
		baseCol += postCols
	}
	c := line[i]
	markerEnd := -1
	if (c == '-' || c == '*' || c == '+') && i+1 < len(line) && (line[i+1] == ' ' || line[i+1] == '\t') {
		markerEnd = i + 1
	} else if c >= '0' && c <= '9' {
		j := i
		digits := 0
		for j < len(line) && line[j] >= '0' && line[j] <= '9' && digits < 9 {
			j++
			digits++
		}
		if digits > 0 && j < len(line) && (line[j] == '.' || line[j] == ')') && j+1 < len(line) && (line[j+1] == ' ' || line[j+1] == '\t') {
			markerEnd = j + 1
		}
	}
	if markerEnd < 0 {
		return 0, false
	}
	markerCols := baseCol + (markerEnd - i)
	postCols := 0
	k := markerEnd
	for k < len(line) && (line[k] == ' ' || line[k] == '\t') {
		if line[k] == '\t' {
			postCols += 4 - ((markerCols + postCols) % 4)
		} else {
			postCols++
		}
		k++
	}
	// CommonMark §5.2 Rules 2 & 3: blank after marker or >=5 columns after marker yields markerCols + 1.
	if k >= len(line) || line[k] == '\r' || line[k] == '\n' || postCols >= 5 {
		return markerCols + 1, true
	}
	return markerCols + postCols, true
}

// SkipContainerPrefixes strips nested CommonMark blockquote/list container prefixes
// (allowing 0..3 leading columns before each container marker) and up to 3 leading
// columns before top-level line content per CommonMark §4.4/§4.5.
func SkipContainerPrefixes(line []byte) (rest []byte, prefixLen int) {
	rest, prefixLen, _, _ = SkipContainerPrefixesWithListIndent(line, 0)
	return rest, prefixLen
}

// SkipContainerPrefixesWithListIndent strips nested CommonMark container prefixes while
// recognizing continuation lines indented under an active list item (`activeListIndentCols`).
// Returned `inContainer` is true whenever a blockquote/list marker or list-continuation
// indent was stripped; `openIndentCols` records the fence opener's column offset.
func SkipContainerPrefixesWithListIndent(line []byte, activeListIndentCols int) (rest []byte, prefixLen int, inContainer bool, openIndentCols int) {
	i := 0
	n := len(line)
	totalCols := 0
	for i < n {
		fullCols, fullEnd := leadingColumnsFrom(line[i:], totalCols)
		if fullCols >= 4 {
			// Check whether we are inside an active list item continuation (even inside blockquotes).
			if activeListIndentCols > 0 && totalCols+fullCols >= activeListIndentCols {
				if totalCols+fullCols <= activeListIndentCols+3 {
					return line[i+fullEnd:], i + fullEnd, true, totalCols + fullCols
				}
				// 4+ spaces beyond list content indent: strip only the list container indent so
				// callers still see the remaining 4+ column indented code block prefix.
				advBytes, _, _ := skipSpacesUpToColsFrom(line, i, totalCols, activeListIndentCols-totalCols)
				return line[advBytes:], advBytes, true, totalCols + fullCols
			}
			// Top-level or post-blockquote 4+ column indent is an indented code block.
			return line[i:], i, inContainer, totalCols + fullCols
		}
		wsEnd := i + fullEnd
		leadCols := fullCols
		if wsEnd >= n {
			return line[wsEnd:], wsEnd, inContainer, totalCols + leadCols
		}
		c := line[wsEnd]
		if c == '>' {
			inContainer = true
			var nextCol, remTab int
			i, nextCol, remTab = consumeBlockquoteMarker(line, wsEnd, totalCols+leadCols)
			totalCols = nextCol + remTab
			if remTab >= 4 {
				return line[i:], i, inContainer, totalCols
			}
			continue
		}
		markerEnd := -1
		if (c == '-' || c == '*' || c == '+') && wsEnd+1 < n && (line[wsEnd+1] == ' ' || line[wsEnd+1] == '\t') {
			markerEnd = wsEnd + 1
		} else if c >= '0' && c <= '9' {
			j := wsEnd
			digits := 0
			for j < n && line[j] >= '0' && line[j] <= '9' && digits < 9 {
				j++
				digits++
			}
			if digits > 0 && j < n && (line[j] == '.' || line[j] == ')') && j+1 < n && (line[j+1] == ' ' || line[j+1] == '\t') {
				markerEnd = j + 1
			}
		}
		if markerEnd >= 0 {
			inContainer = true
			markerCols := totalCols + leadCols + (markerEnd - wsEnd)
			postCols, postEnd := leadingColumnsFrom(line[markerEnd:], markerCols)
			k := markerEnd + postEnd
			if k >= n || line[k] == '\r' || line[k] == '\n' || postCols >= 5 {
				// CommonMark §5.2 Rules 2 & 3: keep remaining >=4 columns in rest as indented code.
				if markerEnd < n && line[markerEnd] == ' ' {
					return line[markerEnd+1:], markerEnd + 1, true, markerCols + postCols
				}
				return line[markerEnd:], markerEnd, true, markerCols + postCols
			}
			i = k
			totalCols = markerCols + postCols
			continue
		}
		// Not a container marker: strip up to 3 columns before content.
		if inContainer {
			return line[wsEnd:], wsEnd, true, totalCols + leadCols
		}
		return line[wsEnd:], wsEnd, false, totalCols + leadCols
	}
	return line[i:], i, inContainer, totalCols
}

// IsIndentedCodeLine reports whether line represents a CommonMark 4+ column indented
// code line (at top level, directly inside a blockquote, or 4+ columns past an active
// list item's content indent).
func IsIndentedCodeLine(line []byte, activeListIndentCols int) bool {
	clean := line
	for len(clean) > 0 && (clean[len(clean)-1] == '\r' || clean[len(clean)-1] == '\n') {
		clean = clean[:len(clean)-1]
	}
	if len(clean) == 0 {
		return false
	}
	onlyWS := true
	for _, b := range clean {
		if b != ' ' && b != '\t' {
			onlyWS = false
			break
		}
	}
	if onlyWS {
		return false
	}
	rest, _, _, _ := SkipContainerPrefixesWithListIndent(clean, activeListIndentCols)
	cols, _ := LeadingColumns(rest)
	return cols >= 4
}

// LinePrefixTracker tracks leading visual columns and container prefix bytes across
// arbitrarily chunked streaming lines without undercounting whitespace longer than 64 bytes.
type LinePrefixTracker struct {
	buf        []byte
	leadCols   int
	sawNonWS   bool
	wsOverflow bool
}

const (
	maxLinePrefixWSBuf    = 256
	maxLinePrefixTotalBuf = 320
)

func (t *LinePrefixTracker) Reset() {
	t.buf = t.buf[:0]
	t.leadCols = 0
	t.sawNonWS = false
	t.wsOverflow = false
}

func (t *LinePrefixTracker) FeedBytes(seg []byte) {
	for _, b := range seg {
		if !t.sawNonWS {
			switch b {
			case ' ':
				t.leadCols++
				if len(t.buf) < maxLinePrefixWSBuf {
					t.buf = append(t.buf, b)
				} else {
					t.wsOverflow = true
				}
				continue
			case '\t':
				t.leadCols += 4 - (t.leadCols % 4)
				if len(t.buf) < maxLinePrefixWSBuf {
					t.buf = append(t.buf, b)
				} else {
					t.wsOverflow = true
				}
				continue
			default:
				t.sawNonWS = true
			}
		}
		if len(t.buf) < maxLinePrefixTotalBuf {
			t.buf = append(t.buf, b)
		}
	}
}

func (t *LinePrefixTracker) LeadingCols() int    { return t.leadCols }
func (t *LinePrefixTracker) SawNonWS() bool      { return t.sawNonWS }
func (t *LinePrefixTracker) PrefixBytes() []byte { return t.buf }

// IsIndentedCodeInContext reports whether line is a CommonMark 4+ column indented code
// line evaluated strictly inside ctx (preventing top-level list indent from leaking into
// nested blockquote lines).
func IsIndentedCodeInContext(line []byte, ctx ContainerContext) bool {
	clean := line
	for len(clean) > 0 && (clean[len(clean)-1] == '\r' || clean[len(clean)-1] == '\n') {
		clean = clean[:len(clean)-1]
	}
	if isBlankLine(clean) {
		return false
	}
	_, _, leadCols := parseLineContainers(clean, ctx, false)
	return leadCols >= 4
}

func (t *LinePrefixTracker) IsIndentedCode(activeListIndentCols int) bool {
	return t.IsIndentedCodeInContext(ContainerContext{ListIndentCols: activeListIndentCols})
}

func (t *LinePrefixTracker) IsIndentedCodeInContext(ctx ContainerContext) bool {
	if !t.sawNonWS {
		return false
	}
	if t.wsOverflow {
		return t.leadCols >= ctx.ListIndentCols+4
	}
	return IsIndentedCodeInContext(t.buf, ctx)
}

// IsPartialContainerOrFencePrefix reports whether line (without trailing newline)
// could still grow into a CommonMark container + code fence opening line when more
// bytes arrive in subsequent streaming chunks.
func IsPartialContainerOrFencePrefix(line []byte) bool {
	if len(line) == 0 {
		return false
	}
	i := 0
	n := len(line)
	for i < n {
		ws := i
		for ws < n && (line[ws] == ' ' || line[ws] == '\t') {
			ws++
		}
		if ws == n {
			return true
		}
		c := line[ws]
		if c == '>' {
			i = ws + 1
			if i == n {
				return true
			}
			if line[i] == ' ' || line[i] == '\t' {
				i++
				if i == n {
					return true
				}
			}
			continue
		}
		if c == '-' || c == '*' || c == '+' {
			if ws+1 == n {
				return true
			}
			if line[ws+1] == ' ' || line[ws+1] == '\t' {
				i = ws + 2
				for i < n && (line[i] == ' ' || line[i] == '\t') {
					i++
				}
				if i == n {
					return true
				}
				continue
			}
			return false
		}
		if c >= '0' && c <= '9' {
			j := ws
			digits := 0
			for j < n && line[j] >= '0' && line[j] <= '9' && digits < 9 {
				j++
				digits++
			}
			if j == n {
				return true
			}
			if line[j] == '.' || line[j] == ')' {
				if j+1 == n {
					return true
				}
				if line[j+1] == ' ' || line[j+1] == '\t' {
					i = j + 2
					for i < n && (line[i] == ' ' || line[i] == '\t') {
						i++
					}
					if i == n {
						return true
					}
					continue
				}
			}
			return false
		}
		if c == '`' || c == '~' {
			j := ws
			for j < n && line[j] == c {
				j++
			}
			if j == n {
				return true
			}
			if j-ws >= 3 {
				if c == '`' {
					for k := j; k < n; k++ {
						if line[k] == '`' {
							return false
						}
					}
				}
				return true
			}
			return false
		}
		return false
	}
	return true
}

// ParseFenceOpen parses a CommonMark opening fenced code block line (strictly honoring
// 0..3 leading columns when not inside a container).
func ParseFenceOpen(line []byte) (fenceChar byte, fenceLen int, info string, ok bool) {
	ch, n, info, _, _, ok := ParseFenceOpenWithIndent(line, 0)
	return ch, n, info, ok
}

// ParseFenceOpenWithIndent parses a CommonMark fenced code block opener while allowing
// list-item continuation lines matching activeListIndentCols.
func ParseFenceOpenWithIndent(line []byte, activeListIndentCols int) (fenceChar byte, fenceLen int, info string, inContainer bool, indentCols int, ok bool) {
	rest, _, cont, openCols := SkipContainerPrefixesWithListIndent(line, activeListIndentCols)
	if len(rest) < 3 {
		return 0, 0, "", cont, openCols, false
	}
	ch := rest[0]
	if ch != '`' && ch != '~' {
		return 0, 0, "", cont, openCols, false
	}
	j := 0
	for j < len(rest) && rest[j] == ch {
		j++
	}
	if j < 3 {
		return 0, 0, "", cont, openCols, false
	}
	infoBytes := rest[j:]
	if ch == '`' {
		for _, b := range infoBytes {
			if b == '`' {
				return 0, 0, "", cont, openCols, false
			}
		}
	}
	trimmedInfo := strings.TrimSpace(string(infoBytes))
	return ch, j, trimmedInfo, cont, openCols, true
}

// IsFenceClose reports whether line closes an open CommonMark code fence opened with
// fenceChar and minLen characters (with 0..3 leading columns at top level).
func IsFenceClose(line []byte, fenceChar byte, minLen int) bool {
	return IsFenceCloseWithIndent(line, fenceChar, minLen, 0, 0)
}

// IsFenceCloseWithIndent checks whether line closes an open fence, preventing 4-space
// indented code lines inside a top-level fence from prematurely closing it.
func IsFenceCloseWithIndent(line []byte, fenceChar byte, minLen int, openIndentCols int, activeListIndentCols int) bool {
	if minLen < 3 || (fenceChar != '`' && fenceChar != '~') {
		return false
	}
	maxCloseCols := 3
	if openIndentCols > 0 {
		maxCloseCols = openIndentCols + 3
	}
	if activeListIndentCols > 0 && activeListIndentCols+3 > maxCloseCols {
		maxCloseCols = activeListIndentCols + 3
	}
	rest, _, _, closeCols := SkipContainerPrefixesWithListIndent(line, activeListIndentCols)
	if closeCols > maxCloseCols {
		return false
	}
	if len(rest) < minLen || rest[0] != fenceChar {
		return false
	}
	j := 0
	for j < len(rest) && rest[j] == fenceChar {
		j++
	}
	if j < minLen {
		return false
	}
	for k := j; k < len(rest); k++ {
		if rest[k] != ' ' && rest[k] != '\t' && rest[k] != '\r' && rest[k] != '\n' {
			return false
		}
	}
	return true
}

// ParseFenceOpenInContext parses a CommonMark fenced code block opener strictly inside
// ctx, returning the exact ordered ContainerContext owning the opened fence.
func ParseFenceOpenInContext(line []byte, ctx ContainerContext) (fenceChar byte, fenceLen int, info string, openCtx ContainerContext, indentCols int, ok bool) {
	clean := line
	for len(clean) > 0 && (clean[len(clean)-1] == '\r' || clean[len(clean)-1] == '\n') {
		clean = clean[:len(clean)-1]
	}
	if isBlankLine(clean) {
		return 0, 0, "", ctx, 0, false
	}
	nextCtx, rest, leadCols := parseLineContainers(clean, ctx, true)
	if leadCols >= 4 || len(rest) < 3 {
		return 0, 0, "", nextCtx, leadCols, false
	}
	ch := rest[0]
	if ch != '`' && ch != '~' {
		return 0, 0, "", nextCtx, leadCols, false
	}
	j := 0
	for j < len(rest) && rest[j] == ch {
		j++
	}
	if j < 3 {
		return 0, 0, "", nextCtx, leadCols, false
	}
	infoBytes := rest[j:]
	if ch == '`' {
		for _, b := range infoBytes {
			if b == '`' {
				return 0, 0, "", nextCtx, leadCols, false
			}
		}
	}
	return ch, j, strings.TrimSpace(string(infoBytes)), nextCtx, leadCols, true
}

// CheckOpenFenceLine evaluates a line inside an open fenced code block belonging to openCtx
// without prior blank-line state.
func CheckOpenFenceLine(line []byte, fenceChar byte, minLen int, openCtx ContainerContext, openIndentCols int) (closed bool, exitedContainer bool) {
	closed, exitedContainer, _ = CheckOpenFenceLineWithBlank(line, fenceChar, minLen, openCtx, openIndentCols, false)
	return closed, exitedContainer
}

// CheckOpenFenceLineWithBlank evaluates a line inside an open fenced code block belonging to
// openCtx. Top-level fences never strip newly introduced '>' or '-' markers. Container fences
// keep blank lines and lazy unindented body lines open (preserving quoted/list example blocks),
// and auto-close when a non-blank line fails to continue openCtx after a blank line.
func CheckOpenFenceLineWithBlank(line []byte, fenceChar byte, minLen int, openCtx ContainerContext, openIndentCols int, sawBlank bool) (closed bool, exitedContainer bool, nextSawBlank bool) {
	closed, exitedContainer, nextSawBlank, _ = CheckOpenFenceLineWithBlankCtx(line, fenceChar, minLen, openCtx, openIndentCols, sawBlank, ContainerContext{})
	return closed, exitedContainer, nextSawBlank
}

// CheckOpenFenceLineWithBlankCtx extends CheckOpenFenceLineWithBlank by tracking the
// surviving outer container context across quoted/nested blank lines inside an open fence.
func CheckOpenFenceLineWithBlankCtx(line []byte, fenceChar byte, minLen int, openCtx ContainerContext, openIndentCols int, sawBlank bool, prevBlankCtx ContainerContext) (closed bool, exitedContainer bool, nextSawBlank bool, nextBlankCtx ContainerContext) {
	if minLen < 3 || (fenceChar != '`' && fenceChar != '~') {
		return false, false, false, ContainerContext{}
	}
	clean := line
	for len(clean) > 0 && (clean[len(clean)-1] == '\r' || clean[len(clean)-1] == '\n') {
		clean = clean[:len(clean)-1]
	}
	if !openCtx.HasContainer() {
		// Top-level open fence: strictly 0..3 leading spaces/tabs, never strip '>' or '- '.
		leadCols, wsEnd := LeadingColumns(clean)
		if leadCols > 3 {
			return false, false, false, ContainerContext{}
		}
		return matchesClosingFenceRun(clean[wsEnd:], fenceChar, minLen), false, false, ContainerContext{}
	}
	baseBlankCtx := openCtx
	if sawBlank {
		baseBlankCtx = prevBlankCtx
	}
	if isBlankLine(clean) {
		return false, false, true, UpdateContainerContext(baseBlankCtx, clean)
	}
	matchedDepth, i, col, remTab := matchExistingSteps(clean, openCtx, true)
	if matchedDepth < openCtx.depth {
		if isBlankLine(clean[i:]) {
			return false, false, true, UpdateContainerContext(baseBlankCtx, clean)
		}
		if sawBlank {
			return false, true, false, prevBlankCtx
		}
		return false, false, false, ContainerContext{}
	}
	if isBlankLine(clean[i:]) {
		return false, false, true, UpdateContainerContext(baseBlankCtx, clean)
	}
	moreCols, wsLen := leadingColumnsFrom(clean[i:], col+remTab)
	leadCols := remTab + moreCols
	maxCols := 3
	if openIndentCols > 0 && openIndentCols+3 > maxCols {
		maxCols = openIndentCols + 3
	}
	if leadCols > maxCols {
		return false, false, false, ContainerContext{}
	}
	return matchesClosingFenceRun(clean[i+wsLen:], fenceChar, minLen), false, false, ContainerContext{}
}

// CheckPartialOpenFenceLineAfterBlank reports whether an incomplete (no '\n' yet) non-empty
// line inside an open container fence after a blank line has already definitively failed to
// continue openCtx (e.g. "<client_" or "<decis"), so streaming FSMs can auto-close immediately
// without waiting for a newline and without prematurely emitting the partial prefix.
func CheckPartialOpenFenceLineAfterBlank(line []byte, openCtx ContainerContext, sawBlank bool) bool {
	if !sawBlank || !openCtx.HasContainer() || len(line) == 0 {
		return false
	}
	clean := line
	for len(clean) > 0 && (clean[len(clean)-1] == '\r' || clean[len(clean)-1] == '\n') {
		clean = clean[:len(clean)-1]
	}
	if len(clean) == 0 {
		return false
	}
	n := len(clean)
	i := 0
	col := 0
	remTab := 0
	for sIdx := 0; sIdx < openCtx.depth; sIdx++ {
		st := openCtx.steps[sIdx]
		if st.isBlockquote {
			leadCols := remTab
			remTab = 0
			wsEnd := i
			for wsEnd < n && (clean[wsEnd] == ' ' || clean[wsEnd] == '\t') {
				step := 1
				if clean[wsEnd] == '\t' {
					step = 4 - ((col + leadCols) % 4)
				}
				if leadCols+step > 3 {
					return true
				}
				leadCols += step
				wsEnd++
			}
			if wsEnd >= n {
				return false
			}
			if clean[wsEnd] != '>' {
				return true
			}
			i, col, remTab = consumeBlockquoteMarker(clean, wsEnd, col+leadCols)
			continue
		}
		if remTab >= st.listIndentCols {
			remTab -= st.listIndentCols
			col += st.listIndentCols
			continue
		}
		avail := remTab
		wsEnd := i
		consumed := false
		for wsEnd < n && (clean[wsEnd] == ' ' || clean[wsEnd] == '\t') {
			step := 1
			if clean[wsEnd] == '\t' {
				step = 4 - ((col + avail) % 4)
			}
			if avail+step >= st.listIndentCols {
				remTab = (avail + step) - st.listIndentCols
				i = wsEnd + 1
				col += st.listIndentCols
				consumed = true
				break
			}
			avail += step
			wsEnd++
		}
		if consumed {
			continue
		}
		if wsEnd >= n {
			return false
		}
		// Allow a partial/complete same-level list marker only while it can still match
		// st.listIndentCols; once post-marker non-WS arrives, verify consumeListMarker and
		// keep checking any remaining inner container steps (fixes v0.9.4 P1-2).
		if avail <= 3 {
			checkPostSpaces := func(markerStart, afterMarker int) (wait bool, matched bool) {
				markerCols := afterMarker - markerStart
				minIndent := avail + markerCols + 1
				if st.listIndentCols < minIndent {
					return false, false
				}
				if afterMarker == n {
					return true, false
				}
				if clean[afterMarker] != ' ' && clean[afterMarker] != '\t' {
					return false, false
				}
				postCols := 0
				postEnd := afterMarker
				for postEnd < n && (clean[postEnd] == ' ' || clean[postEnd] == '\t') {
					step := 1
					if clean[postEnd] == '\t' {
						step = 4 - ((col + avail + markerCols + postCols) % 4)
					}
					postCols += step
					postEnd++
				}
				if postEnd == n {
					if postCols > 4 {
						return st.listIndentCols == minIndent, false
					}
					// Could still either finish with >4 spaces (collapsing to minIndent) or
					// start content at avail + markerCols + postCols.
					if st.listIndentCols == minIndent || avail+markerCols+postCols <= st.listIndentCols {
						return true, false
					}
					return false, false
				}
				if lCols, adv, rTab, ok := consumeListMarker(clean[markerStart:], col, avail); ok && lCols == st.listIndentCols {
					i = markerStart + adv
					col += lCols
					remTab = rTab
					return false, true
				}
				return false, false
			}
			c := clean[wsEnd]
			if c == '-' || c == '*' || c == '+' {
				wait, matched := checkPostSpaces(wsEnd, wsEnd+1)
				if matched {
					continue
				}
				return !wait
			} else if c >= '0' && c <= '9' {
				j := wsEnd
				for j < n && clean[j] >= '0' && clean[j] <= '9' && j-wsEnd < 9 {
					j++
				}
				if j == n {
					minIndent := avail + (j - wsEnd) + 2
					return st.listIndentCols < minIndent
				}
				if clean[j] == '.' || clean[j] == ')' {
					wait, matched := checkPostSpaces(wsEnd, j+1)
					if matched {
						continue
					}
					return !wait
				}
			}
		}
		return true
	}
	return false
}

func matchesClosingFenceRun(rest []byte, fenceChar byte, minLen int) bool {
	if len(rest) < minLen || rest[0] != fenceChar {
		return false
	}
	j := 0
	for j < len(rest) && rest[j] == fenceChar {
		j++
	}
	if j < minLen {
		return false
	}
	for k := j; k < len(rest); k++ {
		if rest[k] != ' ' && rest[k] != '\t' && rest[k] != '\r' && rest[k] != '\n' {
			return false
		}
	}
	return true
}

// FenceTracker tracks CommonMark fenced code block state across lines,
// including fences nested inside blockquotes and ordered/unordered lists,
// without allowing top-level 4-space indented code lines to latch fence state.
type FenceTracker struct {
	open            bool
	fenceChar       byte
	fenceLen        int
	openIndentCols  int
	openCtx         ContainerContext
	blankCtx        ContainerContext
	containerCtx    ContainerContext
	sawBlankInFence bool
	info            string
}

// FeedLine updates tracker state for a single line (with or without trailing \n/\r\n)
// and returns whether the line itself belongs to a fenced or 4-space indented code block.
func (t *FenceTracker) FeedLine(line string) bool {
	clean := strings.TrimRight(line, "\r\n")
	raw := []byte(clean)
	if t.open {
		closed, exited, nextBlank, nextBlankCtx := CheckOpenFenceLineWithBlankCtx(raw, t.fenceChar, t.fenceLen, t.openCtx, t.openIndentCols, t.sawBlankInFence, t.blankCtx)
		t.sawBlankInFence = nextBlank
		t.blankCtx = nextBlankCtx
		if closed {
			t.open = false
			t.fenceChar = 0
			t.fenceLen = 0
			t.openIndentCols = 0
			t.openCtx = ContainerContext{}
			t.blankCtx = ContainerContext{}
			t.sawBlankInFence = false
			t.info = ""
			return true
		}
		if !exited {
			return true
		}
		// Exited enclosing blockquote/list container after a blank line: auto-close fence while
		// preserving surviving outer container steps, then re-evaluate the line below.
		t.open = false
		t.fenceChar = 0
		t.fenceLen = 0
		t.openIndentCols = 0
		t.openCtx = ContainerContext{}
		t.containerCtx = nextBlankCtx
		t.blankCtx = ContainerContext{}
		t.sawBlankInFence = false
		t.info = ""
	}
	if isBlankLine(raw) {
		t.containerCtx = UpdateContainerContext(t.containerCtx, raw)
		return false
	}
	if ch, n, info, openCtx, indentCols, ok := ParseFenceOpenInContext(raw, t.containerCtx); ok {
		t.open = true
		t.fenceChar = ch
		t.fenceLen = n
		t.openIndentCols = indentCols
		t.openCtx = openCtx
		t.blankCtx = ContainerContext{}
		t.containerCtx = openCtx
		t.sawBlankInFence = false
		t.info = info
		return true
	}
	t.containerCtx = UpdateContainerContext(t.containerCtx, raw)
	// 4+ column indented line (top-level, inside blockquote, or past active list indent)
	// is a standalone CommonMark indented code line (never latches multi-line fence state).
	return IsIndentedCodeInContext(raw, t.containerCtx)
}

// ContainerCtx returns the current tracked CommonMark container context.
func (t *FenceTracker) ContainerCtx() ContainerContext {
	if t == nil {
		return ContainerContext{}
	}
	return t.containerCtx
}

// SetContainerContext initializes the tracked CommonMark container context (used when
// scanning the inner body of an already-opened container element such as a list item block).
func (t *FenceTracker) SetContainerContext(ctx ContainerContext) {
	if t == nil {
		return
	}
	t.containerCtx = ctx
}

// Inside reports whether the tracker is currently inside an unclosed fenced code block.
func (t *FenceTracker) Inside() bool {
	return t.open
}

// OpenFenceState returns a pure-value snapshot of the active fenced code block state.
func (t *FenceTracker) OpenFenceState() (open bool, fenceChar byte, fenceLen int, openIndentCols int, openCtx ContainerContext, sawBlank bool, blankCtx ContainerContext) {
	if t == nil || !t.open {
		return false, 0, 0, 0, ContainerContext{}, false, ContainerContext{}
	}
	return t.open, t.fenceChar, t.fenceLen, t.openIndentCols, t.openCtx, t.sawBlankInFence, t.blankCtx
}

// Info returns the info string of the currently open fence (if any).
func (t *FenceTracker) Info() string {
	return t.info
}

// Reset clears the tracker state.
func (t *FenceTracker) Reset() {
	t.open = false
	t.fenceChar = 0
	t.fenceLen = 0
	t.openIndentCols = 0
	t.openCtx = ContainerContext{}
	t.blankCtx = ContainerContext{}
	t.containerCtx = ContainerContext{}
	t.sawBlankInFence = false
	t.info = ""
}

// CloseOpenFenceSuffix returns a closing fence suffix when a truncated snippet ended
// inside an unclosed fenced code block; otherwise returns "".
func (t *FenceTracker) CloseOpenFenceSuffix() string {
	if !t.open || t.fenceLen < 3 || (t.fenceChar != '`' && t.fenceChar != '~') {
		return ""
	}
	return "\n" + strings.Repeat(string(t.fenceChar), t.fenceLen)
}
