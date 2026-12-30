package quickclean

import (
	"bytes"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/cpa-awsquick/cpa-awsquick/internal/mdscan"
)

type Stats struct {
	StrippedBlocks int
	RewrittenLinks int
}

type quickArtifactTag struct {
	name       string
	openPrefix []byte
	closeTag   []byte
	selfClose  bool
}

var quickArtifactTags = []quickArtifactTag{
	{name: "decisions", openPrefix: []byte("<decisions"), closeTag: []byte("</decisions"), selfClose: true},
	{name: "decision", openPrefix: []byte("<decision"), closeTag: []byte("</decision"), selfClose: true},
	{name: "sources", openPrefix: []byte("<sources"), closeTag: []byte("</sources"), selfClose: true},
	{name: "artifact", openPrefix: []byte("<artifact"), closeTag: []byte("</artifact"), selfClose: true},
	{name: "link_guidance", openPrefix: []byte("<link_guidance"), closeTag: []byte("</link_guidance"), selfClose: true},
	{name: "pdf_check", openPrefix: []byte("<pdf_check"), closeTag: []byte("</pdf_check"), selfClose: true},
	{name: "collab_guidance", openPrefix: []byte("<collab_guidance"), closeTag: []byte("</collab_guidance"), selfClose: true},
	{name: "coding_agent_turn_notes", openPrefix: []byte("<coding_agent_turn_notes"), closeTag: []byte("</coding_agent_turn_notes"), selfClose: true},
	{name: "calendar_hint", openPrefix: []byte("<calendar_hint"), closeTag: []byte("</calendar_hint"), selfClose: true},
}

var quickURISchemes = []string{
	"qw-file://",
	"qw-tool://",
	"qw-task://",
	"kg://",
	"agent://",
	"conversation://",
	"quick-user://",
}

// bareQuickURISchemes limits bare (non-Markdown-link) prose URI interception to
// Quick-distinctive prefixes so ordinary English/identifier chunks ending in
// 'a', 'c', or 'k' are never split or held at chunk boundaries.
var bareQuickURISchemes = []string{
	"qw-file://",
	"qw-tool://",
	"qw-task://",
	"quick-user://",
}

const (
	maxArtifactBlockBytes  = 128 * 1024
	maxArtifactHeaderBytes = 4096
	maxMarkdownLinkBytes   = 1024
	maxBareURIBytes        = 512
)

// Cleaner is a zero-leak streaming state machine that strips AWS Quick
// proprietary UI XML blocks (<decision>, <decisions>, <sources>, <artifact>, etc.)
// and rewrites/degrades Quick-only URI links (qw-file://, qw-tool://, agent://, etc.)
// across arbitrary chunk boundaries, while preserving Markdown fenced code blocks and
// inline code spans verbatim.
type Cleaner struct {
	buf []byte

	// Markdown code context tracking.
	atLineStart           bool
	lastWasCR             bool
	inFence               bool
	fenceChar             byte
	fenceLen              int
	fenceIndentCols       int
	fenceCtx              mdscan.ContainerContext
	fenceBlankCtx         mdscan.ContainerContext
	fenceSawBlank         bool
	fenceSkipCloseUntilNL bool
	activeListIndentCols  int
	containerCtx          mdscan.ContainerContext
	linePrefix            mdscan.LinePrefixTracker
	indentedCodeLine      bool
	inInlineCode          bool
	inlineTickLen         int

	// Active Quick XML artifact stripping state.
	inArtifactTag       bool
	activeTagIdx        int
	activeOpenHeaderRaw string
	activeOpenIsGeneric bool
	artifactBodyBuf     []byte
	artifactOverflowed  bool

	// Pending newline normalization around stripped blocks.
	pendingNL    string
	justStripped bool

	stats Stats
}

func New() *Cleaner {
	return &Cleaner{
		atLineStart: true,
	}
}

func (c *Cleaner) Stats() Stats {
	if c == nil {
		return Stats{}
	}
	return c.stats
}

func (c *Cleaner) Feed(chunk string) string {
	if chunk == "" {
		return ""
	}
	return c.FeedBytes([]byte(chunk))
}

func (c *Cleaner) FeedBytes(chunk []byte) string {
	if len(chunk) == 0 {
		return ""
	}
	c.buf = append(c.buf, chunk...)
	var out strings.Builder
	c.process(&out, false)
	return out.String()
}

func (c *Cleaner) Flush() string {
	var out strings.Builder
	c.process(&out, true)

	if c.inArtifactTag {
		if c.activeOpenIsGeneric && !c.artifactOverflowed {
			// Generic words (<artifact>, <sources>, <decision>) that never closed and lack
			// Quick-specific attributes are literal technical prose, not platform UI tags.
			c.emitLiteral(&out, c.activeOpenHeaderRaw+string(c.artifactBodyBuf)+string(c.buf))
		} else {
			// Suppress unclosed trailing Quick UI block at EOF instead of leaking raw tags.
			c.justStripped = true
			c.stats.StrippedBlocks++
		}
		c.inArtifactTag = false
		c.activeOpenHeaderRaw = ""
		c.activeOpenIsGeneric = false
		c.artifactBodyBuf = nil
		c.artifactOverflowed = false
		c.buf = nil
	}
	if len(c.buf) > 0 {
		if c.isPartialArtifactOpenPrefix(c.buf) {
			c.buf = nil
			c.justStripped = true
			c.stats.StrippedBlocks++
		} else {
			c.emitLiteral(&out, string(c.buf))
			c.buf = nil
		}
	}

	// Preserve pending newlines unless the turn ended right after a stripped Quick artifact block.
	if c.pendingNL != "" {
		if !c.justStripped {
			out.WriteString(c.pendingNL)
		}
		c.pendingNL = ""
	}
	return out.String()
}

// FlushSegment emits any finalized prose buffered before an inline tool call without
// applying EOF-only prefix suppression or discarding trailing newlines.
func (c *Cleaner) FlushSegment() string {
	var out strings.Builder
	c.process(&out, false)
	if c.inArtifactTag && c.activeOpenIsGeneric && !c.artifactOverflowed {
		c.emitLiteral(&out, c.activeOpenHeaderRaw+string(c.artifactBodyBuf)+string(c.buf))
		c.buf = nil
		c.inArtifactTag = false
		c.activeOpenHeaderRaw = ""
		c.activeOpenIsGeneric = false
		c.artifactBodyBuf = nil
		c.artifactOverflowed = false
	}
	if !c.inArtifactTag && !c.inInlineCode && len(c.buf) > 0 && !c.shouldHoldIncompleteInFlushSegment() {
		if (!c.inFence && containsAnyBareQuickScheme(c.buf)) || c.buf[len(c.buf)-1] == '\r' {
			c.process(&out, true)
		}
		if len(c.buf) > 0 && !c.inArtifactTag && !c.inInlineCode && !c.inFence && !c.shouldHoldIncompleteInFlushSegment() {
			emitLen := len(c.buf) - trailingIncompleteUTF8(c.buf)
			if emitLen > 0 {
				c.emitLiteral(&out, string(c.buf[:emitLen]))
				c.buf = c.buf[emitLen:]
			}
		}
	}
	if c.pendingNL != "" && !c.justStripped {
		out.WriteString(c.pendingNL)
		c.pendingNL = ""
	}
	return out.String()
}

func (c *Cleaner) process(out *strings.Builder, eof bool) {
	for len(c.buf) > 0 {
		if c.inArtifactTag {
			tag := quickArtifactTags[c.activeTagIdx]
			afterClose, found := findNestedCloseTagEnd(c.buf, tag.openPrefix, tag.closeTag)
			if found {
				c.buf = c.buf[afterClose:]
				c.inArtifactTag = false
				c.activeOpenHeaderRaw = ""
				c.activeOpenIsGeneric = false
				c.artifactBodyBuf = nil
				c.artifactOverflowed = false
				c.justStripped = true
				c.stats.StrippedBlocks++
				c.absorbPostStripWhitespace()
				continue
			}
			if len(c.buf) > maxArtifactBlockBytes {
				if c.activeOpenIsGeneric {
					// Generic unclosed tag exceeded buffer cap: degrade to literal prose instead
					// of dropping the rest of a long legitimate response.
					c.emitLiteral(out, c.activeOpenHeaderRaw+string(c.artifactBodyBuf)+string(c.buf))
					c.buf = nil
					c.inArtifactTag = false
					c.activeOpenHeaderRaw = ""
					c.activeOpenIsGeneric = false
					c.artifactBodyBuf = nil
					c.artifactOverflowed = false
					continue
				}
				// Prevent unbounded memory growth on oversized Quick artifact blocks while STAYING in
				// inArtifactTag mode (retaining a small tail to match the eventual closing tag).
				keepTail := len(tag.closeTag) + 16
				if keepTail < len(c.buf) {
					c.buf = append([]byte(nil), c.buf[len(c.buf)-keepTail:]...)
				}
				c.artifactOverflowed = true
				return
			}
			return
		}

		if c.inFence {
			if c.lastWasCR && c.buf[0] == '\n' {
				c.emitLiteral(out, "\n")
				c.buf = c.buf[1:]
				c.atLineStart = true
				continue
			}
			if c.buf[0] != '\r' && c.buf[0] != '\n' {
				c.lastWasCR = false
			}
			if !c.consumeFenceBody(out, eof) {
				return
			}
			continue
		}

		if c.indentedCodeLine {
			if c.lastWasCR && c.buf[0] == '\n' {
				c.emitLiteral(out, "\n")
				c.buf = c.buf[1:]
				c.indentedCodeLine = false
				c.atLineStart = true
				continue
			}
			if c.buf[0] != '\r' && c.buf[0] != '\n' {
				c.lastWasCR = false
			}
			lineEnd, afterBreak, needMoreCR := indexPhysicalLineBreak(c.buf, eof)
			if needMoreCR {
				if len(c.buf) > 1 {
					c.emitLiteral(out, string(c.buf[:len(c.buf)-1]))
					c.buf = c.buf[len(c.buf)-1:]
					c.atLineStart = false
				}
				return
			}
			if lineEnd < 0 {
				emitLen := len(c.buf)
				if !eof {
					emitLen -= trailingIncompleteUTF8(c.buf)
				}
				if emitLen > 0 {
					c.emitLiteral(out, string(c.buf[:emitLen]))
					c.buf = c.buf[emitLen:]
					c.atLineStart = false
				}
				return
			}
			c.emitLiteral(out, string(c.buf[:afterBreak]))
			c.buf = c.buf[afterBreak:]
			c.indentedCodeLine = false
			c.atLineStart = true
			continue
		}

		if c.inInlineCode {
			if c.buf[0] != '\r' && c.buf[0] != '\n' {
				c.lastWasCR = false
			}
			if !c.consumeInlineCode(out, eof) {
				return
			}
			continue
		}

		// Outside fenced code, inline code, and artifact blocks.
		// 1. Check for Markdown fence start at beginning of line.
		if c.atLineStart {
			if c.buf[0] != '\r' && c.buf[0] != '\n' {
				c.lastWasCR = false
			}
			action := c.tryConsumeFenceStart(out, eof)
			if action == fenceNeedMore {
				return
			}
			if action == fenceEntered {
				continue
			}
		}

		// 2. Scan forward until the earliest interesting trigger byte: '<', '`', '[', '\n', or Quick bare URI start.
		nextIdx := c.findNextTrigger(c.buf)
		if nextIdx > 0 {
			c.lastWasCR = false
			emitLen := nextIdx
			if !eof {
				emitLen -= trailingIncompleteUTF8(c.buf[:emitLen])
			}
			if emitLen > 0 {
				c.emitProse(out, string(c.buf[:emitLen]))
				c.buf = c.buf[emitLen:]
				continue
			}
			return
		}

		if nextIdx < 0 {
			hold := 0
			if !eof {
				hold = c.safeProseHoldLen()
			}
			emitLen := len(c.buf) - hold
			if emitLen > 0 {
				if !eof {
					emitLen -= trailingIncompleteUTF8(c.buf[:emitLen])
				}
				if emitLen > 0 {
					c.emitProse(out, string(c.buf[:emitLen]))
					c.buf = c.buf[emitLen:]
					continue
				}
			}
			return
		}

		// nextIdx == 0: handle trigger at c.buf[0].
		b0 := c.buf[0]
		switch {
		case b0 == '\r' || b0 == '\n':
			c.consumeNewlines(out)
			continue

		case b0 == '`':
			if !c.tryEnterInlineCode(out, eof) {
				return
			}
			continue

		case b0 == '<':
			res := c.tryHandleAngleBracket(out, eof)
			if res == stepNeedMore {
				return
			}
			continue

		case b0 == '[':
			res := c.tryHandleMarkdownLink(out, eof)
			if res == stepNeedMore {
				return
			}
			continue

		default:
			res := c.tryHandleBareURI(out, eof)
			if res == stepNeedMore {
				return
			}
			continue
		}
	}
}

type fenceStartAction int

const (
	fenceNone fenceStartAction = iota
	fenceNeedMore
	fenceEntered
)

type stepAction int

const (
	stepConsumed stepAction = iota
	stepNeedMore
)

// indexPhysicalLineBreak finds the earliest physical line ending ('\n', '\r\n', or lone '\r').
// When a trailing '\r' sits at the end of b with !eof, needMoreCR is true so split "\r"+"\n"
// chunks are never prematurely treated as a lone CR break.
func indexPhysicalLineBreak(b []byte, eof bool) (lineEnd int, afterBreak int, needMoreCR bool) {
	for i := 0; i < len(b); i++ {
		switch b[i] {
		case '\n':
			return i, i + 1, false
		case '\r':
			if i+1 < len(b) {
				if b[i+1] == '\n' {
					return i, i + 2, false
				}
				return i, i + 1, false
			}
			if !eof {
				return -1, -1, true
			}
			return i, i + 1, false
		}
	}
	return -1, -1, false
}

func (c *Cleaner) tryConsumeFenceStart(out *strings.Builder, eof bool) fenceStartAction {
	nl, afterBreak, needMoreCR := indexPhysicalLineBreak(c.buf, eof)
	if needMoreCR {
		lineNoCR := c.buf[:len(c.buf)-1]
		if !mdscan.IsIndentedCodeInContext(lineNoCR, c.containerCtx) &&
			!mdscan.IsPartialContainerOrFencePrefix(lineNoCR) {
			rest, _, _, _ := mdscan.SkipContainerPrefixesWithListIndent(lineNoCR, c.activeListIndentCols)
			if len(rest) == 0 || (rest[0] != '`' && rest[0] != '~') {
				return fenceNone
			}
			ch := rest[0]
			run := 0
			for run < len(rest) && rest[run] == ch {
				run++
			}
			if run < 3 || (ch == '`' && bytes.IndexByte(rest[run:], '`') >= 0) {
				return fenceNone
			}
		}
		return fenceNeedMore
	}
	if nl < 0 {
		if mdscan.IsIndentedCodeInContext(c.buf, c.containerCtx) {
			c.indentedCodeLine = true
			return fenceEntered
		}
		if mdscan.IsPartialContainerOrFencePrefix(c.buf) {
			if !eof && len(c.buf) < 4096 {
				return fenceNeedMore
			}
			if eof {
				return fenceNone
			}
		}
		rest, pfxLen, _, indentCols := mdscan.SkipContainerPrefixesWithListIndent(c.buf, c.activeListIndentCols)
		if len(rest) == 0 {
			if eof {
				return fenceNone
			}
			return fenceNeedMore
		}
		ch := rest[0]
		if ch != '`' && ch != '~' {
			return fenceNone
		}
		run := 0
		for run < len(rest) && rest[run] == ch {
			run++
		}
		if run < 3 {
			return fenceNone
		}
		if ch == '`' && bytes.IndexByte(rest[run:], '`') >= 0 {
			return fenceNone
		}
		if !eof && len(c.buf) < 4096 {
			return fenceNeedMore
		}
		emitLen := len(c.buf)
		if !eof {
			emitLen -= trailingIncompleteUTF8(c.buf)
		}
		if emitLen <= 0 {
			return fenceNeedMore
		}
		if !eof && ch == '`' {
			for emitLen > pfxLen+run && c.buf[emitLen-1] == '`' {
				emitLen--
			}
			if emitLen <= 0 {
				return fenceNeedMore
			}
		}
		oc, ol, _, openCtx, openIndentCols, okOpen := mdscan.ParseFenceOpenInContext(c.buf[:emitLen], c.containerCtx)
		if !okOpen {
			oc = ch
			ol = run
			openCtx = c.containerCtx
			openIndentCols = indentCols
		}
		openLine := string(c.buf[:emitLen])
		c.buf = c.buf[emitLen:]
		c.inFence = true
		c.fenceChar = oc
		c.fenceLen = ol
		c.fenceIndentCols = openIndentCols
		c.fenceCtx = openCtx
		c.fenceBlankCtx = mdscan.ContainerContext{}
		c.fenceSawBlank = false
		c.fenceSkipCloseUntilNL = !eof
		c.containerCtx = openCtx
		c.activeListIndentCols = openCtx.ListIndentCols
		c.emitLiteral(out, openLine)
		c.atLineStart = false
		_ = pfxLen
		return fenceEntered
	}
	line := c.buf[:nl]
	priorCtx := c.containerCtx
	if mdscan.IsIndentedCodeInContext(line, priorCtx) {
		// Standalone CommonMark 4-space indented code line: emit verbatim without latching inFence.
		c.emitLiteral(out, string(c.buf[:afterBreak]))
		c.buf = c.buf[afterBreak:]
		c.atLineStart = true
		return fenceEntered
	}
	ch, runLen, _, openCtx, indentCols, ok := mdscan.ParseFenceOpenInContext(line, priorCtx)
	if !ok {
		return fenceNone
	}
	openLine := string(c.buf[:afterBreak])
	c.buf = c.buf[afterBreak:]
	c.inFence = true
	c.fenceChar = ch
	c.fenceLen = runLen
	c.fenceIndentCols = indentCols
	c.fenceCtx = openCtx
	c.fenceBlankCtx = mdscan.ContainerContext{}
	c.fenceSawBlank = false
	c.containerCtx = openCtx
	c.activeListIndentCols = openCtx.ListIndentCols
	c.emitLiteral(out, openLine)
	c.atLineStart = true
	return fenceEntered
}

func (c *Cleaner) consumeFenceBody(out *strings.Builder, eof bool) bool {
	if c.fenceSkipCloseUntilNL {
		nl, afterBreak, needMoreCR := indexPhysicalLineBreak(c.buf, eof)
		scanSlice := c.buf
		if nl >= 0 {
			scanSlice = c.buf[:afterBreak]
		} else if needMoreCR {
			if len(c.buf) <= 1 {
				return false
			}
			scanSlice = c.buf[:len(c.buf)-1]
		} else if !eof {
			emitLen := len(c.buf) - trailingIncompleteUTF8(c.buf)
			if emitLen <= 0 {
				return false
			}
			scanSlice = c.buf[:emitLen]
		}
		if c.fenceChar == '`' {
			if bt := bytes.IndexByte(scanSlice, '`'); bt >= 0 {
				if bt > 0 {
					c.emitLiteral(out, string(scanSlice[:bt]))
				}
				tickLen := c.fenceLen
				c.buf = c.buf[bt:]
				c.inFence = false
				c.fenceSkipCloseUntilNL = false
				c.fenceChar = 0
				c.fenceLen = 0
				c.fenceIndentCols = 0
				c.fenceCtx = mdscan.ContainerContext{}
				c.fenceBlankCtx = mdscan.ContainerContext{}
				c.fenceSawBlank = false
				c.inInlineCode = true
				c.inlineTickLen = tickLen
				c.atLineStart = false
				return true
			}
		}
		c.emitLiteral(out, string(scanSlice))
		c.buf = c.buf[len(scanSlice):]
		if nl >= 0 {
			c.fenceSkipCloseUntilNL = false
			c.atLineStart = true
			return true
		}
		c.atLineStart = false
		return false
	}
	if c.atLineStart {
		nl, afterBreak, needMoreCR := indexPhysicalLineBreak(c.buf, eof)
		if needMoreCR {
			return false
		}
		if nl < 0 {
			if !eof {
				if mdscan.CheckPartialOpenFenceLineAfterBlank(c.buf, c.fenceCtx, c.fenceSawBlank) {
					nextCtx := c.fenceBlankCtx
					c.inFence = false
					c.fenceChar = 0
					c.fenceLen = 0
					c.fenceIndentCols = 0
					c.fenceCtx = mdscan.ContainerContext{}
					c.fenceBlankCtx = mdscan.ContainerContext{}
					c.fenceSawBlank = false
					c.containerCtx = nextCtx
					c.activeListIndentCols = c.containerCtx.ListIndentCols
					c.atLineStart = true
					return true
				}
				if mdscan.IsPartialContainerOrFencePrefix(c.buf) {
					return false
				}
				rest, _, _, _ := mdscan.SkipContainerPrefixesWithListIndent(c.buf, c.activeListIndentCols)
				if len(rest) > 0 && rest[0] == c.fenceChar {
					return false
				}
			}
		} else {
			line := c.buf[:nl]
			closed, exited, nextBlank, nextBlankCtx := mdscan.CheckOpenFenceLineWithBlankCtx(line, c.fenceChar, c.fenceLen, c.fenceCtx, c.fenceIndentCols, c.fenceSawBlank, c.fenceBlankCtx)
			c.fenceSawBlank = nextBlank
			c.fenceBlankCtx = nextBlankCtx
			if exited {
				c.inFence = false
				c.fenceChar = 0
				c.fenceLen = 0
				c.fenceIndentCols = 0
				c.fenceCtx = mdscan.ContainerContext{}
				c.fenceBlankCtx = mdscan.ContainerContext{}
				c.fenceSawBlank = false
				c.containerCtx = nextBlankCtx
				c.activeListIndentCols = c.containerCtx.ListIndentCols
				c.atLineStart = true
				return true
			}
			if closed {
				c.emitLiteral(out, string(c.buf[:afterBreak]))
				c.buf = c.buf[afterBreak:]
				c.inFence = false
				c.fenceChar = 0
				c.fenceLen = 0
				c.fenceIndentCols = 0
				c.fenceCtx = mdscan.ContainerContext{}
				c.fenceBlankCtx = mdscan.ContainerContext{}
				c.fenceSawBlank = false
				c.atLineStart = true
				return true
			}
		}
		if nl < 0 && eof {
			closed, exited, nextBlank, nextBlankCtx := mdscan.CheckOpenFenceLineWithBlankCtx(c.buf, c.fenceChar, c.fenceLen, c.fenceCtx, c.fenceIndentCols, c.fenceSawBlank, c.fenceBlankCtx)
			c.fenceSawBlank = nextBlank
			pBlank := nextBlankCtx
			c.fenceBlankCtx = nextBlankCtx
			if exited {
				c.inFence = false
				c.fenceChar = 0
				c.fenceLen = 0
				c.fenceIndentCols = 0
				c.fenceCtx = mdscan.ContainerContext{}
				c.fenceBlankCtx = mdscan.ContainerContext{}
				c.fenceSawBlank = false
				c.containerCtx = pBlank
				c.activeListIndentCols = c.containerCtx.ListIndentCols
				c.atLineStart = true
				return true
			}
			c.emitLiteral(out, string(c.buf))
			c.buf = nil
			if closed {
				c.inFence = false
				c.fenceChar = 0
				c.fenceLen = 0
				c.fenceIndentCols = 0
				c.fenceCtx = mdscan.ContainerContext{}
				c.fenceBlankCtx = mdscan.ContainerContext{}
				c.fenceSawBlank = false
			}
			c.atLineStart = false
			return true
		}
	}

	// Emit up through next physical line break (or all UTF-8 safe bytes if none).
	if nl, afterBreak, needMoreCR := indexPhysicalLineBreak(c.buf, eof); nl >= 0 {
		c.emitLiteral(out, string(c.buf[:afterBreak]))
		c.buf = c.buf[afterBreak:]
		c.atLineStart = true
		return true
	} else if needMoreCR {
		if len(c.buf) > 1 {
			c.emitLiteral(out, string(c.buf[:len(c.buf)-1]))
			c.buf = c.buf[len(c.buf)-1:]
			c.atLineStart = false
		}
		return false
	}
	emitLen := len(c.buf)
	if !eof {
		emitLen -= trailingIncompleteUTF8(c.buf)
	}
	if emitLen <= 0 {
		return false
	}
	c.emitLiteral(out, string(c.buf[:emitLen]))
	c.buf = c.buf[emitLen:]
	c.atLineStart = false
	return true
}

func (c *Cleaner) tryEnterInlineCode(out *strings.Builder, eof bool) bool {
	j := 0
	for j < len(c.buf) && c.buf[j] == '`' {
		j++
	}
	if j == len(c.buf) && !eof {
		return false
	}
	c.emitLiteral(out, string(c.buf[:j]))
	c.buf = c.buf[j:]
	c.inInlineCode = true
	c.inlineTickLen = j
	c.atLineStart = false
	return true
}

func (c *Cleaner) consumeInlineCode(out *strings.Builder, eof bool) bool {
	for i := 0; i < len(c.buf); i++ {
		if c.buf[i] == '\r' || c.buf[i] == '\n' {
			breakEnd := i + 1
			if c.buf[i] == '\r' {
				if i+1 < len(c.buf) {
					if c.buf[i+1] == '\n' {
						breakEnd = i + 2
					}
				} else if !eof {
					if i > 0 {
						c.emitLiteral(out, string(c.buf[:i]))
						c.buf = c.buf[i:]
						c.atLineStart = false
					}
					return false
				}
			}
			afterNL := c.buf[breakEnd:]
			lineAfterNL := afterNL
			hasLineEnd := false
			if nextNL, _, nextNeedMoreCR := indexPhysicalLineBreak(afterNL, eof); nextNL >= 0 {
				lineAfterNL = afterNL[:nextNL]
				hasLineEnd = true
			} else if nextNeedMoreCR {
				if i > 0 {
					c.emitLiteral(out, string(c.buf[:i]))
					c.buf = c.buf[i:]
					c.atLineStart = false
				}
				return false
			}
			// Safety reset on blank line (including whitespace-only or blockquote-only blank lines like "> ")
			// so an unclosed single backtick cannot disable cleaning forever.
			isBlankAfterNL := len(bytes.Trim(lineAfterNL, " \t\r>")) == 0 && (hasLineEnd || eof)
			if isBlankAfterNL {
				c.emitLiteral(out, string(c.buf[:breakEnd]))
				c.buf = c.buf[breakEnd:]
				c.inInlineCode = false
				c.inlineTickLen = 0
				c.atLineStart = true
				return true
			}
			// Safety reset before a fenced code block opening line (top-level or container-prefixed
			// `> ```go` / `- ```xml`) so an unclosed inline backtick never swallows the fence opener
			// and inverts c.inFence polarity at the closing fence.
			if !hasLineEnd && !eof && len(lineAfterNL) <= 256 && (mdscan.IsPartialContainerOrFencePrefix(lineAfterNL) || len(bytes.Trim(lineAfterNL, " \t\r>")) == 0) {
				if i > 0 {
					c.emitLiteral(out, string(c.buf[:i]))
					c.buf = c.buf[i:]
					c.atLineStart = false
				}
				return false
			}
			if _, _, _, _, _, okOpen := mdscan.ParseFenceOpenInContext(lineAfterNL, c.containerCtx); okOpen {
				c.emitLiteral(out, string(c.buf[:breakEnd]))
				c.buf = c.buf[breakEnd:]
				c.inInlineCode = false
				c.inlineTickLen = 0
				c.atLineStart = true
				return true
			}
			p := breakEnd
			for p < len(c.buf) && (c.buf[p] == ' ' || c.buf[p] == '\t') {
				p++
			}
			if p < len(c.buf) && (c.buf[p] == '`' || c.buf[p] == '~') {
				ch := c.buf[p]
				run := 0
				for p+run < len(c.buf) && c.buf[p+run] == ch {
					run++
				}
				if p+run == len(c.buf) && !eof {
					if i > 0 {
						c.emitLiteral(out, string(c.buf[:i]))
						c.buf = c.buf[i:]
						c.atLineStart = false
					}
					return false
				}
			}
			i = breakEnd - 1
			continue
		}
		if c.buf[i] == '`' {
			if i > 0 {
				c.emitLiteral(out, string(c.buf[:i]))
				c.buf = c.buf[i:]
			}
			j := 0
			for j < len(c.buf) && c.buf[j] == '`' {
				j++
			}
			if j == len(c.buf) && !eof {
				return false
			}
			c.emitLiteral(out, string(c.buf[:j]))
			c.buf = c.buf[j:]
			if j == c.inlineTickLen {
				c.inInlineCode = false
				c.inlineTickLen = 0
			}
			c.atLineStart = false
			return true
		}
	}
	// Hold trailing '\n', '\r', or "\n\r" in case next chunk completes a blank-line reset ("\n\n" or "\n\r\n").
	emitLen := len(c.buf)
	if !eof {
		if emitLen >= 2 && c.buf[emitLen-2] == '\n' && c.buf[emitLen-1] == '\r' {
			emitLen -= 2
		} else if emitLen > 0 && (c.buf[emitLen-1] == '\n' || c.buf[emitLen-1] == '\r') {
			emitLen--
		}
		emitLen -= trailingIncompleteUTF8(c.buf[:emitLen])
	}
	if emitLen <= 0 {
		return false
	}
	seg := c.buf[:emitLen]
	c.emitLiteral(out, string(seg))
	c.buf = c.buf[emitLen:]
	c.atLineStart = seg[len(seg)-1] == '\n' || seg[len(seg)-1] == '\r'
	return true
}

func (c *Cleaner) findNextTrigger(b []byte) int {
	for i := 0; i < len(b); i++ {
		switch b[i] {
		case '\r', '\n', '`', '<', '[':
			return i
		case 'q', 'Q':
			if matchesOrPrefixesBareQuickScheme(b[i:]) {
				return i
			}
		}
	}
	return -1
}

func (c *Cleaner) safeProseHoldLen() int {
	// Never need to hold here beyond incomplete UTF-8 because findNextTrigger stops at
	// '<', '[', '`', '\r', '\n', and Quick URI scheme prefixes.
	return trailingIncompleteUTF8(c.buf)
}

func (c *Cleaner) finalizePhysicalLine() {
	line := bytes.TrimRight(c.linePrefix.PrefixBytes(), "\r")
	if !c.inFence {
		c.containerCtx = mdscan.UpdateContainerContext(c.containerCtx, line)
		c.activeListIndentCols = c.containerCtx.ListIndentCols
	}
	c.linePrefix.Reset()
}

func (c *Cleaner) recordEmittedLineBytes(s string) {
	for i := 0; i < len(s); {
		ch := s[i]
		if ch == '\r' {
			c.finalizePhysicalLine()
			c.lastWasCR = true
			if i+1 < len(s) && s[i+1] == '\n' {
				c.lastWasCR = false
				i += 2
			} else {
				i++
			}
			continue
		}
		if ch == '\n' {
			if c.lastWasCR {
				c.lastWasCR = false
			} else {
				c.finalizePhysicalLine()
			}
			i++
			continue
		}
		c.lastWasCR = false
		j := i + 1
		for j < len(s) && s[j] != '\r' && s[j] != '\n' {
			j++
		}
		c.linePrefix.FeedBytes([]byte(s[i:j]))
		i = j
	}
}

func (c *Cleaner) consumeNewlines(out *strings.Builder) {
	i := 0
	for i < len(c.buf) && (c.buf[i] == '\r' || c.buf[i] == '\n') {
		i++
	}
	nl := string(c.buf[:i])
	c.buf = c.buf[i:]
	c.pendingNL += nl
	// Normalize excessive blank lines created around stripped blocks.
	if c.justStripped {
		c.pendingNL = collapseToMaxTwoNewlines(c.pendingNL)
	}
	for j := 0; j < len(nl); j++ {
		switch nl[j] {
		case '\r':
			c.finalizePhysicalLine()
			c.atLineStart = true
			c.lastWasCR = true
		case '\n':
			if c.lastWasCR {
				c.lastWasCR = false
			} else {
				c.finalizePhysicalLine()
			}
			c.atLineStart = true
		}
	}
}

func (c *Cleaner) absorbPostStripWhitespace() {
	// Trim horizontal spaces/tabs immediately before a line break left behind by a stripped block.
	i := 0
	for i < len(c.buf) && (c.buf[i] == ' ' || c.buf[i] == '\t') {
		i++
	}
	if i < len(c.buf) && (c.buf[i] == '\r' || c.buf[i] == '\n') {
		c.buf = c.buf[i:]
	}
}

func (c *Cleaner) emitProse(out *strings.Builder, s string) {
	if s == "" {
		return
	}
	c.flushPendingNL(out)
	out.WriteString(s)
	c.recordEmittedLineBytes(s)
	c.justStripped = false
	c.atLineStart = s[len(s)-1] == '\n' || s[len(s)-1] == '\r'
}

func (c *Cleaner) emitLiteral(out *strings.Builder, s string) {
	if s == "" {
		return
	}
	c.flushPendingNL(out)
	out.WriteString(s)
	c.recordEmittedLineBytes(s)
	c.justStripped = false
	c.atLineStart = s[len(s)-1] == '\n' || s[len(s)-1] == '\r'
}

func (c *Cleaner) flushPendingNL(out *strings.Builder) {
	if c.pendingNL == "" {
		return
	}
	if c.justStripped {
		c.pendingNL = collapseToMaxTwoNewlines(c.pendingNL)
	}
	out.WriteString(c.pendingNL)
	c.pendingNL = ""
}

func isGenericQuickWordTag(name string) bool {
	switch name {
	case "artifact", "sources", "decision", "decisions":
		return true
	default:
		return false
	}
}

func hasQuickArtifactAttrs(hdrLower string) bool {
	return strings.Contains(hdrLower, "identifier=") ||
		strings.Contains(hdrLower, "artifact_id=") ||
		strings.Contains(hdrLower, " id=") ||
		strings.Contains(hdrLower, "\tid=") ||
		strings.Contains(hdrLower, "application/vnd.") ||
		strings.Contains(hdrLower, "quick-work") ||
		strings.Contains(hdrLower, "data-quick")
}

func (c *Cleaner) tryHandleAngleBracket(out *strings.Builder, eof bool) stepAction {
	// Check if c.buf matches or is a strict prefix of any Quick artifact open tag.
	// Preserve PascalCase JSX/React components (e.g. `<Artifact title="x">...</Artifact>`,
	// `<Sources>`, `<Decision>`) without Quick-specific attributes; Quick's native platform
	// UI tags are lowercase.
	isPascalCase := len(c.buf) >= 2 && c.buf[1] >= 'A' && c.buf[1] <= 'Z'
	maybePrefix := false
	for idx, tag := range quickArtifactTags {
		pLen := len(tag.openPrefix)
		if len(c.buf) < pLen {
			if bytes.EqualFold(c.buf, tag.openPrefix[:len(c.buf)]) {
				maybePrefix = true
			}
			continue
		}
		if !bytes.EqualFold(c.buf[:pLen], tag.openPrefix) {
			continue
		}
		if len(c.buf) == pLen {
			if !eof {
				return stepNeedMore
			}
			c.emitProse(out, string(c.buf))
			c.buf = nil
			return stepConsumed
		}
		next := c.buf[pLen]
		if next == '>' {
			hdr := string(c.buf[:pLen+1])
			if isPascalCase {
				c.emitProse(out, hdr)
				c.buf = c.buf[pLen+1:]
				return stepConsumed
			}
			c.buf = c.buf[pLen+1:]
			c.inArtifactTag = true
			c.activeTagIdx = idx
			c.activeOpenHeaderRaw = hdr
			c.activeOpenIsGeneric = isGenericQuickWordTag(tag.name)
			c.artifactBodyBuf = nil
			c.artifactOverflowed = false
			return stepConsumed
		}
		if next == '/' && tag.selfClose {
			if len(c.buf) == pLen+1 {
				if !eof {
					return stepNeedMore
				}
				c.buf = nil
				c.justStripped = true
				c.stats.StrippedBlocks++
				return stepConsumed
			}
			if c.buf[pLen+1] == '>' {
				if isPascalCase {
					c.emitProse(out, string(c.buf[:pLen+2]))
					c.buf = c.buf[pLen+2:]
					return stepConsumed
				}
				c.buf = c.buf[pLen+2:]
				c.justStripped = true
				c.stats.StrippedBlocks++
				c.absorbPostStripWhitespace()
				return stepConsumed
			}
		}
		if isXMLSpace(next) {
			scanLim := len(c.buf)
			if scanLim > maxArtifactHeaderBytes {
				scanLim = maxArtifactHeaderBytes
			}
			if closePos := findUnquotedTagClose(c.buf, pLen, scanLim); closePos >= 0 {
				hdr := string(c.buf[:closePos+1])
				hdrLower := strings.ToLower(hdr)
				isQuickAttr := hasQuickArtifactAttrs(hdrLower)
				if isPascalCase && !isQuickAttr {
					c.emitProse(out, hdr)
					c.buf = c.buf[closePos+1:]
					return stepConsumed
				}
				isSelfClosed := tag.selfClose && closePos > pLen && c.buf[closePos-1] == '/'
				c.buf = c.buf[closePos+1:]
				if isSelfClosed {
					c.justStripped = true
					c.stats.StrippedBlocks++
					c.absorbPostStripWhitespace()
				} else {
					c.inArtifactTag = true
					c.activeTagIdx = idx
					c.activeOpenHeaderRaw = hdr
					c.activeOpenIsGeneric = isGenericQuickWordTag(tag.name) && !isQuickAttr
					c.artifactBodyBuf = nil
					c.artifactOverflowed = false
				}
				return stepConsumed
			}
			if !eof && len(c.buf) < maxArtifactHeaderBytes {
				return stepNeedMore
			}
			if eof {
				if isPascalCase || isGenericQuickWordTag(tag.name) {
					c.emitProse(out, string(c.buf))
					c.buf = nil
					return stepConsumed
				}
				c.buf = nil
				c.justStripped = true
				c.stats.StrippedBlocks++
				return stepConsumed
			}
		}
	}

	if maybePrefix && !eof {
		return stepNeedMore
	}
	if maybePrefix && eof && len(c.buf) >= 4 {
		c.buf = nil
		c.justStripped = true
		c.stats.StrippedBlocks++
		return stepConsumed
	}

	// Not a Quick artifact tag: emit '<' literally.
	c.emitProse(out, "<")
	c.buf = c.buf[1:]
	return stepConsumed
}

func (c *Cleaner) isAnyPartialArtifactOpenPrefix(b []byte) bool {
	if len(b) == 0 || b[0] != '<' {
		return false
	}
	if c.isPartialArtifactOpenPrefix(b) {
		return true
	}
	for _, tag := range quickArtifactTags {
		if len(b) < len(tag.openPrefix) && bytes.EqualFold(b, tag.openPrefix[:len(b)]) {
			return true
		}
		if len(b) >= len(tag.openPrefix) && bytes.EqualFold(b[:len(tag.openPrefix)], tag.openPrefix) {
			if len(b) == len(tag.openPrefix) {
				return true
			}
			next := b[len(tag.openPrefix)]
			if (isXMLSpace(next) || next == '/') && len(b) < maxArtifactHeaderBytes && findUnquotedTagClose(b, len(tag.openPrefix), len(b)) < 0 {
				return true
			}
		}
	}
	return false
}

func (c *Cleaner) shouldHoldIncompleteInFlushSegment() bool {
	if len(c.buf) == 0 {
		return false
	}
	if hold := trailingIncompleteUTF8(c.buf); hold > 0 && (len(c.buf) == hold || (!c.inFence && containsAnyBareQuickScheme(c.buf))) {
		return true
	}
	if c.isAnyPartialArtifactOpenPrefix(c.buf) {
		return true
	}
	if !c.inFence && isStrictPrefixOfBareQuickScheme(c.buf) {
		return true
	}
	if c.buf[0] == '[' && len(c.buf) < maxMarkdownLinkBytes && bytes.IndexAny(c.buf, "\r\n") < 0 {
		closeBracket := bytes.IndexByte(c.buf[1:], ']')
		if closeBracket < 0 {
			return true
		}
		cb := closeBracket + 1
		if cb+1 >= len(c.buf) {
			return true
		}
		if c.buf[cb+1] == '(' && bytes.IndexByte(c.buf[cb+2:], ')') < 0 {
			return true
		}
	}
	if c.buf[len(c.buf)-1] == '`' {
		return true
	}
	if c.atLineStart && bytes.IndexAny(c.buf, "\r\n") < 0 {
		if mdscan.IsPartialContainerOrFencePrefix(c.buf) {
			return true
		}
		if c.inFence {
			rest, _, _, _ := mdscan.SkipContainerPrefixesWithListIndent(c.buf, c.activeListIndentCols)
			if len(rest) > 0 && rest[0] == c.fenceChar {
				return true
			}
		}
	}
	return false
}

func (c *Cleaner) isPartialArtifactOpenPrefix(b []byte) bool {
	if len(b) < 4 || b[0] != '<' {
		return false
	}
	for _, tag := range quickArtifactTags {
		if len(b) <= len(tag.openPrefix) && bytes.EqualFold(b, tag.openPrefix[:len(b)]) {
			return true
		}
		if len(b) > len(tag.openPrefix) && bytes.EqualFold(b[:len(tag.openPrefix)], tag.openPrefix) {
			next := b[len(tag.openPrefix)]
			if (isXMLSpace(next) || next == '/') && len(b) < maxArtifactHeaderBytes && findUnquotedTagClose(b, len(tag.openPrefix), len(b)) < 0 {
				return true
			}
		}
	}
	return false
}

func (c *Cleaner) tryHandleMarkdownLink(out *strings.Builder, eof bool) stepAction {
	// Parse [label](url) on a single line.
	closeBracket := -1
	for i := 1; i < len(c.buf) && i < maxMarkdownLinkBytes; i++ {
		if c.buf[i] == '\n' || c.buf[i] == '\r' {
			// Multiline bracket expression is not a Quick inline link.
			c.emitProse(out, "[")
			c.buf = c.buf[1:]
			return stepConsumed
		}
		if c.buf[i] == ']' {
			closeBracket = i
			break
		}
		if c.buf[i] == '[' {
			// Nested '[': emit prefix up to nested '[' so inner link can still match.
			c.emitProse(out, string(c.buf[:i]))
			c.buf = c.buf[i:]
			return stepConsumed
		}
	}
	if closeBracket < 0 {
		if !eof && len(c.buf) < maxMarkdownLinkBytes {
			return stepNeedMore
		}
		c.emitProse(out, "[")
		c.buf = c.buf[1:]
		return stepConsumed
	}
	if closeBracket+1 >= len(c.buf) {
		if !eof {
			return stepNeedMore
		}
		c.emitProse(out, string(c.buf[:closeBracket+1]))
		c.buf = c.buf[closeBracket+1:]
		return stepConsumed
	}
	if c.buf[closeBracket+1] != '(' {
		// Regular bracketed text like [1] or [info]: emit through ']' immediately.
		c.emitProse(out, string(c.buf[:closeBracket+1]))
		c.buf = c.buf[closeBracket+1:]
		return stepConsumed
	}

	urlStart := closeBracket + 2
	if urlStart >= len(c.buf) {
		if !eof {
			return stepNeedMore
		}
		c.emitProse(out, string(c.buf[:urlStart]))
		c.buf = c.buf[urlStart:]
		return stepConsumed
	}

	// Fast-path: as soon as URL prefix clearly cannot match any Quick URI scheme, release verbatim.
	if !matchesOrPrefixesQuickScheme(c.buf[urlStart:]) {
		c.emitProse(out, string(c.buf[:urlStart]))
		c.buf = c.buf[urlStart:]
		return stepConsumed
	}

	closeParen := -1
	for i := urlStart; i < len(c.buf) && i < maxMarkdownLinkBytes; i++ {
		if c.buf[i] == '\n' || c.buf[i] == '\r' {
			c.emitProse(out, string(c.buf[:urlStart]))
			c.buf = c.buf[urlStart:]
			return stepConsumed
		}
		if c.buf[i] == ')' {
			closeParen = i
			break
		}
	}
	if closeParen < 0 {
		if !eof && len(c.buf) < maxMarkdownLinkBytes {
			return stepNeedMore
		}
		c.emitProse(out, string(c.buf[:urlStart]))
		c.buf = c.buf[urlStart:]
		return stepConsumed
	}

	label := string(c.buf[1:closeBracket])
	rawURL := strings.TrimSpace(string(c.buf[urlStart:closeParen]))
	if rewritten, changed := rewriteQuickMarkdownLink(label, rawURL); changed {
		c.emitProse(out, rewritten)
		c.stats.RewrittenLinks++
	} else {
		c.emitProse(out, string(c.buf[:closeParen+1]))
	}
	c.buf = c.buf[closeParen+1:]
	return stepConsumed
}

func (c *Cleaner) tryHandleBareURI(out *strings.Builder, eof bool) stepAction {
	matchedScheme := ""
	isPrefix := false
	for _, scheme := range bareQuickURISchemes {
		if len(c.buf) < len(scheme) {
			if strings.EqualFold(string(c.buf), scheme[:len(c.buf)]) {
				isPrefix = true
			}
			continue
		}
		if strings.EqualFold(string(c.buf[:len(scheme)]), scheme) {
			matchedScheme = scheme
			break
		}
	}
	if matchedScheme == "" {
		if isPrefix && !eof {
			return stepNeedMore
		}
		// Advance past one UTF-8 rune so we don't spin.
		_, sz := utf8.DecodeRune(c.buf)
		if sz <= 0 {
			sz = 1
		}
		c.emitProse(out, string(c.buf[:sz]))
		c.buf = c.buf[sz:]
		return stepConsumed
	}

	// Scan bare URI until delimiter or whitespace.
	end := len(matchedScheme)
	foundTerm := false
	for end < len(c.buf) && end < maxBareURIBytes {
		r, sz := utf8.DecodeRune(c.buf[end:])
		if r == utf8.RuneError && sz == 1 && !eof && len(c.buf)-end < 4 {
			return stepNeedMore
		}
		if isBareURITerminator(r) {
			foundTerm = true
			break
		}
		if end >= len(matchedScheme) && (r == 'q' || r == 'Q') && matchesOrPrefixesBareQuickScheme(c.buf[end:]) {
			fullNext := false
			for _, s := range bareQuickURISchemes {
				if len(c.buf[end:]) >= len(s) && strings.EqualFold(string(c.buf[end:end+len(s)]), s) {
					fullNext = true
					break
				}
			}
			if fullNext {
				foundTerm = true
				break
			}
			if !eof {
				return stepNeedMore
			}
		}
		end += sz
	}
	if !foundTerm && !eof && end < maxBareURIBytes {
		return stepNeedMore
	}

	rawURI := string(c.buf[:end])
	rewritten := rewriteBareQuickURI(rawURI)
	if rewritten != "" {
		c.emitProse(out, rewritten)
	}
	c.stats.RewrittenLinks++
	c.buf = c.buf[end:]
	return stepConsumed
}

func cleanNonLocalQWFileRest(raw string) string {
	if len(raw) < len("qw-file://") {
		return ""
	}
	rest := raw[len("qw-file://"):]
	if strings.EqualFold(rest, "workspace") {
		return ""
	}
	if len(rest) >= len("workspace/") && strings.EqualFold(rest[:len("workspace/")], "workspace/") {
		rest = rest[len("workspace/"):]
	}
	return strings.TrimLeft(rest, "/")
}

func rewriteQuickMarkdownLink(label, rawURL string) (string, bool) {
	lower := strings.ToLower(rawURL)
	matched := false
	for _, s := range quickURISchemes {
		if strings.HasPrefix(lower, s) {
			matched = true
			break
		}
	}
	if !matched {
		return "", false
	}

	if strings.HasPrefix(lower, "qw-file://") {
		if localPath, ok := extractLocalQWFilePath(rawURL); ok {
			return "`" + localPath + "`", true
		}
		if cleanLabel := strings.TrimSpace(label); cleanLabel != "" {
			return cleanLabel, true
		}
		return cleanNonLocalQWFileRest(rawURL), true
	}

	if cleanLabel := strings.TrimSpace(label); cleanLabel != "" {
		return cleanLabel, true
	}
	return stripURIScheme(rawURL), true
}

func rewriteBareQuickURI(rawURI string) string {
	lower := strings.ToLower(rawURI)
	if strings.HasPrefix(lower, "qw-file://") {
		if localPath, ok := extractLocalQWFilePath(rawURI); ok {
			return "`" + localPath + "`"
		}
		return cleanNonLocalQWFileRest(rawURI)
	}
	return stripURIScheme(rawURI)
}

func extractLocalQWFilePath(rawURI string) (string, bool) {
	if len(rawURI) < len("qw-file://") {
		return "", false
	}
	rest := rawURI[len("qw-file://"):]
	if unesc, err := url.PathUnescape(rest); err == nil && unesc != "" {
		rest = unesc
	}
	// Windows drive path: qw-file:///D:/Workspace/file.html -> D:/Workspace/file.html
	if len(rest) >= 4 && rest[0] == '/' && isASCIILetter(rest[1]) && rest[2] == ':' && (rest[3] == '/' || rest[3] == '\\') {
		return rest[1:], true
	}
	if len(rest) >= 3 && isASCIILetter(rest[0]) && rest[1] == ':' && (rest[2] == '/' || rest[2] == '\\') {
		return rest, true
	}
	// POSIX absolute host path (exclude cloud sandbox /data/s3files or workspace/).
	for _, pfx := range []string{"/Users/", "/home/", "/opt/", "/tmp/", "/var/", "/etc/", "/root/"} {
		if strings.HasPrefix(rest, pfx) {
			return rest, true
		}
	}
	return "", false
}

func stripURIScheme(rawURI string) string {
	if idx := strings.Index(rawURI, "://"); idx >= 0 {
		return rawURI[idx+3:]
	}
	return rawURI
}

func matchesOrPrefixesQuickScheme(b []byte) bool {
	return matchesOrPrefixesSchemeList(b, quickURISchemes)
}

func matchesOrPrefixesBareQuickScheme(b []byte) bool {
	return matchesOrPrefixesSchemeList(b, bareQuickURISchemes)
}

func isStrictPrefixOfBareQuickScheme(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, scheme := range bareQuickURISchemes {
		if len(b) < len(scheme) && strings.EqualFold(string(b), scheme[:len(b)]) {
			return true
		}
	}
	return false
}

func containsAnyBareQuickScheme(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	lb := bytes.ToLower(b)
	for _, scheme := range bareQuickURISchemes {
		if bytes.Contains(lb, []byte(scheme)) {
			return true
		}
	}
	return false
}

func matchesOrPrefixesSchemeList(b []byte, list []string) bool {
	if len(b) == 0 {
		return false
	}
	for _, scheme := range list {
		if len(b) < len(scheme) {
			if strings.EqualFold(string(b), scheme[:len(b)]) {
				return true
			}
		} else if strings.EqualFold(string(b[:len(scheme)]), scheme) {
			return true
		}
	}
	return false
}

func findNestedCloseTagEnd(b []byte, openPrefix []byte, closePrefix []byte) (int, bool) {
	depth := 1
	oLen := len(openPrefix)
	cLen := len(closePrefix)
	for i := 0; i < len(b); {
		if cLen > 0 && i+cLen <= len(b) && bytes.EqualFold(b[i:i+cLen], closePrefix) {
			j := i + cLen
			for j < len(b) && isXMLSpace(b[j]) {
				j++
			}
			if j < len(b) && b[j] == '>' {
				depth--
				if depth == 0 {
					return j + 1, true
				}
				i = j + 1
				continue
			}
		}
		if oLen > 0 && i+oLen < len(b) && bytes.EqualFold(b[i:i+oLen], openPrefix) {
			next := b[i+oLen]
			if next == '>' {
				depth++
				i += oLen + 1
				continue
			}
			if isXMLSpace(next) {
				if closePos := findUnquotedTagClose(b, i+oLen, len(b)); closePos >= 0 {
					if b[closePos-1] != '/' {
						depth++
					}
					i = closePos + 1
					continue
				}
			}
		}
		i++
	}
	return 0, false
}

func findCaseInsensitiveCloseTagEnd(b []byte, closePrefix []byte) (int, bool) {
	pLen := len(closePrefix)
	for i := 0; i+pLen <= len(b); i++ {
		if bytes.EqualFold(b[i:i+pLen], closePrefix) {
			j := i + pLen
			for j < len(b) && isXMLSpace(b[j]) {
				j++
			}
			if j < len(b) && b[j] == '>' {
				return j + 1, true
			}
		}
	}
	return 0, false
}

func collapseToMaxTwoNewlines(nl string) string {
	count := strings.Count(nl, "\n")
	if count == 0 {
		if strings.ContainsRune(nl, '\r') {
			return "\r"
		}
		return ""
	}
	if count == 1 {
		return "\n"
	}
	return "\n\n"
}

func isASCIILetter(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isBareURITerminator(r rune) bool {
	if unicode.IsSpace(r) {
		return true
	}
	switch r {
	case ')', '[', ']', '<', '>', '"', '\'', ',', ';', '`', '，', '。', '；', '、', '：', '（', '）', '【', '】', '《', '》', '「', '」', '『', '』', '“', '”', '‘', '’', '！', '？':
		return true
	default:
		return false
	}
}

// findUnquotedTagClose finds the index of '>' within b[start:limit] while ignoring '>'
// characters inside single- or double-quoted XML attribute values (e.g. <artifact title="a > b" />).
func findUnquotedTagClose(b []byte, start, limit int) int {
	if limit > len(b) {
		limit = len(b)
	}
	var quote byte
	for i := start; i < limit; i++ {
		ch := b[i]
		if quote != 0 {
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			continue
		}
		if ch == '>' {
			return i
		}
	}
	return -1
}

func isXMLSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
}

func trailingIncompleteUTF8(b []byte) int {
	n := len(b)
	if n == 0 {
		return 0
	}
	limit := 3
	if n < limit {
		limit = n
	}
	for back := 1; back <= limit; back++ {
		start := n - back
		if utf8.RuneStart(b[start]) {
			if utf8.FullRune(b[start:]) {
				return 0
			}
			return back
		}
	}
	return 0
}
