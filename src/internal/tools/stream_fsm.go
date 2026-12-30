package tools

import (
	"bytes"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/cpa-awsquick/cpa-awsquick/internal/mdscan"
)

type SegmentKind int

const (
	SegmentThinkingDelta SegmentKind = iota
	SegmentTextDelta
	SegmentToolCall
)

type StreamSegment struct {
	Kind SegmentKind
	Text string
	Call ParsedToolCall
}

type toolTagPair struct {
	openPrefix      []byte
	closePrefix     []byte
	keepWrapper     bool
	requireNameAttr bool
	proprietary     bool
}

var supportedToolTags = []toolTagPair{
	{openPrefix: []byte("<client_tool_call"), closePrefix: []byte("</client_tool_call"), proprietary: true},
	{openPrefix: []byte("<tool_call"), closePrefix: []byte("</tool_call")},
	{openPrefix: []byte("<antml:function_calls"), closePrefix: []byte("</antml:function_calls"), proprietary: true},
	{openPrefix: []byte("<function_calls"), closePrefix: []byte("</function_calls"), proprietary: true},
	{openPrefix: []byte("<function_call"), closePrefix: []byte("</function_call"), proprietary: true},
	{openPrefix: []byte("<antml:invoke"), closePrefix: []byte("</antml:invoke"), keepWrapper: true, requireNameAttr: true},
	{openPrefix: []byte("<invoke"), closePrefix: []byte("</invoke"), keepWrapper: true, requireNameAttr: true},
}

const (
	maxToolTagBufferBytes   = 1 << 20
	maxNonXMLCandidateBytes = 64 * 1024
	maxOpenTagHeaderBytes   = 2048
)

type streamCandidateKind int

const (
	candNone streamCandidateKind = iota
	candXMLTag
	candFence
	candBareJSON
	candInlineCode
)

type streamCandidate struct {
	kind   streamCandidateKind
	offset int // byte offset where prefix text ends and candidate starts (line start for fence/bare JSON, '<' for XML)
	pos    int // exact start of '<', '```', or '{'
	tagIdx int // for candXMLTag
}

// StreamParser is a zero-leak streaming state machine that parses <client_tool_call>,
// <tool_call>, and <function_call> XML tags, AND (when caller ToolDecls are supplied)
// live markdown fenced JSON blocks and line-start bare JSON tool objects without leaking
// tool tags across arbitrary chunk boundaries or splitting UTF-8 runes.
type StreamParser struct {
	buf                        []byte
	detectTools                bool
	decls                      []ToolDecl
	inToolTag                  bool
	activeTagIdx               int
	activeOpenTag              string
	justParsedTool             bool
	driftLineAfterNL           bool
	driftLineIndent            []byte
	driftPriorCtx              mdscan.ContainerContext
	physLinePriorCtx           mdscan.ContainerContext
	physLineRaw                []byte
	physLineHadProse           bool
	physLineTruncated          bool
	activeTagHadProse          bool
	activeTagLinePrefix        []byte
	activeTagLineTruncated     bool
	activeTagPriorCtx          mdscan.ContainerContext
	atLineStart                bool
	truncated                  bool
	inNonToolFence             bool
	nonToolFenceCh             byte
	nonToolFenceN              int
	nonToolFenceIndentCols     int
	nonToolAllowContainerClose bool
	nonToolFenceCtx            mdscan.ContainerContext
	nonToolBlankCtx            mdscan.ContainerContext
	nonToolSawBlank            bool
	nonToolSkipCloseUntilNL    bool
	activeListIndentCols       int
	containerCtx               mdscan.ContainerContext
	linePrefix                 mdscan.LinePrefixTracker
	inInlineCode               bool
	inlineTickLen              int
}

func NewStreamParser() *StreamParser {
	return NewStreamParserForRequest(true)
}

// NewStreamParserForRequest returns a parser that intercepts XML tool tags when hasTools
// is true, or passes text through untouched (UTF-8 aligned) when no caller tools exist.
func NewStreamParserForRequest(hasTools bool) *StreamParser {
	return &StreamParser{
		detectTools: hasTools,
		atLineStart: true,
	}
}

// NewStreamParserForTools returns a live stream parser that handles XML tool tags as well
// as markdown fenced JSON blocks and leading/line-start bare JSON calls matching decls.
func NewStreamParserForTools(decls []ToolDecl) *StreamParser {
	if len(decls) == 0 {
		return NewStreamParserForRequest(false)
	}
	return &StreamParser{
		detectTools: true,
		decls:       append([]ToolDecl(nil), decls...),
		atLineStart: true,
	}
}

func (p *StreamParser) Feed(chunk string) ([]StreamSegment, error) {
	if chunk == "" {
		return nil, nil
	}
	return p.FeedBytes([]byte(chunk))
}

func (p *StreamParser) FeedBytes(chunk []byte) ([]StreamSegment, error) {
	if len(chunk) == 0 {
		return nil, nil
	}
	p.buf = append(p.buf, chunk...)
	var out []StreamSegment

	if !p.detectTools {
		hold := trailingIncompleteUTF8(p.buf)
		emitLen := len(p.buf) - hold
		if emitLen > 0 {
			out = p.appendText(out, p.buf[:emitLen])
			p.buf = p.buf[emitLen:]
		}
		return out, nil
	}

	for len(p.buf) > 0 {
		if p.inNonToolFence {
			if !p.consumeNonToolFence(&out, false) {
				break
			}
			continue
		}
		if p.inInlineCode {
			if !p.consumeInlineCodeSpan(&out, false) {
				break
			}
			continue
		}

		if p.inToolTag {
			tag := supportedToolTags[p.activeTagIdx]
			innerEnd, afterClose, ok := findClosingToolTag(p.buf, tag.openPrefix, tag.closePrefix, p.decls)
			if ok {
				if p.activeTagHadProse {
					innerPreview := string(p.buf[:innerEnd])
					closePreview := string(p.buf[innerEnd:afterClose])
					if closingLineHasBacktick(p.activeTagLinePrefix, p.activeOpenTag, innerPreview, closePreview) &&
						bytes.IndexByte(p.buf[afterClose:], '\n') < 0 && len(p.buf) < 4096 {
						break
					}
					probePfx := effectivePhysLinePrefix(p.activeTagLinePrefix, p.activeTagPriorCtx, p.activeTagLineTruncated)
					maskedFence, maskedInline, inlineTail := inspectProseXMLClose(tag, probePfx, p.activeTagPriorCtx, p.activeOpenTag, innerPreview, closePreview, p.buf[afterClose:])
					if maskedFence || maskedInline {
						openRaw := p.activeOpenTag
						priorCtx := p.activeTagPriorCtx
						p.inToolTag = false
						p.activeOpenTag = ""
						p.clearActiveTagLineState()
						if maskedFence {
							p.buf = p.buf[afterClose:]
							out = p.emitSynchronizedProse(out, probePfx, priorCtx, []byte(openRaw+innerPreview+closePreview))
						} else if inlineTail > 0 && afterClose+inlineTail <= len(p.buf) {
							span := append([]byte(openRaw+innerPreview+closePreview), p.buf[afterClose:afterClose+inlineTail]...)
							p.buf = p.buf[afterClose+inlineTail:]
							out = p.emitSynchronizedProse(out, probePfx, priorCtx, span)
						} else {
							out = p.appendText(out, []byte(openRaw))
						}
						continue
					}
				} else {
					innerPreview := string(p.buf[:innerEnd])
					closePreview := string(p.buf[innerEnd:afterClose])
					if closingLineHasBacktick(p.activeTagLinePrefix, p.activeOpenTag, innerPreview, closePreview) &&
						bytes.IndexByte(p.buf[afterClose:], '\n') < 0 && len(p.buf) < 4096 {
						tryTarget := innerPreview
						if tag.keepWrapper {
							tryTarget = p.activeOpenTag + innerPreview + closePreview
						}
						parsedValid := false
						if callsTry, okTry := ParseClientToolCalls(tryTarget, "", p.decls); okTry {
							if _, okV := p.validateParsedXMLToolCalls(tag, callsTry); okV {
								parsedValid = true
							}
						}
						if !parsedValid {
							break
						}
					}
				}
				inner := string(p.buf[:innerEnd])
				closeRaw := string(p.buf[innerEnd:afterClose])
				openRaw := p.activeOpenTag
				wasHadProse := p.activeTagHadProse
				linePfx := effectivePhysLinePrefix(p.activeTagLinePrefix, p.activeTagPriorCtx, p.activeTagLineTruncated)
				priorCtx := p.activeTagPriorCtx
				p.buf = p.buf[afterClose:]
				p.inToolTag = false
				p.activeOpenTag = ""
				p.clearActiveTagLineState()
				parseTarget := inner
				if tag.keepWrapper {
					if closeRaw == "" {
						closeRaw = string(tag.closePrefix) + ">"
					}
					parseTarget = openRaw + inner + closeRaw
				}
				if calls, parsedOK := ParseClientToolCalls(parseTarget, "", p.decls); parsedOK {
					if validCalls, okValid := p.validateParsedXMLToolCalls(tag, calls); okValid {
						for _, call := range validCalls {
							out = append(out, StreamSegment{Kind: SegmentToolCall, Call: call})
						}
						p.justParsedTool = true
						p.clearDriftLineState()
						p.syncContainerOnToolTagLine()
						p.appendPhysLineBytes([]byte(openRaw))
						p.atLineStart = false
						p.linePrefix.FeedBytes([]byte{'<'})
					} else {
						out = p.handleUnparsedXMLToolTag(out, tag, wasHadProse, linePfx, priorCtx, openRaw, inner, closeRaw)
					}
				} else {
					out = p.handleUnparsedXMLToolTag(out, tag, wasHadProse, linePfx, priorCtx, openRaw, inner, closeRaw)
				}
				continue
			}
			if len(p.buf) > maxToolTagBufferBytes {
				p.inToolTag = false
				p.activeOpenTag = ""
				p.clearActiveTagLineState()
				p.buf = nil
				return out, errors.New("client_tool_call exceeded 1 MiB buffer without closing tag")
			}
			break
		}

		// After emitting a tool call, strip stray Claude XML drift closing tags
		// (e.g. `</parameter></invoke></function_calls>`) before the next sibling call or prose.
		if p.justParsedTool {
			trimmedRest, consumed, wsBeforeTag, needMore := stripStrayDriftClosingTagsWithWS(p.buf)
			if needMore {
				return out, nil
			}
			if consumed {
				if bytes.IndexByte(wsBeforeTag, '\n') >= 0 || (p.driftLineAfterNL && len(wsBeforeTag) == 0) {
					if _, fenceNeedMore := startsTightFenceOpener(trimmedRest); fenceNeedMore && len(p.buf) < 512 {
						return out, nil
					}
				}
				p.buf = p.applyStrayDriftCloseWS(wsBeforeTag, trimmedRest)
				continue
			}
			p.justParsedTool = false
			p.clearDriftLineState()
		}

		cand := findEarliestCandidate(p.buf, p.atLineStart, p.containerCtx, &p.linePrefix, len(p.decls) > 0)
		switch cand.kind {
		case candXMLTag:
			if cand.offset > 0 {
				out = p.appendText(out, p.buf[:cand.offset])
				p.buf = p.buf[cand.offset:]
			}
			if p.atLineStart && !p.linePrefix.SawNonWS() {
				p.activeListIndentCols = 0
				p.containerCtx = mdscan.ContainerContext{}
				p.resetPhysLine(mdscan.ContainerContext{})
			}
			rest := p.buf
			tagDef := supportedToolTags[cand.tagIdx]
			pLen := len(tagDef.openPrefix)
			if len(rest) == pLen {
				return out, nil
			}
			next := rest[pLen]
			if next == '>' {
				if tagDef.requireNameAttr {
					out = p.appendText(out, rest[:pLen+1])
					p.buf = rest[pLen+1:]
					continue
				}
				p.snapshotActiveTagLineState()
				p.activeOpenTag = string(rest[:pLen+1])
				p.buf = rest[pLen+1:]
				p.inToolTag = true
				p.activeTagIdx = cand.tagIdx
				continue
			}
			if next == '/' {
				if len(rest) == pLen+1 {
					return out, nil
				}
				if rest[pLen+1] == '>' {
					header := string(rest[:pLen+2])
					p.buf = rest[pLen+2:]
					if tagDef.requireNameAttr || !tagDef.proprietary {
						out = p.appendText(out, []byte(header))
					}
					continue
				}
			}
			if isXMLSpace(next) {
				afterHdr, selfClosed, st := scanToolOpenTagHeader(rest, tagDef)
				if st == 1 {
					return out, nil
				}
				if st == 0 {
					out = p.appendText(out, rest[:1])
					p.buf = rest[1:]
					continue
				}
				header := string(rest[:afterHdr])
				if selfClosed {
					p.buf = rest[afterHdr:]
					if tagDef.keepWrapper {
						if calls, parsedOK := ParseClientToolCalls(header, "", p.decls); parsedOK {
							if validCalls, okValid := p.validateParsedXMLToolCalls(tagDef, calls); okValid {
								for _, call := range validCalls {
									out = append(out, StreamSegment{Kind: SegmentToolCall, Call: call})
								}
								p.justParsedTool = true
								p.clearDriftLineState()
								p.syncContainerOnToolTagLine()
								p.appendPhysLineBytes([]byte(header))
								p.atLineStart = false
								p.linePrefix.FeedBytes([]byte{'<'})
							} else if !tagDef.proprietary {
								out = p.appendText(out, []byte(header))
							}
						} else if !tagDef.proprietary {
							out = p.appendText(out, []byte(header))
						}
					} else if !tagDef.proprietary {
						out = p.appendText(out, []byte(header))
					}
					continue
				}
				p.snapshotActiveTagLineState()
				p.activeOpenTag = header
				p.buf = rest[afterHdr:]
				p.inToolTag = true
				p.activeTagIdx = cand.tagIdx
				continue
			}
			out = p.appendText(out, rest[:pLen])
			p.buf = rest[pLen:]
			continue

		case candInlineCode:
			if cand.offset > 0 {
				out = p.appendText(out, p.buf[:cand.offset])
				p.buf = p.buf[cand.offset:]
			}
			// Enter persistent single-line inline-code state so arbitrarily long spans
			// (`...300B... <client_tool_call>...</client_tool_call>`) stay verbatim prose
			// across arbitrary chunk boundaries without executing example tool tags.
			tickEnd := 0
			for tickEnd < len(p.buf) && p.buf[tickEnd] == '`' {
				tickEnd++
			}
			if tickEnd == len(p.buf) {
				// Wait for the byte after the opening backtick run so we know the exact tickLen.
				return out, nil
			}
			out = p.appendText(out, p.buf[:tickEnd])
			p.buf = p.buf[tickEnd:]
			p.inInlineCode = true
			p.inlineTickLen = tickEnd
			continue
		case candFence:
			if cand.offset > 0 {
				out = p.appendText(out, p.buf[:cand.offset])
				shift := cand.pos - cand.offset
				p.buf = p.buf[cand.offset:]
				cand.pos = shift
				cand.offset = 0
			}
			done, needMore := p.consumeFenceCandidate(&out, cand.pos, false)
			if done {
				continue
			}
			if needMore {
				return out, nil
			}
			continue

		case candBareJSON:
			if cand.offset > 0 {
				out = p.appendText(out, p.buf[:cand.offset])
				shift := cand.pos - cand.offset
				p.buf = p.buf[cand.offset:]
				cand.pos = shift
				cand.offset = 0
			}
			done, needMore := p.consumeBareJSONCandidate(&out, cand.pos, false)
			if done {
				continue
			}
			if needMore {
				return out, nil
			}
			continue
		}

		hold := p.safeHoldLen()
		emitLen := len(p.buf) - hold
		if emitLen > 0 {
			incomplete := trailingIncompleteUTF8(p.buf[:emitLen])
			emitLen -= incomplete
			if emitLen > 0 {
				out = p.appendText(out, p.buf[:emitLen])
				p.buf = p.buf[emitLen:]
			}
		}
		break
	}

	return out, nil
}

// Flush drains any remaining held text or final complete fenced/bare JSON tool call at EOF.
func (p *StreamParser) Flush() (out []StreamSegment, truncatedTag bool) {
	if !p.detectTools {
		if len(p.buf) > 0 {
			out = p.appendText(out, p.buf)
			p.buf = nil
		}
		return out, false
	}

	if p.inNonToolFence {
		p.consumeNonToolFence(&out, true)
		if p.inNonToolFence && len(p.buf) > 0 {
			out = p.appendText(out, p.buf)
			p.buf = nil
		}
		p.inNonToolFence = false
		p.nonToolFenceIndentCols = 0
		p.nonToolAllowContainerClose = false
		p.nonToolFenceCtx = mdscan.ContainerContext{}
		p.nonToolBlankCtx = mdscan.ContainerContext{}
		p.nonToolSawBlank = false
		p.nonToolSkipCloseUntilNL = false
		if len(p.buf) == 0 {
			return out, false
		}
	}

	if p.inInlineCode {
		p.consumeInlineCodeSpan(&out, true)
		p.inInlineCode = false
		p.inlineTickLen = 0
	}

	if p.inToolTag {
		for len(p.buf) > 0 {
			tag := supportedToolTags[p.activeTagIdx]
			innerEnd, afterClose, ok := findClosingToolTag(p.buf, tag.openPrefix, tag.closePrefix, p.decls)
			if !ok {
				innerEnd, afterClose, ok = findClosingToolTagAtEOF(p.buf, p.activeOpenTag, tag, p.decls)
			}
			if !ok {
				break
			}
			inner := string(p.buf[:innerEnd])
			closeRaw := string(p.buf[innerEnd:afterClose])
			openRaw := p.activeOpenTag
			wasHadProse := p.activeTagHadProse
			linePfx := effectivePhysLinePrefix(p.activeTagLinePrefix, p.activeTagPriorCtx, p.activeTagLineTruncated)
			priorCtx := p.activeTagPriorCtx
			p.activeOpenTag = ""
			p.clearActiveTagLineState()
			if wasHadProse {
				maskedFence, maskedInline, inlineTail := inspectProseXMLClose(tag, linePfx, priorCtx, openRaw, inner, closeRaw, p.buf[afterClose:])
				if maskedFence || maskedInline {
					p.inToolTag = false
					if maskedFence {
						p.buf = p.buf[afterClose:]
						out = p.emitSynchronizedProse(out, linePfx, priorCtx, []byte(openRaw+inner+closeRaw))
					} else if inlineTail > 0 && afterClose+inlineTail <= len(p.buf) {
						span := append([]byte(openRaw+inner+closeRaw), p.buf[afterClose:afterClose+inlineTail]...)
						p.buf = p.buf[afterClose+inlineTail:]
						out = p.emitSynchronizedProse(out, linePfx, priorCtx, span)
					} else {
						out = p.appendText(out, []byte(openRaw))
					}
					break
				}
			}
			p.buf = p.buf[afterClose:]
			parseTarget := inner
			if tag.keepWrapper {
				parseTarget = openRaw + inner + closeRaw
			}
			if calls, parsedOK := ParseClientToolCalls(parseTarget, "", p.decls); parsedOK {
				if validCalls, okValid := p.validateParsedXMLToolCalls(tag, calls); okValid {
					for _, call := range validCalls {
						out = append(out, StreamSegment{Kind: SegmentToolCall, Call: call})
					}
					p.justParsedTool = true
					p.syncContainerOnToolTagLine()
					p.appendPhysLineBytes([]byte(openRaw))
					p.atLineStart = false
					p.linePrefix.FeedBytes([]byte{'<'})
				} else {
					out = p.handleUnparsedXMLToolTag(out, tag, wasHadProse, linePfx, priorCtx, openRaw, inner, closeRaw)
				}
			} else {
				out = p.handleUnparsedXMLToolTag(out, tag, wasHadProse, linePfx, priorCtx, openRaw, inner, closeRaw)
			}
			if p.justParsedTool {
				for {
					trimmedRest, consumed, wsBeforeTag, _ := stripStrayDriftClosingTagsWithWS(p.buf)
					if !consumed {
						break
					}
					p.buf = p.applyStrayDriftCloseWS(wsBeforeTag, trimmedRest)
				}
				p.justParsedTool = false
				p.clearDriftLineState()
			}
			// Fall back to the main candidate loop below so subsequent tags still respect
			// fenced code blocks and inline code spans (unified Flush/FeedBytes behavior).
			p.inToolTag = false
			break
		}
		if p.inToolTag {
			p.inToolTag = false
			p.activeOpenTag = ""
			p.buf = nil
			p.truncated = true
			return out, true
		}
	}
	if p.justParsedTool {
		for {
			trimmedRest, consumed, wsBeforeTag, _ := stripStrayDriftClosingTagsWithWS(p.buf)
			if !consumed {
				break
			}
			p.buf = p.applyStrayDriftCloseWS(wsBeforeTag, trimmedRest)
		}
		p.justParsedTool = false
		p.clearDriftLineState()
	}

	for len(p.buf) > 0 {
		if p.inNonToolFence {
			if !p.consumeNonToolFence(&out, true) {
				if len(p.buf) > 0 {
					out = p.appendText(out, p.buf)
					p.buf = nil
				}
				p.inNonToolFence = false
				p.nonToolFenceIndentCols = 0
				p.nonToolAllowContainerClose = false
				p.nonToolFenceCtx = mdscan.ContainerContext{}
				p.nonToolBlankCtx = mdscan.ContainerContext{}
				p.nonToolSawBlank = false
				p.nonToolSkipCloseUntilNL = false
				break
			}
			continue
		}
		if p.inInlineCode {
			p.consumeInlineCodeSpan(&out, true)
			p.inInlineCode = false
			p.inlineTickLen = 0
			continue
		}
		cand := findEarliestCandidate(p.buf, p.atLineStart, p.containerCtx, &p.linePrefix, len(p.decls) > 0)
		switch cand.kind {
		case candXMLTag:
			if cand.offset > 0 {
				out = p.appendText(out, p.buf[:cand.offset])
				p.buf = p.buf[cand.offset:]
			}
			if p.atLineStart && !p.linePrefix.SawNonWS() {
				p.activeListIndentCols = 0
				p.containerCtx = mdscan.ContainerContext{}
				p.resetPhysLine(mdscan.ContainerContext{})
			}
			tag := supportedToolTags[cand.tagIdx]
			pLen := len(tag.openPrefix)
			if len(p.buf) <= pLen {
				goto flushRemaining
			}
			var openHeader string
			var bodyStart int
			if p.buf[pLen] == '>' {
				if tag.requireNameAttr {
					out = p.appendText(out, p.buf[:pLen+1])
					p.buf = p.buf[pLen+1:]
					continue
				}
				openHeader = string(p.buf[:pLen+1])
				bodyStart = pLen + 1
			} else if p.buf[pLen] == '/' && len(p.buf) > pLen+1 && p.buf[pLen+1] == '>' {
				openHeader = string(p.buf[:pLen+2])
				p.buf = p.buf[pLen+2:]
				if tag.requireNameAttr || !tag.proprietary {
					out = p.appendText(out, []byte(openHeader))
				}
				continue
			} else if isXMLSpace(p.buf[pLen]) {
				afterHdr, selfClosed, st := scanToolOpenTagHeader(p.buf, tag)
				if st == 1 {
					goto flushRemaining
				}
				if st == 0 {
					out = p.appendText(out, p.buf[:1])
					p.buf = p.buf[1:]
					continue
				}
				openHeader = string(p.buf[:afterHdr])
				if selfClosed {
					p.buf = p.buf[afterHdr:]
					if tag.keepWrapper {
						if calls, parsedOK := ParseClientToolCalls(openHeader, "", p.decls); parsedOK {
							if validCalls, okValid := p.validateParsedXMLToolCalls(tag, calls); okValid {
								for _, call := range validCalls {
									out = append(out, StreamSegment{Kind: SegmentToolCall, Call: call})
								}
								p.syncContainerOnToolTagLine()
								p.appendPhysLineBytes([]byte(openHeader))
								p.atLineStart = false
								p.linePrefix.FeedBytes([]byte{'<'})
								for {
									trimmedRest, consumed, wsBeforeTag, _ := stripStrayDriftClosingTagsWithWS(p.buf)
									if !consumed {
										break
									}
									p.buf = p.applyStrayDriftCloseWS(wsBeforeTag, trimmedRest)
								}
								p.clearDriftLineState()
							} else if !tag.proprietary {
								out = p.appendText(out, []byte(openHeader))
							}
						} else if !tag.proprietary {
							out = p.appendText(out, []byte(openHeader))
						}
					} else if !tag.proprietary {
						out = p.appendText(out, []byte(openHeader))
					}
					continue
				}
				bodyStart = afterHdr
			} else {
				out = p.appendText(out, p.buf[:pLen])
				p.buf = p.buf[pLen:]
				continue
			}
			body := p.buf[bodyStart:]
			innerEnd, afterClose, ok := findClosingToolTag(body, tag.openPrefix, tag.closePrefix, p.decls)
			if !ok {
				innerEnd, afterClose, ok = findClosingToolTagAtEOF(body, openHeader, tag, p.decls)
			}
			if !ok {
				p.buf = nil
				p.truncated = true
				return out, true
			}
			inner := string(body[:innerEnd])
			closeRaw := string(body[innerEnd:afterClose])
			wasHadProse := p.physLineHadProse
			linePfx := effectivePhysLinePrefix(append([]byte(nil), p.physLineRaw...), p.physLinePriorCtx, p.physLineTruncated)
			priorCtx := p.physLinePriorCtx
			if wasHadProse {
				maskedFence, maskedInline, inlineTail := inspectProseXMLClose(tag, linePfx, priorCtx, openHeader, inner, closeRaw, body[afterClose:])
				if maskedFence || maskedInline {
					if maskedFence {
						p.buf = body[afterClose:]
						out = p.emitSynchronizedProse(out, linePfx, priorCtx, []byte(openHeader+inner+closeRaw))
					} else if inlineTail > 0 && afterClose+inlineTail <= len(body) {
						span := append([]byte(openHeader+inner+closeRaw), body[afterClose:afterClose+inlineTail]...)
						p.buf = body[afterClose+inlineTail:]
						out = p.emitSynchronizedProse(out, linePfx, priorCtx, span)
					} else {
						p.buf = body
						out = p.appendText(out, []byte(openHeader))
					}
					continue
				}
			}
			p.buf = body[afterClose:]
			parseTarget := inner
			if tag.keepWrapper {
				if closeRaw == "" {
					closeRaw = string(tag.closePrefix) + ">"
				}
				parseTarget = openHeader + inner + closeRaw
			}
			if calls, parsedOK := ParseClientToolCalls(parseTarget, "", p.decls); parsedOK {
				if validCalls, okValid := p.validateParsedXMLToolCalls(tag, calls); okValid {
					for _, call := range validCalls {
						out = append(out, StreamSegment{Kind: SegmentToolCall, Call: call})
					}
					p.syncContainerOnToolTagLine()
					p.appendPhysLineBytes([]byte(openHeader))
					p.atLineStart = false
					p.linePrefix.FeedBytes([]byte{'<'})
					for {
						trimmedRest, consumed, wsBeforeTag, _ := stripStrayDriftClosingTagsWithWS(p.buf)
						if !consumed {
							break
						}
						p.buf = p.applyStrayDriftCloseWS(wsBeforeTag, trimmedRest)
					}
					p.clearDriftLineState()
				} else {
					out = p.handleUnparsedXMLToolTag(out, tag, wasHadProse, linePfx, priorCtx, openHeader, inner, closeRaw)
				}
			} else {
				out = p.handleUnparsedXMLToolTag(out, tag, wasHadProse, linePfx, priorCtx, openHeader, inner, closeRaw)
			}
			continue
		case candInlineCode:
			if cand.offset > 0 {
				out = p.appendText(out, p.buf[:cand.offset])
				p.buf = p.buf[cand.offset:]
			}
			// Reuse the exact same inline-code state machine as FeedBytes so Flush never diverges
			// on unclosed stray backticks followed by tool calls containing backticks in JSON args.
			tickEnd := 0
			for tickEnd < len(p.buf) && p.buf[tickEnd] == '`' {
				tickEnd++
			}
			out = p.appendText(out, p.buf[:tickEnd])
			p.buf = p.buf[tickEnd:]
			p.inInlineCode = true
			p.inlineTickLen = tickEnd
			p.consumeInlineCodeSpan(&out, true)
			p.inInlineCode = false
			p.inlineTickLen = 0
			continue
		case candFence:
			if cand.offset > 0 {
				out = p.appendText(out, p.buf[:cand.offset])
				shift := cand.pos - cand.offset
				p.buf = p.buf[cand.offset:]
				cand.pos = shift
				cand.offset = 0
			}
			done, _ := p.consumeFenceCandidate(&out, cand.pos, true)
			if !done {
				goto flushRemaining
			}
		case candBareJSON:
			if cand.offset > 0 {
				out = p.appendText(out, p.buf[:cand.offset])
				shift := cand.pos - cand.offset
				p.buf = p.buf[cand.offset:]
				cand.pos = shift
				cand.offset = 0
			}
			done, _ := p.consumeBareJSONCandidate(&out, cand.pos, true)
			if !done {
				goto flushRemaining
			}
		default:
			goto flushRemaining
		}
	}

flushRemaining:
	isFlushIndented := false
	if !p.atLineStart {
		if !p.linePrefix.SawNonWS() && p.linePrefix.LeadingCols() >= p.containerCtx.ListIndentCols+4 {
			isFlushIndented = true
		} else {
			joined := make([]byte, 0, len(p.linePrefix.PrefixBytes())+len(p.buf))
			joined = append(joined, p.linePrefix.PrefixBytes()...)
			joined = append(joined, p.buf...)
			isFlushIndented = mdscan.IsIndentedCodeInContext(joined, p.containerCtx)
		}
	}
	if !isFlushIndented {
		for _, tag := range supportedToolTags {
			if bytes.HasPrefix(p.buf, tag.openPrefix) {
				p.inToolTag = false
				p.buf = nil
				p.truncated = true
				return out, true
			}
		}
	}
	if len(p.buf) > 0 {
		out = p.appendText(out, p.buf)
		p.buf = nil
	}
	return out, p.truncated
}

func updateActiveListIndent(cur int, rawLine []byte) int {
	line := bytes.TrimRight(rawLine, "\r")
	if len(bytes.TrimSpace(line)) == 0 {
		return cur
	}
	if listCols, isList := mdscan.DetectListItemContentIndent(line); isList {
		return listCols
	}
	_, _, _, totalCols := mdscan.SkipContainerPrefixesWithListIndent(line, 0)
	if totalCols < cur {
		return 0
	}
	return cur
}

func leadingColsAcross(prefix, rest []byte) int {
	cols := 0
	for _, src := range [][]byte{prefix, rest} {
		for _, ch := range src {
			switch ch {
			case ' ':
				cols++
			case '\t':
				cols += 4 - (cols % 4)
			default:
				return cols
			}
		}
	}
	return cols
}

func containerCtxAtOffset(b []byte, lineStart int, atLineStart bool, baseCtx mdscan.ContainerContext, curLinePrefix []byte) mdscan.ContainerContext {
	ctx := baseCtx
	if lineStart <= 0 {
		return ctx
	}
	pos := 0
	first := true
	for pos < lineStart {
		nlRel := bytes.IndexByte(b[pos:lineStart], '\n')
		if nlRel < 0 {
			break
		}
		seg := b[pos : pos+nlRel]
		if first && !atLineStart && len(curLinePrefix) > 0 {
			joined := make([]byte, 0, len(curLinePrefix)+len(seg))
			joined = append(joined, curLinePrefix...)
			joined = append(joined, seg...)
			ctx = mdscan.UpdateContainerContext(ctx, joined)
		} else {
			ctx = mdscan.UpdateContainerContext(ctx, seg)
		}
		first = false
		pos += nlRel + 1
	}
	return ctx
}

func (p *StreamParser) appendText(out []StreamSegment, b []byte) []StreamSegment {
	if len(b) == 0 {
		return out
	}
	rem := b
	for len(rem) > 0 {
		nl := bytes.IndexByte(rem, '\n')
		seg := rem
		if nl >= 0 {
			seg = rem[:nl]
		}
		if len(seg) > 0 {
			p.linePrefix.FeedBytes(seg)
			p.appendPhysLineBytes(seg)
		}
		if nl >= 0 {
			if !p.inNonToolFence {
				p.containerCtx = mdscan.UpdateContainerContext(p.containerCtx, p.linePrefix.PrefixBytes())
				p.activeListIndentCols = p.containerCtx.ListIndentCols
			}
			p.resetPhysLine(p.containerCtx)
			p.linePrefix.Reset()
			rem = rem[nl+1:]
		} else {
			break
		}
	}
	p.atLineStart = b[len(b)-1] == '\n'
	return append(out, StreamSegment{
		Kind: SegmentTextDelta,
		Text: string(b),
	})
}

func (p *StreamParser) syncContainerOnToolTagLine() {
	if p.atLineStart && !p.linePrefix.SawNonWS() {
		p.activeListIndentCols = 0
		p.containerCtx = mdscan.ContainerContext{}
		p.resetPhysLine(mdscan.ContainerContext{})
		return
	}
	line := make([]byte, 0, len(p.linePrefix.PrefixBytes())+1)
	line = append(line, p.linePrefix.PrefixBytes()...)
	line = append(line, '<')
	p.containerCtx = mdscan.UpdateContainerContext(p.containerCtx, line)
	p.activeListIndentCols = p.containerCtx.ListIndentCols
}

// enterNonToolFence initializes all non-tool fence fields atomically so stale container
// or skip-until-newline state from a prior fence never leaks into subsequent blocks.
func (p *StreamParser) enterNonToolFence(fenceCh byte, fenceLen int, openIndentCols int, allowContainer bool, openCtx mdscan.ContainerContext, skipCloseUntilNL bool) {
	p.inNonToolFence = true
	p.nonToolFenceCh = fenceCh
	p.nonToolFenceN = fenceLen
	p.nonToolFenceIndentCols = openIndentCols
	p.nonToolAllowContainerClose = allowContainer
	p.nonToolFenceCtx = openCtx
	p.nonToolBlankCtx = mdscan.ContainerContext{}
	p.nonToolSawBlank = false
	p.nonToolSkipCloseUntilNL = skipCloseUntilNL
}

// consumeFenceCandidate evaluates a ``` or ~~~ line beginning at fencePos inside p.buf.
func (p *StreamParser) consumeFenceCandidate(out *[]StreamSegment, fencePos int, eof bool) (consumed bool, needMore bool) {
	fenceCh := p.buf[fencePos]
	nlRel := bytes.IndexByte(p.buf[fencePos:], '\n')
	if nlRel < 0 {
		if !eof && len(p.buf) < 4096 {
			return false, true
		}
		emitLen := len(p.buf)
		if !eof {
			emitLen -= trailingIncompleteUTF8(p.buf)
		}
		if emitLen <= 0 {
			return false, true
		}
		if !eof {
			headerLine := p.buf[:emitLen]
			priorCtx := p.containerCtx
			fenceEnd := fencePos
			for fenceEnd < emitLen && headerLine[fenceEnd] == fenceCh {
				fenceEnd++
			}
			fenceLen := fenceEnd - fencePos
			if fenceLen < 3 {
				fenceLen = 3
			}
			if fenceCh == '`' {
				for emitLen > fenceEnd && p.buf[emitLen-1] == '`' {
					emitLen--
				}
				headerLine = p.buf[:emitLen]
			}
			rawInfo := headerLine[fenceEnd:emitLen]
			isInlineBacktick := fenceCh == '`' && bytes.IndexByte(rawInfo, '`') >= 0
			isIndented := mdscan.IsIndentedCodeInContext(headerLine, priorCtx)
			oc, ol, _, openCtx, openIndentCols, okOpen := mdscan.ParseFenceOpenInContext(headerLine, priorCtx)
			*out = p.appendText(*out, headerLine)
			p.buf = p.buf[emitLen:]
			p.atLineStart = false
			if !isInlineBacktick && !isIndented {
				if !okOpen {
					oc = fenceCh
					ol = fenceLen
					openCtx = priorCtx
					openIndentCols = 0
				}
				p.containerCtx = openCtx
				p.activeListIndentCols = openCtx.ListIndentCols
				p.enterNonToolFence(oc, ol, openIndentCols, openCtx.HasContainer() || fencePos > 0, openCtx, true)
			}
			return true, false
		}
		*out = p.appendText(*out, p.buf[:emitLen])
		p.buf = nil
		return false, false
	}
	infoEnd := fencePos + nlRel
	fenceEnd := fencePos
	for fenceEnd < infoEnd && p.buf[fenceEnd] == fenceCh {
		fenceEnd++
	}
	fenceLen := fenceEnd - fencePos
	if fenceLen < 3 {
		fenceLen = 3
	}
	info := strings.ToLower(strings.TrimSpace(strings.TrimRight(string(p.buf[fenceEnd:infoEnd]), "\r")))
	// CommonMark rule: backtick code fence info strings cannot contain backticks (e.g. inline
	// ```` ```<client_tool_call>``` ````). Emit such lines verbatim without entering fence mode.
	rawInfo := string(p.buf[fenceEnd:infoEnd])
	if fenceCh == '`' && strings.ContainsRune(rawInfo, '`') {
		*out = p.appendText(*out, p.buf[:infoEnd+1])
		p.buf = p.buf[infoEnd+1:]
		return true, false
	}
	// Evaluate indented code and fence opener strictly against priorCtx before mutating p.containerCtx.
	lineSlice := p.buf[:infoEnd]
	priorCtx := p.containerCtx
	isIndentedCodeFence := mdscan.IsIndentedCodeInContext(lineSlice, priorCtx)
	if isIndentedCodeFence {
		p.containerCtx = mdscan.UpdateContainerContext(priorCtx, lineSlice)
		p.activeListIndentCols = p.containerCtx.ListIndentCols
		// Standalone CommonMark 4+ column indented code line (`    ```go`): emit verbatim
		// without latching inNonToolFence so a single indented example never swallows real tool tags.
		*out = p.appendText(*out, p.buf[:infoEnd+1])
		p.buf = p.buf[infoEnd+1:]
		return true, false
	}
	_, _, _, openCtx, openIndentCols, okOpen := mdscan.ParseFenceOpenInContext(lineSlice, priorCtx)
	if okOpen {
		p.containerCtx = openCtx
	} else {
		openCtx = mdscan.UpdateContainerContext(priorCtx, lineSlice)
		p.containerCtx = openCtx
	}
	p.activeListIndentCols = p.containerCtx.ListIndentCols
	hasContainerMarker := openCtx.HasContainer() || len(bytes.TrimSpace(p.buf[:fencePos])) > 0
	isXMLFence := info == "xml"
	isToolFenceLang := !hasContainerMarker && len(p.decls) > 0 && fenceCh == '`' && (isXMLFence || info == "" || info == "json" || info == "tool_use" || info == "tool_call" || info == "anthropic")
	if !isToolFenceLang {
		// Non-tool language fence (e.g. ```go, ~~~go, ```markdown) or parser without decls:
		// release opening line and track inNonToolFence so example tags/JSON are never executed.
		*out = p.appendText(*out, p.buf[:infoEnd+1])
		p.buf = p.buf[infoEnd+1:]
		p.enterNonToolFence(fenceCh, fenceLen, openIndentCols, hasContainerMarker, openCtx, false)
		return true, false
	}

	bodyStart := infoEnd + 1
	if isXMLFence {
		// Release ```xml immediately unless its body begins with a supported tool XML tag
		// (so ordinary XML code examples stream live without waiting for closing ```).
		b := p.buf[bodyStart:]
		for len(b) > 0 && isXMLSpace(b[0]) {
			b = b[1:]
		}
		if len(b) == 0 {
			if !eof && len(p.buf) < 256 {
				return false, true
			}
			*out = p.appendText(*out, p.buf[:infoEnd+1])
			p.buf = p.buf[infoEnd+1:]
			p.enterNonToolFence(fenceCh, fenceLen, openIndentCols, hasContainerMarker, openCtx, false)
			return !eof, false
		}
		couldMatchToolTag := false
		for _, tag := range supportedToolTags {
			if bytes.HasPrefix(b, tag.openPrefix) {
				couldMatchToolTag = true
				break
			}
			if !eof && len(b) < len(tag.openPrefix) && bytes.HasPrefix(tag.openPrefix, b) {
				return false, true
			}
		}
		if !couldMatchToolTag {
			*out = p.appendText(*out, p.buf[:infoEnd+1])
			p.buf = p.buf[infoEnd+1:]
			p.enterNonToolFence(fenceCh, fenceLen, openIndentCols, hasContainerMarker, openCtx, false)
			return true, false
		}
	}

	fenceCap := maxNonXMLCandidateBytes
	if isToolFenceLang {
		// Allow fenced XML/tool_call blocks (e.g. >64 KiB Write calls wrapped in ```xml or
		// ```tool_call) to buffer up to maxToolTagBufferBytes (1 MiB) just like bare tags,
		// while non-tool code/JSON blocks still fall back to inNonToolFence at 64 KiB.
		if info == "tool_call" || info == "tool_use" {
			fenceCap = maxToolTagBufferBytes
		} else {
			tb := p.buf[bodyStart:]
			for len(tb) > 0 && isXMLSpace(tb[0]) {
				tb = tb[1:]
			}
			for _, tag := range supportedToolTags {
				if bytes.HasPrefix(tb, tag.openPrefix) {
					fenceCap = maxToolTagBufferBytes
					break
				}
			}
		}
	}

	closeLineStart, afterClose, ok := findClosingFenceLine(p.buf, bodyStart, fenceCh, fenceLen, hasContainerMarker, openIndentCols, p.activeListIndentCols, eof)
	if !ok {
		if !eof && len(p.buf) < fenceCap {
			return false, true
		}
		if eof {
			// If an unclosed fence wraps a proprietary <client_tool_call> tag, treat it as
			// truncated instead of leaking raw bridge protocol tags into client prose (P2-1).
			if bytes.Contains(bytes.ToLower(p.buf[bodyStart:]), []byte("<client_tool_call")) {
				p.buf = nil
				p.truncated = true
				return false, false
			}
			*out = p.appendText(*out, p.buf)
			p.buf = nil
			return false, false
		}
		// Exceeded 64 KiB fence buffer without closing fence: release opening fence line and
		// enter inNonToolFence so the rest of this large code block stays protected prose.
		*out = p.appendText(*out, p.buf[:infoEnd+1])
		p.buf = p.buf[infoEnd+1:]
		p.enterNonToolFence(fenceCh, fenceLen, openIndentCols, hasContainerMarker, openCtx, false)
		return true, false
	}

	inner := p.buf[bodyStart:closeLineStart]
	if !isXMLFence {
		if calls, matched := parseFallbackToolJSONBlock(string(inner), p.decls); matched && len(calls) > 0 {
			for _, c := range calls {
				*out = append(*out, StreamSegment{Kind: SegmentToolCall, Call: c})
			}
			p.buf = p.buf[afterClose:]
			p.atLineStart = true
			p.activeListIndentCols = 0
			p.containerCtx = mdscan.ContainerContext{}
			p.resetPhysLine(mdscan.ContainerContext{})
			p.linePrefix.Reset()
			return true, false
		}
	}
	if calls, matched := parseFencedXMLToolBlock(string(inner), p.decls); matched && len(calls) > 0 {
		for _, c := range calls {
			*out = append(*out, StreamSegment{Kind: SegmentToolCall, Call: c})
		}
		p.buf = p.buf[afterClose:]
		p.atLineStart = true
		p.activeListIndentCols = 0
		p.containerCtx = mdscan.ContainerContext{}
		p.resetPhysLine(mdscan.ContainerContext{})
		p.linePrefix.Reset()
		return true, false
	}

	// Not a declared caller tool block: emit the raw fenced block verbatim.
	*out = p.appendText(*out, p.buf[:afterClose])
	p.buf = p.buf[afterClose:]
	return true, false
}

// consumeNonToolFence streams lines inside a non-tool Markdown code fence verbatim until
// a matching CommonMark closing fence line is encountered, preventing example tool tags
// inside code blocks from being swallowed or executed as live tool calls.
func (p *StreamParser) consumeNonToolFence(out *[]StreamSegment, eof bool) bool {
	for len(p.buf) > 0 {
		if p.nonToolSkipCloseUntilNL {
			nl := bytes.IndexByte(p.buf, '\n')
			if nl < 0 {
				emitLen := len(p.buf)
				if !eof {
					emitLen -= trailingIncompleteUTF8(p.buf)
				}
				if emitLen > 0 {
					chunk := p.buf[:emitLen]
					if p.nonToolFenceCh == '`' {
						if bt := bytes.IndexByte(chunk, '`'); bt >= 0 {
							if bt > 0 {
								*out = p.appendText(*out, chunk[:bt])
							}
							tickLen := p.nonToolFenceN
							p.buf = p.buf[bt:]
							p.inNonToolFence = false
							p.nonToolSkipCloseUntilNL = false
							p.nonToolFenceIndentCols = 0
							p.nonToolAllowContainerClose = false
							p.nonToolFenceCtx = mdscan.ContainerContext{}
							p.nonToolBlankCtx = mdscan.ContainerContext{}
							p.nonToolSawBlank = false
							p.inInlineCode = true
							p.inlineTickLen = tickLen
							return true
						}
					}
					*out = p.appendText(*out, chunk)
					p.buf = p.buf[emitLen:]
				}
				return false
			}
			line := p.buf[:nl+1]
			if p.nonToolFenceCh == '`' {
				if bt := bytes.IndexByte(line, '`'); bt >= 0 {
					if bt > 0 {
						*out = p.appendText(*out, line[:bt])
					}
					tickLen := p.nonToolFenceN
					p.buf = p.buf[bt:]
					p.inNonToolFence = false
					p.nonToolSkipCloseUntilNL = false
					p.nonToolFenceIndentCols = 0
					p.nonToolAllowContainerClose = false
					p.nonToolFenceCtx = mdscan.ContainerContext{}
					p.nonToolBlankCtx = mdscan.ContainerContext{}
					p.nonToolSawBlank = false
					p.inInlineCode = true
					p.inlineTickLen = tickLen
					return true
				}
			}
			*out = p.appendText(*out, line)
			p.buf = p.buf[nl+1:]
			p.nonToolSkipCloseUntilNL = false
			continue
		}
		nl := bytes.IndexByte(p.buf, '\n')
		if nl >= 0 && !p.atLineStart {
			*out = p.appendText(*out, p.buf[:nl+1])
			p.buf = p.buf[nl+1:]
			continue
		}
		if nl < 0 {
			if !eof {
				if p.atLineStart && mdscan.CheckPartialOpenFenceLineAfterBlank(p.buf, p.nonToolFenceCtx, p.nonToolSawBlank) {
					nextCtx := p.nonToolBlankCtx
					p.inNonToolFence = false
					p.nonToolFenceIndentCols = 0
					p.nonToolAllowContainerClose = false
					p.nonToolFenceCtx = mdscan.ContainerContext{}
					p.nonToolBlankCtx = mdscan.ContainerContext{}
					p.nonToolSawBlank = false
					p.containerCtx = nextCtx
					p.activeListIndentCols = p.containerCtx.ListIndentCols
					return true
				}
				// Hold while the partial line could still turn out to be a closing fence
				// (leading whitespace + optional matching container prefix + fenceCh run + trailing spaces/CR).
				if p.atLineStart && len(p.buf) <= 4096 && couldBePartialFenceClose(p.buf, p.nonToolFenceCh, p.nonToolAllowContainerClose, p.nonToolFenceIndentCols, p.activeListIndentCols) {
					return false
				}
				emitLen := len(p.buf) - trailingIncompleteUTF8(p.buf)
				if emitLen > 0 {
					*out = p.appendText(*out, p.buf[:emitLen])
					p.buf = p.buf[emitLen:]
				}
				return false
			}
			line := p.buf
			isClose, exited, nextBlank, nextBlankCtx := mdscan.CheckOpenFenceLineWithBlankCtx(line, p.nonToolFenceCh, p.nonToolFenceN, p.nonToolFenceCtx, p.nonToolFenceIndentCols, p.nonToolSawBlank, p.nonToolBlankCtx)
			p.nonToolSawBlank = nextBlank
			p.nonToolBlankCtx = nextBlankCtx
			if exited && p.atLineStart {
				// Exited container after a blank line without closing fence: auto-close without consuming line,
				// preserving surviving outer container context.
				p.inNonToolFence = false
				p.nonToolFenceIndentCols = 0
				p.nonToolAllowContainerClose = false
				p.nonToolFenceCtx = mdscan.ContainerContext{}
				p.nonToolBlankCtx = mdscan.ContainerContext{}
				p.nonToolSawBlank = false
				p.containerCtx = nextBlankCtx
				p.activeListIndentCols = p.containerCtx.ListIndentCols
				return true
			}
			p.buf = nil
			*out = p.appendText(*out, line)
			if isClose && p.atLineStart {
				p.inNonToolFence = false
				p.nonToolFenceIndentCols = 0
				p.nonToolAllowContainerClose = false
				p.nonToolFenceCtx = mdscan.ContainerContext{}
				p.nonToolBlankCtx = mdscan.ContainerContext{}
				p.nonToolSawBlank = false
			}
			return true
		}
		line := p.buf[:nl+1]
		isClose, exited, nextBlank, nextBlankCtx := mdscan.CheckOpenFenceLineWithBlankCtx(line, p.nonToolFenceCh, p.nonToolFenceN, p.nonToolFenceCtx, p.nonToolFenceIndentCols, p.nonToolSawBlank, p.nonToolBlankCtx)
		p.nonToolSawBlank = nextBlank
		p.nonToolBlankCtx = nextBlankCtx
		if exited && p.atLineStart {
			p.inNonToolFence = false
			p.nonToolFenceIndentCols = 0
			p.nonToolAllowContainerClose = false
			p.nonToolFenceCtx = mdscan.ContainerContext{}
			p.nonToolBlankCtx = mdscan.ContainerContext{}
			p.nonToolSawBlank = false
			p.containerCtx = nextBlankCtx
			p.activeListIndentCols = p.containerCtx.ListIndentCols
			return true
		}
		*out = p.appendText(*out, line)
		p.buf = p.buf[nl+1:]
		if isClose && p.atLineStart {
			p.inNonToolFence = false
			p.nonToolFenceIndentCols = 0
			p.nonToolAllowContainerClose = false
			p.nonToolFenceCtx = mdscan.ContainerContext{}
			p.nonToolBlankCtx = mdscan.ContainerContext{}
			p.nonToolSawBlank = false
			return true
		}
	}
	return false
}

func leadingWhitespaceLen(line []byte, start int) int {
	p := start
	for p < len(line) && (line[p] == ' ' || line[p] == '\t') {
		p++
	}
	return p
}

func isPartialContainerOrFenceLinePrefix(line []byte) bool {
	return mdscan.IsPartialContainerOrFencePrefix(line)
}

func couldBePartialFenceClose(line []byte, fenceCh byte, allowContainer bool, openIndentCols int, activeListIndentCols int) bool {
	maxCloseCols := 3
	if openIndentCols > 0 {
		maxCloseCols = openIndentCols + 3
	}
	if activeListIndentCols > 0 && activeListIndentCols+3 > maxCloseCols {
		maxCloseCols = activeListIndentCols + 3
	}
	if allowContainer && isPartialContainerOrFenceLinePrefix(line) {
		return true
	}
	i := 0
	if allowContainer {
		var closeCols int
		_, i, _, closeCols = mdscan.SkipContainerPrefixesWithListIndent(line, activeListIndentCols)
		if closeCols > maxCloseCols {
			return false
		}
	} else {
		cols, byteLen := mdscan.LeadingColumns(line)
		if cols > maxCloseCols {
			return false
		}
		i = byteLen
	}
	if i == len(line) {
		return true
	}
	if line[i] != fenceCh {
		return false
	}
	for i < len(line) && line[i] == fenceCh {
		i++
	}
	for i < len(line) {
		if line[i] != ' ' && line[i] != '\t' && line[i] != '\r' {
			return false
		}
		i++
	}
	return true
}

func skipMarkdownContainerPrefix(b []byte, lineStart int) int {
	_, n := mdscan.SkipContainerPrefixes(b[lineStart:])
	return lineStart + n
}

func isMatchingNonToolFenceClose(line []byte, fenceCh byte, minLen int, allowContainer bool) bool {
	return isMatchingNonToolFenceCloseIndent(line, fenceCh, minLen, allowContainer, 0, 0)
}

func isMatchingNonToolFenceCloseIndent(line []byte, fenceCh byte, minLen int, allowContainer bool, openIndentCols int, activeListIndentCols int) bool {
	if allowContainer {
		return mdscan.IsFenceCloseWithIndent(line, fenceCh, minLen, openIndentCols, activeListIndentCols)
	}
	leadCols, i := mdscan.LeadingColumns(line)
	if leadCols > 3 {
		return false
	}
	run := 0
	for i < len(line) && line[i] == fenceCh {
		run++
		i++
	}
	if run < minLen {
		return false
	}
	for i < len(line) {
		b := line[i]
		if b != ' ' && b != '\t' && b != '\r' && b != '\n' {
			return false
		}
		i++
	}
	return true
}

func longestAnyToolTagSuffix(b []byte) int {
	hold := 0
	for _, tag := range supportedToolTags {
		if h := longestPrefixSuffix(b, tag.openPrefix); h > hold {
			hold = h
		}
	}
	return hold
}

func isInsideUnclosedJSONString(b []byte) bool {
	inStr := false
	escaped := false
	for _, ch := range b {
		if !inStr {
			if ch == '"' {
				inStr = true
			}
			continue
		}
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' {
			escaped = true
			continue
		}
		if ch == '"' {
			inStr = false
		}
	}
	return inStr
}

func findBacktickRunInSlice(s []byte, tickLen int, checkEnd bool) (start, end int, needMore bool) {
	for i := 0; i < len(s); i++ {
		if s[i] != '`' {
			continue
		}
		j := i
		for j < len(s) && s[j] == '`' {
			j++
		}
		if checkEnd && j == len(s) {
			return -1, -1, true
		}
		if j-i == tickLen {
			return i, j, false
		}
		i = j - 1
	}
	return -1, -1, false
}

// consumeInlineCodeSpan streams bytes inside an inline backtick code span verbatim until
// either a matching backtick run of exact length inlineTickLen or a line break (`\n`) resets
// inline code mode. If any supported tool tag (`<client_tool_call`, `<tool_call`, `<antml:invoke`,
// etc.) appears on the same line before a closing backtick, we wait up to maxToolTagBufferBytes
// (1 MiB) for the tool block to close and verify whether a matching closing backtick follows the
// closing tool tag on the same line — preventing backticks inside JSON arguments (e.g. Bash
// command substitutions or Go struct tags) from falsely closing an unclosed stray backtick and
// destroying real tool calls.
func (p *StreamParser) consumeInlineCodeSpan(out *[]StreamSegment, eof bool) bool {
	for len(p.buf) > 0 {
		lineEnd := bytes.IndexByte(p.buf, '\n')
		scanSlice := p.buf
		hasNL := false
		if lineEnd >= 0 {
			scanSlice = p.buf[:lineEnd]
			hasNL = true
		}

		tagPos, tagIdx := findEarliestOpenToolTag(scanSlice)
		tickLimit := len(scanSlice)
		if tagPos >= 0 {
			tickLimit = tagPos
		}

		// Find earliest matching closing backtick run strictly BEFORE any tool tag on this line.
		matchTickStart := -1
		matchTickEnd := -1
		for i := 0; i < tickLimit; i++ {
			if scanSlice[i] == '`' {
				j := i
				for j < tickLimit && scanSlice[j] == '`' {
					j++
				}
				if j == len(p.buf) && !eof {
					if i > 0 {
						*out = p.appendText(*out, p.buf[:i])
						p.buf = p.buf[i:]
					}
					return false
				}
				if j-i == p.inlineTickLen {
					matchTickStart = i
					matchTickEnd = j
					break
				}
				i = j - 1
			}
		}

		if matchTickStart >= 0 {
			*out = p.appendText(*out, p.buf[:matchTickEnd])
			p.buf = p.buf[matchTickEnd:]
			p.inInlineCode = false
			p.inlineTickLen = 0
			return true
		}

		if tagPos >= 0 {
			if tagPos > 0 {
				*out = p.appendText(*out, p.buf[:tagPos])
				p.buf = p.buf[tagPos:]
				// Refresh line offsets after trimming prefix.
				if lineEnd >= 0 {
					lineEnd -= tagPos
					scanSlice = p.buf[:lineEnd]
				} else {
					scanSlice = p.buf
				}
			}
			tag := supportedToolTags[tagIdx]
			pLen := len(tag.openPrefix)
			if len(p.buf) == pLen {
				if eof {
					p.inInlineCode = false
					p.inlineTickLen = 0
					return true
				}
				return false
			}
			next := p.buf[pLen]
			bodyStart := -1
			isSelfClosed := false
			if next == '>' {
				if tag.requireNameAttr {
					*out = p.appendText(*out, p.buf[:pLen+1])
					p.buf = p.buf[pLen+1:]
					continue
				}
				bodyStart = pLen + 1
			} else if next == '/' {
				if pLen+1 == len(p.buf) && !eof {
					return false
				}
				if pLen+1 < len(p.buf) && p.buf[pLen+1] == '>' {
					if tag.requireNameAttr {
						*out = p.appendText(*out, p.buf[:pLen+2])
						p.buf = p.buf[pLen+2:]
						continue
					}
					bodyStart = pLen + 2
					isSelfClosed = true
				} else {
					*out = p.appendText(*out, p.buf[:pLen])
					p.buf = p.buf[pLen:]
					continue
				}
			} else if isXMLSpace(next) {
				afterHdr, selfClosed, st := scanToolOpenTagHeader(p.buf, tag)
				if st == 1 {
					if hasNL && lineEnd < maxOpenTagHeaderBytes {
						*out = p.appendText(*out, p.buf[:lineEnd+1])
						p.buf = p.buf[lineEnd+1:]
						p.inInlineCode = false
						p.inlineTickLen = 0
						return true
					}
					if !eof && len(p.buf) < maxOpenTagHeaderBytes {
						return false
					}
					*out = p.appendText(*out, p.buf[:1])
					p.buf = p.buf[1:]
					continue
				}
				if st == 0 {
					*out = p.appendText(*out, p.buf[:1])
					p.buf = p.buf[1:]
					continue
				}
				if lineEnd >= 0 && afterHdr-1 > lineEnd {
					*out = p.appendText(*out, p.buf[:lineEnd+1])
					p.buf = p.buf[lineEnd+1:]
					p.inInlineCode = false
					p.inlineTickLen = 0
					return true
				}
				if relTS, relTE, _ := findBacktickRunInSlice(p.buf[pLen:afterHdr], p.inlineTickLen, false); relTS >= 0 {
					*out = p.appendText(*out, p.buf[:pLen+relTE])
					p.buf = p.buf[pLen+relTE:]
					p.inInlineCode = false
					p.inlineTickLen = 0
					return true
				}
				bodyStart = afterHdr
				isSelfClosed = selfClosed
			} else {
				*out = p.appendText(*out, p.buf[:pLen])
				p.buf = p.buf[pLen:]
				continue
			}

			// Guard literal inline-code mentions of bare tool tag names BEFORE running
			// cross-line findClosingToolTag (fixes P1-10: "`<client_tool_call>` now:\n<client_tool_call>{...}</client_tool_call>"
			// must emit the inline code mention verbatim AND still execute the real tool call on line 2).
			var (
				guardRelStart int = -1
				guardRelEnd   int
				guardBetween  []byte
			)
			if !isSelfClosed && bodyStart <= len(scanSlice) {
				afterOpen := scanSlice[bodyStart:]
				relStart, relEnd, tickNeedMore := findBacktickRunInSlice(afterOpen, p.inlineTickLen, !hasNL && !eof)
				if tickNeedMore && !hasNL && !eof && len(p.buf) < maxToolTagBufferBytes {
					return false
				}
				if relStart >= 0 {
					guardRelStart = relStart
					guardRelEnd = relEnd
					guardBetween = afterOpen[:relStart]
					_, _, hasCloseBeforeTick := findClosingToolTagLiteral(guardBetween, tag.closePrefix)
					if !hasCloseBeforeTick && !isInsideUnclosedJSONString(guardBetween) && !hasStructuredToolPayloadHint(guardBetween) {
						*out = p.appendText(*out, p.buf[:bodyStart+relEnd])
						p.buf = p.buf[bodyStart+relEnd:]
						p.inInlineCode = false
						p.inlineTickLen = 0
						return true
					}
				}
			}

			toolEnd := bodyStart
			if !isSelfClosed {
				_, afterClose, closedOK := findClosingToolTag(p.buf[bodyStart:], tag.openPrefix, tag.closePrefix, p.decls)
				if !closedOK {
					_, afterClose, closedOK = findClosingToolTagLiteral(p.buf[bodyStart:], tag.closePrefix)
				}
				if !closedOK {
					// Restore inline-code prose preservation when no matching closing tool tag exists
					// anywhere in the buffer and a closing backtick run completes on the same line
					// (e.g. split double-backtick "`<tool_call>`` <client_tool_call>...</client_tool_call>`\n").
					if guardRelStart >= 0 && !isInsideUnclosedJSONString(guardBetween) && !hasXMLParamTagHint(guardBetween) && (guardRelStart == 0 || hasNL || eof) {
						*out = p.appendText(*out, p.buf[:bodyStart+guardRelEnd])
						p.buf = p.buf[bodyStart+guardRelEnd:]
						p.inInlineCode = false
						p.inlineTickLen = 0
						return true
					}
					if hasNL || eof {
						// Line ended (or EOF) before the tool block closed: the earlier backtick was
						// stray prose, so hand control back to the main parser (which handles multi-line
						// tool calls and truncated-tag detection).
						p.inInlineCode = false
						p.inlineTickLen = 0
						return true
					}
					if len(p.buf) >= maxToolTagBufferBytes {
						p.inInlineCode = false
						p.inlineTickLen = 0
						return true
					}
					return false
				}
				toolEnd = bodyStart + afterClose
			}
			if lineEnd >= 0 && toolEnd > lineEnd {
				// Multi-line tool call cannot sit inside a single-line CommonMark inline code span.
				p.inInlineCode = false
				p.inlineTickLen = 0
				return true
			}

			// Look for a matching closing backtick run AFTER the closing tool tag on the same line,
			// skipping any subsequent complete tool tags on that same line so backticks inside tool
			// JSON arguments never trigger false inline-code closure.
			scanAfter := toolEnd
			needMoreAfter := false
			foundAfterClose := -1
			for scanAfter < len(scanSlice) {
				if scanSlice[scanAfter] == '<' {
					if relTag, nextIdx := findEarliestOpenToolTag(scanSlice[scanAfter:]); relTag == 0 {
						nt := supportedToolTags[nextIdx]
						npLen := len(nt.openPrefix)
						if scanAfter+npLen == len(p.buf) && !eof {
							needMoreAfter = true
							break
						}
						if scanAfter+npLen < len(scanSlice) {
							nextCh := scanSlice[scanAfter+npLen]
							if nextCh == '/' && scanAfter+npLen+1 == len(p.buf) && !eof {
								needMoreAfter = true
								break
							}
							isSlashSelfClose := nextCh == '/' && scanAfter+npLen+1 < len(scanSlice) && scanSlice[scanAfter+npLen+1] == '>'
							if nextCh == '>' || isSlashSelfClose || isXMLSpace(nextCh) {
								nAfterHdr, nSelfClosed, nSt := scanToolOpenTagHeader(scanSlice[scanAfter:], nt)
								if nSt == 1 {
									if !hasNL && !eof && len(p.buf)-scanAfter < maxOpenTagHeaderBytes {
										needMoreAfter = true
										break
									}
									scanAfter++
									continue
								}
								if nSt == 0 {
									scanAfter++
									continue
								}
								if relTS, relTE, _ := findBacktickRunInSlice(scanSlice[scanAfter+npLen:scanAfter+nAfterHdr], p.inlineTickLen, false); relTS >= 0 {
									foundAfterClose = scanAfter + npLen + relTE
									break
								}
								nBody := scanAfter + nAfterHdr
								if nSelfClosed {
									scanAfter = nBody
									continue
								}
								_, nAfter, nClosed := findClosingToolTag(scanSlice[nBody:], nt.openPrefix, nt.closePrefix, p.decls)
								if !nClosed {
									_, nAfter, nClosed = findClosingToolTagLiteral(scanSlice[nBody:], nt.closePrefix)
								}
								if nClosed {
									scanAfter = nBody + nAfter
									continue
								}
								// Second valid tool tag is still open: wait if streaming, otherwise avoid
								// matching backticks inside its JSON arguments at EOL/EOF.
								if !hasNL && !eof && len(p.buf) < maxToolTagBufferBytes {
									needMoreAfter = true
									break
								}
								afterSecond := scanSlice[nBody:]
								if relS, relE, _ := findBacktickRunInSlice(afterSecond, p.inlineTickLen, !hasNL && !eof); relS >= 0 {
									betweenSecond := afterSecond[:relS]
									_, _, hasCloseBeforeTick := findClosingToolTagLiteral(betweenSecond, nt.closePrefix)
									if !hasCloseBeforeTick && !isInsideUnclosedJSONString(betweenSecond) && !hasStructuredToolPayloadHint(betweenSecond) {
										foundAfterClose = nBody + relE
									}
								}
								break
							}
						}
					}
				}
				if scanSlice[scanAfter] == '`' {
					j := scanAfter
					for j < len(scanSlice) && scanSlice[j] == '`' {
						j++
					}
					if j == len(p.buf) && !eof {
						needMoreAfter = true
						break
					}
					if j-scanAfter == p.inlineTickLen {
						foundAfterClose = j
						break
					}
					scanAfter = j
					continue
				}
				scanAfter++
			}
			if foundAfterClose >= 0 {
				*out = p.appendText(*out, p.buf[:foundAfterClose])
				p.buf = p.buf[foundAfterClose:]
				p.inInlineCode = false
				p.inlineTickLen = 0
				return true
			}
			if (needMoreAfter || (!hasNL && !eof)) && len(p.buf) < maxToolTagBufferBytes {
				return false
			}
			// Line ended (or EOF / cap) with NO matching closing backtick after the tool tag:
			// exit inline code mode so the main loop parses and executes the real tool call.
			p.inInlineCode = false
			p.inlineTickLen = 0
			return true
		}

		if hasNL {
			*out = p.appendText(*out, p.buf[:lineEnd+1])
			p.buf = p.buf[lineEnd+1:]
			p.inInlineCode = false
			p.inlineTickLen = 0
			return true
		}

		if eof {
			*out = p.appendText(*out, p.buf)
			p.buf = nil
			p.inInlineCode = false
			p.inlineTickLen = 0
			return true
		}

		// Stream safe prose live while holding any partial tool tag suffix (e.g. "<client_",
		// "<tool_ca", "<antml:inv") or incomplete trailing UTF-8 sequence.
		hold := longestAnyToolTagSuffix(p.buf)
		if u := trailingIncompleteUTF8(p.buf); u > hold {
			hold = u
		}
		emitLen := len(p.buf) - hold
		if emitLen <= 0 {
			return false
		}
		emitLen -= trailingIncompleteUTF8(p.buf[:emitLen])
		if emitLen <= 0 {
			return false
		}
		*out = p.appendText(*out, p.buf[:emitLen])
		p.buf = p.buf[emitLen:]
		return false
	}
	return true
}

func findInlineCodeClose(b []byte, tickLen int) int {
	for i := tickLen; i < len(b); i++ {
		if b[i] == '\n' {
			return -1
		}
		if b[i] == '`' {
			j := i
			for j < len(b) && b[j] == '`' {
				j++
			}
			if j-i == tickLen {
				return j
			}
			i = j - 1
		}
	}
	return -1
}

func parseFencedXMLToolBlock(raw string, decls []ToolDecl) ([]ParsedToolCall, bool) {
	rest := strings.TrimSpace(raw)
	if rest == "" || rest[0] != '<' {
		return nil, false
	}

	var allCalls []ParsedToolCall
	for len(rest) > 0 {
		if rest[0] != '<' {
			allCalls = nil
			break
		}
		restBytes := []byte(rest)
		idx, tagIdx := findEarliestOpenToolTag(restBytes)
		if idx != 0 || tagIdx < 0 {
			allCalls = nil
			break
		}
		tag := supportedToolTags[tagIdx]
		pLen := len(tag.openPrefix)
		if len(restBytes) <= pLen {
			allCalls = nil
			break
		}
		next := restBytes[pLen]
		isSlashSelfClose := next == '/' && pLen+1 < len(restBytes) && restBytes[pLen+1] == '>'
		if next != '>' && !isSlashSelfClose && !isXMLSpace(next) {
			allCalls = nil
			break
		}
		afterHdr, selfClosed, st := scanToolOpenTagHeader(restBytes, tag)
		if st != 2 {
			allCalls = nil
			break
		}
		openHeader := rest[:afterHdr]

		// Strip the opening tag BEFORE calling findClosingToolTag so isLikelyJSONObjectStart
		// and scanJSONObject properly protect string-embedded closing tags inside JSON args.
		var target string
		var remBytes []byte
		if selfClosed {
			if !tag.keepWrapper {
				allCalls = nil
				break
			}
			target = openHeader
			remBytes = restBytes[afterHdr:]
		} else {
			body := restBytes[afterHdr:]
			innerEnd, afterClose, ok := findClosingToolTag(body, tag.openPrefix, tag.closePrefix, decls)
			if !ok {
				allCalls = nil
				break
			}
			if tag.keepWrapper {
				closeRaw := string(body[innerEnd:afterClose])
				if closeRaw == "" {
					closeRaw = string(tag.closePrefix) + ">"
				}
				target = openHeader + string(body[:innerEnd]) + closeRaw
			} else {
				target = string(body[:innerEnd])
			}
			remBytes = body[afterClose:]
		}
		calls, parsedOK := ParseClientToolCalls(target, "", decls)
		if !parsedOK || len(calls) == 0 {
			allCalls = nil
			break
		}
		if !tag.proprietary && len(decls) > 0 {
			valid := true
			for i := range calls {
				canon, okName := ResolveToolName(decls, calls[i].Name)
				if !okName {
					valid = false
					break
				}
				calls[i].Name = canon
			}
			if !valid {
				allCalls = nil
				break
			}
		}
		allCalls = append(allCalls, calls...)

		for {
			trimmedRest, consumed, _ := stripStrayDriftClosingTags(remBytes)
			if !consumed {
				break
			}
			remBytes = trimmedRest
		}
		rest = strings.TrimSpace(string(remBytes))
	}

	if len(allCalls) > 0 {
		return allCalls, true
	}

	// Fallback for fenced <function_calls>/<invoke> blocks ONLY when no stray prose remains.
	if clean, calls := ExtractFallbackXMLInvokeCalls(strings.TrimSpace(raw), decls); len(calls) > 0 && strings.TrimSpace(clean) == "" {
		return calls, true
	}
	return nil, false
}

// consumeBareJSONCandidate evaluates a line-starting '{' or '[' inside p.buf.
func (p *StreamParser) consumeBareJSONCandidate(out *[]StreamSegment, bracePos int, eof bool) (consumed bool, needMore bool) {
	openCh := p.buf[bracePos]
	// Fast-reject non-JSON syntax after '{' or '[' + whitespace (e.g. Go blocks "{ x := 1 }" or markdown "[link]").
	for i := bracePos + 1; i < len(p.buf); i++ {
		c := p.buf[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			continue
		}
		if openCh == '{' && c != '"' && c != '}' {
			*out = p.appendText(*out, p.buf[:bracePos+1])
			p.buf = p.buf[bracePos+1:]
			return true, false
		}
		if openCh == '[' && c != '{' && c != ']' {
			*out = p.appendText(*out, p.buf[:bracePos+1])
			p.buf = p.buf[bracePos+1:]
			return true, false
		}
		break
	}

	var (
		endPos int
		closed bool
	)
	if openCh == '[' {
		endPos, closed, _ = scanJSONArray(p.buf, bracePos)
	} else {
		endPos, closed, _ = scanJSONObject(p.buf, bracePos)
	}
	if !closed {
		if !eof && len(p.buf)-bracePos < maxNonXMLCandidateBytes {
			return false, true
		}
		*out = p.appendText(*out, p.buf[:bracePos+1])
		p.buf = p.buf[bracePos+1:]
		return true, false
	}

	// Check whether prose immediately continues on the same line (e.g. `{"a":1} is an example`).
	rest := p.buf[endPos:]
	for len(rest) > 0 && (rest[0] == ' ' || rest[0] == '\t') {
		rest = rest[1:]
	}
	if len(rest) > 0 && rest[0] != '\r' && rest[0] != '\n' {
		*out = p.appendText(*out, p.buf[:endPos])
		p.buf = p.buf[endPos:]
		return true, false
	}
	if len(rest) == 0 && !eof {
		// Wait briefly for '\n' vs same-line prose ONLY if it isn't yet clear; actually if
		// parseFallbackToolJSONBlock already matches a declared caller tool cleanly, we still
		// check newline/EOF? Waiting only until newline or EOF avoids false positive on `{"name":"read_file",...} example`.
		// Exception: check if eof is false and len(rest) == 0: hold ONLY until next byte (`\n` or prose) or EOF!
		return false, true
	}

	candidate := string(p.buf[bracePos:endPos])
	if calls, matched := parseFallbackToolJSONBlock(candidate, p.decls); matched && len(calls) > 0 {
		for _, c := range calls {
			*out = append(*out, StreamSegment{Kind: SegmentToolCall, Call: c})
		}
		consumeTo := endPos
		if consumeTo < len(p.buf) && p.buf[consumeTo] == '\r' {
			consumeTo++
		}
		if consumeTo < len(p.buf) && p.buf[consumeTo] == '\n' {
			consumeTo++
		}
		p.buf = p.buf[consumeTo:]
		p.atLineStart = true
		p.activeListIndentCols = 0
		p.containerCtx = mdscan.ContainerContext{}
		p.resetPhysLine(mdscan.ContainerContext{})
		p.linePrefix.Reset()
		return true, false
	}

	*out = p.appendText(*out, p.buf[:endPos])
	p.buf = p.buf[endPos:]
	return true, false
}

func findEarliestCandidate(b []byte, atLineStart bool, containerCtx mdscan.ContainerContext, linePrefix *mdscan.LinePrefixTracker, detectJSON bool) streamCandidate {
	cand := streamCandidate{kind: candNone, offset: len(b) + 1}

	searchFrom := 0
	for searchFrom < len(b) {
		relIdx, tagIdx := findEarliestOpenToolTag(b[searchFrom:])
		if relIdx < 0 {
			break
		}
		xmlIdx := searchFrom + relIdx
		// Ignore `<client_tool_call>` inside a CommonMark 4+ column indented code line
		// (top-level, inside blockquote `>     `, or 4+ columns past active list indent).
		ignoreXML := false
		xmlLineStart := bytes.LastIndexByte(b[:xmlIdx], '\n') + 1
		ctxAtLine := containerCtxAtOffset(b, xmlLineStart, atLineStart, containerCtx, linePrefix.PrefixBytes())
		if xmlLineStart > 0 || atLineStart {
			ignoreXML = mdscan.IsIndentedCodeInContext(b[xmlLineStart:xmlIdx+1], ctxAtLine)
		} else if !linePrefix.SawNonWS() && linePrefix.LeadingCols() >= ctxAtLine.ListIndentCols+4 {
			ignoreXML = true
		} else {
			joined := make([]byte, 0, len(linePrefix.PrefixBytes())+xmlIdx+1)
			joined = append(joined, linePrefix.PrefixBytes()...)
			joined = append(joined, b[:xmlIdx+1]...)
			ignoreXML = mdscan.IsIndentedCodeInContext(joined, ctxAtLine)
		}
		if ignoreXML {
			nl := bytes.IndexByte(b[xmlIdx:], '\n')
			if nl < 0 {
				break
			}
			searchFrom = xmlIdx + nl + 1
			continue
		}
		cand = streamCandidate{
			kind:   candXMLTag,
			offset: xmlIdx,
			pos:    xmlIdx,
			tagIdx: tagIdx,
		}
		break
	}

	// Scan line starts inside b for markdown ``` / ~~~ fences (including list-item &
	// blockquote-indented fences such as `1. ```xml` or `> ```json`, ALWAYS even when
	// detectJSON==false) and bare '{'/'[' JSON when detectJSON.
	checkLine := func(lineStart int) (streamCandidate, bool) {
		if lineStart >= len(b) || lineStart >= cand.offset {
			return streamCandidate{}, false
		}
		ctxAtLine := containerCtxAtOffset(b, lineStart, atLineStart, containerCtx, linePrefix.PrefixBytes())
		leadCols, p := mdscan.LeadingColumns(b[lineStart:])
		p += lineStart
		rest, pfxLen, inCont, _ := mdscan.SkipContainerPrefixesWithListIndent(b[lineStart:], ctxAtLine.ListIndentCols)
		fp := lineStart + pfxLen
		if len(rest) >= 3 && ((rest[0] == '`' && rest[1] == '`' && rest[2] == '`') || (rest[0] == '~' && rest[1] == '~' && rest[2] == '~')) {
			// CommonMark: backtick fence info strings may not contain another '`'.
			// Ignore inline spans like "```example``` <client_tool_call>" so real tags aren't swallowed.
			if rest[0] == '`' {
				j := 0
				for j < len(rest) && rest[j] == '`' {
					j++
				}
				lineEnd := bytes.IndexByte(rest[j:], '\n')
				infoSlice := rest[j:]
				if lineEnd >= 0 {
					infoSlice = rest[j : j+lineEnd]
				}
				if bytes.IndexByte(infoSlice, '`') >= 0 {
					if detectJSON && !inCont && leadCols <= 3 && p < len(b) && (b[p] == '{' || b[p] == '[') {
						return streamCandidate{kind: candBareJSON, offset: lineStart, pos: p}, true
					}
					return streamCandidate{}, false
				}
			}
			return streamCandidate{kind: candFence, offset: lineStart, pos: fp}, true
		}
		// Never treat CommonMark 4+ column indented code blocks (`    {"name":"Bash"...}`)
		// as executable bare JSON tool calls.
		if detectJSON && !inCont && leadCols <= 3 && p < len(b) && (b[p] == '{' || b[p] == '[') {
			return streamCandidate{kind: candBareJSON, offset: lineStart, pos: p}, true
		}
		return streamCandidate{}, false
	}

	if atLineStart {
		if c, ok := checkLine(0); ok {
			cand = c
		}
	}
	for i := 0; i < len(b) && i < cand.offset; i++ {
		if b[i] == '\n' {
			if i+1 < len(b) {
				if c, ok := checkLine(i + 1); ok {
					cand = c
					break
				}
			}
		}
	}

	// Check for an earlier inline backtick code span before any other candidate (or even when
	// no XML tag has arrived yet) so arbitrarily long single-line spans split across chunks
	// (`...300B... <client_tool_call>...</client_tool_call>`) stay verbatim prose.
	btLimit := len(b)
	if cand.kind != candNone && cand.offset < btLimit {
		btLimit = cand.offset
	}
	scanPos := 0
	for scanPos < btLimit {
		rel := bytes.IndexByte(b[scanPos:btLimit], '`')
		if rel < 0 {
			break
		}
		bt := scanPos + rel
		tickEnd := bt
		for tickEnd < len(b) && b[tickEnd] == '`' {
			tickEnd++
		}
		// Check whether bt sits at the start of its line (or right after a Markdown list/blockquote prefix).
		lineStartOffset := bytes.LastIndexByte(b[:bt], '\n') + 1
		ctxAtLine := containerCtxAtOffset(b, lineStartOffset, atLineStart, containerCtx, linePrefix.PrefixBytes())
		isLineStart := false
		if lineStartOffset > 0 || atLineStart {
			lineSlice := b[lineStartOffset:]
			_, pfxLen, _, _ := mdscan.SkipContainerPrefixesWithListIndent(lineSlice, ctxAtLine.ListIndentCols)
			isLineStart = (lineStartOffset + pfxLen) == bt
			if !isLineStart && (tickEnd-bt >= 3 || tickEnd == len(b)) {
				allWS := true
				for _, ch := range lineSlice[:bt-lineStartOffset] {
					if ch != ' ' && ch != '\t' {
						allWS = false
						break
					}
				}
				if allWS {
					isLineStart = true
				}
			}
		}
		if isLineStart {
			// Skip only real 3+ backtick fence openers (no other '`' on the same line) or a
			// 1-2 backtick run at buffer end that could still become a split fence opener;
			// inline spans like "```<client_tool_call>...</client_tool_call>```" stay candInlineCode.
			if tickEnd-bt >= 3 {
				lineEnd := bytes.IndexByte(b[tickEnd:], '\n')
				infoSlice := b[tickEnd:]
				if lineEnd >= 0 {
					infoSlice = b[tickEnd : tickEnd+lineEnd]
				}
				if bytes.IndexByte(infoSlice, '`') < 0 {
					scanPos = tickEnd
					continue
				}
			} else if tickEnd == len(b) {
				scanPos = tickEnd
				continue
			}
		}
		return streamCandidate{kind: candInlineCode, offset: bt, pos: bt}
	}

	return cand
}

func findClosingFenceLine(b []byte, from int, fenceCh byte, minLen int, allowContainer bool, openIndentCols int, activeListIndentCols int, eof bool) (closeLineStart, afterClose int, ok bool) {
	if minLen < 3 {
		minLen = 3
	}
	pos := from
	for pos < len(b) {
		nl := bytes.IndexByte(b[pos:], '\n')
		if nl < 0 {
			if eof && isMatchingNonToolFenceCloseIndent(b[pos:], fenceCh, minLen, allowContainer, openIndentCols, activeListIndentCols) {
				return pos, len(b), true
			}
			return 0, 0, false
		}
		lineSlice := b[pos : pos+nl]
		if isMatchingNonToolFenceCloseIndent(lineSlice, fenceCh, minLen, allowContainer, openIndentCols, activeListIndentCols) {
			return pos, pos + nl + 1, true
		}
		pos += nl + 1
	}
	return 0, 0, false
}

func (p *StreamParser) safeHoldLen() int {
	hold := 0
	for _, tag := range supportedToolTags {
		if h := longestPrefixSuffix(p.buf, tag.openPrefix); h > hold {
			hold = h
		}
	}
	// Hold a partial line-start container/fence prefix (e.g. "1. ", "- ", "> ", "> ``",
	// or indented "  ``") whenever detectTools is active so split list/blockquote fences never break.
	lineStart := bytes.LastIndexByte(p.buf, '\n') + 1
	curLine := p.buf[lineStart:]
	if (lineStart > 0 || p.atLineStart) && isPartialContainerOrFenceLinePrefix(curLine) {
		if len(curLine) > hold {
			hold = len(curLine)
		}
	}
	// Also keep existing fallback for indented whitespace + partial fence markers >32 bytes.
	n := len(p.buf)
	i := n - 1
	if i >= 0 && (p.buf[i] == '`' || p.buf[i] == '~') {
		ch := p.buf[i]
		cnt := 0
		for i >= 0 && p.buf[i] == ch && cnt < 3 {
			cnt++
			i--
		}
	}
	for i >= 0 && (p.buf[i] == ' ' || p.buf[i] == '\t') {
		i--
	}
	if i < 0 {
		if p.atLineStart && n > hold {
			hold = n
		}
	} else if p.buf[i] == '\n' {
		tailHold := n - 1 - i
		if tailHold > hold {
			hold = tailHold
		}
	}
	// Hold a short unclosed inline backtick span on the current line (up to 256 bytes)
	// so a chunk split between "`" and "<client_tool_call>" never strips the opening tick.
	if len(curLine) <= 256 {
		pos := 0
		for pos < len(curLine) {
			rel := bytes.IndexByte(curLine[pos:], '`')
			if rel < 0 {
				break
			}
			openPos := pos + rel
			tickEnd := openPos
			for tickEnd < len(curLine) && curLine[tickEnd] == '`' {
				tickEnd++
			}
			tickLen := tickEnd - openPos
			closeRel := findInlineCodeClose(curLine[openPos:], tickLen)
			if closeRel < 0 {
				tailHold := len(curLine) - openPos
				if tailHold > hold {
					hold = tailHold
				}
				break
			}
			pos = openPos + closeRel
		}
	}
	if hold == 0 {
		hold = trailingIncompleteUTF8(p.buf)
	}
	return hold
}

func findEarliestOpenToolTag(b []byte) (int, int) {
	bestIdx := -1
	bestTag := -1
	bestLen := 0
	for i, tag := range supportedToolTags {
		if idx := bytes.Index(b, tag.openPrefix); idx >= 0 {
			if bestIdx < 0 || idx < bestIdx || (idx == bestIdx && len(tag.openPrefix) > bestLen) {
				bestIdx = idx
				bestTag = i
				bestLen = len(tag.openPrefix)
			}
		}
	}
	return bestIdx, bestTag
}

func isXMLSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
}

func findClosingToolTag(b []byte, openPrefix []byte, closePrefix []byte, decls []ToolDecl) (innerEnd int, afterTag int, ok bool) {
	pos := 0
	pLen := len(closePrefix)
	oLen := len(openPrefix)
	isOuterInvoke := bytes.EqualFold(openPrefix, []byte("<invoke")) || bytes.EqualFold(openPrefix, []byte("<antml:invoke"))
	sawXMLInvokeOrParam := isOuterInvoke
	invokeDepth := 0
	if isOuterInvoke {
		invokeDepth = 1
	}
	paramDepth := 0
	sawCompletePayload := false
	for pos < len(b) {
		if invokeDepth == 0 && paramDepth == 0 {
			if afterOpen, st := matchStreamTextParamOpenAt(b, pos); st == 1 {
				return 0, 0, false
			} else if st == 2 {
				closeIdx := findTextParamCloseByte(b, afterOpen)
				if closeIdx < 0 {
					return 0, 0, false
				}
				pos = closeIdx
				continue
			}
			if pos == 0 || b[pos-1] == '\n' {
				if bodyStart, st := matchStreamClientTextOpenAt(b, pos); st == 1 {
					return 0, 0, false
				} else if st == 2 {
					afterEnd, endSt := findStreamClientTextEnd(b, bodyStart, closePrefix)
					if endSt != 2 {
						return 0, 0, false
					}
					pos = afterEnd
					continue
				}
			}
		}
		if b[pos] == '<' {
			// Preserve existing hybrid-drift recovery strictly when a non-XML JSON payload
			// already completed outside any <invoke>/<parameter> block.
			if sawCompletePayload && !sawXMLInvokeOrParam && invokeDepth == 0 && paramDepth == 0 && pos > 0 {
				if oLen > 0 && pos+oLen < len(b) && bytes.EqualFold(b[pos:pos+oLen], openPrefix) {
					next := b[pos+oLen]
					if next == '>' || isXMLSpace(next) {
						return pos, pos, true
					}
				}
				if startsWithHybridXMLDriftBoundary(b[pos:]) {
					return pos, pos, true
				}
			}
			if after, selfClosed, st := matchNamedXMLOpenTagAt(b, pos, "parameter"); st == 1 {
				return 0, 0, false
			} else if st == 2 {
				sawXMLInvokeOrParam = true
				if !selfClosed {
					paramDepth++
				}
				pos = after
				continue
			}
			if paramDepth > 0 {
				if after, st := matchNamedXMLCloseTagAt(b, pos, "parameter"); st == 1 {
					return 0, 0, false
				} else if st == 2 {
					paramDepth--
					pos = after
					continue
				}
			}
			if paramDepth == 0 {
				if after, selfClosed, st := matchNamedXMLOpenTagAt(b, pos, "invoke"); st == 1 {
					return 0, 0, false
				} else if st == 2 {
					sawXMLInvokeOrParam = true
					if !selfClosed {
						invokeDepth++
					}
					pos = after
					continue
				}
			}
			if invokeDepth > 0 && paramDepth == 0 {
				if after, st := matchNamedXMLCloseTagAt(b, pos, "invoke"); st == 1 {
					return 0, 0, false
				} else if st == 2 {
					if isOuterInvoke && invokeDepth == 1 {
						return pos, after, true
					}
					invokeDepth--
					if invokeDepth == 0 {
						paramDepth = 0
					}
					pos = after
					continue
				}
			}
		}
		if !sawXMLInvokeOrParam && invokeDepth == 0 && paramDepth == 0 &&
			((b[pos] == '{' && isLikelyJSONObjectStart(b, pos)) || (b[pos] == '[' && isLikelyJSONArrayStart(b, pos))) {
			var (
				endPos        int
				closed        bool
				unclosedInStr bool
			)
			if b[pos] == '{' {
				endPos, closed, unclosedInStr = scanJSONObject(b, pos)
			} else {
				endPos, closed, unclosedInStr = scanJSONArray(b, pos)
			}
			if !closed {
				// If an unescaped inner double quote desynced naive JSON scanning, recover
				// immediately when a literal closing tag yields a cleanly repairable tool call
				// (stopping before any earlier sibling opening tag).
				if unclosedInStr {
					if litEnd, litAfter, litOK := findClosingToolTagLiteral(b[pos:], closePrefix); litOK {
						if oLen > 0 {
							if earlierOpen := findSiblingOpenTag(b[pos:pos+litEnd], openPrefix); earlierOpen >= 0 {
								candBeforeOpen := bytes.TrimSpace(b[:pos+earlierOpen])
								if isRepairableToolCallCandidate(candBeforeOpen) {
									if calls, okParse := ParseClientToolCalls(string(candBeforeOpen), "", decls); okParse && allParsedCallsWellFormed(calls) {
										return pos + earlierOpen, pos + earlierOpen, true
									}
								}
							}
						}
						trimmedCand := bytes.TrimSpace(b[:pos+litEnd])
						if isRepairableToolCallCandidate(trimmedCand) {
							if calls, okParse := ParseClientToolCalls(string(trimmedCand), "", decls); okParse && allParsedCallsWellFormed(calls) {
								return pos + litEnd, pos + litAfter, true
							}
						}
					}
				}
				return 0, 0, false
			}
			sawCompletePayload = true
			pos = endPos
			continue
		}
		if !isOuterInvoke && invokeDepth == 0 && paramDepth == 0 && pos+pLen <= len(b) && bytes.EqualFold(b[pos:pos+pLen], closePrefix) {
			j := pos + pLen
			for j < len(b) && isXMLSpace(b[j]) {
				j++
			}
			if j == len(b) {
				return 0, 0, false
			}
			if b[j] == '>' {
				return pos, j + 1, true
			}
		}
		pos++
	}
	return 0, 0, false
}

const maxNamedXMLOpenHeaderBytes = 2048

// matchStreamTextParamOpenAt strictly matches `<\s*text_param\s+(?:name|key)\s*=\s*["'][^"']+["']\s*>`
// within a 2048B header cap. status: 0=no match, 1=incomplete prefix at chunk EOF, 2=matched.
func matchStreamTextParamOpenAt(b []byte, pos int) (afterOpen int, status int) {
	if pos >= len(b) || b[pos] != '<' {
		return 0, 0
	}
	limit := pos + maxNamedXMLOpenHeaderBytes
	capped := false
	if limit <= len(b) {
		capped = true
	} else {
		limit = len(b)
	}
	eofSt := func() int {
		if capped {
			return 0
		}
		return 1
	}
	foldLower := func(c byte) byte {
		if c >= 'A' && c <= 'Z' {
			return c + ('a' - 'A')
		}
		return c
	}
	matchLit := func(idx int, lit string) (int, int) {
		for k := 0; k < len(lit); k++ {
			if idx+k >= limit {
				return 0, eofSt()
			}
			if foldLower(b[idx+k]) != lit[k] {
				return 0, 0
			}
		}
		return idx + len(lit), 2
	}

	i := pos + 1
	for i < limit && isXMLSpace(b[i]) {
		i++
	}
	if i >= limit {
		return 0, eofSt()
	}
	var st int
	if i, st = matchLit(i, "text_param"); st != 2 {
		return 0, st
	}
	if i >= limit {
		return 0, eofSt()
	}
	if !isXMLSpace(b[i]) {
		return 0, 0
	}
	for i < limit && isXMLSpace(b[i]) {
		i++
	}
	if i >= limit {
		return 0, eofSt()
	}
	if foldLower(b[i]) == 'n' {
		if i, st = matchLit(i, "name"); st != 2 {
			return 0, st
		}
	} else if foldLower(b[i]) == 'k' {
		if i, st = matchLit(i, "key"); st != 2 {
			return 0, st
		}
	} else {
		return 0, 0
	}
	for i < limit && isXMLSpace(b[i]) {
		i++
	}
	if i >= limit {
		return 0, eofSt()
	}
	if b[i] != '=' {
		return 0, 0
	}
	i++
	for i < limit && isXMLSpace(b[i]) {
		i++
	}
	if i >= limit {
		return 0, eofSt()
	}
	if b[i] != '"' && b[i] != '\'' {
		return 0, 0
	}
	q := b[i]
	i++
	kStart := i
	for i < limit && b[i] != q {
		i++
	}
	if i >= limit {
		return 0, eofSt()
	}
	if len(bytes.TrimSpace(b[kStart:i])) == 0 {
		return 0, 0
	}
	i++
	for i < limit && isXMLSpace(b[i]) {
		i++
	}
	if i >= limit {
		return 0, eofSt()
	}
	if b[i] != '>' {
		return 0, 0
	}
	return i + 1, 2
}

// matchStreamClientTextOpenAt strictly matches `[ \t]*CLIENT_TOOL_TEXT[ \t]+(?:key[ \t]*=[ \t]*)?[A-Za-z0-9_.\-]+[ \t]*\r?\n`
// at a line start. status: 0=no match, 1=incomplete prefix at chunk EOF, 2=matched.
func matchStreamClientTextOpenAt(b []byte, pos int) (bodyStart int, status int) {
	q := pos
	for q < len(b) && (b[q] == ' ' || b[q] == '\t') {
		q++
	}
	if q >= len(b) {
		return 0, 1
	}
	const kw = "CLIENT_TOOL_TEXT"
	if len(b)-q < len(kw) {
		if bytes.HasPrefix([]byte(kw), b[q:]) {
			return 0, 1
		}
		return 0, 0
	}
	if !bytes.HasPrefix(b[q:], []byte(kw)) {
		return 0, 0
	}
	i := q + len(kw)
	if i >= len(b) {
		return 0, 1
	}
	if b[i] != ' ' && b[i] != '\t' {
		return 0, 0
	}
	for i < len(b) && (b[i] == ' ' || b[i] == '\t') {
		i++
	}
	if i >= len(b) {
		return 0, 1
	}
	// Handle optional `key=` prefix cleanly across chunk boundaries.
	if bytes.HasPrefix(b[i:], []byte("key")) {
		j := i + 3
		for j < len(b) && (b[j] == ' ' || b[j] == '\t') {
			j++
		}
		if j >= len(b) {
			return 0, 1
		}
		if b[j] == '=' {
			j++
			for j < len(b) && (b[j] == ' ' || b[j] == '\t') {
				j++
			}
			if j >= len(b) {
				return 0, 1
			}
			i = j
		}
	} else if len(b)-i < 3 && bytes.HasPrefix([]byte("key"), b[i:]) {
		return 0, 1
	}
	isKeyCh := func(c byte) bool {
		return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '-'
	}
	kStart := i
	for i < len(b) && isKeyCh(b[i]) {
		i++
	}
	if i == kStart {
		return 0, 0
	}
	if i-kStart > 256 {
		return 0, 0
	}
	if i >= len(b) {
		return 0, 1
	}
	for i < len(b) && (b[i] == ' ' || b[i] == '\t') {
		i++
	}
	if i >= len(b) {
		return 0, 1
	}
	if b[i] == '\r' {
		i++
		if i >= len(b) {
			return 0, 1
		}
	}
	if b[i] != '\n' {
		return 0, 0
	}
	return i + 1, 2
}

// findStreamClientTextEnd locates a line-anchored `END_CLIENT_TOOL_TEXT` terminator
// (at bodyStart for empty bodies, or preceded by `\n[ \t]*`, and followed by
// `[ \t]*(?:\r\n|\n|<closePrefix\s*>)`).
// status: 1=wait for more bytes, 2=matched ending at afterEnd.
func findStreamClientTextEnd(b []byte, bodyStart int, closePrefix []byte) (afterEnd int, status int) {
	const endKW = "END_CLIENT_TOOL_TEXT"
	checkLine := func(lineStart int) (int, int, bool) {
		q := lineStart
		for q < len(b) && (b[q] == ' ' || b[q] == '\t') {
			q++
		}
		if q >= len(b) {
			return 0, 1, true
		}
		if len(b)-q < len(endKW) {
			if bytes.HasPrefix([]byte(endKW), b[q:]) {
				return 0, 1, true
			}
			return 0, 0, false
		}
		if !bytes.HasPrefix(b[q:], []byte(endKW)) {
			return 0, 0, false
		}
		j := q + len(endKW)
		for j < len(b) && (b[j] == ' ' || b[j] == '\t') {
			j++
		}
		if j >= len(b) {
			return 0, 1, true
		}
		if b[j] == '\n' {
			return j, 2, true
		}
		if b[j] == '\r' {
			if j+1 >= len(b) {
				return 0, 1, true
			}
			if b[j+1] == '\n' {
				return j, 2, true
			}
			return 0, 0, false
		}
		if len(closePrefix) > 0 {
			if len(b)-j < len(closePrefix) {
				if bytes.EqualFold(b[j:], closePrefix[:len(b)-j]) {
					return 0, 1, true
				}
				return 0, 0, false
			}
			if bytes.EqualFold(b[j:j+len(closePrefix)], closePrefix) {
				k := j + len(closePrefix)
				for k < len(b) && isXMLSpace(b[k]) {
					k++
				}
				if k >= len(b) {
					return 0, 1, true
				}
				if b[k] == '>' {
					return j, 2, true
				}
			}
		}
		return 0, 0, false
	}

	if end, st, done := checkLine(bodyStart); done {
		return end, st
	}
	pos := bodyStart
	for pos < len(b) {
		rel := bytes.IndexByte(b[pos:], '\n')
		if rel < 0 {
			return 0, 1
		}
		nlPos := pos + rel
		if end, st, done := checkLine(nlPos + 1); done {
			return end, st
		}
		pos = nlPos + 1
	}
	return 0, 1
}

func isXMLTagNameByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}

func isXMLAttrNameStartByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == ':'
}

func isXMLAttrNameByte(c byte) bool {
	return isXMLAttrNameStartByte(c) || (c >= '0' && c <= '9') || c == '.' || c == '-'
}

// scanNamedXMLOpenTagAt strictly parses `<(?:ns:)?localName ... name="..." ...>` (or `/>`)
// using XML 1.0 attribute rules (no regex `[^>]*` truncation, exact `name` attribute boundary,
// no duplicate `name`, no literal `<` inside quoted attribute values, and 2048B header cap).
// status: 0=no match, 1=incomplete header at chunk boundary, 2=matched.
func scanNamedXMLOpenTagAt(b []byte, pos int, localName string) (afterTag int, nameAttr string, selfClosed bool, status int) {
	if pos >= len(b) || b[pos] != '<' {
		return 0, "", false, 0
	}
	limit := pos + maxNamedXMLOpenHeaderBytes
	if limit > len(b) {
		limit = len(b)
	}
	capped := pos+maxNamedXMLOpenHeaderBytes <= len(b)
	checkEOFOrCap := func(idx int) int {
		if idx >= limit {
			if capped {
				return 0
			}
			return 1
		}
		return -1
	}

	i := pos + 1
	for i < limit && isXMLSpace(b[i]) {
		i++
	}
	if st := checkEOFOrCap(i); st >= 0 {
		return 0, "", false, st
	}
	if b[i] == '/' {
		return 0, "", false, 0
	}
	nameStart := i
	colonIdx := -1
	for i < limit && (isXMLTagNameByte(b[i]) || b[i] == ':') {
		if b[i] == ':' {
			if colonIdx >= 0 || i == nameStart {
				return 0, "", false, 0
			}
			colonIdx = i
		}
		i++
	}
	rawFull := strings.ToLower(string(b[nameStart:i]))
	rawName := rawFull
	if colonIdx >= 0 {
		rawName = strings.ToLower(string(b[colonIdx+1 : i]))
	}
	if i >= limit {
		if capped {
			return 0, "", false, 0
		}
		if rawFull == "" {
			return 0, "", false, 1
		}
		if colonIdx >= 0 {
			if rawName == "" || strings.HasPrefix(localName, rawName) {
				return 0, "", false, 1
			}
			return 0, "", false, 0
		}
		// Partial bare localName (e.g. `<par`) or potential namespace prefix (`<antm`).
		return 0, "", false, 1
	}
	if rawName != localName || !isXMLSpace(b[i]) {
		return 0, "", false, 0
	}

	nameAttr = ""
	seenNameAttr := false
	for {
		for i < limit && isXMLSpace(b[i]) {
			i++
		}
		if st := checkEOFOrCap(i); st >= 0 {
			return 0, "", false, st
		}
		if b[i] == '/' {
			i++
			for i < limit && isXMLSpace(b[i]) {
				i++
			}
			if st := checkEOFOrCap(i); st >= 0 {
				return 0, "", false, st
			}
			if b[i] != '>' {
				return 0, "", false, 0
			}
			trimmedName := strings.TrimSpace(nameAttr)
			if trimmedName == "" {
				return 0, "", false, 0
			}
			return i + 1, trimmedName, true, 2
		}
		if b[i] == '>' {
			trimmedName := strings.TrimSpace(nameAttr)
			if trimmedName == "" {
				return 0, "", false, 0
			}
			return i + 1, trimmedName, false, 2
		}
		if !isXMLAttrNameStartByte(b[i]) {
			return 0, "", false, 0
		}
		attrStart := i
		for i < limit && isXMLAttrNameByte(b[i]) {
			i++
		}
		if st := checkEOFOrCap(i); st >= 0 {
			return 0, "", false, st
		}
		attrName := string(b[attrStart:i])
		for i < limit && isXMLSpace(b[i]) {
			i++
		}
		if st := checkEOFOrCap(i); st >= 0 {
			return 0, "", false, st
		}
		if b[i] != '=' {
			return 0, "", false, 0
		}
		i++
		for i < limit && isXMLSpace(b[i]) {
			i++
		}
		if st := checkEOFOrCap(i); st >= 0 {
			return 0, "", false, st
		}
		quote := b[i]
		if quote != '"' && quote != '\'' {
			return 0, "", false, 0
		}
		i++
		valStart := i
		for i < limit && b[i] != quote {
			// XML 1.0 §3.1 forbids literal '<' inside attribute values.
			if b[i] == '<' {
				return 0, "", false, 0
			}
			i++
		}
		if st := checkEOFOrCap(i); st >= 0 {
			return 0, "", false, st
		}
		val := string(b[valStart:i])
		i++
		if i < limit && !isXMLSpace(b[i]) && b[i] != '/' && b[i] != '>' {
			return 0, "", false, 0
		}
		if strings.EqualFold(attrName, "name") {
			if seenNameAttr {
				return 0, "", false, 0
			}
			seenNameAttr = true
			nameAttr = val
		}
	}
}

// scanToolOpenTagHeader strictly parses an opening tool tag header starting at b[0]
// with quote-aware XML 1.0 attribute rules and a 2048B header limit.
// status: 0=no match, 1=incomplete header at chunk boundary, 2=matched.
func scanToolOpenTagHeader(b []byte, tag toolTagPair) (afterTag int, selfClosed bool, status int) {
	pLen := len(tag.openPrefix)
	if len(b) < pLen {
		if bytes.EqualFold(tag.openPrefix[:len(b)], b) {
			return 0, false, 1
		}
		return 0, false, 0
	}
	if !bytes.EqualFold(b[:pLen], tag.openPrefix) {
		return 0, false, 0
	}
	if bytes.EqualFold(tag.openPrefix, []byte("<invoke")) || bytes.EqualFold(tag.openPrefix, []byte("<antml:invoke")) {
		after, _, sc, st := scanNamedXMLOpenTagAt(b, 0, "invoke")
		return after, sc, st
	}
	if len(b) == pLen {
		return 0, false, 1
	}
	next := b[pLen]
	if next == '>' {
		return pLen + 1, false, 2
	}
	if next == '/' {
		if len(b) == pLen+1 {
			return 0, false, 1
		}
		if b[pLen+1] == '>' {
			return pLen + 2, true, 2
		}
		return 0, false, 0
	}
	if !isXMLSpace(next) {
		return 0, false, 0
	}
	limit := maxOpenTagHeaderBytes
	if limit > len(b) {
		limit = len(b)
	}
	capped := maxOpenTagHeaderBytes <= len(b)
	checkEOFOrCap := func(idx int) int {
		if idx >= limit {
			if capped {
				return 0
			}
			return 1
		}
		return -1
	}
	i := pLen
	for {
		for i < limit && isXMLSpace(b[i]) {
			i++
		}
		if st := checkEOFOrCap(i); st >= 0 {
			return 0, false, st
		}
		if b[i] == '/' {
			i++
			for i < limit && isXMLSpace(b[i]) {
				i++
			}
			if st := checkEOFOrCap(i); st >= 0 {
				return 0, false, st
			}
			if b[i] != '>' {
				return 0, false, 0
			}
			return i + 1, true, 2
		}
		if b[i] == '>' {
			return i + 1, false, 2
		}
		if !isXMLAttrNameStartByte(b[i]) {
			return 0, false, 0
		}
		for i < limit && isXMLAttrNameByte(b[i]) {
			i++
		}
		if st := checkEOFOrCap(i); st >= 0 {
			return 0, false, st
		}
		for i < limit && isXMLSpace(b[i]) {
			i++
		}
		if st := checkEOFOrCap(i); st >= 0 {
			return 0, false, st
		}
		if b[i] != '=' {
			return 0, false, 0
		}
		i++
		for i < limit && isXMLSpace(b[i]) {
			i++
		}
		if st := checkEOFOrCap(i); st >= 0 {
			return 0, false, st
		}
		quote := b[i]
		if quote != '"' && quote != '\'' {
			return 0, false, 0
		}
		i++
		for i < limit && b[i] != quote {
			if b[i] == '<' {
				return 0, false, 0
			}
			i++
		}
		if st := checkEOFOrCap(i); st >= 0 {
			return 0, false, st
		}
		i++
		if i < limit && !isXMLSpace(b[i]) && b[i] != '/' && b[i] != '>' {
			return 0, false, 0
		}
	}
}

// matchNamedXMLOpenTagAt matches `<(?:ns:)?localName ... name="..." ...>` (or `/>`).
// status: 0=no match, 1=incomplete header at chunk boundary, 2=matched.
func matchNamedXMLOpenTagAt(b []byte, pos int, localName string) (afterTag int, selfClosed bool, status int) {
	after, _, selfClosed, st := scanNamedXMLOpenTagAt(b, pos, localName)
	return after, selfClosed, st
}

// matchNamedXMLCloseTagAt matches `</(?:ns:)?localName>`.
// status: 0=no match, 1=incomplete header at chunk boundary, 2=matched.
func matchNamedXMLCloseTagAt(b []byte, pos int, localName string) (afterTag int, status int) {
	if pos >= len(b) || b[pos] != '<' {
		return 0, 0
	}
	i := pos + 1
	for i < len(b) && isXMLSpace(b[i]) {
		i++
	}
	if i == len(b) {
		return 0, 1
	}
	if b[i] != '/' {
		return 0, 0
	}
	i++
	for i < len(b) && isXMLSpace(b[i]) {
		i++
	}
	if i == len(b) {
		return 0, 1
	}
	nameStart := i
	colonIdx := -1
	for i < len(b) && (isXMLTagNameByte(b[i]) || b[i] == ':') {
		if b[i] == ':' {
			if colonIdx >= 0 || i == nameStart {
				return 0, 0
			}
			colonIdx = i
		}
		i++
	}
	rawFull := strings.ToLower(string(b[nameStart:i]))
	rawName := rawFull
	if colonIdx >= 0 {
		rawName = strings.ToLower(string(b[colonIdx+1 : i]))
	}
	if i == len(b) {
		if rawFull == "" {
			return 0, 1
		}
		if colonIdx >= 0 {
			if rawName == "" || strings.HasPrefix(localName, rawName) {
				return 0, 1
			}
			return 0, 0
		}
		return 0, 1
	}
	if rawName != localName {
		return 0, 0
	}
	for i < len(b) && isXMLSpace(b[i]) {
		i++
	}
	if i == len(b) {
		return 0, 1
	}
	if b[i] == '>' {
		return i + 1, 2
	}
	return 0, 0
}

func isLikelyJSONArrayStart(b []byte, pos int) bool {
	if !hasJSONPayloadPreContext(b, pos) {
		return false
	}
	i := pos + 1
	for i < len(b) && isXMLSpace(b[i]) {
		i++
	}
	return i < len(b) && b[i] == '{'
}

func isRepairableToolCallCandidate(trimmed []byte) bool {
	if len(trimmed) == 0 {
		return false
	}
	last := trimmed[len(trimmed)-1]
	if last == '}' || last == ']' {
		return true
	}
	lc := bytes.ToLower(trimmed)
	return bytes.HasSuffix(lc, []byte("</arguments>")) ||
		bytes.HasSuffix(lc, []byte("</input>")) ||
		bytes.HasSuffix(lc, []byte("</parameters>"))
}

var hybridDriftClosingTags = [][]byte{
	[]byte("</parameter>"),
	[]byte("</antml:parameter>"),
	[]byte("</invoke>"),
	[]byte("</antml:invoke>"),
	[]byte("</function_calls>"),
	[]byte("</antml:function_calls>"),
}

func startsWithHybridXMLDriftBoundary(rest []byte) bool {
	for _, tag := range hybridDriftClosingTags {
		if len(rest) >= len(tag) && bytes.EqualFold(rest[:len(tag)], tag) {
			return true
		}
	}
	for _, open := range [][]byte{[]byte("<invoke"), []byte("<antml:invoke")} {
		if len(rest) > len(open) && bytes.EqualFold(rest[:len(open)], open) && isXMLSpace(rest[len(open)]) {
			return true
		}
	}
	return false
}

func hasStructuredToolPayloadHint(between []byte) bool {
	if len(between) == 0 {
		return false
	}
	if bytes.ContainsRune(between, '{') {
		return true
	}
	return hasXMLParamTagHint(between)
}

func hasXMLParamTagHint(between []byte) bool {
	if len(between) == 0 {
		return false
	}
	lb := bytes.ToLower(between)
	for _, hint := range [][]byte{
		[]byte("<parameter"),
		[]byte("<antml:parameter"),
		[]byte("<tool_name"),
		[]byte("<text_param"),
		[]byte("<name"),
		[]byte("<function_name"),
		[]byte("<arguments"),
		[]byte("<input"),
		[]byte("<parameters"),
		[]byte("<invoke"),
		[]byte("<antml:invoke"),
	} {
		if bytes.Contains(lb, hint) {
			return true
		}
	}
	return false
}

func isSelfClosingXMLTagHeader(header string) bool {
	if !strings.HasSuffix(header, ">") {
		return false
	}
	trimmed := strings.TrimRight(header[:len(header)-1], " \t\r\n")
	return strings.HasSuffix(trimmed, "/")
}

func startsTightFenceOpener(rest []byte) (isFence bool, needMore bool) {
	if len(rest) == 0 {
		return false, true
	}
	ch := rest[0]
	if ch != '`' && ch != '~' {
		return false, false
	}
	n := 0
	for n < len(rest) && rest[n] == ch {
		n++
	}
	if n < 3 {
		return false, n == len(rest)
	}
	if ch == '~' {
		return true, false
	}
	info := rest[n:]
	if nl := bytes.IndexByte(info, '\n'); nl >= 0 {
		return bytes.IndexByte(info[:nl], '`') < 0, false
	}
	if bytes.IndexByte(info, '`') >= 0 {
		return false, false
	}
	return true, len(rest) < 256
}

func (p *StreamParser) validateParsedXMLToolCalls(tag toolTagPair, calls []ParsedToolCall) ([]ParsedToolCall, bool) {
	if len(calls) == 0 {
		return nil, false
	}
	if !tag.proprietary && len(p.decls) > 0 {
		out := append([]ParsedToolCall(nil), calls...)
		for i := range out {
			canon, okName := ResolveToolName(p.decls, out[i].Name)
			if !okName {
				return nil, false
			}
			out[i].Name = canon
		}
		return out, true
	}
	return calls, true
}

func effectivePhysLinePrefix(pfx []byte, priorCtx mdscan.ContainerContext, truncated bool) []byte {
	if !truncated {
		return pfx
	}
	if len(pfx) == 0 {
		return []byte("x ")
	}
	return mdscan.ExtractContainerMarkerPrefix(pfx, priorCtx)
}

func (p *StreamParser) snapshotActiveTagLineState() {
	p.activeTagHadProse = p.physLineHadProse
	p.activeTagPriorCtx = p.physLinePriorCtx
	p.activeTagLineTruncated = p.physLineTruncated
	if len(p.physLineRaw) > 0 {
		p.activeTagLinePrefix = append([]byte(nil), p.physLineRaw...)
	} else {
		p.activeTagLinePrefix = nil
	}
}

func (p *StreamParser) clearActiveTagLineState() {
	p.activeTagHadProse = false
	p.activeTagLinePrefix = nil
	p.activeTagLineTruncated = false
	p.activeTagPriorCtx = mdscan.ContainerContext{}
}

func (p *StreamParser) appendPhysLineBytes(b []byte) {
	if len(b) == 0 {
		return
	}
	for _, ch := range b {
		if !isXMLSpace(ch) {
			p.physLineHadProse = true
			break
		}
	}
	const maxPhysLineCap = 4096
	if len(p.physLineRaw) < maxPhysLineCap {
		rem := maxPhysLineCap - len(p.physLineRaw)
		if len(b) < rem {
			p.physLineRaw = append(p.physLineRaw, b...)
		} else {
			p.physLineRaw = append(p.physLineRaw, b[:rem]...)
			if len(b) > rem {
				p.physLineTruncated = true
			}
		}
	} else {
		p.physLineTruncated = true
	}
}

func (p *StreamParser) resetPhysLine(priorCtx mdscan.ContainerContext) {
	p.physLinePriorCtx = priorCtx
	p.physLineRaw = p.physLineRaw[:0]
	p.physLineHadProse = false
	p.physLineTruncated = false
}

func closingLineHasBacktick(prefix []byte, openRaw, inner, closeRaw string) bool {
	if strings.IndexByte(inner, '\n') >= 0 {
		lastNL := strings.LastIndexByte(inner, '\n')
		return strings.IndexByte(inner[lastNL+1:], '`') >= 0
	}
	if strings.IndexByte(inner, '`') >= 0 || strings.IndexByte(openRaw, '`') >= 0 || strings.IndexByte(closeRaw, '`') >= 0 {
		return true
	}
	if lastNL := bytes.LastIndexByte(prefix, '\n'); lastNL >= 0 {
		return bytes.IndexByte(prefix[lastNL+1:], '`') >= 0
	}
	return bytes.IndexByte(prefix, '`') >= 0
}

type paramMaskRange struct {
	openStart int
	bodyStart int
	bodyEnd   int
}

func collectJSONStringLiteralSpans(s string, baseOff int) [][2]int {
	var spans [][2]int
	inStr := false
	esc := false
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inStr {
			if esc {
				esc = false
				continue
			}
			if c == '\\' {
				esc = true
				continue
			}
			if c == '"' {
				spans = append(spans, [2]int{baseOff + start, baseOff + i + 1})
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			start = i
		}
	}
	return spans
}

func (p *StreamParser) emitSynchronizedProse(out []StreamSegment, linePrefix []byte, priorCtx mdscan.ContainerContext, rawSpan []byte) []StreamSegment {
	if len(rawSpan) == 0 {
		return out
	}
	var ft mdscan.FenceTracker
	ft.SetContainerContext(priorCtx)
	full := make([]byte, 0, len(linePrefix)+len(rawSpan))
	full = append(full, linePrefix...)
	full = append(full, rawSpan...)
	pos := 0
	for pos < len(full) {
		nl := bytes.IndexByte(full[pos:], '\n')
		if nl < 0 {
			break
		}
		ft.FeedLine(string(full[pos : pos+nl+1]))
		pos += nl + 1
	}
	rem := full[pos:]
	wasInsideBeforeRem := ft.Inside()
	committedCtx := ft.ContainerCtx()
	probeFT := ft
	if len(rem) > 0 {
		probeFT.FeedLine(string(rem))
	}
	out = append(out, StreamSegment{
		Kind: SegmentTextDelta,
		Text: string(rawSpan),
	})
	p.containerCtx = committedCtx
	p.activeListIndentCols = committedCtx.ListIndentCols
	p.linePrefix.Reset()
	p.resetPhysLine(committedCtx)
	if len(rem) > 0 {
		p.linePrefix.FeedBytes(rem)
		p.appendPhysLineBytes(rem)
	}
	p.atLineStart = rawSpan[len(rawSpan)-1] == '\n'
	if open, fc, fl, oi, oc, sb, bc := probeFT.OpenFenceState(); open {
		p.containerCtx = oc
		p.activeListIndentCols = oc.ListIndentCols
		p.enterNonToolFence(fc, fl, oi, oc.HasContainer(), oc, !wasInsideBeforeRem && !p.atLineStart)
		p.nonToolSawBlank = sb
		p.nonToolBlankCtx = bc
	} else {
		p.inNonToolFence = false
		p.nonToolFenceIndentCols = 0
		p.nonToolAllowContainerClose = false
		p.nonToolFenceCtx = mdscan.ContainerContext{}
		p.nonToolBlankCtx = mdscan.ContainerContext{}
		p.nonToolSawBlank = false
		p.nonToolSkipCloseUntilNL = false
	}
	return out
}

func (p *StreamParser) handleUnparsedXMLToolTag(
	out []StreamSegment,
	tag toolTagPair,
	wasHadProse bool,
	linePfx []byte,
	priorCtx mdscan.ContainerContext,
	openRaw, inner, closeRaw string,
) []StreamSegment {
	maskedFence, maskedInline, inlineTail := inspectProseXMLClose(tag, linePfx, priorCtx, openRaw, inner, closeRaw, p.buf)
	if maskedFence {
		return p.emitSynchronizedProse(out, linePfx, priorCtx, []byte(openRaw+inner+closeRaw))
	}
	if maskedInline && inlineTail > 0 && inlineTail <= len(p.buf) {
		span := append([]byte(openRaw+inner+closeRaw), p.buf[:inlineTail]...)
		p.buf = p.buf[inlineTail:]
		return p.emitSynchronizedProse(out, linePfx, priorCtx, span)
	}
	if maskedInline {
		return p.emitSynchronizedProse(out, linePfx, priorCtx, []byte(openRaw+inner+closeRaw))
	}
	if !tag.proprietary {
		return p.emitSynchronizedProse(out, linePfx, priorCtx, []byte(openRaw+inner+closeRaw))
	}
	if wasHadProse && (!bytes.EqualFold(tag.openPrefix, []byte("<client_tool_call")) || findSiblingOpenTag([]byte(inner), tag.openPrefix) >= 0) {
		out = p.appendText(out, []byte(openRaw))
		requeue := make([]byte, 0, len(inner)+len(closeRaw)+len(p.buf))
		requeue = append(requeue, inner...)
		requeue = append(requeue, closeRaw...)
		requeue = append(requeue, p.buf...)
		p.buf = requeue
		return out
	}
	if !wasHadProse && bytes.EqualFold(tag.openPrefix, []byte("<client_tool_call")) && findSiblingOpenTag([]byte(inner), tag.openPrefix) >= 0 {
		out = p.appendText(out, []byte(openRaw))
		requeue := make([]byte, 0, len(inner)+len(closeRaw)+len(p.buf))
		requeue = append(requeue, inner...)
		requeue = append(requeue, closeRaw...)
		requeue = append(requeue, p.buf...)
		p.buf = requeue
		return out
	}
	return out
}

func inspectProseXMLClose(tag toolTagPair, linePrefix []byte, priorCtx mdscan.ContainerContext, openRaw, inner, closeRaw string, tailAfterClose []byte) (maskedInFence bool, maskedInInline bool, inlineTailBytes int) {
	fullLen := len(linePrefix) + len(openRaw) + len(inner) + len(closeRaw)
	tailEnd := len(tailAfterClose)
	if nl := bytes.IndexByte(tailAfterClose, '\n'); nl >= 0 {
		tailEnd = nl + 1
	}
	// Never let a backtick inside a later sibling tool call on the same line pair with an
	// earlier stray backtick and falsely mask the current call's closing tag (v079).
	if sibIdx, _ := findEarliestOpenToolTag(tailAfterClose[:tailEnd]); sibIdx >= 0 {
		tailEnd = sibIdx
	}
	var buf bytes.Buffer
	buf.Grow(fullLen + tailEnd)
	buf.Write(linePrefix)
	buf.WriteString(openRaw)
	buf.WriteString(inner)
	buf.WriteString(closeRaw)
	buf.Write(tailAfterClose[:tailEnd])
	text := buf.String()

	blockStart := len(linePrefix)
	innerStart := blockStart + len(openRaw)
	closeStart := innerStart + len(inner)
	checkOffs := []int{closeStart}

	var (
		paramMasks []paramMaskRange
		jsonMasks  [][2]int
	)
	trimmedInner := strings.TrimSpace(inner)
	isValidJSONInner := false
	if !tag.keepWrapper && len(trimmedInner) > 0 && (trimmedInner[0] == '{' || trimmedInner[0] == '[') {
		if _, okJSON := parseJSONToolEnvelopes(cleanJSONBlock(trimmedInner), "probe", nil, nil, false, false); okJSON {
			isValidJSONInner = true
			jsonMasks = collectJSONStringLiteralSpans(inner, innerStart)
		}
	}
	if !isValidJSONInner {
		if tag.keepWrapper {
			wrapped := openRaw + inner + closeRaw
			if invMatches := extractBalancedNamedTagBlocks(wrapped, "invoke"); len(invMatches) > 0 {
				for _, inv := range invMatches {
					if inv.bodyEnd > inv.bodyStart {
						checkOffs = append(checkOffs, blockStart+inv.bodyEnd)
					}
					for _, pm := range extractBalancedNamedTagBlocks(inv.body, "parameter") {
						checkOffs = append(checkOffs, blockStart+inv.bodyStart+pm.bodyEnd)
						paramMasks = append(paramMasks, paramMaskRange{
							openStart: blockStart + inv.bodyStart + pm.startIndex,
							bodyStart: blockStart + inv.bodyStart + pm.bodyStart,
							bodyEnd:   blockStart + inv.bodyStart + pm.bodyEnd,
						})
					}
				}
			}
		} else if invMatches := extractBalancedNamedTagBlocks(inner, "invoke"); len(invMatches) > 0 {
			for _, inv := range invMatches {
				if inv.bodyEnd > inv.bodyStart {
					checkOffs = append(checkOffs, innerStart+inv.bodyEnd)
				}
				for _, pm := range extractBalancedNamedTagBlocks(inv.body, "parameter") {
					checkOffs = append(checkOffs, innerStart+inv.bodyStart+pm.bodyEnd)
					paramMasks = append(paramMasks, paramMaskRange{
						openStart: innerStart + inv.bodyStart + pm.startIndex,
						bodyStart: innerStart + inv.bodyStart + pm.bodyStart,
						bodyEnd:   innerStart + inv.bodyStart + pm.bodyEnd,
					})
				}
			}
		} else {
			_, aStart, aEnd, okArgs := extractMatchingXMLArgsTagWithBounds(inner)
			outerInner := inner
			if okArgs && aStart >= 0 && aEnd > aStart && aEnd <= len(inner) {
				outerInner = inner[:aStart] + strings.Repeat(" ", aEnd-aStart) + inner[aEnd:]
			}
			if nameLoc := reToolName.FindStringSubmatchIndex(outerInner); len(nameLoc) == 4 {
				checkOffs = append(checkOffs, innerStart+nameLoc[3])
				if okArgs && aEnd > aStart {
					checkOffs = append(checkOffs, innerStart+aStart)
					// Check start of closing </arguments|input|parameters> tag inside inner.
					if relClose := strings.LastIndex(inner[aStart:aEnd], "</"); relClose >= 0 {
						checkOffs = append(checkOffs, innerStart+aStart+relClose)
					}
				}
			}
		}
	}

	var ft mdscan.FenceTracker
	ft.SetContainerContext(priorCtx)
	curPos := 0
	for curPos < len(text) {
		ls, ce, le := lineBoundsAt(text, curPos)
		wasInside := ft.Inside()
		inFence := ft.FeedLine(text[ls:le])
		lineCopy := []byte(text[ls:ce])
		if len(jsonMasks) > 0 {
			for _, jm := range jsonMasks {
				s, e := jm[0]-ls, jm[1]-ls
				if s < 0 {
					s = 0
				}
				if e > len(lineCopy) {
					e = len(lineCopy)
				}
				for i := s; i < e; i++ {
					lineCopy[i] = ' '
				}
			}
		}
		if len(paramMasks) > 0 {
			// Mask backticks inside parameter values opened on THIS same line so a single backtick
			// inside a value cannot pair across </parameter></invoke> with trailing prose; keep
			// cross-line values (openStart < ls) unmasked so spliced "`</parameter></invoke>`" is caught.
			for _, pm := range paramMasks {
				if pm.openStart < ls || pm.openStart >= le {
					continue
				}
				s, e := pm.bodyStart-ls, pm.bodyEnd-ls
				if s < 0 {
					s = 0
				}
				if e > len(lineCopy) {
					e = len(lineCopy)
				}
				for i := s; i < e; i++ {
					lineCopy[i] = ' '
				}
			}
		}
		inlineMarks := inlineBacktickRanges(string(lineCopy))
		for _, off := range checkOffs {
			if off < ls || off >= le {
				continue
			}
			if inFence {
				if !isValidJSONInner || off == closeStart {
					maskedInFence = true
				}
			} else if !wasInside {
				for _, r := range inlineMarks {
					if off-ls >= r[0] && off-ls < r[1] {
						maskedInInline = true
						if off == closeStart {
							if endTail := (ls + r[1]) - fullLen; endTail > inlineTailBytes {
								inlineTailBytes = endTail
							}
						}
						break
					}
				}
			}
		}
		curPos = le
	}
	return maskedInFence, maskedInInline, inlineTailBytes
}

func (p *StreamParser) clearDriftLineState() {
	p.driftLineAfterNL = false
	p.driftLineIndent = nil
	p.driftPriorCtx = mdscan.ContainerContext{}
}

func (p *StreamParser) applyStrayDriftCloseWS(wsBeforeTag, trimmedRest []byte) []byte {
	lastNL := bytes.LastIndexByte(wsBeforeTag, '\n')
	if lastNL < 0 {
		if p.driftLineAfterNL && len(wsBeforeTag) == 0 {
			if tightFence, _ := startsTightFenceOpener(trimmedRest); tightFence {
				indent := p.driftLineIndent
				p.containerCtx = p.driftPriorCtx
				p.activeListIndentCols = p.containerCtx.ListIndentCols
				p.linePrefix.Reset()
				p.resetPhysLine(p.driftPriorCtx)
				p.atLineStart = true
				p.clearDriftLineState()
				if len(indent) > 0 {
					next := make([]byte, 0, len(indent)+len(trimmedRest))
					next = append(next, indent...)
					next = append(next, trimmedRest...)
					return next
				}
				return trimmedRest
			}
			p.atLineStart = false
			return trimmedRest
		}
		p.clearDriftLineState()
		p.atLineStart = false
		return trimmedRest
	}
	// Process any intervening complete blank lines before updating containerCtx with the
	// actual leading indentation of the stripped closing tag line. Only allow atLineStart=true
	// when a fence opener sits tightly adjacent (`</function_calls>```go` or chained
	// `</invoke></function_calls>```go`), preserving v0.9.4 protection and container indent
	// while keeping spaced mid-line prose/tools at atLineStart=false.
	rem := wsBeforeTag[:lastNL]
	for len(rem) > 0 {
		nl := bytes.IndexByte(rem, '\n')
		var seg []byte
		if nl >= 0 {
			seg = rem[:nl]
			rem = rem[nl+1:]
		} else {
			seg = rem
			rem = nil
		}
		seg = bytes.TrimRight(seg, "\r")
		p.containerCtx = mdscan.UpdateContainerContext(p.containerCtx, seg)
	}
	indent := wsBeforeTag[lastNL+1:]
	priorCtx := p.containerCtx
	line := make([]byte, 0, len(indent)+1)
	line = append(line, indent...)
	line = append(line, '<')
	p.containerCtx = mdscan.UpdateContainerContext(p.containerCtx, line)
	p.activeListIndentCols = p.containerCtx.ListIndentCols
	p.linePrefix.Reset()
	p.resetPhysLine(priorCtx)
	notIndented := !mdscan.IsIndentedCodeInContext(line, priorCtx)
	if notIndented {
		p.driftLineAfterNL = true
		p.driftPriorCtx = priorCtx
		p.driftLineIndent = append(p.driftLineIndent[:0], indent...)
	} else {
		p.clearDriftLineState()
	}
	if tightFence, _ := startsTightFenceOpener(trimmedRest); tightFence && notIndented {
		savedIndent := append([]byte(nil), indent...)
		p.containerCtx = priorCtx
		p.activeListIndentCols = priorCtx.ListIndentCols
		p.clearDriftLineState()
		p.atLineStart = true
		if len(savedIndent) > 0 {
			next := make([]byte, 0, len(savedIndent)+len(trimmedRest))
			next = append(next, savedIndent...)
			next = append(next, trimmedRest...)
			return next
		}
		return trimmedRest
	}
	if len(indent) > 0 {
		p.linePrefix.FeedBytes(indent)
		p.appendPhysLineBytes(indent)
	}
	p.linePrefix.FeedBytes([]byte{'<'})
	p.appendPhysLineBytes([]byte{'<'})
	p.atLineStart = false
	return trimmedRest
}

func stripStrayDriftClosingTags(b []byte) (rest []byte, consumed bool, needMore bool) {
	rest, consumed, _, needMore = stripStrayDriftClosingTagsWithWS(b)
	return rest, consumed, needMore
}

func stripStrayDriftClosingTagsWithWS(b []byte) (rest []byte, consumed bool, wsBeforeTag []byte, needMore bool) {
	i := 0
	for i < len(b) && isXMLSpace(b[i]) {
		i++
	}
	ws := b[:i]
	if i >= len(b) {
		return b, false, ws, len(b) > 0
	}
	if b[i] != '<' {
		return b, false, nil, false
	}
	tail := b[i:]
	for _, tag := range hybridDriftClosingTags {
		if len(tail) >= len(tag) && bytes.EqualFold(tail[:len(tag)], tag) {
			return tail[len(tag):], true, ws, false
		}
		if len(tail) < len(tag) && bytes.EqualFold(tag[:len(tail)], tail) {
			return b, false, nil, true
		}
	}
	return b, false, nil, false
}

func findSiblingOpenTag(b []byte, openPrefix []byte) int {
	oLen := len(openPrefix)
	if oLen == 0 {
		return -1
	}
	for i := 0; i+oLen < len(b); i++ {
		if bytes.EqualFold(b[i:i+oLen], openPrefix) {
			next := b[i+oLen]
			if next == '>' || isXMLSpace(next) {
				return i
			}
		}
	}
	return -1
}

func bytesHasFoldAt(b []byte, pos int, prefix string) bool {
	if pos+len(prefix) > len(b) {
		return false
	}
	return strings.EqualFold(string(b[pos:pos+len(prefix)]), prefix)
}

// findTextParamCloseByte matches `<\s*/\s*text_param\s*>` (byte-level parity with
// parser.go:findTextParamCloseFrom) and returns the offset immediately after `>`.
func findTextParamCloseByte(b []byte, from int) int {
	pos := from
	for pos < len(b) {
		rel := bytes.IndexByte(b[pos:], '<')
		if rel < 0 {
			return -1
		}
		idx := pos + rel
		j := idx + 1
		for j < len(b) && isXMLSpace(b[j]) {
			j++
		}
		if j < len(b) && b[j] == '/' {
			j++
			for j < len(b) && isXMLSpace(b[j]) {
				j++
			}
			if j+len("text_param") <= len(b) && bytes.EqualFold(b[j:j+len("text_param")], []byte("text_param")) {
				j += len("text_param")
				for j < len(b) && isXMLSpace(b[j]) {
					j++
				}
				if j < len(b) && b[j] == '>' {
					return j + 1
				}
			}
		}
		pos = idx + 1
	}
	return -1
}

func findClosingToolTagLiteral(b []byte, closePrefix []byte) (innerEnd int, afterTag int, ok bool) {
	pos := 0
	pLen := len(closePrefix)
	for pos+pLen <= len(b) {
		if bytes.EqualFold(b[pos:pos+pLen], closePrefix) {
			j := pos + pLen
			for j < len(b) && isXMLSpace(b[j]) {
				j++
			}
			if j < len(b) && b[j] == '>' {
				return pos, j + 1, true
			}
			pos += pLen
			continue
		}
		pos++
	}
	return 0, 0, false
}

func hasStructuralToolEndSuffix(before []byte, keepWrapper bool) bool {
	trimmed := bytes.TrimRight(before, " \t\r\n")
	if len(trimmed) == 0 {
		return false
	}
	hasFoldSuffix := func(s []byte, suf string) bool {
		return len(s) >= len(suf) && bytes.EqualFold(s[len(s)-len(suf):], []byte(suf))
	}
	if keepWrapper {
		return hasFoldSuffix(trimmed, "</parameter>") ||
			hasFoldSuffix(trimmed, "</antml:parameter>") ||
			hasFoldSuffix(trimmed, "/>")
	}
	return hasFoldSuffix(trimmed, "</invoke>") ||
		hasFoldSuffix(trimmed, "</antml:invoke>") ||
		hasFoldSuffix(trimmed, "</arguments>") ||
		hasFoldSuffix(trimmed, "</input>") ||
		hasFoldSuffix(trimmed, "</parameters>") ||
		hasFoldSuffix(trimmed, "}") ||
		hasFoldSuffix(trimmed, "]")
}

func allParsedCallsWellFormed(calls []ParsedToolCall) bool {
	if len(calls) == 0 {
		return false
	}
	for _, c := range calls {
		if c.MalformedArgs {
			return false
		}
	}
	return true
}

// findClosingToolTagAtEOF chooses the closing tag occurrence at Flush/EOF when streaming
// depth tracking remained open (e.g. an unpaired literal `<parameter name="x">` inside a
// parameter body), maximizing within the first tool block group and checking all parsed calls.
func findClosingToolTagAtEOF(b []byte, openRaw string, tag toolTagPair, decls []ToolDecl) (innerEnd int, afterTag int, ok bool) {
	type cand struct {
		end   int
		after int
	}
	var cands []cand
	pos := 0
	pLen := len(tag.closePrefix)
	for pos+pLen <= len(b) {
		if bytes.EqualFold(b[pos:pos+pLen], tag.closePrefix) {
			j := pos + pLen
			for j < len(b) && isXMLSpace(b[j]) {
				j++
			}
			if j < len(b) && b[j] == '>' {
				cands = append(cands, cand{end: pos, after: j + 1})
				pos = j + 1
				continue
			}
			pos += pLen
			continue
		}
		pos++
	}
	if len(cands) == 0 {
		return 0, 0, false
	}
	if len(cands) == 1 {
		return cands[0].end, cands[0].after, true
	}
	lastInGroup := 0
	for lastInGroup+1 < len(cands) {
		between := b[cands[lastInGroup].after:cands[lastInGroup+1].end]
		if len(tag.openPrefix) > 0 && findSiblingOpenTag(between, tag.openPrefix) >= 0 {
			break
		}
		lastInGroup++
	}
	tried := make([]uint8, len(cands))
	candParsesLeft := 48
	tryCand := func(idx int) bool {
		if tried[idx] != 0 {
			return tried[idx] == 2
		}
		if candParsesLeft <= 0 {
			return false
		}
		candParsesLeft--
		c := cands[idx]
		parseTarget := string(b[:c.end])
		if tag.keepWrapper {
			parseTarget = openRaw + parseTarget + string(b[c.end:c.after])
		}
		calls, okParse := ParseClientToolCalls(parseTarget, "", decls)
		if okParse && allParsedCallsWellFormed(calls) {
			tried[idx] = 2
			return true
		}
		tried[idx] = 1
		return false
	}
	// Pass 1: maximize within the current tool block group on structural endings (head+tail window).
	if lastInGroup <= 24 {
		for idx := lastInGroup; idx >= 0 && candParsesLeft > 0; idx-- {
			if hasStructuralToolEndSuffix(b[:cands[idx].end], tag.keepWrapper) && tryCand(idx) {
				return cands[idx].end, cands[idx].after, true
			}
		}
	} else {
		for idx := lastInGroup; idx >= lastInGroup-11 && candParsesLeft > 0; idx-- {
			if hasStructuralToolEndSuffix(b[:cands[idx].end], tag.keepWrapper) && tryCand(idx) {
				return cands[idx].end, cands[idx].after, true
			}
		}
		for idx := 11; idx >= 0 && candParsesLeft > 0; idx-- {
			if hasStructuralToolEndSuffix(b[:cands[idx].end], tag.keepWrapper) && tryCand(idx) {
				return cands[idx].end, cands[idx].after, true
			}
		}
	}
	// Pass 2: maximize within the current tool block group on any valid parse (head+tail window).
	if lastInGroup <= 24 {
		for idx := lastInGroup; idx >= 0 && candParsesLeft > 0; idx-- {
			if tryCand(idx) {
				return cands[idx].end, cands[idx].after, true
			}
		}
	} else {
		for idx := lastInGroup; idx >= lastInGroup-11 && candParsesLeft > 0; idx-- {
			if tryCand(idx) {
				return cands[idx].end, cands[idx].after, true
			}
		}
		for idx := 11; idx >= 0 && candParsesLeft > 0; idx-- {
			if tryCand(idx) {
				return cands[idx].end, cands[idx].after, true
			}
		}
	}
	// Pass 3: extend across literal inner open prefixes; prefer the earliest candidate
	// whose remainder cleanly opens a sibling tool block (scanning past stray close tags in
	// prose with bounded probe budget), or the final candidate with no orphan close.
	siblingProbesLeft := 32
	hasVerifiedSiblingAfterCand := func(idx int) bool {
		if len(tag.openPrefix) == 0 || idx+1 >= len(cands) || siblingProbesLeft <= 0 {
			return false
		}
		rem := b[cands[idx].after:]
		for searchOff := 0; searchOff < len(rem) && siblingProbesLeft > 0; {
			sibRel := findSiblingOpenTag(rem[searchOff:], tag.openPrefix)
			if sibRel < 0 {
				break
			}
			sibStart := cands[idx].after + searchOff + sibRel
			searchOff += sibRel + len(tag.openPrefix)
			afterHdr, selfClosed, st := scanToolOpenTagHeader(b[sibStart:], tag)
			if st != 2 {
				continue
			}
			if selfClosed {
				if !tag.keepWrapper {
					continue
				}
				siblingProbesLeft--
				if calls, okP := ParseClientToolCalls(string(b[sibStart:sibStart+afterHdr]), "", decls); okP && allParsedCallsWellFormed(calls) {
					return true
				}
				continue
			}
			firstJ := idx + 1
			for firstJ < len(cands) && cands[firstJ].end < sibStart+afterHdr {
				firstJ++
			}
			limitJ := firstJ + 4
			if limitJ > len(cands) {
				limitJ = len(cands)
			}
			for j := firstJ; j < limitJ && siblingProbesLeft > 0; j++ {
				siblingProbesLeft--
				sibTarget := string(b[sibStart+afterHdr : cands[j].end])
				if tag.keepWrapper {
					sibTarget = string(b[sibStart:sibStart+afterHdr]) + sibTarget + string(b[cands[j].end:cands[j].after])
				}
				if calls, okP := ParseClientToolCalls(sibTarget, "", decls); okP && allParsedCallsWellFormed(calls) {
					return true
				}
			}
		}
		return false
	}
	for idx := lastInGroup + 1; idx < len(cands) && candParsesLeft > 1; idx++ {
		if hasStructuralToolEndSuffix(b[:cands[idx].end], tag.keepWrapper) && tryCand(idx) {
			remTrim := bytes.TrimLeft(b[cands[idx].after:], " \t\r\n")
			if (len(tag.openPrefix) > 0 && findSiblingOpenTag(remTrim, tag.openPrefix) == 0) || hasVerifiedSiblingAfterCand(idx) {
				return cands[idx].end, cands[idx].after, true
			}
		}
	}
	for idx := len(cands) - 1; idx > lastInGroup && candParsesLeft > 0; idx-- {
		if hasStructuralToolEndSuffix(b[:cands[idx].end], tag.keepWrapper) && tryCand(idx) {
			if _, _, hasMore := findClosingToolTagLiteral(b[cands[idx].after:], tag.closePrefix); !hasMore {
				return cands[idx].end, cands[idx].after, true
			}
		}
	}
	return cands[0].end, cands[0].after, true
}

func isLikelyJSONObjectStart(b []byte, braceIdx int) bool {
	return hasJSONPayloadPreContext(b, braceIdx)
}

func hasJSONPayloadPreContext(b []byte, idx int) bool {
	k := idx - 1
	for k >= 0 && isXMLSpace(b[k]) {
		k--
	}
	if k < 0 {
		return true
	}
	if b[k] == '[' && k >= 8 && bytes.EqualFold(b[k-8:k+1], []byte("<![CDATA[")) {
		return true
	}
	// Support fenced ```json blocks inside <client_tool_call> (e.g. ```json\n{...}\n```).
	if k >= 3 && bytes.EqualFold(b[k-3:k+1], []byte("json")) {
		j := k - 3
		ticks := 0
		for j > 0 && b[j-1] == '`' {
			j--
			ticks++
		}
		if ticks >= 3 {
			return true
		}
	}
	if b[k] == '`' && k >= 2 && b[k-1] == '`' && b[k-2] == '`' {
		return true
	}
	// Accept line-anchored END_CLIENT_TOOL_TEXT followed by newline whitespace before JSON.
	const endCT = "END_CLIENT_TOOL_TEXT"
	if k+1 >= len(endCT) && string(b[k+1-len(endCT):k+1]) == endCT {
		ws := b[k+1 : idx]
		nlIdx := bytes.IndexByte(ws, '\n')
		if nlIdx >= 0 {
			preNLOK := true
			for m := 0; m < nlIdx; m++ {
				if ws[m] == ' ' || ws[m] == '\t' {
					continue
				}
				if ws[m] == '\r' && m == nlIdx-1 {
					continue
				}
				preNLOK = false
				break
			}
			if preNLOK {
				p := k + 1 - len(endCT) - 1
				for p >= 0 && (b[p] == ' ' || b[p] == '\t') {
					p--
				}
				if p < 0 || b[p] == '\n' {
					return true
				}
			}
		}
	}
	if b[k] != '>' {
		return false
	}
	openIdx := bytes.LastIndexByte(b[:k], '<')
	if openIdx < 0 {
		return false
	}
	inner := b[openIdx+1 : k]
	for len(inner) > 0 && isXMLSpace(inner[0]) {
		inner = inner[1:]
	}
	for len(inner) > 0 && isXMLSpace(inner[len(inner)-1]) {
		inner = inner[:len(inner)-1]
	}
	if len(inner) == 0 {
		return false
	}
	if inner[0] == '/' {
		rest := inner[1:]
		for len(rest) > 0 && isXMLSpace(rest[0]) {
			rest = rest[1:]
		}
		return bytes.EqualFold(rest, []byte("text_param"))
	}
	if inner[len(inner)-1] == '/' {
		return false
	}
	for _, kw := range []string{"arguments", "input", "parameters"} {
		if len(inner) >= len(kw) && bytes.EqualFold(inner[:len(kw)], []byte(kw)) &&
			(len(inner) == len(kw) || isXMLSpace(inner[len(kw)])) {
			return true
		}
	}
	return false
}

func scanJSONArray(b []byte, start int) (nextPos int, closed bool, unclosedInStr bool) {
	depth := 0
	inStr := false
	esc := false
	for i := start; i < len(b); i++ {
		c := b[i]
		if inStr {
			if esc {
				esc = false
				continue
			}
			if c == '\\' {
				esc = true
				continue
			}
			if c == '"' {
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '[':
			depth++
		case ']':
			depth--
			if depth == 0 {
				return i + 1, true, false
			}
		}
	}
	return len(b), false, inStr
}

func scanJSONObject(b []byte, start int) (nextPos int, closed bool, unclosedInStr bool) {
	depth := 0
	inStr := false
	esc := false
	for i := start; i < len(b); i++ {
		c := b[i]
		if inStr {
			if esc {
				esc = false
				continue
			}
			if c == '\\' {
				esc = true
				continue
			}
			if c == '"' {
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i + 1, true, false
			}
		}
	}
	return len(b), false, inStr
}

func longestPrefixSuffix(data, pattern []byte) int {
	maxCheck := len(pattern) - 1
	if len(data) < maxCheck {
		maxCheck = len(data)
	}
	for k := maxCheck; k >= 1; k-- {
		if bytes.Equal(data[len(data)-k:], pattern[:k]) {
			return k
		}
	}
	return 0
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
