package claude

import (
	"regexp"
	"strings"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/claudestream"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickclean"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
)

// hijackPrefixHoldBytes bounds how much initial assistant prose is buffered on NON-streaming
// tool-enabled turns. Short pre-hijack chatter (e.g. "我来在云端创建这个动画文件...") and cloud tool
// refusal replies (< 1 KiB) stay buffered so 1-shot cold retries never leak prose.
//
// streamHijackHoldBytes bounds the much smaller STREAMING holdback: leading prose is held for at
// most stream_hijack_hold_ms (default 400ms) or 256 bytes, whichever comes first, so a cloud
// tool_start or soft refusal arriving right after a short preamble can still abort cleanly
// before anything is committed to the client. Prefixes that already look like a hijack/refusal
// keep holding (bounded by hijackPrefixMaxBytes) so the end-of-turn check can retry them.
//
// hijackPrefixMaxBytes is a hard ceiling (4 KiB) so long prose discussing error strings can
// never stay buffered indefinitely or trigger a false cloud-hijack retry.
const (
	hijackPrefixHoldBytes              = 1024
	streamHijackHoldBytes              = 256
	hijackPrefixMaxBytes               = 4096
	structuredOutputPreambleMaxBytes   = 600
	plainChatPreambleFastWeightedChars = 36
	plainChatPreambleMaxWeightedChars  = 260
)

var (
	plainChatToolPreambleRe = regexp.MustCompile(`(?i)(?:\blet\s+(?:me|us)\b|\blet's\b|\bi(?:'ll|\s+will|\s+am\s+going\s+to|\s+can|\s+should|\s+need\s+to)\s+(?:first\s+|quickly\s+|now\s+)?(?:check|run|execute|use|try|read|inspect|locate|find|search|list|look|open|verify|compute|calculate|evaluate|write|create|fetch|query|grep|scan|explore|test|see|get|grab|pull)\b|^(?:using|running|checking|searching|reading|inspecting|locating|finding|listing|executing|calculating|computing|opening|looking\s+(?:at|up|for|into))\b|(?:让我|我先|我来|我帮你|我为你|我给你|我直接|我用|我使用|我试|我尝试|我去|我查|我读|我看|我找|我搜|我算|我运行|我执行|我检查|这里我|先用|先帮|先查|先读|先看|先找|先搜|先运行|先执行|正在(?:检查|运行|执行|查询|读取|搜索|查找|计算|查看)|思路\s*[：:]|步骤\s*[：:]|方案\s*[：:])|\b(?:run_python|python|bash|shell|terminal|command|script|file_read|file_matches|folder_list|fdfind|ripgrep|workspace|code\s+execution|sandbox)\b)`)
	plainChatBulletListRe   = regexp.MustCompile(`^(?:[-*+]\s|\d+\.\s)`)
	plainChatParaBreakRe    = regexp.MustCompile(`\n\n\S|\n\s*` + "```")
)

func weightedGuardLen(text string) int {
	n := 0
	for _, r := range text {
		if (r >= 0x3000 && r <= 0x303f) ||
			(r >= 0x3400 && r <= 0x9fff) ||
			(r >= 0xf900 && r <= 0xfaff) ||
			(r >= 0xff00 && r <= 0xffef) {
			n += 3
		} else {
			n++
		}
	}
	return n
}

type streamSink interface {
	emitThinking(delta string) error
	emitText(delta string) error
	emitToolUse(call tools.ParsedToolCall) error
	hasCommittedTextOrTool() bool
}

// outboundStreamPipeline implements the deterministic single-direction outbound stream stages:
//
//	Raw Text Delta
//	  -> StreamParser (SegmentThinkingDelta | SegmentTextDelta | SegmentToolCall)
//	  -> QuickArtifactCleaner (strictly on SegmentTextDelta; never touches tool JSON args)
//	  -> AccountPIIRedactor (strictly strips pooled Quick account email/accountID/ARN)
//	  -> ProseStopMatcher (strictly on cleaned SegmentTextDelta; never misfires on Quick UI tags or tool JSON)
//	  -> HijackPrefixGuard / StructuredOutputPreambleGuard / PlainChatSandboxPreambleGuard
//	  -> ValidateAndFilterToolCall + SSE Sink
type outboundStreamPipeline struct {
	parser              *tools.StreamParser
	prose               *claudestream.ProseFilter
	piiRedactor         *quickclean.AccountPIIRedactor
	sink                streamSink
	decls               []tools.ToolDecl
	toolChoice          *tools.ToolChoiceSpec
	hasActiveTools      bool
	retriedCloudHijack  bool
	deferToolsForBanner bool
	suppressThinking    bool

	hijackGuardActive bool
	hijackPrefixBuf   strings.Builder
	streamHold        bool
	holdWindow        time.Duration
	holdDeadline      time.Time

	wantStructuredOutput          bool
	structuredPreambleGuardActive bool
	structuredPreambleBuf         strings.Builder
	droppedStructuredPreamble     bool

	plainChatGuardActive bool
	plainChatBuf         strings.Builder

	leadingProse strings.Builder

	queuedTools         []tools.ParsedToolCall
	emittedTools        int
	emittedToolIDs      map[string]struct{}
	emittedToolSigs     map[string]struct{}
	sawCleanedProseRune bool
	strippedQuickTags   int
	rewrittenQuickLinks int
}

func newOutboundStreamPipeline(
	parsed ParsedRequest,
	stripQuickArtifacts bool,
	hasActiveTools bool,
	retriedCloudHijack bool,
	emitLive bool,
	deferToolsForBanner bool,
	streamHoldWindow time.Duration,
	sink streamSink,
) *outboundStreamPipeline {
	return newOutboundStreamPipelineWithOptions(
		parsed,
		stripQuickArtifacts,
		hasActiveTools,
		retriedCloudHijack,
		emitLive,
		deferToolsForBanner,
		streamHoldWindow,
		false,
		nil,
		sink,
	)
}

func newOutboundStreamPipelineWithOptions(
	parsed ParsedRequest,
	stripQuickArtifacts bool,
	hasActiveTools bool,
	retriedCloudHijack bool,
	emitLive bool,
	deferToolsForBanner bool,
	streamHoldWindow time.Duration,
	guardPlainChatCloudSandbox bool,
	piiRedactor *quickclean.AccountPIIRedactor,
	sink streamSink,
) *outboundStreamPipeline {
	var cleaner *quickclean.Cleaner
	if stripQuickArtifacts {
		cleaner = quickclean.New()
	}
	var parserDecls []tools.ToolDecl
	if hasActiveTools {
		parserDecls = parsed.Raw.Tools
	}
	wantStructuredOutput := parsed.Raw.OutputConfig != nil && parsed.Raw.OutputConfig.Format != nil &&
		(strings.EqualFold(strings.TrimSpace(parsed.Raw.OutputConfig.Format.Type), "json_object") ||
			strings.EqualFold(strings.TrimSpace(parsed.Raw.OutputConfig.Format.Type), "json_schema"))
	hijackActive := hasActiveTools && !retriedCloudHijack && (!emitLive || streamHoldWindow > 0)
	structuredActive := wantStructuredOutput && !hijackActive
	plainChatActive := guardPlainChatCloudSandbox && !hasActiveTools && !retriedCloudHijack && !structuredActive && (!emitLive || streamHoldWindow > 0)

	return &outboundStreamPipeline{
		parser:                        tools.NewStreamParserForTools(parserDecls),
		prose:                         claudestream.NewProseFilter(cleaner, piiRedactor, parsed.Raw.StopSequences),
		piiRedactor:                   piiRedactor,
		sink:                          sink,
		decls:                         parsed.Raw.Tools,
		toolChoice:                    parsed.Raw.ToolChoice,
		hasActiveTools:                hasActiveTools,
		retriedCloudHijack:            retriedCloudHijack,
		deferToolsForBanner:           deferToolsForBanner,
		hijackGuardActive:             hijackActive,
		streamHold:                    emitLive,
		holdWindow:                    streamHoldWindow,
		wantStructuredOutput:          wantStructuredOutput,
		structuredPreambleGuardActive: structuredActive,
		plainChatGuardActive:          plainChatActive,
	}
}

// SetSuppressThinking configures whether inline <thinking> segments must be dropped without
// flushing buffered prose, stop-sequence lookahead tails, or holdback guards.
func (pl *outboundStreamPipeline) SetSuppressThinking(v bool) {
	if pl != nil {
		pl.suppressThinking = v
	}
}

func (pl *outboundStreamPipeline) StopSeqHit() bool {
	if pl == nil {
		return false
	}
	hit, _ := pl.prose.StopHit()
	return hit
}

func (pl *outboundStreamPipeline) MatchedStopSeq() string {
	if pl == nil {
		return ""
	}
	_, seq := pl.prose.StopHit()
	return seq
}
func (pl *outboundStreamPipeline) EmittedTools() int { return pl.emittedTools }
func (pl *outboundStreamPipeline) CapturedTools() int {
	if pl == nil {
		return 0
	}
	return pl.emittedTools + len(pl.queuedTools)
}
func (pl *outboundStreamPipeline) CleanerStats() (strippedTags, rewrittenLinks int) {
	return pl.strippedQuickTags, pl.rewrittenQuickLinks
}

func (pl *outboundStreamPipeline) HasBufferedVisibleText() bool {
	if pl == nil {
		return false
	}
	return len(pl.queuedTools) > 0 ||
		hasVisibleRunes(pl.hijackPrefixBuf.String()) ||
		hasVisibleRunes(pl.structuredPreambleBuf.String()) ||
		hasVisibleRunes(pl.plainChatBuf.String()) ||
		hasVisibleRunes(pl.prose.PendingTail())
}

// DiscardStructuredOutputPreambleOnCloudTool drops short conversational filler buffered ahead of
// an approved cloud attachment tool (e.g. `file_read_image` / `file_read_pdf`) on `json_object` /
// `json_schema` turns (both plain-chat and tool-enabled turns) so downstream `JSON.parse` receives pure JSON.
func (pl *outboundStreamPipeline) DiscardStructuredOutputPreambleOnCloudTool() bool {
	if pl == nil {
		return false
	}
	if pl.structuredPreambleGuardActive {
		combined := pl.structuredPreambleBuf.String()
		trimmed := strings.TrimLeft(combined, " \t\r\n")
		if trimmed == "" || strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") || strings.HasPrefix(trimmed, "```") {
			return false
		}
		pl.structuredPreambleBuf.Reset()
		pl.droppedStructuredPreamble = true
		return true
	}
	if pl.wantStructuredOutput && pl.hijackGuardActive && len(pl.queuedTools) == 0 && pl.emittedTools == 0 {
		combined := pl.hijackPrefixBuf.String()
		trimmed := strings.TrimLeft(combined, " \t\r\n")
		if trimmed == "" || strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") || strings.HasPrefix(trimmed, "```") {
			return false
		}
		pl.hijackPrefixBuf.Reset()
		return true
	}
	return false
}

// looksLikeHijackOrRefusal reports whether held prose already reads like a cloud-tool hijack
// apology or an upstream persona/protocol soft refusal, in which case it must keep holding.
func looksLikeHijackOrRefusal(text string) bool {
	return tools.IsLikelyCloudToolHijackReply(text) || tools.IsLikelySoftRefusal(text)
}

// HoldDeadline returns when the streaming holdback must be released, if one is pending.
func (pl *outboundStreamPipeline) HoldDeadline() (time.Time, bool) {
	if pl == nil || !pl.streamHold || pl.holdDeadline.IsZero() {
		return time.Time{}, false
	}
	if !pl.hijackGuardActive && !pl.plainChatGuardActive {
		return time.Time{}, false
	}
	return pl.holdDeadline, true
}

// ReleaseExpiredHold flushes held streaming prose once its deadline passed, unless the prefix
// already looks like a hijack/refusal (then it keeps holding up to hijackPrefixMaxBytes).
func (pl *outboundStreamPipeline) ReleaseExpiredHold(now time.Time) error {
	deadline, ok := pl.HoldDeadline()
	if !ok || now.Before(deadline) {
		return nil
	}
	if pl.plainChatGuardActive {
		pl.plainChatGuardActive = false
		pl.holdDeadline = time.Time{}
		buf := pl.plainChatBuf.String()
		pl.plainChatBuf.Reset()
		if buf != "" {
			return pl.emitProse(buf)
		}
		return nil
	}
	if looksLikeHijackOrRefusal(pl.hijackPrefixBuf.String()) {
		pl.holdDeadline = time.Time{}
		return nil
	}
	return pl.releaseHold(false)
}

// releaseHold disables the hijack guard and emits held prose followed by any caller tool calls
// queued while holding, preserving their original order. When triggeredByToolCall is true,
// leading cloud/device meta-preamble paragraphs are stripped before emitting prose.
func (pl *outboundStreamPipeline) releaseHold(triggeredByToolCall bool) error {
	pl.hijackGuardActive = false
	pl.holdDeadline = time.Time{}
	buffered := pl.hijackPrefixBuf.String()
	pl.hijackPrefixBuf.Reset()
	if triggeredByToolCall && buffered != "" {
		buffered = tools.DropEmptyMarkdownFences(buffered)
		if cleaned, dropped := tools.StripToolBridgeMetaPreambleParagraphs(buffered); dropped {
			buffered = cleaned
		}
	}
	if buffered != "" {
		if err := pl.emitProse(buffered); err != nil {
			return err
		}
	}
	if pl.deferToolsForBanner && pl.streamHold && !pl.sink.hasCommittedTextOrTool() {
		return nil
	}
	return pl.drainQueuedTools()
}

func (pl *outboundStreamPipeline) drainQueuedTools() error {
	if len(pl.queuedTools) == 0 {
		return nil
	}
	queued := pl.queuedTools
	pl.queuedTools = nil
	for _, call := range queued {
		if err := pl.emitValidatedTool(call); err != nil {
			return err
		}
	}
	return nil
}

// FlushBeforeThinking flushes all buffered preceding prose, stop-sequence lookahead tail,
// preamble/hijack holdback buffers, and queued tool calls strictly ahead of an upcoming
// thinking block so interleaved Text -> Thinking -> Text never reorders or merges across blocks.
func (pl *outboundStreamPipeline) FlushBeforeThinking() error {
	if pl == nil || pl.StopSeqHit() {
		return nil
	}
	if segRem := pl.prose.FlushSegmentCleanAndRedact(); segRem != "" {
		if ready, _, _ := pl.prose.FeedCleaned(segRem); ready != "" {
			if err := pl.deliverStoppedProse(ready); err != nil {
				return err
			}
		}
		if pl.StopSeqHit() {
			return nil
		}
	}
	if tail := pl.prose.FlushPendingStopTail(); tail != "" {
		if err := pl.deliverStoppedProse(tail); err != nil {
			return err
		}
	}
	if pl.structuredPreambleBuf.Len() > 0 {
		pl.structuredPreambleGuardActive = false
		sBuf := pl.structuredPreambleBuf.String()
		pl.structuredPreambleBuf.Reset()
		if pl.droppedStructuredPreamble {
			sBuf = strings.TrimLeft(sBuf, " \t\r\n")
			pl.droppedStructuredPreamble = false
		}
		if sBuf != "" {
			if err := pl.emitProse(sBuf); err != nil {
				return err
			}
		}
	}
	if pl.plainChatBuf.Len() > 0 {
		pl.plainChatGuardActive = false
		pl.holdDeadline = time.Time{}
		pBuf := pl.plainChatBuf.String()
		pl.plainChatBuf.Reset()
		if pBuf != "" {
			if err := pl.emitProse(pBuf); err != nil {
				return err
			}
		}
	}
	if pl.hijackGuardActive && pl.hijackPrefixBuf.Len() > 0 {
		if err := pl.releaseHold(false); err != nil {
			return err
		}
	}
	return pl.drainQueuedTools()
}

// leadingProseCaptureBytes bounds the emitted prose kept for post-commit soft refusal checks.
const leadingProseCaptureBytes = 4096

// emitProse forwards visible prose to the sink while capturing the leading bytes so a soft
// refusal that could not be retried (already committed) can still poison-mark the thread.
func (pl *outboundStreamPipeline) emitProse(text string) error {
	if text != "" && len(pl.queuedTools) > 0 {
		if err := pl.drainQueuedTools(); err != nil {
			return err
		}
	}
	if pl.hasActiveTools && pl.leadingProse.Len() < leadingProseCaptureBytes {
		pl.leadingProse.WriteString(text)
	}
	return pl.sink.emitText(text)
}

// CommittedSoftRefusal reports whether a tool-enabled turn delivered a persona/protocol soft
// refusal (and no caller tool) to the client; such a thread must not be reused for delta turns.
func (pl *outboundStreamPipeline) CommittedSoftRefusal() bool {
	if pl == nil || !pl.hasActiveTools || pl.emittedTools > 0 {
		return false
	}
	return tools.IsLikelySoftRefusal(pl.leadingProse.String())
}

func (pl *outboundStreamPipeline) emitValidatedTool(call tools.ParsedToolCall) error {
	validCall, keep, _ := tools.ValidateAndFilterToolCall(call, pl.decls, pl.toolChoice, pl.emittedTools)
	if !keep {
		return nil
	}
	// Record emitted tool identity/signature BEFORE PII redaction so end-of-turn Track B
	// merge reliably deduplicates against tools already emitted live by Track A.
	if pl.emittedToolIDs == nil {
		pl.emittedToolIDs = make(map[string]struct{}, 4)
	}
	if pl.emittedToolSigs == nil {
		pl.emittedToolSigs = make(map[string]struct{}, 4)
	}
	if call.ID != "" {
		pl.emittedToolIDs[call.ID] = struct{}{}
	}
	if validCall.ID != "" {
		pl.emittedToolIDs[validCall.ID] = struct{}{}
	}
	rawSig := strings.ToLower(strings.TrimSpace(validCall.Name)) + "\x00" + canonicalizeJSONForDigest(validCall.InputJSON)
	pl.emittedToolSigs[rawSig] = struct{}{}
	if pl.piiRedactor != nil && len(validCall.InputJSON) > 0 {
		validCall.InputJSON = pl.piiRedactor.RedactJSONValues(validCall.InputJSON)
		redSig := strings.ToLower(strings.TrimSpace(validCall.Name)) + "\x00" + canonicalizeJSONForDigest(validCall.InputJSON)
		pl.emittedToolSigs[redSig] = struct{}{}
	}
	pl.emittedTools++
	return pl.sink.emitToolUse(validCall)
}

// FeedText pushes one raw upstream text_delta / text_complete chunk through the pipeline.
func (pl *outboundStreamPipeline) FeedText(delta string) error {
	if pl == nil || delta == "" || pl.StopSeqHit() {
		return nil
	}
	segs, err := pl.parser.Feed(delta)
	if err != nil {
		return err
	}
	return pl.processSegments(segs)
}

func (pl *outboundStreamPipeline) processSegments(segs []tools.StreamSegment) error {
	for _, seg := range segs {
		if pl.StopSeqHit() {
			break
		}
		switch seg.Kind {
		case tools.SegmentThinkingDelta:
			if pl.suppressThinking {
				continue
			}
			if err := pl.FlushBeforeThinking(); err != nil {
				return err
			}
			if pl.StopSeqHit() {
				break
			}
			thinkDelta := pl.prose.FeedThinking(seg.Text)
			if thinkDelta != "" {
				if err := pl.sink.emitThinking(thinkDelta); err != nil {
					return err
				}
			}

		case tools.SegmentTextDelta:
			if tRem := pl.prose.FlushThinking(); tRem != "" {
				if err := pl.sink.emitThinking(tRem); err != nil {
					return err
				}
			}
			if ready, _, _ := pl.prose.FeedText(seg.Text); ready != "" {
				if err := pl.deliverStoppedProse(ready); err != nil {
					return err
				}
			}

		case tools.SegmentToolCall:
			if tRem := pl.prose.FlushThinking(); tRem != "" {
				if err := pl.sink.emitThinking(tRem); err != nil {
					return err
				}
			}
			// Flush any held partial-tag / partial-PII prose tail before emitting the tool call
			// so preceding text always stays strictly ahead of tool_use blocks (and remains visible
			// to StripToolBridgeMetaPreambleParagraphs during releaseHold(true)).
			if segRem := pl.prose.FlushSegmentCleanAndRedact(); segRem != "" {
				if ready, _, _ := pl.prose.FeedCleaned(segRem); ready != "" {
					if err := pl.deliverStoppedProse(ready); err != nil {
						return err
					}
				}
			}
			if pl.StopSeqHit() {
				break
			}
			if tail := pl.prose.FlushPendingStopTail(); tail != "" {
				if err := pl.deliverStoppedProse(tail); err != nil {
					return err
				}
			}
			if pl.hijackGuardActive {
				// A parsed caller tool call proves this is not a cloud hijack: stop holding for
				// both streaming and non-streaming turns and strip any cloud/device meta-preamble
				// paragraphs emitted before the call so Text1 -> ToolCall -> Text2 never reorders.
				if err := pl.releaseHold(true); err != nil {
					return err
				}
			}
			if pl.deferToolsForBanner && pl.streamHold && !pl.sink.hasCommittedTextOrTool() {
				pl.queuedTools = append(pl.queuedTools, seg.Call)
				continue
			}
			if err := pl.drainQueuedTools(); err != nil {
				return err
			}
			if err := pl.emitValidatedTool(seg.Call); err != nil {
				return err
			}
		}
	}
	return nil
}

func (pl *outboundStreamPipeline) deliverStoppedProse(text string) error {
	if text == "" {
		return nil
	}
	if hasVisibleRunes(text) {
		pl.sawCleanedProseRune = true
	}
	if pl.hijackGuardActive {
		if pl.streamHold && pl.hijackPrefixBuf.Len() == 0 {
			pl.holdDeadline = time.Now().Add(pl.holdWindow)
		}
		pl.hijackPrefixBuf.WriteString(text)
		holdLimit := hijackPrefixHoldBytes
		if pl.streamHold {
			holdLimit = streamHijackHoldBytes
		}
		if pl.hijackPrefixBuf.Len() >= holdLimit {
			// Release past the hold limit unless the prefix already matches a hijack/refusal,
			// and unconditionally release past 4 KiB so long prose quoting error messages never stalls.
			if pl.hijackPrefixBuf.Len() >= hijackPrefixMaxBytes || !looksLikeHijackOrRefusal(pl.hijackPrefixBuf.String()) {
				return pl.releaseHold(false)
			}
			pl.holdDeadline = time.Time{}
			return nil
		}
		if pl.streamHold {
			return pl.ReleaseExpiredHold(time.Now())
		}
		return nil
	}

	if pl.structuredPreambleGuardActive {
		pl.structuredPreambleBuf.WriteString(text)
		buf := pl.structuredPreambleBuf.String()
		trimmed := strings.TrimLeft(buf, " \t\r\n")
		if strings.HasPrefix(trimmed, "{") ||
			strings.HasPrefix(trimmed, "[") ||
			strings.HasPrefix(trimmed, "```") ||
			len(buf) >= structuredOutputPreambleMaxBytes {
			pl.structuredPreambleGuardActive = false
			pl.structuredPreambleBuf.Reset()
			out := buf
			if pl.droppedStructuredPreamble {
				out = trimmed
				pl.droppedStructuredPreamble = false
			}
			if out != "" {
				return pl.emitProse(out)
			}
		}
		return nil
	}

	if pl.plainChatGuardActive {
		if pl.streamHold && pl.plainChatBuf.Len() == 0 && pl.holdWindow > 0 {
			pl.holdDeadline = time.Now().Add(pl.holdWindow)
		}
		pl.plainChatBuf.WriteString(text)
		buf := pl.plainChatBuf.String()
		trimmed := strings.TrimLeft(buf, " \t\r\n")
		if trimmed == "" {
			return nil
		}
		// Immediate 0ms release for direct structured/code/heading/list answers.
		if strings.HasPrefix(trimmed, "```") ||
			strings.HasPrefix(trimmed, "#") ||
			strings.HasPrefix(trimmed, "{") ||
			strings.HasPrefix(trimmed, "[") ||
			strings.HasPrefix(trimmed, "|") ||
			plainChatBulletListRe.MatchString(trimmed) {
			pl.plainChatGuardActive = false
			pl.holdDeadline = time.Time{}
			pl.plainChatBuf.Reset()
			return pl.emitProse(buf)
		}
		wLen := weightedGuardLen(trimmed)
		hasToolCue := plainChatToolPreambleRe.MatchString(trimmed)
		if wLen >= plainChatPreambleMaxWeightedChars ||
			plainChatParaBreakRe.MatchString(trimmed) ||
			(!hasToolCue && wLen >= plainChatPreambleFastWeightedChars) {
			pl.plainChatGuardActive = false
			pl.holdDeadline = time.Time{}
			pl.plainChatBuf.Reset()
			return pl.emitProse(buf)
		}
		if pl.streamHold {
			return pl.ReleaseExpiredHold(time.Now())
		}
		return nil
	}

	return pl.emitProse(text)
}

// Flush drains all remaining parser/cleaner/stop-tail/hijack-guard state at end of turn,
// incorporating any Track B fallback caller tool calls when Track A emitted none.
func (pl *outboundStreamPipeline) Flush(fallbackNativeCalls []tools.ParsedToolCall) (truncatedTag bool, err error) {
	if !pl.StopSeqHit() {
		flushed, trunc := pl.parser.Flush()
		truncatedTag = trunc
		if err := pl.processSegments(flushed); err != nil {
			return truncatedTag, err
		}
		if tRem := pl.prose.FlushThinking(); tRem != "" {
			if err := pl.sink.emitThinking(tRem); err != nil {
				return truncatedTag, err
			}
		}
		if rem, _, _ := pl.prose.Flush(); rem != "" {
			if err := pl.deliverStoppedProse(rem); err != nil {
				return truncatedTag, err
			}
		}
	}
	if pl.StopSeqHit() {
		// Record cleaner/redactor drain and clear truncatedTag when an early stop_sequence
		// terminated the stream (even if a partial tag started before/at the stop sequence).
		truncatedTag = false
		_, _, _ = pl.prose.Flush()
	}

	pl.strippedQuickTags, pl.rewrittenQuickLinks = pl.prose.CleanerStats()

	if pl.structuredPreambleGuardActive || pl.structuredPreambleBuf.Len() > 0 {
		pl.structuredPreambleGuardActive = false
		sBuf := pl.structuredPreambleBuf.String()
		pl.structuredPreambleBuf.Reset()
		if pl.droppedStructuredPreamble {
			sBuf = strings.TrimLeft(sBuf, " \t\r\n")
			pl.droppedStructuredPreamble = false
		}
		if sBuf != "" {
			if err := pl.emitProse(sBuf); err != nil {
				return truncatedTag, err
			}
		}
	}

	if pl.plainChatGuardActive || pl.plainChatBuf.Len() > 0 {
		pl.plainChatGuardActive = false
		pBuf := pl.plainChatBuf.String()
		pl.plainChatBuf.Reset()
		if pBuf != "" {
			if err := pl.emitProse(pBuf); err != nil {
				return truncatedTag, err
			}
		}
	}

	pendingCalls := append([]tools.ParsedToolCall(nil), pl.queuedTools...)
	pl.queuedTools = nil
	buffered := pl.hijackPrefixBuf.String()
	pl.hijackPrefixBuf.Reset()
	pl.hijackGuardActive = false
	pl.holdDeadline = time.Time{}

	// If no tools were captured during streaming and the short turn stayed inside hijackPrefixBuf,
	// run batch fenced/XML fallback extractors for defense-in-depth.
	if pl.hasActiveTools && pl.emittedTools == 0 && len(pendingCalls) == 0 && strings.TrimSpace(buffered) != "" {
		if cleanFenced, ext := tools.ExtractFallbackFencedToolCalls(buffered, pl.decls); len(ext) > 0 {
			buffered = cleanFenced
			pendingCalls = append(pendingCalls, ext...)
		}
		if len(pendingCalls) == 0 && strings.TrimSpace(buffered) != "" {
			if cleanXML, ext := tools.ExtractFallbackXMLInvokeCalls(buffered, pl.decls); len(ext) > 0 {
				buffered = cleanXML
				pendingCalls = append(pendingCalls, ext...)
			}
		}
	}

	// Track B merge: preserve native caller-matching tool calls even when Track A also emitted
	// calls in the same turn, deduplicating by call ID and (name, canonical input) against BOTH
	// pending calls and tools already emitted live during streaming.
	if len(fallbackNativeCalls) > 0 {
		seenID := make(map[string]struct{}, len(pendingCalls)+len(pl.emittedToolIDs))
		seenSig := make(map[string]struct{}, len(pendingCalls)+len(pl.emittedToolSigs))
		for id := range pl.emittedToolIDs {
			seenID[id] = struct{}{}
		}
		for sig := range pl.emittedToolSigs {
			seenSig[sig] = struct{}{}
		}
		for _, c := range pendingCalls {
			if c.ID != "" {
				seenID[c.ID] = struct{}{}
			}
			seenSig[strings.ToLower(strings.TrimSpace(c.Name))+"\x00"+canonicalizeJSONForDigest(c.InputJSON)] = struct{}{}
		}
		for _, c := range fallbackNativeCalls {
			if c.ID != "" {
				if _, dup := seenID[c.ID]; dup {
					continue
				}
			}
			sig := strings.ToLower(strings.TrimSpace(c.Name)) + "\x00" + canonicalizeJSONForDigest(c.InputJSON)
			if _, dup := seenSig[sig]; dup {
				continue
			}
			if c.ID != "" {
				seenID[c.ID] = struct{}{}
			}
			seenSig[sig] = struct{}{}
			pendingCalls = append(pendingCalls, c)
		}
	}

	if pl.emittedTools > 0 || len(pendingCalls) > 0 {
		buffered = tools.DropEmptyMarkdownFences(buffered)
		if cleaned, dropped := tools.StripToolBridgeMetaPreambleParagraphs(buffered); dropped {
			buffered = cleaned
		}
	}

	// Cloud tool hijack / soft refusal prose check (triggers 1-shot cold retry when uncommitted and short).
	if pl.hasActiveTools &&
		pl.emittedTools == 0 &&
		len(pendingCalls) == 0 &&
		!pl.retriedCloudHijack &&
		!pl.sink.hasCommittedTextOrTool() &&
		len(buffered) <= hijackPrefixMaxBytes &&
		looksLikeHijackOrRefusal(buffered) {
		return truncatedTag, errCloudToolHijack
	}

	totalTools := pl.emittedTools + len(pendingCalls)
	if buffered != "" && (hasVisibleRunes(buffered) || (totalTools == 0 && !pl.sink.hasCommittedTextOrTool())) {
		if err := pl.emitProse(buffered); err != nil {
			return truncatedTag, err
		}
	}

	for _, call := range pendingCalls {
		if err := pl.emitValidatedTool(call); err != nil {
			return truncatedTag, err
		}
	}
	return truncatedTag, nil
}
