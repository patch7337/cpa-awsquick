package claude

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
)

// turnFrameHookForTest lets tests inject a panic into turn frame handling; always nil in production.
var turnFrameHookForTest atomic.Pointer[func(transport.Frame)]

// frameConn abstracts the WebSocket transport connection used by a single turnAttempt.
// *transport.Conn implements this directly; tests can inject an in-memory mock to exercise
// awaitFirstBusinessEvent, drainTurn, and runIntermediateChunk without opening sockets.
type frameConn interface {
	Send(msg any) error
	Events() <-chan transport.InboundEvent
	Alive() bool
	Close()
	DrainStaleFrames() (int, bool)
}

var _ frameConn = (*transport.Conn)(nil)

// priorThreadTracker is implemented by sockets that remember threads they previously served
// (*transport.Conn); used to drop late frames from a previous borrower on a shared socket.
type priorThreadTracker interface {
	IsPriorThread(id string) bool
}

var _ priorThreadTracker = (*transport.Conn)(nil)

// maxStaleFrameLogs bounds per-attempt logging of dropped foreign-thread frames.
const maxStaleFrameLogs = 5

// isForeignTaskStreamFrame reports whether a frame belongs to AWS Quick's `task_stream`
// scope when this turn is a standard cloud user-conversation (prevents background scheduled
// anchor runs on the same account's shared WS from leaking into normal chat turns).
func (a *turnAttempt) isForeignTaskStreamFrame(frame transport.Frame) bool {
	if a == nil || a.ts == nil || a.ts.isTaskLane {
		return false
	}
	scope := firstNonEmptyStr(
		extractStringField(frame.Payload, "scope"),
		extractStringField(frame.Raw, "scope"),
	)
	return strings.EqualFold(scope, "task_stream")
}

// isStaleThreadFrame reports whether a frame belongs to another thread:
//   - On Task Lane (`isTaskLane == true`) or for `scope == "task_stream"` frames, enforce strict
//     WHITELIST isolation against `a.plan.ThreadID` so background 23h scheduled anchor runs or
//     sibling concurrent `scheduled-*` threads on the same account never bleed into this turn.
//   - On normal cloud turns, drop frames tagged with any thread previously served by this socket.
func (a *turnAttempt) isStaleThreadFrame(frame transport.Frame) bool {
	ids := []string{
		frame.ThreadID,
		frame.SessionID,
		extractStringField(frame.Payload, "thread_id"),
		extractStringField(frame.Payload, "session_id"),
		extractStringField(frame.Payload, "root_session_id"),
	}
	own := strings.TrimSpace(a.plan.ThreadID)
	ownOutpost := ""
	if a.ts != nil {
		ownOutpost = a.ts.effectiveOutpostID()
	}
	// Reject account-level broadcasts explicitly belonging to a sibling thread, sibling virtual
	// outpost, or sibling `mcp__client_tools` native_outpost turn on the same account.
	if transport.IsForeignBroadcastFrame(frame, own, ownOutpost) {
		return true
	}
	scope := strings.ToLower(strings.TrimSpace(firstNonEmptyStr(extractStringField(frame.Payload, "scope"), extractStringField(frame.Raw, "scope"))))
	strictWhitelist := (a.ts != nil && a.ts.isTaskLane) || scope == "task_stream"
	if strictWhitelist && own != "" {
		hasAnyID := false
		for _, id := range ids {
			id = strings.TrimSpace(id)
			if id == "" {
				continue
			}
			hasAnyID = true
			if id == own {
				return false
			}
		}
		if hasAnyID || (scope == "task_stream" && (a.ts == nil || !a.ts.isTaskLane)) {
			return true
		}
	}
	tracker, ok := a.conn.(priorThreadTracker)
	if !ok || tracker == nil {
		return false
	}
	stale := false
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if id == own {
			return false
		}
		if tracker.IsPriorThread(id) {
			stale = true
		}
	}
	return stale
}

// graceTimer manages an optional, reusable post-completion or empty-response grace window
// shared across awaitFirstBusinessEvent, drainTurn, and runIntermediateChunk.
type graceTimer struct {
	t *time.Timer
}

func (g *graceTimer) arm(d time.Duration) {
	if d <= 0 {
		d = time.Millisecond
	}
	if g.t == nil {
		g.t = time.NewTimer(d)
		return
	}
	resetTimer(g.t, d)
}

func (g *graceTimer) stop() {
	if g.t == nil {
		return
	}
	if !g.t.Stop() {
		select {
		case <-g.t.C:
		default:
		}
	}
	g.t = nil
}

func (g *graceTimer) ch() <-chan time.Time {
	if g.t == nil {
		return nil
	}
	return g.t.C
}

func (g *graceTimer) active() bool {
	return g.t != nil
}

type frameLoopPhase uint8

const (
	phaseAwaitFirst frameLoopPhase = iota
	phaseDrainTurn
	phaseChunk
)

func (p frameLoopPhase) String() string {
	switch p {
	case phaseAwaitFirst:
		return "await_first"
	case phaseDrainTurn:
		return "mid_turn"
	case phaseChunk:
		return "during_chunk"
	default:
		return "turn"
	}
}

type framePreprocessResult struct {
	frameType         string
	handled           bool  // true if RPC/native tool or control-only frame was already handled
	handledRPC        bool  // true specifically when RPC/native tool handled
	emittedCallerTool bool  // true when a caller-matching native tool call was captured
	cloudHijack       bool  // true if tool_start/tool_arguments triggered a 1-shot cold retry for cloud-tool hijack
	cloudBlockErr     error // non-nil when allow_cloud_sandbox_tools=false hard-blocks a disallowed cloud tool
	approvalCapErr    error // non-nil when upstream exceeded max interactive approval requests in one turn
}

// preprocessInboundFrame applies the shared per-frame pipeline across all three WS loops:
// metrics counting, metadata capture (non-chunk phases), cloud-tool hijack guard,
// native tool / blocking RPC routing, and control-only frame filtering.
func (a *turnAttempt) preprocessInboundFrame(frame transport.Frame, phase frameLoopPhase, grace *graceTimer) framePreprocessResult {
	if hook := turnFrameHookForTest.Load(); hook != nil {
		(*hook)(frame)
	}
	if a.isForeignTaskStreamFrame(frame) {
		a.recordFrameEvent("foreign_task_stream_frame")
		if a.eventCounts["foreign_task_stream_frame"] <= maxStaleFrameLogs {
			a.ts.exec.logInfo(fmt.Sprintf("dropped foreign task_stream frame on cloud turn type=%s thread=%s", frame.Type, a.plan.ThreadID), nil)
		}
		return framePreprocessResult{frameType: strings.ToLower(strings.TrimSpace(frame.Type)), handled: true}
	}
	if a.isStaleThreadFrame(frame) {
		a.recordFrameEvent("stale_thread_frame")
		if a.eventCounts["stale_thread_frame"] <= maxStaleFrameLogs {
			a.ts.exec.logInfo(fmt.Sprintf("dropped stale frame from previous thread type=%s frame_thread=%s thread=%s", frame.Type, firstNonEmptyStr(frame.ThreadID, frame.SessionID), a.plan.ThreadID), nil)
		}
		return framePreprocessResult{frameType: strings.ToLower(strings.TrimSpace(frame.Type)), handled: true}
	}
	a.recordFrameEvent(frame.Type)
	if phase != phaseChunk {
		a.captureMetadata(frame)
	}
	ft := strings.ToLower(strings.TrimSpace(frame.Type))
	if (ft == "tool_complete" || ft == "tool_result") && phase != phaseChunk {
		a.recordRasterToolOutput(frame)
	}
	if (ft == "tool_start" || ft == "tool_arguments" || ft == "tool_arguments_edited" || ft == "tool_call_update" || ft == "tool_progress" || ft == "tool_complete" || ft == "tool_result") &&
		(phase != phaseChunk || (a.ts != nil && !a.ts.cfg.AllowCloudSandboxTools)) {
		if ft == "tool_start" && grace != nil {
			grace.stop()
		}
		if hijackTool, hijack, blockErr := a.evaluateCloudToolFrame(frame); hijack || blockErr != nil {
			where := "pre-commit"
			if phase == phaseDrainTurn {
				where = "mid-turn"
			} else if phase == phaseChunk {
				where = "during_chunk"
			}
			a.sendCancelGeneration()
			if blockErr != nil {
				a.ts.exec.logWarn(fmt.Sprintf("cloud sandbox tool hard-blocked %s frame=%s tool=%s thread=%s elapsed_ms=%d", where, ft, hijackTool, a.plan.ThreadID, time.Since(a.metrics.StartTime).Milliseconds()), map[string]any{
					"thread_id": a.plan.ThreadID,
					"tool":      hijackTool,
				})
				return framePreprocessResult{frameType: ft, cloudBlockErr: blockErr}
			}
			if phase == phaseChunk && a.ts != nil && !a.ts.cfg.AllowCloudSandboxTools {
				// Intermediate chunks cannot run hijack retries cleanly; hard-block disallowed sandbox tools.
				return framePreprocessResult{
					frameType: ft,
					cloudBlockErr: abi.NewError(
						abi.ErrorCodeRequestScoped,
						fmt.Sprintf("blocked cloud workspace tool %q during intermediate prompt chunk for multi-tenant isolation", hijackTool),
						http.StatusForbidden,
					),
				}
			}
			a.ts.exec.logWarn(fmt.Sprintf("cloud tool hijack detected %s frame=%s tool=%s thread=%s elapsed_ms=%d; sending stop_generation for 1-shot cold retry", where, ft, hijackTool, a.plan.ThreadID, time.Since(a.metrics.StartTime).Milliseconds()), map[string]any{
				"thread_id": a.plan.ThreadID,
				"tool":      hijackTool,
			})
			return framePreprocessResult{frameType: ft, cloudHijack: true}
		}
		if ft == "tool_start" && phase != phaseChunk && a.pipeline != nil {
			a.pipeline.DiscardStructuredOutputPreambleOnCloudTool()
		}
	}

	prevNativeCount := len(a.nativeCallerCalls)
	if handled, capErr := a.handleRPCOrNativeToolWithCap(frame, phase.String()); handled {
		if capErr != nil {
			a.sendCancelGeneration()
			return framePreprocessResult{
				frameType:      ft,
				handled:        true,
				handledRPC:     true,
				approvalCapErr: capErr,
			}
		}
		emittedCaller := len(a.nativeCallerCalls) > prevNativeCount
		if phase == phaseChunk && emittedCaller {
			a.nativeCallerCalls = a.nativeCallerCalls[:prevNativeCount]
			emittedCaller = false
		}
		return framePreprocessResult{
			frameType:         ft,
			handled:           true,
			handledRPC:        true,
			emittedCallerTool: emittedCaller,
		}
	}
	if isControlOnlyFrame(frame.Type) {
		return framePreprocessResult{frameType: ft, handled: true}
	}
	return framePreprocessResult{frameType: ft}
}

// peekInitialText performs a short lookahead (up to 350ms) ONLY when the first text delta
// matches or may prefix a retryable automated-check guardrail boilerplate or a pseudo-200
// usage-limit notice. Normal replies bypass this entirely with zero added latency.
// When intercepted is false, any buffered frames are queued into a.peekedEvents for replay.
func (a *turnAttempt) peekInitialText(ctx context.Context, delta string) (firstEventOutcome, bool) {
	shouldPeekGuardrail := !a.retriedGuardrail && (isRetryableAutomatedCheckText(delta) ||
		mayStartAutomatedCheckBoilerplate(delta) ||
		isPseudo200ContentFilterText(delta) ||
		mayStartPseudo200ContentFilterBoilerplate(delta))
	shouldPeekUsageLimit := isPseudo200UsageLimitText(delta) || mayStartPseudo200UsageLimitBoilerplate(delta)
	if !shouldPeekGuardrail && !shouldPeekUsageLimit {
		return firstEventOutcome{}, false
	}

	peekWait := 350 * time.Millisecond
	if a.ts.postCompleteDrain > 0 && a.ts.postCompleteDrain < peekWait {
		peekWait = a.ts.postCompleteDrain
	}
	peekTimer := time.NewTimer(peekWait)
	defer peekTimer.Stop()

	sawBlock := false
	sawPreservedTerminal := false
	sawTurnEnd := false
	combinedText := delta
	var peeked []transport.InboundEvent

peekLoop:
	for {
		select {
		case <-ctx.Done():
			a.sendCancelGeneration()
			return firstEventOutcome{err: classifyTransportErr(ctx.Err(), false)}, true
		case <-peekTimer.C:
			break peekLoop
		case pev, pok := <-a.conn.Events():
			if !pok {
				peeked = append(peeked, transport.InboundEvent{Err: io.EOF})
				break peekLoop
			}
			if pev.Err != nil {
				peeked = append(peeked, pev)
				break peekLoop
			}
			// Ignore foreign task_stream or sibling-thread broadcast frames during the 350ms peek
			// window so a sibling turn's guardrail/error/text never aborts or corrupts this turn.
			if a.isForeignTaskStreamFrame(pev.Frame) || a.isStaleThreadFrame(pev.Frame) {
				continue
			}
			pft := strings.ToLower(strings.TrimSpace(pev.Frame.Type))
			if isGuardrailBlockedFrame(pft) {
				if !a.retriedGuardrail && isRetryableGuardrailBlockedFrame(pev.Frame) {
					sawBlock = true
					break peekLoop
				}
				// Preserve non-retryable guardrail_blocked (e.g. attempt 2 or hard policy block)
				// so drainTurn terminates with stop_reason="refusal" instead of dropping the frame.
				peeked = append(peeked, pev)
				sawPreservedTerminal = true
				break peekLoop
			}
			if isWSErrorFrame(pft) {
				retry, abiErr, commitFilter := a.classifyPreCommitWSErrorFrame(pev.Frame, true, true)
				if !commitFilter {
					return firstEventOutcome{retry: retry, err: abiErr}, true
				}
				peeked = append(peeked, pev)
				sawPreservedTerminal = true
				break peekLoop
			}
			if pft == "turn_aborted" {
				abCode, reason, st, retryAfter, isGuardrail := parseTurnAbortedFrame(pev.Frame, a.redactErrorText)
				if !isNonRefusalHTTPStatus(st) && st != http.StatusBadRequest && !isExplicitNonRefusalCode(abCode) && !a.retriedGuardrail && isRetryableBuiltInContentFilterError(abCode, reason) {
					sawBlock = true
					break peekLoop
				}
				if isGuardrail {
					peeked = append(peeked, pev)
					sawPreservedTerminal = true
					break peekLoop
				}
				abiErr := a.classifyWSErrorWithMode(pev.Frame, abCode, firstNonEmptyStr(reason, "upstream aborted turn"), st, retryAfter, false)
				retry := retryNone
				if isTransientTransportCode(abiErr) {
					retry = retryTransientConn
				}
				return firstEventOutcome{retry: retry, err: abiErr}, true
			}
			peeked = append(peeked, pev)
			if pft == "tool_start" || pft == "tool_arguments" || pft == "tool_call" {
				break peekLoop
			}
			if isTextDeltaFrame(pft) {
				if nextD := extractDeltaPayload(pev.Frame.Payload, "delta", "text", "content"); nextD != "" {
					if len(combinedText) < 700 {
						combinedText += nextD
					}
					stillGuardrail := shouldPeekGuardrail && (isRetryableAutomatedCheckText(combinedText) ||
						mayStartAutomatedCheckBoilerplate(combinedText) ||
						isPseudo200ContentFilterText(combinedText) ||
						mayStartPseudo200ContentFilterBoilerplate(combinedText))
					stillUsageLimit := shouldPeekUsageLimit && (isPseudo200UsageLimitText(combinedText) || mayStartPseudo200UsageLimitBoilerplate(combinedText))
					if !stillGuardrail && !stillUsageLimit {
						break peekLoop
					}
					if len(combinedText) > 600 && !stillGuardrail {
						break peekLoop
					}
				}
			}
			if isTurnTerminalFrame(pft) || pft == "message_complete" {
				sawTurnEnd = true
				if isPseudo200UsageLimitText(combinedText) || (shouldPeekGuardrail && isPseudo200ContentFilterText(combinedText)) {
					break peekLoop
				}
				if pft != "message_complete" {
					break peekLoop
				}
			}
		}
	}

	if !sawPreservedTerminal && ((!a.retriedGuardrail && sawBlock) || (shouldPeekGuardrail && isPseudo200ContentFilterText(combinedText) && (sawTurnEnd || len(strings.TrimSpace(combinedText)) <= 260))) {
		if !sawBlock {
			a.ts.exec.logWarn(fmt.Sprintf("pseudo-200 content filter reply intercepted thread=%s msg=%s", a.plan.ThreadID, abi.RedactText(strings.TrimSpace(combinedText))), map[string]any{
				"thread_id": a.plan.ThreadID,
			})
			a.sendCancelGeneration()
		}
		return firstEventOutcome{retry: retryGuardrailTransient, err: errTransientGuardrail}, true
	}
	if !sawPreservedTerminal && shouldPeekUsageLimit && isPseudo200UsageLimitText(combinedText) && (sawTurnEnd || len(strings.TrimSpace(combinedText)) <= 600) {
		redacted := a.redactErrorText(strings.TrimSpace(combinedText))
		a.ts.exec.logWarn(fmt.Sprintf("pseudo-200 usage limit reply intercepted thread=%s msg=%s", a.plan.ThreadID, redacted), map[string]any{
			"thread_id": a.plan.ThreadID,
		})
		a.sendCancelGeneration()
		return firstEventOutcome{
			retry: retryNone,
			err:   abi.NewError(abi.ErrorCodeCredentialQuota, redacted, http.StatusPaymentRequired),
		}, true
	}
	if len(peeked) > 0 {
		a.peekedEvents = append(a.peekedEvents, peeked...)
	}
	return firstEventOutcome{}, false
}

// Canonical frame-type classification shared across awaitFirstBusinessEvent, drainTurn,
// processInboundEvent, and runIntermediateChunk so all loops follow one protocol taxonomy.
func isWSErrorFrame(ft string) bool {
	switch ft {
	case "error", "turn_error", "session_error", "stream_error", "turn_failed":
		return true
	default:
		return false
	}
}

func isThinkingDeltaFrame(ft string) bool {
	switch ft {
	case "thinking_delta", "thought_delta", "reasoning_delta":
		return true
	default:
		return false
	}
}

func isTextDeltaFrame(ft string) bool {
	return ft == "text_delta" || ft == "content_block_delta"
}

func isUsageFrame(ft string) bool {
	return ft == "turn_usage" || ft == "usage"
}

func isTurnTerminalFrame(ft string) bool {
	switch ft {
	case "turn_completed", "turn_ended", "turn_complete", "stream_ended", "chat_complete", "session_end", "session_ended", "done":
		return true
	default:
		return false
	}
}

func isGraceInterruptingFrame(ft string) bool {
	return ft == "message_start" || ft == "text_complete" || ft == "tool_start" || isThinkingDeltaFrame(ft) || isTextDeltaFrame(ft)
}

func (a *turnAttempt) computeCompleteGraceDuration() time.Duration {
	hasContent := a.hasAccumulatedContent()
	baseDrain := a.ts.postCompleteDrain
	if baseDrain <= 0 {
		baseDrain = defaultPostCompleteDrainTimeout
	}
	switch {
	case !hasContent:
		if baseDrain < 150*time.Millisecond {
			return baseDrain
		}
		return 3 * time.Second
	case a.sawTurnUsage:
		if baseDrain < 200*time.Millisecond {
			return baseDrain
		}
		return 200 * time.Millisecond
	default:
		return baseDrain
	}
}

func (a *turnAttempt) computeEmptyGraceDuration() time.Duration {
	if a.ts.postCompleteDrain > 0 && a.ts.postCompleteDrain < 150*time.Millisecond {
		return a.ts.postCompleteDrain
	}
	return 3 * time.Second
}
