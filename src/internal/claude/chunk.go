package claude

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
)

// chunkTextScanner tracks bounded intermediate-chunk reply text to detect
// retryable automated-check guardrail boilerplate or pseudo-200 usage-limit notices.
type chunkTextScanner struct {
	buf               strings.Builder
	sawAutomatedCheck bool
	automatedCheckMsg string
	sawUsageLimit     bool
	usageLimitMsg     string
}

func (s *chunkTextScanner) feed(text string) {
	if text == "" {
		return
	}
	const maxCheckBytes = 4096
	if isRetryableAutomatedCheckText(text) || isPseudo200ContentFilterText(text) {
		s.sawAutomatedCheck = true
		s.automatedCheckMsg = text
	}
	if isPseudo200UsageLimitText(text) {
		s.sawUsageLimit = true
		s.usageLimitMsg = text
	}
	if s.buf.Len() < maxCheckBytes {
		rem := maxCheckBytes - s.buf.Len()
		if len(text) > rem {
			text = text[:rem]
		}
		s.buf.WriteString(text)
		combined := s.buf.String()
		if !s.sawAutomatedCheck && (isRetryableAutomatedCheckText(combined) || isPseudo200ContentFilterText(combined)) {
			s.sawAutomatedCheck = true
			s.automatedCheckMsg = combined
		}
		if !s.sawUsageLimit && isPseudo200UsageLimitText(combined) {
			s.sawUsageLimit = true
			s.usageLimitMsg = combined
		}
	}
}

// runIntermediateChunk sends an intermediate prompt chunk (only under OverflowFallback="chunk")
// using fast/no-thinking mode and drains until its completion frame before emitting the final turn part.
func (a *turnAttempt) runIntermediateChunk(ctx context.Context, content string) (retryKind, error) {
	envelope := a.ts.buildIntermediateChunkEnvelope(a.plan, content)
	if err := a.conn.Send(envelope); err != nil {
		return retryTransientConn, err
	}
	a.sentIntermediateChunk = true
	a.userMessageSent = true
	a.cancelSent = false
	defer func() {
		a.userMessageSent = false
		a.cancelSent = false
	}()

	firstTimeout, _, _ := a.ts.exec.resolveTimeouts(a.ts.cfg)
	timer := time.NewTimer(firstTimeout)
	defer timer.Stop()
	chunkMaxTimeout := firstTimeout * 2
	if chunkMaxTimeout < 2*time.Minute {
		chunkMaxTimeout = 2 * time.Minute
	}
	chunkWallTimer := time.NewTimer(chunkMaxTimeout)
	defer chunkWallTimer.Stop()

	var doneGrace graceTimer
	defer doneGrace.stop()
	armDoneGrace := func(d time.Duration) {
		if a.ts.postCompleteDrain > 0 && a.ts.postCompleteDrain < d {
			d = a.ts.postCompleteDrain
		}
		doneGrace.arm(d)
	}

	var scanner chunkTextScanner
	quotaOutcome := func() (retryKind, error) {
		msg := a.redactErrorText(strings.TrimSpace(firstNonEmptyStr(scanner.usageLimitMsg, "credential usage limit reached during prompt chunk")))
		a.ts.exec.logWarn(fmt.Sprintf("intermediate chunk hit pseudo-200 usage limit thread=%s msg=%s", a.plan.ThreadID, msg), map[string]any{"thread_id": a.plan.ThreadID})
		return retryNone, abi.NewError(abi.ErrorCodeCredentialQuota, msg, http.StatusPaymentRequired)
	}
	guardrailOutcome := func(msg string) (retryKind, error) {
		if !a.retriedGuardrail {
			return retryGuardrailTransient, errTransientGuardrail
		}
		return retryNone, abi.NewError(
			abi.ErrorCodeRequestScoped,
			a.redactErrorText(firstNonEmptyStr(msg, scanner.automatedCheckMsg, "upstream guardrail blocked intermediate prompt chunk")),
			http.StatusBadRequest,
		)
	}
	finishChunk := func() (retryKind, error) {
		if scanner.sawUsageLimit {
			return quotaOutcome()
		}
		if scanner.sawAutomatedCheck {
			return guardrailOutcome("")
		}
		return retryNone, nil
	}

	for {
		select {
		case <-ctx.Done():
			a.sendCancelGeneration()
			return retryNone, classifyTransportErr(ctx.Err(), false)
		case <-timer.C:
			a.sendCancelGeneration()
			return retryTransientConn, abi.NewError(abi.ErrorCodeTransientTransport, "intermediate chunk timed out", http.StatusGatewayTimeout)
		case <-chunkWallTimer.C:
			a.sendCancelGeneration()
			return retryTransientConn, abi.NewError(abi.ErrorCodeTransientTransport, "intermediate chunk exceeded max wall-clock timeout", http.StatusGatewayTimeout)
		case <-doneGrace.ch():
			doneGrace.stop()
			return finishChunk()
		case ev, ok := <-a.conn.Events():
			if !ok {
				doneGrace.stop()
				return retryTransientConn, abi.NewError(abi.ErrorCodeTransientTransport, "quick ws closed during chunk upload", http.StatusBadGateway)
			}
			if ev.Err != nil {
				abiErr := classifyTransportErr(ev.Err, false)
				if isRetryableAuthCode(abiErr) {
					return retryAuthRefresh, abiErr
				}
				return retryTransientConn, abiErr
			}
			prep := a.preprocessInboundFrame(ev.Frame, phaseChunk, &doneGrace)
			if prep.approvalCapErr != nil {
				doneGrace.stop()
				return retryNone, prep.approvalCapErr
			}
			if prep.cloudBlockErr != nil {
				doneGrace.stop()
				return retryNone, prep.cloudBlockErr
			}
			if prep.handled {
				continue
			}
			resetTimer(timer, firstTimeout)
			ft := prep.frameType
			switch {
			case isWSErrorFrame(ft):
				rk, abiErr, _ := a.classifyPreCommitWSErrorFrame(ev.Frame, false, true)
				return rk, abiErr
			case isGuardrailBlockedFrame(ft):
				doneGrace.stop()
				code, msg, st, retryAfter := parseWSErrorFrame(ev.Frame)
				msg = a.redactErrorText(msg)
				if isNonRefusalHTTPStatus(st) || isExplicitNonRefusalCode(code) || shouldTreatAsNonRefusalMsg(code, msg, st) {
					effCode := resolveNonRefusalEffCode(code, ft, msg)
					abiErr := a.classifyWSErrorWithMode(ev.Frame, effCode, msg, st, retryAfter, false)
					if isTransientTransportCode(abiErr) {
						return retryTransientConn, abiErr
					}
					return retryNone, abiErr
				}
				a.ts.exec.logWarn(fmt.Sprintf("intermediate chunk hit guardrail_blocked thread=%s msg=%s", a.plan.ThreadID, msg), map[string]any{"thread_id": a.plan.ThreadID})
				if !a.retriedGuardrail && st != http.StatusBadRequest && !isHardDeterministicGuardrailBlock(ev.Frame) && (isRetryableGuardrailBlockedFrame(ev.Frame) || code == "") {
					return guardrailOutcome(msg)
				}
				return retryNone, abi.NewError(
					abi.ErrorCodeRequestScoped,
					a.redactErrorText(firstNonEmptyStr(msg, "upstream guardrail blocked intermediate prompt chunk")),
					http.StatusBadRequest,
				)
			case ft == "turn_aborted":
				doneGrace.stop()
				abCode, reason, st, retryAfter, isGuardrail := parseTurnAbortedFrame(ev.Frame, a.redactErrorText)
				if !isNonRefusalHTTPStatus(st) && st != http.StatusBadRequest && !isExplicitNonRefusalCode(abCode) && !a.retriedGuardrail && isRetryableBuiltInContentFilterError(abCode, reason) {
					a.ts.exec.logWarn(fmt.Sprintf("intermediate chunk aborted by retryable guardrail thread=%s reason=%s", a.plan.ThreadID, reason), map[string]any{"thread_id": a.plan.ThreadID})
					return guardrailOutcome(reason)
				}
				if isGuardrail {
					a.ts.exec.logWarn(fmt.Sprintf("intermediate chunk aborted by guardrail thread=%s reason=%s", a.plan.ThreadID, reason), map[string]any{"thread_id": a.plan.ThreadID})
					return retryNone, abi.NewError(
						abi.ErrorCodeRequestScoped,
						a.redactErrorText(firstNonEmptyStr(reason, "upstream guardrail blocked intermediate prompt chunk")),
						http.StatusBadRequest,
					)
				}
				abiErr := a.classifyWSErrorWithMode(ev.Frame, abCode, firstNonEmptyStr(reason, "upstream aborted intermediate chunk"), st, retryAfter, false)
				if isTransientTransportCode(abiErr) {
					return retryTransientConn, abiErr
				}
				return retryNone, abiErr
			case isTextDeltaFrame(ft):
				doneGrace.stop()
				scanner.feed(extractDeltaPayload(ev.Frame.Payload, "delta", "text", "content"))
			case ft == "text_complete":
				scanner.feed(extractDeltaPayload(ev.Frame.Payload, "text", "content", "delta"))
			case ft == "message_start" || isThinkingDeltaFrame(ft):
				doneGrace.stop()
			case isUsageFrame(ft):
				if doneGrace.active() {
					armDoneGrace(120 * time.Millisecond)
				}
			case isTurnTerminalFrame(ft):
				doneGrace.stop()
				return finishChunk()
			case ft == "message_complete":
				if scanner.sawUsageLimit {
					doneGrace.stop()
					return quotaOutcome()
				}
				if scanner.sawAutomatedCheck {
					doneGrace.stop()
					return guardrailOutcome("")
				}
				if hasContinuationExpected(ev.Frame.Payload) {
					doneGrace.stop()
					continue
				}
				armDoneGrace(250 * time.Millisecond)
			}
		}
	}
}
