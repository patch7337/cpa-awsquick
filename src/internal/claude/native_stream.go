package claude

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/claudestream"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/nativeoutpost"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickclean"
	"github.com/cpa-awsquick/cpa-awsquick/internal/safego"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
)

func (e *Executor) executeNativeOutpost(ctx context.Context, ts *turnSession, req abi.ExecutorRequest) (abi.ExecutorResponse, error) {
	releaseLock, err := ts.acquireNativeConversationLock(ctx)
	if err != nil {
		e.logPrepareFailure("native_outpost execute lock failed", req, err)
		return abi.ExecutorResponse{}, err
	}
	if releaseLock != nil {
		defer releaseLock()
	}
	if e.sessionMgr != nil && strings.TrimSpace(ts.sessKey.ConversationKey) != "" {
		e.sessionMgr.Drop(ts.sessKey)
	}
	if e.pool != nil && ts.authID != "" && ts.poolConvKey() != "" {
		e.pool.DropConversation(ts.authID, ts.poolConvKey())
	}

	estIn := ts.estimateNativeInputTokens()
	sse := NewSSEWriter(req.StreamID, nil, false, ts.reqModel, estIn)
	defer ts.releaseInlineMediaBuffers()
	prep, err := e.prepareNativeOutpostTurn(ctx, ts, sse, estIn)
	if err != nil {
		return abi.ExecutorResponse{}, classifyTransportErrWithContext(ctx, err, false)
	}
	resolvedModel, err := e.drainNativeStreamLoop(ctx, ts, sse, prep)
	if err != nil {
		return abi.ExecutorResponse{}, classifyTransportErrWithContext(ctx, err, false)
	}
	body, err := sse.BuildNonStreamJSON()
	if err != nil {
		return abi.ExecutorResponse{}, abi.NewError(abi.ErrorCodePluginError, err.Error(), http.StatusInternalServerError)
	}
	hdr := e.buildQuickResponseHeaders(ts, nil, false)
	if resolvedModel != "" {
		hdr.Set("X-Quick-Resolved-Model", resolvedModel)
	}
	var measurements []abi.UsageMeasurement
	if prep.usageAcc != nil {
		measurements = prep.usageAcc.UsageMeasurements()
	}
	_ = sse.CloseStream()
	return abi.ExecutorResponse{
		Payload:           body,
		Headers:           hdr,
		UsageMeasurements: measurements,
	}, nil
}

func (e *Executor) executeStreamNativeOutpost(ctx context.Context, ts *turnSession, req abi.ExecutorRequest, bridge abi.HostBridge) (abi.ExecutorStreamResponse, error) {
	_, _, turnCap := e.resolveTimeouts(ts.cfg)
	prepCtx, prepCancel := context.WithTimeout(ctx, turnCap)
	defer prepCancel()

	releaseLock, err := ts.acquireNativeConversationLock(prepCtx)
	if err != nil {
		return abi.ExecutorStreamResponse{}, err
	}
	lockOwnedByCaller := releaseLock != nil
	defer func() {
		if lockOwnedByCaller && releaseLock != nil {
			releaseLock()
		}
	}()
	if e.sessionMgr != nil && strings.TrimSpace(ts.sessKey.ConversationKey) != "" {
		e.sessionMgr.Drop(ts.sessKey)
	}
	if e.pool != nil && ts.authID != "" && ts.poolConvKey() != "" {
		e.pool.DropConversation(ts.authID, ts.poolConvKey())
	}

	mediaOwnedByCaller := true
	defer func() {
		if mediaOwnedByCaller {
			ts.releaseInlineMediaBuffers()
		}
	}()
	estIn := ts.estimateNativeInputTokens()
	sse := NewSSEWriter(req.StreamID, bridge, true, ts.reqModel, estIn)
	prep, err := e.prepareNativeOutpostTurn(prepCtx, ts, sse, estIn)
	if err != nil {
		return abi.ExecutorStreamResponse{}, classifyTransportErrWithContext(prepCtx, err, false)
	}

	headers := e.buildQuickResponseHeaders(ts, nil, true)
	if prep.resolvedModel != "" {
		headers.Set("X-Quick-Resolved-Model", prep.resolvedModel)
	}
	var measurements []abi.UsageMeasurement
	if prep.usageAcc != nil {
		for _, uf := range prep.bufferedUsage {
			snap := prep.usageAcc.Absorb(uf.Payload, uf.MessageID, extractModelIDFromFrame(uf))
			if snap.ResolvedModel != "" {
				prep.resolvedModel = snap.ResolvedModel
				e.recordObservedModel(ts.authID, ts.resolvedModel.AgentMode, snap.ResolvedModel)
			}
			if !snap.SkippedDuplicateStep {
				sse.UpdateUsageSnapshot(snap.InputTokens, snap.OutputTokens, snap.CacheReadTokens, snap.CacheWriteTokens)
			}
		}
		prep.bufferedUsage = nil
		measurements = prep.usageAcc.UsageMeasurements()
		sse.SetUsageMeasurements(measurements)
	}
	var respMeasurements []abi.UsageMeasurement
	if _, hasUsageCloser := bridge.(abi.StreamUsageCloser); !hasUsageCloser || bridge == nil || req.StreamID == "" {
		respMeasurements = measurements
	}

	streamCtx, cancelStream, wgDone, started := e.startStreamLifecycle(ctx, turnCap)
	if !started {
		e.nativePool.RetireSession(prep.sess, prep.sess.IsIncognito || ts.cfg.CloudSessionCleanup)
		if ctx != nil && ctx.Err() != nil {
			return abi.ExecutorStreamResponse{}, classifyTransportErrWithContext(ctx, ctx.Err(), false)
		}
		return abi.ExecutorStreamResponse{}, abi.NewError(abi.ErrorCodeTransientTransport, "executor is quiescing", http.StatusServiceUnavailable)
	}

	lockOwnedByCaller = false
	mediaOwnedByCaller = false
	go func() {
		defer wgDone()
		defer func() {
			if ab, ok := bridge.(interface{ AbortWatch() }); ok {
				ab.AbortWatch()
			}
		}()
		defer ts.releaseInlineMediaBuffers()
		defer cancelStream()
		if releaseLock != nil {
			defer releaseLock()
		}
		defer safego.Recover("claude.nativeOutpostStream", func(recErr error) {
			if prep != nil && prep.sess != nil {
				e.nativePool.RetireSession(prep.sess, true)
			}
			if prep != nil && prep.usageAcc != nil {
				sse.SetUsageMeasurements(prep.usageAcc.UsageMeasurements())
			}
			sse.CloseWithError(abi.NewError(abi.ErrorCodePluginError, recErr.Error(), http.StatusInternalServerError))
		})
		_, drainErr := e.drainNativeStreamLoop(streamCtx, ts, sse, prep)
		if prep != nil && prep.usageAcc != nil {
			sse.SetUsageMeasurements(prep.usageAcc.UsageMeasurements())
		}
		if drainErr != nil {
			if !isDownstreamStreamGoneErr(drainErr) {
				sse.CloseWithError(classifyTransportErrWithContext(streamCtx, drainErr, sse.HasEmitted()))
			}
			return
		}
		_ = sse.CloseStream()
	}()

	return abi.ExecutorStreamResponse{
		Headers:           headers,
		UsageMeasurements: respMeasurements,
	}, nil
}

func (e *Executor) prepareNativeOutpostTurn(
	ctx context.Context,
	ts *turnSession,
	sse *SSEWriter,
	estIn int,
) (*preparedNativeAttempt, error) {
	extracted := extractNativeTurnStructure(ts.parsed)
	forcedToolName := ""
	hasForcedResumeChoice := false
	singleToolOnly := false
	if ts.parsed.Raw.ToolChoice != nil {
		tcType := strings.ToLower(strings.TrimSpace(ts.parsed.Raw.ToolChoice.Type))
		if tcType == "tool" {
			forcedToolName = strings.TrimSpace(ts.parsed.Raw.ToolChoice.Name)
			hasForcedResumeChoice = true
		} else if tcType == "any" {
			hasForcedResumeChoice = true
		}
		singleToolOnly = ts.parsed.Raw.ToolChoice.DisableParallelToolUse
	}

	// Pass account-only proxy override (never baked global proxyURL).
	if e.authMgr == nil || (ts.accountEpochValid && ts.accountEpoch > 0) {
		e.cloudCleaner.RememberCredentialWithEpoch(ts.authID, ts.accountEpoch, ts.cred, ts.cred.ProxyURL, ts.effectiveOutpostID())
	}
	e.rememberNativeAccountForJanitor(ts)

	if len(extracted.TrailingResults) > 0 {
		resultIDs := make([]string, 0, len(extracted.TrailingResults))
		for _, r := range extracted.TrailingResults {
			resultIDs = append(resultIDs, r.ToolUseID)
		}
		borrowed := e.nativePool.BorrowForToolResultsScoped(ts.authID, ts.sessKey.ConversationKey, ts.nativeBaseConvKey(), resultIDs)
		if borrowed != nil {
			if hasForcedResumeChoice || extracted.HasIncrementalDocs {
				e.nativePool.RetireSession(borrowed, ts.cfg.Incognito || ts.cfg.CloudSessionCleanup)
			} else {
				prep, path1Handled, path1Err := e.prepareNativePath1(ctx, ts, borrowed, extracted, forcedToolName, singleToolOnly)
				if path1Handled {
					return prep, path1Err
				}
				e.logWarn("native_outpost Path 1 parked WS unavailable before tool_result dispatch; falling back to Path 2", map[string]any{
					"auth_id":   ts.authID,
					"thread_id": borrowed.ThreadID,
				})
			}
		}
	}

	return e.prepareNativePath2(ctx, ts, sse, estIn, extracted, forcedToolName, singleToolOnly)
}

func (e *Executor) rememberNativeAccountForJanitor(ts *turnSession) {
	if e == nil || e.outpostJanitor == nil || ts == nil || ts.cred.IsGateway() {
		return
	}
	if e.authMgr != nil && (!ts.accountEpochValid || ts.accountEpoch == 0) {
		return
	}
	e.outpostJanitor.RememberAccountWithLineage(ts.authID, ts.accountEpoch, ts.cred.AccountLineageKey(), ts.cfg, ts.nativeAPITarget("", ""))
}

func (e *Executor) drainNativeStreamLoop(
	ctx context.Context,
	ts *turnSession,
	sse *SSEWriter,
	prep *preparedNativeAttempt,
) (string, error) {
	firstTimeout, idleTimeout, turnTimeout := e.resolveTimeouts(ts.cfg)
	settleMS := ts.cfg.NativeOutpostToolSettleMS
	if settleMS <= 0 {
		settleMS = config.DefaultNativeOutpostToolSettleMS
	}
	settleWindow := time.Duration(settleMS) * time.Millisecond
	idleTTL := time.Duration(ts.cfg.NativeOutpostIdleTTLSeconds) * time.Second
	if idleTTL <= 0 {
		idleTTL = nativeoutpost.DefaultParkedIdleTTL
	}

	sess := prep.sess
	reg := prep.reg
	ownThreadIDs := prep.ownThreadIDs
	preloadWatcher := prep.preloadWatcher
	stepTracker := prep.stepTracker
	cloudToolNames := prep.cloudToolNames
	nativeScope := &prep.nativeScope
	singleToolOnly := prep.singleToolOnly
	usageAcc := prep.usageAcc
	if usageAcc == nil {
		usageAcc = claudestream.NewUsageAccumulator()
	}

	var cleaner *quickclean.Cleaner
	if ts.cfg.StripQuickArtifacts {
		cleaner = quickclean.New()
	}
	piiRedactor := prep.piiRedactor
	if piiRedactor == nil {
		piiRedactor = quickclean.NewAccountPIIRedactor(
			ts.cfg.RedactUpstreamAccountPII,
			quickclean.AccountIdentity{
				Email:        ts.cred.Email,
				AWSAccountID: ts.cred.EffectiveAWSAccountID(),
				ActorARN:     ts.cred.ActorARN,
			},
		)
	}
	if tc, ok := sess.Conn.(*transport.Conn); ok {
		boundEpoch := tc.Snapshot().AccountEpoch
		boundCred := ts.cred
		tc.SetIdentityCallback(func(ci transport.ConnectedIdentity) {
			piiRedactor.UpdateIdentity(quickclean.AccountIdentity{
				Email:        ci.Email,
				AWSAccountID: ci.AWSAccountID,
				ActorARN:     ci.ActorARN,
			})
			if e.authMgr != nil && boundEpoch > 0 {
				e.authMgr.UpdateCachedIdentityForSession(ts.authID, boundEpoch, &boundCred, ci.Email, ci.ActorARN, ci.AWSAccountID)
			}
		})
	}

	proseFilter := claudestream.NewProseFilter(cleaner, piiRedactor, ts.parsed.Raw.StopSequences)
	var (
		resolvedModel         = prep.resolvedModel
		assistantText         strings.Builder
		leadTextBuf           strings.Builder
		leadTextChecked       bool
		receivedTextDelta     bool
		skippedExtraForSingle bool
		emptyContinuations    int
		stopGenSent           bool
		parked                bool
		routedBannerDone      bool
		upstreamStopReason    string
	)

	suppressOutboundThinking := prep.suppressOutboundThinking
	thinkingBannerAllowed := ts.cfg.ShowRoutedModelInThinking && !suppressOutboundThinking

	emitRoutedBannerIfNeeded := func() error {
		if routedBannerDone || !thinkingBannerAllowed {
			return nil
		}
		routedBannerDone = true
		modelHint := resolvedModel
		exact := modelHint != ""
		if modelHint == "" {
			modelHint = e.getObservedModel(ts.authID, ts.resolvedModel.AgentMode)
		}
		line := formatRoutedModelBanner(ts.resolvedModel.AgentMode, ts.thinkingEffort, modelHint, exact)
		if line == "" {
			return nil
		}
		sse.MarkRoutedBanner(line, modelHint, exact)
		return sse.EmitThinking(line + "\n\n")
	}

	retireOnCleanup := func(forceDelete bool) {
		del := forceDelete || sess.IsIncognito || ts.cfg.CloudSessionCleanup || e.nativePool.IsSessionDead(sess)
		e.nativePool.RetireSession(sess, del)
	}

	defer func() {
		if !parked {
			retireOnCleanup(false)
		}
	}()

	emitTextClean := func(chunk string) error {
		if chunk == "" {
			return nil
		}
		emitReady, _, _ := proseFilter.FeedCleaned(chunk)
		if emitReady == "" {
			return nil
		}
		assistantText.WriteString(emitReady)
		return sse.EmitText(emitReady)
	}

	flushLeadBuf := func() error {
		leadTextChecked = true
		if leadTextBuf.Len() == 0 {
			return nil
		}
		s := leadTextBuf.String()
		leadTextBuf.Reset()
		return emitTextClean(s)
	}

	feedGuardedText := func(clean string) error {
		if clean == "" {
			return nil
		}
		if leadTextChecked || stepTracker.HasDispatched() {
			if !leadTextChecked {
				if err := flushLeadBuf(); err != nil {
					return err
				}
			}
			return emitTextClean(clean)
		}
		leadTextBuf.WriteString(clean)
		trimmed := strings.TrimLeft(leadTextBuf.String(), " \t\r\n")
		if trimmed == "" {
			if leadTextBuf.Len() > 600 {
				return flushLeadBuf()
			}
			return nil
		}
		mightBePseudo := !strings.Contains(trimmed, "```") && leadTextBuf.Len() <= 600 &&
			(mayStartPseudo200UsageLimitBoilerplate(trimmed) || isPseudo200UsageLimitText(trimmed) ||
				mayStartPseudo200ContentFilterBoilerplate(trimmed) || isPseudo200ContentFilterText(trimmed))
		if mightBePseudo {
			return nil
		}
		return flushLeadBuf()
	}

	flushAllBuffers := func(checkPseudo bool) error {
		if tRem := proseFilter.FlushThinking(); tRem != "" && !suppressOutboundThinking {
			if err := sse.EmitThinking(tRem); err != nil {
				return err
			}
		}
		// Drain cleaner/PII buffers WITHOUT invoking stop_sequences or releasing pendingTail,
		// so FeedCleaned runs strictly once per byte (fixes v0.9.2 P0-2).
		cleanRem := proseFilter.FlushCleanAndRedact()
		if !leadTextChecked {
			if cleanRem != "" {
				leadTextBuf.WriteString(cleanRem)
			}
			if leadTextBuf.Len() > 0 {
				combined := assistantText.String() + leadTextBuf.String()
				if checkPseudo {
					if isPseudo200UsageLimitText(combined) {
						leadTextBuf.Reset()
						return abi.NewError(abi.ErrorCodeCredentialQuota, abi.RedactText(piiRedactor.RedactString(strings.TrimSpace(combined))), http.StatusPaymentRequired)
					}
					if isPseudo200ContentFilterText(combined) {
						leadTextBuf.Reset()
						return abi.NewError(abi.ErrorCodeRequestScoped, abi.RedactText(piiRedactor.RedactString(strings.TrimSpace(combined))), http.StatusBadRequest)
					}
				}
				if err := flushLeadBuf(); err != nil {
					return err
				}
			}
		} else if cleanRem != "" {
			if err := emitTextClean(cleanRem); err != nil {
				return err
			}
		}
		if hit, _ := proseFilter.StopHit(); hit {
			return nil
		}
		if tail := proseFilter.FlushPendingStopTail(); tail != "" {
			assistantText.WriteString(tail)
			if err := sse.EmitText(tail); err != nil {
				return err
			}
		}
		return nil
	}

	finalizeToolStep := func() (string, error) {
		if err := flushAllBuffers(false); err != nil {
			retireOnCleanup(true)
			return resolvedModel, err
		}
		if stopHitNow, stopSeq := proseFilter.StopHit(); stopHitNow {
			retireOnCleanup(true)
			if err := sse.FinalizePayloadWithStopSequence("stop_sequence", stopSeq); err != nil {
				return resolvedModel, err
			}
			return resolvedModel, nil
		}
		if len(prep.ambiguousAnonArgFrames) > 0 {
			if blockedTool, blocked := prep.replayAllRemainingAmbiguousAnonCloudFrames(ts.cfg.AllowCloudSandboxTools); blocked {
				retireOnCleanup(true)
				return resolvedModel, abi.NewError(abi.ErrorCodeRequestScoped, fmt.Sprintf("blocked cloud workspace tool %q on native_outpost turn for multi-tenant isolation", blockedTool), http.StatusForbidden)
			}
		}
		calls := stepTracker.Dispatched()
		if len(calls) == 0 {
			retireOnCleanup(false)
			return resolvedModel, errEmptyUpstreamResponse
		}
		callIDs := make([]string, 0, len(calls))
		for _, c := range calls {
			callIDs = append(callIDs, c.ID)
			if err := sse.EmitToolUse(c); err != nil {
				retireOnCleanup(true)
				return resolvedModel, err
			}
		}
		if err := sse.FinalizePayloadWithStopSequence("tool_use", ""); err != nil {
			retireOnCleanup(true)
			return resolvedModel, err
		}
		partialStep := skippedExtraForSingle ||
			stopGenSent ||
			len(calls) < stepTracker.AnnouncedCount() ||
			stepTracker.HasUnfulfilledApproval() ||
			!stepTracker.HasSeenGenerationDone()
		if !partialStep && sess.Conn.Alive() && !e.nativePool.IsSessionDead(sess) {
			e.nativePool.Park(sess, callIDs, e.nativePool.SnapshotKnownAttachments(sess), idleTTL)
			parked = true
		} else {
			retireOnCleanup(true)
		}
		e.logInfo(fmt.Sprintf("native_outpost turn completed thread=%s resolved_model=%s tools=%d parked=%t total_ms=%d stop=tool_use", sess.ThreadID, resolvedModel, len(calls), parked, time.Since(prep.turnStart).Milliseconds()), map[string]any{
			"thread_id":      sess.ThreadID,
			"resolved_model": resolvedModel,
			"tool_calls":     len(calls),
			"parked":         parked,
			"stop_reason":    "tool_use",
		})
		return resolvedModel, nil
	}

	finalizeTextDone := func() (string, error) {
		if stepTracker.HasDispatched() {
			return finalizeToolStep()
		}
		if len(prep.ambiguousAnonArgFrames) > 0 {
			if blockedTool, blocked := prep.replayAllRemainingAmbiguousAnonCloudFrames(ts.cfg.AllowCloudSandboxTools); blocked {
				retireOnCleanup(true)
				return resolvedModel, abi.NewError(abi.ErrorCodeRequestScoped, fmt.Sprintf("blocked cloud workspace tool %q on native_outpost turn for multi-tenant isolation", blockedTool), http.StatusForbidden)
			}
		}
		if err := flushAllBuffers(true); err != nil {
			retireOnCleanup(true)
			return resolvedModel, err
		}
		stopHit, stopSeq := proseFilter.StopHit()
		if tc, ok := sess.Conn.(*transport.Conn); ok && tc.HasPendingChunks() && !stopHit {
			retireOnCleanup(true)
			return resolvedModel, abi.NewError(abi.ErrorCodeStreamTruncated, "incomplete _chunked_frame payload at end of native_outpost turn", http.StatusBadGateway)
		}
		full := assistantText.String()
		if isPseudo200UsageLimitText(full) {
			retireOnCleanup(true)
			return resolvedModel, abi.NewError(abi.ErrorCodeCredentialQuota, abi.RedactText(piiRedactor.RedactString(strings.TrimSpace(full))), http.StatusPaymentRequired)
		}
		if isPseudo200ContentFilterText(full) {
			retireOnCleanup(true)
			return resolvedModel, abi.NewError(abi.ErrorCodeRequestScoped, abi.RedactText(piiRedactor.RedactString(strings.TrimSpace(full))), http.StatusBadRequest)
		}
		if !sse.HasVisibleTextOrTool() && strings.TrimSpace(full) == "" && !stopHit {
			retireOnCleanup(false)
			return resolvedModel, errEmptyUpstreamResponse
		}
		retireOnCleanup(false)
		stopReason := "end_turn"
		outStopSeq := ""
		if stopHit {
			stopReason = "stop_sequence"
			outStopSeq = stopSeq
		} else if upstreamStopReason == "max_tokens" || upstreamStopReason == "refusal" || upstreamStopReason == "pause_turn" {
			stopReason = upstreamStopReason
		}
		if err := sse.FinalizePayloadWithStopSequence(stopReason, outStopSeq); err != nil {
			return resolvedModel, err
		}
		e.logInfo(fmt.Sprintf("native_outpost turn completed thread=%s resolved_model=%s tools=0 total_ms=%d stop=%s", sess.ThreadID, resolvedModel, time.Since(prep.turnStart).Milliseconds(), stopReason), map[string]any{
			"thread_id":      sess.ThreadID,
			"resolved_model": resolvedModel,
			"tool_calls":     0,
			"stop_reason":    stopReason,
		})
		return resolvedModel, nil
	}

	remainingTurn := turnTimeout
	if !prep.turnStart.IsZero() {
		if rem := time.Until(prep.turnStart.Add(turnTimeout)); rem < remainingTurn {
			remainingTurn = rem
		}
	}
	if remainingTurn <= 0 {
		remainingTurn = time.Millisecond
	}
	turnTimer := time.NewTimer(remainingTurn)
	defer turnTimer.Stop()
	activeIdle := firstTimeout
	if idleTimeout > activeIdle {
		activeIdle = idleTimeout
	}
	if activeIdle > 0 && settleWindow >= activeIdle {
		if half := activeIdle / 2; half > 0 {
			settleWindow = half
		}
	}
	approvedWait := settleWindow
	if minApproved := 15 * time.Second; minApproved > approvedWait {
		approvedWait = minApproved
	}
	if activeIdle > 0 && approvedWait > activeIdle {
		approvedWait = activeIdle
	}
	announcedWait := settleWindow
	if minAnnounced := 3 * time.Second; minAnnounced > announcedWait {
		announcedWait = minAnnounced
	}
	if activeIdle > 0 && announcedWait > activeIdle {
		announcedWait = activeIdle
	}
	idleTimer := time.NewTimer(activeIdle)
	defer idleTimer.Stop()
	var settleTimer graceTimer
	defer settleTimer.stop()
	chunkExtends := 0
	sawTerminalFrame := false
	armSettleForState := func() {
		if !stepTracker.HasSeenGenerationDone() {
			return
		}
		if stepTracker.HasUnfulfilledApproval() {
			settleTimer.arm(approvedWait)
		} else if !stepTracker.HasDispatched() && stepTracker.AnnouncedCount() > 0 && !sse.HasVisibleTextOrTool() {
			settleTimer.arm(announcedWait)
		} else {
			settleTimer.arm(settleWindow)
		}
	}
	recordDrainKernel := func(ktid string) {
		if ktid == "" {
			return
		}
		ownThreadIDs[ktid] = struct{}{}
		if prep.cloudAuditor != nil {
			prep.cloudAuditor.UpdateScope(func(s *tools.CloudToolAuditScope) {
				if s.OwnThreadIDs == nil {
					s.OwnThreadIDs = make(map[string]struct{})
				}
				s.OwnThreadIDs[ktid] = struct{}{}
			})
		}
		if tc, ok := sess.Conn.(*transport.Conn); ok {
			tc.AddOwnedThreadID(ktid)
		}
	}

	var pingCh <-chan time.Time
	if sse.emitLive {
		pt := time.NewTicker(15 * time.Second)
		pingCh = pt.C
		defer pt.Stop()
	}

	sendStopGen := func() {
		stopGenSent = true
		if sess.Conn != nil && sess.Conn.Alive() {
			_ = sess.Conn.Send(map[string]any{
				"type":    "stop_generation",
				"payload": map[string]any{"thread_id": sess.ThreadID, "session_id": sess.ThreadID},
			})
		}
	}

	processUsage := func(frame transport.Frame) {
		snap := usageAcc.Absorb(frame.Payload, frame.MessageID, extractModelIDFromFrame(frame))
		if snap.ResolvedModel != "" {
			resolvedModel = snap.ResolvedModel
			e.recordObservedModel(ts.authID, ts.resolvedModel.AgentMode, snap.ResolvedModel)
		}
		if snap.SkippedDuplicateStep {
			return
		}
		sse.UpdateUsageSnapshot(snap.InputTokens, snap.OutputTokens, snap.CacheReadTokens, snap.CacheWriteTokens)
	}

	handleEvent := func(ev transport.InboundEvent) (done bool, retModel string, err error) {
		if ev.Err != nil {
			if stepTracker.HasDispatched() && isCleanWSClose(ev.Err) {
				m, fErr := finalizeToolStep()
				return true, m, fErr
			}
			e.nativePool.RetireSession(sess, false)
			return true, resolvedModel, classifyTransportErrWithContext(ctx, ev.Err, sse.HasEmitted())
		}

		frame := ev.Frame
		ft := strings.ToLower(strings.TrimSpace(frame.Type))
		if ft == "ping" || ft == "pong" || ft == "keepalive" || ft == "ack" {
			return false, resolvedModel, nil
		}

		scopeStr := firstNonEmptyStr(extractStringField(frame.Payload, "scope"), extractStringField(frame.Raw, "scope"))
		if strings.EqualFold(scopeStr, "task_stream") && !sess.AllowTaskStreamScope {
			return false, resolvedModel, nil
		}

		// Enforce multi-thread/outpost ownership isolation BEFORE recording kernel_thread_id
		// or terminating on sibling errors (P1-3).
		if transport.IsForeignBroadcastFrameMulti(frame, ownThreadIDs, sess.OutpostID) {
			return false, resolvedModel, nil
		}

		var plMap map[string]any
		if len(frame.Payload) > 0 {
			if ft == "tool_call" {
				if err := tools.ValidateJSONObjectNoDuplicateKeys(frame.Payload); err != nil {
					if callID, okOwn := verifyDuplicateKeyToolCallExactCallID(frame, ownThreadIDs, sess.OutpostID); okOwn && stepTracker.UnannounceExactKeyed(callID) {
						prep.lastAnonIsNative = stepTracker.HasAnonymousStarted()
						prep.reconcileAnonNativePendingSlots("")
						if stepTracker.IsStepComplete() {
							m, fErr := finalizeToolStep()
							return true, m, fErr
						}
						if sawTerminalFrame && stepTracker.AnnouncedCount() == 0 && !stepTracker.HasDispatched() {
							m, fErr := finalizeTextDone()
							return true, m, fErr
						}
						if stepTracker.HasSeenGenerationDone() || stepTracker.HasDispatched() || stepTracker.AnnouncedCount() > 0 {
							armSettleForState()
						}
					}
					return false, resolvedModel, nil
				}
				dec := json.NewDecoder(bytes.NewReader(frame.Payload))
				dec.UseNumber()
				_ = dec.Decode(&plMap)
			} else {
				plMap = decodeJSONMapUseNumber(frame.Payload)
			}
		}
		if plMap == nil {
			plMap = map[string]any{}
		}

		outerTID := extractNativeOuterThreadID(frame, plMap)
		rootTID := extractStringField(frame.Payload, "root_session_id", "rootSessionId")
		if rootTID != "" {
			if _, owned := ownThreadIDs[rootTID]; !owned {
				return false, resolvedModel, nil
			}
		}
		if outerTID != "" {
			if _, owned := ownThreadIDs[outerTID]; !owned {
				return false, resolvedModel, nil
			}
		}
		if ft != "tool_call" {
			if ktid := extractStringField(frame.Payload, "kernel_thread_id", "kernelThreadId"); ktid != "" {
				recordDrainKernel(ktid)
			}
		}

		if preloadWatcher.IsPending() {
			st := preloadWatcher.OnFrame(ft, plMap)
			if st == nativeoutpost.PreloadFailed && !sse.HasCommittedTextOrTool() {
				sendStopGen()
				retireOnCleanup(true)
				return true, resolvedModel, errNativePreloadMissed
			}
			if ft == "aqe_preload_complete" {
				resetTimer(idleTimer, activeIdle)
				return false, resolvedModel, nil
			}
		}

		if ft == "tool_call" {
			qw := nativeoutpost.ExtractQuickworkMetadata(plMap)
			topOutpost := extractStringField(frame.Payload, "outpost_id", "outpostId")
			callOutpost := firstNonEmptyStr(topOutpost, qw.OutpostID)
			hasProof := qw.OffloadSessionID != "" || callOutpost != "" || outerTID != ""
			_, offloadOwned := ownThreadIDs[qw.OffloadSessionID]
			_, outerOwned := ownThreadIDs[outerTID]
			if (qw.OffloadSessionID != "" && !offloadOwned) ||
				(topOutpost != "" && topOutpost != sess.OutpostID) ||
				(qw.OutpostID != "" && qw.OutpostID != sess.OutpostID) ||
				(outerTID != "" && !outerOwned) {
				return false, resolvedModel, nil
			}
			if ktid := extractStringField(frame.Payload, "kernel_thread_id", "kernelThreadId"); ktid != "" {
				recordDrainKernel(ktid)
			}
			if !hasProof {
				sendStopGen()
				retireOnCleanup(true)
				return true, resolvedModel, abi.NewError(abi.ErrorCodeRequestScoped, "blocked cross-session native tool_call: missing ownership proof", http.StatusForbidden)
			}
			resetTimer(idleTimer, activeIdle)
			stepTracker.NoteSubstepToolActivity()
			callID := firstNonEmptyStr(
				extractStringField(frame.Payload, "tool_call_id", "toolCallId", "id", "tool_id", "toolId", "tool_use_id", "toolUseId"),
				extractStringField(frame.Raw, "tool_call_id", "toolCallId", "id"),
			)
			wireName := firstNonEmptyStr(
				extractStringField(frame.Payload, "tool_name", "toolName", "name", "action_id", "actionId"),
				extractStringField(frame.Raw, "tool_name", "toolName", "name"),
			)
			rawArgs := plMap["arguments"]
			if rawArgs == nil {
				rawArgs = plMap["params"]
			}
			if rawArgs == nil {
				rawArgs = plMap["input"]
			}
			if rawArgs == nil {
				rawArgs = plMap["parameters"]
			}
			decoded, okCall := reg.DecodeToolCall(wireName, rawArgs, callID)
			if !okCall {
				sendStopGen()
				retireOnCleanup(true)
				return true, resolvedModel, abi.NewError(abi.ErrorCodeRequestScoped, fmt.Sprintf("blocked unregistered native tool_call %q for multi-tenant isolation", wireName), http.StatusForbidden)
			}
			if stepTracker.HasDispatchedID(callID) {
				if stepTracker.IsStepComplete() {
					m, fErr := finalizeToolStep()
					return true, m, fErr
				}
				armSettleForState()
				return false, resolvedModel, nil
			}
			if singleToolOnly && stepTracker.HasDispatched() {
				skippedExtraForSingle = true
				stepTracker.UnannounceWithName(callID, decoded.Name)
				prep.lastAnonIsNative = stepTracker.HasAnonymousStarted()
				prep.reconcileAnonNativePendingSlots(decoded.Name)
				if stepTracker.IsStepComplete() {
					m, fErr := finalizeToolStep()
					return true, m, fErr
				}
				if stepTracker.HasDispatched() || stepTracker.AnnouncedCount() > 0 {
					armSettleForState()
				}
				return false, resolvedModel, nil
			}
			validCall, keep, _ := tools.ValidateAndFilterToolCall(decoded, ts.parsed.Raw.Tools, ts.parsed.Raw.ToolChoice, len(stepTracker.Dispatched()))
			if !keep {
				stepTracker.UnannounceWithName(callID, decoded.Name)
				prep.lastAnonIsNative = stepTracker.HasAnonymousStarted()
				prep.reconcileAnonNativePendingSlots(decoded.Name)
				if stepTracker.IsStepComplete() {
					m, fErr := finalizeToolStep()
					return true, m, fErr
				}
				if sawTerminalFrame && stepTracker.AnnouncedCount() == 0 && !stepTracker.HasDispatched() {
					m, fErr := finalizeTextDone()
					return true, m, fErr
				}
				if stepTracker.HasSeenGenerationDone() || stepTracker.HasDispatched() || stepTracker.AnnouncedCount() > 0 {
					armSettleForState()
				}
				return false, resolvedModel, nil
			}
			rawCallInput := validCall.InputJSON
			if len(validCall.InputJSON) > 0 {
				validCall.InputJSON = piiRedactor.RedactJSONValues(validCall.InputJSON)
			}
			wasKeyPreAnnounced := callID != "" && stepTracker.HasAnnounced(callID)
			_, consumedAnonKey := stepTracker.RecordDispatchedWithConsumedAnonKey(validCall)
			if !wasKeyPreAnnounced && prep.hasAnonNativePendingSlots() {
				prep.consumeMatchingAmbiguousArgFrames(validCall.Name, rawCallInput, consumedAnonKey)
			}
			prep.lastAnonIsNative = stepTracker.HasAnonymousStarted()
			prep.syncAnonNativePendingSlots()
			// Never exit early on singleToolOnly alone; wait for IsStepComplete() so extra
			// sibling calls set skippedExtraForSingle and prevent parking a mismatched WS (P1-6).
			if stepTracker.IsStepComplete() {
				m, fErr := finalizeToolStep()
				return true, m, fErr
			}
			armSettleForState()
			return false, resolvedModel, nil
		}

		if handled, approved, permErr := e.handleNativePermissionFrame(prep, frame, ft, plMap); handled {
			if permErr != nil {
				sendStopGen()
				retireOnCleanup(true)
				return true, resolvedModel, permErr
			}
			if approved {
				resetTimer(idleTimer, activeIdle)
				if stepTracker.HasDispatched() || stepTracker.AnnouncedCount() > 0 {
					armSettleForState()
				}
			}
			return false, resolvedModel, nil
		}

		if ft == "tool_progress" {
			resetTimer(idleTimer, activeIdle)
			toolID, toolName := tools.ExtractInboundToolFrameMetaForFrame(ft, frame.Payload, frame.Raw)
			if toolID != "" && toolName != "" && cloudToolNames[toolID] == "" {
				cloudToolNames[toolID] = toolName
			} else if toolName == "" && toolID != "" {
				toolName = cloudToolNames[toolID]
			}
			hasActiveAnonCloud := prep.hasActiveAnonCloud()
			if toolName == "" && toolID == "" && hasActiveAnonCloud {
				toolName = prep.primaryAnonCloudToolName()
			}
			if toolName == "" && prep.cloudAuditor != nil && (toolID != "" || hasActiveAnonCloud) {
				toolName = prep.cloudAuditor.ResolveToolName(toolID, toolName)
			}
			if toolID == "" && toolName == "" && !hasActiveAnonCloud && stepTracker.HasAnonymousAnnounced() {
				armSettleForState()
				return false, resolvedModel, nil
			}
			isNative := isNativeOutpostToolEvent(reg, stepTracker, toolID, toolName, plMap, prep.lastAnonIsNative, !hasActiveAnonCloud, prep.hasVerifiedFrameSessionOwnership(frame, plMap))
			if isForeignWrapperFrame(isNative, toolName, plMap) {
				if stepTracker.UnannounceForeign(toolID) {
					prep.lastAnonIsNative = stepTracker.HasAnonymousStarted()
					prep.syncAnonNativePendingSlots()
					if stepTracker.IsStepComplete() {
						m, fErr := finalizeToolStep()
						return true, m, fErr
					}
					if sawTerminalFrame && stepTracker.AnnouncedCount() == 0 && !stepTracker.HasDispatched() {
						m, fErr := finalizeTextDone()
						return true, m, fErr
					}
					if stepTracker.HasSeenGenerationDone() || stepTracker.HasDispatched() || stepTracker.AnnouncedCount() > 0 {
						armSettleForState()
					}
				}
				return false, resolvedModel, nil
			}
			if !isNative && toolName == "" {
				if fb := extractFallbackCloudToolName(plMap); fb != "" {
					toolName = fb
					if toolID != "" && cloudToolNames[toolID] == "" {
						cloudToolNames[toolID] = fb
					}
				}
			}
			if !isNative && isRetryableNativeUITool(toolName) {
				if stepTracker.HasDispatched() || stepTracker.AnnouncedCount() > 0 {
					armSettleForState()
				}
				return false, resolvedModel, nil
			}
			if !ts.cfg.AllowCloudSandboxTools && prep.cloudAuditor != nil && !isNative {
				if prep.cloudAuditor.AuditEvent(ft, toolID, toolName, frame.Payload) != tools.CloudToolAllow {
					sendStopGen()
					retireOnCleanup(true)
					return true, resolvedModel, classifyTransportErrWithContext(
						ctx,
						abi.NewError(abi.ErrorCodeRequestScoped, fmt.Sprintf("blocked cloud workspace tool %q on native_outpost turn for multi-tenant isolation", toolName), http.StatusForbidden),
						sse.HasEmitted(),
					)
				}
			}
			if stepTracker.HasDispatched() || stepTracker.AnnouncedCount() > 0 {
				armSettleForState()
			}
			return false, resolvedModel, nil
		}

		if ft == "tool_start" || ft == "tool_arguments" || ft == "tool_arguments_edited" || ft == "tool_call_update" || ft == "tool_complete" || ft == "tool_result" || ft == "tool_error" {
			resetTimer(idleTimer, activeIdle)
			if ft == "tool_start" || ft == "tool_arguments" || ft == "tool_arguments_edited" {
				stepTracker.NoteSubstepToolActivity()
			}
			toolID, toolName := tools.ExtractInboundToolFrameMetaForFrame(ft, frame.Payload, frame.Raw)
			alreadyTrackedCloudTool := (toolID != "" && cloudToolNames[toolID] != "") ||
				(toolID == "" && !prep.lastAnonIsNative && prep.hasActiveAnonCloud())
			if toolID != "" && toolName != "" && cloudToolNames[toolID] == "" {
				cloudToolNames[toolID] = toolName
			} else if toolName == "" && toolID != "" {
				toolName = cloudToolNames[toolID]
			}
			isOutputOrError := ft == "tool_complete" || ft == "tool_result" || ft == "tool_error"
			hasActiveAnonCloud := prep.hasActiveAnonCloud()
			preferCloudAnon := toolID == "" && toolName == "" &&
				((ft == "tool_complete" || ft == "tool_result") ||
					(ft == "tool_error" && hasActiveAnonCloud && (!prep.lastAnonIsNative || !hasNativeOutpostProof(plMap, sess.OutpostID))) ||
					(!isOutputOrError && hasActiveAnonCloud && (!prep.lastAnonIsNative || (ft == "tool_arguments_edited" && !hasNativeOutpostProof(plMap, sess.OutpostID)))))
			if preferCloudAnon {
				toolName = prep.primaryAnonCloudToolName()
			}
			if toolName == "" && prep.cloudAuditor != nil && (toolID != "" || ft == "tool_complete" || ft == "tool_result" || preferCloudAnon) {
				toolName = prep.cloudAuditor.ResolveToolName(toolID, toolName)
			}
			allowAnonNative := !isOutputOrError || (ft == "tool_error" && !preferCloudAnon)
			if preferCloudAnon && ft == "tool_arguments_edited" {
				allowAnonNative = false
			}
			if isNativeOutpostToolEvent(reg, stepTracker, toolID, toolName, plMap, prep.lastAnonIsNative, allowAnonNative, prep.hasVerifiedFrameSessionOwnership(frame, plMap)) {
				if (ft == "tool_arguments" || ft == "tool_call_update") && toolID == "" {
					if toolName == "" && resolveNativeTrackerClientName(reg, "", plMap) == "" && prep.lastAnonIsNative && prep.hasActiveAnonCloudWorkspaceTool() && !hasNativeOutpostProof(plMap, sess.OutpostID) {
						if !prep.recordAmbiguousAnonArgFrame(ft, frame.Payload) {
							if blockedTool, blocked := prep.replayAllRemainingAmbiguousAnonCloudFrames(ts.cfg.AllowCloudSandboxTools); blocked {
								sendStopGen()
								retireOnCleanup(true)
								return true, resolvedModel, classifyTransportErrWithContext(
									ctx,
									abi.NewError(abi.ErrorCodeRequestScoped, fmt.Sprintf("blocked cloud workspace tool %q on native_outpost turn for multi-tenant isolation", blockedTool), http.StatusForbidden),
									sse.HasEmitted(),
								)
							}
							if !prep.recordAmbiguousAnonArgFrame(ft, frame.Payload) {
								if blockedTool, blocked := prep.auditImmediateOversizedAmbiguousFrame(ts.cfg.AllowCloudSandboxTools, ft, frame.Payload); blocked {
									sendStopGen()
									retireOnCleanup(true)
									return true, resolvedModel, classifyTransportErrWithContext(
										ctx,
										abi.NewError(abi.ErrorCodeRequestScoped, fmt.Sprintf("blocked cloud workspace tool %q on native_outpost turn for multi-tenant isolation", blockedTool), http.StatusForbidden),
										sse.HasEmitted(),
									)
								}
							}
						}
					} else {
						prep.noteUnambiguousAnonNativeArgFrameWithToolName(toolName, plMap, frame.Payload)
					}
				}
				if ft == "tool_call_update" {
					stepTracker.NoteSubstepToolActivity()
				}
				preloadWatcher.Confirm()
				if ft == "tool_error" {
					resolvedClient := resolveNativeTrackerClientName(reg, toolName, plMap)
					stepTracker.UnannounceWithName(toolID, resolvedClient)
					prep.lastAnonIsNative = stepTracker.HasAnonymousStarted()
					prep.reconcileAnonNativePendingSlots(resolvedClient)
					if stepTracker.IsStepComplete() {
						m, fErr := finalizeToolStep()
						return true, m, fErr
					}
					if sawTerminalFrame && stepTracker.AnnouncedCount() == 0 && !stepTracker.HasDispatched() {
						m, fErr := finalizeTextDone()
						return true, m, fErr
					}
					if stepTracker.HasSeenGenerationDone() || stepTracker.HasDispatched() || stepTracker.AnnouncedCount() > 0 {
						armSettleForState()
					}
					return false, resolvedModel, nil
				}
				clientToolName := resolveNativeTrackerClientName(reg, toolName, plMap)
				if ft == "tool_start" {
					if toolID != "" {
						stepTracker.AnnounceToolStart(toolID, clientToolName)
					} else {
						anonKey := stepTracker.AnnounceAnonymous(clientToolName)
						effectiveClientName := clientToolName
						if effectiveClientName == "" {
							effectiveClientName = stepTracker.AnonymousKeyToolName(anonKey)
						}
						prep.lastAnonIsNative = true
						prep.activeAnonRetryableUITool = ""
						prep.noteAnonNativeToolStart(anonKey, effectiveClientName, tools.HasConcreteArgsInPayload(frame.Payload, strings.ToLower(strings.TrimSpace(toolName))))
					}
				} else if (ft == "tool_arguments" || ft == "tool_call_update") && toolID != "" {
					stepTracker.AnnounceWithName(toolID, clientToolName)
					prep.reconcileAnonNativePendingSlots(clientToolName)
				}
				if singleToolOnly && (stepTracker.AnnouncedCount() > 1 || (stepTracker.HasDispatched() && (toolID == "" || !stepTracker.HasDispatchedID(toolID)))) {
					skippedExtraForSingle = true
				}
				armSettleForState()
				return false, resolvedModel, nil
			}
			if isForeignWrapperFrame(false, toolName, plMap) {
				if stepTracker.UnannounceForeign(toolID) {
					prep.lastAnonIsNative = stepTracker.HasAnonymousStarted()
					prep.syncAnonNativePendingSlots()
					if stepTracker.IsStepComplete() {
						m, fErr := finalizeToolStep()
						return true, m, fErr
					}
					if sawTerminalFrame && stepTracker.AnnouncedCount() == 0 && !stepTracker.HasDispatched() {
						m, fErr := finalizeTextDone()
						return true, m, fErr
					}
					if stepTracker.HasSeenGenerationDone() || stepTracker.HasDispatched() || stepTracker.AnnouncedCount() > 0 {
						armSettleForState()
					}
				}
				return false, resolvedModel, nil
			}
			if toolName == "" {
				if fb := extractFallbackCloudToolName(plMap); fb != "" {
					toolName = fb
					if toolID != "" && cloudToolNames[toolID] == "" {
						cloudToolNames[toolID] = fb
					}
				}
			}
			normTool := strings.ToLower(strings.TrimSpace(toolName))
			hasConcreteArgs := false
			if ft == "tool_call_update" {
				hasConcreteArgs = tools.HasConcreteArgsInPayload(frame.Payload, normTool)
				if !alreadyTrackedCloudTool || hasConcreteArgs {
					stepTracker.NoteSubstepToolActivity()
				}
			}
			if ft == "tool_start" && toolID == "" {
				prep.lastAnonIsNative = false
				if isRetryableNativeUITool(normTool) {
					prep.activeAnonRetryableUITool = normTool
				} else {
					prep.activeAnonRetryableUITool = ""
					prep.pushAnonCloudToolStart(normTool)
				}
			}
			if isRetryableNativeUITool(normTool) {
				if ft == "tool_complete" || ft == "tool_result" || ft == "tool_error" {
					if toolID == "" {
						prep.activeAnonRetryableUITool = ""
					}
					if !prep.lastAnonIsNative && !prep.hasActiveAnonCloud() {
						prep.lastAnonIsNative = stepTracker.HasAnonymousStarted()
					}
					stepTracker.MarkSubstepBoundaryIfNoNativeCalls()
				}
				return false, resolvedModel, nil
			}
			if ft == "tool_complete" || ft == "tool_result" || ft == "tool_error" {
				if toolID == "" {
					if blockedTool, blocked := prep.completeAnonCloudToolAndReplay(ts.cfg.AllowCloudSandboxTools, toolName); blocked {
						sendStopGen()
						retireOnCleanup(true)
						return true, resolvedModel, classifyTransportErrWithContext(
							ctx,
							abi.NewError(abi.ErrorCodeRequestScoped, fmt.Sprintf("blocked cloud workspace tool %q on native_outpost turn for multi-tenant isolation", blockedTool), http.StatusForbidden),
							sse.HasEmitted(),
						)
					}
				}
				if ft == "tool_complete" || ft == "tool_result" {
					if !ts.cfg.AllowCloudSandboxTools && prep.cloudAuditor != nil {
						if prep.cloudAuditor.AuditEvent(ft, toolID, toolName, frame.Payload) != tools.CloudToolAllow {
							sendStopGen()
							retireOnCleanup(true)
							return true, resolvedModel, classifyTransportErrWithContext(
								ctx,
								abi.NewError(abi.ErrorCodeRequestScoped, fmt.Sprintf("blocked cloud workspace tool %q on native_outpost turn for multi-tenant isolation", toolName), http.StatusForbidden),
								sse.HasEmitted(),
							)
						}
					}
					e.recordNativeRasterOutput(prep, toolID, toolName, frame.Payload)
				} else {
					if prep.cloudAuditor != nil {
						prep.cloudAuditor.MarkCompleted(toolID, toolName)
					}
				}
				if !prep.lastAnonIsNative && !prep.hasActiveAnonCloud() {
					prep.lastAnonIsNative = stepTracker.HasAnonymousStarted()
				}
				stepTracker.MarkSubstepBoundaryIfNoNativeCalls()
				return false, resolvedModel, nil
			}
			if ft != "tool_call_update" {
				hasConcreteArgs = tools.HasConcreteArgsInPayload(frame.Payload, normTool)
			}
			if ft == "tool_call_update" && !hasConcreteArgs && toolID != "" && prep.approvedCloudToolIDs[toolID] {
				return false, resolvedModel, nil
			}
			if !ts.cfg.AllowCloudSandboxTools && prep.cloudAuditor != nil {
				if prep.cloudAuditor.AuditEvent(ft, toolID, toolName, frame.Payload) != tools.CloudToolAllow {
					sendStopGen()
					retireOnCleanup(true)
					return true, resolvedModel, classifyTransportErrWithContext(
						ctx,
						abi.NewError(abi.ErrorCodeRequestScoped, fmt.Sprintf("blocked cloud workspace tool %q on native_outpost turn for multi-tenant isolation", toolName), http.StatusForbidden),
						sse.HasEmitted(),
					)
				}
			}
			if toolID != "" && hasConcreteArgs {
				prep.approvedCloudToolIDs[toolID] = true
			}
			if tools.IsCloudRasterRenderTool(toolName) {
				nativeScope.SawRasterTool = true
				if prep.cloudAuditor != nil {
					prep.cloudAuditor.UpdateScope(func(s *tools.CloudToolAuditScope) { s.SawRasterTool = true })
				}
				e.nativePool.UpdateRasterState(sess, true, nil)
			}
			return false, resolvedModel, nil
		}

		switch {
		case ft == "message_start":
			receivedTextDelta = false
			if rm := extractModelIDFromFrame(frame); rm != "" {
				resolvedModel = rm
				e.recordObservedModel(ts.authID, ts.resolvedModel.AgentMode, rm)
			}
			stepTracker.ReopenIfNoNativeCalls()
			stepTracker.NoteSubstepProseOrStart()
			resetTimer(idleTimer, activeIdle)

		case ft == "routing_decision" || ft == "acp_metadata":
			resetTimer(idleTimer, activeIdle)
			if rm := extractModelIDFromFrame(frame); rm != "" {
				resolvedModel = rm
				e.recordObservedModel(ts.authID, ts.resolvedModel.AgentMode, rm)
			}

		case ft == "thinking_start":
			stepTracker.NoteSubstepProseOrStart()
			resetTimer(idleTimer, activeIdle)

		case ft == "thinking_complete":
			stepTracker.NoteSubstepProseOrStart()
			resetTimer(idleTimer, activeIdle)
			if tRem := proseFilter.FlushThinking(); tRem != "" && !suppressOutboundThinking {
				if err := sse.EmitThinking(tRem); err != nil {
					sendStopGen()
					retireOnCleanup(false)
					return true, resolvedModel, err
				}
			}

		case isThinkingDeltaFrame(ft):
			delta := extractDeltaPayload(frame.Payload, "thinking", "thought", "delta", "text", "content")
			if delta != "" {
				stepTracker.NoteSubstepProseOrStart()
				resetTimer(idleTimer, activeIdle)
				if !suppressOutboundThinking {
					if segRem := proseFilter.FlushSegmentCleanAndRedact(); segRem != "" {
						if err := feedGuardedText(segRem); err != nil {
							sendStopGen()
							retireOnCleanup(false)
							return true, resolvedModel, err
						}
						if hit, _ := proseFilter.StopHit(); hit {
							sendStopGen()
							m, fErr := finalizeTextDone()
							return true, m, fErr
						}
					}
					if !leadTextChecked && leadTextBuf.Len() > 0 {
						if err := flushLeadBuf(); err != nil {
							sendStopGen()
							retireOnCleanup(false)
							return true, resolvedModel, err
						}
						if hit, _ := proseFilter.StopHit(); hit {
							sendStopGen()
							m, fErr := finalizeTextDone()
							return true, m, fErr
						}
					}
					if tail := proseFilter.FlushPendingStopTail(); tail != "" {
						assistantText.WriteString(tail)
						if err := sse.EmitText(tail); err != nil {
							sendStopGen()
							retireOnCleanup(false)
							return true, resolvedModel, err
						}
					}
					if err := emitRoutedBannerIfNeeded(); err != nil {
						sendStopGen()
						retireOnCleanup(false)
						return true, resolvedModel, err
					}
					safe := proseFilter.FeedThinking(delta)
					if safe != "" {
						if err := sse.EmitThinking(safe); err != nil {
							sendStopGen()
							retireOnCleanup(false)
							return true, resolvedModel, err
						}
					}
				}
			}

		case isTextDeltaFrame(ft):
			delta := extractDeltaPayload(frame.Payload, "delta", "text", "content")
			if delta != "" {
				receivedTextDelta = true
				stepTracker.NoteSubstepProseOrStart()
				resetTimer(idleTimer, activeIdle)
				emptyContinuations = 0
				if tRem := proseFilter.FlushThinking(); tRem != "" && !suppressOutboundThinking {
					if err := sse.EmitThinking(tRem); err != nil {
						sendStopGen()
						retireOnCleanup(false)
						return true, resolvedModel, err
					}
				}
				clean := proseFilter.FeedCleanAndRedact(delta)
				if err := feedGuardedText(clean); err != nil {
					sendStopGen()
					retireOnCleanup(false)
					return true, resolvedModel, err
				}
				if hit, _ := proseFilter.StopHit(); hit {
					sendStopGen()
					m, fErr := finalizeTextDone()
					return true, m, fErr
				}
			}

		case ft == "text_complete":
			if !receivedTextDelta {
				full := extractDeltaPayload(frame.Payload, "text", "content", "delta")
				if full != "" {
					stepTracker.NoteSubstepProseOrStart()
					resetTimer(idleTimer, activeIdle)
					emptyContinuations = 0
					if tRem := proseFilter.FlushThinking(); tRem != "" && !suppressOutboundThinking {
						if err := sse.EmitThinking(tRem); err != nil {
							sendStopGen()
							retireOnCleanup(false)
							return true, resolvedModel, err
						}
					}
					clean := proseFilter.FeedCleanAndRedact(full)
					if err := feedGuardedText(clean); err != nil {
						sendStopGen()
						retireOnCleanup(false)
						return true, resolvedModel, err
					}
					if hit, _ := proseFilter.StopHit(); hit {
						sendStopGen()
						m, fErr := finalizeTextDone()
						return true, m, fErr
					}
				}
			}

		case isUsageFrame(ft):
			resetTimer(idleTimer, activeIdle)
			processUsage(frame)
			stepTracker.OnUsageFrame()
			if stepTracker.IsStepComplete() {
				m, fErr := finalizeToolStep()
				return true, m, fErr
			}
			if stepTracker.HasDispatched() || stepTracker.AnnouncedCount() > 0 {
				armSettleForState()
			}

		case ft == "message_complete":
			if hasContinuationExpected(frame.Payload) {
				emptyContinuations++
				receivedTextDelta = false
				if emptyContinuations <= maxNativeEmptyContinuations {
					stepTracker.MarkSubstepBoundaryIfNoNativeCalls()
					resetTimer(idleTimer, activeIdle)
					return false, resolvedModel, nil
				}
			}
			if sr, has := claudestream.ExtractUpstreamStopReasonExplicit(plMap); has {
				upstreamStopReason = sr
			}
			sawTerminalFrame = true
			stepTracker.MarkGenerationDone()
			if stepTracker.IsStepComplete() {
				m, fErr := finalizeToolStep()
				return true, m, fErr
			}
			if stepTracker.HasDispatched() || stepTracker.AnnouncedCount() > 0 {
				armSettleForState()
				return false, resolvedModel, nil
			}
			m, fErr := finalizeTextDone()
			return true, m, fErr

		case isTurnTerminalFrame(ft):
			if sr, has := claudestream.ExtractUpstreamStopReasonExplicit(plMap); has {
				upstreamStopReason = sr
			}
			sawTerminalFrame = true
			stepTracker.MarkGenerationDone()
			if stepTracker.IsStepComplete() {
				m, fErr := finalizeToolStep()
				return true, m, fErr
			}
			if stepTracker.HasDispatched() || stepTracker.AnnouncedCount() > 0 {
				armSettleForState()
				return false, resolvedModel, nil
			}
			m, fErr := finalizeTextDone()
			return true, m, fErr

		case ft == "turn_aborted":
			if stepTracker.IsStepComplete() {
				m, fErr := finalizeToolStep()
				return true, m, fErr
			}
			abCode, reason, st, retryAfter, isGuardrail := parseTurnAbortedFrame(frame, piiRedactor.RedactString)
			if isGuardrail {
				_ = flushAllBuffers(false)
				if !sse.HasVisibleOutput() {
					_ = sse.EmitText(abi.RedactText(firstNonEmptyStr(reason, "Request blocked by Amazon Quick content guardrail. Rephrase, or start a new chat.")))
				}
				retireOnCleanup(true)
				if err := sse.FinalizePayloadWithStopSequence("refusal", ""); err != nil {
					return true, resolvedModel, err
				}
				return true, resolvedModel, nil
			}
			retireOnCleanup(true)
			return true, resolvedModel, classifyNativeWSError(ts, frame, abCode, firstNonEmptyStr(reason, "upstream aborted native turn"), st, retryAfter, sse.HasEmitted())

		case isWSErrorFrame(ft) || ft == "guardrail_blocked" || ft == "guardrail_intervention":
			code, msg, st, retryAfter := parseWSErrorFrame(frame)
			msg = piiRedactor.RedactString(msg)
			if !isNonRefusalHTTPStatus(st) && !isExplicitNonRefusalCode(code) && !shouldTreatAsNonRefusalMsg(code, msg, st) &&
				(ft == "guardrail_blocked" || ft == "guardrail_intervention" || claudestream.IsGuardrailRefusal(code) || isContentFiltered(code, msg)) {
				_ = flushAllBuffers(false)
				if !sse.HasVisibleOutput() {
					_ = sse.EmitText(abi.RedactText(firstNonEmptyStr(msg, "Request blocked by Amazon Quick content guardrail. Rephrase, or start a new chat.")))
				}
				retireOnCleanup(true)
				if err := sse.FinalizePayloadWithStopSequence("refusal", ""); err != nil {
					return true, resolvedModel, err
				}
				return true, resolvedModel, nil
			}
			effCode := resolveNonRefusalEffCode(code, ft, msg)
			retireOnCleanup(true)
			return true, resolvedModel, classifyNativeWSError(ts, frame, effCode, msg, st, retryAfter, sse.HasEmitted())
		}
		return false, resolvedModel, nil
	}

	for _, uf := range prep.bufferedUsage {
		processUsage(uf)
	}
	prep.bufferedUsage = nil

	if prep.firstEvent != nil {
		first := *prep.firstEvent
		prep.firstEvent = nil
		if done, m, err := handleEvent(first); done {
			return m, err
		}
	}
	if len(prep.bufferedEvents) > 0 {
		buffered := prep.bufferedEvents
		prep.bufferedEvents = nil
		for _, bev := range buffered {
			if done, m, err := handleEvent(bev); done {
				return m, err
			}
		}
	}

	for {
		select {
		case <-ctx.Done():
			sendStopGen()
			retireOnCleanup(false)
			return resolvedModel, classifyTransportErrWithContext(ctx, ctx.Err(), sse.HasEmitted())

		case <-turnTimer.C:
			sendStopGen()
			retireOnCleanup(false)
			return resolvedModel, classifyTransportErrWithContext(
				ctx,
				abi.NewError(abi.ErrorCodeTransientTransport, fmt.Sprintf("native_outpost turn exceeded max timeout (%s)", turnTimeout), http.StatusGatewayTimeout),
				sse.HasEmitted(),
			)

		case <-idleTimer.C:
			sendStopGen()
			retireOnCleanup(false)
			return resolvedModel, classifyTransportErrWithContext(
				ctx,
				abi.NewError(abi.ErrorCodeTransientTransport, fmt.Sprintf("native_outpost stream idle timeout (%s)", activeIdle), http.StatusGatewayTimeout),
				sse.HasEmitted(),
			)

		case <-settleTimer.ch():
			if tc, ok := sess.Conn.(*transport.Conn); ok && tc.HasPendingChunks() && chunkExtends < 3 {
				chunkExtends++
				settleTimer.arm(min(approvedWait, 2*time.Second))
				continue
			}
			settleTimer.stop()
			if stepTracker.HasDispatched() {
				return finalizeToolStep()
			}
			if stepTracker.HasUnfulfilledApproval() {
				retireOnCleanup(true)
				return resolvedModel, classifyTransportErrWithContext(
					ctx,
					abi.NewError(abi.ErrorCodeStreamTruncated, "approved native tool_call did not arrive before delivery timeout", http.StatusBadGateway),
					sse.HasEmitted(),
				)
			}
			if stepTracker.HasSeenGenerationDone() {
				return finalizeTextDone()
			}

		case <-pingCh:
			if time.Since(sse.LastEmitTime()) >= 14*time.Second {
				if err := sse.EnsureStarted(); err != nil {
					sendStopGen()
					retireOnCleanup(false)
					return resolvedModel, err
				}
				if err := sse.EmitPing(); err != nil {
					sendStopGen()
					retireOnCleanup(false)
					return resolvedModel, err
				}
			}

		case ev, ok := <-sess.Conn.Events():
			if !ok {
				if stepTracker.HasDispatched() {
					return finalizeToolStep()
				}
				e.nativePool.RetireSession(sess, false)
				return resolvedModel, classifyTransportErrWithContext(
					ctx,
					abi.NewError(abi.ErrorCodeTransientTransport, "native_outpost websocket closed mid-turn", http.StatusBadGateway),
					sse.HasEmitted(),
				)
			}
			if done, m, err := handleEvent(ev); done {
				return m, err
			}
		}
	}
}
