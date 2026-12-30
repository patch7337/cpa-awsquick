package claude

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/attachment"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/nativeoutpost"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickclean"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
	"github.com/google/uuid"
)

func (e *Executor) poolLogFunc() func(level, msg string, fields map[string]any) {
	if e == nil || e.logger == nil {
		return nil
	}
	return e.logger.Log
}

func (e *Executor) dialNativeOutpostConn(ctx context.Context, ts *turnSession, outpostID string) (nativeoutpost.Conn, error) {
	if e.nativeDialerForTest != nil {
		return e.nativeDialerForTest(ctx, ts, outpostID)
	}
	snap := transport.AuthSnapshot{
		AuthID:           ts.authID,
		AccountEpoch:     ts.boundAccountEpoch(),
		Provider:         ts.cred.NormalizedProvider(),
		Stage:            ts.cred.NormalizedStage(),
		IDToken:          firstNonEmptyStr(ts.cred.PreferredAIDPToken(), ts.cred.AccessToken),
		ActorARN:         ts.cred.ActorARN,
		WSHost:           ts.cred.EffectiveWSHost(ts.cfg),
		WSPath:           ts.cred.EffectiveWSPath(ts.cfg),
		OutpostID:        outpostID,
		ClientInstanceID: ts.cred.ClientInstanceID,
		ProxyURL:         ts.proxyURL,
	}
	if e.coord != nil && ts.authID != "" {
		e.coord.PrepareWSDial(ts.authID, 4)
	} else if e.pool != nil && ts.authID != "" {
		_, _, stdTotal := e.pool.AccountConnStats(ts.authID)
		nativeTotal := e.nativePool.AccountConnCount(ts.authID)
		if stdTotal+nativeTotal >= 4 {
			e.pool.EvictIdleForAccount(ts.authID)
		}
	}
	conn, err := transport.Dial(ctx, snap, ts.cfg, transport.DefaultHandshakeTimeout, e.poolLogFunc())
	if err != nil && transport.IsConnectionLimitError(err) {
		freedNative := e.nativePool.EvictOldestIdle(ts.authID)
		freedStd := 0
		if e.pool != nil {
			freedStd = e.pool.EvictIdleForAccount(ts.authID)
		}
		if freedNative || freedStd > 0 {
			timer := time.NewTimer(150 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
			conn, err = transport.Dial(ctx, snap, ts.cfg, transport.DefaultHandshakeTimeout, e.poolLogFunc())
		}
	}
	if err != nil {
		return nil, err
	}
	conn.SetDedicatedOutpost(true)
	if e.authMgr != nil && ts.authID != "" && !conn.IsCBOR() {
		authMgr := e.authMgr
		authID := ts.authID
		cfgStore := e.cfgStore
		expectedEpoch := ts.boundAccountEpoch()
		origCred := ts.cred
		conn.SetTokenRefresh(func(rctx context.Context) (string, error) {
			curCfg := cfgStore.Get()
			if !curCfg.Enabled {
				return "", fmt.Errorf("plugin disabled")
			}
			if expectedEpoch == 0 || authMgr.AccountEpoch(authID) != expectedEpoch {
				return "", nativeoutpost.ErrJanitorAccountRemoved
			}
			cached, ok := authMgr.GetLatestCached(authID)
			if !ok {
				return "", nativeoutpost.ErrJanitorAccountRemoved
			}
			if !auth.SameAccountLineage(cached, origCred) {
				return "", nativeoutpost.ErrJanitorAccountRemoved
			}
			effProxy := auth.ResolveAccountProxyState(nil, nil, nil, cached.ProxyURL).EffectiveProxy(curCfg.ProxyURL, authMgr.HostProxyURL())
			if cached.NeedsRefresh(time.Now().UTC(), 3*time.Minute) && cached.RefreshToken != "" {
				refreshed, rErr := authMgr.RefreshCredential(rctx, authID, cached, effProxy, true)
				if rErr != nil {
					return "", rErr
				}
				cached = refreshed
			}
			return firstNonEmptyStr(cached.PreferredAIDPToken(), cached.AccessToken), nil
		}, 12*time.Minute)
	}
	return conn, nil
}

func (e *Executor) prepareNativePath2(
	ctx context.Context,
	ts *turnSession,
	sse *SSEWriter,
	estIn int,
	extracted nativeExtractedTurn,
	forcedToolName string,
	singleToolOnly bool,
) (*preparedNativeAttempt, error) {
	// Free any abandoned parked WS for this conversation (e.g. Esc / user started new prompt
	// without returning tool_result) before opening a fresh Path 2 run (P1-6).
	if e.nativePool != nil && ts.authID != "" {
		e.nativePool.RetireIdleForConversation(ts.authID, ts.sessKey.ConversationKey, ts.nativeBaseConvKey())
	}

	priorTurns, latestUserText, endsWithToolResult := splitHistoryForNativeImport(extracted.StructuredHistory)
	if len(priorTurns) > 0 {
		sanitizedPrior := make([]nativeoutpost.HistoryTurn, len(priorTurns))
		for i, t := range priorTurns {
			cp := t
			if t.Role == "user" {
				blks := make([]nativeoutpost.HistoryBlock, len(t.Blocks))
				copy(blks, t.Blocks)
				for j := range blks {
					if blks[j].Type == "text" && blks[j].Text != "" {
						blks[j].Text = sanitizeOutboundTurnText(blks[j].Text)
					}
				}
				cp.Blocks = blks
			}
			sanitizedPrior[i] = cp
		}
		priorTurns = sanitizedPrior
	}
	const maxNativePath2TotalAttempts = 6
	preloadRetriesUsed := 0
	retriedUIReaction := false
	retriedGuardrail := false
	retriedEmpty := false
	retriedTransient := false
	forceNoIncognito := false
	forceOOBOffload := false

	for attempt := 0; attempt < maxNativePath2TotalAttempts; attempt++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if sse != nil && !sse.emitLive {
			sse.ResetForUncommittedRetry(estIn)
		}

		var (
			prep      *preparedNativeAttempt
			retryNext bool
			attErr    error
		)
		prep, retryNext, attErr = e.runNativePath2Attempt(
			ctx, ts, extracted, priorTurns, latestUserText, endsWithToolResult,
			forcedToolName, singleToolOnly, attempt, maxNativePath2TotalAttempts,
			&preloadRetriesUsed, &retriedUIReaction, &retriedGuardrail, &retriedEmpty, &retriedTransient,
			&forceNoIncognito, &forceOOBOffload,
		)
		if attErr == nil && prep != nil {
			return prep, nil
		}
		if retryNext {
			continue
		}
		return nil, attErr
	}
	return nil, abi.NewError(abi.ErrorCodeTransientTransport, "native_outpost failed after preload retries", http.StatusBadGateway)
}

func (e *Executor) runNativePath2Attempt(
	ctx context.Context,
	ts *turnSession,
	extracted nativeExtractedTurn,
	priorTurns []nativeoutpost.HistoryTurn,
	latestUserText string,
	endsWithToolResult bool,
	forcedToolName string,
	singleToolOnly bool,
	attempt int,
	totalAttempts int,
	preloadRetriesUsed *int,
	retriedUIReaction *bool,
	retriedGuardrail *bool,
	retriedEmpty *bool,
	retriedTransient *bool,
	forceNoIncognito *bool,
	forceOOBOffload *bool,
) (*preparedNativeAttempt, bool, error) {
	coordEvicted := 0
	if e.coord != nil && ts.authID != "" {
		coordEvicted = e.coord.EnsureRunSlotForTurn(ts.authID)
	}
	evicted, releaseSlot := e.nativePool.AcquireRunSlot(ts.authID)
	evicted += coordEvicted
	defer releaseSlot()
	if evicted > 0 && e.nativeDialerForTest == nil {
		t := time.NewTimer(200 * time.Millisecond)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, false, ctx.Err()
		case <-t.C:
		}
	}

	outpostID := uuid.NewString()
	threadID := uuid.NewString()
	workingSessionID := uuid.NewString()
	deviceName := nativeoutpost.DeriveOutpostDeviceName(threadID)
	reg := nativeoutpost.NewToolRegistryWithPinned(ts.parsed.Raw.Tools, deviceName, forcedToolName, extracted.PinnedToolNames, nativeoutpost.MaxNativeOutpostTools)
	fp := reg.Fingerprint()
	startGen := e.nativePool.GetGeneration(ts.authID)

	conn, dErr := e.dialNativeOutpostConn(ctx, ts, outpostID)
	if dErr != nil {
		abiErr := classifyTransportErrWithContext(ctx, dErr, false)
		if isRetryableAuthCode(abiErr) && !ts.retries.auth && ts.cred.RefreshToken != "" && e.authMgr != nil {
			ts.retries.auth = true
			if refreshed, rErr := e.authMgr.RefreshCredentialAfter401(ctx, ts.authID, ts.cred, ts.proxyURL); rErr == nil {
				ts.cred = refreshed
				return nil, true, nil
			}
		}
		if isTransientTransportCode(abiErr) && !*retriedTransient && ctx.Err() == nil && attempt+1 < totalAttempts {
			*retriedTransient = true
			if !ts.waitTransientRetryJitter(ctx) {
				return nil, false, classifyTransportErrWithContext(ctx, ctx.Err(), false)
			}
			return nil, true, nil
		}
		return nil, false, abiErr
	}

	target := ts.nativeAPITarget(outpostID, workingSessionID)
	if putErr := e.nativeAPI.PutOutpost(ctx, ts.cfg, target, nativeoutpost.PutOutpostParams{
		OutpostID:    outpostID,
		Name:         deviceName,
		Capabilities: []any{reg.BuildCapabilityPayload()},
		Status:       "ONLINE",
	}); putErr != nil {
		conn.Close()
		if isRetryableAuthCode(AsABIOrNil(putErr)) && !ts.retries.auth && ts.cred.RefreshToken != "" && e.authMgr != nil {
			ts.retries.auth = true
			if refreshed, rErr := e.authMgr.RefreshCredentialAfter401(ctx, ts.authID, ts.cred, ts.proxyURL); rErr == nil {
				ts.cred = refreshed
				return nil, true, nil
			}
		}
		return nil, false, putErr
	}

	acctEpoch := ts.boundAccountEpoch()
	useIncognito := ts.cfg.Incognito && !*forceNoIncognito
	sess := &nativeoutpost.ParkedSession{
		Key:                   fmt.Sprintf("%s|%s|%s", ts.authID, ts.sessKey.ConversationKey, outpostID),
		AuthID:                ts.authID,
		AccountEpoch:          acctEpoch,
		LineageKey:            ts.cred.AccountLineageKey(),
		ConversationKey:       ts.sessKey.ConversationKey,
		BaseConvKey:           ts.nativeBaseConvKey(),
		Conn:                  conn,
		OutpostID:             outpostID,
		ThreadID:              threadID,
		WorkingSessionID:      workingSessionID,
		DeviceName:            deviceName,
		RegisteredFingerprint: fp,
		AllowTaskStreamScope:  false,
		IsIncognito:           useIncognito,
		Target:                target,
		Cfg:                   ts.cfg,
		Busy:                  true,
	}
	if !e.nativePool.RegisterBusyIfGen(sess, startGen) {
		e.nativePool.RetireSession(sess, true)
		return nil, false, abi.NewError(abi.ErrorCodeTransientTransport, "native_outpost session invalidated during setup", http.StatusServiceUnavailable)
	}
	releaseSlot()

	// Panic/early-return guard: retire sess unless handed off cleanly as preparedNativeAttempt (P2-4).
	handedOff := false
	defer func() {
		if !handedOff {
			e.nativePool.RetireSession(sess, true)
		}
	}()

	syncRefreshedAuth := func() {
		target = ts.nativeAPITarget(outpostID, workingSessionID)
		e.nativePool.UpdateSessionRuntime(sess, target, ts.cfg, nil, false)
		if tc, ok := conn.(*transport.Conn); ok && !tc.IsCBOR() && target.BearerToken != "" {
			_ = tc.RefreshTokenNow(target.BearerToken)
		}
	}

	mediaMinIdx := 0
	if len(priorTurns) > 0 && !extracted.HasEarlierMedia {
		mediaMinIdx = extracted.LastUserStartMsgIdx
	}
	for idx, boundTID := range ts.uploadedMediaThread {
		if boundTID != "" && boundTID != threadID {
			delete(ts.uploadedMedia, idx)
			delete(ts.uploadedMediaThread, idx)
			if idx >= 0 && idx < len(ts.parsed.Media) {
				delete(ts.markerMap, ts.parsed.Media[idx].Placeholder)
			}
		}
	}
	prevAuthRetriedMedia := ts.retries.auth
	if err := e.ensureMediaUploadedWithCache(ctx, ts.cfg, &ts.cred, ts.authID, ts.proxyURL, ts.parsed.Media, mediaMinIdx, ts.uploadedMedia, ts.markerMap, &ts.retries.auth, ts.attCache); err != nil {
		return nil, false, err
	}
	if !prevAuthRetriedMedia && ts.retries.auth {
		syncRefreshedAuth()
	}

	historyImported := false
	if len(priorTurns) > 0 {
		importTurns := priorTurns
		if len(ts.parsed.Media) > 0 || len(ts.markerMap) > 0 {
			effectiveMarkers := make(map[string]string, len(ts.parsed.Media)+len(ts.markerMap))
			for _, m := range ts.parsed.Media {
				if m.Placeholder != "" {
					effectiveMarkers[m.Placeholder] = "[Attached file: " + firstNonEmptyStr(m.Filename, "attachment") + "]"
				}
			}
			for k, v := range ts.markerMap {
				effectiveMarkers[k] = v
			}
			resolvedTurns := make([]nativeoutpost.HistoryTurn, len(priorTurns))
			for i, t := range priorTurns {
				cp := t
				blks := make([]nativeoutpost.HistoryBlock, len(t.Blocks))
				copy(blks, t.Blocks)
				for j := range blks {
					if blks[j].Text != "" {
						blks[j].Text = replacePlaceholders(blks[j].Text, effectiveMarkers)
					}
					if blks[j].Content != "" {
						blks[j].Content = replacePlaceholders(blks[j].Content, effectiveMarkers)
					}
				}
				cp.Blocks = blks
				resolvedTurns[i] = cp
			}
			importTurns = resolvedTurns
		}
		if events := nativeoutpost.BuildQuickHistoryEvents(importTurns, threadID, deviceName); len(events) > 0 {
			_, _, impErr := e.nativeAPI.ImportSessionHistory(ctx, ts.cfg, target, nativeoutpost.ImportHistoryParams{
				ThreadID:         threadID,
				OutpostID:        outpostID,
				WorkingSessionID: workingSessionID,
				Events:           events,
				Title:            deriveThreadTitle(ts.parsed),
				Incognito:        useIncognito,
			})
			if impErr != nil && isRetryableAuthCode(AsABIOrNil(impErr)) && !ts.retries.auth && ts.cred.RefreshToken != "" && e.authMgr != nil {
				ts.retries.auth = true
				if refreshed, rErr := e.authMgr.RefreshCredentialAfter401(ctx, ts.authID, ts.cred, ts.proxyURL); rErr == nil {
					ts.cred = refreshed
					syncRefreshedAuth()
					// Rotate to a fresh threadID/workingSessionID so a partially imported session
					// from the failed batch never collides on duplicate session_id/events.
					threadID = uuid.NewString()
					workingSessionID = uuid.NewString()
					target.WorkingSessionID = workingSessionID
					e.nativePool.UpdateSessionThread(sess, threadID, workingSessionID)
					events = nativeoutpost.BuildQuickHistoryEvents(importTurns, threadID, deviceName)
					_, _, impErr = e.nativeAPI.ImportSessionHistory(ctx, ts.cfg, target, nativeoutpost.ImportHistoryParams{
						ThreadID:         threadID,
						OutpostID:        outpostID,
						WorkingSessionID: workingSessionID,
						Events:           events,
						Title:            deriveThreadTitle(ts.parsed),
						Incognito:        useIncognito,
					})
				}
			}
			if impErr == nil {
				historyImported = true
			} else if ctx.Err() != nil {
				return nil, false, ctx.Err()
			} else {
				threadID = uuid.NewString()
				workingSessionID = uuid.NewString()
				target.WorkingSessionID = workingSessionID
				e.nativePool.UpdateSessionThread(sess, threadID, workingSessionID)
				if mediaMinIdx > 0 {
					mediaMinIdx = 0
					prevAuthRetried2 := ts.retries.auth
					if err := e.ensureMediaUploadedWithCache(ctx, ts.cfg, &ts.cred, ts.authID, ts.proxyURL, ts.parsed.Media, 0, ts.uploadedMedia, ts.markerMap, &ts.retries.auth, ts.attCache); err != nil {
						return nil, false, err
					}
					if !prevAuthRetried2 && ts.retries.auth {
						syncRefreshedAuth()
					}
				}
			}
		}
	}

	sentSessionCreate := false
	if !historyImported && !useIncognito {
		if err := conn.Send(transport.BuildSessionCreateFrame(threadID, deriveThreadTitle(ts.parsed))); err == nil {
			sentSessionCreate = true
		}
	}
	snap := transport.AuthSnapshot{
		AuthID:           ts.authID,
		AccountEpoch:     ts.boundAccountEpoch(),
		Provider:         ts.cred.NormalizedProvider(),
		Stage:            ts.cred.NormalizedStage(),
		OutpostID:        outpostID,
		ClientInstanceID: ts.cred.ClientInstanceID,
	}
	if err := conn.Send(transport.BuildThreadSessionConnectFrame(snap, ts.cfg, threadID, useIncognito, useIncognito)); err != nil {
		abiErr := classifyTransportErrWithContext(ctx, err, false)
		if isTransientTransportCode(abiErr) && !*retriedTransient && ctx.Err() == nil && attempt+1 < totalAttempts {
			*retriedTransient = true
			if !ts.waitTransientRetryJitter(ctx) {
				return nil, false, classifyTransportErrWithContext(ctx, ctx.Err(), false)
			}
			return nil, true, nil
		}
		return nil, false, abiErr
	}
	if tc, ok := conn.(*transport.Conn); ok {
		tc.SetLastThreadID(threadID)
	}

	var turnAtts []attachment.AttachmentRef
	for i, m := range ts.parsed.Media {
		if m.FromIndex < mediaMinIdx {
			continue
		}
		if ref, ok := ts.uploadedMedia[i]; ok {
			turnAtts = append(turnAtts, ref)
		}
	}

	if sentSessionCreate && len(turnAtts) > 0 && hasUnboundAttachmentPath(turnAtts) && e.nativeDialerForTest == nil {
		if scErr := awaitNativeSessionCreated(ctx, ts, conn, threadID, outpostID, useIncognito, nativeSessionCreatedWait); scErr != nil {
			if errors.Is(scErr, errNativeIncognitoDowngrad) && !*forceNoIncognito {
				*forceNoIncognito = true
				e.logWarn("native_outpost incognito refused during session_create; retrying with incognito=false", map[string]any{
					"auth_id":   ts.authID,
					"thread_id": threadID,
				})
				return nil, true, nil
			}
			return nil, false, scErr
		}
	}

	bearer := firstNonEmptyStr(ts.cred.PreferredAIDPToken(), ts.cred.AccessToken)
	if len(turnAtts) > 0 && hasUnboundAttachmentPath(turnAtts) {
		bound, bErr := ts.deliverAttachmentsToThread(ctx, bearer, threadID, turnAtts)
		if bErr != nil && isRetryableAuthCode(AsABIOrNil(bErr)) && !ts.retries.auth && ts.cred.RefreshToken != "" && e.authMgr != nil {
			ts.retries.auth = true
			if refreshed, rErr := e.authMgr.RefreshCredentialAfter401(ctx, ts.authID, ts.cred, ts.proxyURL); rErr == nil {
				ts.cred = refreshed
				syncRefreshedAuth()
				bearer = firstNonEmptyStr(ts.cred.PreferredAIDPToken(), ts.cred.AccessToken)
				bound, bErr = ts.deliverAttachmentsToThread(ctx, bearer, threadID, turnAtts)
			}
		}
		if bErr != nil {
			return nil, false, bErr
		}
		turnAtts = bound
		for i := range ts.uploadedMedia {
			ts.uploadedMediaThread[i] = threadID
		}
	}

	cleanSys := ts.buildNativeCleanSystemPrompt(extracted)
	if structConstraint := BuildStructuredOutputConstraint(ts.parsed.Raw.OutputConfig); structConstraint != "" {
		cleanSys = joinNonEmptyPromptParts(structConstraint, cleanSys)
	}
	routingPrompt := reg.BuildRoutingPrompt(outpostID, ts.parsed.Raw.ToolChoice)
	combinedCustomPrompt := joinNonEmptyPromptParts(cleanSys, routingPrompt)

	var userText string
	if historyImported {
		if endsWithToolResult {
			var trailingExtra []string
			if extracted.TrailingUserText != "" {
				trailingExtra = append(trailingExtra, sanitizeOutboundTurnText(replacePlaceholders(extracted.TrailingUserText, ts.markerMap)))
			}
			for i, m := range ts.parsed.Media {
				if m.FromIndex < extracted.LastUserStartMsgIdx {
					continue
				}
				if rep, ok := ts.markerMap[m.Placeholder]; ok && strings.TrimSpace(rep) != "" {
					if !strings.Contains(strings.Join(trailingExtra, "\n"), rep) {
						trailingExtra = append(trailingExtra, rep)
					}
				} else if ref, ok := ts.uploadedMedia[i]; ok && strings.TrimSpace(ref.Filename) != "" {
					p := firstNonEmptyStr(ref.Path, "workspace/attached_files/"+ref.Filename)
					note := fmt.Sprintf("[Attached file: %s at %s]", ref.Filename, p)
					if !strings.Contains(strings.Join(trailingExtra, "\n"), ref.Filename) {
						trailingExtra = append(trailingExtra, note)
					}
				}
			}
			userText = firstNonEmptyStr(strings.TrimSpace(strings.Join(trailingExtra, "\n\n")), "Continue based on the tool results above.")
		} else {
			var trailingRendered []string
			if extracted.LastUserStartMsgIdx >= 0 && extracted.LastUserStartMsgIdx < len(ts.parsed.Turns) {
				for i := extracted.LastUserStartMsgIdx; i < len(ts.parsed.Turns); i++ {
					if ts.parsed.Turns[i].Role == "user" {
						t := sanitizeOutboundTurnText(replacePlaceholders(ts.parsed.Turns[i].RenderedText, ts.markerMap))
						if strings.TrimSpace(t) != "" {
							trailingRendered = append(trailingRendered, t)
						}
					}
				}
			}
			userText = firstNonEmptyStr(
				strings.TrimSpace(strings.Join(trailingRendered, "\n\n")),
				sanitizeOutboundTurnText(latestUserText),
				sanitizeOutboundTurnText(extracted.TrailingUserText),
				"Continue.",
			)
		}
	} else {
		var parts []string
		for i, t := range ts.parsed.Turns {
			txt := sanitizeOutboundTurnText(replacePlaceholders(t.RenderedText, ts.markerMap))
			txt = neutralizeXMLHistoryForNative(txt, ts.upstreamAliases)
			if i == len(ts.parsed.Turns)-1 && t.Role == "user" {
				parts = append(parts, txt)
			} else {
				parts = append(parts, fmt.Sprintf("### Turn %d (%s)\n%s", i+1, t.Role, txt))
			}
		}
		userText = strings.TrimSpace(strings.Join(parts, "\n\n"))
		if userText == "" {
			userText = "Continue."
		}
	}

	maxFrame := ts.cfg.MaxFrameBytes
	if maxFrame <= 0 {
		maxFrame = config.DefaultMaxFrameBytes
	}
	isGW := ts.cred.IsGateway()
	customForFrame := combinedCustomPrompt
	overflowFallback := strings.ToLower(strings.TrimSpace(ts.cfg.OverflowFallback))
	env := ts.buildNativeUserMessage(threadID, outpostID, userText, turnAtts, customForFrame, useIncognito)
	rawEnv, _ := json.Marshal(env)
	wireEnvLen := wireFrameBytes(len(rawEnv), isGW)
	if (wireEnvLen > maxFrame || *forceOOBOffload) && e.uploader != nil {
		if !*forceOOBOffload && overflowFallback == "error" && wireEnvLen > maxFrame {
			return nil, false, abi.NewError(
				abi.ErrorCodeRequestScoped,
				fmt.Sprintf("native_outpost prompt wire frame (%d bytes) exceeds max_frame_bytes (%d) under overflow_fallback=error", wireEnvLen, maxFrame),
				http.StatusBadRequest,
			)
		}
		oobBody := userText
		if cleanSys != "" && (*forceOOBOffload || wireFrameBytes(len(customForFrame)+len(turnAtts)*320+1024, isGW) > maxFrame || len(customForFrame) > maxFrame/3) {
			oobBody = "# System Instructions\n" + cleanSys + "\n\n# Conversation\n" + userText
			customForFrame = routingPrompt
		}
		oobBytes := []byte(oobBody)
		oobSum := sha256.Sum256(oobBytes)
		oobName := fmt.Sprintf("conversation_context_%s.txt", hex.EncodeToString(oobSum[:4]))
		oobTenantURL := ts.cred.EffectiveTenantURL(ts.cfg)
		var (
			oobRef attachment.AttachmentRef
			oobErr error
			oobHit bool
		)
		if ts.attCache != nil {
			oobRef, oobHit = ts.attCache.TakeUnboundUpload(ts.authID, ts.cred.AccountLineageKey(), oobTenantURL, oobName, "text/plain", oobBytes)
		}
		if !oobHit {
			oobRef, oobErr = e.uploader.Upload(ctx, ts.cfg, oobTenantURL, bearer, ts.proxyURL, oobName, "text/plain", oobBytes)
			if oobErr != nil && isRetryableAuthCode(AsABIOrNil(oobErr)) && !ts.retries.auth && ts.cred.RefreshToken != "" && e.authMgr != nil {
				ts.retries.auth = true
				if refreshed, rErr := e.authMgr.RefreshCredentialAfter401(ctx, ts.authID, ts.cred, ts.proxyURL); rErr == nil {
					ts.cred = refreshed
					syncRefreshedAuth()
					oobTenantURL = ts.cred.EffectiveTenantURL(ts.cfg)
					bearer = firstNonEmptyStr(ts.cred.PreferredAIDPToken(), ts.cred.AccessToken)
					oobRef, oobErr = e.uploader.Upload(ctx, ts.cfg, oobTenantURL, bearer, ts.proxyURL, oobName, "text/plain", oobBytes)
				}
			}
		}
		if oobErr != nil {
			// Propagate cancellation, auth, DLP/policy, and overflow_fallback=error immediately;
			// under trim/chunk fallback gracefully trim inline content instead of hard-failing (P2-5).
			if ctx.Err() != nil || isRetryableAuthCode(AsABIOrNil(oobErr)) || overflowFallback == "error" || isStrictClient4xxABI(oobErr) {
				return nil, false, oobErr
			}
			userText = middleTrimPromptUTF8(userText, max(1024, maxFrame/3), "\n...[middle context trimmed]...\n")
			customForFrame = middleTrimPromptUTF8(routingPrompt, max(512, maxFrame/4), "\n...[middle routing notes trimmed]...\n")
			env = ts.buildNativeUserMessage(threadID, outpostID, userText, turnAtts, customForFrame, useIncognito)
		} else {
			boundOOB, bErr := e.uploader.DeliverToThread(ctx, ts.cfg, oobTenantURL, bearer, ts.proxyURL, threadID, oobRef)
			if bErr != nil && isRetryableAuthCode(AsABIOrNil(bErr)) && !ts.retries.auth && ts.cred.RefreshToken != "" && e.authMgr != nil {
				ts.retries.auth = true
				if refreshed, rErr := e.authMgr.RefreshCredentialAfter401(ctx, ts.authID, ts.cred, ts.proxyURL); rErr == nil {
					ts.cred = refreshed
					syncRefreshedAuth()
					oobTenantURL = ts.cred.EffectiveTenantURL(ts.cfg)
					bearer = firstNonEmptyStr(ts.cred.PreferredAIDPToken(), ts.cred.AccessToken)
					boundOOB, bErr = e.uploader.DeliverToThread(ctx, ts.cfg, oobTenantURL, bearer, ts.proxyURL, threadID, oobRef)
				}
			}
			if bErr != nil {
				if ts.attCache != nil && !isStrictClient4xxABI(bErr) {
					ts.attCache.PutUnboundUpload(ts.authID, ts.cred.AccountLineageKey(), oobTenantURL, oobName, "text/plain", oobBytes, oobRef)
				}
				return nil, false, bErr
			}
			oobRef = boundOOB
			turnAtts = append(turnAtts, oobRef)
			oobPath := firstNonEmptyStr(oobRef.Path, "workspace/attached_files/"+oobRef.Filename)
			shortUser := fmt.Sprintf(
				"The full conversation context is attached in `%s` at `%s` (attached directly to this cloud turn, NOT a local machine path). Read it via Quick's built-in `file_read` at `%s`, then use the registered client tools as needed.",
				oobRef.Filename, oobPath, oobPath,
			)
			env = ts.buildNativeUserMessage(threadID, outpostID, shortUser, turnAtts, customForFrame, useIncognito)
			for iter := 0; iter < 6 && customForFrame != ""; iter++ {
				rawAfter, mErr := json.Marshal(env)
				if mErr != nil || wireFrameBytes(len(rawAfter), isGW) <= maxFrame {
					break
				}
				excessWire := wireFrameBytes(len(rawAfter), isGW) - maxFrame + 256
				excessInner := (excessWire*3)/4 + 256
				keep := len(customForFrame) - excessInner
				if keep <= 256 {
					customForFrame = ""
				} else {
					customForFrame = middleTrimPromptUTF8(customForFrame, keep, "\n...[middle routing notes trimmed]...\n")
				}
				env = ts.buildNativeUserMessage(threadID, outpostID, shortUser, turnAtts, customForFrame, useIncognito)
			}
			if rawFinal, mErr := json.Marshal(env); mErr == nil && wireFrameBytes(len(rawFinal), isGW) > maxFrame {
				if customForFrame != "" {
					customForFrame = ""
					env = ts.buildNativeUserMessage(threadID, outpostID, shortUser, turnAtts, "", useIncognito)
					rawFinal, mErr = json.Marshal(env)
				}
				if mErr == nil && wireFrameBytes(len(rawFinal), isGW) > maxFrame {
					return nil, false, abi.NewError(
						abi.ErrorCodeRequestScoped,
						fmt.Sprintf("native_outpost frame (%d wire bytes) exceeds max_frame_bytes (%d)", wireFrameBytes(len(rawFinal), isGW), maxFrame),
						http.StatusBadRequest,
					)
				}
			}
		}
	}

	e.nativePool.UpdateSessionRuntime(sess, target, ts.cfg, turnAtts, false)
	if err := conn.Send(env); err != nil {
		abiErr := classifyTransportErrWithContext(ctx, err, false)
		if isTransientTransportCode(abiErr) && !*retriedTransient && ctx.Err() == nil && attempt+1 < totalAttempts {
			*retriedTransient = true
			if !ts.waitTransientRetryJitter(ctx) {
				return nil, false, classifyTransportErrWithContext(ctx, ctx.Err(), false)
			}
			return nil, true, nil
		}
		return nil, false, abiErr
	}

	e.logInfo(fmt.Sprintf("native_outpost Path 2 dispatched thread=%s outpost=%s tools=%d history_imported=%t attempt=%d", threadID, outpostID, reg.Size(), historyImported, attempt+1), map[string]any{
		"thread_id":        threadID,
		"outpost_id":       outpostID,
		"tools_count":      reg.Size(),
		"history_imported": historyImported,
	})

	watchPreload := *preloadRetriesUsed < defaultMaxNativePreloadRetries && attempt+1 < totalAttempts
	prep := e.newPreparedNativeAttempt(ts, sess, reg, turnAtts, watchPreload, singleToolOnly, *retriedUIReaction, *retriedGuardrail)
	waitErr := e.awaitNativeFirstEvent(ctx, ts, prep)
	if waitErr == nil {
		handedOff = true
		return prep, false, nil
	}
	if errors.Is(waitErr, errNativeIncognitoDowngrad) && !*forceNoIncognito {
		*forceNoIncognito = true
		e.logWarn("native_outpost incognito refused by tenant; retrying with incognito=false", map[string]any{
			"auth_id":   ts.authID,
			"thread_id": threadID,
		})
		return nil, true, nil
	}
	if errors.Is(waitErr, errNativePreloadMissed) && *preloadRetriesUsed < defaultMaxNativePreloadRetries && attempt+1 < totalAttempts {
		*preloadRetriesUsed++
		e.logWarn(fmt.Sprintf("native_outpost preload_skills missed on attempt %d (preload_retry=%d/%d); retrying fresh outpost", attempt+1, *preloadRetriesUsed, defaultMaxNativePreloadRetries), map[string]any{
			"auth_id":   ts.authID,
			"thread_id": threadID,
		})
		return nil, true, nil
	}
	if errors.Is(waitErr, errNativeRetryableUI) && !*retriedUIReaction && attempt+1 < totalAttempts {
		*retriedUIReaction = true
		e.logWarn("native_outpost hit harmless cloud UI reaction tool before output; retrying fresh outpost", map[string]any{
			"auth_id":   ts.authID,
			"thread_id": threadID,
		})
		return nil, true, nil
	}
	if errors.Is(waitErr, errNativeGuardrailRetry) && !*retriedGuardrail && attempt+1 < totalAttempts {
		*retriedGuardrail = true
		*forceOOBOffload = true
		e.logWarn("native_outpost transient content-filter/guardrail hit before commit; retrying fresh outpost with context offload", map[string]any{
			"auth_id":   ts.authID,
			"thread_id": threadID,
		})
		backoff := 1500 * time.Millisecond
		if ts.postCompleteDrain > 0 && ts.postCompleteDrain < 100*time.Millisecond {
			backoff = 20 * time.Millisecond
		}
		bt := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			bt.Stop()
			return nil, false, ctx.Err()
		case <-bt.C:
		}
		return nil, true, nil
	}
	if errors.Is(waitErr, errEmptyUpstreamResponse) && !*retriedEmpty && attempt+1 < totalAttempts {
		*retriedEmpty = true
		e.logWarn("native_outpost empty response before commit; retrying fresh outpost", map[string]any{
			"auth_id":   ts.authID,
			"thread_id": threadID,
		})
		return nil, true, nil
	}
	if abiErr := AsABIOrNil(waitErr); abiErr != nil {
		if isRetryableAuthCode(abiErr) && !ts.retries.auth && ts.cred.RefreshToken != "" && e.authMgr != nil {
			ts.retries.auth = true
			if refreshed, rErr := e.authMgr.RefreshCredentialAfter401(ctx, ts.authID, ts.cred, ts.proxyURL); rErr == nil {
				ts.cred = refreshed
				e.logWarn("native_outpost pre-commit 401 refreshed; retrying fresh outpost", map[string]any{
					"auth_id":   ts.authID,
					"thread_id": threadID,
				})
				return nil, true, nil
			}
		}
		if attempt+1 < totalAttempts && isTransientTransportCode(abiErr) && !*retriedTransient && ctx.Err() == nil {
			*retriedTransient = true
			e.logWarn("native_outpost pre-commit transient error; retrying fresh outpost err="+abi.RedactText(waitErr.Error()), map[string]any{
				"auth_id":   ts.authID,
				"thread_id": threadID,
			})
			if !ts.waitTransientRetryJitter(ctx) {
				return nil, false, classifyTransportErrWithContext(ctx, ctx.Err(), false)
			}
			return nil, true, nil
		}
	}
	return nil, false, waitErr
}

func neutralizeXMLHistoryForNative(txt string, upstreamAliases map[string]string) string {
	out := txt
	for orig, alias := range upstreamAliases {
		if alias != "" && orig != "" && alias != orig {
			out = strings.ReplaceAll(out, `name="`+alias+`"`, `name="`+orig+`"`)
			out = strings.ReplaceAll(out, `"name":"`+alias+`"`, `"name":"`+orig+`"`)
			out = strings.ReplaceAll(out, `"name": "`+alias+`"`, `"name": "`+orig+`"`)
		}
	}
	replacer := strings.NewReplacer(
		"<client_tool_call>", "[PRIOR_TOOL_CALL]",
		"</client_tool_call>", "[/PRIOR_TOOL_CALL]",
		"<tool_call>", "[PRIOR_TOOL_CALL]",
		"</tool_call>", "[/PRIOR_TOOL_CALL]",
		"<caller_tool_use", "[PRIOR_TOOL_USE",
		"</caller_tool_use>", "[/PRIOR_TOOL_USE]",
		"<caller_tool_result", "[PRIOR_TOOL_RESULT",
		"</caller_tool_result>", "[/PRIOR_TOOL_RESULT]",
	)
	return replacer.Replace(out)
}

func trimUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && (s[cut]&0xc0) == 0x80 {
		cut--
	}
	return s[:cut]
}

func awaitNativeSessionCreated(ctx context.Context, ts *turnSession, conn nativeoutpost.Conn, threadID, outpostID string, isIncognito bool, wait time.Duration) error {
	if conn == nil || wait <= 0 {
		return nil
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return nil
		case ev, ok := <-conn.Events():
			if !ok {
				return abi.NewError(abi.ErrorCodeTransientTransport, "native_outpost websocket closed waiting for session_created", http.StatusBadGateway)
			}
			if ev.Err != nil {
				return classifyTransportErr(ev.Err, false)
			}
			if transport.IsForeignBroadcastFrame(ev.Frame, threadID, outpostID) {
				continue
			}
			ft := strings.ToLower(strings.TrimSpace(ev.Frame.Type))
			if ft != "tool_call" {
				_, _, connID := transport.ExtractFrameSessionOwnership(ev.Frame)
				if !strings.EqualFold(connID, nativeoutpost.NativeClientConnectorName) {
					if resp, _, handled := transport.AutoRefusalResponseForSession(ev.Frame, threadID); handled {
						if resp != nil {
							_ = conn.Send(resp)
						}
						continue
					}
				}
			}
			if isWSErrorFrame(ft) {
				code, msg, st, retryAfter := parseWSErrorFrame(ev.Frame)
				if ts != nil && ts.cfg.RedactUpstreamAccountPII {
					pii := quickclean.NewAccountPIIRedactor(true, quickclean.AccountIdentity{
						Email:        ts.cred.Email,
						AWSAccountID: ts.cred.EffectiveAWSAccountID(),
						ActorARN:     ts.cred.ActorARN,
					})
					msg = pii.RedactString(msg)
				}
				if isIncognito && isIncognitoRefused(code, msg) {
					return errNativeIncognitoDowngrad
				}
				return classifyNativeWSError(ts, ev.Frame, code, msg, st, retryAfter, false)
			}
			if ft == "session_created" {
				sid := firstNonEmptyStr(ev.Frame.SessionID, ev.Frame.ThreadID, extractStringField(ev.Frame.Payload, "session_id", "thread_id"))
				if sid == "" || sid == threadID {
					return nil
				}
			}
		}
	}
}

func isStrictClient4xxABI(err error) bool {
	if abiErr := AsABIOrNil(err); abiErr != nil {
		st := abiErr.HTTPStatus
		return st >= 400 && st < 500 && st != http.StatusUnauthorized && st != http.StatusRequestTimeout && st != http.StatusConflict && st != http.StatusTooManyRequests
	}
	return false
}
