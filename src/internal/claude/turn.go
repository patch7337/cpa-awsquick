package claude

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/attachment"
	"github.com/cpa-awsquick/cpa-awsquick/internal/claudestream"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickclean"
	"github.com/cpa-awsquick/cpa-awsquick/internal/safego"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tasklane"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
	"github.com/gorilla/websocket"
)

type turnMetrics struct {
	Provider              string
	Model                 string
	ResolvedModel         string
	ThreadID              string
	ReusedConn            bool
	IsDelta               bool
	DeltaMissReason       string
	Incognito             bool
	DirectChat            bool
	ToolsTier             string
	SystemTrimmed         bool
	SystemDietApplied     bool
	SystemDietBeforeBytes int
	SystemDietAfterBytes  int
	StartTime             time.Time
	FirstEventMS          int64
	TotalMS               int64
	AutoRefusals          int
	ToolCalls             int
	StrippedQuickTags     int
	RewrittenQuickLinks   int
	InputTokens           int
	OutputTokens          int
	CacheRead             int
	CacheWrite            int
	CostUSD               float64
	StopReason            string
	Error                 string
}

// turnAttempt encapsulates the runtime state of a SINGLE WebSocket execution attempt,
// completely decoupled from multi-attempt retry orchestration and conversation lock ownership.
type turnAttempt struct {
	ts                    *turnSession
	reqCtx                context.Context
	turnLifeCtx           context.Context
	plan                  session.AcquirePlan
	customPromptForTurn   string
	pendingParts          []string
	attachments           []attachment.AttachmentRef
	sse                   *SSEWriter
	pipeline              *outboundStreamPipeline
	piiRedactor           *quickclean.AccountPIIRedactor
	nativeRouter          *tools.NativeRouter
	nativeCallerCalls     []tools.ParsedToolCall
	cloudToolNames        map[string]string
	approvedCloudToolIDs  map[string]bool
	cloudAuditor          *tools.CloudToolAuditor
	dynamicRasterPaths    map[string]struct{}
	sawRasterTool         bool
	interactiveDenials    int
	conn                  frameConn
	reusedConn            bool
	peekedEvents          []transport.InboundEvent
	userMessageSent       bool
	lastUserMessageID     string
	sentIntermediateChunk bool
	cancelSent            bool
	gracefulCancelPending bool
	turnEnded             bool
	turnHealthy           bool
	sawTurnUsage          bool
	sawMessageStart       bool
	sawTextComplete       bool
	receivedTextDelta     bool
	guardrailRefusal      bool
	upstreamStopReason    string
	retriedGuardrail      bool
	retriedCloudHijack    bool
	shouldDeleteAfterTurn bool
	refusalMessage        string
	unknownFramesLogged   int
	lastCloudProgress     string
	usageAcc              *claudestream.UsageAccumulator
	eventCounts           map[string]int
	metrics               turnMetrics
}

func newTurnAttempt(
	ts *turnSession,
	plan session.AcquirePlan,
	compiled compiledTurnPrompt,
	turnStart time.Time,
	streamID string,
	bridge abi.HostBridge,
	emitLive bool,
	reuseSSE *SSEWriter,
) *turnAttempt {
	lastPart := ""
	if len(compiled.Parts) > 0 {
		lastPart = compiled.Parts[len(compiled.Parts)-1]
	}
	estIn := 16 + estimateStringTokens(lastPart) + estimateStringTokens(compiled.CustomPrompt)
	var sse *SSEWriter
	if reuseSSE != nil {
		sse = reuseSSE
		if !sse.HasEmitted() {
			sse.ResetForUncommittedRetry(estIn)
		} else {
			sse.outTokens = 0
			sse.cacheRead = 0
			sse.cacheWrite = 0
			sse.SetUsageMeasurements(nil)
		}
	} else {
		sse = NewSSEWriter(streamID, bridge, emitLive, ts.reqModel, estIn)
	}

	router := tools.NewNativeRouter(ts.parsed.Raw.Tools)
	router.SetHasAttachments(len(compiled.Attachments) > 0 || plan.HasThreadAttachments)
	if plan.ThreadID != "" {
		router.AddOwnThreadID(plan.ThreadID)
	}

	var callerInputs []string
	if ts.cfg.RedactUpstreamAccountPII {
		callerInputs = make([]string, 0, len(ts.parsed.Turns)+len(ts.parsed.Media)+len(ts.parsed.Raw.Tools)+1)
		if ts.parsed.SystemPrompt != "" {
			callerInputs = append(callerInputs, ts.parsed.SystemPrompt)
		}
		for _, t := range ts.parsed.Turns {
			if t.RenderedText != "" {
				callerInputs = append(callerInputs, t.RenderedText)
			}
		}
		for _, m := range ts.parsed.Media {
			if m.Title != "" {
				callerInputs = append(callerInputs, m.Title)
			}
			if m.Context != "" {
				callerInputs = append(callerInputs, m.Context)
			}
		}
		for _, d := range ts.parsed.Raw.Tools {
			if d.Description != "" {
				callerInputs = append(callerInputs, d.Description)
			}
			if len(d.InputSchema) > 0 {
				callerInputs = append(callerInputs, string(d.InputSchema))
			}
		}
	}
	piiRedactor := quickclean.NewAccountPIIRedactor(
		ts.cfg.RedactUpstreamAccountPII,
		quickclean.AccountIdentity{
			Email:        ts.cred.Email,
			AWSAccountID: ts.cred.EffectiveAWSAccountID(),
			ActorARN:     ts.cred.ActorARN,
		},
		callerInputs...,
	)

	var initRasterPaths map[string]struct{}
	if len(plan.DynamicRasterPaths) > 0 {
		initRasterPaths = make(map[string]struct{}, len(plan.DynamicRasterPaths))
		for _, p := range plan.DynamicRasterPaths {
			if norm := tools.NormalizeAttachmentPath(p); norm != "" {
				initRasterPaths[norm] = struct{}{}
			}
		}
	}

	att := &turnAttempt{
		ts:                    ts,
		plan:                  plan,
		customPromptForTurn:   compiled.CustomPrompt,
		pendingParts:          compiled.Parts,
		attachments:           compiled.Attachments,
		sse:                   sse,
		piiRedactor:           piiRedactor,
		nativeRouter:          router,
		cloudToolNames:        make(map[string]string),
		dynamicRasterPaths:    initRasterPaths,
		sawRasterTool:         plan.SawRasterTool,
		shouldDeleteAfterTurn: plan.ShouldDeleteAfterTurn,
		retriedGuardrail:      ts.retries.guardrail,
		retriedCloudHijack:    ts.retries.cloudHijack,
		usageAcc:              claudestream.NewUsageAccumulator(),
		eventCounts:           make(map[string]int),
		metrics: turnMetrics{
			Provider:              ts.cred.NormalizedProvider(),
			Model:                 ts.reqModel,
			ThreadID:              plan.ThreadID,
			IsDelta:               plan.IsDelta,
			DeltaMissReason:       formatDeltaMissReason(plan),
			Incognito:             plan.Incognito,
			DirectChat:            ts.shouldEnableDirectChat(plan, compiled.Attachments),
			ToolsTier:             compiled.ToolsTier,
			SystemTrimmed:         compiled.SystemTrimmed,
			SystemDietApplied:     compiled.SystemDietApplied,
			SystemDietBeforeBytes: compiled.SystemDietBeforeBytes,
			SystemDietAfterBytes:  compiled.SystemDietAfterBytes,
			StartTime:             turnStart,
		},
	}
	att.pipeline = newOutboundStreamPipelineWithOptions(
		ts.parsed,
		ts.cfg.StripQuickArtifacts,
		ts.hasActiveTools,
		ts.retries.cloudHijack,
		emitLive,
		ts.cfg.ShowRoutedModelInThinking,
		time.Duration(ts.cfg.StreamHijackHoldMS)*time.Millisecond,
		!ts.cfg.AllowCloudSandboxTools,
		piiRedactor,
		att,
	)
	att.pipeline.SetSuppressThinking(att.suppressOutboundThinking())
	att.cloudAuditor = tools.NewCloudToolAuditor(att.buildCloudToolAuditScope(""))
	return att
}

func formatDeltaMissReason(plan session.AcquirePlan) string {
	if plan.IsDelta {
		return "none"
	}
	reason := strings.TrimSpace(plan.DeltaMissReason)
	if reason == "" {
		return "unknown"
	}
	if reason == "prefix_mismatch" && plan.MismatchTurnIndex >= 0 {
		return fmt.Sprintf("prefix_mismatch@turn=%d", plan.MismatchTurnIndex)
	}
	return reason
}

type firstEventOutcome struct {
	retry retryKind
	err   error
	first *transport.InboundEvent
}

func (a *turnAttempt) dropFailedConn() {
	if a == nil || a.conn == nil {
		return
	}
	if raw, ok := a.conn.(*transport.Conn); ok && a.ts != nil && a.ts.exec != nil && a.ts.exec.pool != nil {
		a.ts.exec.pool.DiscardConn(raw)
	} else {
		a.conn.Close()
	}
	a.conn = nil
}

func (a *turnAttempt) handleTurnFailure() {
	if a == nil || a.ts == nil {
		return
	}
	reusable := a.ts.sessionReuseEnabled() && strings.TrimSpace(a.ts.convKey) != ""
	if !reusable {
		return
	}
	if a.plan.IsDelta && (a.userMessageSent || a.sentIntermediateChunk) {
		// The upstream thread already holds this uncommitted user message (and possibly a partial
		// reply). Replaying it as the next delta would duplicate it, so rotate to a fresh thread.
		a.ts.resetSessionPlan()
		return
	}
	if !a.plan.IsDelta && a.plan.StartIndex == 0 {
		a.ts.exec.sessionMgr.ResetUncommittedThread(a.ts.sessKey)
	}
}

func (a *turnAttempt) maybeDeleteSession() {
	if !a.shouldDeleteAfterTurn {
		return
	}
	a.shouldDeleteAfterTurn = false
	if a.ts != nil && a.ts.exec != nil && a.ts.exec.sessionMgr != nil {
		a.ts.exec.sessionMgr.Drop(a.ts.sessKey)
	}
	if a.ts != nil && a.ts.isTaskLane {
		if a.ts.cfg.TaskLaneAutoCleanup && a.ts.exec != nil && a.ts.exec.cloudCleaner != nil {
			a.ts.exec.cloudCleaner.EnqueueThread(a.ts.authID, a.plan.ThreadID)
		}
		return
	}
	if a.conn == nil || !a.conn.Alive() || a.plan.ThreadID == "" {
		return
	}
	_ = a.conn.Send(map[string]any{
		"type": "session_delete",
		"payload": map[string]any{
			"session_id": a.plan.ThreadID,
		},
	})
}

func (a *turnAttempt) finishConnCleanup() {
	if a == nil || a.conn == nil || a.ts == nil {
		return
	}
	poolKey := a.ts.poolConvKey()
	reusableSession := a.ts.sessionReuseEnabled() && poolKey != "" && !a.plan.Incognito
	canReturn := a.turnHealthy && reusableSession && a.conn.Alive()
	if raw, ok := a.conn.(*transport.Conn); ok && a.ts.exec != nil && a.ts.exec.pool != nil {
		if canReturn {
			a.ts.exec.pool.ReturnConversation(poolKey, raw, true)
		} else if a.gracefulCancelPending && reusableSession && raw.Alive() {
			// Client aborted: return caller immediately while draining stop_generation ack
			// asynchronously (tracked in executor e.wg and bound to lifeCtx so Quiesce/Shutdown waits cleanly).
			pool := a.ts.exec.pool
			wait := a.cancelDrainDuration()
			ownTID := a.plan.ThreadID
			ownOutpost := a.ts.effectiveOutpostID()
			isTaskLane := a.ts.isTaskLane
			exec := a.ts.exec
			if lifeCtx, bgDone, tracked := exec.tryAcquireBackgroundTask(a.turnLifeCtx); tracked {
				go func() {
					defer bgDone()
					drainCancelledConnToPool(lifeCtx, pool, poolKey, ownTID, ownOutpost, isTaskLane, raw, wait)
				}()
			} else {
				pool.ReturnConversation(poolKey, raw, false)
				raw.Close()
			}
		} else {
			a.ts.exec.pool.ReturnConversation(poolKey, raw, false)
			raw.Close()
		}
	} else {
		a.conn.Close()
	}
	a.conn = nil
}

func (a *turnAttempt) cancelDrainDuration() time.Duration {
	if a != nil && a.ts != nil && a.ts.postCompleteDrain > 0 && a.ts.postCompleteDrain < 150*time.Millisecond {
		return 250 * time.Millisecond
	}
	return defaultCancelDrainTimeout
}

func drainCancelledConnToPool(lifeCtx context.Context, pool *transport.Pool, convKey, ownThreadID, ownOutpostID string, isTaskLane bool, conn *transport.Conn, wait time.Duration) {
	if conn == nil {
		return
	}
	defer safego.Recover("claude.cancelDrain", func(error) {
		pool.ReturnConversation(convKey, conn, false)
		conn.Close()
	})
	timer := time.NewTimer(wait)
	defer timer.Stop()
	var doneCh <-chan struct{}
	if lifeCtx != nil {
		doneCh = lifeCtx.Done()
	}
	for {
		select {
		case <-doneCh:
			pool.ReturnConversation(convKey, conn, false)
			conn.Close()
			return
		case <-timer.C:
			pool.ReturnConversation(convKey, conn, false)
			conn.Close()
			return
		case ev, ok := <-conn.Events():
			if !ok || ev.Err != nil {
				pool.ReturnConversation(convKey, conn, false)
				conn.Close()
				return
			}
			if !isTaskLane {
				scope := strings.ToLower(strings.TrimSpace(firstNonEmptyStr(
					extractStringField(ev.Frame.Payload, "scope"),
					extractStringField(ev.Frame.Raw, "scope"),
				)))
				if scope == "task_stream" {
					continue
				}
			}
			// Ignore sibling-session broadcasts so another thread's turn_completed cannot
			// prematurely return our still-streaming cancelled socket to the idle pool.
			if transport.IsForeignBroadcastFrame(ev.Frame, ownThreadID, ownOutpostID) {
				continue
			}
			ft := strings.ToLower(strings.TrimSpace(ev.Frame.Type))
			// Wait for explicit turn_aborted or terminal frame (not bare message_complete) so
			// trailing turn_usage / turn_completed frames cannot bleed into the next borrower.
			if ft == "turn_aborted" || isTurnTerminalFrame(ft) {
				healthy := conn.Alive()
				pool.ReturnConversation(convKey, conn, healthy)
				if !healthy {
					conn.Close()
				}
				return
			}
		}
	}
}

func (a *turnAttempt) awaitSessionCreated(ctx context.Context, maxWait time.Duration) error {
	if a == nil || a.conn == nil || maxWait <= 0 {
		return nil
	}
	timer := time.NewTimer(maxWait)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return nil
		case ev, ok := <-a.conn.Events():
			if !ok {
				return abi.NewError(abi.ErrorCodeTransientTransport, "quick websocket closed waiting for session_created", http.StatusBadGateway)
			}
			if ev.Err != nil {
				return classifyTransportErr(ev.Err, false)
			}
			a.recordFrameEvent(ev.Frame.Type)
			if a.isStaleThreadFrame(ev.Frame) {
				continue
			}
			if a.handleRPCOrNativeTool(ev.Frame, "pre_attach") {
				continue
			}
			ft := strings.ToLower(strings.TrimSpace(ev.Frame.Type))
			if ft == "session_created" {
				return nil
			}
			if ft == "error" || ft == "session_error" {
				code, msg, st, retryAfter := parseWSErrorFrame(ev.Frame)
				msg = a.redactErrorText(msg)
				if a.plan.Incognito && isIncognitoRefused(code, msg) {
					return abi.NewError(abi.ErrorCodeRequestScoped, msg, http.StatusBadRequest)
				}
				return a.classifyWSErrorWithMode(ev.Frame, code, msg, st, retryAfter, false)
			}
		}
	}
}

func (a *turnAttempt) recordFrameEvent(frameType string) {
	ft := strings.ToLower(strings.TrimSpace(frameType))
	if ft == "" {
		return
	}
	if a.eventCounts == nil {
		a.eventCounts = make(map[string]int)
	}
	a.eventCounts[ft]++
}

const maxInteractiveApprovalsPerTurn = 8

func (a *turnAttempt) buildCloudToolAuditScope(frameType string) tools.CloudToolAuditScope {
	scope := tools.CloudToolAuditScope{
		HasAttachments:       len(a.attachments) > 0 || a.plan.HasThreadAttachments,
		SawRasterTool:        a.sawRasterTool,
		WebSearchEnabled:     a.ts != nil && a.ts.effectiveWebSearchEnabled(),
		WebFetchEnabled:      a.ts != nil && (a.ts.effectiveWebSearchEnabled() || a.ts.parsed.HasNativeWebFetch),
		PreferClientWebFetch: a.ts != nil && a.ts.hasActiveTools && tools.HasClientWebFetchTool(a.ts.parsed.Raw.Tools),
		FrameType:            frameType,
		EnforceDefaultDeny:   a.ts != nil && !a.ts.cfg.AllowCloudSandboxTools,
	}
	if a.plan.ThreadID != "" {
		scope.OwnThreadIDs = map[string]struct{}{a.plan.ThreadID: {}}
	}
	if len(a.dynamicRasterPaths) > 0 {
		scope.DynamicRasterPaths = make(map[string]struct{}, len(a.dynamicRasterPaths))
		for p := range a.dynamicRasterPaths {
			scope.DynamicRasterPaths[p] = struct{}{}
		}
	}
	if len(a.attachments) > 0 || len(a.plan.ThreadAttachments) > 0 {
		scope.AllowedAttachmentNames = make(map[string]struct{}, len(a.attachments)+len(a.plan.ThreadAttachments))
		scope.AllowedExactPaths = make(map[string]struct{}, len(a.attachments)+len(a.plan.ThreadAttachments))
		addAttMeta := func(name, path string) {
			if n := strings.ToLower(strings.TrimSpace(name)); n != "" {
				scope.AllowedAttachmentNames[n] = struct{}{}
			}
			if p := tools.NormalizeAttachmentPath(path); p != "" {
				scope.AllowedExactPaths[p] = struct{}{}
				if idx := strings.LastIndexByte(p, '/'); idx >= 0 && idx+1 < len(p) {
					scope.AllowedAttachmentNames[strings.ToLower(p[idx+1:])] = struct{}{}
				}
			}
		}
		for _, att := range a.plan.ThreadAttachments {
			addAttMeta(att.Name, att.Path)
		}
		for _, att := range a.attachments {
			addAttMeta(att.Filename, att.Path)
		}
	}
	return scope
}

func (a *turnAttempt) recordRasterToolOutput(frame transport.Frame) {
	ft := strings.ToLower(strings.TrimSpace(frame.Type))
	toolID, toolName := tools.ExtractInboundToolFrameMetaForFrame(ft, frame.Payload, frame.Raw)
	if toolName == "" && toolID != "" && a.cloudToolNames != nil {
		toolName = a.cloudToolNames[toolID]
	}
	if toolName == "" && a.cloudAuditor != nil {
		toolName = a.cloudAuditor.ResolveToolName(toolID, toolName)
	}
	// Never scrape untrusted outputs of unknown or non-raster tools (fixes v0.9.4 P0-3).
	if !tools.IsCloudRasterRenderTool(toolName) {
		return
	}
	a.sawRasterTool = true
	ownIDs := map[string]struct{}{}
	if a.plan.ThreadID != "" {
		ownIDs[a.plan.ThreadID] = struct{}{}
	}
	if paths := tools.ExtractSafeSameSessionRasterPaths(frame.Payload, ownIDs); len(paths) > 0 {
		if a.dynamicRasterPaths == nil {
			a.dynamicRasterPaths = make(map[string]struct{}, len(paths))
		}
		for _, p := range paths {
			a.dynamicRasterPaths[p] = struct{}{}
		}
	}
	if a.cloudAuditor != nil {
		a.cloudAuditor.RecordRasterOutput(toolName, frame.Payload)
	}
}

func (a *turnAttempt) shouldAbortForCloudHijack(frame transport.Frame) (string, bool) {
	tool, hijack, _ := a.evaluateCloudToolFrame(frame)
	return tool, hijack
}

func (a *turnAttempt) evaluateCloudToolFrame(frame transport.Frame) (string, bool, error) {
	if a.ts == nil {
		return "", false, nil
	}
	if !a.ts.hasActiveTools && a.ts.cfg.AllowCloudSandboxTools {
		return "", false, nil
	}
	ft := strings.ToLower(strings.TrimSpace(frame.Type))
	if ft != "tool_start" && ft != "tool_arguments" && ft != "tool_arguments_edited" && ft != "tool_call_update" && ft != "tool_progress" && ft != "tool_complete" && ft != "tool_result" {
		return "", false, nil
	}
	toolID, toolName := tools.ExtractInboundToolFrameMetaForFrame(ft, frame.Payload, frame.Raw)
	if toolName == "" && (ft == "tool_start" || ft == "tool_call") {
		toolName = extractStringField(frame.Payload, "title")
	}
	if toolID != "" && toolName != "" {
		if a.cloudToolNames == nil {
			a.cloudToolNames = make(map[string]string)
		}
		if a.cloudToolNames[toolID] == "" {
			a.cloudToolNames[toolID] = toolName
		}
	} else if toolName == "" && toolID != "" && a.cloudToolNames != nil {
		toolName = a.cloudToolNames[toolID]
	}
	if toolName == "" && a.cloudAuditor != nil {
		toolName = a.cloudAuditor.ResolveToolName(toolID, toolName)
	}
	if toolName == "" && a.ts.cfg.AllowCloudSandboxTools {
		return "", false, nil
	}
	hasConcreteArgs := tools.HasConcreteArgsInPayload(frame.Payload, strings.ToLower(strings.TrimSpace(toolName)))
	if ft == "tool_call_update" && !hasConcreteArgs && toolID != "" && a.approvedCloudToolIDs != nil && a.approvedCloudToolIDs[toolID] {
		return "", false, nil
	}
	if a.cloudAuditor == nil {
		a.cloudAuditor = tools.NewCloudToolAuditor(a.buildCloudToolAuditScope(ft))
	} else {
		latestScope := a.buildCloudToolAuditScope(ft)
		a.cloudAuditor.UpdateScope(func(s *tools.CloudToolAuditScope) {
			*s = latestScope
		})
	}
	if a.cloudAuditor.AuditEvent(ft, toolID, toolName, frame.Payload) != tools.CloudToolAbortHijack {
		if toolID != "" && hasConcreteArgs {
			if a.approvedCloudToolIDs == nil {
				a.approvedCloudToolIDs = make(map[string]bool)
			}
			a.approvedCloudToolIDs[toolID] = true
		}
		if tools.IsCloudRasterRenderTool(toolName) {
			a.sawRasterTool = true
		}
		return "", false, nil
	}
	if !a.retriedCloudHijack && a.pipeline.CapturedTools() == 0 && !a.sse.HasCommittedTextOrTool() {
		return toolName, true, nil
	}
	if !a.ts.cfg.AllowCloudSandboxTools {
		// Use ErrorCodeRequestScoped (not ErrorCodeForbidden) so CPA host does not cool down
		// a healthy account when a prompt triggers the multi-tenant cloud-tool sandbox guard.
		return toolName, false, abi.NewError(
			abi.ErrorCodeRequestScoped,
			fmt.Sprintf("blocked cloud workspace tool %q for multi-tenant isolation", toolName),
			http.StatusForbidden,
		)
	}
	return "", false, nil
}

func (a *turnAttempt) handleRPCOrNativeTool(frame transport.Frame, phase string) bool {
	handled, _ := a.handleRPCOrNativeToolWithCap(frame, phase)
	return handled
}

func (a *turnAttempt) handleRPCOrNativeToolWithCap(frame transport.Frame, phase string) (bool, error) {
	ownOutpost := ""
	if a.ts != nil {
		ownOutpost = a.ts.effectiveOutpostID()
	}
	if transport.IsForeignBroadcastFrame(frame, a.plan.ThreadID, ownOutpost) {
		return true, nil
	}
	ft := strings.ToLower(strings.TrimSpace(frame.Type))
	switch ft {
	case "tool_call", "tool_start", "tool_progress", "tool_call_update", "tool_arguments", "tool_arguments_edited", "tool_complete":
		if ft == "tool_start" || ft == "tool_complete" {
			toolName := extractStringField(frame.Payload, "tool_name", "toolName", "name", "title")
			a.ts.exec.logInfo(fmt.Sprintf("turn frame=%s tool=%s thread=%s elapsed_ms=%d", frame.Type, toolName, a.plan.ThreadID, time.Since(a.metrics.StartTime).Milliseconds()), nil)
		}
		if a.nativeRouter != nil {
			dec := a.nativeRouter.HandleFrame(ft, frame.Payload)
			switch dec.Action {
			case tools.ActionDenyLocal:
				_ = a.conn.Send(dec.DenyPayload)
				a.metrics.AutoRefusals++
				toolName := extractStringField(frame.Payload, "tool_name", "toolName", "name", "title")
				a.ts.exec.logWarn(fmt.Sprintf("auto-refused local native tool %s tool=%s thread=%s", phase, toolName, a.plan.ThreadID), map[string]any{"rpc": "tool_call:" + toolName, "thread_id": a.plan.ThreadID})
				return true, nil
			case tools.ActionEmitCaller:
				a.nativeCallerCalls = append(a.nativeCallerCalls, dec.Call)
				return true, nil
			case tools.ActionIgnoreCloud, tools.ActionIgnore:
				if ft == "tool_call" {
					if resp, desc, handled := transport.AutoRefusalResponseForSession(frame, a.plan.ThreadID); handled {
						if resp != nil {
							_ = a.conn.Send(resp)
							a.metrics.AutoRefusals++
							a.ts.exec.logWarn(fmt.Sprintf("auto-refused blocking tool_call %s rpc=%s thread=%s", phase, desc, a.plan.ThreadID), map[string]any{"rpc": desc, "thread_id": a.plan.ThreadID})
						}
					}
				}
				return true, nil
			}
		}
		if ft == "tool_call" {
			if resp, desc, handled := transport.AutoRefusalResponseForSession(frame, a.plan.ThreadID); handled {
				if resp != nil {
					_ = a.conn.Send(resp)
					a.metrics.AutoRefusals++
					a.ts.exec.logWarn(fmt.Sprintf("auto-refused blocking RPC %s rpc=%s thread=%s", phase, desc, a.plan.ThreadID), map[string]any{"rpc": desc, "thread_id": a.plan.ThreadID})
				}
			}
		}
		return true, nil
	}

	if resp, desc, handled := transport.AutoRefusalResponseForSession(frame, a.plan.ThreadID); handled {
		a.interactiveDenials++
		if a.interactiveDenials > maxInteractiveApprovalsPerTurn {
			a.ts.exec.logWarn(fmt.Sprintf("exceeded max interactive approval refusals (%d) %s rpc=%s thread=%s", maxInteractiveApprovalsPerTurn, phase, desc, a.plan.ThreadID), map[string]any{"rpc": desc, "thread_id": a.plan.ThreadID})
			return true, abi.NewError(abi.ErrorCodePluginError, errApprovalCapExceeded.Error(), http.StatusBadGateway)
		}
		if resp != nil {
			_ = a.conn.Send(resp)
			a.metrics.AutoRefusals++
			a.ts.exec.logWarn(fmt.Sprintf("auto-refused upstream blocking RPC %s rpc=%s thread=%s", phase, desc, a.plan.ThreadID), map[string]any{"rpc": desc, "thread_id": a.plan.ThreadID})
		}
		return true, nil
	}
	return false, nil
}

func (a *turnAttempt) collectEmbeddedToolCalls(payload json.RawMessage) {
	if a.nativeRouter == nil || len(payload) == 0 {
		return
	}
	for _, dec := range a.nativeRouter.HandleEmbeddedToolCalls(payload) {
		switch dec.Action {
		case tools.ActionEmitCaller:
			a.nativeCallerCalls = append(a.nativeCallerCalls, dec.Call)
		case tools.ActionDenyLocal:
			_ = a.conn.Send(dec.DenyPayload)
			a.metrics.AutoRefusals++
		}
	}
}

func (a *turnAttempt) classifyWSErrorWithMode(frame transport.Frame, code, msg string, status, retryAfter int, emitted bool) *abi.Error {
	abiErr := classifyUpstreamError(code, msg, status, retryAfter, emitted)
	if !emitted && a.ts != nil && strings.EqualFold(strings.TrimSpace(a.ts.resolvedModel.AgentMode), "advanced") {
		lcCodeMsg := strings.ToLower(code + " " + msg)
		isTransientHint := status >= 500 || status == http.StatusTooManyRequests ||
			strings.Contains(lcCodeMsg, "timeout") ||
			strings.Contains(lcCodeMsg, "timed out") ||
			strings.Contains(lcCodeMsg, "temporarily") ||
			strings.Contains(lcCodeMsg, "overload") ||
			strings.Contains(lcCodeMsg, "unavailable") ||
			strings.Contains(lcCodeMsg, "bad gateway")
		if isAdvancedModePermissionMessage(code, msg) ||
			(isTurnFatalFrame(frame) && !isTransientHint && (abiErr.Code == abi.ErrorCodeForbidden || abiErr.Code == abi.ErrorCodeTransientTransport)) {
			return abi.NewError(abi.ErrorCodeForbidden, formatAdvancedModeDisabledMessage(msg), http.StatusForbidden)
		}
	}
	return abiErr
}

func (a *turnAttempt) redactErrorText(s string) string {
	if a != nil && a.piiRedactor != nil {
		s = a.piiRedactor.RedactString(s)
	}
	return abi.RedactText(s)
}

func (a *turnAttempt) classifyPreCommitWSErrorFrame(frame transport.Frame, allowContentFilterCommit, retryTransient bool) (retryKind, *abi.Error, bool) {
	code, msg, st, retryAfter := parseWSErrorFrame(frame)
	msg = a.redactErrorText(msg)
	a.ts.exec.logWarn(fmt.Sprintf("ws error frame type=%s code=%s status=%d turn_fatal=%t msg=%s", frame.Type, code, st, isTurnFatalFrame(frame), msg), map[string]any{"thread_id": a.plan.ThreadID})
	if a.ts != nil && a.ts.isTaskLane && tasklane.IsAnchorMissingError(msg) {
		return retryTaskAnchorMissing, abi.NewError(abi.ErrorCodeTransientTransport, msg, http.StatusBadGateway), false
	}
	if isIncognitoRefused(code, msg) {
		return retryIncognitoDowngrade, abi.NewError(abi.ErrorCodeRequestScoped, msg, http.StatusBadRequest), false
	}
	if a.plan.IsDelta && isSessionNotFoundError(code, msg) {
		return retryNewSession, abi.NewError(abi.ErrorCodeTransientTransport, msg, http.StatusBadGateway), false
	}
	if a.plan.IsEditBranch && isEditBranchRejectedError(code, msg, st) {
		// Graceful fallback: upstream rejected the edit_message branch itself (unknown original
		// message, invalid branch, validation). Rate limits, quota, auth and content filters keep
		// their normal handling instead of silently doubling load with a full-history replay.
		return retryNewSession, abi.NewError(abi.ErrorCodeTransientTransport, msg, http.StatusBadGateway), false
	}
	if !isNonRefusalHTTPStatus(st) && st != http.StatusBadRequest && !isExplicitNonRefusalCode(code) && !a.retriedGuardrail && isRetryableBuiltInContentFilterError(code, msg) {
		return retryGuardrailTransient, abi.NewError(abi.ErrorCodeRequestScoped, abi.RedactText(firstNonEmptyStr(msg, code, errTransientGuardrail.Error())), http.StatusBadRequest), false
	}
	if allowContentFilterCommit && !isNonRefusalHTTPStatus(st) && !isExplicitNonRefusalCode(code) && isContentFiltered(code, msg) {
		return retryNone, nil, true
	}
	abiErr := a.classifyWSErrorWithMode(frame, code, msg, st, retryAfter, false)
	if isRetryableAuthCode(abiErr) {
		return retryAuthRefresh, abiErr, false
	}
	if retryTransient && isTransientTransportCode(abiErr) {
		return retryTransientConn, abiErr, false
	}
	return retryNone, abiErr, false
}

func (a *turnAttempt) effectiveFirstEventTimeout() time.Duration {
	firstTimeout, _, turnTimeout := a.ts.exec.resolveTimeouts(a.ts.cfg)
	// Deep-thinking turns with uploaded attachments (high/max effort on 100KB+ context)
	// can legitimately think silently >60s before emitting the first thinking_delta.
	hasAtts := len(a.attachments) > 0 || a.plan.HasThreadAttachments
	eff := strings.ToLower(strings.TrimSpace(a.ts.thinkingEffort))
	isDeepThinking := eff == "high" || eff == "max"
	if hasAtts && isDeepThinking && a.ts.exec.firstEventTimeoutOverride == 0 && firstTimeout < 120*time.Second {
		firstTimeout = 120 * time.Second
		if turnTimeout > 0 && firstTimeout > turnTimeout {
			firstTimeout = turnTimeout
		}
	}
	return firstTimeout
}

func (a *turnAttempt) awaitFirstBusinessEvent(ctx context.Context) firstEventOutcome {
	firstTimeout := a.effectiveFirstEventTimeout()
	firstTimer := time.NewTimer(firstTimeout)
	defer firstTimer.Stop()
	loggedFrames := 0

	var emptyGrace graceTimer
	defer emptyGrace.stop()

	for {
		select {
		case <-ctx.Done():
			a.ts.exec.logWarn(fmt.Sprintf("await_first canceled thread=%s elapsed_ms=%d err=%v", a.plan.ThreadID, time.Since(a.metrics.StartTime).Milliseconds(), ctx.Err()), nil)
			a.sendCancelGeneration()
			a.gracefulCancelPending = a.conn != nil && a.conn.Alive() && a.userMessageSent
			return firstEventOutcome{err: classifyTransportErr(ctx.Err(), false)}

		case <-firstTimer.C:
			a.ts.exec.logWarn(fmt.Sprintf("await_first timeout thread=%s elapsed_ms=%d limit=%s frames=%s", a.plan.ThreadID, time.Since(a.metrics.StartTime).Milliseconds(), firstTimeout, formatEventCounts(a.eventCounts)), nil)
			a.sendCancelGeneration()
			return firstEventOutcome{
				retry: retryTransientConn,
				err: abi.NewError(
					abi.ErrorCodeTransientTransport,
					fmt.Sprintf("quick upstream timed out waiting for first business event after %s", firstTimeout),
					http.StatusGatewayTimeout,
				),
			}

		case <-emptyGrace.ch():
			emptyGrace.stop()
			if a.nativeRouter != nil {
				a.nativeCallerCalls = append(a.nativeCallerCalls, a.nativeRouter.DrainPendingCallerCalls()...)
			}
			if len(a.nativeCallerCalls) > 0 {
				a.metrics.FirstEventMS = time.Since(a.metrics.StartTime).Milliseconds()
				synth := transport.InboundEvent{Frame: transport.Frame{Type: "turn_completed"}}
				return firstEventOutcome{first: &synth}
			}
			return firstEventOutcome{retry: retryEmptyResponse, err: errEmptyUpstreamResponse}

		case ev, ok := <-a.conn.Events():
			if !ok {
				if emptyGrace.active() {
					emptyGrace.stop()
					return firstEventOutcome{retry: retryEmptyResponse, err: errEmptyUpstreamResponse}
				}
				a.ts.exec.logWarn(fmt.Sprintf("await_first channel_closed thread=%s elapsed_ms=%d", a.plan.ThreadID, time.Since(a.metrics.StartTime).Milliseconds()), nil)
				return firstEventOutcome{
					retry: retryTransientConn,
					err:   abi.NewError(abi.ErrorCodeTransientTransport, "quick websocket closed before first event", http.StatusBadGateway),
				}
			}
			if ev.Err != nil {
				a.ts.exec.logWarn(fmt.Sprintf("await_first event_err thread=%s elapsed_ms=%d err=%s", a.plan.ThreadID, time.Since(a.metrics.StartTime).Milliseconds(), abi.RedactText(ev.Err.Error())), nil)
				abiErr := classifyTransportErr(ev.Err, false)
				if isRetryableAuthCode(abiErr) {
					return firstEventOutcome{retry: retryAuthRefresh, err: abiErr}
				}
				return firstEventOutcome{retry: retryTransientConn, err: abiErr}
			}
			if loggedFrames < 10 {
				loggedFrames++
				a.ts.exec.logInfo(fmt.Sprintf("await_first frame=%s thread=%s elapsed_ms=%d", ev.Frame.Type, a.plan.ThreadID, time.Since(a.metrics.StartTime).Milliseconds()), nil)
			}
			prep := a.preprocessInboundFrame(ev.Frame, phaseAwaitFirst, &emptyGrace)
			if prep.approvalCapErr != nil {
				return firstEventOutcome{retry: retryNone, err: prep.approvalCapErr}
			}
			if prep.cloudBlockErr != nil {
				return firstEventOutcome{retry: retryNone, err: prep.cloudBlockErr}
			}
			if prep.cloudHijack {
				return firstEventOutcome{retry: retryCloudToolHijack, err: errCloudToolHijack}
			}
			if prep.handled {
				continue
			}
			if out, done := a.dispatchFirstBusinessFrame(ctx, ev, prep.frameType, &emptyGrace, firstTimer, firstTimeout); done {
				return out
			}
		}
	}
}

func (a *turnAttempt) dispatchFirstBusinessFrame(ctx context.Context, ev transport.InboundEvent, ft string, emptyGrace *graceTimer, firstTimer *time.Timer, firstTimeout time.Duration) (firstEventOutcome, bool) {
	switch {
	case ft == "message_start":
		emptyGrace.stop()
		a.sawMessageStart = true
		a.receivedTextDelta = false
		a.ts.exec.logInfo(fmt.Sprintf("turn frame=%s thread=%s elapsed_ms=%d", ev.Frame.Type, a.plan.ThreadID, time.Since(a.metrics.StartTime).Milliseconds()), nil)

	case isUsageFrame(ft):
		a.processUsageFrame(ev)

	case isWSErrorFrame(ft):
		rk, abiErr, commitContentFilter := a.classifyPreCommitWSErrorFrame(ev.Frame, true, true)
		if commitContentFilter {
			evCopy := ev
			return firstEventOutcome{first: &evCopy}, true
		}
		return firstEventOutcome{retry: rk, err: abiErr}, true

	case ft == "turn_aborted":
		abCode, reason, st, retryAfter, isGuardrail := parseTurnAbortedFrame(ev.Frame, a.redactErrorText)
		if !isNonRefusalHTTPStatus(st) && st != http.StatusBadRequest && !isExplicitNonRefusalCode(abCode) && !a.retriedGuardrail && isRetryableBuiltInContentFilterError(abCode, reason) {
			return firstEventOutcome{retry: retryGuardrailTransient, err: errTransientGuardrail}, true
		}
		if isGuardrail {
			evCopy := ev
			return firstEventOutcome{first: &evCopy}, true
		}
		abiErr := a.classifyWSErrorWithMode(ev.Frame, abCode, firstNonEmptyStr(reason, "upstream aborted turn"), st, retryAfter, false)
		if isTransientTransportCode(abiErr) {
			return firstEventOutcome{retry: retryTransientConn, err: abiErr}, true
		}
		return firstEventOutcome{retry: retryNone, err: abiErr}, true

	case isThinkingDeltaFrame(ft):
		if extractDeltaPayload(ev.Frame.Payload, "thinking", "thought", "delta", "text", "content") == "" {
			return firstEventOutcome{}, false
		}
		if a.suppressOutboundThinking() {
			if firstTimer != nil {
				resetTimer(firstTimer, firstTimeout)
			}
			return firstEventOutcome{}, false
		}
		emptyGrace.stop()
		a.metrics.FirstEventMS = time.Since(a.metrics.StartTime).Milliseconds()
		evCopy := ev
		return firstEventOutcome{first: &evCopy}, true

	case isTextDeltaFrame(ft):
		delta := extractDeltaPayload(ev.Frame.Payload, "delta", "text", "content")
		if delta == "" {
			return firstEventOutcome{}, false
		}
		emptyGrace.stop()
		if out, intercepted := a.peekInitialText(ctx, delta); intercepted {
			return out, true
		}
		a.metrics.FirstEventMS = time.Since(a.metrics.StartTime).Milliseconds()
		evCopy := ev
		return firstEventOutcome{first: &evCopy}, true

	case ft == "text_complete":
		full := extractDeltaPayload(ev.Frame.Payload, "text", "content", "delta")
		if full == "" {
			return firstEventOutcome{}, false
		}
		emptyGrace.stop()
		if isPseudo200UsageLimitText(full) {
			a.ts.exec.logWarn(fmt.Sprintf("pseudo-200 usage limit text_complete intercepted thread=%s msg=%s", a.plan.ThreadID, a.redactErrorText(strings.TrimSpace(full))), map[string]any{
				"thread_id": a.plan.ThreadID,
			})
			return firstEventOutcome{
				retry: retryNone,
				err:   abi.NewError(abi.ErrorCodeCredentialQuota, a.redactErrorText(strings.TrimSpace(full)), http.StatusPaymentRequired),
			}, true
		}
		if !a.retriedGuardrail && isPseudo200ContentFilterText(full) {
			a.ts.exec.logWarn(fmt.Sprintf("pseudo-200 content filter text_complete intercepted thread=%s msg=%s", a.plan.ThreadID, abi.RedactText(strings.TrimSpace(full))), map[string]any{
				"thread_id": a.plan.ThreadID,
			})
			return firstEventOutcome{
				retry: retryGuardrailTransient,
				err:   errTransientGuardrail,
			}, true
		}
		a.metrics.FirstEventMS = time.Since(a.metrics.StartTime).Milliseconds()
		evCopy := ev
		return firstEventOutcome{first: &evCopy}, true

	case ft == "message_complete":
		a.ts.exec.logInfo(fmt.Sprintf("turn frame=%s thread=%s elapsed_ms=%d", ev.Frame.Type, a.plan.ThreadID, time.Since(a.metrics.StartTime).Milliseconds()), nil)
		a.collectEmbeddedToolCalls(ev.Frame.Payload)
		if hasContinuationExpected(ev.Frame.Payload) {
			a.receivedTextDelta = false
			return firstEventOutcome{}, false
		}
		if a.nativeRouter != nil {
			a.nativeCallerCalls = append(a.nativeCallerCalls, a.nativeRouter.DrainPendingCallerCalls()...)
		}
		if len(a.nativeCallerCalls) > 0 {
			a.metrics.FirstEventMS = time.Since(a.metrics.StartTime).Milliseconds()
			evCopy := ev
			return firstEventOutcome{first: &evCopy}, true
		}
		emptyGrace.arm(a.computeEmptyGraceDuration())

	case isTurnTerminalFrame(ft):
		emptyGrace.stop()
		a.turnEnded = true
		if a.nativeRouter != nil {
			a.nativeCallerCalls = append(a.nativeCallerCalls, a.nativeRouter.DrainPendingCallerCalls()...)
		}
		if len(a.nativeCallerCalls) > 0 {
			a.metrics.FirstEventMS = time.Since(a.metrics.StartTime).Milliseconds()
			evCopy := ev
			return firstEventOutcome{first: &evCopy}, true
		}
		return firstEventOutcome{retry: retryEmptyResponse, err: errEmptyUpstreamResponse}, true

	case isGuardrailBlockedFrame(ft):
		emptyGrace.stop()
		if !a.retriedGuardrail && isRetryableGuardrailBlockedFrame(ev.Frame) {
			return firstEventOutcome{retry: retryGuardrailTransient, err: errTransientGuardrail}, true
		}
		a.metrics.FirstEventMS = time.Since(a.metrics.StartTime).Milliseconds()
		evCopy := ev
		return firstEventOutcome{first: &evCopy}, true

	default:
		if a.unknownFramesLogged < 5 {
			a.unknownFramesLogged++
			a.ts.exec.logInfo(fmt.Sprintf("await_first unknown_frame=%s thread=%s elapsed_ms=%d", ev.Frame.Type, a.plan.ThreadID, time.Since(a.metrics.StartTime).Milliseconds()), nil)
		}
	}
	return firstEventOutcome{}, false
}

func (a *turnAttempt) drainTurn(ctx context.Context, firstEv *transport.InboundEvent) error {
	a.reqCtx = ctx
	_, idleTimeout, turnTimeout := a.ts.exec.resolveTimeouts(a.ts.cfg)
	remainingTurn := time.Until(a.metrics.StartTime.Add(turnTimeout))
	if remainingTurn <= 0 {
		remainingTurn = time.Millisecond
	}

	turnTimer := time.NewTimer(remainingTurn)
	idleTimer := time.NewTimer(idleTimeout)
	defer turnTimer.Stop()
	defer idleTimer.Stop()

	var completeGrace graceTimer
	defer completeGrace.stop()

	// holdTimer releases the bounded streaming hijack holdback once its deadline passes even
	// when upstream goes quiet right after a short preamble.
	var holdTimer graceTimer
	defer holdTimer.stop()
	syncHoldTimer := func() {
		if completeGrace.active() {
			holdTimer.stop()
			return
		}
		if deadline, ok := a.pipeline.HoldDeadline(); ok {
			holdTimer.arm(time.Until(deadline))
			return
		}
		holdTimer.stop()
	}

	var pingCh <-chan time.Time
	if a.sse.emitLive {
		pingTicker := time.NewTicker(15 * time.Second)
		pingCh = pingTicker.C
		defer pingTicker.Stop()
	}

	handleEvent := func(ev transport.InboundEvent) (finished bool, substantive bool, err error) {
		ft := strings.ToLower(strings.TrimSpace(ev.Frame.Type))
		if completeGrace.active() && isGraceInterruptingFrame(ft) {
			completeGrace.stop()
		}
		done, pendingGrace, sub, err := a.processInboundEvent(ev)
		if err != nil {
			return false, sub, err
		}
		if done {
			completeGrace.stop()
			return true, true, nil
		}
		if pendingGrace || (completeGrace.active() && isUsageFrame(ft) && a.hasAccumulatedContent()) {
			completeGrace.arm(a.computeCompleteGraceDuration())
		}
		return false, sub, nil
	}

	processStreamEvent := func(ev transport.InboundEvent) (done bool, err error) {
		if ev.Err != nil {
			if (completeGrace.active() || a.sawTextComplete) && isCleanWSClose(ev.Err) {
				a.turnEnded = true
				return true, a.completeTurn(ctx)
			}
			return false, classifyTransportErr(ev.Err, a.hasDeliveredOrBufferedOutput())
		}
		prep := a.preprocessInboundFrame(ev.Frame, phaseDrainTurn, &completeGrace)
		if prep.approvalCapErr != nil {
			return false, a.abortTurnOnError(prep.approvalCapErr)
		}
		if prep.cloudBlockErr != nil {
			return false, a.abortTurnOnError(classifyTransportErr(prep.cloudBlockErr, a.hasDeliveredOrBufferedOutput()))
		}
		if prep.cloudHijack {
			return false, errCloudToolHijack
		}
		if prep.handled {
			// Monotonic no-output guard: caller tool emissions reset idleTimer, and on turns
			// without client tools genuine cloud tool progress (start/complete or a CHANGED
			// progress payload) does too, so long cloud web search / code runs are not killed.
			// Repeated identical status spam still cannot extend stalls indefinitely.
			if prep.emittedCallerTool || a.isCloudToolProgress(ev.Frame) {
				resetTimer(idleTimer, idleTimeout)
			}
			return false, nil
		}
		finished, substantive, hErr := handleEvent(ev)
		if substantive {
			resetTimer(idleTimer, idleTimeout)
		}
		if hErr != nil {
			return false, a.abortTurnOnError(hErr)
		}
		if finished {
			return true, a.completeTurn(ctx)
		}
		return false, nil
	}

	if firstEv != nil {
		finished, _, err := handleEvent(*firstEv)
		if err != nil {
			return a.abortTurnOnError(err)
		}
		if finished {
			return a.completeTurn(ctx)
		}
	}
	syncHoldTimer()

	if len(a.peekedEvents) > 0 {
		replay := a.peekedEvents
		a.peekedEvents = nil
		for _, pev := range replay {
			done, rErr := processStreamEvent(pev)
			if rErr != nil {
				return rErr
			}
			if done {
				return nil
			}
		}
		syncHoldTimer()
	}

	for {
		select {
		case <-ctx.Done():
			a.sendCancelGeneration()
			a.gracefulCancelPending = a.conn != nil && a.conn.Alive() && a.userMessageSent
			return classifyTransportErrWithContext(ctx, ctx.Err(), a.hasDeliveredOrBufferedOutput())

		case <-turnTimer.C:
			a.sendCancelGeneration()
			return classifyTransportErrWithContext(
				ctx,
				abi.NewError(abi.ErrorCodeTransientTransport, fmt.Sprintf("turn exceeded max timeout (%s)", turnTimeout), http.StatusGatewayTimeout),
				a.hasDeliveredOrBufferedOutput(),
			)

		case <-idleTimer.C:
			a.sendCancelGeneration()
			return classifyTransportErrWithContext(
				ctx,
				abi.NewError(abi.ErrorCodeTransientTransport, fmt.Sprintf("upstream business stream idle timeout (%s)", idleTimeout), http.StatusGatewayTimeout),
				a.hasDeliveredOrBufferedOutput(),
			)

		case <-completeGrace.ch():
			completeGrace.stop()
			return a.completeTurn(ctx)

		case <-holdTimer.ch():
			holdTimer.stop()
			if err := a.pipeline.ReleaseExpiredHold(time.Now()); err != nil {
				return a.abortTurnOnError(err)
			}
			syncHoldTimer()

		case <-pingCh:
			if time.Since(a.sse.LastEmitTime()) >= 14*time.Second {
				if err := a.sse.EnsureStarted(); err != nil {
					return a.abortTurnOnError(err)
				}
				if err := a.sse.EmitPing(); err != nil {
					return a.abortTurnOnError(err)
				}
			}

		case ev, ok := <-a.conn.Events():
			if !ok {
				if completeGrace.active() || a.sawTextComplete {
					a.turnEnded = true
					return a.completeTurn(ctx)
				}
				return classifyTransportErr(abi.NewError(abi.ErrorCodeTransientTransport, "quick websocket closed mid-turn", http.StatusBadGateway), a.hasDeliveredOrBufferedOutput())
			}
			done, pErr := processStreamEvent(ev)
			if pErr != nil {
				return pErr
			}
			if done {
				return nil
			}
			syncHoldTimer()
		}
	}
}

// isCloudToolProgress reports whether a handled frame represents real forward progress of an
// upstream cloud tool on a turn without client tools (where cloud tools are the intended path).
func (a *turnAttempt) isCloudToolProgress(frame transport.Frame) bool {
	if a.ts == nil || a.ts.hasActiveTools {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(frame.Type)) {
	case "tool_start", "tool_complete":
		a.lastCloudProgress = ""
		return true
	case "tool_progress", "tool_call_update":
		sig := string(frame.Payload)
		if sig == "" || sig == a.lastCloudProgress {
			return false
		}
		a.lastCloudProgress = sig
		return true
	default:
		return false
	}
}

func (a *turnAttempt) hasAccumulatedContent() bool {
	return a.sse.HasVisibleOutput() || len(a.nativeCallerCalls) > 0 || a.pipeline.HasBufferedVisibleText()
}

func isCleanWSClose(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) {
		return true
	}
	var closeErr *websocket.CloseError
	if errors.As(err, &closeErr) {
		return closeErr.Code == websocket.CloseNormalClosure || closeErr.Code == websocket.CloseGoingAway
	}
	return false
}

func (a *turnAttempt) hasDeliveredOrBufferedOutput() bool {
	if a == nil {
		return false
	}
	if a.sse != nil && a.sse.HasEmitted() {
		return true
	}
	return a.sse != nil && a.sse.emitLive && a.pipeline != nil && a.pipeline.HasBufferedVisibleText()
}

func (a *turnAttempt) processInboundEvent(ev transport.InboundEvent) (done bool, pendingGrace bool, substantive bool, err error) {
	if ev.Err != nil {
		return false, false, false, classifyTransportErr(ev.Err, a.hasDeliveredOrBufferedOutput())
	}
	ft := strings.ToLower(strings.TrimSpace(ev.Frame.Type))
	switch ft {
	case "message_start":
		a.sawMessageStart = true
		a.receivedTextDelta = false
		a.sawTextComplete = false
		a.ts.exec.logInfo(fmt.Sprintf("turn frame=%s thread=%s elapsed_ms=%d", ev.Frame.Type, a.plan.ThreadID, time.Since(a.metrics.StartTime).Milliseconds()), nil)
		return false, false, true, nil

	case "thinking_delta", "thought_delta", "reasoning_delta":
		delta := extractDeltaPayload(ev.Frame.Payload, "thinking", "thought", "delta", "text", "content")
		if delta == "" {
			return false, false, false, nil
		}
		if a.pipeline != nil && !a.suppressOutboundThinking() {
			if err := a.pipeline.FlushBeforeThinking(); err != nil {
				return false, false, true, err
			}
			if a.pipeline.StopSeqHit() {
				return true, false, true, nil
			}
		}
		if a.piiRedactor != nil {
			delta = a.piiRedactor.FeedThinking(delta)
		}
		if delta == "" {
			return false, false, true, nil
		}
		if err := a.emitThinking(delta); err != nil {
			return false, false, true, err
		}
		return false, false, true, nil

	case "text_delta", "content_block_delta":
		delta := extractDeltaPayload(ev.Frame.Payload, "delta", "text", "content")
		if delta != "" {
			if a.piiRedactor != nil {
				if tRem := a.piiRedactor.FlushThinking(); tRem != "" {
					if err := a.emitThinking(tRem); err != nil {
						return false, false, true, err
					}
				}
			}
			a.receivedTextDelta = true
			if err := a.pipeline.FeedText(delta); err != nil {
				return false, false, true, err
			}
			if a.pipeline.StopSeqHit() {
				a.sendCancelGeneration()
				a.turnEnded = true
				return true, false, true, nil
			}
			return false, false, true, nil
		}
		return false, false, false, nil

	case "text_complete":
		a.sawTextComplete = true
		if !a.receivedTextDelta {
			full := extractDeltaPayload(ev.Frame.Payload, "text", "content", "delta")
			if full != "" {
				if a.piiRedactor != nil {
					if tRem := a.piiRedactor.FlushThinking(); tRem != "" {
						if err := a.emitThinking(tRem); err != nil {
							return false, false, true, err
						}
					}
				}
				if err := a.pipeline.FeedText(full); err != nil {
					return false, false, true, err
				}
				if a.pipeline.StopSeqHit() {
					a.sendCancelGeneration()
					a.turnEnded = true
					return true, false, true, nil
				}
				return false, false, true, nil
			}
		}
		return false, false, false, nil

	case "tool_start", "tool_complete", "tool_progress", "tool_call_update", "tool_arguments", "tool_arguments_edited", "tool_call":
		prev := len(a.nativeCallerCalls)
		_ = a.handleRPCOrNativeTool(ev.Frame, "process")
		return false, false, len(a.nativeCallerCalls) > prev, nil

	case "turn_usage", "usage":
		a.processUsageFrame(ev)
		return false, false, false, nil

	case "guardrail_blocked", "guardrail_intervention":
		code, msg, st, retryAfter := parseWSErrorFrame(ev.Frame)
		msg = a.redactErrorText(msg)
		if isNonRefusalHTTPStatus(st) || isExplicitNonRefusalCode(code) || shouldTreatAsNonRefusalMsg(code, msg, st) {
			effCode := resolveNonRefusalEffCode(code, ft, msg)
			return false, false, true, a.classifyWSErrorWithMode(ev.Frame, effCode, msg, st, retryAfter, a.sse.HasEmitted())
		}
		a.guardrailRefusal = true
		a.shouldDeleteAfterTurn = true
		if !a.sse.HasVisibleOutput() {
			a.refusalMessage = firstNonEmptyStr(msg, "Request blocked by Amazon Quick content guardrail. Rephrase, or start a new chat.")
		}
		a.logRefusalDiagnostics("guardrail_blocked", firstNonEmptyStr(code, "guardrail_blocked"), firstNonEmptyStr(msg, a.refusalMessage))
		return true, false, true, nil

	case "turn_aborted":
		abCode, reason, st, retryAfter, isGuardrail := parseTurnAbortedFrame(ev.Frame, a.redactErrorText)
		if isGuardrail {
			a.guardrailRefusal = true
			a.shouldDeleteAfterTurn = true
			if !a.sse.HasVisibleOutput() {
				a.refusalMessage = firstNonEmptyStr(reason, "Request blocked by Amazon Quick content guardrail. Rephrase, or start a new chat.")
			}
			a.logRefusalDiagnostics("turn_aborted", "guardrail", firstNonEmptyStr(reason, a.refusalMessage))
			return true, false, true, nil
		}
		return false, false, true, a.classifyWSErrorWithMode(ev.Frame, abCode, firstNonEmptyStr(reason, "upstream aborted turn"), st, retryAfter, a.sse.HasEmitted())

	case "error", "turn_error", "session_error", "stream_error", "turn_failed":
		code, msg, st, retryAfter := parseWSErrorFrame(ev.Frame)
		msg = a.redactErrorText(msg)
		a.ts.exec.logWarn(fmt.Sprintf("ws error frame mid-turn type=%s code=%s status=%d turn_fatal=%t msg=%s", ev.Frame.Type, code, st, isTurnFatalFrame(ev.Frame), msg), map[string]any{"thread_id": a.plan.ThreadID})
		if !isNonRefusalHTTPStatus(st) && !isExplicitNonRefusalCode(code) && (claudestream.IsGuardrailRefusal(code) || isContentFiltered(code, msg)) {
			a.guardrailRefusal = true
			a.shouldDeleteAfterTurn = true
			if !a.sse.HasVisibleOutput() {
				a.refusalMessage = firstNonEmptyStr(msg, "The model's content filter stopped this reply. Rephrase, or start a new chat.")
			}
			a.logRefusalDiagnostics(ft, code, firstNonEmptyStr(msg, a.refusalMessage))
			return true, false, true, nil
		}
		return false, false, true, a.classifyWSErrorWithMode(ev.Frame, code, msg, st, retryAfter, a.sse.HasEmitted())

	case "message_complete":
		a.ts.exec.logInfo(fmt.Sprintf("turn frame=%s thread=%s elapsed_ms=%d", ev.Frame.Type, a.plan.ThreadID, time.Since(a.metrics.StartTime).Milliseconds()), nil)
		a.collectEmbeddedToolCalls(ev.Frame.Payload)
		if hasContinuationExpected(ev.Frame.Payload) {
			a.receivedTextDelta = false
			a.sawTextComplete = false
			return false, false, true, nil
		}
		if len(ev.Frame.Payload) > 0 {
			var pm map[string]any
			if json.Unmarshal(ev.Frame.Payload, &pm) == nil {
				if sr, has := claudestream.ExtractUpstreamStopReasonExplicit(pm); has {
					a.upstreamStopReason = sr
				}
			}
		}
		return false, true, true, nil

	case "turn_completed", "turn_ended", "turn_complete", "stream_ended", "chat_complete", "session_end", "session_ended", "done":
		a.ts.exec.logInfo(fmt.Sprintf("turn frame=%s thread=%s elapsed_ms=%d", ev.Frame.Type, a.plan.ThreadID, time.Since(a.metrics.StartTime).Milliseconds()), nil)
		if len(ev.Frame.Payload) > 0 {
			var pm map[string]any
			if json.Unmarshal(ev.Frame.Payload, &pm) == nil {
				if sr, has := claudestream.ExtractUpstreamStopReasonExplicit(pm); has {
					a.upstreamStopReason = sr
				}
			}
		}
		a.turnEnded = true
		return true, false, true, nil

	default:
		if a.unknownFramesLogged < 5 {
			a.unknownFramesLogged++
			a.ts.exec.logInfo(fmt.Sprintf("turn frame=%s thread=%s elapsed_ms=%d", ev.Frame.Type, a.plan.ThreadID, time.Since(a.metrics.StartTime).Milliseconds()), nil)
		}
	}
	return false, false, false, nil
}

func (a *turnAttempt) completeTurn(_ context.Context) error {
	if !a.guardrailRefusal {
		if a.nativeRouter != nil {
			a.nativeCallerCalls = append(a.nativeCallerCalls, a.nativeRouter.DrainPendingCallerCalls()...)
		}
		trunc, err := a.pipeline.Flush(a.nativeCallerCalls)
		a.metrics.ToolCalls = a.pipeline.EmittedTools()
		a.metrics.StrippedQuickTags, a.metrics.RewrittenQuickLinks = a.pipeline.CleanerStats()
		if err != nil {
			if errors.Is(err, errCloudToolHijack) {
				a.ts.exec.logWarn(fmt.Sprintf("cloud tool hijack prose reply detected thread=%s; triggering 1-shot cold retry", a.plan.ThreadID), map[string]any{
					"thread_id": a.plan.ThreadID,
				})
			}
			return err
		}
		if trunc {
			return abi.NewError(abi.ErrorCodeStreamTruncated, "truncated client_tool_call tag", http.StatusBadGateway)
		}
	}

	if a.guardrailRefusal {
		a.shouldDeleteAfterTurn = true
		if !a.sse.HasVisibleOutput() && strings.TrimSpace(a.refusalMessage) != "" {
			if err := a.sse.EmitText(a.redactErrorText(a.refusalMessage)); err != nil {
				return err
			}
		}
	}

	if !a.guardrailRefusal && !a.pipeline.StopSeqHit() {
		if rawConn, ok := a.conn.(*transport.Conn); ok && rawConn.HasPendingChunks() {
			a.ts.exec.logWarn(fmt.Sprintf("turn completed with incomplete _chunked_frame fragments thread=%s", a.plan.ThreadID), map[string]any{
				"thread_id": a.plan.ThreadID,
			})
			return abi.NewError(abi.ErrorCodeStreamTruncated, "incomplete _chunked_frame payload at end of turn", http.StatusBadGateway)
		}
	}

	if !a.guardrailRefusal && !a.pipeline.StopSeqHit() && !a.sse.HasVisibleTextOrTool() && !a.sse.HasCommittedTextOrTool() {
		return errEmptyUpstreamResponse
	}
	// Non-streaming Execute buffers all text without emitting live, so also inspect full
	// buffered output for pseudo-200 usage-limit refusals before returning HTTP 200 (P2-7).
	if !a.guardrailRefusal && !a.sse.HasEmitted() && a.pipeline != nil && a.pipeline.EmittedTools() == 0 {
		var txtBuf strings.Builder
		for _, blk := range a.sse.blocks {
			if blk.Type == "text" {
				txtBuf.WriteString(blk.Text)
			}
		}
		if a.sse.openKind == blockText {
			txtBuf.WriteString(a.sse.activeTextBuf.String())
		}
		if full := strings.TrimSpace(txtBuf.String()); full != "" && isPseudo200UsageLimitText(full) {
			a.shouldDeleteAfterTurn = true
			a.maybeDeleteSession()
			return abi.NewError(abi.ErrorCodeCredentialQuota, a.redactErrorText(full), http.StatusPaymentRequired)
		}
	}

	if err := a.sse.EnsureStarted(); err != nil {
		return err
	}
	if err := a.sse.closeActiveBlock(); err != nil {
		return err
	}

	poisonedByRefusal := !a.guardrailRefusal && a.pipeline.CommittedSoftRefusal()
	if poisonedByRefusal {
		a.ts.exec.logWarn(fmt.Sprintf("soft refusal delivered after commit thread=%s; rotating session so the poisoned thread is not reused", a.plan.ThreadID), map[string]any{
			"thread_id": a.plan.ThreadID,
		})
	}

	if a.shouldDeleteAfterTurn {
		a.maybeDeleteSession()
	} else if poisonedByRefusal || a.pipeline.StopSeqHit() {
		if a.ts.sessionReuseEnabled() && strings.TrimSpace(a.ts.poolConvKey()) != "" {
			a.ts.resetSessionPlan()
		}
		// Never return a stop_sequence-cut WS to the pool (upstream may still emit residual
		// post-stop tokens); only soft-refusal rotation keeps the healthy socket.
		if !a.pipeline.StopSeqHit() && a.conn != nil && a.conn.Alive() && !a.cancelSent {
			a.turnHealthy = true
		}
	} else if !a.guardrailRefusal {
		canon := append([]string(nil), a.ts.parsed.CanonicalSlice()...)
		variants := a.sse.CanonicalAssistantVariants()
		canon = append(canon, variants[0])
		var lastAlts []string
		if len(variants) > 1 {
			lastAlts = variants[1:]
		}
		a.ts.exec.sessionMgr.CommitTurnWithMetadata(a.ts.sessKey, a.plan.ThreadID, canon, lastAlts, a.ts.toolsHash, a.ts.systemHash, a.lastUserMessageID)
		if a.plan.NeedsToolSpecRefresh {
			a.ts.exec.sessionMgr.MarkToolSpecRefreshed(a.ts.sessKey, a.plan.ThreadID)
		}
		if len(a.attachments) > 0 {
			metas := make([]session.ThreadAttachmentMeta, 0, len(a.attachments))
			for _, att := range a.attachments {
				metas = append(metas, session.ThreadAttachmentMeta{
					Name: att.Filename,
					Path: att.Path,
				})
			}
			a.ts.exec.sessionMgr.RecordThreadAttachments(a.ts.sessKey, a.plan.ThreadID, metas)
		}
		if a.sawRasterTool || len(a.dynamicRasterPaths) > 0 {
			rasterList := make([]string, 0, len(a.dynamicRasterPaths))
			for p := range a.dynamicRasterPaths {
				rasterList = append(rasterList, p)
			}
			a.ts.exec.sessionMgr.RecordThreadRasterState(a.ts.sessKey, a.plan.ThreadID, a.sawRasterTool, rasterList)
		}
		if a.conn != nil && a.conn.Alive() && !a.cancelSent && !a.pipeline.StopSeqHit() {
			a.turnHealthy = true
		}
	}

	stopReason := ""
	stopSeq := ""
	switch {
	case a.guardrailRefusal || a.upstreamStopReason == "refusal":
		stopReason = "refusal"
	case a.pipeline.StopSeqHit() && a.pipeline.EmittedTools() == 0:
		stopReason = "stop_sequence"
		stopSeq = a.pipeline.MatchedStopSeq()
	case a.upstreamStopReason == "max_tokens" && a.pipeline.EmittedTools() == 0:
		stopReason = "max_tokens"
	case a.upstreamStopReason == "pause_turn" && a.pipeline.EmittedTools() == 0:
		stopReason = "pause_turn"
	}
	if err := a.sse.FinalizePayloadWithStopSequence(stopReason, stopSeq); err != nil {
		return err
	}
	a.metrics.StopReason = firstNonEmptyStr(stopReason, a.sse.finalStopReason)
	return nil
}

// abortTurnOnError stops upstream generation after a mid-turn failure. When the failure is the
// downstream client going away (host.stream.emit rejected), it also arms the graceful cancel
// drain so the shared socket can be recovered instead of torn down.
func (a *turnAttempt) abortTurnOnError(err error) error {
	if !a.turnEnded {
		a.sendCancelGeneration()
		if isClientDisconnectErr(err) {
			a.gracefulCancelPending = a.conn != nil && a.conn.Alive() && a.userMessageSent
		}
	}
	return err
}

func (a *turnAttempt) sendCancelGeneration() {
	if a.conn == nil || !a.conn.Alive() || a.cancelSent || !a.userMessageSent {
		return
	}
	a.cancelSent = true
	_ = a.conn.Send(map[string]any{
		"type": "stop_generation",
		"payload": map[string]any{
			"thread_id":  a.plan.ThreadID,
			"session_id": a.plan.ThreadID,
		},
	})
}

const defaultCancelDrainTimeout = 2 * time.Second

// gracefulCancelDrain sends stop_generation and waits briefly (up to 2s) for upstream
// turn_aborted / turn_completed so the shared WebSocket can be returned cleanly to the
// account's primary pool instead of tearing down warm threads on Ctrl+C / client abort.
func (a *turnAttempt) gracefulCancelDrain() {
	if a.conn == nil || !a.conn.Alive() || !a.userMessageSent {
		return
	}
	a.sendCancelGeneration()
	wait := defaultCancelDrainTimeout
	if a.ts != nil && a.ts.postCompleteDrain > 0 && a.ts.postCompleteDrain < 150*time.Millisecond {
		wait = 250 * time.Millisecond
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	for {
		select {
		case <-timer.C:
			return
		case ev, ok := <-a.conn.Events():
			if !ok || ev.Err != nil {
				return
			}
			if a.isForeignTaskStreamFrame(ev.Frame) || a.isStaleThreadFrame(ev.Frame) {
				continue
			}
			ft := strings.ToLower(strings.TrimSpace(ev.Frame.Type))
			if ft == "turn_aborted" || isTurnTerminalFrame(ft) || (ft == "message_complete" && !hasContinuationExpected(ev.Frame.Payload)) {
				a.turnEnded = true
				if a.conn.Alive() {
					a.turnHealthy = true
				}
				return
			}
		}
	}
}

func (a *turnAttempt) logTurnSummary(err error) {
	if a == nil || a.ts == nil || a.ts.exec == nil {
		return
	}
	if a.metrics.ResolvedModel != "" {
		a.ts.exec.recordObservedModel(a.ts.authID, a.ts.resolvedModel.AgentMode, a.metrics.ResolvedModel)
	}
	if a.ts.exec.logger == nil {
		return
	}
	a.metrics.TotalMS = time.Since(a.metrics.StartTime).Milliseconds()
	if err != nil {
		a.metrics.Error = abi.RedactText(err.Error())
	}
	fields := map[string]any{
		"provider":       a.metrics.Provider,
		"model":          a.metrics.Model,
		"resolved_model": a.metrics.ResolvedModel,
		"thread_id":      a.metrics.ThreadID,
		"reused_conn":    a.metrics.ReusedConn,
		"is_delta":       a.metrics.IsDelta,
		"delta_miss":     a.metrics.DeltaMissReason,
		"incognito":      a.metrics.Incognito,
		"tools_tier":     a.metrics.ToolsTier,
		"sys_trimmed":    a.metrics.SystemTrimmed,
		"first_event_ms": a.metrics.FirstEventMS,
		"total_ms":       a.metrics.TotalMS,
		"auto_refusals":  a.metrics.AutoRefusals,
		"tool_calls":     a.metrics.ToolCalls,
		"stripped_tags":  a.metrics.StrippedQuickTags,
		"stripped_links": a.metrics.RewrittenQuickLinks,
		"input_tokens":   a.metrics.InputTokens,
		"output_tokens":  a.metrics.OutputTokens,
		"cache_read":     a.metrics.CacheRead,
		"cache_write":    a.metrics.CacheWrite,
		"stop_reason":    a.metrics.StopReason,
	}
	if a.metrics.CostUSD > 0 {
		fields["cost_usd"] = a.metrics.CostUSD
	}
	frameSummary := formatEventCounts(a.eventCounts)
	if frameSummary != "" {
		fields["frames"] = frameSummary
	}
	summary := fmt.Sprintf(
		"thread=%s reused=%t delta=%t delta_miss=%s first_ms=%d total_ms=%d refusals=%d tools=%d tools_tier=%s sys_trimmed=%t resolved_model=%s cache_read=%d cache_write=%d stripped_tags=%d stripped_links=%d stop=%s",
		a.metrics.ThreadID,
		a.metrics.ReusedConn,
		a.metrics.IsDelta,
		a.metrics.DeltaMissReason,
		a.metrics.FirstEventMS,
		a.metrics.TotalMS,
		a.metrics.AutoRefusals,
		a.metrics.ToolCalls,
		a.metrics.ToolsTier,
		a.metrics.SystemTrimmed,
		a.metrics.ResolvedModel,
		a.metrics.CacheRead,
		a.metrics.CacheWrite,
		a.metrics.StrippedQuickTags,
		a.metrics.RewrittenQuickLinks,
		a.metrics.StopReason,
	)
	if frameSummary != "" {
		summary += " frames=" + frameSummary
	}
	if a.metrics.Error != "" {
		fields["error"] = a.metrics.Error
		a.ts.exec.logWarn(fmt.Sprintf("turn completed with error %s err=%s", summary, a.metrics.Error), fields)
		return
	}
	a.ts.exec.logInfo("turn completed "+summary, fields)
}

func formatEventCounts(counts map[string]int) string {
	if len(counts) == 0 {
		return ""
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s:%d", k, counts[k]))
	}
	return strings.Join(parts, ",")
}

func isGuardrailBlockedFrame(ft string) bool {
	return ft == "guardrail_blocked" || ft == "guardrail_intervention"
}

func (a *turnAttempt) logRefusalDiagnostics(eventType, code, msg string) {
	a.ts.exec.logWarn("upstream guardrail/content refusal", map[string]any{
		"event_type": eventType,
		"code":       code,
		"message":    abi.RedactText(msg),
		"thread_id":  a.plan.ThreadID,
	})
}

func isControlOnlyFrame(frameType string) bool {
	switch strings.ToLower(strings.TrimSpace(frameType)) {
	case "", "ping", "pong", "keepalive", "ack", "heartbeat", "status",
		"federate_status", "federate_status_ack", "federate_auth_status",
		"settings", "settings_updated",
		"connected", "session_established", "session_connected", "session_created", "session_deleted",
		"session_list", "session_list_changed", "session_title_updated",
		"selected_spaces_list", "runs_updated", "title_generated",
		"task_list_update", "workstreams_summary", "dock_state_sync", "word_modes_sync",
		"user_notification",
		"marketplace_refresh_tick", "feed_state_changed", "acp_metadata", "routing_decision",
		"thinking_start", "thinking_complete", "agent_status", "workspace_updated":
		return true
	default:
		return false
	}
}

func extractDeltaPayload(raw json.RawMessage, keys ...string) string {
	if len(raw) == 0 {
		return ""
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return ""
	}
	if inner, ok := m["delta"].(map[string]any); ok {
		for _, k := range keys {
			if s, okStr := inner[k].(string); okStr && s != "" {
				return s
			}
		}
	}
	for _, k := range keys {
		if s, okStr := m[k].(string); okStr && s != "" {
			return s
		}
	}
	return ""
}

func extractStringField(raw json.RawMessage, keys ...string) string {
	if len(raw) == 0 {
		return ""
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return ""
	}
	for _, k := range keys {
		if s, ok := m[k].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

func isClientDisconnectErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) {
		return true
	}
	var gone *clientStreamError
	if errors.As(err, &gone) {
		return true
	}
	return isDownstreamStreamGoneErr(err)
}

// isDownstreamStreamGoneErr reports strictly that the CPA host already closed the downstream
// stream (never matching internal executor Quiesce/Shutdown context cancellations or non-disconnect
// StreamEmit errors so host.stream.close and usage reporting are always delivered).
func isDownstreamStreamGoneErr(err error) bool {
	if err == nil {
		return false
	}
	lc := strings.ToLower(err.Error())
	// CPA host reports a closed downstream stream as "stream <id> is not open".
	// Never match bare "stream closed" (which also appears in HTTP/2 and upstream transport errors).
	return hostStreamNotOpenRe.MatchString(lc)
}

// hostStreamNotOpenRe matches the CPA host's exact wording ("stream is not open" /
// "stream <id> is not open", pluginhost/stream_bridge.go); stream ids contain no spaces, so
// upstream prose that merely contains "is not open" never matches.
var hostStreamNotOpenRe = regexp.MustCompile(`\bstream (?:\S+ )?is not open\b`)

// clientStreamError marks a host.stream.emit / host.stream.close failure: the downstream client
// stream is gone, so nothing more can be delivered for this request.
type clientStreamError struct{ err error }

func (e *clientStreamError) Error() string { return "client stream unavailable: " + e.err.Error() }
func (e *clientStreamError) Unwrap() error { return e.err }

func wrapClientStreamErr(err error) error {
	if err == nil {
		return nil
	}
	return &clientStreamError{err: err}
}

func resetTimer(t *time.Timer, d time.Duration) {
	if !t.Stop() {
		select {
		case <-t.C:
		default:
		}
	}
	t.Reset(d)
}

func firstPositiveInt(vals ...int) int {
	for _, v := range vals {
		if v > 0 {
			return v
		}
	}
	return 0
}
