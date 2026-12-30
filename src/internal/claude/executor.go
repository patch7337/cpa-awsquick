package claude

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/accountgov"
	"github.com/cpa-awsquick/cpa-awsquick/internal/attachment"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/models"
	"github.com/cpa-awsquick/cpa-awsquick/internal/nativeoutpost"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickapi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickclean"
	"github.com/cpa-awsquick/cpa-awsquick/internal/safego"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tasklane"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
	"github.com/google/uuid"
)

const (
	defaultPostCompleteDrainTimeout = 600 * time.Millisecond
	defaultSessionCreatedWait       = 2 * time.Second
	maxURLMediaDownloadBytes        = 10 << 20
	urlMediaDownloadTimeout         = 15 * time.Second
	maxPrepareAttempts              = 4
)

type retryKind int

const (
	retryNone retryKind = iota
	retryAuthRefresh
	retryIncognitoDowngrade
	retryTransientConn
	retryNewSession
	retryEmptyResponse
	retryGuardrailTransient
	retryCloudToolHijack
	retryTaskAnchorMissing
)

type retryTracker struct {
	auth          bool
	incognito     bool
	transient     bool
	newSession    bool
	empty         bool
	guardrail     bool
	cloudHijack   bool
	anchorMissing bool
}

// Executor implements abi.ExecutorHandler bridging Anthropic /v1/messages <-> Amazon Quick WebSocket.
type Executor struct {
	cfgStore   *config.Store
	authMgr    *auth.Manager
	pool       *transport.Pool
	coord      *accountgov.Coordinator
	uploader   *attachment.Uploader
	sessionMgr *session.Manager
	anchorMgr  *tasklane.AnchorManager
	logger     abi.Logger
	// cloudCleaner performs opt-in soft-delete + coalesced purge of abandoned warm threads.
	cloudCleaner *cloudSessionCleaner
	// nativeAPI / nativePool / outpostJanitor back opt-in tool_bridge_mode="native_outpost".
	nativeAPI           nativeoutpost.API
	nativePool          *nativeoutpost.SessionPool
	outpostJanitor      *nativeoutpost.OutpostJanitor
	nativeDialerForTest func(ctx context.Context, ts *turnSession, outpostID string) (nativeoutpost.Conn, error)

	observedModelMu sync.RWMutex
	observedModels  map[string]string

	postCompleteDrainTime     time.Duration
	firstEventTimeoutOverride time.Duration
	streamIdleTimeoutOverride time.Duration
	turnTimeoutOverride       time.Duration

	lifeMu            sync.Mutex
	lifeCtx           context.Context
	lifeCancel        context.CancelFunc
	quiescing         bool
	quiesceDrains     int
	lifeClosed        bool
	lifeWG            *sync.WaitGroup
	pendingLifeDrains []<-chan struct{}
}

func NewExecutor(
	cfgStore *config.Store,
	_ *models.Provider,
	authMgr *auth.Manager,
	pool *transport.Pool,
	uploader *attachment.Uploader,
	sessionMgr *session.Manager,
	logger abi.Logger,
) *Executor {
	if uploader == nil {
		uploader = attachment.NewUploader()
	}
	if sessionMgr == nil {
		sessionMgr = session.NewManager()
	}
	lifeCtx, lifeCancel := context.WithCancel(context.Background())
	e := &Executor{
		cfgStore:              cfgStore,
		authMgr:               authMgr,
		pool:                  pool,
		uploader:              uploader,
		sessionMgr:            sessionMgr,
		anchorMgr:             tasklane.NewAnchorManager(),
		logger:                logger,
		observedModels:        make(map[string]string),
		postCompleteDrainTime: defaultPostCompleteDrainTimeout,
		lifeCtx:               lifeCtx,
		lifeCancel:            lifeCancel,
		lifeWG:                &sync.WaitGroup{},
	}
	e.cloudCleaner = newCloudSessionCleaner(e)
	sessionMgr.SetThreadAbandonedHook(e.cloudCleaner.OnThreadAbandoned)
	refreshNativeTarget := func(ctx context.Context, authID string, accountEpoch uint64, lineageKey string, target quickapi.Target) (quickapi.Target, error) {
		curCfg := e.cfgStore.Get()
		if e.authMgr == nil {
			target.ProxyURL = firstNonEmptyStr(target.ProxyURL, curCfg.ProxyURL)
			return target, nil
		}
		if accountEpoch != 0 && e.authMgr.AccountEpoch(authID) != accountEpoch {
			return target, nativeoutpost.ErrJanitorAccountRemoved
		}
		cached, ok := e.authMgr.GetLatestCached(authID)
		if !ok {
			return target, nativeoutpost.ErrJanitorAccountRemoved
		}
		if cached.IsGateway() {
			target.IsGateway = true
			return target, nativeoutpost.ErrJanitorAccountRemoved
		}
		if strings.TrimSpace(lineageKey) != "" {
			if curLK := cached.AccountLineageKey(); curLK != "" && curLK != strings.TrimSpace(lineageKey) {
				// Fallback check: allow lazy identity enrichment strictly when both AWSAccountIDs are present and match.
				tAcct := strings.TrimSpace(target.AWSAccountID)
				cAcct := strings.TrimSpace(cached.EffectiveAWSAccountID())
				if tAcct == "" || cAcct == "" || !strings.EqualFold(tAcct, cAcct) {
					return target, nativeoutpost.ErrJanitorAccountRemoved
				}
			}
		}
		// Never refresh and substitute a replacement account's token onto an old outpost target.
		if tAcct := strings.TrimSpace(target.AWSAccountID); tAcct != "" {
			if cAcct := strings.TrimSpace(cached.EffectiveAWSAccountID()); cAcct != "" && !strings.EqualFold(tAcct, cAcct) {
				return target, nativeoutpost.ErrJanitorAccountRemoved
			}
		}
		if tURL := strings.TrimRight(strings.ToLower(strings.TrimSpace(target.TenantURL)), "/"); tURL != "" {
			if cURL := strings.TrimRight(strings.ToLower(strings.TrimSpace(cached.EffectiveTenantURL(curCfg))), "/"); cURL != "" && tURL != cURL {
				return target, nativeoutpost.ErrJanitorAccountRemoved
			}
		}
		effProxy := auth.ResolveAccountProxyState(nil, nil, nil, cached.ProxyURL).EffectiveProxy(curCfg.ProxyURL, e.authMgr.HostProxyURL())
		if cached.NeedsRefresh(time.Now().UTC(), 3*time.Minute) && cached.RefreshToken != "" {
			refreshed, err := e.authMgr.RefreshCredential(ctx, authID, cached, effProxy, true)
			if err != nil {
				return target, err
			}
			cached = refreshed
			effProxy = auth.ResolveAccountProxyState(nil, nil, nil, cached.ProxyURL).EffectiveProxy(curCfg.ProxyURL, e.authMgr.HostProxyURL())
		}
		target.IsGateway = cached.IsGateway()
		target.BearerToken = firstNonEmptyStr(cached.PreferredAIDPToken(), cached.AccessToken)
		target.ProxyURL = effProxy
		if tu := cached.EffectiveTenantURL(curCfg); tu != "" {
			target.TenantURL = tu
		}
		return target, nil
	}
	e.nativeAPI = nativeoutpost.NewDefaultAPI()
	e.nativePool = nativeoutpost.NewSessionPool(
		logger,
		nativeoutpost.WithPoolAPI(e.nativeAPI),
		nativeoutpost.WithPoolConfigStore(cfgStore),
		nativeoutpost.WithPoolTargetRefresher(refreshNativeTarget),
		nativeoutpost.WithPoolRetireThreadHook(func(authID, threadID string) {
			if e.cloudCleaner != nil {
				e.cloudCleaner.EnqueueThread(authID, threadID)
			}
		}),
	)
	e.outpostJanitor = nativeoutpost.NewOutpostJanitor(
		logger,
		nativeoutpost.WithJanitorAPI(e.nativeAPI),
		nativeoutpost.WithJanitorTargetRefresher(refreshNativeTarget),
		nativeoutpost.WithJanitorConfigStore(cfgStore),
	)
	return e
}

// SetCoordinator attaches the unified per-account WS/Run resource coordinator.
func (e *Executor) SetCoordinator(coord *accountgov.Coordinator) {
	if e != nil {
		e.coord = coord
	}
}

// NativePool exposes the native_outpost SessionPool for cross-pool coordination with transport.Pool and Scheduler.
func (e *Executor) NativePool() *nativeoutpost.SessionPool {
	if e == nil {
		return nil
	}
	return e.nativePool
}

const maxObservedModels = 512

func (e *Executor) recordObservedModel(authID, agentMode, resolvedModel string) {
	if e == nil {
		return
	}
	rm := strings.TrimSpace(resolvedModel)
	if rm == "" {
		return
	}
	key := strings.TrimSpace(authID) + "|" + strings.ToLower(strings.TrimSpace(agentMode))
	e.observedModelMu.Lock()
	if e.observedModels == nil {
		e.observedModels = make(map[string]string)
	}
	if _, exists := e.observedModels[key]; !exists && len(e.observedModels) >= maxObservedModels {
		for k := range e.observedModels {
			delete(e.observedModels, k)
			break
		}
	}
	e.observedModels[key] = rm
	e.observedModelMu.Unlock()
}

// OnReconfigure clears cached observed model hints, anchor/session state, and native sessions when relevant config changes.
func (e *Executor) OnReconfigure(prev, next config.Config) {
	if e == nil {
		return
	}
	if prev.WSHost != next.WSHost || prev.ChatAgentID != next.ChatAgentID || prev.ChatAgentName != next.ChatAgentName || prev.BuildStage != next.BuildStage {
		e.observedModelMu.Lock()
		e.observedModels = make(map[string]string)
		e.observedModelMu.Unlock()
	}
	endpointChanged := prev.WSHost != next.WSHost || prev.TenantURL != next.TenantURL || prev.BuildStage != next.BuildStage
	anchorChanged := prev.TaskLaneAnchorName != next.TaskLaneAnchorName ||
		prev.TaskLaneAnchorPrompt != next.TaskLaneAnchorPrompt ||
		prev.UserTimezone != next.UserTimezone ||
		prev.UserLocale != next.UserLocale ||
		endpointChanged
	if e.anchorMgr != nil && anchorChanged {
		e.anchorMgr.ClearAll()
	}
	if e.nativePool != nil && prev.NativeOutpostIdleTTLSeconds != next.NativeOutpostIdleTTLSeconds && next.NativeOutpostIdleTTLSeconds > 0 {
		e.nativePool.SetIdleTTL(time.Duration(next.NativeOutpostIdleTTLSeconds) * time.Second)
	}
	if e.sessionMgr != nil {
		if endpointChanged || prev.Incognito != next.Incognito || (prev.SessionReuse && !next.SessionReuse) {
			e.sessionMgr.ClearAll()
		} else if anchorChanged || prev.TaskLaneEnabled != next.TaskLaneEnabled || prev.TaskLaneStateful != next.TaskLaneStateful {
			e.sessionMgr.DropTaskLaneSessions()
		}
	}
	if e.nativePool != nil && ((prev.Enabled && !next.Enabled) ||
		prev.ToolBridgeMode != next.ToolBridgeMode ||
		prev.WSHost != next.WSHost ||
		prev.WSPath != next.WSPath ||
		prev.TenantURL != next.TenantURL ||
		prev.BuildStage != next.BuildStage ||
		prev.ProxyURL != next.ProxyURL ||
		prev.TLSFingerprint != next.TLSFingerprint ||
		prev.ClientVersion != next.ClientVersion ||
		prev.Incognito != next.Incognito ||
		prev.ChatAgentID != next.ChatAgentID ||
		prev.ChatAgentName != next.ChatAgentName ||
		prev.PingIntervalSeconds != next.PingIntervalSeconds ||
		prev.AllowInsecureLocalTLS != next.AllowInsecureLocalTLS) {
		e.nativePool.InvalidateAll()
	}
}

func (e *Executor) getObservedModel(authID, agentMode string) string {
	if e == nil {
		return ""
	}
	key := strings.TrimSpace(authID) + "|" + strings.ToLower(strings.TrimSpace(agentMode))
	e.observedModelMu.RLock()
	defer e.observedModelMu.RUnlock()
	return e.observedModels[key]
}

func (e *Executor) buildQuickResponseHeaders(ts *turnSession, att *turnAttempt, isStream bool) http.Header {
	hdr := http.Header{}
	if isStream {
		hdr.Set("Content-Type", "text/event-stream")
		hdr.Set("Cache-Control", "no-cache")
		hdr.Set("Connection", "keep-alive")
	} else {
		hdr.Set("Content-Type", "application/json")
	}
	if ts == nil {
		return hdr
	}
	if mode := strings.TrimSpace(ts.resolvedModel.AgentMode); mode != "" {
		hdr.Set("X-Quick-Agent-Mode", mode)
	}
	if eff := strings.TrimSpace(ts.thinkingEffort); eff != "" {
		hdr.Set("X-Quick-Thinking-Effort", eff)
	}
	resolved := ""
	if att != nil {
		resolved = strings.TrimSpace(att.metrics.ResolvedModel)
	}
	if resolved != "" {
		hdr.Set("X-Quick-Resolved-Model", resolved)
	} else if isStream {
		if obs := e.getObservedModel(ts.authID, ts.resolvedModel.AgentMode); obs != "" {
			hdr.Set("X-Quick-Observed-Model", obs)
		}
	}
	return hdr
}

func (e *Executor) Identifier() string { return auth.ProviderID }

// Quiesce cancels active stream goroutines and waits up to ctx deadline for them to finish cleanly.
func (e *Executor) Quiesce(ctx context.Context) error {
	return e.quiesce(ctx, false)
}

// QuiescePermanent cancels active stream goroutines and keeps the executor quiescing permanently
// (used by plugin.shutdown so no new stream goroutine can spawn after Quiesce returns).
func (e *Executor) QuiescePermanent(ctx context.Context) error {
	return e.quiesce(ctx, true)
}

// BeginQuiesce marks the executor quiescing and cancels active stream/background contexts
// without waiting yet (used by plugin.quiesce so pre-commit inflight RPCs finish BEFORE
// executor quiescing is lifted).
func (e *Executor) BeginQuiesce() {
	if e == nil {
		return
	}
	e.lifeMu.Lock()
	e.quiescing = true
	cancel := e.lifeCancel
	e.lifeMu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// WaitQuiesce waits up to ctx for tracked stream and cancel-drain goroutines across all
// prior drain generations to finish, invalidates parked native sessions, and (unless permanent
// or another drain is active) re-arms lifeCtx.
func (e *Executor) WaitQuiesce(ctx context.Context, permanent bool) error {
	if e == nil {
		return nil
	}
	e.lifeMu.Lock()
	e.quiesceDrains++
	if permanent {
		e.lifeClosed = true
	}
	e.quiescing = true
	cancel := e.lifeCancel
	if e.lifeWG != nil {
		wg := e.lifeWG
		ch := make(chan struct{})
		go func() {
			defer safego.Recover("executor.quiesce_wait", nil)
			defer close(ch)
			wg.Wait()
		}()
		e.pendingLifeDrains = append(e.pendingLifeDrains, ch)
	}
	e.lifeWG = &sync.WaitGroup{}
	var kept []<-chan struct{}
	for _, ch := range e.pendingLifeDrains {
		select {
		case <-ch:
		default:
			kept = append(kept, ch)
		}
	}
	e.pendingLifeDrains = kept
	drains := append([]<-chan struct{}(nil), kept...)
	e.lifeMu.Unlock()
	if cancel != nil {
		cancel()
	}

	var waitErr error
	for _, ch := range drains {
		if ctx == nil {
			<-ch
			continue
		}
		select {
		case <-ch:
		case <-ctx.Done():
			waitErr = ctx.Err()
		}
		if waitErr != nil {
			break
		}
	}

	if e.nativePool != nil {
		e.nativePool.InvalidateAll()
	}
	e.lifeMu.Lock()
	e.quiesceDrains--
	if !permanent && !e.lifeClosed && e.quiesceDrains == 0 {
		e.lifeCtx, e.lifeCancel = context.WithCancel(context.Background())
		e.quiescing = false
	}
	e.lifeMu.Unlock()
	return waitErr
}

func (e *Executor) quiesce(ctx context.Context, permanent bool) error {
	e.BeginQuiesce()
	return e.WaitQuiesce(ctx, permanent)
}

// OnAccountReplaced evicts every account-scoped subsystem when an authID's disk file
// changes underlying account/tenant lineage (Account Lifecycle Bus subscriber).
func (e *Executor) OnAccountReplaced(authID string) {
	id := strings.TrimSpace(authID)
	if e == nil || id == "" {
		return
	}
	if e.cloudCleaner != nil {
		e.cloudCleaner.ForgetAccount(id)
	}
	if e.nativePool != nil {
		e.nativePool.InvalidateAccountForReplacement(id)
	}
	if e.sessionMgr != nil {
		e.sessionMgr.DropAccount(id)
	}
	if e.outpostJanitor != nil {
		e.outpostJanitor.ForgetAccount(id)
	}
	if e.anchorMgr != nil {
		e.anchorMgr.ForgetAccount(id)
	}
	prefix := id + "|"
	e.observedModelMu.Lock()
	for k := range e.observedModels {
		if strings.HasPrefix(k, prefix) {
			delete(e.observedModels, k)
		}
	}
	e.observedModelMu.Unlock()
}

// tryAcquireBackgroundTask reserves a lifecycle-scoped WG slot bound to lifeCtx for short-lived
// async cleanup tasks (e.g. drainCancelledConnToPool), rejecting spawns while quiescing
// or from a stale quiesce epoch while permitting normal per-request client cancellation.
func (e *Executor) tryAcquireBackgroundTask(turnLifeCtx context.Context) (context.Context, func(), bool) {
	if e == nil {
		return nil, nil, false
	}
	e.lifeMu.Lock()
	defer e.lifeMu.Unlock()
	if e.quiescing || e.lifeCtx == nil || e.lifeCtx.Err() != nil {
		return nil, nil, false
	}
	if turnLifeCtx != nil && turnLifeCtx != e.lifeCtx {
		return nil, nil, false
	}
	if e.lifeWG == nil {
		e.lifeWG = &sync.WaitGroup{}
	}
	wg := e.lifeWG
	wg.Add(1)
	var once sync.Once
	return e.lifeCtx, func() { once.Do(wg.Done) }, true
}

// lifeContext returns the executor lifecycle context (cancelled on quiesce).
func (e *Executor) lifeContext() context.Context {
	e.lifeMu.Lock()
	defer e.lifeMu.Unlock()
	if e.lifeCtx == nil {
		return context.Background()
	}
	return e.lifeCtx
}

// Shutdown permanently stops executor-owned background workers (opt-in cloud session cleanup).
// Quiesce is temporary and resumes afterwards; Shutdown is the plugin-teardown counterpart and
// is idempotent.
func (e *Executor) Shutdown() {
	e.ShutdownContext(context.Background())
}

// ShutdownContext permanently stops executor-owned background workers honoring ctx's deadline.
func (e *Executor) ShutdownContext(ctx context.Context) {
	if e == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	_ = e.QuiescePermanent(ctx)
	e.cloudCleaner.Stop()
	if e.anchorMgr != nil {
		aCtx, aCancel := context.WithTimeout(ctx, 2*time.Second)
		e.anchorMgr.Shutdown(aCtx)
		aCancel()
	}
	if e.outpostJanitor != nil {
		e.outpostJanitor.Stop()
	}
	if e.nativePool != nil {
		pCtx, pCancel := context.WithTimeout(ctx, 4*time.Second)
		defer pCancel()
		e.nativePool.DisposeAll(pCtx)
	}
}

func (e *Executor) startStreamLifecycle(parentCtx context.Context, fallback time.Duration) (context.Context, context.CancelFunc, func(), bool) {
	if parentCtx != nil && parentCtx.Err() != nil {
		return nil, nil, nil, false
	}
	e.lifeMu.Lock()
	defer e.lifeMu.Unlock()
	if e.quiescing {
		return nil, nil, nil, false
	}
	base := e.lifeCtx
	if base == nil {
		base = context.Background()
	}
	base = abi.PropagateHostDisconnect(base, parentCtx)
	if e.lifeWG == nil {
		e.lifeWG = &sync.WaitGroup{}
	}
	wg := e.lifeWG
	wg.Add(1)
	var doneOnce sync.Once
	wgDone := func() { doneOnce.Do(wg.Done) }
	var sctx context.Context
	var scancel context.CancelFunc
	if fallback > 0 {
		wantDeadline := time.Now().Add(fallback)
		if parentDeadline, ok := parentCtx.Deadline(); ok && parentDeadline.Before(wantDeadline) {
			wantDeadline = parentDeadline
		}
		sctx, scancel = context.WithDeadline(base, wantDeadline)
	} else if parentCtx != nil {
		if deadline, ok := parentCtx.Deadline(); ok {
			sctx, scancel = context.WithDeadline(base, deadline)
		} else {
			sctx, scancel = context.WithCancel(base)
		}
	} else {
		sctx, scancel = context.WithCancel(base)
	}
	if discCtx := abi.HostDisconnectContext(parentCtx); discCtx != nil {
		stopLink := context.AfterFunc(discCtx, scancel)
		origCancel := scancel
		scancel = func() {
			stopLink()
			origCancel()
		}
	}
	return sctx, scancel, wgDone, true
}

func (e *Executor) CountTokens(ctx context.Context, req abi.ExecutorRequest) (abi.ExecutorResponse, error) {
	return CountTokens(ctx, req)
}

func (e *Executor) logInfo(msg string, fields map[string]any) {
	if e == nil || e.logger == nil {
		return
	}
	e.logger.Log("info", abi.RedactText(msg), redactFields(fields))
}

func (e *Executor) logWarn(msg string, fields map[string]any) {
	if e == nil || e.logger == nil {
		return
	}
	e.logger.Log("warn", abi.RedactText(msg), redactFields(fields))
}

func redactFields(fields map[string]any) map[string]any {
	return abi.SanitizeFields(fields)
}

func (e *Executor) resolveTimeouts(cfg config.Config) (firstEvent, streamIdle, turnCap time.Duration) {
	firstEvent = time.Duration(cfg.FirstEventTimeoutSeconds) * time.Second
	if firstEvent <= 0 {
		firstEvent = config.DefaultFirstEventTimeoutSeconds * time.Second
	}
	if e.firstEventTimeoutOverride > 0 {
		firstEvent = e.firstEventTimeoutOverride
	}

	streamIdle = time.Duration(cfg.StreamIdleTimeoutSeconds) * time.Second
	if streamIdle <= 0 {
		streamIdle = config.DefaultStreamIdleTimeoutSeconds * time.Second
	}
	if e.streamIdleTimeoutOverride > 0 {
		streamIdle = e.streamIdleTimeoutOverride
	}

	turnCap = time.Duration(cfg.TurnTimeoutSeconds) * time.Second
	if turnCap <= 0 {
		turnCap = config.DefaultTurnTimeoutSeconds * time.Second
	}
	if e.turnTimeoutOverride > 0 {
		turnCap = e.turnTimeoutOverride
	}
	return firstEvent, streamIdle, turnCap
}

// Execute runs a non-streaming /v1/messages turn end-to-end with top-level conversation lock ownership.
func (e *Executor) Execute(ctx context.Context, req abi.ExecutorRequest) (resp abi.ExecutorResponse, retErr error) {
	_, _, turnCap := e.resolveTimeouts(e.cfgStore.Get())
	turnCtx, cancel, wgDone, started := e.startStreamLifecycle(ctx, turnCap)
	if !started {
		if ctx != nil && ctx.Err() != nil {
			return abi.ExecutorResponse{}, classifyTransportErrWithContext(ctx, ctx.Err(), false)
		}
		return abi.ExecutorResponse{}, abi.NewError(abi.ErrorCodeTransientTransport, "executor is quiescing", http.StatusServiceUnavailable)
	}
	defer wgDone()
	defer cancel()

	// The C entry point already recovers panics, but only this scope can release the attempt's
	// pooled socket and roll back uncommitted session state before failing the request.
	var cur *turnAttempt
	defer safego.Recover("claude.execute", func(err error) {
		if cur != nil {
			cur.dropFailedConn()
			cur.handleTurnFailure()
		}
		resp = abi.ExecutorResponse{}
		retErr = abi.NewError(abi.ErrorCodePluginError, err.Error(), http.StatusInternalServerError)
	})

	ts, err := e.initTurnSession(turnCtx, req)
	if err != nil {
		e.logPrepareFailure("claude execute prepare failed", req, err)
		return abi.ExecutorResponse{}, classifyTransportErrWithContext(turnCtx, err, false)
	}
	defer ts.releaseInlineMediaBuffers()
	if ts.shouldUseNativeOutpost() {
		return e.executeNativeOutpost(turnCtx, ts, req)
	}
	releaseLock, err := ts.acquireConversationLock(turnCtx)
	if err != nil {
		e.logPrepareFailure("claude execute lock failed", req, err)
		return abi.ExecutorResponse{}, classifyTransportErrWithContext(turnCtx, err, false)
	}
	if releaseLock != nil {
		defer releaseLock()
	}
	// Retire any parked native_outpost WS AFTER acquiring the conversation lock so an
	// in-flight native turn that just parked before releasing the lock cannot slip past cleanup.
	if e.nativePool != nil && ts.shouldRetireParkedNativeOnXMLSwitch() {
		e.nativePool.RetireIdleForConversation(ts.authID, ts.sessKey.ConversationKey, ts.nativeBaseConvKey())
	}
	if err := ts.resolveTaskLaneAnchor(turnCtx); err != nil {
		e.logPrepareFailure("claude execute task_lane anchor failed", req, err)
		return abi.ExecutorResponse{}, classifyTransportErrWithContext(turnCtx, err, false)
	}
	if e.coord != nil && ts.authID != "" {
		e.coord.EnsureRunSlotForStdTurn(ts.authID)
	}

	for attempt := 0; attempt < 2; attempt++ {
		att, firstEv, err := ts.startAttempt(turnCtx, req.StreamID, nil, false, nil)
		if err != nil {
			e.logPrepareFailure("claude execute prepare failed", req, err)
			return abi.ExecutorResponse{}, classifyTransportErrWithContext(turnCtx, err, false)
		}
		cur = att

		drainErr := att.drainTurn(turnCtx, firstEv)
		att.logTurnSummary(drainErr)
		if drainErr != nil {
			att.handleTurnFailure()
			if attempt == 0 && turnCtx.Err() == nil && ts.preparePostCommitRetry(drainErr, att) {
				att.dropFailedConn()
				att.finishConnCleanup()
				continue
			}
			att.finishConnCleanup()
			return abi.ExecutorResponse{}, classifyTransportErrWithContext(turnCtx, drainErr, false)
		}

		body, err := att.sse.BuildNonStreamJSON()
		headers := e.buildQuickResponseHeaders(ts, att, false)
		var measurements []abi.UsageMeasurement
		if att.usageAcc != nil {
			measurements = att.usageAcc.UsageMeasurements()
			att.sse.SetUsageMeasurements(measurements)
		}
		att.finishConnCleanup()
		_ = att.sse.CloseStream()
		if err != nil {
			return abi.ExecutorResponse{}, abi.NewError(abi.ErrorCodePluginError, err.Error(), http.StatusInternalServerError)
		}
		return abi.ExecutorResponse{
			Payload:           body,
			Headers:           headers,
			UsageMeasurements: measurements,
		}, nil
	}
	return abi.ExecutorResponse{}, abi.NewError(abi.ErrorCodeTransientTransport, errEmptyUpstreamResponse.Error(), http.StatusBadGateway)
}

// ExecuteStream awaits WS dial, session_create, user_message delivery, and the first
// substantive upstream business event before returning SSE headers, owning the conversation
// lock in one top-level lifecycle scope across any mid-stream cloud-hijack retry.
func (e *Executor) ExecuteStream(ctx context.Context, req abi.ExecutorRequest, bridge abi.HostBridge) (abi.ExecutorStreamResponse, error) {
	_, _, turnCap := e.resolveTimeouts(e.cfgStore.Get())
	prepCtx, prepCancel := context.WithTimeout(ctx, turnCap)
	defer prepCancel()

	ts, err := e.initTurnSession(prepCtx, req)
	if err != nil {
		e.logWarn("claude execute_stream prepare failed", map[string]any{
			"auth_id": req.AuthID,
			"model":   req.Model,
			"error":   err.Error(),
		})
		return abi.ExecutorStreamResponse{}, classifyTransportErrWithContext(prepCtx, err, false)
	}
	mediaOwnedByCaller := true
	defer func() {
		if mediaOwnedByCaller {
			ts.releaseInlineMediaBuffers()
		}
	}()
	if ts.shouldUseNativeOutpost() {
		mediaOwnedByCaller = false
		return e.executeStreamNativeOutpost(ctx, ts, req, bridge)
	}
	releaseLock, err := ts.acquireConversationLock(prepCtx)
	if err != nil {
		return abi.ExecutorStreamResponse{}, classifyTransportErrWithContext(prepCtx, err, false)
	}
	lockOwnedByCaller := releaseLock != nil
	defer func() {
		if lockOwnedByCaller && releaseLock != nil {
			releaseLock()
		}
	}()
	// Retire any parked native_outpost WS AFTER acquiring the conversation lock so an
	// in-flight native turn that just parked before releasing the lock cannot slip past cleanup.
	if e.nativePool != nil && ts.shouldRetireParkedNativeOnXMLSwitch() {
		e.nativePool.RetireIdleForConversation(ts.authID, ts.sessKey.ConversationKey, ts.nativeBaseConvKey())
	}
	if err := ts.resolveTaskLaneAnchor(prepCtx); err != nil {
		e.logWarn("claude execute_stream task_lane anchor failed", map[string]any{
			"auth_id": req.AuthID,
			"model":   req.Model,
			"error":   err.Error(),
		})
		return abi.ExecutorStreamResponse{}, classifyTransportErrWithContext(prepCtx, err, false)
	}
	if e.coord != nil && ts.authID != "" {
		e.coord.EnsureRunSlotForStdTurn(ts.authID)
	}

	att, firstEv, err := ts.startAttempt(prepCtx, req.StreamID, bridge, true, nil)
	if err != nil {
		e.logWarn("claude execute_stream prepare failed", map[string]any{
			"auth_id": req.AuthID,
			"model":   req.Model,
			"error":   err.Error(),
		})
		return abi.ExecutorStreamResponse{}, classifyTransportErrWithContext(prepCtx, err, false)
	}

	headers := e.buildQuickResponseHeaders(ts, att, true)
	var respMeasurements []abi.UsageMeasurement
	if _, hasUsageCloser := bridge.(abi.StreamUsageCloser); (!hasUsageCloser || bridge == nil || req.StreamID == "") && att.usageAcc != nil {
		respMeasurements = att.usageAcc.UsageMeasurements()
	}
	streamCtx, cancelStream, wgDone, started := e.startStreamLifecycle(ctx, turnCap)
	if !started {
		att.sendCancelGeneration()
		att.handleTurnFailure()
		att.dropFailedConn()
		att.finishConnCleanup()
		if ctx != nil && ctx.Err() != nil {
			return abi.ExecutorStreamResponse{}, classifyTransportErrWithContext(ctx, ctx.Err(), false)
		}
		return abi.ExecutorStreamResponse{}, abi.NewError(abi.ErrorCodeTransientTransport, "executor is quiescing", http.StatusServiceUnavailable)
	}

	// Transfer single-point lock & media buffer cleanup to the stream lifecycle goroutine.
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

		curAtt := att
		curFirst := firstEv
		// A panic in the parser/cleaner/JSON-repair/SSE path must never crash the CPA host:
		// contain it, drop the (possibly inconsistent) connection and fail the stream cleanly.
		defer safego.Recover("claude.stream", func(err error) {
			if curAtt == nil {
				return
			}
			curAtt.dropFailedConn()
			curAtt.handleTurnFailure()
			if curAtt.sse != nil {
				if curAtt.usageAcc != nil {
					curAtt.sse.SetUsageMeasurements(curAtt.usageAcc.UsageMeasurements())
				}
				curAtt.sse.CloseWithError(abi.NewError(abi.ErrorCodePluginError, err.Error(), http.StatusInternalServerError))
			}
		})
		for {
			drainErr := curAtt.drainTurn(streamCtx, curFirst)
			curAtt.logTurnSummary(drainErr)
			if curAtt.usageAcc != nil {
				curAtt.sse.SetUsageMeasurements(curAtt.usageAcc.UsageMeasurements())
			}
			if drainErr == nil {
				curAtt.finishConnCleanup()
				_ = curAtt.sse.CloseStream()
				return
			}
			curAtt.handleTurnFailure()
			if errors.Is(drainErr, errCloudToolHijack) && !curAtt.retriedCloudHijack && !curAtt.sse.HasCommittedTextOrTool() && streamCtx.Err() == nil {
				if curAtt.piiRedactor != nil && curAtt.sse.IsThinkingOpen() {
					if tRem := curAtt.piiRedactor.FlushThinking(); tRem != "" {
						_ = curAtt.sse.EmitThinking(tRem)
					}
				}
				if prepErr := curAtt.sse.PrepareForMidStreamRetry(); prepErr != nil {
					curAtt.finishConnCleanup()
					if !isDownstreamStreamGoneErr(prepErr) {
						curAtt.sse.CloseWithError(classifyTransportErrWithContext(streamCtx, prepErr, curAtt.sse.HasEmitted()))
					}
					return
				}
				reuseSSE := curAtt.sse
				e.logWarn(fmt.Sprintf("retrying streaming turn after mid-turn cloud tool hijack old_thread=%s", curAtt.plan.ThreadID), map[string]any{
					"thread_id": curAtt.plan.ThreadID,
				})
				ts.prepareCloudHijackRetry(streamCtx)
				curAtt.dropFailedConn()
				curAtt.finishConnCleanup()

				nextAtt, nextFirst, retryErr := ts.startAttempt(streamCtx, req.StreamID, bridge, true, reuseSSE)
				if retryErr != nil {
					if !isDownstreamStreamGoneErr(retryErr) {
						reuseSSE.CloseWithError(classifyTransportErrWithContext(streamCtx, retryErr, reuseSSE.HasEmitted()))
					}
					return
				}
				curAtt = nextAtt
				curFirst = nextFirst
				continue
			}
			curAtt.finishConnCleanup()
			if !isDownstreamStreamGoneErr(drainErr) {
				curAtt.sse.CloseWithError(classifyTransportErrWithContext(streamCtx, drainErr, curAtt.hasDeliveredOrBufferedOutput()))
			}
			return
		}
	}()

	return abi.ExecutorStreamResponse{
		Headers:           headers,
		UsageMeasurements: respMeasurements,
	}, nil
}

func (e *Executor) logPrepareFailure(prefix string, req abi.ExecutorRequest, err error) {
	e.logWarn(fmt.Sprintf("%s model=%s err=%s", prefix, req.Model, abi.RedactText(err.Error())), map[string]any{
		"auth_id": req.AuthID,
		"model":   req.Model,
		"error":   err.Error(),
	})
}

// turnSession holds request-scoped turn identity, resolved model/credential/agent configuration,
// uploaded media cache, and retry policy flags across pre-commit and post-commit attempts.
type turnSession struct {
	exec              *Executor
	cfg               config.Config
	reqModel          string
	parsed            ParsedRequest
	cred              auth.Credential
	authID            string
	accountEpoch      uint64
	accountEpochValid bool
	proxyURL          string
	convKey           string
	scopedSessConvKey string
	toolBucket        string
	sessKey           session.SessionKey
	resolvedModel     models.Resolved
	thinkingEffort    string
	effectiveTools    []tools.ToolDecl
	// upstreamChoice / upstreamAliases carry the tool_choice and original->alias names used when
	// rendering tools upstream (client_web_search); effectiveTools is already aliased.
	upstreamChoice          *tools.ToolChoiceSpec
	upstreamAliases         map[string]string
	hasActiveTools          bool
	fullToolsXML            string
	deltaToolsXML           string
	toolsHash               string
	systemHash              string
	effectiveChatAgentID    string
	effectiveSysMode        string
	chatAgentSource         string
	isTaskLane              bool
	isTaskLaneCandidate     bool
	pendingTaskAnchorEffort string
	taskAnchorID            string
	taskAnchorEffort        string
	postCompleteDrain       time.Duration
	cloudHijackRetry        bool
	forceContextOffload     bool
	retries                 retryTracker
	attCache                *attachment.RequestCache
	uploadedMedia           map[int]attachment.AttachmentRef
	uploadedMediaThread     map[int]string
	markerMap               map[string]string
}

func (e *Executor) initTurnSession(ctx context.Context, req abi.ExecutorRequest) (*turnSession, error) {
	cfg := e.cfgStore.Get()
	if !cfg.Enabled {
		return nil, abi.NewError(abi.ErrorCodeNotImplemented, "cpa-awsquick plugin is disabled by configuration", http.StatusServiceUnavailable)
	}
	rawPayload := req.Payload
	if len(rawPayload) == 0 {
		rawPayload = req.OriginalRequest
	}
	parsed, err := ParseClaudeRequest(rawPayload)
	if err != nil {
		return nil, err
	}

	reqModel := strings.TrimSpace(req.Model)
	if reqModel == "" {
		reqModel = parsed.Raw.Model
	}
	resolvedModel := models.Resolve(reqModel, cfg)
	if resolvedModel.IsTaskLane() && !cfg.TaskLaneEnabled {
		return nil, abi.NewError(abi.ErrorCodeModelNotFound, "model quick-opus55 requires task_lane_enabled=true in cpa-awsquick config", http.StatusNotFound)
	}

	cred, ok, err := auth.ParseRawCredential(req.StorageJSON, req.AuthID, cfg)
	if err != nil || !ok {
		return nil, abi.NewError(abi.ErrorCodeUnauthorized, "invalid or missing awsquick credential", http.StatusUnauthorized)
	}
	var hostProxy string
	if e.authMgr != nil {
		hostProxy = e.authMgr.HostProxyURL()
	}
	acctProxyState := auth.ResolveAccountProxyState(req.AuthAttributes, req.AuthMetadata, nil, cred.ProxyURL)
	accountProxy := acctProxyState.StorageValue()
	_, proxyURL := auth.ResolveEffectiveProxy(req.AuthAttributes, req.AuthMetadata, req.Metadata, cred.ProxyURL, cfg.ProxyURL, hostProxy)
	cred.ProxyURL = accountProxy
	if e.authMgr != nil {
		now := time.Now().UTC()
		if newer, okNewer := e.authMgr.PreferNewerCached(req.AuthID, cred, now); okNewer {
			// Always reflect the latest account-scoped ProxyURL (disk or host Attributes/Metadata)
			// so global cfg.ProxyURL hot-reloads are never shadowed and RefreshCredential keeps it.
			newer.ProxyURL = accountProxy
			if cred.Email != "" && newer.Email == "" {
				newer.Email = cred.Email
			}
			if cred.ActorARN != "" && newer.ActorARN == "" {
				newer.ActorARN = cred.ActorARN
			}
			if cred.AWSAccountID != "" && newer.AWSAccountID == "" {
				newer.AWSAccountID = cred.AWSAccountID
			}
			cred = newer
		} else {
			if latest, has := e.authMgr.GetLatestCached(req.AuthID); has && auth.SameAccountLineage(latest, cred) {
				// Adopt cached auto-provisioned chat_agent when disk has none OR when chat_agent_name
				// was hot-changed and cache already holds the agent matching the active cfg.
				diskEffID, _, _ := cred.EffectiveChatAgentID(cfg)
				latestEffID, _, _ := latest.EffectiveChatAgentID(cfg)
				if diskEffID == "" && latestEffID != "" && latest.ChatAgentID != "" && strings.TrimSpace(latest.ChatAgentName) != "" && auth.ChatAgentMatchesAccount(latest.ChatAgentID, cred.EffectiveAWSAccountID()) {
					cred.ChatAgentID = latest.ChatAgentID
					cred.ChatAgentName = latest.ChatAgentName
				}
				if cred.Email == "" && latest.Email != "" {
					cred.Email = latest.Email
				}
				if cred.ActorARN == "" && latest.ActorARN != "" {
					cred.ActorARN = latest.ActorARN
				}
				if cred.AWSAccountID == "" && latest.AWSAccountID != "" {
					cred.AWSAccountID = latest.AWSAccountID
				}
			}
			e.authMgr.RememberCredential(req.AuthID, cred)
		}
		e.authMgr.SyncCachedProxyForCredential(req.AuthID, &cred, accountProxy)
	}
	if cred.NeedsRefresh(time.Now().UTC(), 90*time.Second) && cred.RefreshToken != "" && e.authMgr != nil {
		refreshed, rErr := e.authMgr.RefreshCredential(ctx, req.AuthID, cred, proxyURL, true)
		if rErr != nil {
			return nil, rErr
		}
		cred = refreshed
	}
	var (
		accountEpoch      uint64
		accountEpochValid bool
	)
	if e.authMgr != nil {
		accountEpoch, accountEpochValid = e.authMgr.EpochForCachedCredential(req.AuthID, cred)
	}

	effectiveAgentID, agentSource, globalMismatch := cred.EffectiveChatAgentID(cfg)
	if effectiveAgentID == "" && strings.TrimSpace(cfg.ChatAgentName) != "" && e.authMgr != nil {
		hasAuthID := strings.TrimSpace(req.AuthID) != ""
		if !hasAuthID || (accountEpochValid && accountEpoch > 0) {
			provRes := e.authMgr.EnsureChatAgentForEpoch(ctx, req.AuthID, accountEpoch, &cred, cfg, proxyURL)
			if provRes.HTTPStatus == http.StatusUnauthorized && cred.RefreshToken != "" {
				if refreshed, rErr := e.authMgr.RefreshCredentialAfter401(ctx, req.AuthID, cred, proxyURL); rErr == nil {
					cred = refreshed
					accountEpoch, accountEpochValid = e.authMgr.EpochForCachedCredential(req.AuthID, cred)
					if !hasAuthID || (accountEpochValid && accountEpoch > 0) {
						if idNow, _, _ := cred.EffectiveChatAgentID(cfg); idNow == "" {
							_ = e.authMgr.EnsureChatAgentForEpoch(ctx, req.AuthID, accountEpoch, &cred, cfg, proxyURL)
						}
					}
				}
			}
		}
		effectiveAgentID, agentSource, globalMismatch = cred.EffectiveChatAgentID(cfg)
	}
	if globalMismatch {
		e.logWarn("configured global chat_agent_id belongs to a different aws account; ignoring for this credential", map[string]any{
			"auth_id":      req.AuthID,
			"agent_source": agentSource,
		})
	}
	if effectiveAgentID != "" && agentSource == "credential" && e.authMgr != nil {
		e.authMgr.SyncAutoManagedAgentInstructionsAsync(req.AuthID, cred, cfg, proxyURL)
	}
	effectiveSysMode := cfg.EffectiveSystemPromptModeForAgent(effectiveAgentID)

	// Single-pass conversation key resolution from already-parsed request fields (zero extra JSON unmarshaling).
	convFields := parsed.ConversationFields()
	convKey := session.ResolveConversationKeyFromParsed(req.Headers, req.Metadata, convFields)

	toolsDisabled := parsed.Raw.ToolChoice != nil && strings.EqualFold(strings.TrimSpace(parsed.Raw.ToolChoice.Type), "none")
	hasActiveTools := len(parsed.Raw.Tools) > 0 && !toolsDisabled
	toolBucket := computeToolBucket(parsed.Raw.Tools, toolsDisabled)
	scopedSessConvKey := session.ScopeConversationKeyForThread(convKey, convFields.FirstUserRawJSON, convFields.FirstTurnCanonical, toolBucket)
	sessKey := session.SessionKey{
		AuthID:          req.AuthID,
		ConversationKey: scopedSessConvKey,
	}

	thinkingEffort := MapThinkingEffortWithHint(parsed.Raw.Thinking, parsed.Raw.OutputConfig, resolvedModel.AgentMode, resolvedModel.EffortHint, cfg)
	var pendingTaskAnchorEffort string
	var taskAnchorEffort string
	var isTaskLaneCandidate bool
	if resolvedModel.IsTaskLane() {
		taskAnchorEffort = tasklane.NormalizeThinkingEffort(thinkingEffort, isImplicitAdaptiveOmittedThinking(parsed))
		if cred.IsGateway() {
			e.logWarn("quick-opus55 task_lane is unsupported on Gateway transport; falling back to standard smart cloud lane", map[string]any{
				"auth_id": req.AuthID,
			})
		} else {
			// Defer anchor RPC provisioning until after acquiring the conversation turn lock.
			pendingTaskAnchorEffort = taskAnchorEffort
			isTaskLaneCandidate = true
		}
	}

	filteredTools := tools.FilterToolsForChoice(parsed.Raw.Tools, parsed.Raw.ToolChoice)
	// Tools colliding with Quick's own web_search are rendered upstream as client_<name>;
	// hashes and canonical history keep the original names so warm-session matching is stable.
	upstreamAliases := tools.UpstreamToolAliases(parsed.Raw.Tools)
	effectiveTools := tools.AliasDeclsForUpstream(filteredTools, upstreamAliases)
	upstreamChoice := tools.AliasToolChoiceForUpstream(parsed.Raw.ToolChoice, upstreamAliases)
	fullToolsXML := tools.BuildCallerToolInterface(effectiveTools, upstreamChoice)
	deltaToolsXML := tools.BuildDeltaToolReminder(effectiveTools, upstreamChoice)
	toolsHash := tools.ToolsSignatureHash(filteredTools)
	if parsed.Raw.ToolChoice != nil {
		toolsHash = session.ComputeTextHash(toolsHash + "|" + parsed.Raw.ToolChoice.Type + "|" + parsed.Raw.ToolChoice.Name)
	}
	systemHash := session.ComputeTextHash(effectiveSysMode + "\x00" + cfg.SystemPromptDiet + "\x00" + effectiveAgentID + "\x00" + parsed.SystemPrompt)

	return &turnSession{
		exec:                    e,
		cfg:                     cfg,
		reqModel:                reqModel,
		parsed:                  parsed,
		cred:                    cred,
		authID:                  req.AuthID,
		accountEpoch:            accountEpoch,
		accountEpochValid:       accountEpochValid,
		proxyURL:                proxyURL,
		convKey:                 convKey,
		scopedSessConvKey:       scopedSessConvKey,
		toolBucket:              toolBucket,
		sessKey:                 sessKey,
		resolvedModel:           resolvedModel,
		thinkingEffort:          thinkingEffort,
		effectiveTools:          effectiveTools,
		upstreamChoice:          upstreamChoice,
		upstreamAliases:         upstreamAliases,
		hasActiveTools:          hasActiveTools,
		fullToolsXML:            fullToolsXML,
		deltaToolsXML:           deltaToolsXML,
		toolsHash:               toolsHash,
		systemHash:              systemHash,
		effectiveChatAgentID:    effectiveAgentID,
		effectiveSysMode:        effectiveSysMode,
		chatAgentSource:         agentSource,
		isTaskLaneCandidate:     isTaskLaneCandidate,
		pendingTaskAnchorEffort: pendingTaskAnchorEffort,
		taskAnchorEffort:        taskAnchorEffort,
		postCompleteDrain:       e.postCompleteDrainTime,
		attCache:                attachment.NewRequestCache(),
		uploadedMedia:           make(map[int]attachment.AttachmentRef, len(parsed.Media)),
		uploadedMediaThread:     make(map[int]string, len(parsed.Media)),
		markerMap:               make(map[string]string, len(parsed.Media)),
	}, nil
}

func (ts *turnSession) boundAccountEpoch() uint64 {
	if ts == nil || !ts.accountEpochValid {
		return 0
	}
	return ts.accountEpoch
}

func (ts *turnSession) shouldRetireParkedNativeOnXMLSwitch() bool {
	if ts == nil {
		return false
	}
	if ts.toolBucket == "tools" {
		return true
	}
	// Explicit single-thread header (e.g. X-Conversation-Id / thread_id, NOT cc_sess:) continuing
	// a multi-turn conversation after ending its tool phase: retire parked WS to free 2-run slot.
	ck := strings.TrimSpace(ts.convKey)
	if session.IsExplicitConversationKey(ck) && !strings.HasPrefix(ck, "cc_sess:") && len(ts.parsed.Turns) > 1 {
		return true
	}
	return false
}

func (ts *turnSession) conversationLockKey() session.SessionKey {
	if ts == nil {
		return session.SessionKey{}
	}
	if (ts.isTaskLane || ts.isTaskLaneCandidate) && strings.TrimSpace(ts.scopedSessConvKey) != "" {
		return session.SessionKey{
			AuthID:          ts.authID,
			ConversationKey: "task:" + ts.taskAnchorEffort + ":" + ts.scopedSessConvKey,
		}
	}
	lockKey := ts.sessKey
	// Only unify lock key onto nativeBaseConvKey for tool-bearing non-explicit turns so
	// `tools: []` background title/summary side-requests never head-of-line block behind a 600s
	// streaming tool turn, and preserve per-user prefix inside nativeBaseConvKey.
	if ts.toolBucket == "tools" && !session.IsExplicitConversationKey(ts.convKey) && !ts.isTaskLane {
		if base := ts.nativeBaseConvKey(); base != "" {
			lockKey = session.SessionKey{
				AuthID:          ts.authID,
				ConversationKey: base,
			}
		}
	}
	return lockKey
}

func (ts *turnSession) resolveTaskLaneAnchor(ctx context.Context) error {
	if ts == nil || ts.pendingTaskAnchorEffort == "" {
		return nil
	}
	effort := ts.pendingTaskAnchorEffort
	ts.pendingTaskAnchorEffort = ""
	outpostID := strings.TrimSpace(ts.cfg.OutpostIDOverride)
	if outpostID == "" && (ts.cfg.UseStoredOutpostID || strings.TrimSpace(ts.cfg.OutpostRegistrationURL) != "") {
		outpostID = strings.TrimSpace(ts.cred.OutpostID)
	}
	ensured, aErr := ts.exec.ensureTaskLaneAnchor(ctx, ts.cfg, ts.authID, &ts.cred, ts.proxyURL, outpostID, effort)
	if aErr != nil {
		if ctx.Err() != nil {
			return classifyTransportErr(ctx.Err(), false)
		}
		if abiErr := AsABIOrNil(aErr); abiErr != nil {
			switch abiErr.Code {
			case abi.ErrorCodeUnauthorized, abi.ErrorCodeCredentialQuota, abi.ErrorCodeTransientRateLimit:
				return abiErr
			}
		}
		ts.exec.logWarn("quick-opus55 task_lane anchor provisioning failed; falling back to standard smart cloud lane err="+abi.RedactText(aErr.Error()), map[string]any{
			"auth_id": ts.authID,
			"effort":  effort,
		})
		if strings.TrimSpace(ts.scopedSessConvKey) != "" {
			ts.sessKey = session.SessionKey{
				AuthID:          ts.authID,
				ConversationKey: "task-fallback:" + effort + ":" + ts.scopedSessConvKey,
			}
		}
		return nil
	}
	if strings.TrimSpace(ensured.AgentID) != "" {
		ts.isTaskLane = true
		ts.taskAnchorID = ensured.AgentID
		ts.effectiveChatAgentID = ""
		ts.chatAgentSource = "task_lane"
		ts.effectiveSysMode = "inline"
		ts.thinkingEffort = effort
		if strings.TrimSpace(ts.scopedSessConvKey) != "" {
			ts.sessKey = session.SessionKey{
				AuthID:          ts.authID,
				ConversationKey: "task:" + effort + ":" + ts.scopedSessConvKey,
			}
		}
		ts.systemHash = session.ComputeTextHash(ts.effectiveSysMode + "\x00" + ts.cfg.SystemPromptDiet + "\x00" + ts.effectiveChatAgentID + "\x00" + ts.parsed.SystemPrompt)
		ts.exec.logInfo(fmt.Sprintf("task_lane active anchor=%s name=%s effort=%s created=%t repaired=%t", ensured.AgentID, ensured.Name, effort, ensured.Created, ensured.Repaired), map[string]any{
			"auth_id":   ts.authID,
			"anchor_id": ensured.AgentID,
			"effort":    effort,
		})
	}
	return nil
}

func (ts *turnSession) acquireConversationLock(ctx context.Context) (func(), error) {
	if !ts.sessionReuseEnabled() || strings.TrimSpace(ts.convKey) == "" {
		return nil, nil
	}
	release, err := ts.exec.sessionMgr.AcquireTurnLock(ctx, ts.conversationLockKey())
	if err != nil {
		if errors.Is(err, context.Canceled) && abi.HostDisconnected(ctx) {
			return nil, abi.NewError(abi.ErrorCodeConnectionLifecycle, "request canceled while waiting for conversation turn lock", 499)
		}
		return nil, classifyTransportErrWithContext(ctx, err, false)
	}
	return release, nil
}

// cloudHijackRefreshWindow refreshes credentials ahead of a cloud-hijack cold retry when they
// expire within this window, so the retried attempt can still self-heal a 401.
const cloudHijackRefreshWindow = 90 * time.Second

// prepareCloudHijackRetry arms the 1-shot cold retry after a cloud-tool hijack or soft refusal
// for BOTH streaming and non-streaming turns: it re-enables one auth/transient retry for the
// fresh attempt, downgrades thinking to low so the retry favors a direct client tool call
// over cloud-sandbox deliberation, proactively refreshes near-expiry credentials and rotates
// the thread.
func (ts *turnSession) prepareCloudHijackRetry(ctx context.Context) {
	ts.cloudHijackRetry = true
	ts.retries.cloudHijack = true
	ts.retries.transient = false
	ts.retries.auth = false
	ts.downgradeThinkingForHijackRetry()
	if ts.cred.NeedsRefresh(time.Now().UTC(), cloudHijackRefreshWindow) && ts.cred.RefreshToken != "" && ts.exec.authMgr != nil {
		refreshed, rErr := ts.exec.authMgr.RefreshCredential(ctx, ts.authID, ts.cred, ts.proxyURL, true)
		if rErr != nil {
			ts.exec.logWarn("proactive credential refresh before cloud-hijack retry failed err="+abi.RedactText(rErr.Error()), map[string]any{"auth_id": ts.authID})
		} else {
			ts.cred = refreshed
			ts.syncEffectiveAgentFromCred()
		}
	}
	ts.resetSessionPlan()
}

// downgradeThinkingForHijackRetry lowers thinking to low on the hijack/soft-refusal cold retry
// so the fresh attempt favors a direct client tool call over cloud-sandbox deliberation.
// fast mode is pinned to off and never touched.
func (ts *turnSession) downgradeThinkingForHijackRetry() {
	if ts.hasActiveTools && !strings.EqualFold(strings.TrimSpace(ts.resolvedModel.AgentMode), "fast") {
		ts.thinkingEffort = "low"
	}
}

func (ts *turnSession) preparePostCommitRetry(drainErr error, att *turnAttempt) bool {
	if errors.Is(drainErr, errCloudToolHijack) && !att.retriedCloudHijack {
		ts.exec.logWarn(fmt.Sprintf("retrying non-stream turn after cloud tool hijack old_thread=%s", att.plan.ThreadID), map[string]any{"thread_id": att.plan.ThreadID})
		ts.prepareCloudHijackRetry(ts.exec.lifeContext())
		return true
	}
	if errors.Is(drainErr, errEmptyUpstreamResponse) && !ts.retries.empty {
		ts.exec.logWarn(fmt.Sprintf("retrying empty non-stream turn thread=%s", att.plan.ThreadID), map[string]any{"thread_id": att.plan.ThreadID})
		ts.retries.empty = true
		ts.retries.transient = false
		ts.resetSessionPlan()
		return true
	}
	return false
}

func (ts *turnSession) startAttempt(
	ctx context.Context,
	streamID string,
	bridge abi.HostBridge,
	emitLive bool,
	reuseSSE *SSEWriter,
) (retAtt *turnAttempt, retFirst *transport.InboundEvent, retErr error) {
	// A panic while preparing an attempt (prompt compile, frame handling while awaiting the first
	// business event) must neither crash the host nor leak the checked-out pooled socket: drop
	// it, roll back the uncommitted session state and fail this attempt with a plugin error.
	var inFlight *turnAttempt
	defer safego.Recover("claude.startAttempt", func(err error) {
		if inFlight != nil {
			inFlight.dropFailedConn()
			inFlight.handleTurnFailure()
		}
		retAtt, retFirst = nil, nil
		retErr = abi.NewError(abi.ErrorCodePluginError, err.Error(), http.StatusInternalServerError)
	})
	plan := ts.prepareSessionPlan()
	turnStart := time.Now()

	for prepareAttempt := 0; prepareAttempt < maxPrepareAttempts; prepareAttempt++ {
		minMediaIdx := 0
		if plan.IsDelta {
			minMediaIdx = plan.StartIndex
		}
		// If a pre-commit retry rotated to a new ThreadID after attachments were already bound
		// to an earlier ThreadID, invalidate those stale cached refs so fresh AttachmentIDs upload
		// and deliver cleanly to the new thread.
		for idx, boundTID := range ts.uploadedMediaThread {
			if boundTID != "" && boundTID != plan.ThreadID {
				delete(ts.uploadedMedia, idx)
				delete(ts.uploadedMediaThread, idx)
				if idx >= 0 && idx < len(ts.parsed.Media) {
					delete(ts.markerMap, ts.parsed.Media[idx].Placeholder)
				}
			}
		}
		prevAuthRetried := ts.retries.auth
		if err := ts.exec.ensureMediaUploadedWithCache(ctx, ts.cfg, &ts.cred, ts.authID, ts.proxyURL, ts.parsed.Media, minMediaIdx, ts.uploadedMedia, ts.markerMap, &ts.retries.auth, ts.attCache); err != nil {
			return nil, nil, err
		}
		if !prevAuthRetried && ts.retries.auth {
			ts.syncEffectiveAgentFromCred()
		}

		compiled, err := ts.compileTurnPrompt(ctx, plan)
		if err != nil {
			if isRetryableAuthCode(AsABIOrNil(err)) && !ts.retries.auth && ts.cred.RefreshToken != "" && ts.exec.authMgr != nil {
				ts.retries.auth = true
				refreshed, rErr := ts.exec.authMgr.RefreshCredentialAfter401(ctx, ts.authID, ts.cred, ts.proxyURL)
				if rErr != nil {
					return nil, nil, rErr
				}
				ts.cred = refreshed
				ts.syncEffectiveAgentFromCred()
				continue
			}
			return nil, nil, err
		}
		if plan.AlreadyCreated && len(compiled.Attachments) > 0 {
			for idx := range ts.uploadedMedia {
				ts.uploadedMediaThread[idx] = plan.ThreadID
			}
		}

		att := newTurnAttempt(ts, plan, compiled, turnStart, streamID, bridge, emitLive, reuseSSE)
		att.reqCtx = ctx
		att.turnLifeCtx = ts.exec.lifeContext()
		inFlight = att
		if plan.IsEditBranch && !canSendEditMessage(plan, att.pendingParts, ts.cred.IsGateway()) {
			// edit_message replaces exactly one upstream message. When the rewritten turn must be
			// split into several frames (or the account is Gateway CBOR), falling through to a plain
			// user_message would APPEND to the old thread and leave the abandoned turn in upstream
			// context. Rotate to a fresh thread and replay the full history instead.
			ts.exec.logInfo(fmt.Sprintf("edit branch not sendable as single edit_message; resetting to fresh thread old_thread=%s parts=%d gateway=%t", plan.ThreadID, len(att.pendingParts), ts.cred.IsGateway()), map[string]any{
				"auth_id":   ts.authID,
				"thread_id": plan.ThreadID,
			})
			plan = ts.resetSessionPlan()
			plan.DeltaMissReason = "edit_unsendable"
			continue
		}
		textBytes := 0
		if len(compiled.Parts) > 0 {
			textBytes = len(compiled.Parts[len(compiled.Parts)-1])
		}
		dietLog := ts.cfg.SystemPromptDiet
		if compiled.SystemDietApplied {
			dietLog = fmt.Sprintf("%s(%d->%d)", strings.ToLower(strings.TrimSpace(ts.cfg.SystemPromptDiet)), compiled.SystemDietBeforeBytes, compiled.SystemDietAfterBytes)
		}
		ts.exec.logInfo(fmt.Sprintf("turn prepared thread=%s parts=%d atts=%d text_bytes=%d custom_bytes=%d delta=%t delta_miss=%s sys_mode=%s sys_diet=%s direct_chat=%t tools_tier=%s sys_trimmed=%t custom_agent=%t agent_source=%s", plan.ThreadID, len(compiled.Parts), len(compiled.Attachments), textBytes, len(compiled.CustomPrompt), plan.IsDelta, att.metrics.DeltaMissReason, ts.effectiveSysMode, dietLog, att.metrics.DirectChat, att.metrics.ToolsTier, att.metrics.SystemTrimmed, strings.TrimSpace(ts.effectiveChatAgentID) != "", ts.chatAgentSource), map[string]any{
			"thread_id":    plan.ThreadID,
			"delta_miss":   att.metrics.DeltaMissReason,
			"sys_mode":     ts.effectiveSysMode,
			"sys_diet":     dietLog,
			"direct_chat":  att.metrics.DirectChat,
			"tools_tier":   att.metrics.ToolsTier,
			"sys_trimmed":  att.metrics.SystemTrimmed,
			"custom_agent": strings.TrimSpace(ts.effectiveChatAgentID) != "",
			"agent_source": ts.chatAgentSource,
		})

		if ts.exec.authMgr == nil || (ts.accountEpochValid && ts.accountEpoch > 0) {
			ts.exec.cloudCleaner.RememberCredentialWithEpoch(ts.authID, ts.accountEpoch, ts.cred, ts.cred.ProxyURL, ts.effectiveOutpostID())
		}
		acctEpoch := ts.boundAccountEpoch()
		snap := transport.AuthSnapshot{
			AuthID:           ts.authID,
			AccountEpoch:     acctEpoch,
			Provider:         ts.cred.NormalizedProvider(),
			Stage:            ts.cred.NormalizedStage(),
			IDToken:          firstNonEmptyStr(ts.cred.PreferredAIDPToken(), ts.cred.AccessToken),
			ActorARN:         ts.cred.ActorARN,
			WSHost:           ts.cred.EffectiveWSHost(ts.cfg),
			WSPath:           ts.cred.EffectiveWSPath(ts.cfg),
			OutpostID:        ts.effectiveOutpostID(),
			ClientInstanceID: ts.cred.ClientInstanceID,
			ProxyURL:         ts.proxyURL,
		}
		var (
			conn   *transport.Conn
			reused bool
			dErr   error
		)
		dialStart := time.Now()
		poolKey := ts.poolConvKey()
		if ts.sessionReuseEnabled() && poolKey != "" && !plan.Incognito && !ts.retries.transient && !ts.retries.auth && !ts.retries.guardrail && !ts.retries.cloudHijack && !ts.retries.anchorMissing {
			conn, reused, dErr = ts.exec.pool.CheckoutConversation(ctx, poolKey, snap, ts.cfg)
		} else {
			conn, dErr = ts.exec.pool.DialEphemeral(ctx, snap, ts.cfg)
		}
		if dErr != nil {
			ts.exec.logWarn(fmt.Sprintf("ws dial failed thread=%s elapsed_ms=%d err=%s", plan.ThreadID, time.Since(dialStart).Milliseconds(), abi.RedactText(dErr.Error())), map[string]any{"error": dErr.Error()})
			abiErr := classifyTransportErr(dErr, false)
			if isRetryableAuthCode(abiErr) && !ts.retries.auth && ts.cred.RefreshToken != "" && ts.exec.authMgr != nil {
				ts.retries.auth = true
				ts.exec.pool.DropAccount(ts.authID)
				refreshed, rErr := ts.exec.authMgr.RefreshCredentialAfter401(ctx, ts.authID, ts.cred, ts.proxyURL)
				if rErr != nil {
					return nil, nil, rErr
				}
				ts.cred = refreshed
				ts.syncEffectiveAgentFromCred()
				continue
			}
			if isTransientTransportCode(abiErr) && !ts.retries.transient {
				ts.retries.transient = true
				if !ts.waitTransientRetryJitter(ctx) {
					return nil, nil, classifyTransportErr(ctx.Err(), false)
				}
				continue
			}
			return nil, nil, abiErr
		}

		att.conn = conn
		att.reusedConn = reused
		att.metrics.ReusedConn = reused
		boundEpoch := conn.Snapshot().AccountEpoch
		boundCred := ts.cred
		conn.SetIdentityCallback(func(ci transport.ConnectedIdentity) {
			if att.piiRedactor != nil {
				att.piiRedactor.UpdateIdentity(quickclean.AccountIdentity{
					Email:        ci.Email,
					AWSAccountID: ci.AWSAccountID,
					ActorARN:     ci.ActorARN,
				})
			}
			if ts.exec.authMgr != nil && boundEpoch > 0 {
				ts.exec.authMgr.UpdateCachedIdentityForSession(ts.authID, boundEpoch, &boundCred, ci.Email, ci.ActorARN, ci.AWSAccountID)
			}
		})
		if reused {
			drained, alive := conn.DrainStaleFrames()
			if !alive {
				att.dropFailedConn()
				if !ts.retries.transient {
					ts.retries.transient = true
					continue
				}
				return nil, nil, abi.NewError(abi.ErrorCodeTransientTransport, "reused quick websocket closed while idle", http.StatusBadGateway)
			}
			if drained > 0 {
				ts.exec.logInfo(fmt.Sprintf("ws drained stale idle frames thread=%s count=%d", plan.ThreadID, drained), nil)
			}
		}
		ts.exec.logInfo(fmt.Sprintf("ws connected thread=%s reused=%t dial_ms=%d outpost_empty=%t", plan.ThreadID, reused, time.Since(dialStart).Milliseconds(), snap.OutpostID == ""), nil)

		wasAlreadyCreated := plan.AlreadyCreated
		if !ts.isTaskLane && !plan.AlreadyCreated && !plan.Incognito {
			if err := conn.Send(transport.BuildSessionCreateFrame(plan.ThreadID, deriveThreadTitle(ts.parsed))); err != nil {
				att.dropFailedConn()
				if !ts.retries.transient {
					ts.retries.transient = true
					continue
				}
				return nil, nil, classifyTransportErr(err, false)
			}
			if ts.sessionReuseEnabled() && strings.TrimSpace(ts.convKey) != "" {
				ts.exec.sessionMgr.MarkThreadCreated(ts.sessKey, plan.ThreadID)
			}
		}

		if !ts.cred.IsGateway() && (!reused || !wasAlreadyCreated || conn.LastThreadID() != plan.ThreadID) {
			if err := conn.Send(transport.BuildThreadSessionConnectFrame(snap, ts.cfg, plan.ThreadID, plan.Incognito, ts.planIncognitoIncluded(plan))); err != nil {
				att.dropFailedConn()
				if !ts.retries.transient {
					ts.retries.transient = true
					continue
				}
				att.handleTurnFailure()
				return nil, nil, classifyTransportErr(err, false)
			}
			conn.SetLastThreadID(plan.ThreadID)
		} else if ts.cred.IsGateway() {
			// Gateway sockets skip session_connect but still track the active thread so late
			// frames from a previous borrower can be recognised as stale.
			conn.SetLastThreadID(plan.ThreadID)
		}

		if !ts.cred.IsGateway() && len(att.attachments) > 0 && hasUnboundAttachmentPath(att.attachments) {
			if !ts.isTaskLane && !wasAlreadyCreated && !plan.Incognito {
				if scErr := att.awaitSessionCreated(ctx, defaultSessionCreatedWait); scErr != nil {
					att.dropFailedConn()
					if !ts.retries.transient {
						ts.retries.transient = true
						plan = ts.resetAfterUncommittedError(plan, false)
						continue
					}
					att.handleTurnFailure()
					return nil, nil, classifyTransportErr(scErr, false)
				}
			}
			bearer := firstNonEmptyStr(ts.cred.PreferredAIDPToken(), ts.cred.AccessToken)
			bound, bErr := ts.deliverAttachmentsToThread(ctx, bearer, plan.ThreadID, att.attachments)
			if bErr != nil {
				att.dropFailedConn()
				if isRetryableAuthCode(AsABIOrNil(bErr)) && !ts.retries.auth && ts.cred.RefreshToken != "" && ts.exec.authMgr != nil {
					ts.retries.auth = true
					refreshed, rErr := ts.exec.authMgr.RefreshCredentialAfter401(ctx, ts.authID, ts.cred, ts.proxyURL)
					if rErr != nil {
						att.handleTurnFailure()
						return nil, nil, rErr
					}
					ts.cred = refreshed
					ts.syncEffectiveAgentFromCred()
					// Mark previously uploaded media as tainted for old threadID and rotate
					// to a fresh thread so we never re-send session_create on the same ThreadID
					// or re-use an attachment already bound to the aborted thread.
					for idx := range ts.uploadedMedia {
						ts.uploadedMediaThread[idx] = plan.ThreadID
					}
					plan = ts.resetAfterUncommittedError(plan, false)
					continue
				}
				att.handleTurnFailure()
				return nil, nil, bErr
			}
			att.attachments = bound
			for idx := range ts.uploadedMedia {
				ts.uploadedMediaThread[idx] = plan.ThreadID
			}
		}

		var chunkRetry retryKind
		var chunkErr error
		for i := 0; i < len(att.pendingParts)-1; i++ {
			chunkRetry, chunkErr = att.runIntermediateChunk(ctx, att.pendingParts[i])
			if chunkErr != nil {
				break
			}
		}
		if chunkErr != nil {
			if handled, nextPlan := ts.handlePreCommitRetry(ctx, att, chunkRetry, chunkErr); handled {
				plan = nextPlan
				continue
			}
			att.handleTurnFailure()
			att.dropFailedConn()
			return nil, nil, chunkErr
		}

		var (
			finalEnvelope map[string]any
			sentMsgID     string
			frameTypeLog  = "user_message"
		)
		if plan.IsEditBranch && canSendEditMessage(plan, att.pendingParts, ts.cred.IsGateway()) {
			finalEnvelope, sentMsgID = ts.buildEditMessageEnvelope(
				plan,
				att.pendingParts[0],
				att.attachments,
				att.customPromptForTurn,
			)
			frameTypeLog = "edit_message"
		} else {
			finalEnvelope, sentMsgID = ts.buildUserMessageEnvelopeWithID(
				plan,
				att.pendingParts[len(att.pendingParts)-1],
				att.attachments,
				att.customPromptForTurn,
			)
		}
		if err := conn.Send(finalEnvelope); err != nil {
			att.dropFailedConn()
			if !ts.retries.transient {
				ts.retries.transient = true
				plan = ts.resetAfterUncommittedError(plan, att.sentIntermediateChunk)
				continue
			}
			att.handleTurnFailure()
			return nil, nil, classifyTransportErr(err, false)
		}
		att.userMessageSent = true
		// Only a turn delivered as ONE frame on a non-Gateway account can later be replaced by a
		// native edit_message; otherwise earlier chunks would survive the edit upstream.
		if editAnchorEligibleForTurn(att.pendingParts, ts.cred.IsGateway(), len(ts.parsed.Turns)-plan.StartIndex) {
			att.lastUserMessageID = sentMsgID
		} else {
			att.lastUserMessageID = ""
		}
		ts.exec.logInfo(fmt.Sprintf("%s sent thread=%s text_bytes=%d atts=%d edit_branch=%t", frameTypeLog, plan.ThreadID, len(att.pendingParts[len(att.pendingParts)-1]), len(att.attachments), plan.IsEditBranch), nil)

		outcome := att.awaitFirstBusinessEvent(ctx)
		if outcome.err != nil {
			if handled, nextPlan := ts.handlePreCommitRetry(ctx, att, outcome.retry, outcome.err); handled {
				plan = nextPlan
				continue
			}
			att.handleTurnFailure()
			att.dropFailedConn()
			return nil, nil, outcome.err
		}

		return att, outcome.first, nil
	}
	return nil, nil, abi.NewError(abi.ErrorCodeTransientTransport, "exceeded maximum prepare retry attempts", http.StatusBadGateway)
}

func (ts *turnSession) handlePreCommitRetry(ctx context.Context, att *turnAttempt, kind retryKind, cause error) (bool, session.AcquirePlan) {
	switch kind {
	case retryAuthRefresh:
		if ts.retries.auth || ts.cred.RefreshToken == "" || ts.exec.authMgr == nil {
			return false, att.plan
		}
		ts.retries.auth = true
		att.dropFailedConn()
		ts.exec.pool.DropAccount(ts.authID)
		refreshed, rErr := ts.exec.authMgr.RefreshCredentialAfter401(ctx, ts.authID, ts.cred, ts.proxyURL)
		if rErr != nil {
			return false, att.plan
		}
		ts.cred = refreshed
		ts.syncEffectiveAgentFromCred()
		return true, ts.resetAfterUncommittedError(att.plan, att.userMessageSent || att.sentIntermediateChunk)

	case retryIncognitoDowngrade:
		if ts.retries.incognito {
			return false, att.plan
		}
		ts.retries.incognito = true
		att.dropFailedConn()
		next := ts.exec.sessionMgr.DowngradeIncognito(ts.sessKey)
		if !ts.sessionReuseEnabled() {
			next.ShouldDeleteAfterTurn = true
		}
		return true, next

	case retryNewSession:
		if ts.retries.newSession {
			return false, att.plan
		}
		ts.retries.newSession = true
		ts.exec.logWarn(fmt.Sprintf("reused upstream session expired/missing; resetting to fresh thread old_thread=%s err=%s", att.plan.ThreadID, abi.RedactText(cause.Error())), map[string]any{
			"auth_id":   ts.authID,
			"thread_id": att.plan.ThreadID,
			"error":     cause.Error(),
		})
		att.dropFailedConn()
		return true, ts.resetSessionPlan()

	case retryTaskAnchorMissing:
		if ts.retries.anchorMissing || !ts.isTaskLane {
			return false, att.plan
		}
		ts.retries.anchorMissing = true
		ts.exec.logWarn(fmt.Sprintf("task_lane anchor missing/deleted upstream; re-provisioning anchor old_thread=%s err=%s", att.plan.ThreadID, abi.RedactText(cause.Error())), map[string]any{
			"auth_id":   ts.authID,
			"thread_id": att.plan.ThreadID,
			"error":     cause.Error(),
		})
		att.dropFailedConn()
		return true, ts.recoverMissingTaskAnchor(ctx)

	case retryEmptyResponse:
		if ts.retries.empty {
			return false, att.plan
		}
		ts.retries.empty = true
		ts.exec.logWarn(fmt.Sprintf("upstream completed turn with empty output before commit; retrying fresh thread old_thread=%s", att.plan.ThreadID), map[string]any{
			"auth_id":   ts.authID,
			"thread_id": att.plan.ThreadID,
		})
		att.dropFailedConn()
		return true, ts.resetSessionPlan()

	case retryGuardrailTransient:
		if ts.retries.guardrail {
			return false, att.plan
		}
		ts.retries.guardrail = true
		ts.forceContextOffload = true
		ts.exec.logWarn(fmt.Sprintf("transient upstream automated-check guardrail hit before commit; backing off and retrying fresh thread with context attachment isolation old_thread=%s", att.plan.ThreadID), map[string]any{
			"auth_id":   ts.authID,
			"thread_id": att.plan.ThreadID,
		})
		att.dropFailedConn()
		backoff := 1500 * time.Millisecond
		if ts.postCompleteDrain > 0 && ts.postCompleteDrain < 100*time.Millisecond {
			backoff = 20 * time.Millisecond
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return false, att.plan
		case <-timer.C:
		}
		return true, ts.resetSessionPlan()

	case retryCloudToolHijack:
		if ts.retries.cloudHijack {
			return false, att.plan
		}
		ts.retries.cloudHijack = true
		ts.cloudHijackRetry = true
		ts.downgradeThinkingForHijackRetry()
		ts.exec.logWarn(fmt.Sprintf("retrying fresh thread with local-tool reminder after cloud tool hijack old_thread=%s", att.plan.ThreadID), map[string]any{
			"auth_id":   ts.authID,
			"thread_id": att.plan.ThreadID,
		})
		att.dropFailedConn()
		return true, ts.resetSessionPlan()

	case retryTransientConn:
		if ts.retries.transient {
			return false, att.plan
		}
		ts.retries.transient = true
		ts.exec.logWarn(fmt.Sprintf("retrying transient quick transport failure before output thread=%s delta=%t err=%s", att.plan.ThreadID, att.plan.IsDelta, cause.Error()), map[string]any{
			"auth_id":   ts.authID,
			"thread_id": att.plan.ThreadID,
			"is_delta":  att.plan.IsDelta,
			"error":     cause.Error(),
		})
		att.dropFailedConn()
		if !ts.waitTransientRetryJitter(ctx) {
			return false, att.plan
		}
		return true, ts.resetAfterUncommittedError(att.plan, att.userMessageSent || att.sentIntermediateChunk)
	}
	return false, att.plan
}

// Same-account transient retries wait a short jittered delay (aws-quick2api c0721a6) so a
// briefly overloaded upstream is not hit again immediately and parallel retries de-synchronise.
const (
	transientRetryJitterBase   = 400 * time.Millisecond
	transientRetryJitterSpread = 250 * time.Millisecond
)

// waitTransientRetryJitter sleeps the jittered delay; it returns false if ctx ended first.
func (ts *turnSession) waitTransientRetryJitter(ctx context.Context) bool {
	delay := transientRetryJitterBase + time.Duration(rand.Int64N(int64(transientRetryJitterSpread)))
	if ts.postCompleteDrain > 0 && ts.postCompleteDrain < 100*time.Millisecond {
		delay = 5 * time.Millisecond // accelerated test harness
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// renderToolChoice returns the tool_choice used when rendering tools upstream (alias-aware).
func (ts *turnSession) renderToolChoice() *tools.ToolChoiceSpec {
	if ts.upstreamChoice != nil {
		return ts.upstreamChoice
	}
	return ts.parsed.Raw.ToolChoice
}

func (ts *turnSession) syncEffectiveAgentFromCred() {
	if ts == nil {
		return
	}
	if ts.isTaskLane {
		ts.effectiveChatAgentID = ""
		ts.chatAgentSource = "task_lane"
		ts.effectiveSysMode = "inline"
		ts.systemHash = session.ComputeTextHash(ts.effectiveSysMode + "\x00" + ts.cfg.SystemPromptDiet + "\x00" + ts.effectiveChatAgentID + "\x00" + ts.parsed.SystemPrompt)
		return
	}
	ts.effectiveChatAgentID, ts.chatAgentSource, _ = ts.cred.EffectiveChatAgentID(ts.cfg)
	ts.effectiveSysMode = ts.cfg.EffectiveSystemPromptModeForAgent(ts.effectiveChatAgentID)
	ts.systemHash = session.ComputeTextHash(ts.effectiveSysMode + "\x00" + ts.cfg.SystemPromptDiet + "\x00" + ts.effectiveChatAgentID + "\x00" + ts.parsed.SystemPrompt)
}

func (ts *turnSession) resetAfterUncommittedError(plan session.AcquirePlan, sentIntermediateChunk bool) session.AcquirePlan {
	if sentIntermediateChunk {
		return ts.resetSessionPlan()
	}
	if plan.IsDelta || plan.StartIndex != 0 {
		return plan
	}
	if ts.sessionReuseEnabled() && strings.TrimSpace(ts.convKey) != "" {
		return ts.exec.sessionMgr.ResetUncommittedThread(ts.sessKey)
	}
	if gen := ts.threadIDGen(); gen != nil {
		plan.ThreadID = gen()
	} else {
		plan.ThreadID = uuid.NewString()
	}
	plan.AlreadyCreated = false
	plan.ShouldDeleteAfterTurn = !ts.sessionReuseEnabled()
	return plan
}

func AsABIOrNil(err error) *abi.Error {
	if err == nil {
		return nil
	}
	return abi.AsError(err)
}

func hasUnboundAttachmentPath(refs []attachment.AttachmentRef) bool {
	for _, r := range refs {
		if strings.TrimSpace(r.AttachmentID) != "" && (!r.BoundOutOfBand || strings.TrimSpace(r.Path) == "") {
			return true
		}
	}
	return false
}

func (ts *turnSession) poolConvKey() string {
	if ts == nil {
		return ""
	}
	if k := strings.TrimSpace(ts.sessKey.ConversationKey); k != "" {
		return k
	}
	return strings.TrimSpace(ts.convKey)
}

// computeToolBucket uses coarse presence bucketing ("tools" vs "notools") so background
// side-requests (`tools: []` title/topic/classifier calls) are isolated from tool-bearing turns
// without breaking warm session continuity when Claude Code dynamically loads/unloads MCP tools
// (`ToolSearch`, Plan Mode) or toggles `tool_choice: {"type":"none"}` on a single turn.
func computeToolBucket(decls []tools.ToolDecl, _ bool) string {
	for _, d := range decls {
		if strings.TrimSpace(d.Name) != "" {
			return "tools"
		}
	}
	return "notools"
}

func hasContinuationExpected(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return false
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return false
	}
	for _, k := range []string{"continuation_expected", "continuationExpected"} {
		if b, ok := m[k].(bool); ok && b {
			return true
		}
	}
	if p, ok := m["payload"].(map[string]any); ok {
		for _, k := range []string{"continuation_expected", "continuationExpected"} {
			if b, ok := p[k].(bool); ok && b {
				return true
			}
		}
	}
	return false
}
