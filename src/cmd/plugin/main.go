package main

/*
#include <stdint.h>
#include <stdlib.h>

typedef struct {
	void* ptr;
	size_t len;
} cliproxy_buffer;

typedef int (*cliproxy_host_call_fn)(void*, const char*, const uint8_t*, size_t, cliproxy_buffer*);
typedef void (*cliproxy_host_free_fn)(void*, size_t);

typedef struct {
	uint32_t abi_version;
	void* host_ctx;
	cliproxy_host_call_fn call;
	cliproxy_host_free_fn free_buffer;
} cliproxy_host_api;

typedef int (*cliproxy_plugin_call_fn)(char*, uint8_t*, size_t, cliproxy_buffer*);
typedef void (*cliproxy_plugin_free_fn)(void*, size_t);
typedef void (*cliproxy_plugin_shutdown_fn)(void);

typedef struct {
	uint32_t abi_version;
	cliproxy_plugin_call_fn call;
	cliproxy_plugin_free_fn free_buffer;
	cliproxy_plugin_shutdown_fn shutdown;
} cliproxy_plugin_api;

extern int cliproxyPluginCall(char*, uint8_t*, size_t, cliproxy_buffer*);
extern void cliproxyPluginFree(void*, size_t);
extern void cliproxyPluginShutdown(void);

static const cliproxy_host_api* stored_host;

static void store_host_api(const cliproxy_host_api* host) {
	stored_host = host;
}

static int has_host_api(void) {
	return stored_host != NULL && stored_host->call != NULL;
}

static int call_host_api(const char* method, const uint8_t* request, size_t request_len, cliproxy_buffer* response) {
	if (stored_host == NULL || stored_host->call == NULL) {
		return 1;
	}
	return stored_host->call(stored_host->host_ctx, method, request, request_len, response);
}

static void free_host_buffer(void* ptr, size_t len) {
	if (stored_host != NULL && stored_host->free_buffer != NULL && ptr != NULL) {
		stored_host->free_buffer(ptr, len);
	}
}
*/
import "C"

import (
	"context"
	"encoding/json"
	"fmt"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/accountgov"
	"github.com/cpa-awsquick/cpa-awsquick/internal/attachment"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
	"github.com/cpa-awsquick/cpa-awsquick/internal/branding"
	"github.com/cpa-awsquick/cpa-awsquick/internal/claude"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/models"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quota"
	"github.com/cpa-awsquick/cpa-awsquick/internal/safego"
	"github.com/cpa-awsquick/cpa-awsquick/internal/scheduler"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
)

var pluginVersion = "0.9.34"

const (
	pluginName         = "cpa-awsquick"
	pluginAuthor       = "cpa-awsquick"
	pluginRepo         = "https://github.com/cpa-awsquick/cpa-awsquick"
	executorTimeout    = 10 * time.Minute
	rpcTimeout         = 45 * time.Second
	lifecycleTimeout   = 5 * time.Second
	maxCABIBufferBytes = 128 << 20 // guard against C.int overflow / runaway allocations
)

type pluginRuntime struct {
	cfgStore              *config.Store
	modelProv             *models.Provider
	authMgr               *auth.Manager
	authProv              *auth.Provider
	scheduler             *scheduler.Scheduler
	coord                 *accountgov.Coordinator
	pool                  *transport.Pool
	uploader              *attachment.Uploader
	sessionMgr            *session.Manager
	executor              *claude.Executor
	quotaProv             *quota.Provider
	dispatcher            *abi.Dispatcher
	bridge                *cgoHostBridge
	reconfigMu            sync.Mutex
	quiesceMu             sync.Mutex
	negotiatedSchema      atomic.Uint32
	watchWG               *sync.WaitGroup
	inflightMu            sync.Mutex
	inflightDrains        int
	inflightClosed        bool
	inflightWG            *sync.WaitGroup
	pendingInflightDrains []<-chan struct{}
	pendingWatchDrains    []<-chan struct{}
	callBaseCtx           context.Context
	callBaseCancel        context.CancelFunc
	watchBaseCtx          context.Context
	watchBaseCancel       context.CancelFunc
	// shutdownOnce/shutdownDone make Shutdown strictly single-flight: concurrent plugin.shutdown
	// RPCs and resetRuntime wait for the first teardown instead of racing a second one.
	shutdownOnce sync.Once
	shutdownDone chan struct{}
}

func (r *pluginRuntime) tryAcquireInflight() (context.Context, func(), bool) {
	r.inflightMu.Lock()
	defer r.inflightMu.Unlock()
	if r.inflightClosed || r.inflightDrains > 0 {
		return nil, nil, false
	}
	if r.callBaseCtx == nil {
		r.callBaseCtx, r.callBaseCancel = context.WithCancel(context.Background())
	}
	if r.inflightWG == nil {
		r.inflightWG = &sync.WaitGroup{}
	}
	wg := r.inflightWG
	wg.Add(1)
	var once sync.Once
	release := func() {
		once.Do(wg.Done)
	}
	return r.callBaseCtx, release, true
}

func (r *pluginRuntime) tryAcquireWatch() (context.Context, func()) {
	r.inflightMu.Lock()
	defer r.inflightMu.Unlock()
	if r.inflightClosed || r.inflightDrains > 0 {
		canceled, cancel := context.WithCancel(context.Background())
		cancel()
		return canceled, func() {}
	}
	if r.watchBaseCtx == nil {
		r.watchBaseCtx, r.watchBaseCancel = context.WithCancel(context.Background())
	}
	if r.watchWG == nil {
		r.watchWG = &sync.WaitGroup{}
	}
	wg := r.watchWG
	wg.Add(1)
	var once sync.Once
	return r.watchBaseCtx, func() {
		once.Do(wg.Done)
	}
}

func sealWGDrain(wg *sync.WaitGroup, label string) <-chan struct{} {
	if wg == nil {
		return nil
	}
	ch := make(chan struct{})
	go func() {
		defer safego.Recover(label, nil)
		defer close(ch)
		wg.Wait()
	}()
	return ch
}

func pruneAndSnapshotDrains(list []<-chan struct{}) (kept []<-chan struct{}, snap []<-chan struct{}) {
	for _, ch := range list {
		if ch == nil {
			continue
		}
		select {
		case <-ch:
		default:
			kept = append(kept, ch)
		}
	}
	if len(kept) > 0 {
		snap = append([]<-chan struct{}(nil), kept...)
	}
	return kept, snap
}

func waitAllDrains(ctx context.Context, drains []<-chan struct{}) error {
	for _, ch := range drains {
		if ch == nil {
			continue
		}
		if ctx == nil {
			<-ch
			continue
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func (r *pluginRuntime) beginDrain(permanent bool) ([]<-chan struct{}, []<-chan struct{}, func()) {
	r.inflightMu.Lock()
	r.inflightDrains++
	if permanent {
		r.inflightClosed = true
	}
	cancelCalls := r.callBaseCancel
	cancelWatches := r.watchBaseCancel
	if r.inflightWG != nil {
		r.pendingInflightDrains = append(r.pendingInflightDrains, sealWGDrain(r.inflightWG, "runtime.wait_inflight"))
	}
	r.inflightWG = &sync.WaitGroup{}
	if r.watchWG != nil {
		r.pendingWatchDrains = append(r.pendingWatchDrains, sealWGDrain(r.watchWG, "runtime.wait_watch"))
	}
	r.watchWG = &sync.WaitGroup{}
	var inflightSnap, watchSnap []<-chan struct{}
	r.pendingInflightDrains, inflightSnap = pruneAndSnapshotDrains(r.pendingInflightDrains)
	r.pendingWatchDrains, watchSnap = pruneAndSnapshotDrains(r.pendingWatchDrains)
	r.inflightMu.Unlock()
	if cancelCalls != nil {
		cancelCalls()
	}
	if cancelWatches != nil {
		cancelWatches()
	}
	return inflightSnap, watchSnap, func() {
		r.inflightMu.Lock()
		r.inflightDrains--
		if !permanent && !r.inflightClosed && r.inflightDrains == 0 {
			r.callBaseCtx, r.callBaseCancel = context.WithCancel(context.Background())
			r.watchBaseCtx, r.watchBaseCancel = context.WithCancel(context.Background())
		}
		r.inflightMu.Unlock()
	}
}

type lifecycleAdapter struct {
	rt *pluginRuntime
}

func (l *lifecycleAdapter) Register(ctx context.Context, req abi.LifecycleRequest, isReconfigure bool) (abi.Registration, error) {
	l.rt.reconfigMu.Lock()
	defer l.rt.reconfigMu.Unlock()

	cfg, err := config.ParseYAML(req.ConfigYAML)
	if err != nil {
		return abi.Registration{}, abi.NewError(abi.ErrorCodeRequestScoped, err.Error(), 400)
	}
	schemaVer := abi.NegotiateSchemaVersion(req.SchemaVersion)
	l.rt.negotiatedSchema.Store(schemaVer)

	prevCfg := l.rt.cfgStore.Get()
	diff := config.DiffConfig(prevCfg, cfg)
	disabledTransition := prevCfg.Enabled && !cfg.Enabled
	if (isReconfigure || diff.AnyRelevant) && l.rt.pool != nil && (diff.WSChanged || disabledTransition) {
		// Bump config epoch BEFORE publishing the new config so dials finishing across reconfigure
		// are invalidated cleanly instead of returning stale-config sockets to the idle pool.
		l.rt.pool.BumpConfigEpoch()
	}
	l.rt.cfgStore.Set(cfg)
	if isReconfigure || diff.AnyRelevant {
		if l.rt.authMgr != nil {
			l.rt.authMgr.OnReconfigure(prevCfg, cfg)
		}
		if l.rt.executor != nil {
			l.rt.executor.OnReconfigure(prevCfg, cfg)
		}
		if diff.HTTPChanged || disabledTransition {
			transport.CloseIdleHTTPConnections()
		}
		if l.rt.pool != nil && (diff.WSChanged || disabledTransition) {
			l.rt.pool.CloseAllIdle()
		}
	}
	if disabledTransition && l.rt.authMgr != nil {
		_ = l.rt.authMgr.Quiesce(ctx)
	}

	var caps abi.Capabilities
	if cfg.Enabled {
		caps = abi.Capabilities{
			ModelRegistrar:        true,
			ModelProvider:         true,
			AuthProvider:          true,
			Executor:              true,
			ExecutorModelScope:    "oauth",
			ExecutorInputFormats:  []string{"claude"},
			ExecutorOutputFormats: []string{"claude"},
			QuotaProvider:         true,
		}
		switch strings.ToLower(strings.TrimSpace(cfg.SchedulerMode)) {
		case "off":
			caps.Scheduler = false
		case "advisor":
			if schemaVer >= 14 {
				caps.SessionBindingAdvisor = true
				caps.SchedulerPickCancel = true
				if schemaVer >= 15 {
					caps.SessionBindingOutcomeObserver = true
				}
				if schemaVer >= 16 {
					caps.SessionBindingRestorer = true
				}
			} else {
				caps.Scheduler = true
				caps.SchedulerAcrossPriorities = true
				if schemaVer >= 11 {
					caps.SchedulerPickCancel = true
				}
			}
		default: // "full"
			caps.Scheduler = true
			caps.SchedulerAcrossPriorities = true
			if schemaVer >= 11 {
				caps.SchedulerPickCancel = true
			}
			// CPA v8.1.37 requires SessionBindingAdvisor && SessionBindingOutcomeObserver
			// and ignores observer in full scheduler mode.
			caps.SessionBindingOutcomeObserver = false
			if schemaVer >= 16 {
				caps.SessionBindingRestorer = true
			}
		}
	}

	return abi.Registration{
		SchemaVersion: schemaVer,
		Metadata: abi.Metadata{
			Name:             pluginName,
			Version:          pluginVersion,
			Author:           pluginAuthor,
			GitHubRepository: pluginRepo,
			Logo:             branding.LogoDataURI(),
			ConfigFields:     config.ConfigFields(),
		},
		Capabilities: caps,
	}, nil
}

func (l *lifecycleAdapter) Quiesce(ctx context.Context) error {
	return l.quiesce(ctx, false)
}

func (l *lifecycleAdapter) quiesce(ctx context.Context, permanent bool) error {
	if l.rt == nil {
		return nil
	}
	l.rt.quiesceMu.Lock()
	defer l.rt.quiesceMu.Unlock()
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), lifecycleTimeout)
		defer cancel()
	}
	// Two-phase drain fence:
	// 1. Block new inflight RPCs, cancel callBaseCtx, AND mark executor quiescing + cancel lifeCtx.
	// 2. Wait for all pre-commit RPCs (`inflightWG`) to exit BEFORE releasing executor quiescing,
	//    preventing an ExecuteStream returning on the edge of Quiesce from spawning an escaped goroutine.
	// 3. Wait for all active SSE streams and cancel-drain goroutines (`executor.wg`), invalidate
	//    parked native sessions, and (only when !permanent) re-arm executor lifeCtx.
	inflightDrains, watchDrains, endDrain := l.rt.beginDrain(permanent)
	defer endDrain()

	var firstErr error
	if l.rt.executor != nil {
		l.rt.executor.BeginQuiesce()
	}
	if err := waitAllDrains(ctx, inflightDrains); err != nil && firstErr == nil {
		firstErr = err
	}
	if l.rt.executor != nil {
		if err := l.rt.executor.WaitQuiesce(ctx, permanent); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if err := waitAllDrains(ctx, watchDrains); err != nil && firstErr == nil {
		firstErr = err
	}
	if l.rt.authMgr != nil {
		if permanent {
			l.rt.authMgr.ShutdownContext(ctx)
		} else if err := l.rt.authMgr.Quiesce(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if l.rt.pool != nil {
		// Close idle pooled sockets without killing the pool's sweep loop so Quiesce -> resume works.
		l.rt.pool.CloseAllIdle()
	}
	transport.CloseIdleHTTPConnections()
	return firstErr
}

func (l *lifecycleAdapter) Shutdown(ctx context.Context) {
	if l.rt == nil {
		return
	}
	first := false
	l.rt.shutdownOnce.Do(func() { first = true })
	if !first {
		if ctx == nil {
			<-l.rt.shutdownDone
			return
		}
		select {
		case <-l.rt.shutdownDone:
		case <-ctx.Done():
		}
		return
	}
	// Teardown steps are deferred so a panicking step (recovered by the dispatcher) still stops
	// background workers, detaches the runtime and releases concurrent Shutdown callers.
	// LIFO order: closeResources, detachRuntime, close(shutdownDone).
	defer close(l.rt.shutdownDone)
	defer l.detachRuntime()
	defer l.closeResources(ctx)
	_ = l.quiesce(ctx, true)
}

func (l *lifecycleAdapter) closeResources(ctx context.Context) {
	if l.rt.executor != nil {
		l.rt.executor.ShutdownContext(ctx)
	}
	if l.rt.pool != nil {
		l.rt.pool.CloseAll()
	}
}

// detachRuntime drops the global runtime when shut down via the plugin.shutdown RPC and marks
// rtShutdown so late/concurrent cliproxyPluginCall invocations never resurrect a default-config zombie runtime.
func (l *lifecycleAdapter) detachRuntime() {
	rtMu.Lock()
	defer rtMu.Unlock()
	if rt == l.rt {
		rt = nil
		rtShutdown = true
	}
}

type cgoHostBridge struct{}

func sanitizeABIErrorForHost(detail *abi.Error) *abi.Error {
	if detail == nil {
		return nil
	}
	cp := *detail
	cp.Message = abi.RedactText(cp.Message)
	return &cp
}

func (b *cgoHostBridge) StreamEmit(streamID string, payload []byte, detail *abi.Error) error {
	cleanDetail := sanitizeABIErrorForHost(detail)
	req := abi.HostStreamEmitRequest{
		StreamID:    streamID,
		Payload:     payload,
		ErrorDetail: cleanDetail,
	}
	if cleanDetail != nil {
		req.Error = cleanDetail.Message
	}
	return callHostVoid(abi.MethodHostStreamEmit, req)
}

func (b *cgoHostBridge) StreamClose(streamID string, detail *abi.Error) error {
	return b.StreamCloseWithUsage(streamID, detail, nil)
}

func (b *cgoHostBridge) StreamCloseWithUsage(streamID string, detail *abi.Error, measurements []abi.UsageMeasurement) error {
	cleanDetail := sanitizeABIErrorForHost(detail)
	req := abi.HostStreamCloseRequest{
		StreamID:          streamID,
		ErrorDetail:       cleanDetail,
		UsageMeasurements: measurements,
	}
	if cleanDetail != nil {
		req.Error = cleanDetail.Message
	}
	return callHostVoid(abi.MethodHostStreamClose, req)
}

var (
	hostAPIMu     sync.RWMutex
	closedHostGen atomic.Uint64
)

func isHostAPIClosed() bool {
	g := hostGen.Load()
	return g > 0 && closedHostGen.Load() == g
}

func releaseHostAPIReadLock() {
	hostAPIMu.RUnlock()
	// If cliproxyPluginShutdown timed out waiting for a slow callback, finish clearing
	// stored_host now so a dangling host function pointer never survives past the last caller.
	if isHostAPIClosed() && hostAPIMu.TryLock() {
		if isHostAPIClosed() {
			C.store_host_api(nil)
		}
		hostAPIMu.Unlock()
	}
}

func (b *cgoHostBridge) Log(level, message string, fields map[string]any) {
	if isHostAPIClosed() {
		return
	}
	hostAPIMu.RLock()
	hasAPI := C.has_host_api() != 0
	releaseHostAPIReadLock()
	if !hasAPI {
		return
	}
	var cbID string
	var cleanFields map[string]any
	if len(fields) > 0 {
		if rawCB, ok := fields["host_callback_id"].(string); ok && strings.TrimSpace(rawCB) != "" {
			cbID = strings.TrimSpace(rawCB)
			cleanFields = make(map[string]any, len(fields)-1)
			for k, v := range fields {
				if k == "host_callback_id" {
					continue
				}
				cleanFields[k] = v
			}
		} else {
			cleanFields = fields
		}
	}
	req := abi.HostLogRequest{
		HostCallbackID: cbID,
		Level:          level,
		Message:        abi.RedactText(message),
		Fields:         abi.SanitizeFields(cleanFields),
	}
	_ = callHostVoid(abi.MethodHostLog, req)
}

func (b *cgoHostBridge) AuthList() ([]abi.HostAuthFileEntry, error) {
	var resp abi.HostAuthListResponse
	if err := callHostJSON(abi.MethodHostAuthList, struct{}{}, &resp); err != nil {
		return nil, err
	}
	return resp.Files, nil
}

func (b *cgoHostBridge) AuthGet(authIndex string) (abi.HostAuthGetResponse, error) {
	var resp abi.HostAuthGetResponse
	if err := callHostJSON(abi.MethodHostAuthGet, abi.HostAuthGetRequest{AuthIndex: authIndex}, &resp); err != nil {
		return abi.HostAuthGetResponse{}, err
	}
	return resp, nil
}

func (b *cgoHostBridge) AuthSave(name string, rawJSON []byte) error {
	return callHostVoid(abi.MethodHostAuthSave, abi.HostAuthSaveRequest{
		Name: name,
		JSON: rawJSON,
	})
}

func (b *cgoHostBridge) ContextDone(hostCallbackID string) (abi.HostContextDoneResponse, error) {
	var resp abi.HostContextDoneResponse
	if err := callHostJSON(abi.MethodHostContextDone, abi.HostContextDoneRequest{HostCallbackID: hostCallbackID}, &resp); err != nil {
		return abi.HostContextDoneResponse{}, err
	}
	return resp, nil
}

func (b *cgoHostBridge) ContextWait(hostCallbackID string, timeoutMS int64) (abi.HostContextWaitResponse, error) {
	var resp abi.HostContextWaitResponse
	if err := callHostJSON(abi.MethodHostContextWait, abi.HostContextWaitRequest{
		HostCallbackID: hostCallbackID,
		TimeoutMS:      timeoutMS,
	}, &resp); err != nil {
		return abi.HostContextWaitResponse{}, err
	}
	return resp, nil
}

func mallocCopyBytes(b []byte) unsafe.Pointer {
	if len(b) == 0 {
		return nil
	}
	ptr := C.malloc(C.size_t(len(b)))
	if ptr == nil {
		return nil
	}
	copy(unsafe.Slice((*byte)(ptr), len(b)), b)
	return ptr
}

func callHostJSON(method string, payload any, out any) error {
	if isHostAPIClosed() {
		return fmt.Errorf("host api closed")
	}
	hostAPIMu.RLock()
	if isHostAPIClosed() || C.has_host_api() == 0 {
		releaseHostAPIReadLock()
		return fmt.Errorf("host api not initialized")
	}
	defer releaseHostAPIReadLock()
	rawPayload, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	if len(rawPayload) > maxCABIBufferBytes {
		return fmt.Errorf("host callback %s payload exceeds %d bytes", method, maxCABIBufferBytes)
	}
	cMethod := C.CString(method)
	defer C.free(unsafe.Pointer(cMethod))

	var response C.cliproxy_buffer
	var reqPtr *C.uint8_t
	if len(rawPayload) > 0 {
		cPayload := mallocCopyBytes(rawPayload)
		if cPayload == nil {
			return fmt.Errorf("allocate C buffer for host callback %s", method)
		}
		defer C.free(cPayload)
		reqPtr = (*C.uint8_t)(cPayload)
	}
	rc := C.call_host_api(cMethod, reqPtr, C.size_t(len(rawPayload)), &response)
	if response.ptr != nil {
		defer C.free_host_buffer(response.ptr, response.len)
	}
	if uint64(response.len) > maxCABIBufferBytes {
		return fmt.Errorf("host callback %s response exceeds %d bytes", method, maxCABIBufferBytes)
	}
	var rawResp []byte
	if response.ptr != nil && response.len > 0 {
		rawResp = C.GoBytes(response.ptr, C.int(response.len))
	}
	if rc != 0 && len(rawResp) == 0 {
		return fmt.Errorf("host callback %s returned rc=%d", method, int(rc))
	}
	if len(rawResp) > 0 {
		var probe struct {
			OK     *bool           `json:"ok"`
			Result json.RawMessage `json:"result"`
			Error  *abi.Error      `json:"error"`
		}
		if json.Unmarshal(rawResp, &probe) == nil && probe.OK != nil {
			if !*probe.OK {
				if probe.Error != nil {
					return probe.Error
				}
				return fmt.Errorf("host callback %s failed", method)
			}
			if out != nil && len(probe.Result) > 0 {
				if err := json.Unmarshal(probe.Result, out); err != nil {
					return fmt.Errorf("decode host callback %s result: %w", method, err)
				}
			}
		} else if out != nil {
			if err := json.Unmarshal(rawResp, out); err != nil {
				return fmt.Errorf("decode host callback %s raw response: %w", method, err)
			}
		}
	}
	if rc != 0 {
		return fmt.Errorf("host callback %s returned rc=%d", method, int(rc))
	}
	return nil
}

func callHostVoid(method string, payload any) error {
	return callHostJSON(method, payload, nil)
}

var (
	rtMu       sync.Mutex
	rt         *pluginRuntime
	rtShutdown bool
	hostGen    atomic.Uint64
)

func ensureRuntime() *pluginRuntime {
	return ensureRuntimeForMethod("")
}

type executorAdapter struct {
	rt *pluginRuntime
}

func (a *executorAdapter) Identifier() string { return a.rt.executor.Identifier() }

func (a *executorAdapter) CountTokens(ctx context.Context, req abi.ExecutorRequest) (abi.ExecutorResponse, error) {
	return a.rt.executor.CountTokens(ctx, req)
}

type watchedStreamBridge struct {
	abi.HostBridge
	once    sync.Once
	onClose func()
}

func (w *watchedStreamBridge) StreamEmit(streamID string, payload []byte, detail *abi.Error) error {
	err := w.HostBridge.StreamEmit(streamID, payload, detail)
	if err != nil && w.onClose != nil {
		w.once.Do(w.onClose)
	}
	return err
}

func (w *watchedStreamBridge) StreamClose(streamID string, detail *abi.Error) error {
	if w.onClose != nil {
		w.once.Do(w.onClose)
	}
	return w.HostBridge.StreamClose(streamID, detail)
}

func (w *watchedStreamBridge) AbortWatch() {
	if w != nil && w.onClose != nil {
		w.once.Do(w.onClose)
	}
}

type watchedUsageStreamBridge struct {
	*watchedStreamBridge
	uc abi.StreamUsageCloser
}

func (w *watchedUsageStreamBridge) StreamCloseWithUsage(streamID string, detail *abi.Error, measurements []abi.UsageMeasurement) error {
	if w.onClose != nil {
		w.once.Do(w.onClose)
	}
	return w.uc.StreamCloseWithUsage(streamID, detail, measurements)
}

func wrapWatchedStreamBridge(bridge abi.HostBridge, onClose func()) abi.HostBridge {
	ws := &watchedStreamBridge{
		HostBridge: bridge,
		onClose:    onClose,
	}
	if uc, ok := bridge.(abi.StreamUsageCloser); ok {
		return &watchedUsageStreamBridge{
			watchedStreamBridge: ws,
			uc:                  uc,
		}
	}
	return ws
}

func (a *executorAdapter) checkImmediateHostDisconnect(callbackID string) bool {
	cbID := strings.TrimSpace(callbackID)
	if cbID == "" || a.rt.negotiatedSchema.Load() < 11 || a.rt.bridge == nil {
		return false
	}
	res, err := a.rt.bridge.ContextDone(cbID)
	return err == nil && res.Done
}

func (a *executorAdapter) Execute(ctx context.Context, req abi.ExecutorRequest) (abi.ExecutorResponse, error) {
	watchStop, releaseWatch := a.rt.tryAcquireWatch()
	execCtx, watcher := abi.StartHostContextWatcherWithRelease(ctx, watchStop, a.rt.bridge, a.rt.negotiatedSchema.Load(), req.HostCallbackID, releaseWatch)
	// Never block synchronously on watcher.StopAndWait() inside the RPC before returning to the host,
	// because ContextWait(cbID, 500) will not be released until the RPC returns.
	defer watcher.Stop()
	resp, err := a.rt.executor.Execute(execCtx, req)
	if err != nil && (watcher.Disconnected() || a.checkImmediateHostDisconnect(req.HostCallbackID)) {
		return abi.ExecutorResponse{}, abi.NewError(abi.ErrorCodeConnectionLifecycle, "downstream host context canceled", 499)
	}
	return resp, err
}

func (a *executorAdapter) ExecuteStream(ctx context.Context, req abi.ExecutorRequest, bridge abi.HostBridge) (abi.ExecutorStreamResponse, error) {
	schemaVer := a.rt.negotiatedSchema.Load()
	watchStop, releaseWatch := a.rt.tryAcquireWatch()
	execCtx, watcher := abi.StartHostContextWatcherWithRelease(ctx, watchStop, a.rt.bridge, schemaVer, req.HostCallbackID, releaseWatch)
	handedOff := false
	defer func() {
		if !handedOff {
			watcher.Stop()
		}
	}()
	var wrappedBridge abi.HostBridge = bridge
	if bridge != nil && strings.TrimSpace(req.StreamID) != "" {
		wrappedBridge = wrapWatchedStreamBridge(bridge, watcher.Stop)
	}
	resp, err := a.rt.executor.ExecuteStream(execCtx, req, wrappedBridge)
	if err != nil {
		if watcher.Disconnected() || a.checkImmediateHostDisconnect(req.HostCallbackID) {
			return abi.ExecutorStreamResponse{}, abi.NewError(abi.ErrorCodeConnectionLifecycle, "downstream host context canceled", 499)
		}
		return resp, err
	}
	handedOff = bridge != nil && strings.TrimSpace(req.StreamID) != ""
	return resp, nil
}

func ensureRuntimeForMethod(methodStr string) *pluginRuntime {
	rtMu.Lock()
	defer rtMu.Unlock()
	if rt != nil {
		return rt
	}
	if rtShutdown && methodStr != "" && methodStr != abi.MethodPluginRegister {
		return nil
	}
	if rtShutdown && methodStr == abi.MethodPluginRegister {
		// Never resurrect after cliproxyPluginShutdown closed the current host generation;
		// caller must invoke cliproxy_plugin_init again to install a fresh host API pointer.
		if isHostAPIClosed() {
			return nil
		}
		hostAPIMu.RLock()
		hasHost := C.has_host_api() != 0
		hostAPIMu.RUnlock()
		if !hasHost {
			return nil
		}
	}
	rtShutdown = false
	bridge := &cgoHostBridge{}
	cfgStore := config.NewStore(config.Default())
	pool := transport.NewPool(bridge.Log)
	coord := accountgov.NewCoordinator()
	authMgr := auth.NewManager(cfgStore, bridge)
	authMgr.SetCoordinator(coord)
	authMgr.SetHostBridge(bridge)
	authMgr.SetPool(pool)
	authMgr.SetOnEpochEvicted(func(authID string, evictedEpoch uint64) {
		pool.ResetLineageEpochIfIdle(authID, evictedEpoch, authMgr.IsAccountEpochEvicted)
	})
	modelProv := models.NewProviderWithAuth(cfgStore, authMgr)
	pool.SetSnapshotTokenRefresher(func(ctx context.Context, snap transport.AuthSnapshot) (string, error) {
		return authMgr.RefreshIdleWebsocketToken(ctx, snap.AuthID, snap.AccountEpoch)
	})
	authProv := auth.NewProvider(cfgStore, authMgr, bridge)
	sched := scheduler.NewWithConfig(cfgStore)
	uploader := attachment.NewUploader()
	sessMgr := session.NewManager()
	exec := claude.NewExecutor(cfgStore, modelProv, authMgr, pool, uploader, sessMgr, bridge)
	exec.SetCoordinator(coord)
	authMgr.AddAccountReplacedSubscriber(exec.OnAccountReplaced)
	authMgr.AddAccountReplacedSubscriber(sched.ForgetAccount)
	coord.SetStdPoolHooks(pool.AccountPoolBreakdown, pool.EvictOneIdleForAccount, pool.EvictIdleForAccount)
	if np := exec.NativePool(); np != nil {
		coord.SetNativePoolHooks(np.AccountStats, func(authID string) bool {
			return np.EvictOldestIdleForAccount(authID) > 0
		})
		coord.SetParkedLookupHook(func(authID, convKey string) bool {
			return np.HasParkedForConversation(authID, convKey, "")
		})
		pool.SetExternalPoolCoordinator(coord.ExternalNonStdWSCount, np.EvictOldestIdleForAccount)
		sched.SetParkedConversationChecker(func(authID, convKey string) bool {
			return np.HasParkedForConversation(authID, convKey, convKey) || np.HasParkedForConversation(authID, convKey, "")
		})
		sched.SetAccountLoadProvider(func(authID string) scheduler.AccountLoad {
			snap := coord.Snapshot(authID)
			return scheduler.AccountLoad{
				InBackoff:    snap.InBackoff,
				BusyRuns:     snap.BusyRuns(),
				ParkedRuns:   snap.NativeParked,
				ActiveRuns:   snap.TotalRuns(),
				ActiveConns:  snap.TotalOpenWS(),
				IdleStdConns: snap.StdIdle,
			}
		})
	} else {
		sched.SetAccountLoadProvider(func(authID string) scheduler.AccountLoad {
			snap := coord.Snapshot(authID)
			return scheduler.AccountLoad{
				InBackoff:    snap.InBackoff,
				BusyRuns:     snap.BusyRuns(),
				ParkedRuns:   snap.NativeParked,
				ActiveRuns:   snap.TotalRuns(),
				ActiveConns:  snap.TotalOpenWS(),
				IdleStdConns: snap.StdIdle,
			}
		})
	}
	if bridge != nil {
		safego.SetLogger(bridge)
	}
	quotaProv := quota.NewProvider(cfgStore, authMgr)

	callBaseCtx, callBaseCancel := context.WithCancel(context.Background())
	watchBaseCtx, watchBaseCancel := context.WithCancel(context.Background())
	instance := &pluginRuntime{
		shutdownDone:    make(chan struct{}),
		inflightWG:      &sync.WaitGroup{},
		callBaseCtx:     callBaseCtx,
		callBaseCancel:  callBaseCancel,
		watchBaseCtx:    watchBaseCtx,
		watchBaseCancel: watchBaseCancel,
		cfgStore:        cfgStore,
		modelProv:       modelProv,
		authMgr:         authMgr,
		authProv:        authProv,
		scheduler:       sched,
		coord:           coord,
		pool:            pool,
		uploader:        uploader,
		sessionMgr:      sessMgr,
		executor:        exec,
		quotaProv:       quotaProv,
		bridge:          bridge,
	}
	instance.dispatcher = abi.NewDispatcher(abi.Handlers{
		Lifecycle: &lifecycleAdapter{rt: instance},
		Models:    modelProv,
		Auth:      authProv,
		Scheduler: sched,
		Executor:  &executorAdapter{rt: instance},
		Quota:     quotaProv,
	}, bridge)
	rt = instance
	return rt
}

func resetRuntime() {
	gen := hostGen.Load()
	defer func() {
		// Guard host-API teardown with hostGen + closedHostGen so a concurrent
		// cliproxy_plugin_init (gen+1) can never have its freshly installed host API
		// marked closed or wiped by an older resetRuntime defer.
		if gen == 0 || hostGen.Load() != gen {
			return
		}
		closedHostGen.Store(gen)
		// Wait up to 1s for any active host callback to finish before clearing stored_host.
		deadline := time.Now().Add(1 * time.Second)
		for {
			if hostAPIMu.TryLock() {
				if hostGen.Load() == gen {
					C.store_host_api(nil)
				}
				hostAPIMu.Unlock()
				break
			}
			if time.Now().After(deadline) {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	// plugin.shutdown is a synchronous C entry point like cliproxyPluginCall: a teardown panic
	// must never take the host process down. Deferred after the host-API reset so it runs first
	// and the panic is still logged through the host.
	defer safego.Recover("plugin.shutdown", nil)
	rtMu.Lock()
	cur := rt
	rt = nil
	rtShutdown = true
	rtMu.Unlock()
	if cur != nil {
		ctx, cancel := context.WithTimeout(context.Background(), lifecycleTimeout)
		defer cancel()
		cur.dispatcher.Shutdown(ctx)
	}
}

func main() {}

//export cliproxy_plugin_init
func cliproxy_plugin_init(host *C.cliproxy_host_api, plugin *C.cliproxy_plugin_api) C.int {
	if plugin == nil {
		return 1
	}
	hostAPIMu.Lock()
	hostGen.Add(1)
	C.store_host_api(host)
	hostAPIMu.Unlock()
	rtMu.Lock()
	rtShutdown = false
	rtMu.Unlock()
	plugin.abi_version = C.uint32_t(abi.ABIVersion)
	plugin.call = C.cliproxy_plugin_call_fn(C.cliproxyPluginCall)
	plugin.free_buffer = C.cliproxy_plugin_free_fn(C.cliproxyPluginFree)
	plugin.shutdown = C.cliproxy_plugin_shutdown_fn(C.cliproxyPluginShutdown)
	_ = ensureRuntime()
	return 0
}

//export cliproxyPluginCall
func cliproxyPluginCall(method *C.char, request *C.uint8_t, requestLen C.size_t, response *C.cliproxy_buffer) (ret C.int) {
	if response != nil {
		response.ptr = nil
		response.len = 0
	}
	defer func() {
		if rec := recover(); rec != nil {
			msg := abi.RedactText(fmt.Sprintf("plugin panic: %v", rec))
			rtMu.Lock()
			cur := rt
			rtMu.Unlock()
			if cur != nil && cur.bridge != nil {
				cur.bridge.Log("error", msg, map[string]any{"stack": abi.RedactText(string(debug.Stack()))})
			}
			_ = writeResponse(response, abi.MarshalError(abi.NewError(abi.ErrorCodePluginError, msg, 500)))
			ret = 1
		}
	}()
	if method == nil {
		writeResponse(response, abi.MarshalError(abi.NewError(abi.ErrorCodeInvalidMethod, "method is required", 400)))
		return 1
	}
	var reqBytes []byte
	if request != nil && requestLen > 0 {
		if uint64(requestLen) > maxCABIBufferBytes {
			writeResponse(response, abi.MarshalError(abi.NewError(abi.ErrorCodeRequestScoped, fmt.Sprintf("request exceeds %d byte C-ABI ceiling", maxCABIBufferBytes), 413)))
			return 0
		}
		reqBytes = C.GoBytes(unsafe.Pointer(request), C.int(requestLen))
	}

	methodStr := C.GoString(method)
	if methodStr == abi.MethodPluginShutdown {
		rtMu.Lock()
		alreadyShutdown := rt == nil && rtShutdown
		rtMu.Unlock()
		if alreadyShutdown {
			if encoded, err := abi.MarshalOK(struct{}{}); err == nil {
				writeResponse(response, encoded)
				return 0
			}
		}
	}
	instance := ensureRuntimeForMethod(methodStr)
	if instance == nil {
		writeResponse(response, abi.MarshalError(abi.NewError(abi.ErrorCodeTransientTransport, "plugin is shut down", 503)))
		return 0
	}
	trackInflight := methodStr != abi.MethodPluginQuiesce && methodStr != abi.MethodPluginShutdown
	callTimeout := lifecycleTimeout
	baseCtx := context.Background()
	if trackInflight {
		var ok bool
		var releaseInflight func()
		baseCtx, releaseInflight, ok = instance.tryAcquireInflight()
		if !ok {
			if !writeResponse(response, abi.MarshalError(abi.NewError(abi.ErrorCodeTransientTransport, "plugin is quiescing or shutting down", 503))) {
				return 1
			}
			return 0
		}
		defer releaseInflight()
		if methodStr == abi.MethodExecutorExecute || methodStr == abi.MethodExecutorExecuteStream {
			callTimeout = executorTimeout
			if cfg := instance.cfgStore.Get(); cfg.TurnTimeoutSeconds > 0 {
				if dynamic := time.Duration(cfg.TurnTimeoutSeconds)*time.Second + time.Minute; dynamic > callTimeout {
					callTimeout = dynamic
				}
			}
		} else {
			callTimeout = rpcTimeout
		}
	}
	ctx, cancel := context.WithTimeout(baseCtx, callTimeout)
	defer cancel()

	out, rc := instance.dispatcher.Call(ctx, methodStr, reqBytes)
	if len(out) > maxCABIBufferBytes {
		out = abi.MarshalError(abi.NewError(abi.ErrorCodePluginError, fmt.Sprintf("plugin response exceeds %d byte C-ABI ceiling", maxCABIBufferBytes), 500))
		rc = 0
	}
	if !writeResponse(response, out) {
		return 1
	}
	return C.int(rc)
}

//export cliproxyPluginFree
func cliproxyPluginFree(ptr unsafe.Pointer, _ C.size_t) {
	if ptr != nil {
		C.free(ptr)
	}
}

//export cliproxyPluginShutdown
func cliproxyPluginShutdown() {
	resetRuntime()
}

func writeResponse(response *C.cliproxy_buffer, raw []byte) bool {
	if response == nil || len(raw) == 0 {
		return true
	}
	ptr := mallocCopyBytes(raw)
	if ptr == nil {
		return false
	}
	response.ptr = ptr
	response.len = C.size_t(len(raw))
	return true
}
