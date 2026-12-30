package abi

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type hostDisconnectFlagKey struct{}
type hostDisconnectCtxKey struct{}

// WithHostDisconnectFlag attaches an atomic boolean indicating that cancellation came
// from the host callback context (client disconnect) rather than an upstream failure.
func WithHostDisconnectFlag(ctx context.Context, flag *atomic.Bool) context.Context {
	if ctx == nil || flag == nil {
		return ctx
	}
	return context.WithValue(ctx, hostDisconnectFlagKey{}, flag)
}

// HostDisconnected reports whether the host callback context signaled client disconnect.
func HostDisconnected(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	flag, _ := ctx.Value(hostDisconnectFlagKey{}).(*atomic.Bool)
	return flag != nil && flag.Load()
}

// HostDisconnectContext returns a context canceled strictly when the downstream host
// callback context reports cancellation (never when the synchronous RPC wrapper returns).
func HostDisconnectContext(ctx context.Context) context.Context {
	if ctx == nil {
		return nil
	}
	dc, _ := ctx.Value(hostDisconnectCtxKey{}).(context.Context)
	return dc
}

// PropagateHostDisconnect copies any host disconnect flag from src onto dst.
func PropagateHostDisconnect(dst, src context.Context) context.Context {
	if dst == nil || src == nil {
		return dst
	}
	if flag, _ := src.Value(hostDisconnectFlagKey{}).(*atomic.Bool); flag != nil {
		dst = context.WithValue(dst, hostDisconnectFlagKey{}, flag)
	}
	if dc := HostDisconnectContext(src); dc != nil {
		dst = context.WithValue(dst, hostDisconnectCtxKey{}, dc)
	}
	return dst
}

// HostContextWatcher observes a single host_callback_id across pre-commit and async
// stream execution using blocking host.context.wait (Schema v11+) with automatic
// fallback to adaptive host.context.done polling (250ms -> 1s), terminating immediately
// on host callback errors instead of spin-polling.
type HostContextWatcher struct {
	disconnected atomic.Bool
	stop         func()
	done         chan struct{}
	wg           *sync.WaitGroup
}

// StartHostContextWatcher starts monitoring callbackID against bridge. It returns a
// derived context canceled when either parent ends or the host reports cancellation.
func StartHostContextWatcher(
	parent context.Context,
	bridge HostBridge,
	schemaVer uint32,
	callbackID string,
	wg *sync.WaitGroup,
) (context.Context, *HostContextWatcher) {
	return StartHostContextWatcherWithStopParent(parent, nil, bridge, schemaVer, callbackID, wg)
}

// StartHostContextWatcherWithStopParent additionally stops the background watcher goroutine
// when stopParent (e.g. pluginRuntime.watchBaseCtx on Quiesce/Shutdown) is canceled without
// marking the cancellation as a downstream host client disconnect.
func StartHostContextWatcherWithStopParent(
	parent context.Context,
	stopParent context.Context,
	bridge HostBridge,
	schemaVer uint32,
	callbackID string,
	wg *sync.WaitGroup,
) (context.Context, *HostContextWatcher) {
	var release func()
	if wg != nil {
		wg.Add(1)
		release = wg.Done
	}
	return StartHostContextWatcherWithRelease(parent, stopParent, bridge, schemaVer, callbackID, release)
}

// StartHostContextWatcherWithRelease behaves like StartHostContextWatcherWithStopParent but
// calls an externally-acquired release callback (allowing callers to invoke WaitGroup.Add
// strictly under their drain mutex before starting the watcher).
func StartHostContextWatcherWithRelease(
	parent context.Context,
	stopParent context.Context,
	bridge HostBridge,
	schemaVer uint32,
	callbackID string,
	release func(),
) (context.Context, *HostContextWatcher) {
	if parent == nil {
		parent = context.Background()
	}
	cbID := strings.TrimSpace(callbackID)
	w := &HostContextWatcher{
		done: make(chan struct{}),
	}
	ctx := WithHostDisconnectFlag(parent, &w.disconnected)
	if bridge == nil || schemaVer < 11 || cbID == "" {
		if release != nil {
			release()
		}
		w.stop = func() {}
		close(w.done)
		return ctx, w
	}

	discCtx, discCancel := context.WithCancel(context.Background())
	execCtx, execCancel := context.WithCancel(ctx)
	ctx = context.WithValue(execCtx, hostDisconnectCtxKey{}, discCtx)
	stopLink := context.AfterFunc(discCtx, execCancel)
	stopParentBase := stopParent
	if stopParentBase == nil {
		stopParentBase = context.Background()
	}
	stopCtx, stopCancel := context.WithCancel(stopParentBase)
	var stopOnce sync.Once
	stopFn := func() {
		stopOnce.Do(func() {
			stopLink()
			stopCancel()
			execCancel()
		})
	}
	w.stop = stopFn

	go func() {
		defer close(w.done)
		if release != nil {
			defer release()
		}
		useWait := true
		pollTicks := 0
		for {
			if stopCtx.Err() != nil {
				return
			}
			if useWait {
				// Keep ContextWait <= 500ms so hostAPIMu.RLock drains well within resetRuntime's 1s TryLock.
				res, err := bridge.ContextWait(cbID, 500)
				if err != nil {
					useWait = false
					// Immediately fall through to ContextDone check once.
				} else if res.Done {
					w.disconnected.Store(true)
					discCancel()
					execCancel()
					return
				} else {
					continue
				}
			}
			res, err := bridge.ContextDone(cbID)
			if err != nil {
				// Host closed callback context or does not support ContextDone: stop polling.
				return
			}
			if res.Done {
				w.disconnected.Store(true)
				discCancel()
				execCancel()
				return
			}
			interval := 250 * time.Millisecond
			if pollTicks >= 8 {
				interval = time.Second
			}
			pollTicks++
			timer := time.NewTimer(interval)
			select {
			case <-stopCtx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
	}()
	return ctx, w
}

// Disconnected reports whether cancellation originated from the host callback context.
func (w *HostContextWatcher) Disconnected() bool {
	return w != nil && w.disconnected.Load()
}

// Stop stops the watcher goroutine (without waiting if called inside a cancellation path).
func (w *HostContextWatcher) Stop() {
	if w != nil && w.stop != nil {
		w.stop()
	}
}

// StopAndWait stops the watcher goroutine and waits for it to exit cleanly.
func (w *HostContextWatcher) StopAndWait() {
	if w == nil {
		return
	}
	w.Stop()
	<-w.done
}
