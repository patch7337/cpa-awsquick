package abi

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type v091WaitBridge struct {
	nopHostBridge
	waits  atomic.Int32
	cancel atomic.Bool
	unblk  chan struct{}
}

func (b *v091WaitBridge) ContextWait(_ string, timeoutMS int64) (HostContextWaitResponse, error) {
	b.waits.Add(1)
	if b.cancel.Load() {
		return HostContextWaitResponse{Done: true, Reason: "canceled"}, nil
	}
	timer := time.NewTimer(time.Duration(timeoutMS) * time.Millisecond)
	defer timer.Stop()
	select {
	case <-b.unblk:
		return HostContextWaitResponse{Done: b.cancel.Load(), Reason: "canceled"}, nil
	case <-timer.C:
		return HostContextWaitResponse{Done: false, TimedOut: true}, nil
	}
}

func TestV091HostContextWatcherDecoupledFromParent(t *testing.T) {
	b := &v091WaitBridge{unblk: make(chan struct{})}
	var wg sync.WaitGroup
	parentCtx, parentCancel := context.WithCancel(context.Background())
	execCtx, watcher := StartHostContextWatcher(parentCtx, b, 11, "cb-1", &wg)

	// Canceling synchronous RPC parent must NOT stop the host disconnect watcher.
	parentCancel()
	if execCtx.Err() == nil {
		t.Fatal("expected execCtx canceled when parent cancels")
	}
	discCtx := HostDisconnectContext(execCtx)
	if discCtx == nil {
		t.Fatal("expected non-nil HostDisconnectContext")
	}
	if discCtx.Err() != nil {
		t.Fatal("HostDisconnectContext must remain active after synchronous parent returns")
	}

	// Signaling host disconnect must cancel discCtx even though parent already returned.
	b.cancel.Store(true)
	close(b.unblk)
	select {
	case <-discCtx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("expected HostDisconnectContext to cancel on host disconnect")
	}
	if !HostDisconnected(execCtx) {
		t.Fatal("expected HostDisconnected(execCtx) == true")
	}
	watcher.Stop()
	wg.Wait()
}
