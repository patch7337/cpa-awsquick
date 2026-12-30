package abi

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestV092HostContextWatcherStopParent(t *testing.T) {
	b := &v091WaitBridge{unblk: make(chan struct{})}
	var wg sync.WaitGroup
	stopParent, stopCancel := context.WithCancel(context.Background())
	execCtx, watcher := StartHostContextWatcherWithStopParent(context.Background(), stopParent, b, 11, "cb-stop", &wg)

	stopCancel()
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("expected watcher goroutine to exit promptly after stopParent cancel")
	}
	if watcher.Disconnected() || HostDisconnected(execCtx) {
		t.Fatal("stopParent cancel must NOT mark cancellation as downstream host disconnect")
	}
}
