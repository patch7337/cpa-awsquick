package main

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestV062ShutdownIsSingleFlightAndDetachesRuntime(t *testing.T) {
	instance := ensureRuntime()
	adapter := &lifecycleAdapter{rt: instance}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			adapter.Shutdown(context.Background())
		}()
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatalf("concurrent Shutdown calls must all return")
	}

	select {
	case <-instance.shutdownDone:
	default:
		t.Fatalf("shutdownDone must be closed once teardown finished")
	}
	rtMu.Lock()
	cur := rt
	rtMu.Unlock()
	if cur == instance {
		t.Fatalf("the shut down runtime must be detached")
	}

	finished := make(chan struct{})
	go func() {
		adapter.Shutdown(context.Background()) // a repeated call returns without re-running teardown
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatalf("a repeated Shutdown must return immediately")
	}
}
