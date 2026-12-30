package main

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestV094ShutdownDrainsPriorTimedOutQuiesceGenerations(t *testing.T) {
	r := &pluginRuntime{}
	adapter := &lifecycleAdapter{rt: r}

	_, relInflight, ok := r.tryAcquireInflight()
	if !ok {
		t.Fatal("expected tryAcquireInflight to succeed")
	}
	_, relWatch := r.tryAcquireWatch()

	// Gen-1 quiesce times out while inflight & watch goroutines are still running.
	shortCtx, shortCancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer shortCancel()
	if err := adapter.quiesce(shortCtx, false); err == nil {
		t.Fatal("expected short quiesce to time out while gen-1 inflight/watch are blocked")
	}

	// Subsequent Shutdown must NOT return early at 0ms; it must wait for gen-1 pending drains.
	var shutdownDone atomic.Bool
	go func() {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer shutCancel()
		_ = adapter.quiesce(shutCtx, true)
		shutdownDone.Store(true)
	}()

	time.Sleep(40 * time.Millisecond)
	if shutdownDone.Load() {
		t.Fatal("Shutdown returned early without waiting for gen-1 inflight/watch drains")
	}
	relInflight()
	time.Sleep(40 * time.Millisecond)
	if shutdownDone.Load() {
		t.Fatal("Shutdown returned early while gen-1 watch drain was still blocked")
	}
	relWatch()

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if shutdownDone.Load() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("Shutdown did not complete after gen-1 inflight/watch drains released")
}
