package main

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func TestV095RegisterDisabledAndQuiesceNoDeadlock(t *testing.T) {
	store := config.NewStore(config.Default())
	mgr := auth.NewManager(store, nil)
	r := &pluginRuntime{
		cfgStore: store,
		authMgr:  mgr,
	}
	adapter := &lifecycleAdapter{rt: r}
	defer mgr.ShutdownContext(context.Background())

	// Simulate cliproxyPluginCall tracking plugin.reconfigure(enabled: false) in inflightWG
	// concurrently with adapter.quiesce(ctx, false) holding quiesceMu (was AB-BA deadlock in v0.9.4).
	req := abi.LifecycleRequest{
		SchemaVersion: 16,
		ConfigYAML:    []byte("enabled: false\n"),
	}
	for i := 0; i < 10; i++ {
		store.Set(config.Default())
		callCtx, rel, ok := r.tryAcquireInflight()
		if !ok {
			t.Fatal("expected tryAcquireInflight ok")
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			defer rel()
			_, _ = adapter.Register(callCtx, req, true)
		}()
		go func() {
			defer wg.Done()
			qCtx, qCancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer qCancel()
			_ = adapter.quiesce(qCtx, false)
		}()
		done := make(chan struct{})
		go func() {
			wg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(1500 * time.Millisecond):
			t.Fatalf("iteration %d: AB-BA deadlock between Register(enabled:false) and quiesce", i)
		}
	}
}
