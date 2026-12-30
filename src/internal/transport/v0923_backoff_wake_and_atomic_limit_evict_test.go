package transport

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func TestV0923BackoffWakeAndAtomicLimitEvictEpochFence(t *testing.T) {
	p := NewPool(nil)
	defer p.CloseAll()

	// Seed an idle entry for account B's future slot plus a 150ms backoff on acctEpoch=0.
	p.mu.Lock()
	p.nextDialAllowed["work.json"] = time.Now().Add(180 * time.Millisecond)
	p.mu.Unlock()

	var extEvicts atomic.Int32
	p.SetExternalPoolCoordinator(
		func(_ string) int { return 6 }, // exceeds 5-WS cap to ensure extEvict would fire if un-fenced
		func(_ string) int {
			extEvicts.Add(1)
			return 1
		},
	)

	// Start stale dial at acctEpoch=0 while backoff timer is armed.
	done := make(chan error, 1)
	go func() {
		_, err := p.dialWithBackoff(context.Background(), AuthSnapshot{
			AuthID:   "work.json",
			WSHost:   "127.0.0.1:1",
			IDToken:  "tok-placeholder",
			Provider: "social",
		}, config.Default(), nil)
		done <- err
	}()

	time.Sleep(40 * time.Millisecond)
	// Replace account: bumps accountEpoch 0 -> 1 and clears backoff.
	p.DropAccountIdle("work.json")
	// Add a fresh placeholder idle entry belonging to the new account (epoch=1).
	newConn := &Conn{stopCh: make(chan struct{})}
	p.mu.Lock()
	p.entries[ConvPoolKey{AuthID: "work.json", ConversationKey: "new-b"}] = &poolEntry{
		key:      ConvPoolKey{AuthID: "work.json", ConversationKey: "new-b"},
		conn:     newConn,
		inUse:    false,
		lastUsed: time.Now(),
	}
	p.mu.Unlock()

	err := <-done
	if err == nil || !strings.Contains(err.Error(), "account superseded") {
		t.Fatalf("P2 #2 expected account superseded abort after backoff wake, got %v", err)
	}
	if extEvicts.Load() != 0 {
		t.Fatalf("P2 #2 stale dial evoked externalEvictIdle %d times after replacement", extEvicts.Load())
	}
	p.mu.Lock()
	_, stillPresent := p.entries[ConvPoolKey{AuthID: "work.json", ConversationKey: "new-b"}]
	p.mu.Unlock()
	if !stillPresent {
		t.Fatal("P2 #2 stale dial evicted new account's idle entry on backoff wake")
	}

	// Atomic evictAllIdleForAccountForEpoch must refuse stale epoch=0 without touching epoch=1 entry.
	evicted, _, okEpoch := p.evictAllIdleForAccountForEpoch("work.json", 0, 0)
	if okEpoch || evicted != 0 {
		t.Fatalf("P2 #2 evictAllIdleForAccountForEpoch allowed stale eviction: evicted=%d ok=%v", evicted, okEpoch)
	}
	p.mu.Lock()
	_, stillPresent2 := p.entries[ConvPoolKey{AuthID: "work.json", ConversationKey: "new-b"}]
	p.mu.Unlock()
	if !stillPresent2 {
		t.Fatal("P2 #2 new account idle entry vanished after stale evictAllIdleForAccountForEpoch")
	}
}
