package transport

import (
	"testing"
	"time"
)

func TestV0924PoolEvictIdleAfterDropAccountEpoch(t *testing.T) {
	p := NewPool(nil)
	defer p.CloseAll()

	// Increment accountEpoch 0 -> 1 via DropAccountIdle.
	p.DropAccountIdle("acct-v0924")
	p.mu.Lock()
	ep := p.accountEpoch["acct-v0924"]
	p.mu.Unlock()
	if ep != 1 {
		t.Fatalf("expected accountEpoch=1 after DropAccountIdle, got %d", ep)
	}

	// Register a fresh idle connection under the new account epoch.
	fresh := &Conn{stopCh: make(chan struct{})}
	p.mu.Lock()
	p.entries[ConvPoolKey{AuthID: "acct-v0924", ConversationKey: "conv-1"}] = &poolEntry{
		key:      ConvPoolKey{AuthID: "acct-v0924", ConversationKey: "conv-1"},
		conn:     fresh,
		inUse:    false,
		lastUsed: time.Now(),
	}
	p.mu.Unlock()

	// Stale-epoch eviction must still fail closed.
	evStale, _, okStale := p.evictAllIdleForAccountForEpoch("acct-v0924", 0, 0)
	if okStale || evStale != 0 {
		t.Fatalf("expected stale epoch eviction rejected, got evicted=%d ok=%v", evStale, okStale)
	}

	// Unconditional EvictIdleForAccount (checkEpoch=false) MUST evict the idle entry even when accountEpoch > 0.
	evicted, active := p.evictAllIdleForAccount("acct-v0924")
	if evicted != 1 || active != 0 {
		t.Fatalf("P1-1 expected EvictIdleForAccount to evict 1 idle conn after DropAccountIdle, got evicted=%d active=%d", evicted, active)
	}
}
