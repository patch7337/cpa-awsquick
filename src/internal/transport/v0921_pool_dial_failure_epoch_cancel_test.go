package transport

import (
	"context"
	"errors"
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func TestV0921PoolDialFailureEpochFenceAndCancelExclusion(t *testing.T) {
	p := NewPool(nil)
	defer p.CloseAll()

	// Stale epoch failure MUST NOT record dialAttempts or backoff on replaced account.
	p.mu.Lock()
	p.accountEpoch["work.json"] = 2
	p.lineageEpoch["work.json"] = 2
	p.mu.Unlock()
	p.recordFailureForEpoch("work.json", true, 1, 1, errors.New("dial timeout"))
	p.mu.Lock()
	attempts := p.dialAttempts["work.json"]
	_, hasBackoff := p.nextDialAllowed["work.json"]
	p.mu.Unlock()
	if attempts != 0 || hasBackoff {
		t.Fatalf("P2 #3 stale failure poisoned replaced account: attempts=%d backoff=%v", attempts, hasBackoff)
	}

	// Active failure DOES record backoff.
	p.recordFailureForEpoch("work.json", true, 2, 2, errors.New("dial timeout"))
	p.mu.Lock()
	attempts = p.dialAttempts["work.json"]
	p.mu.Unlock()
	if attempts != 1 {
		t.Fatalf("P2 #3 expected active failure recorded (1), got %d", attempts)
	}

	// Canceled dial context MUST NOT advance dialAttempts.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := p.dialWithBackoff(ctx, AuthSnapshot{AuthID: "work.json", AccountEpoch: 2}, config.Default(), nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("P2 #3 expected context.Canceled, got %v", err)
	}
	p.mu.Lock()
	attemptsAfterCancel := p.dialAttempts["work.json"]
	p.mu.Unlock()
	if attemptsAfterCancel != 1 {
		t.Fatalf("P2 #3 canceled dial polluted dialAttempts: got %d want 1", attemptsAfterCancel)
	}
}
