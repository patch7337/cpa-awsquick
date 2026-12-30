package transport

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func TestV0914WaitingDialProtectsAccountEpochFromPruning(t *testing.T) {
	p := NewPool(nil)
	defer p.CloseAll()

	// Seed a long dial backoff on target account so dialWithBackoff sleeps while holding waitingDials.
	p.mu.Lock()
	p.nextDialAllowed["target-acct"] = time.Now().Add(200 * time.Millisecond)
	p.accountEpoch["target-acct"] = 7
	p.mu.Unlock()

	errCh := make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	go func() {
		_, err := p.dialWithBackoff(ctx, AuthSnapshot{AuthID: "target-acct"}, config.Config{}, nil)
		errCh <- err
	}()

	// Wait until waitingDials["target-acct"] > 0.
	deadline := time.Now().Add(time.Second)
	for {
		p.mu.Lock()
		w := p.waitingDials["target-acct"]
		p.mu.Unlock()
		if w > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("P2-3: waitingDials was never incremented during backoff sleep")
		}
		time.Sleep(time.Millisecond)
	}

	// Churn >4100 other account epochs to force pruning; target-acct MUST stay protected!
	for i := 0; i < 4200; i++ {
		_ = p.DropAccountIdle(fmt.Sprintf("other-%d", i))
	}
	p.mu.Lock()
	ep := p.accountEpoch["target-acct"]
	leLen := len(p.lineageEpoch)
	p.mu.Unlock()
	if ep != 7 {
		t.Fatalf("P2-3: waiting dial's accountEpoch was pruned during backoff sleep: got %d, want 7", ep)
	}
	if leLen > 4096 {
		t.Fatalf("P2-3: lineageEpoch exceeded bound 4096: got %d", leLen)
	}

	<-errCh

	// Verify waitingDials returned to 0 and ResetLineageEpochIfIdle cleans idle entries.
	p.mu.Lock()
	wAfter := p.waitingDials["target-acct"]
	p.lineageEpoch["target-acct"] = 3
	p.mu.Unlock()
	if wAfter != 0 {
		t.Fatalf("P2-3: waitingDials leaked after ctx cancel: %d", wAfter)
	}
	p.ResetLineageEpochIfIdle("target-acct", 10, nil)
	p.mu.Lock()
	_, hasLE := p.lineageEpoch["target-acct"]
	aeKept := p.accountEpoch["target-acct"]
	p.mu.Unlock()
	if hasLE || aeKept != 7 {
		t.Fatalf("P2-3: ResetLineageEpochIfIdle unexpected state: hasLE=%v aeKept=%d (want false, 7)", hasLE, aeKept)
	}
}
