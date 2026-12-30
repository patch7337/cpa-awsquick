package transport

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func TestV0922EpochZeroFailureFenceAndLimitEvictionSkip(t *testing.T) {
	// Part 1: Fresh Pool starts at acctEpoch == 0; DropAccountIdle bumps 0 -> 1.
	// A stale failure captured at acctEpoch == 0 MUST NOT poison dialAttempts/backoff.
	p1 := NewPool(nil)
	defer p1.CloseAll()
	p1.DropAccountIdle("auth-1")
	p1.recordFailureForEpoch("auth-1", true, 0, 0, errors.New("dial timeout"))
	p1.mu.Lock()
	attempts1 := p1.dialAttempts["auth-1"]
	_, hasBackoff1 := p1.nextDialAllowed["auth-1"]
	p1.mu.Unlock()
	if attempts1 != 0 || hasBackoff1 {
		t.Fatalf("P2 #1 stale acctEpoch=0 failure poisoned account after 0->1 bump: attempts=%d backoff=%v", attempts1, hasBackoff1)
	}
	// Active epoch=1 failure DOES record backoff.
	p1.recordFailureForEpoch("auth-1", true, 1, 0, errors.New("dial timeout"))
	p1.mu.Lock()
	attemptsActive := p1.dialAttempts["auth-1"]
	p1.mu.Unlock()
	if attemptsActive != 1 {
		t.Fatalf("P2 #1 expected active epoch=1 failure recorded (1), got %d", attemptsActive)
	}

	// Part 2: In-flight dial starts at acctEpoch=0; server bumps epoch 0->1 and returns LimitExceededException.
	// Stale dial MUST NOT invoke externalEvictIdle, retry Dial, or record dialAttempts/backoff.
	p2 := NewPool(nil)
	defer p2.CloseAll()
	var (
		dialHits   atomic.Int32
		evictCalls atomic.Int32
	)
	p2.SetExternalPoolCoordinator(
		func(_ string) int { return 1 },
		func(_ string) int {
			evictCalls.Add(1)
			return 1
		},
	)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if dialHits.Add(1) == 1 {
			p2.DropAccountIdle("auth-limit")
		}
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"message":"LimitExceededException: too many connections"}`))
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	host := strings.TrimPrefix(srv.URL, "https://")
	_, err := p2.dialWithBackoff(context.Background(), AuthSnapshot{
		AuthID:   "auth-limit",
		WSHost:   host,
		IDToken:  "tok-placeholder",
		Provider: "social",
	}, cfg, nil)
	if err == nil {
		t.Fatal("P2 #1 expected handshake error on LimitExceededException")
	}
	if evictCalls.Load() != 0 {
		t.Fatalf("P2 #1 stale dial evicted new account's external sessions: %d calls", evictCalls.Load())
	}
	if dialHits.Load() != 1 {
		t.Fatalf("P2 #1 stale dial retried after account replacement: %d dial hits", dialHits.Load())
	}
	p2.mu.Lock()
	attempts2 := p2.dialAttempts["auth-limit"]
	_, hasBackoff2 := p2.nextDialAllowed["auth-limit"]
	p2.mu.Unlock()
	if attempts2 != 0 || hasBackoff2 {
		t.Fatalf("P2 #1 stale LimitExceededException poisoned replaced account: attempts=%d backoff=%v", attempts2, hasBackoff2)
	}
}
