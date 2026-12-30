package scheduler

import (
	"context"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
)

func TestV0912RestorerDelayedLowerSeqAfterStickyExpiryAndClockSkew(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	// 1. After s.sticky[sk] expires (or is evicted), a delayed lower-sequence Observe MUST NOT overwrite
	// sticky when a higher-sequence unexpired restore entry still exists in restoreBySession[sk].
	s1 := New()
	_ = s1.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:   auth.ProviderID,
		BindingKey: "bk-high",
		SessionKey: "sk-1",
		AuthID:     "auth-high",
		Committed:  true,
		Sequence:   50,
		ObservedAt: now,
		ExpiresAt:  now.Add(12 * time.Hour),
	})
	s1.mu.Lock()
	delete(s1.sticky, "sk-1") // simulate 6h sticky TTL expiry / LRU eviction
	s1.mu.Unlock()

	_ = s1.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:   auth.ProviderID,
		BindingKey: "bk-low",
		SessionKey: "sk-1",
		AuthID:     "auth-low",
		Committed:  true,
		Sequence:   10,
		ObservedAt: now.Add(time.Minute),
		ExpiresAt:  now.Add(12 * time.Hour),
	})
	s1.mu.Lock()
	got1 := s1.sticky["sk-1"]
	s1.mu.Unlock()
	if got1 != nil && got1.authID == "auth-low" {
		t.Fatalf("delayed lower-seq Observe recreated sticky after expiry: %+v", got1)
	}

	// 2. Clock-skewed cross-account event with lower sequence (10) and later timestamp MUST NOT override
	// higher-sequence owner (50).
	s2 := New()
	_ = s2.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:   auth.ProviderID,
		BindingKey: "bk-1",
		SessionKey: "sk-2",
		AuthID:     "auth-new",
		Committed:  true,
		Sequence:   50,
		ObservedAt: now,
		ExpiresAt:  now.Add(time.Hour),
	})
	_ = s2.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:     auth.ProviderID,
		BindingKey:   "bk-2",
		SessionKey:   "sk-2",
		AuthID:       "auth-skew",
		Committed:    true,
		CrossAccount: true,
		Sequence:     10,
		ObservedAt:   now.Add(5 * time.Minute),
		ExpiresAt:    now.Add(time.Hour),
	})
	s2.mu.Lock()
	got2 := s2.sticky["sk-2"]
	s2.mu.Unlock()
	if got2 == nil || got2.authID != "auth-new" || got2.sequence != 50 {
		t.Fatalf("clock-skewed lower-seq cross-account Observe overrode higher-seq owner: %+v", got2)
	}
}
