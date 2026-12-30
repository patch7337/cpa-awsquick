package scheduler

import (
	"context"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
)

func TestV0913RestorerSeqPrecedenceAndExpiryReconcile(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	// [Auditor 3 P2-1a] Higher-sequence cross-account event MUST beat lower-sequence clock-skewed owner.
	s1 := New()
	_ = s1.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:   auth.ProviderID,
		BindingKey: "bk-old",
		SessionKey: "sk-1",
		AuthID:     "auth-old",
		Committed:  true,
		Sequence:   10,
		ObservedAt: now.Add(5 * time.Minute),
		ExpiresAt:  now.Add(time.Hour),
	})
	_ = s1.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:     auth.ProviderID,
		BindingKey:   "bk-new",
		SessionKey:   "sk-1",
		AuthID:       "auth-new",
		Committed:    true,
		CrossAccount: true,
		Sequence:     50,
		ObservedAt:   now,
		ExpiresAt:    now.Add(time.Hour),
	})
	s1.mu.Lock()
	got1 := s1.sticky["sk-1"]
	s1.mu.Unlock()
	if got1 == nil || got1.authID != "auth-new" || got1.sequence != 50 {
		t.Fatalf("P2-1a: clock-skewed lower-seq owner blocked higher-seq cross-account event: %+v", got1)
	}

	// [Auditor 3 P2-1b] Future-skewed lower-seq event MUST NOT treat live higher-seq entry as expired.
	s2 := New()
	_ = s2.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:   auth.ProviderID,
		BindingKey: "bk-high",
		SessionKey: "sk-2",
		AuthID:     "auth-high",
		Committed:  true,
		Sequence:   50,
		ObservedAt: now,
		ExpiresAt:  now.Add(2 * time.Hour),
	})
	_ = s2.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:   auth.ProviderID,
		BindingKey: "bk-skew-low",
		SessionKey: "sk-2",
		AuthID:     "auth-low",
		Committed:  true,
		Sequence:   10,
		ObservedAt: now.Add(10 * time.Hour),
		ExpiresAt:  now.Add(12 * time.Hour),
	})
	s2.mu.Lock()
	got2 := s2.sticky["sk-2"]
	s2.mu.Unlock()
	if got2 == nil || got2.authID != "auth-high" || got2.sequence != 50 {
		t.Fatalf("P2-1b: future-skewed lower-seq event bypassed live higher-seq entry: %+v", got2)
	}

	// [Auditor 3 P2-2] reconcileStickyForKeyAtLocked MUST skip expired entries and prefer higher sequence.
	s3 := New()
	_ = s3.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:   auth.ProviderID,
		BindingKey: "bk-exp",
		SessionKey: "sk-3",
		AuthID:     "auth-exp",
		Committed:  true,
		Sequence:   10,
		ObservedAt: now,
		ExpiresAt:  now.Add(time.Hour),
	})
	_ = s3.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:   auth.ProviderID,
		BindingKey: "bk-live",
		SessionKey: "sk-3",
		AuthID:     "auth-live",
		Committed:  true,
		Sequence:   20,
		ObservedAt: now.Add(5 * time.Minute),
		ExpiresAt:  now.Add(2 * time.Hour),
	})
	_ = s3.ReleaseSessionBindingRestore(ctx, abi.SessionBindingRestoreReleaseEvent{
		BindingKeys: []string{"bk-live"},
		Sequence:    25,
		ReleasedAt:  now.Add(90 * time.Minute),
	})
	s3.mu.Lock()
	got3 := s3.sticky["sk-3"]
	s3.mu.Unlock()
	if got3 != nil {
		t.Fatalf("P2-2: reconcileStickyForKeyAtLocked resurrected expired auth-exp: %+v", got3)
	}
}
