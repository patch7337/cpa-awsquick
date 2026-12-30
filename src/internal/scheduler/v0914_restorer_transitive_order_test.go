package scheduler

import (
	"context"
	"math/rand"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
)

func TestV0914RestorerTransitiveOrderAndUnsequencedFence(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	// [Auditor 3 P2-2] Mixed seq==0 (newer timestamp) and seq>0 entries MUST always pick
	// highest seq>0 deterministically regardless of map iteration / insertion order.
	entries := []abi.SessionBindingRestoreEvent{
		{
			Provider: auth.ProviderID, BindingKey: "bk-unseq", SessionKey: "sk-ord",
			AuthID: "auth-unseq", Committed: true, Sequence: 0,
			ObservedAt: now.Add(30 * time.Minute), ExpiresAt: now.Add(2 * time.Hour),
		},
		{
			Provider: auth.ProviderID, BindingKey: "bk-seq-10", SessionKey: "sk-ord",
			AuthID: "auth-seq-10", Committed: true, Sequence: 10,
			ObservedAt: now.Add(5 * time.Minute), ExpiresAt: now.Add(2 * time.Hour),
		},
		{
			Provider: auth.ProviderID, BindingKey: "bk-seq-20", SessionKey: "sk-ord",
			AuthID: "auth-seq-20", Committed: true, Sequence: 20,
			ObservedAt: now, ExpiresAt: now.Add(2 * time.Hour),
		},
		{
			Provider: auth.ProviderID, BindingKey: "bk-owner", SessionKey: "sk-ord",
			AuthID: "auth-owner", Committed: true, Sequence: 30,
			ObservedAt: now.Add(1 * time.Minute), ExpiresAt: now.Add(2 * time.Hour),
		},
	}

	rng := rand.New(rand.NewSource(42))
	for iter := 0; iter < 200; iter++ {
		s := New()
		perm := rng.Perm(len(entries))
		for _, idx := range perm {
			_ = s.ObserveSessionBindingRestore(ctx, entries[idx])
		}
		// Force sticky owner to bk-owner (seq=30) so ReleaseSessionBindingRestore exercises
		// reconcileStickyForKeyAtLocked -> restoreEntryBetter across all insertion permutations.
		s.mu.Lock()
		s.sticky["sk-ord"] = &stickyEntry{authID: "auth-owner", lastUsed: now.Add(1 * time.Minute), sequence: 30}
		s.mu.Unlock()
		_ = s.ReleaseSessionBindingRestore(ctx, abi.SessionBindingRestoreReleaseEvent{
			BindingKeys: []string{"bk-owner"},
			Sequence:    35,
			ReleasedAt:  now.Add(40 * time.Minute),
		})
		s.mu.Lock()
		got := s.sticky["sk-ord"]
		s.mu.Unlock()
		if got == nil || got.authID != "auth-seq-20" || got.sequence != 20 {
			t.Fatalf("P2-2 iter=%d: expected deterministic auth-seq-20 (seq=20), got %+v", iter, got)
		}
	}

	// Unsequenced ev.Sequence==0 MUST NOT overwrite a live sequenced sticky commitment.
	s2 := New()
	_ = s2.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider: auth.ProviderID, BindingKey: "bk-hi", SessionKey: "sk-fence",
		AuthID: "auth-hi", Committed: true, Sequence: 50,
		ObservedAt: now, ExpiresAt: now.Add(2 * time.Hour),
	})
	_ = s2.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider: auth.ProviderID, BindingKey: "bk-zero", SessionKey: "sk-fence",
		AuthID: "auth-zero", Committed: true, Sequence: 0,
		ObservedAt: now.Add(10 * time.Minute), ExpiresAt: now.Add(2 * time.Hour),
	})
	s2.mu.Lock()
	got2 := s2.sticky["sk-fence"]
	s2.mu.Unlock()
	if got2 == nil || got2.authID != "auth-hi" || got2.sequence != 50 {
		t.Fatalf("P2-2: unsequenced event overwrote sequenced sticky owner: %+v", got2)
	}
}
