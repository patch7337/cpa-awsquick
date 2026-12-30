package scheduler

import (
	"context"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
)

func TestV097RestorerRecordsTombstoneEvenWhenHigherSeqExists(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	s := New()

	// Seed a newer binding (seq=10) on auth-b for sk-1.
	_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:    auth.ProviderID,
		AuthID:      "auth-b",
		BindingKey:  "bk-b-10",
		SessionKey:  "sk-1",
		Committed:   true,
		ObservedAt:  now.Add(10 * time.Second),
		Sequence:    10,
		AffinityTTL: time.Hour,
	})

	// Release auth-a at seq=5 (lower than auth-b's seq=10 -> skippedStaleSeq=true).
	// Must STILL record releasedSessionAuthSeq[sk-1|auth-a]=5 so a delayed Observe for auth-a
	// at seq=4 cannot resurrect auth-a.
	_ = s.ReleaseSessionBindingRestore(ctx, abi.SessionBindingRestoreReleaseEvent{
		AuthID:      "auth-a",
		SessionKeys: []string{"sk-1"},
		Sequence:    5,
	})

	_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:    auth.ProviderID,
		AuthID:      "auth-a",
		BindingKey:  "bk-a-4",
		SessionKey:  "sk-1",
		Committed:   true,
		ObservedAt:  now.Add(4 * time.Second),
		Sequence:    4,
		AffinityTTL: time.Hour,
	})

	s.mu.Lock()
	_, resurrected := s.restore["bk-a-4"]
	_, keptB := s.restore["bk-b-10"]
	s.mu.Unlock()
	if resurrected {
		t.Fatal("stale Observe for auth-a at seq=4 resurrected binding despite release at seq=5")
	}
	if !keptB {
		t.Fatal("expected auth-b binding at seq=10 preserved")
	}

	// Global release at seq=5 while seq=10 exists must also record releasedSessionSeq[sk-1]=5.
	_ = s.ReleaseSessionBindingRestore(ctx, abi.SessionBindingRestoreReleaseEvent{
		SessionKeys: []string{"sk-1"},
		Sequence:    5,
	})
	_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:    auth.ProviderID,
		AuthID:      "auth-c",
		BindingKey:  "bk-c-3",
		SessionKey:  "sk-1",
		Committed:   true,
		ObservedAt:  now.Add(3 * time.Second),
		Sequence:    3,
		AffinityTTL: time.Hour,
	})
	s.mu.Lock()
	_, resurrectedC := s.restore["bk-c-3"]
	_, keptBAfterGlobal := s.restore["bk-b-10"]
	s.mu.Unlock()
	if resurrectedC {
		t.Fatal("stale Observe for auth-c at seq=3 resurrected binding despite global release at seq=5")
	}
	if !keptBAfterGlobal {
		t.Fatal("expected auth-b binding at seq=10 preserved across stale global release")
	}
}
