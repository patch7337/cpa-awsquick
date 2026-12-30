package scheduler

import (
	"context"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
)

func TestV098RestorerBindingKeysTombstoneStickyAndTimestampOrder(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	s := New()

	// [3.5a] Global BindingKeys release at seq=5 while seq=10 exists must still record releasedSeq[bk]=5
	// so once seq=10 is later released at seq=12, a delayed Observe at seq=4 cannot resurrect bk-1.
	_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:    auth.ProviderID,
		AuthID:      "auth-b",
		BindingKey:  "bk-1",
		SessionKey:  "sk-1",
		Committed:   true,
		ObservedAt:  now.Add(10 * time.Second),
		Sequence:    10,
		AffinityTTL: time.Hour,
	})
	_ = s.ReleaseSessionBindingRestore(ctx, abi.SessionBindingRestoreReleaseEvent{
		BindingKeys: []string{"bk-1"},
		Sequence:    5,
	})
	_ = s.ReleaseSessionBindingRestore(ctx, abi.SessionBindingRestoreReleaseEvent{
		AuthID:   "auth-b",
		Sequence: 12,
	})
	_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:    auth.ProviderID,
		AuthID:      "auth-a",
		BindingKey:  "bk-1",
		SessionKey:  "sk-1",
		Committed:   true,
		ObservedAt:  now.Add(4 * time.Second),
		Sequence:    4,
		AffinityTTL: time.Hour,
	})
	s.mu.Lock()
	_, resurrected := s.restore["bk-1"]
	s.mu.Unlock()
	if resurrected {
		t.Fatal("stale Observe seq=4 resurrected bk-1 after BindingKeys release at seq=5")
	}

	// [3.5b] BindingKeys release for auth-a when restore[bk-2] belongs to auth-b reconciles sticky[sk-2].
	s2 := New()
	_ = s2.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:    auth.ProviderID,
		AuthID:      "auth-b",
		BindingKey:  "bk-2",
		SessionKey:  "sk-2",
		Committed:   true,
		ObservedAt:  now,
		Sequence:    1,
		AffinityTTL: time.Hour,
	})
	s2.mu.Lock()
	s2.sticky["sk-2"] = &stickyEntry{authID: "auth-a", lastUsed: now.Add(time.Minute)}
	s2.mu.Unlock()
	_ = s2.ReleaseSessionBindingRestore(ctx, abi.SessionBindingRestoreReleaseEvent{
		BindingKeys: []string{"bk-2"},
		AuthID:      "auth-a",
		Sequence:    2,
	})
	s2.mu.Lock()
	gotSticky := s2.sticky["sk-2"]
	s2.mu.Unlock()
	if gotSticky == nil || gotSticky.authID != "auth-b" {
		t.Fatalf("expected sticky[sk-2] reconciled to auth-b, got %+v", gotSticky)
	}

	// [3.5c] Sequence==0 honors ObservedAt and ReleasedAt timestamp ordering.
	_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:    auth.ProviderID,
		AuthID:      "auth-new",
		BindingKey:  "bk-ts",
		SessionKey:  "sk-ts",
		Committed:   true,
		ObservedAt:  now.Add(20 * time.Second),
		AffinityTTL: time.Hour,
	})
	_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:    auth.ProviderID,
		AuthID:      "auth-old",
		BindingKey:  "bk-ts",
		SessionKey:  "sk-ts",
		Committed:   true,
		ObservedAt:  now.Add(5 * time.Second),
		AffinityTTL: time.Hour,
	})
	_ = s.ReleaseSessionBindingRestore(ctx, abi.SessionBindingRestoreReleaseEvent{
		BindingKeys: []string{"bk-ts"},
		ReleasedAt:  now.Add(10 * time.Second),
	})
	s.mu.Lock()
	entTS := s.restore["bk-ts"]
	s.mu.Unlock()
	if entTS == nil || entTS.authID != "auth-new" {
		t.Fatalf("expected Sequence==0 older Observe/Release ignored and auth-new kept, got %+v", entTS)
	}
}
