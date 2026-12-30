package scheduler

import (
	"context"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
)

func TestV099RestorerTimestampTombstonesAndStaleReleaseStickyGuards(t *testing.T) {
	ctx := context.Background()
	base := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)

	// [1] Release(T+20s, seq=0) before delayed Observe(T+10s, seq=0) must block resurrection.
	s1 := New()
	if err := s1.ReleaseSessionBindingRestore(ctx, abi.SessionBindingRestoreReleaseEvent{
		BindingKeys: []string{"bk-ts"},
		ReleasedAt:  base.Add(20 * time.Second),
	}); err != nil {
		t.Fatalf("release err: %v", err)
	}
	if err := s1.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:   auth.ProviderID,
		BindingKey: "bk-ts",
		SessionKey: "sk-ts",
		AuthID:     "auth-a",
		Committed:  true,
		ObservedAt: base.Add(10 * time.Second),
	}); err != nil {
		t.Fatalf("observe err: %v", err)
	}
	lk, _ := s1.LookupSessionBindingRestore(ctx, abi.SessionBindingRestoreLookupRequest{
		Provider:   auth.ProviderID,
		BindingKey: "bk-ts",
		Now:        base.Add(30 * time.Second),
	})
	if lk.Handled {
		t.Fatalf("delayed Observe resurrected binding released by newer timestamp tombstone: %+v", lk)
	}

	// [2] SessionKeys stale timestamp Release(T+5s, seq=0) must not roll back newer sticky binding.
	s2 := New()
	_ = s2.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:   auth.ProviderID,
		BindingKey: "bk-1",
		SessionKey: "sk-1",
		AuthID:     "auth-1",
		Committed:  true,
		ObservedAt: base.Add(20 * time.Second),
	})
	s2.mu.Lock()
	s2.sticky["sk-1"] = &stickyEntry{authID: "auth-2", lastUsed: base.Add(30 * time.Second)}
	s2.mu.Unlock()
	_ = s2.ReleaseSessionBindingRestore(ctx, abi.SessionBindingRestoreReleaseEvent{
		SessionKeys: []string{"sk-1"},
		ReleasedAt:  base.Add(5 * time.Second),
	})
	s2.mu.Lock()
	gotSK := s2.sticky["sk-1"]
	s2.mu.Unlock()
	if gotSK == nil || gotSK.authID != "auth-2" {
		t.Fatalf("stale SessionKeys timestamp release rolled back sticky to %+v", gotSK)
	}

	// [3] BindingKeys stale seq Release must not roll back newer sticky binding for auth-2.
	s3 := New()
	_ = s3.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:   auth.ProviderID,
		BindingKey: "bk-2",
		SessionKey: "sk-2",
		AuthID:     "auth-1",
		Committed:  true,
		Sequence:   10,
		ObservedAt: base.Add(10 * time.Second),
	})
	s3.mu.Lock()
	s3.sticky["sk-2"] = &stickyEntry{authID: "auth-2", lastUsed: base.Add(20 * time.Second)}
	s3.mu.Unlock()
	_ = s3.ReleaseSessionBindingRestore(ctx, abi.SessionBindingRestoreReleaseEvent{
		BindingKeys: []string{"bk-2"},
		AuthID:      "auth-2",
		Sequence:    5,
		ReleasedAt:  base.Add(5 * time.Second),
	})
	s3.mu.Lock()
	gotSK3 := s3.sticky["sk-2"]
	s3.mu.Unlock()
	if gotSK3 == nil || gotSK3.authID != "auth-2" {
		t.Fatalf("stale BindingKeys release rolled back sticky to %+v", gotSK3)
	}
}
