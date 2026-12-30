package scheduler

import (
	"context"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
)

func TestV0916RestorerExpiredSeqReplacedByUnsequencedUpdatesSticky(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	// [Auditor 3 P2-3] Same bindingKey: once seq=50 entry expires, an unsequenced (seq=0)
	// live binding MUST replace both restore[bk-1] and sticky[sk-1].
	s := New()
	_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider: auth.ProviderID, BindingKey: "bk-1", SessionKey: "sk-1",
		AuthID: "auth-old", Committed: true, Sequence: 50,
		ObservedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-1 * time.Hour),
	})
	_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider: auth.ProviderID, BindingKey: "bk-1", SessionKey: "sk-1",
		AuthID: "auth-new", Committed: true, Sequence: 0,
		ObservedAt: now, ExpiresAt: now.Add(2 * time.Hour),
	})
	resp, err := s.LookupSessionBindingRestore(ctx, abi.SessionBindingRestoreLookupRequest{
		Provider: auth.ProviderID, BindingKey: "bk-1", Now: now.Add(time.Minute),
	})
	if err != nil || !resp.Handled || resp.AuthID != "auth-new" {
		t.Fatalf("P2-3: expected Lookup to return auth-new, got resp=%+v err=%v", resp, err)
	}
	s.mu.Lock()
	se := s.sticky["sk-1"]
	s.mu.Unlock()
	if se == nil || se.authID != "auth-new" || se.sequence != 0 {
		t.Fatalf("P2-3: sticky[sk-1] stayed orphaned on expired auth-old: %+v", se)
	}

	// Cross bindingKey: expired bk-old (seq=80, auth-old) must not block a live unsequenced
	// bk-new (seq=0, auth-new) from taking over sticky[sk-2], while an UNEXPIRED seq=80
	// binding MUST continue blocking seq=0 takeover.
	s2 := New()
	_ = s2.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider: auth.ProviderID, BindingKey: "bk-old", SessionKey: "sk-2",
		AuthID: "auth-old", Committed: true, Sequence: 80,
		ObservedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-1 * time.Hour),
	})
	_ = s2.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider: auth.ProviderID, BindingKey: "bk-new", SessionKey: "sk-2",
		AuthID: "auth-new", Committed: true, Sequence: 0,
		ObservedAt: now, ExpiresAt: now.Add(2 * time.Hour),
	})
	s2.mu.Lock()
	se2 := s2.sticky["sk-2"]
	s2.mu.Unlock()
	if se2 == nil || se2.authID != "auth-new" {
		t.Fatalf("P2-3: cross-bindingKey unsequenced entry failed to replace expired sequenced sticky: %+v", se2)
	}

	// Unexpired sequenced entry still fences unsequenced cross-bindingKey overwrite.
	s3 := New()
	_ = s3.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider: auth.ProviderID, BindingKey: "bk-live", SessionKey: "sk-3",
		AuthID: "auth-hi", Committed: true, Sequence: 80,
		ObservedAt: now, ExpiresAt: now.Add(2 * time.Hour),
	})
	_ = s3.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider: auth.ProviderID, BindingKey: "bk-zero", SessionKey: "sk-3",
		AuthID: "auth-zero", Committed: true, Sequence: 0,
		ObservedAt: now.Add(time.Minute), ExpiresAt: now.Add(2 * time.Hour),
	})
	s3.mu.Lock()
	se3 := s3.sticky["sk-3"]
	s3.mu.Unlock()
	if se3 == nil || se3.authID != "auth-hi" || se3.sequence != 80 {
		t.Fatalf("P2-3: live sequenced sticky was overwritten by unsequenced entry: %+v", se3)
	}
}
