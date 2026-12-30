package scheduler

import (
	"context"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
)

func TestV0919RestorerUnseqCrossAccountReconcilesSharedKey(t *testing.T) {
	ctx := context.Background()
	base := time.Now().UTC().Truncate(time.Second)

	s := New()
	_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider: auth.ProviderID, BindingKey: "bk-2", SessionKey: "sk-shared",
		AuthID: "auth-2", Committed: true, Sequence: 8,
		ObservedAt: base.Add(-2 * time.Minute), ExpiresAt: base.Add(time.Hour),
	})
	_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider: auth.ProviderID, BindingKey: "bk-1", SessionKey: "sk-shared",
		AuthID: "auth-1", Committed: true, Sequence: 10,
		ObservedAt: base.Add(-2 * time.Hour), ExpiresAt: base.Add(-time.Hour),
	})
	// Unsequenced cross-account move of bk-1 (after its seq=10 entry expired) from auth-1
	// to auth-3 MUST reconcile sticky away from auth-1 to live auth-2 (seq=8), even when
	// sk-shared still holds a higher-seq entry from another binding or sticky.
	_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider: auth.ProviderID, BindingKey: "bk-1", SessionKey: "sk-new",
		AuthID: "auth-3", Committed: true, CrossAccount: true, Sequence: 0,
		ObservedAt: base, ExpiresAt: base.Add(time.Hour),
	})
	s.mu.Lock()
	got := s.sticky["sk-shared"]
	s.mu.Unlock()
	if got == nil || got.authID != "auth-2" || got.sequence != 8 {
		t.Fatalf("P2: expected sticky on sk-shared reconciled to live auth-2 (seq=8), got %+v", got)
	}
}
