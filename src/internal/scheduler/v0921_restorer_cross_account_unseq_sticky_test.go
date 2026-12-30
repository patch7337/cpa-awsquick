package scheduler

import (
	"context"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
)

func TestV0921RestorerCrossAccountUnseqCannotRollbackOrderedSticky(t *testing.T) {
	ctx := context.Background()
	base := time.Now().UTC().Truncate(time.Second)

	s := New()
	_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider: auth.ProviderID, BindingKey: "bk-1", SessionKey: "sk-1",
		AuthID: "auth-1", Committed: true, Sequence: 50,
		ObservedAt: base.Add(-2 * time.Hour), ExpiresAt: base.Add(-time.Hour),
	})
	// Refresh ordered sticky via live activity timestamp.
	s.mu.Lock()
	s.sticky["sk-1"] = &stickyEntry{authID: "auth-1", lastUsed: base.Add(10 * time.Minute), sequence: 50}
	s.mu.Unlock()

	_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider: auth.ProviderID, BindingKey: "bk-2", SessionKey: "sk-1",
		AuthID: "auth-2", Committed: true, CrossAccount: true, Sequence: 0,
		ObservedAt: base, ExpiresAt: base.Add(time.Hour),
	})
	s.mu.Lock()
	got := s.sticky["sk-1"]
	s.mu.Unlock()
	if got == nil || got.authID != "auth-1" || got.sequence != 50 {
		t.Fatalf("P2 #4 unsequenced CrossAccount rolled back ordered sticky: %+v", got)
	}
}
