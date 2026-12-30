package scheduler

import (
	"context"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
)

func TestV0917RestorerPickGuardAndMixedSeqReconcile(t *testing.T) {
	ctx := context.Background()
	base := time.Now().UTC().Truncate(time.Second)

	// [Auditor 3 #3] Late expired replacement event (now=base) MUST NOT roll back
	// live Scheduler.Pick sticky entry updated at base+10m.
	s1 := New()
	_ = s1.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider: auth.ProviderID, BindingKey: "bk-1", SessionKey: "sk-1",
		AuthID: "auth-old", Committed: true, Sequence: 50,
		ObservedAt: base.Add(-2 * time.Hour), ExpiresAt: base.Add(-time.Hour),
	})
	s1.mu.Lock()
	s1.sticky["sk-1"] = &stickyEntry{authID: "auth-old", lastUsed: base.Add(10 * time.Minute), sequence: 50}
	s1.mu.Unlock()
	_ = s1.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider: auth.ProviderID, BindingKey: "bk-1", SessionKey: "sk-1",
		AuthID: "auth-new", Committed: true, Sequence: 0,
		ObservedAt: base, ExpiresAt: base.Add(2 * time.Hour),
	})
	s1.mu.Lock()
	got1 := s1.sticky["sk-1"]
	s1.mu.Unlock()
	if got1 == nil || got1.authID != "auth-old" || got1.sequence != 50 {
		t.Fatalf("#3: late expired replacement rolled back live Pick sticky: %+v", got1)
	}

	// [Auditor 3 #4] When high-seq bk-hi (seq=50, auth-a) expires while bk-other (seq=30, auth-c)
	// stays alive, replacing bk-hi with unsequenced auth-b must reconcile sticky to auth-c (seq=30),
	// even if auth-a also holds an unsequenced live entry.
	s2 := New()
	_ = s2.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider: auth.ProviderID, BindingKey: "bk-other", SessionKey: "sk-2",
		AuthID: "auth-c", Committed: true, Sequence: 30,
		ObservedAt: base.Add(-2 * time.Hour), ExpiresAt: base.Add(4 * time.Hour),
	})
	_ = s2.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider: auth.ProviderID, BindingKey: "bk-a-zero", SessionKey: "sk-2",
		AuthID: "auth-a", Committed: true, Sequence: 0,
		ObservedAt: base.Add(-90 * time.Minute), ExpiresAt: base.Add(4 * time.Hour),
	})
	_ = s2.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider: auth.ProviderID, BindingKey: "bk-hi", SessionKey: "sk-2",
		AuthID: "auth-a", Committed: true, Sequence: 50,
		ObservedAt: base.Add(-2 * time.Hour), ExpiresAt: base.Add(-time.Hour),
	})
	_ = s2.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider: auth.ProviderID, BindingKey: "bk-hi", SessionKey: "sk-2",
		AuthID: "auth-b", Committed: true, Sequence: 0,
		ObservedAt: base, ExpiresAt: base.Add(4 * time.Hour),
	})
	s2.mu.Lock()
	got2 := s2.sticky["sk-2"]
	s2.mu.Unlock()
	if got2 == nil || got2.authID != "auth-c" || got2.sequence != 30 {
		t.Fatalf("#4: expected sticky reconciled to surviving auth-c (seq=30), got %+v", got2)
	}
}
