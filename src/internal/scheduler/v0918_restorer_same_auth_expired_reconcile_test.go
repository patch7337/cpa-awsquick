package scheduler

import (
	"context"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
)

func TestV0918RestorerSameAuthExpiredSeqReconcilesToLiveLowerSeq(t *testing.T) {
	ctx := context.Background()
	base := time.Now().UTC().Truncate(time.Second)

	s := New()
	_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider: auth.ProviderID, BindingKey: "bk-other", SessionKey: "sk-1",
		AuthID: "auth-c", Committed: true, Sequence: 30,
		ObservedAt: base.Add(-2 * time.Hour), ExpiresAt: base.Add(4 * time.Hour),
	})
	_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider: auth.ProviderID, BindingKey: "bk-hi", SessionKey: "sk-1",
		AuthID: "auth-a", Committed: true, Sequence: 50,
		ObservedAt: base.Add(-2 * time.Hour), ExpiresAt: base.Add(-time.Hour),
	})
	// Same authID (auth-a) replaces expired seq=50 with seq=0 while auth-c (seq=30) stays alive.
	_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider: auth.ProviderID, BindingKey: "bk-hi", SessionKey: "sk-1",
		AuthID: "auth-a", Committed: true, Sequence: 0,
		ObservedAt: base, ExpiresAt: base.Add(4 * time.Hour),
	})
	s.mu.Lock()
	got := s.sticky["sk-1"]
	s.mu.Unlock()
	if got == nil || got.authID != "auth-c" || got.sequence != 30 {
		t.Fatalf("P2: expected sticky reconciled to live auth-c (seq=30), got %+v", got)
	}
}
