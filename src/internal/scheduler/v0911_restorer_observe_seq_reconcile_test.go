package scheduler

import (
	"context"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
)

func TestV0911RestorerObserveSequenceAndLivePickReconcile(t *testing.T) {
	ctx := context.Background()
	base := time.Date(2026, 12, 26, 1, 0, 0, 0, time.UTC)

	// [Auditor 3 P2-1] Lower-sequence out-of-order Observe across distinct BindingKeys must NOT overwrite sticky.
	s1 := New()
	_ = s1.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:   auth.ProviderID,
		BindingKey: "bk-2",
		SessionKey: "sk-1",
		AuthID:     "auth-2",
		Committed:  true,
		Sequence:   20,
		ObservedAt: base.Add(10 * time.Second),
	})
	_ = s1.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:   auth.ProviderID,
		BindingKey: "bk-1",
		SessionKey: "sk-1",
		AuthID:     "auth-1",
		Committed:  true,
		Sequence:   10,
		ObservedAt: base.Add(11 * time.Second),
	})
	s1.mu.Lock()
	got1 := s1.sticky["sk-1"]
	s1.mu.Unlock()
	if got1 == nil || got1.authID != "auth-2" || got1.sequence != 20 {
		t.Fatalf("P2-1: out-of-order lower-seq Observe overwrote sticky: %+v", got1)
	}

	// [Auditor 3 P2-2] Delayed account-switching Observe must NOT wipe newer live Pick sticky on prevSessionKey.
	s2 := New()
	_ = s2.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:   auth.ProviderID,
		BindingKey: "bk-1",
		SessionKey: "sk-old",
		AuthID:     "auth-1",
		Committed:  true,
		Sequence:   10,
		ObservedAt: base.Add(10 * time.Second),
	})
	s2.mu.Lock()
	s2.sticky["sk-old"] = &stickyEntry{authID: "auth-1", lastUsed: base.Add(20 * time.Second), sequence: 0}
	s2.mu.Unlock()
	_ = s2.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:   auth.ProviderID,
		BindingKey: "bk-1",
		SessionKey: "sk-new",
		AuthID:     "auth-2",
		Committed:  true,
		Sequence:   12,
		ObservedAt: base.Add(12 * time.Second),
	})
	s2.mu.Lock()
	got2 := s2.sticky["sk-old"]
	s2.mu.Unlock()
	if got2 == nil || got2.authID != "auth-1" {
		t.Fatalf("P2-2: delayed account-switch Observe wiped newer live Pick sticky: %+v", got2)
	}
}
