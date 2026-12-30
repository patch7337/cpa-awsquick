package scheduler

import (
	"context"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
)

func TestV0915RestorerSameBindingKeyRejectsUnsequencedDowngrade(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)

	s := New()
	_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider: auth.ProviderID, BindingKey: "bk-1", SessionKey: "sk-1",
		AuthID: "auth-a", Committed: true, Sequence: 50,
		ObservedAt: now, ExpiresAt: now.Add(2 * time.Hour),
	})
	// Same bindingKey with Sequence==0 MUST NOT downgrade restore["bk-1"] or sticky["sk-1"].
	_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider: auth.ProviderID, BindingKey: "bk-1", SessionKey: "sk-1",
		AuthID: "auth-b", Committed: true, Sequence: 0,
		ObservedAt: now.Add(time.Minute), ExpiresAt: now.Add(2 * time.Hour),
	})
	s.mu.Lock()
	ent := s.restore["bk-1"]
	se := s.sticky["sk-1"]
	s.mu.Unlock()
	if ent == nil || ent.authID != "auth-a" || ent.sequence != 50 {
		t.Fatalf("P2-3: unsequenced event downgraded restore[bk-1]: %+v", ent)
	}
	if se == nil || se.authID != "auth-a" || se.sequence != 50 {
		t.Fatalf("P2-3: unsequenced event downgraded sticky[sk-1]: %+v", se)
	}

	// Same bindingKey with same auth-a and Sequence==0 MUST NOT strip seq=50,
	// so a stale Release(seq=10) still cannot delete bk-1.
	_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider: auth.ProviderID, BindingKey: "bk-1", SessionKey: "sk-1",
		AuthID: "auth-a", Committed: true, Sequence: 0,
		ObservedAt: now.Add(2 * time.Minute), ExpiresAt: now.Add(2 * time.Hour),
	})
	_ = s.ReleaseSessionBindingRestore(ctx, abi.SessionBindingRestoreReleaseEvent{
		BindingKeys: []string{"bk-1"},
		Sequence:    10,
		ReleasedAt:  now.Add(3 * time.Minute),
	})
	s.mu.Lock()
	entAfter := s.restore["bk-1"]
	s.mu.Unlock()
	if entAfter == nil || entAfter.authID != "auth-a" || entAfter.sequence != 50 {
		t.Fatalf("P2-3: stale release deleted bk-1 after unsequenced observe: %+v", entAfter)
	}
}
