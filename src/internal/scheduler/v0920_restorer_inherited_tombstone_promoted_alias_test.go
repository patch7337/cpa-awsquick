package scheduler

import (
	"context"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
)

func TestV0920RestorerInheritedTombstoneAndPromotedAliasReconcile(t *testing.T) {
	ctx := context.Background()
	base := time.Now().UTC().Truncate(time.Second)

	// [Auditor 3 #4 P2] Inherited prevSessionKey MUST NOT bypass (sk-old, auth-2) tombstone.
	s := New()
	_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider: auth.ProviderID, BindingKey: "bk-1", SessionKey: "sk-old",
		AuthID: "auth-1", Committed: true, Sequence: 10,
		ObservedAt: base, ExpiresAt: base.Add(time.Hour),
	})
	_ = s.ReleaseSessionBindingRestore(ctx, abi.SessionBindingRestoreReleaseEvent{
		SessionKeys: []string{"sk-old"},
		AuthID:      "auth-2", Sequence: 20, ReleasedAt: base.Add(time.Minute),
	})
	_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider: auth.ProviderID, BindingKey: "bk-1", SessionKey: "sk-new",
		AuthID: "auth-2", Committed: true, Sequence: 15,
		ObservedAt: base.Add(30 * time.Second), ExpiresAt: base.Add(time.Hour),
	})
	s.mu.Lock()
	stOld := s.sticky["sk-old"]
	s.mu.Unlock()
	if stOld != nil && stOld.authID == "auth-2" && stOld.sequence == 15 {
		t.Fatalf("P2 #4 inherited prevSessionKey bypassed tombstone: %+v", stOld)
	}

	// [Auditor 3 #5 P2] Promoted prevAlias (`sk-alias` -> ev.SessionKey) MUST reconcile sticky.
	s2 := New()
	_ = s2.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider: auth.ProviderID, BindingKey: "bk-2", SessionKey: "sk-alias",
		AuthID: "auth-3", Committed: true, Sequence: 30,
		ObservedAt: base.Add(-2 * time.Minute), ExpiresAt: base.Add(time.Hour),
	})
	_ = s2.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider: auth.ProviderID, BindingKey: "bk-1", SessionKey: "sk-old",
		AliasSessionKeys: []string{"sk-alias"},
		AuthID:           "auth-1", Committed: true, Sequence: 50,
		ObservedAt: base.Add(-2 * time.Hour), ExpiresAt: base.Add(-time.Hour),
	})
	_ = s2.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider: auth.ProviderID, BindingKey: "bk-1", SessionKey: "sk-alias",
		AuthID: "auth-2", Committed: true, Sequence: 0,
		ObservedAt: base, ExpiresAt: base.Add(time.Hour),
	})
	s2.mu.Lock()
	gotAlias := s2.sticky["sk-alias"]
	s2.mu.Unlock()
	if gotAlias == nil || gotAlias.authID != "auth-3" || gotAlias.sequence != 30 {
		t.Fatalf("P2 #5 expected promoted alias sticky reconciled to auth-3 (seq=30), got %+v", gotAlias)
	}
}
