package scheduler

import (
	"context"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
)

func TestV095RestorerAliasStickyCrossAccountAndSessionReleaseReconcile(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	s := New()

	// (1) First Observe (prev == nil) after failed Pick on auth-old updates AliasSessionKeys sticky to auth-new.
	s.mu.Lock()
	s.sticky["cc_sess:alias1"] = &stickyEntry{authID: "auth-old", lastUsed: now.Add(5 * time.Minute)}
	s.sticky["sk-main"] = &stickyEntry{authID: "auth-old", lastUsed: now.Add(5 * time.Minute)}
	s.mu.Unlock()

	_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:         auth.ProviderID,
		AuthID:           "auth-new",
		BindingKey:       "bk-failover",
		SessionKey:       "sk-main",
		AliasSessionKeys: []string{"cc_sess:alias1"},
		CrossAccount:     true,
		Committed:        true,
		ObservedAt:       now,
		Sequence:         1,
		AffinityTTL:      time.Hour,
	})
	s.mu.Lock()
	mainSticky := s.sticky["sk-main"]
	aliasSticky := s.sticky["cc_sess:alias1"]
	s.mu.Unlock()
	if mainSticky == nil || mainSticky.authID != "auth-new" {
		t.Fatalf("expected CrossAccount Observe with prev==nil to rebind sk-main to auth-new, got %+v", mainSticky)
	}
	if aliasSticky == nil || aliasSticky.authID != "auth-new" {
		t.Fatalf("expected CrossAccount Observe with prev==nil to rebind alias to auth-new, got %+v", aliasSticky)
	}

	// (2) Auth-filtered SessionKeys release reconciles sticky[sk] even when restoreBySession[sk]
	// only holds surviving auth-b entries (len(released) == 0).
	_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:    auth.ProviderID,
		AuthID:      "auth-b",
		BindingKey:  "bk-b",
		SessionKey:  "sk-rel",
		Committed:   true,
		ObservedAt:  now,
		Sequence:    2,
		AffinityTTL: time.Hour,
	})
	s.mu.Lock()
	s.sticky["sk-rel"] = &stickyEntry{authID: "auth-a", lastUsed: now.Add(time.Minute)}
	s.mu.Unlock()

	_ = s.ReleaseSessionBindingRestore(ctx, abi.SessionBindingRestoreReleaseEvent{
		AuthID:      "auth-a",
		SessionKeys: []string{"sk-rel"},
		Sequence:    3,
	})
	s.mu.Lock()
	relSticky := s.sticky["sk-rel"]
	s.mu.Unlock()
	if relSticky == nil || relSticky.authID != "auth-b" {
		t.Fatalf("expected auth-filtered SessionKeys release to reconcile sticky[sk-rel] to surviving auth-b, got %+v", relSticky)
	}
}
