package scheduler

import (
	"context"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func TestV093RestorerReconcileScopedTombstonesAndAdvisorPriority(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()

	// [P1-13a] 1:N partial release & ExcludeModels reconcile sticky[sk] to surviving account.
	s := New()
	_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:    auth.ProviderID,
		AuthID:      "auth-a",
		BindingKey:  "bk-opus",
		SessionKey:  "sk-shared",
		Model:       "claude-opus",
		Committed:   true,
		ObservedAt:  now,
		Sequence:    1,
		AffinityTTL: time.Hour,
	})
	_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:    auth.ProviderID,
		AuthID:      "auth-b",
		BindingKey:  "bk-sonnet",
		SessionKey:  "sk-shared",
		Model:       "claude-sonnet",
		Committed:   true,
		ObservedAt:  now.Add(time.Second),
		Sequence:    2,
		AffinityTTL: time.Hour,
	})
	// Re-point sticky to auth-a via newer observation, then release auth-a with ExcludeModels.
	_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:    auth.ProviderID,
		AuthID:      "auth-a",
		BindingKey:  "bk-opus",
		SessionKey:  "sk-shared",
		Model:       "claude-opus",
		Committed:   true,
		ObservedAt:  now.Add(2 * time.Second),
		Sequence:    3,
		AffinityTTL: time.Hour,
	})
	_ = s.ReleaseSessionBindingRestore(ctx, abi.SessionBindingRestoreReleaseEvent{
		AuthID:        "auth-a",
		SessionKeys:   []string{"sk-shared"},
		ExcludeModels: []string{"claude-sonnet"},
		Sequence:      4,
	})
	s.mu.Lock()
	gotSticky := ""
	if se := s.sticky["sk-shared"]; se != nil {
		gotSticky = se.authID
	}
	s.mu.Unlock()
	if gotSticky != "auth-b" {
		t.Fatalf("expected sticky[sk-shared] rebound to surviving auth-b, got %q", gotSticky)
	}

	// [P1-13b] Stale Observe (older ObservedAt) must NOT overwrite newer sticky.lastUsed.
	_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:    auth.ProviderID,
		AuthID:      "auth-old",
		BindingKey:  "bk-old",
		SessionKey:  "sk-shared",
		Model:       "claude-haiku",
		Committed:   true,
		ObservedAt:  now.Add(-time.Minute),
		Sequence:    5,
		AffinityTTL: time.Hour,
	})
	s.mu.Lock()
	if se := s.sticky["sk-shared"]; se == nil || se.authID != "auth-b" {
		s.mu.Unlock()
		t.Fatalf("stale Observe overwrote sticky[sk-shared]: %+v", se)
	}
	s.mu.Unlock()

	// [P1-13c] Auth-filtered Release on unknown/other BindingKey writes scoped tombstone so
	// other authID's Observe with same Sequence is NOT suppressed.
	_ = s.ReleaseSessionBindingRestore(ctx, abi.SessionBindingRestoreReleaseEvent{
		AuthID:      "auth-x",
		BindingKeys: []string{"bk-scoped"},
		Sequence:    10,
	})
	_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:    auth.ProviderID,
		AuthID:      "auth-y",
		BindingKey:  "bk-scoped",
		SessionKey:  "sk-scoped",
		Committed:   true,
		ObservedAt:  now.Add(5 * time.Second),
		Sequence:    10,
		AffinityTTL: time.Hour,
	})
	res, _ := s.LookupSessionBindingRestore(ctx, abi.SessionBindingRestoreLookupRequest{
		Provider:   auth.ProviderID,
		BindingKey: "bk-scoped",
		Now:        now.Add(6 * time.Second),
	})
	if !res.Handled || res.AuthID != "auth-y" {
		t.Fatalf("expected auth-y not blocked by auth-x scoped tombstone, got %+v", res)
	}

	// [P1-13d] ForgetAccount rebinds sticky to surviving account instead of deleting.
	_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:    auth.ProviderID,
		AuthID:      "auth-c",
		BindingKey:  "bk-forget-c",
		SessionKey:  "sk-forget",
		Committed:   true,
		ObservedAt:  now.Add(10 * time.Second),
		Sequence:    11,
		AffinityTTL: time.Hour,
	})
	_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:    auth.ProviderID,
		AuthID:      "auth-d",
		BindingKey:  "bk-forget-d",
		SessionKey:  "sk-forget",
		Committed:   true,
		ObservedAt:  now.Add(11 * time.Second),
		Sequence:    12,
		AffinityTTL: time.Hour,
	})
	s.ForgetAccount("auth-d")
	s.mu.Lock()
	fg := ""
	if se := s.sticky["sk-forget"]; se != nil {
		fg = se.authID
	}
	s.mu.Unlock()
	if fg != "auth-c" {
		t.Fatalf("expected ForgetAccount to rebind sticky[sk-forget] to auth-c, got %q", fg)
	}

	// [P2-9] advisor mode does NOT scan/spill across priorities; skippedParkedOwner preserves sticky.
	cfgAdv := config.Default()
	cfgAdv.SchedulerMode = "advisor"
	sa := NewWithConfig(config.NewStore(cfgAdv))
	sa.SetParkedConversationChecker(func(authID, convKey string) bool {
		return authID == "low-prio"
	})
	pickAdv, err := sa.Pick(ctx, abi.SchedulerPickRequest{
		Provider: auth.ProviderID,
		Options:  abi.SchedulerOptions{Headers: map[string][]string{"X-Thread-Id": {"t-adv"}}},
		Candidates: []abi.SchedulerAuthCandidate{
			{ID: "high-prio", Provider: auth.ProviderID, Priority: 10, Status: "active"},
			{ID: "low-prio", Provider: auth.ProviderID, Priority: 1, Status: "active"},
		},
	})
	if err != nil || pickAdv.AuthID != "high-prio" {
		t.Fatalf("advisor mode must not cross priority to low-prio, got %+v err=%v", pickAdv, err)
	}

	sf := New()
	sf.SetParkedConversationChecker(func(authID, convKey string) bool {
		return authID == "owner-acct"
	})
	sf.SetAccountLoadProvider(func(authID string) AccountLoad {
		if authID == "owner-acct" {
			return AccountLoad{InBackoff: true, ParkedRuns: 1}
		}
		return AccountLoad{}
	})
	_, _ = sf.Pick(ctx, abi.SchedulerPickRequest{
		Provider: auth.ProviderID,
		Options:  abi.SchedulerOptions{Headers: map[string][]string{"X-Thread-Id": {"t-skip"}}},
		Candidates: []abi.SchedulerAuthCandidate{
			{ID: "owner-acct", Provider: auth.ProviderID, Priority: 10, Status: "active"},
			{ID: "peer-acct", Provider: auth.ProviderID, Priority: 10, Status: "active"},
		},
	})
	sf.mu.Lock()
	_, wroteSticky := sf.sticky["hdr:t-skip"]
	sf.mu.Unlock()
	if wroteSticky {
		t.Fatal("expected skippedParkedOwner NOT to overwrite sticky[hdr:t-skip]")
	}
}
