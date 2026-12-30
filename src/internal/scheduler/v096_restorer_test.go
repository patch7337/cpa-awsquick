package scheduler

import (
	"context"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
)

func TestV096RestorerExcludeModelsStaleSeqAndCrossAccountOrdering(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	s := New()

	// [Sub2-P1-3A] authFilter != "" with ExcludeModels and zero matching restore entries
	// must still reconcile sticky[sk] away from failed auth-a to surviving auth-b.
	_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:    auth.ProviderID,
		AuthID:      "auth-b",
		BindingKey:  "bk-b",
		SessionKey:  "sk-rel",
		Model:       "quick-smart",
		Committed:   true,
		ObservedAt:  now,
		Sequence:    2,
		AffinityTTL: time.Hour,
	})
	s.mu.Lock()
	s.sticky["sk-rel"] = &stickyEntry{authID: "auth-a", lastUsed: now.Add(time.Minute)}
	s.mu.Unlock()

	_ = s.ReleaseSessionBindingRestore(ctx, abi.SessionBindingRestoreReleaseEvent{
		AuthID:        "auth-a",
		SessionKeys:   []string{"sk-rel"},
		ExcludeModels: []string{"quick-fast"},
		Sequence:      3,
	})
	s.mu.Lock()
	gotRel := s.sticky["sk-rel"]
	s.mu.Unlock()
	if gotRel == nil || gotRel.authID != "auth-b" {
		t.Fatalf("expected ExcludeModels release for auth-a to reconcile sticky[sk-rel] to auth-b, got %+v", gotRel)
	}

	// Account-wide release with ExcludeModels also reconciles sticky when auth-a has no excluded entry.
	s.mu.Lock()
	s.sticky["sk-global"] = &stickyEntry{authID: "auth-a", lastUsed: now.Add(time.Minute)}
	s.mu.Unlock()
	_ = s.ReleaseSessionBindingRestore(ctx, abi.SessionBindingRestoreReleaseEvent{
		AuthID:        "auth-a",
		ExcludeModels: []string{"quick-fast"},
		Sequence:      4,
	})
	s.mu.Lock()
	gotGlobal := s.sticky["sk-global"]
	s.mu.Unlock()
	if gotGlobal != nil {
		t.Fatalf("expected account-wide ExcludeModels release to clear orphan sticky for auth-a, got %+v", gotGlobal)
	}

	// [Sub2-P1-3B] Stale authFilter=="" SessionKeys release (ev.Sequence < ent.sequence)
	// must NOT clobber fresher sticky[sk] chosen by Pick.
	_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:    auth.ProviderID,
		AuthID:      "auth-1",
		BindingKey:  "bk-10",
		SessionKey:  "sk-stale",
		Committed:   true,
		ObservedAt:  now,
		Sequence:    10,
		AffinityTTL: time.Hour,
	})
	s.mu.Lock()
	s.sticky["sk-stale"] = &stickyEntry{authID: "auth-2", lastUsed: now.Add(time.Minute)}
	s.mu.Unlock()
	_ = s.ReleaseSessionBindingRestore(ctx, abi.SessionBindingRestoreReleaseEvent{
		SessionKeys: []string{"sk-stale"},
		Sequence:    5,
	})
	s.mu.Lock()
	gotStale := s.sticky["sk-stale"]
	s.mu.Unlock()
	if gotStale == nil || gotStale.authID != "auth-2" {
		t.Fatalf("stale global release clobbered fresher sticky auth-2, got %+v", gotStale)
	}

	// [Sub2-P2-1] Delayed CrossAccount Observe must NOT overwrite a newer committed sticky owner
	// on shared SessionKey / AliasSessionKeys.
	_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:         auth.ProviderID,
		AuthID:           "auth-current",
		BindingKey:       "bk-main",
		SessionKey:       "sk-shared",
		AliasSessionKeys: []string{"cc_sess:term-shared"},
		Committed:        true,
		ObservedAt:       now.Add(10 * time.Second),
		Sequence:         10,
		AffinityTTL:      time.Hour,
	})
	_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:         auth.ProviderID,
		AuthID:           "auth-fallback-old",
		BindingKey:       "bk-sub",
		SessionKey:       "sk-shared",
		AliasSessionKeys: []string{"cc_sess:term-shared"},
		CrossAccount:     true,
		Committed:        true,
		ObservedAt:       now.Add(1 * time.Second),
		Sequence:         1,
		AffinityTTL:      time.Hour,
	})
	s.mu.Lock()
	gotMain := s.sticky["sk-shared"]
	gotAlias := s.sticky["cc_sess:term-shared"]
	s.mu.Unlock()
	if gotMain == nil || gotMain.authID != "auth-current" {
		t.Fatalf("delayed CrossAccount overwrote newer committed sk-shared: %+v", gotMain)
	}
	if gotAlias == nil || gotAlias.authID != "auth-current" {
		t.Fatalf("delayed CrossAccount overwrote newer committed alias: %+v", gotAlias)
	}
}
