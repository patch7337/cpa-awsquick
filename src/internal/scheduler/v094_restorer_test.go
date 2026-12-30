package scheduler

import (
	"context"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
)

func TestV094RestorerSessionTombstonesExcludeModelsExpiryAndCrossRebind(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	s := New()

	// (a) SessionKeys release records session tombstones blocking stale Observe (incl. AliasSessionKeys).
	_ = s.ReleaseSessionBindingRestore(ctx, abi.SessionBindingRestoreReleaseEvent{
		AuthID:      "auth-a",
		SessionKeys: []string{"sk-tomb", "sk-alias-tomb"},
		Sequence:    20,
	})
	_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:         auth.ProviderID,
		AuthID:           "auth-a",
		BindingKey:       "bk-stale-alias",
		SessionKey:       "sk-other",
		AliasSessionKeys: []string{"sk-alias-tomb"},
		Committed:        true,
		ObservedAt:       now,
		Sequence:         19,
		AffinityTTL:      time.Hour,
	})
	if res, _ := s.LookupSessionBindingRestore(ctx, abi.SessionBindingRestoreLookupRequest{
		Provider:   auth.ProviderID,
		BindingKey: "bk-stale-alias",
		Now:        now.Add(time.Second),
	}); res.Handled {
		t.Fatalf("expected stale Observe matching released AliasSessionKeys tombstone to be blocked, got %+v", res)
	}
	// Global session release blocks other authIDs too.
	_ = s.ReleaseSessionBindingRestore(ctx, abi.SessionBindingRestoreReleaseEvent{
		SessionKeys: []string{"sk-global-tomb"},
		Sequence:    25,
	})
	_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:    auth.ProviderID,
		AuthID:      "auth-b",
		BindingKey:  "bk-global-stale",
		SessionKey:  "sk-global-tomb",
		Committed:   true,
		ObservedAt:  now,
		Sequence:    25,
		AffinityTTL: time.Hour,
	})
	if res, _ := s.LookupSessionBindingRestore(ctx, abi.SessionBindingRestoreLookupRequest{
		Provider:   auth.ProviderID,
		BindingKey: "bk-global-stale",
		Now:        now.Add(time.Second),
	}); res.Handled {
		t.Fatalf("expected global session tombstone to block auth-b at seq<=25, got %+v", res)
	}

	// (b) BindingKeys release with ExcludeModels must NOT write a tombstone blocking exempt model.
	_ = s.ReleaseSessionBindingRestore(ctx, abi.SessionBindingRestoreReleaseEvent{
		AuthID:        "auth-a",
		BindingKeys:   []string{"bk-exempt"},
		ExcludeModels: []string{"claude-sonnet"},
		Sequence:      30,
	})
	_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:    auth.ProviderID,
		AuthID:      "auth-a",
		BindingKey:  "bk-exempt",
		SessionKey:  "sk-exempt",
		Model:       "claude-sonnet",
		Committed:   true,
		ObservedAt:  now,
		Sequence:    29,
		AffinityTTL: time.Hour,
	})
	if res, _ := s.LookupSessionBindingRestore(ctx, abi.SessionBindingRestoreLookupRequest{
		Provider:   auth.ProviderID,
		BindingKey: "bk-exempt",
		Now:        now.Add(time.Second),
	}); !res.Handled || res.AuthID != "auth-a" {
		t.Fatalf("expected ExcludeModels release NOT to block exempt model Observe, got %+v", res)
	}

	// (c) Lookup lazy TTL expiry cleans up sticky entry.
	_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:    auth.ProviderID,
		AuthID:      "auth-exp",
		BindingKey:  "bk-exp",
		SessionKey:  "sk-exp",
		Committed:   true,
		ObservedAt:  now,
		Sequence:    40,
		AffinityTTL: 10 * time.Second,
	})
	resExp, _ := s.LookupSessionBindingRestore(ctx, abi.SessionBindingRestoreLookupRequest{
		Provider:    auth.ProviderID,
		BindingKey:  "bk-exp",
		AffinityTTL: 5 * time.Second,
		Now:         now.Add(6 * time.Second),
	})
	if resExp.Handled {
		t.Fatalf("expected expired entry not handled, got %+v", resExp)
	}
	s.mu.Lock()
	_, stickyStillThere := s.sticky["sk-exp"]
	s.mu.Unlock()
	if stickyStillThere {
		t.Fatal("expected lazy expiry in LookupSessionBindingRestore to clean up sticky[sk-exp]")
	}

	// (d) Observe cross-account rebind updates sticky even when existing.lastUsed.After(now)
	// and reconciles prevSessionKey and aliases against prevAuthID.
	_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:         auth.ProviderID,
		AuthID:           "auth-old",
		BindingKey:       "bk-rebind",
		SessionKey:       "sk-prev",
		AliasSessionKeys: []string{"sk-alias"},
		Committed:        true,
		ObservedAt:       now.Add(10 * time.Minute),
		Sequence:         50,
		AffinityTTL:      time.Hour,
	})
	s.mu.Lock()
	s.sticky["sk-alias"] = &stickyEntry{authID: "auth-old", lastUsed: now.Add(10 * time.Minute)}
	s.sticky["sk-new"] = &stickyEntry{authID: "auth-old", lastUsed: now.Add(10 * time.Minute)}
	s.mu.Unlock()

	_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:         auth.ProviderID,
		AuthID:           "auth-new",
		BindingKey:       "bk-rebind",
		SessionKey:       "sk-new",
		AliasSessionKeys: []string{"sk-alias"},
		Committed:        true,
		ObservedAt:       now.Add(1 * time.Minute),
		Sequence:         51,
		AffinityTTL:      time.Hour,
	})
	s.mu.Lock()
	prevSticky := s.sticky["sk-prev"]
	newSticky := s.sticky["sk-new"]
	aliasSticky := s.sticky["sk-alias"]
	s.mu.Unlock()
	if prevSticky == nil || prevSticky.authID != "auth-new" {
		t.Fatalf("expected prevSessionKey sticky rebound to auth-new (preserving schema v16 alias contract), got %+v", prevSticky)
	}
	if newSticky == nil || newSticky.authID != "auth-new" {
		t.Fatalf("expected sk-new sticky rebound to auth-new even when lastUsed.After(now), got %+v", newSticky)
	}
	if aliasSticky == nil || aliasSticky.authID != "auth-new" {
		t.Fatalf("expected sk-alias sticky reconciled to auth-new, got %+v", aliasSticky)
	}
}
