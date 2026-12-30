package scheduler

import (
	"context"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func TestV091SessionBindingRestorerInvariants(t *testing.T) {
	store := config.NewStore(config.Config{
		Enabled:       true,
		SchedulerMode: "sticky",
	})
	s := NewWithConfig(store)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	hostStart := now.Add(5 * time.Second)

	// 1. Observe two models sharing one session key (1:N restoreBySession) with alias union.
	if err := s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:         "awsquick",
		BindingKey:       "bind-m1",
		SessionKey:       "sess-1",
		AliasSessionKeys: []string{"alias-a"},
		Model:            "claude-sonnet-4",
		AuthID:           "acct-1",
		Committed:        true,
		ObservedAt:       now,
		Sequence:         10,
	}); err != nil {
		t.Fatalf("observe m1: %v", err)
	}
	if err := s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:         "awsquick",
		BindingKey:       "bind-m2",
		SessionKey:       "sess-1",
		AliasSessionKeys: []string{"alias-b"},
		Model:            "claude-opus-4",
		AuthID:           "acct-1",
		Committed:        true,
		ObservedAt:       now,
		Sequence:         11,
	}); err != nil {
		t.Fatalf("observe m2: %v", err)
	}

	// Lookup with HostStartedAt BEFORE lastActiveAt must reject future binding.
	badHost, err := s.LookupSessionBindingRestore(ctx, abi.SessionBindingRestoreLookupRequest{
		Provider:      "awsquick",
		BindingKey:    "bind-m1",
		Now:           now.Add(time.Second),
		HostStartedAt: now.Add(-time.Second),
	})
	if err != nil || badHost.Handled {
		t.Fatalf("expected binding newer than HostStartedAt to be rejected, got %+v err=%v", badHost, err)
	}

	// Normal lookup hits exact BindingKey.
	okRes, err := s.LookupSessionBindingRestore(ctx, abi.SessionBindingRestoreLookupRequest{
		Provider:      "awsquick",
		BindingKey:    "bind-m1",
		Now:           hostStart,
		HostStartedAt: hostStart,
	})
	if err != nil || !okRes.Handled || okRes.AuthID != "acct-1" {
		t.Fatalf("expected bind-m1 hit acct-1, got %+v err=%v", okRes, err)
	}

	// 2. Release bind-m1 with seq=20 and verify stale replay seq=15 is ignored (tombstone).
	if err := s.ReleaseSessionBindingRestore(ctx, abi.SessionBindingRestoreReleaseEvent{
		BindingKeys: []string{"bind-m1"},
		Sequence:    20,
	}); err != nil {
		t.Fatalf("release m1: %v", err)
	}
	if err := s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:   "awsquick",
		BindingKey: "bind-m1",
		SessionKey: "sess-1",
		Model:      "claude-sonnet-4",
		AuthID:     "acct-1",
		Committed:  true,
		ObservedAt: now.Add(time.Second),
		Sequence:   15,
	}); err != nil {
		t.Fatalf("stale observe m1: %v", err)
	}
	afterStale, _ := s.LookupSessionBindingRestore(ctx, abi.SessionBindingRestoreLookupRequest{
		Provider:      "awsquick",
		BindingKey:    "bind-m1",
		Now:           hostStart,
		HostStartedAt: hostStart,
	})
	if afterStale.Handled {
		t.Fatalf("expected releasedSeq tombstone to block stale observe seq=15, got %+v", afterStale)
	}

	// bind-m2 under the same session key must remain intact (1:N restoreBySession).
	m2Res, _ := s.LookupSessionBindingRestore(ctx, abi.SessionBindingRestoreLookupRequest{
		Provider:      "awsquick",
		BindingKey:    "bind-m2",
		Now:           hostStart,
		HostStartedAt: hostStart,
	})
	if !m2Res.Handled || m2Res.AuthID != "acct-1" {
		t.Fatalf("expected sibling bind-m2 to remain live, got %+v", m2Res)
	}

	// 3. SchedulerMode="off" disables restorer.
	store.Set(config.Config{Enabled: true, SchedulerMode: "off"})
	offRes, _ := s.LookupSessionBindingRestore(ctx, abi.SessionBindingRestoreLookupRequest{
		Provider:      "awsquick",
		BindingKey:    "bind-m2",
		Now:           hostStart,
		HostStartedAt: hostStart,
	})
	if offRes.Handled {
		t.Fatalf("expected SchedulerMode=off to disable LookupSessionBindingRestore, got %+v", offRes)
	}
}
