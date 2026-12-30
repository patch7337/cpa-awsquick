package scheduler

import (
	"context"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func TestV092SchedulerTerminalPrefixSpillAndRestorerSymmetry(t *testing.T) {
	store := config.NewStore(config.Config{
		Enabled:       true,
		SchedulerMode: "full",
	})
	s := NewWithConfig(store)
	ctx := context.Background()

	// [P1-12] Terminal-level `cc_sess:` prefix spills when saturated even if one sub-conversation is parked,
	// while exact `:tb:` conversation key stays pinned to its parked owner.
	s.SetParkedConversationChecker(func(authID, convKey string) bool {
		return authID == "a1" && (convKey == "cc_sess:term1" || convKey == "cc_sess:term1:tb:1")
	})
	s.SetAccountLoadProvider(func(authID string) AccountLoad {
		if authID == "a1" {
			return AccountLoad{BusyRuns: 1, ParkedRuns: 1, ActiveConns: 2}
		}
		return AccountLoad{}
	})
	cands := []abi.SchedulerAuthCandidate{
		{ID: "a1", Provider: "awsquick", Status: "active", Priority: 10},
		{ID: "a2", Provider: "awsquick", Status: "active", Priority: 10},
	}

	// Seed sticky for terminal prefix to a1.
	s.mu.Lock()
	s.sticky["cc_sess:term1"] = &stickyEntry{authID: "a1", lastUsed: time.Now().UTC()}
	s.sticky["cc_sess:term1:tb:1"] = &stickyEntry{authID: "a1", lastUsed: time.Now().UTC()}
	s.mu.Unlock()

	pickPrefix, err := s.Pick(ctx, abi.SchedulerPickRequest{
		Provider:   "awsquick",
		Candidates: cands,
		Options:    abi.SchedulerOptions{Metadata: map[string]any{"session_id": "term1"}},
	})
	if err != nil || !pickPrefix.Handled || pickPrefix.AuthID != "a2" {
		t.Fatalf("expected saturated cc_sess:term1 prefix to spill to a2, got %+v err=%v", pickPrefix, err)
	}

	// Cross-priority sticky resume skips saturated terminal prefix too.
	candsCross := []abi.SchedulerAuthCandidate{
		{ID: "a1", Provider: "awsquick", Status: "active", Priority: 5},
		{ID: "a2", Provider: "awsquick", Status: "active", Priority: 10},
	}
	s.mu.Lock()
	delete(s.sticky, "cc_sess:term1")
	s.mu.Unlock()
	pickCross, err := s.Pick(ctx, abi.SchedulerPickRequest{
		Provider:   "awsquick",
		Candidates: candsCross,
		Options:    abi.SchedulerOptions{Metadata: map[string]any{"session_id": "term1"}},
	})
	if err != nil || !pickCross.Handled || pickCross.AuthID != "a2" {
		t.Fatalf("expected cross-priority resume to skip saturated cc_sess:term1 and pick a2, got %+v err=%v", pickCross, err)
	}

	// Exact `:tb:1` conversation key stays pinned to a1 even while saturated.
	pickExact, err := s.Pick(ctx, abi.SchedulerPickRequest{
		Provider:   "awsquick",
		Candidates: cands,
		Options:    abi.SchedulerOptions{Headers: map[string][]string{"X-Session-Id": {"term1:tb:1"}}},
	})
	if err != nil || !pickExact.Handled || pickExact.AuthID != "a1" {
		t.Fatalf("expected exact cc_sess:term1:tb:1 key pinned to parked owner a1, got %+v err=%v", pickExact, err)
	}
	// Also verify explicit single-thread X-Conversation-Id header pins directly.
	s.mu.Lock()
	s.sticky["hdr:conv-exact-1"] = &stickyEntry{authID: "a1", lastUsed: time.Now().UTC()}
	s.mu.Unlock()
	s.SetParkedConversationChecker(func(authID, convKey string) bool {
		return authID == "a1" && convKey == "hdr:conv-exact-1"
	})
	pickHdr, err := s.Pick(ctx, abi.SchedulerPickRequest{
		Provider:   "awsquick",
		Candidates: cands,
		Options:    abi.SchedulerOptions{Headers: map[string][]string{"X-Conversation-Id": {"conv-exact-1"}}},
	})
	if err != nil || !pickHdr.Handled || pickHdr.AuthID != "a1" {
		t.Fatalf("expected hdr:conv-exact-1 pinned to parked owner a1, got %+v err=%v", pickHdr, err)
	}

	// [P2-3] Alias sticky cleanup symmetry across release branches + releasedAuthSeq tombstone.
	now := time.Now().UTC().Truncate(time.Second)
	hostStart := now.Add(5 * time.Second)
	_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:         "awsquick",
		BindingKey:       "bk-1",
		SessionKey:       "sk-main",
		AliasSessionKeys: []string{"sk-alias"},
		Model:            "claude-sonnet-4",
		AuthID:           "acct-x",
		Committed:        true,
		ObservedAt:       now,
		Sequence:         10,
	})
	s.mu.Lock()
	s.sticky["sk-alias"] = &stickyEntry{authID: "acct-x", lastUsed: now}
	s.mu.Unlock()

	if err := s.ReleaseSessionBindingRestore(ctx, abi.SessionBindingRestoreReleaseEvent{
		BindingKeys: []string{"bk-1"},
		AuthID:      "acct-x",
		Sequence:    20,
	}); err != nil {
		t.Fatalf("release bk-1 err: %v", err)
	}
	s.mu.Lock()
	_, mainLeft := s.sticky["sk-main"]
	_, aliasLeft := s.sticky["sk-alias"]
	s.mu.Unlock()
	if mainLeft || aliasLeft {
		t.Fatalf("expected both sk-main and sk-alias cleaned from sticky, main=%v alias=%v", mainLeft, aliasLeft)
	}

	// Keyless whole-account release records releasedAuthSeq tombstone blocking stale restore.
	if err := s.ReleaseSessionBindingRestore(ctx, abi.SessionBindingRestoreReleaseEvent{
		AuthID:   "acct-z",
		Sequence: 50,
	}); err != nil {
		t.Fatalf("keyless release err: %v", err)
	}
	_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
		Provider:   "awsquick",
		BindingKey: "bk-stale",
		SessionKey: "sk-stale",
		Model:      "claude-sonnet-4",
		AuthID:     "acct-z",
		Committed:  true,
		ObservedAt: now,
		Sequence:   40,
	})
	res, err := s.LookupSessionBindingRestore(ctx, abi.SessionBindingRestoreLookupRequest{
		Provider:      "awsquick",
		BindingKey:    "bk-stale",
		Now:           hostStart,
		HostStartedAt: hostStart,
	})
	if err != nil || res.Handled {
		t.Fatalf("expected releasedAuthSeq tombstone to block stale restore seq=40, got %+v err=%v", res, err)
	}
}
