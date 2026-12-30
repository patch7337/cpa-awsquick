package scheduler

import (
	"context"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
)

func TestV0910RestorerSeqReleaseGuardsLivePickSticky(t *testing.T) {
	ctx := context.Background()
	base := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		name string
		rel  abi.SessionBindingRestoreReleaseEvent
	}{
		{
			name: "BindingKeys",
			rel: abi.SessionBindingRestoreReleaseEvent{
				BindingKeys: []string{"bk-1"},
				AuthID:      "auth-2",
				Sequence:    12,
				ReleasedAt:  base.Add(12 * time.Second),
			},
		},
		{
			name: "AuthID",
			rel: abi.SessionBindingRestoreReleaseEvent{
				AuthID:     "auth-2",
				Sequence:   12,
				ReleasedAt: base.Add(12 * time.Second),
			},
		},
		{
			name: "SessionKeys",
			rel: abi.SessionBindingRestoreReleaseEvent{
				SessionKeys: []string{"sk-1"},
				AuthID:      "auth-2",
				Sequence:    12,
				ReleasedAt:  base.Add(12 * time.Second),
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := New()
			_ = s.ObserveSessionBindingRestore(ctx, abi.SessionBindingRestoreEvent{
				Provider:   auth.ProviderID,
				BindingKey: "bk-1",
				SessionKey: "sk-1",
				AuthID:     "auth-1",
				Committed:  true,
				Sequence:   10,
				ObservedAt: base.Add(10 * time.Second),
			})
			// Live Scheduler.Pick binds sk-1 -> auth-2 at T+20s (sequence=0).
			s.mu.Lock()
			s.sticky["sk-1"] = &stickyEntry{authID: "auth-2", lastUsed: base.Add(20 * time.Second), sequence: 0}
			s.mu.Unlock()
			_ = s.ReleaseSessionBindingRestore(ctx, tc.rel)
			s.mu.Lock()
			got := s.sticky["sk-1"]
			s.mu.Unlock()
			if got == nil || got.authID != "auth-2" {
				t.Fatalf("%s delayed seq release rolled back live Pick sticky to %+v", tc.name, got)
			}
		})
	}
}
