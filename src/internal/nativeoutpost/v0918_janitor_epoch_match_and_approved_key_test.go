package nativeoutpost

import (
	"context"
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickapi"
)

func TestV0918JanitorEpochMatchAndHasAnonymousApprovedKey(t *testing.T) {
	// [Auditor 2 #5 P2] SweepOnce receiving ErrJanitorAccountRemoved for stale Account A
	// MUST NOT forget concurrently registered Account B.
	for _, mode := range []string{"removed", "gateway"} {
		t.Run(mode, func(t *testing.T) {
			cfg := config.Default()
			var j *OutpostJanitor
			j = NewOutpostJanitor(
				nil,
				WithJanitorConfigStore(config.NewStore(cfg)),
				WithJanitorTargetRefresher(func(_ context.Context, authID string, _ uint64, _ string, target quickapi.Target) (quickapi.Target, error) {
					// Simulate concurrent replacement A (epoch 1) -> B (epoch 2).
					j.RememberAccountWithLineage(authID, 2, "lk-b", cfg, quickapi.Target{TenantURL: "https://b.example.invalid", BearerToken: "tok-b"})
					if mode == "gateway" {
						target.IsGateway = true
						return target, nil
					}
					return target, ErrJanitorAccountRemoved
				}),
			)
			defer j.Stop()
			j.RememberAccountWithLineage("work.json", 1, "lk-a", cfg, quickapi.Target{TenantURL: "https://a.example.invalid", BearerToken: "tok-a"})
			j.SweepOnce(context.Background())
			j.mu.Lock()
			cur, ok := j.accounts["work.json"]
			j.mu.Unlock()
			if !ok || cur.AccountEpoch != 2 || cur.LineageKey != "lk-b" {
				t.Fatalf("P2 (%s): SweepOnce deleted new Account B: ok=%v cur=%+v", mode, ok, cur)
			}
		})
	}

	// [Auditor 2 #4 P2] HasAnonymousApprovedKey follows upgrade chains and distinguishes starts.
	tr := NewToolStepTracker()
	startKey := tr.AnnounceAnonymous("Write")
	if tr.HasAnonymousApprovedKey(startKey) {
		t.Fatal("expected unapproved start key to return false")
	}
	tr.MarkApproved("", "Write")
	if !tr.HasAnonymousApprovedKey(startKey) {
		t.Fatal("expected upgraded approved key to return true")
	}
}
