package nativeoutpost

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickapi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
)

func TestV0913PoolDisposeTrackerDeterminismAndJanitorStopRace(t *testing.T) {
	// [Auditor 2 P1-2] Detached session RetireSession racing with DisposeAll must never panic.
	api := &stubAPI{}
	for i := 0; i < 40; i++ {
		pool := NewSessionPool(nil, WithPoolAPI(api))
		sess := &ParkedSession{
			Key:       "conv-det",
			AuthID:    "acct-det",
			ThreadID:  "tid-det",
			OutpostID: "op-det",
			Conn:      v091AliveConn{},
			Target:    quickapi.Target{TenantURL: "https://example.invalid", BearerToken: "tok-placeholder"},
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			pool.RetireSession(sess, true)
		}()
		go func() {
			defer wg.Done()
			pool.DisposeAll(context.Background())
		}()
		wg.Wait()
	}

	// [Auditor 2 P2-1] Deterministic freeCompatibleNamedSlots absorbs wildcard unkeyed approval into
	// non-normAction slots first so UnannounceWithName never leaves a ghost approval across 50 runs.
	for i := 0; i < 50; i++ {
		tr := NewToolStepTracker()
		tr.AnnounceToolStart("tc-1", "Read")
		tr.AnnounceToolStart("tc-2", "Write")
		tr.MarkApproved("", "")
		tr.MarkApproved("", "Read")
		tr.UnannounceWithName("tc-1", "Read")
		tr.RecordDispatched(tools.ParsedToolCall{ID: "tc-2", Name: "Write"})
		tr.MarkGenerationDone()
		if tr.HasUnfulfilledApproval() {
			t.Fatalf("P2-1 iter=%d: ghost approval remained after deterministic wildcard absorption", i)
		}
		if !tr.IsStepComplete() {
			t.Fatalf("P2-1 iter=%d: expected step complete", i)
		}
	}

	// [Auditor 2 P2-2] Concurrent OutpostJanitor.RememberAccountWithLineage + Stop must be race-free.
	cfg := config.Default()
	for i := 0; i < 20; i++ {
		j := NewOutpostJanitor(nil)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			j.RememberAccountWithLineage("acct-j", 1, "lk-j", cfg, quickapi.Target{
				TenantURL:   "https://example.invalid",
				BearerToken: "tok-placeholder",
			})
		}()
		go func() {
			defer wg.Done()
			time.Sleep(time.Millisecond)
			j.Stop()
		}()
		wg.Wait()
		j.Stop()
	}
}
