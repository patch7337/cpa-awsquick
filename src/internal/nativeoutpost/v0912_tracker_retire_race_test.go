package nativeoutpost

import (
	"context"
	"sync"
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/quickapi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
)

func TestV0912TrackerWildcardCreditAndRetireDisposeRace(t *testing.T) {
	// [Auditor 2 P2-1] A pre-approval dispatched Bash call must NOT cancel a later wildcard unkeyed approval
	// when the named wildcard slots are later consumed by distinct named approvals.
	tr := NewToolStepTracker()
	tr.AnnounceToolStart("tc-1", "")
	tr.AnnounceToolStart("tc-2", "")
	tr.RecordDispatched(tools.ParsedToolCall{ID: "tc-pre", Name: "Bash"})
	tr.MarkApproved("", "") // wildcard unkeyed approval AFTER tc-pre was already dispatched
	tr.MarkApproved("tc-1", "Read")
	tr.MarkApproved("tc-2", "Write")
	tr.RecordDispatched(tools.ParsedToolCall{ID: "tc-1", Name: "Read"})
	tr.RecordDispatched(tools.ParsedToolCall{ID: "tc-2", Name: "Write"})
	tr.MarkGenerationDone()
	if !tr.HasUnfulfilledApproval() {
		t.Fatal("P2-1: pre-approval dispatch tc-pre(Bash) wrongly canceled a later wildcard unkeyed approval")
	}

	// [Auditor 2 P2-5] Concurrent RetireSession + DisposeAll must never panic on sync.WaitGroup Add/Wait race.
	api := &stubAPI{}
	for i := 0; i < 40; i++ {
		pool := NewSessionPool(nil, WithPoolAPI(api))
		sess := &ParkedSession{
			Key:       "conv-race",
			AuthID:    "acct-race",
			ThreadID:  "tid-race",
			OutpostID: "op-race",
			Conn:      v091AliveConn{},
			Target:    quickapi.Target{TenantURL: "https://example.invalid", BearerToken: "tok-placeholder"},
		}
		pool.Park(sess, nil, nil, 0)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			pool.RetireSession(sess, false)
		}()
		go func() {
			defer wg.Done()
			pool.DisposeAll(context.Background())
		}()
		wg.Wait()
	}
}
