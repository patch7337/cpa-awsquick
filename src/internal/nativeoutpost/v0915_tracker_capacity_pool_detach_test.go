package nativeoutpost

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/quickapi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
)

func TestV0915TrackerSharedCapacityAndPoolDetachBarrier(t *testing.T) {
	// [Auditor 2 P2-1] Two named approvals competing for one remaining wildcard slot MUST
	// consume an overflowing named approval instead of deleting "" and leaving a ghost approval.
	tr := NewToolStepTracker()
	tr.AnnounceToolStart("tc-1", "")
	tr.AnnounceToolStart("tc-2", "")
	tr.AnnounceToolStart("tc-3", "Bash")
	tr.MarkApproved("", "Read")
	tr.MarkApproved("", "Write")
	tr.MarkApproved("", "")
	tr.UnannounceWithName("tc-1", "")
	tr.RecordDispatched(tools.ParsedToolCall{ID: "tc-2", Name: "Read"})
	tr.RecordDispatched(tools.ParsedToolCall{ID: "tc-3", Name: "Bash"})
	tr.MarkGenerationDone()
	if tr.HasUnfulfilledApproval() || !tr.IsStepComplete() {
		t.Fatalf("P2-1: ghost approval remained after competing named approvals: unfulfilled=%v complete=%v unkeyed=%v",
			tr.HasUnfulfilledApproval(), tr.IsStepComplete(), tr.unkeyedApproved)
	}

	// [Auditor 2 P2-5] A session detached via detachForRetireLocked BEFORE DisposeAll
	// MUST hold cleanupWG so DisposeAll waits for its RetireSession + UnregisterOutpost.
	api := &v0914BlockingAPI{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	pool := NewSessionPool(nil, WithPoolAPI(api))
	sess := &ParkedSession{
		Key:       "conv-detach",
		AuthID:    "acct-detach",
		ThreadID:  "tid-detach",
		OutpostID: "op-detach",
		Conn:      v091AliveConn{},
		Target:    quickapi.Target{TenantURL: "https://example.invalid", BearerToken: "tok-placeholder"},
	}
	pool.RegisterBusy(sess)
	pool.mu.Lock()
	pool.detachForRetireLocked(sess)
	pool.mu.Unlock()

	var disposeDone atomic.Bool
	go func() {
		pool.DisposeAll(context.Background())
		disposeDone.Store(true)
	}()
	time.Sleep(30 * time.Millisecond)
	if disposeDone.Load() {
		t.Fatal("P2-5: DisposeAll returned before detached session entered RetireSession")
	}

	pool.RetireSession(sess, true)
	select {
	case <-api.started:
	case <-time.After(2 * time.Second):
		t.Fatal("P2-5: UnregisterOutpost was skipped for detached session after DisposeAll started")
	}
	time.Sleep(30 * time.Millisecond)
	if disposeDone.Load() {
		t.Fatal("P2-5: DisposeAll returned before detached session UnregisterOutpost completed")
	}
	close(api.release)
	deadline := time.Now().Add(2 * time.Second)
	for !disposeDone.Load() && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if !disposeDone.Load() {
		t.Fatal("P2-5: DisposeAll did not finish after detached session UnregisterOutpost released")
	}
	if api.count.Load() != 1 {
		t.Fatalf("P2-5: expected 1 UnregisterOutpost call, got %d", api.count.Load())
	}
}
