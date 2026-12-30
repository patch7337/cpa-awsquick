package nativeoutpost

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickapi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
)

type v0914BlockingAPI struct {
	stubAPI
	started chan struct{}
	release chan struct{}
	once    sync.Once
	count   atomic.Int32
}

func (a *v0914BlockingAPI) UnregisterOutpost(_ context.Context, _ config.Config, _ quickapi.Target, _ string) error {
	a.count.Add(1)
	a.once.Do(func() { close(a.started) })
	<-a.release
	return nil
}

func TestV0914TrackerAndPoolDisposeAllBarrier(t *testing.T) {
	// [Auditor 2 P2-1] UnannounceWithName("tc-1", "") with tc-1:"" and tc-2:"Write"
	// holding unkeyedApproved={"read":1, "":1} MUST consume orphaned "read" first so tc-2:"Write"
	// consumes "" and finishes cleanly.
	tr1 := NewToolStepTracker()
	tr1.AnnounceToolStart("tc-1", "")
	tr1.AnnounceToolStart("tc-2", "Write")
	tr1.MarkApproved("", "Read")
	tr1.MarkApproved("", "")
	tr1.UnannounceWithName("tc-1", "")
	tr1.RecordDispatched(tools.ParsedToolCall{ID: "tc-2", Name: "Write"})
	tr1.MarkGenerationDone()
	if tr1.HasUnfulfilledApproval() || !tr1.IsStepComplete() {
		t.Fatalf("P2-1: expected tc-2 Write to consume wildcard approval cleanly; unfulfilled=%v complete=%v unkeyed=%v",
			tr1.HasUnfulfilledApproval(), tr1.IsStepComplete(), tr1.unkeyedApproved)
	}

	// [Auditor 2 P2-2] UnannounceForeign restores borrowed anonymous approval instead of dropping it.
	tr2 := NewToolStepTracker()
	tr2.MarkApproved("", "Read")
	tr2.MarkApproved("foreign-1", "Read")
	if !tr2.UnannounceForeign("foreign-1") {
		t.Fatal("P2-2: expected UnannounceForeign to return true")
	}
	// Now verify restoring when foreign-1 explicitly borrowed an anonymous slot.
	tr2b := NewToolStepTracker()
	tr2b.AnnounceToolStart("foreign-1", "")
	tr2b.anonClaimedNamed["foreign-1"] = "Read"
	tr2b.approvedIDs["foreign-1"] = struct{}{}
	if !tr2b.UnannounceForeign("foreign-1") {
		t.Fatal("P2-2: expected UnannounceForeign(foreign-1) true")
	}
	if !tr2b.HasUnfulfilledApproval() {
		t.Fatal("P2-2: UnannounceForeign dropped borrowed anonymous approval")
	}

	// [Auditor 2 P2-3] RecordDispatched deterministically prefers exact-named __anon_approved_read
	// over wildcard __anon_approved_ across 200 iterations.
	for i := 0; i < 200; i++ {
		tr3 := NewToolStepTracker()
		tr3.MarkApproved("", "")
		tr3.MarkApproved("", "Read")
		tr3.RecordDispatched(tools.ParsedToolCall{ID: "r1", Name: "Read"})
		tr3.RecordDispatched(tools.ParsedToolCall{ID: "w1", Name: "Write"})
		tr3.MarkGenerationDone()
		if tr3.HasUnfulfilledApproval() || !tr3.IsStepComplete() {
			t.Fatalf("P2-3 iter=%d: RecordDispatched consumed wildcard instead of exact Read approval (unfulfilled=%v complete=%v)",
				i, tr3.HasUnfulfilledApproval(), tr3.IsStepComplete())
		}
	}

	// [Auditor 2 P2-4] Two concurrent DisposeAll callers MUST both wait until UnregisterOutpost
	// finishes and NEVER skip UnregisterOutpost.
	api := &v0914BlockingAPI{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
	pool := NewSessionPool(nil, WithPoolAPI(api))
	sess := &ParkedSession{
		Key:       "conv-d",
		AuthID:    "acct-d",
		ThreadID:  "tid-d",
		OutpostID: "op-d",
		Conn:      v091AliveConn{},
		Target:    quickapi.Target{TenantURL: "https://example.invalid", BearerToken: "tok-placeholder"},
	}
	pool.RegisterBusy(sess)

	var (
		wg    sync.WaitGroup
		done1 atomic.Bool
		done2 atomic.Bool
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		pool.DisposeAll(context.Background())
		done1.Store(true)
	}()
	go func() {
		defer wg.Done()
		pool.DisposeAll(context.Background())
		done2.Store(true)
	}()

	select {
	case <-api.started:
	case <-time.After(2 * time.Second):
		t.Fatal("P2-4: UnregisterOutpost was skipped or never started during concurrent DisposeAll")
	}
	time.Sleep(40 * time.Millisecond)
	if done1.Load() || done2.Load() {
		t.Fatalf("P2-4: DisposeAll returned before UnregisterOutpost completed (done1=%v done2=%v)", done1.Load(), done2.Load())
	}
	close(api.release)
	wg.Wait()
	if api.count.Load() != 1 {
		t.Fatalf("P2-4: expected exactly 1 UnregisterOutpost call, got %d", api.count.Load())
	}
}
