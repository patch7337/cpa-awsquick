package nativeoutpost

import (
	"sync"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickapi"
)

func TestV093TrackerLateAnnounceAndPoolParkRace(t *testing.T) {
	// [P0-1] Late Announce / MarkApproved / AnnounceAnonymous after MarkGenerationDone
	// reopen t.open (preserving v0.9.1 IsGenerationDone()==false) while keeping HasSeenGenerationDone()==true,
	// and Unannounce immediately restores IsGenerationDone()==true.
	for _, tc := range []struct {
		name string
		fn   func(tr *ToolStepTracker)
		id   string
	}{
		{"Announce", func(tr *ToolStepTracker) { tr.Announce("tc-1") }, "tc-1"},
		{"MarkApproved", func(tr *ToolStepTracker) { tr.MarkApproved("tc-2", "Read") }, "tc-2"},
		{"AnnounceAnonymous", func(tr *ToolStepTracker) { tr.AnnounceAnonymous("Read") }, ""},
	} {
		tr := NewToolStepTracker()
		tr.MarkGenerationDone()
		tc.fn(tr)
		if !tr.HasSeenGenerationDone() {
			t.Fatalf("%s: expected HasSeenGenerationDone()==true after MarkGenerationDone", tc.name)
		}
		if tr.AnnouncedCount() != 1 {
			t.Fatalf("%s: expected AnnouncedCount()==1, got %d", tc.name, tr.AnnouncedCount())
		}
		tr.Unannounce(tc.id)
		if !tr.IsGenerationDone() || !tr.HasSeenGenerationDone() || tr.AnnouncedCount() != 0 {
			t.Fatalf("%s: expected done=true seenDone=true count=0 after Unannounce, got done=%v seen=%v count=%d", tc.name, tr.IsGenerationDone(), tr.HasSeenGenerationDone(), tr.AnnouncedCount())
		}
	}

	// [P1-5] Concurrent Park + UpdateSessionRuntime + idleTimer must be -race clean.
	pool := NewSessionPool(nil)
	sess := &ParkedSession{
		Key:             "k-race",
		AuthID:          "acct-race",
		ConversationKey: "conv-race",
		Conn:            v091AliveConn{},
		OutpostID:       "op-1",
		ThreadID:        "th-1",
		Busy:            true,
		IsIncognito:     true,
		Cfg:             config.Default(),
	}
	gen := pool.GetGeneration(sess.AuthID)
	if !pool.RegisterBusyIfGen(sess, gen) {
		t.Fatal("RegisterBusyIfGen failed")
	}

	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				cfg := config.Default()
				cfg.CloudSessionCleanup = !cfg.CloudSessionCleanup
				pool.UpdateSessionRuntime(sess, quickapi.Target{}, cfg, nil, false)
			}
		}
	}()
	for i := 0; i < 20; i++ {
		pool.Park(sess, []string{"tc-r"}, nil, 10*time.Millisecond)
		time.Sleep(time.Millisecond)
	}
	close(stop)
	wg.Wait()
	pool.RetireSession(sess, false)
}
