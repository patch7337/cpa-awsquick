package cloudcleanup

import (
	"context"
	"sync"
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickapi"
)

func TestV0913CleanerEnqueueAndStopRaceFree(t *testing.T) {
	cfg := config.Default()
	cfg.CloudSessionCleanup = true
	for i := 0; i < 30; i++ {
		c := New(Deps{CfgStore: config.NewStore(cfg)})
		c.RPC = func(_ context.Context, _ config.Config, _ quickapi.Target, _, _ string, _ map[string]string, _ map[string]any) ([]byte, int, map[string]any, int, error) {
			return []byte(`{}`), 200, nil, 0, nil
		}
		c.RememberCredential("acct-c", auth.Credential{
			Provider:     "social",
			AWSAccountID: "111111111111",
			AccessToken:  "tok-placeholder",
			RefreshToken: "rt-placeholder",
		}, "", "")
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			c.EnqueueThread("acct-c", "thread-abc123")
		}()
		go func() {
			defer wg.Done()
			c.Stop()
		}()
		wg.Wait()
		c.Stop()
		if !c.stopped.Load() {
			t.Fatalf("iter %d: Stop() must be idempotent and leave stopped=true", i)
		}
		// Post-race invariants: the stopped cleaner accepts no new jobs (a job that raced in
		// before Stop() may legitimately sit in the buffer, but nothing may be appended after
		// it), keeps no credentials, and leaves no worker goroutine behind.
		c.Mu.Lock()
		queueBefore := len(c.Queue)
		c.Mu.Unlock()
		c.EnqueueThread("acct-c", "thread-after-stop")
		c.RememberCredential("acct-late", auth.Credential{AccessToken: "late"}, "", "")
		c.Mu.Lock()
		creds := len(c.Creds)
		queueAfter := len(c.Queue)
		c.Mu.Unlock()
		if creds != 0 || queueAfter != queueBefore {
			t.Fatalf("iter %d: stopped cleaner must accept no jobs/creds after Stop: creds=%d queue %d->%d", i, creds, queueBefore, queueAfter)
		}
		if c.Enabled() {
			t.Fatalf("iter %d: stopped cleaner must report disabled", i)
		}
	}
}
