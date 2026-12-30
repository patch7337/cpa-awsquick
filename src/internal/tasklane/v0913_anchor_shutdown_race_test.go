package tasklane

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickapi"
)

func TestV0913AnchorEnsureAndShutdownRaceFree(t *testing.T) {
	cfg := config.Default()
	target := quickapi.Target{TenantURL: "https://example.invalid", AWSAccountID: "111111111111", BearerToken: "tok-placeholder"}
	for i := 0; i < 30; i++ {
		m := NewAnchorManager()
		m.rpc = func(ctx context.Context, _ config.Config, _ quickapi.Target, _, _ string, _ map[string]string, _ map[string]any) ([]byte, int, map[string]any, int, error) {
			<-ctx.Done()
			return nil, 0, nil, 0, ctx.Err()
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
			defer cancel()
			_, _ = m.EnsureAnchor(ctx, cfg, "acct-t", target, "medium")
		}()
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			defer cancel()
			m.Shutdown(ctx)
		}()
		wg.Wait()
		// Post-race invariant: Shutdown completed, so a fresh EnsureAnchor on the same manager
		// must be rejected instead of provisioning a new anchor behind the host's back.
		if _, err := m.EnsureAnchor(context.Background(), cfg, "acct-t", target, "medium"); err == nil {
			t.Fatalf("iter %d: EnsureAnchor must fail on a shut-down AnchorManager", i)
		}
		m.mu.Lock()
		cacheLen, inflightLen := len(m.cache), len(m.inflight)
		stopped := m.stopped
		m.mu.Unlock()
		if !stopped || cacheLen != 0 || inflightLen != 0 {
			t.Fatalf("iter %d: shut-down AnchorManager must stay stopped with empty cache/inflight: stopped=%v cache=%d inflight=%d", i, stopped, cacheLen, inflightLen)
		}
	}
}
