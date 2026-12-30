package claude

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickapi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
)

// scriptedCloudRPC records completed cleanup calls; handle (optional) decides the outcome and
// may block or panic to exercise the worker's lifecycle handling.
type scriptedCloudRPC struct {
	mu     sync.Mutex
	calls  []string
	handle func(ctx context.Context, method, path string) (int, error)
}

func (f *scriptedCloudRPC) call(ctx context.Context, _ config.Config, _ quickapi.Target, innerPath, method string, _ map[string]string, _ map[string]any) ([]byte, int, map[string]any, int, error) {
	status, err := http.StatusOK, error(nil)
	if f.handle != nil {
		status, err = f.handle(ctx, method, innerPath)
	}
	f.mu.Lock()
	f.calls = append(f.calls, method+" "+innerPath)
	f.mu.Unlock()
	return nil, status, map[string]any{}, status, err
}

func (f *scriptedCloudRPC) snapshot() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls...)
}

func (f *scriptedCloudRPC) waitFor(t *testing.T, want ...string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Join(f.snapshot(), "|") == strings.Join(want, "|") {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("cleanup calls = %v, want %v", f.snapshot(), want)
}

var cleanupTestKey = session.SessionKey{AuthID: "acct-run", ConversationKey: "conv-run"}

func newEnabledCleaner(t *testing.T, rpc *scriptedCloudRPC) (*Executor, *cloudSessionCleaner) {
	t.Helper()
	cfg := config.Default()
	cfg.CloudSessionCleanup = true
	exec := NewExecutor(config.NewStore(cfg), nil, nil, nil, nil, session.NewManager(), nil)
	t.Cleanup(exec.Shutdown)
	c := exec.cloudCleaner
	c.RPC = rpc.call
	c.QuiescePoll = 5 * time.Millisecond
	c.RememberCredential(cleanupTestKey.AuthID, auth.Credential{Type: "awsquick", Provider: "social", AccessToken: "tok"}, "", "")
	return exec, c
}

func setQuiescing(exec *Executor, v bool) {
	exec.lifeMu.Lock()
	exec.quiescing = v
	exec.lifeMu.Unlock()
}

func TestV062CloudCleanupWorkerDeletesThenPurgesAndTreats404AsGone(t *testing.T) {
	rpc := &scriptedCloudRPC{handle: func(_ context.Context, method, _ string) (int, error) {
		if method == http.MethodDelete {
			return http.StatusNotFound, nil
		}
		return http.StatusOK, nil
	}}
	_, c := newEnabledCleaner(t, rpc)
	c.OnThreadAbandoned(cleanupTestKey, "th-gone")
	rpc.waitFor(t, "DELETE store/sessions/th-gone", "POST store/sessions/purge")
}

func TestV062CloudCleanupKeepsJobsWhileQuiescing(t *testing.T) {
	rpc := &scriptedCloudRPC{}
	exec, c := newEnabledCleaner(t, rpc)
	setQuiescing(exec, true)
	c.OnThreadAbandoned(cleanupTestKey, "th-quiesce")
	time.Sleep(60 * time.Millisecond)
	if got := rpc.snapshot(); len(got) != 0 {
		t.Fatalf("no cleanup calls may run while the executor is quiescing, got %v", got)
	}
	setQuiescing(exec, false)
	rpc.waitFor(t, "DELETE store/sessions/th-quiesce", "POST store/sessions/purge")
}

func TestV062CloudCleanupSurvivesPanicInOneJob(t *testing.T) {
	rpc := &scriptedCloudRPC{handle: func(_ context.Context, method, path string) (int, error) {
		if path == "store/sessions/th-panic" {
			panic("malformed upstream response")
		}
		return http.StatusOK, nil
	}}
	_, c := newEnabledCleaner(t, rpc)
	c.OnThreadAbandoned(cleanupTestKey, "th-panic")
	c.OnThreadAbandoned(cleanupTestKey, "th-next")
	rpc.waitFor(t, "DELETE store/sessions/th-next", "POST store/sessions/purge")
}

func TestV062CloudCleanupShutdownCancelsInFlightAndDisables(t *testing.T) {
	started := make(chan struct{})
	var once sync.Once
	rpc := &scriptedCloudRPC{handle: func(ctx context.Context, _, _ string) (int, error) {
		once.Do(func() { close(started) })
		<-ctx.Done() // only stop() can end this call before the 20 s call timeout
		return 0, ctx.Err()
	}}
	exec, c := newEnabledCleaner(t, rpc)
	c.OnThreadAbandoned(cleanupTestKey, "th-inflight")
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatalf("cleanup worker never started")
	}
	exec.Shutdown()
	rpc.waitFor(t, "DELETE store/sessions/th-inflight")

	c.OnThreadAbandoned(cleanupTestKey, "th-after-shutdown")
	c.RememberCredential("acct-late", auth.Credential{AccessToken: "late"}, "", "")
	c.Mu.Lock()
	creds := len(c.Creds)
	c.Mu.Unlock()
	if len(c.Queue) != 0 || creds != 0 {
		t.Fatalf("a stopped cleaner must accept no jobs and keep no credentials: queue=%d creds=%d", len(c.Queue), creds)
	}
	time.Sleep(30 * time.Millisecond)
	rpc.waitFor(t, "DELETE store/sessions/th-inflight")
}
