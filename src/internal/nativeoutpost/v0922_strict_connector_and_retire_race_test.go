package nativeoutpost

import (
	"context"
	"encoding/json"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/quickapi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
)

type v0922ClosableConn struct {
	closed atomic.Bool
}

func (c *v0922ClosableConn) Alive() bool                           { return !c.closed.Load() }
func (c *v0922ClosableConn) Send(_ any) error                      { return nil }
func (c *v0922ClosableConn) Events() <-chan transport.InboundEvent { return nil }
func (c *v0922ClosableConn) Close()                                { c.closed.Store(true) }

func TestV0922StrictConnectorPrefixAndRetireIfParkedSeqRace(t *testing.T) {
	// [Auditor 2 P1 #2] Unverified broadcast frames must reject device-less `mcp__client_tools__*`
	// when the registry uses a deviceSlug, while keeping verified/ResolveClientName working.
	decls := []tools.ToolDecl{
		{Name: "Read", InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}}}`)},
	}
	reg := NewToolRegistry(decls, "dev-v0922", "", MaxNativeOutpostTools)
	alias := reg.GetAlias("Read")
	if alias == "" {
		t.Fatal("expected non-empty alias for Read")
	}
	sharedWire := NativeClientConnectorName + "__" + alias
	sharedWireSingle := NativeClientConnectorName + "_" + alias
	if reg.IsRegisteredModelToolNameStrict(sharedWire, false) {
		t.Fatalf("P1 #2 expected IsRegisteredModelToolNameStrict(%q, false) == false", sharedWire)
	}
	if reg.IsRegisteredModelToolNameStrict(sharedWireSingle, false) {
		t.Fatalf("P1 #2 expected IsRegisteredModelToolNameStrict(%q, false) == false", sharedWireSingle)
	}
	if !reg.IsRegisteredModelToolNameStrict(sharedWire, true) {
		t.Fatalf("P1 #2 expected IsRegisteredModelToolNameStrict(%q, true) == true", sharedWire)
	}
	if got := reg.ResolveClientName(sharedWire); got != "Read" {
		t.Fatalf("P1 #2 expected ResolveClientName(%q) == 'Read', got %q", sharedWire, got)
	}
	if reg.deviceSlug != "" {
		scoped := reg.deviceSlug + "__" + alias
		if !reg.IsRegisteredModelToolNameStrict(scoped, false) {
			t.Fatalf("P1 #2 expected device-scoped name %q accepted even when unverified", scoped)
		}
	}

	// [Auditor 2 P2 #3] Concurrent retireIfParkedSeq vs BorrowForToolResultsScoped must never
	// retire or close a session that BorrowForToolResultsScoped returned.
	api := &stubAPI{}
	for i := 0; i < 100; i++ {
		pool := NewSessionPool(nil, WithPoolAPI(api), WithPoolIdleTTL(time.Minute))
		conn := &v0922ClosableConn{}
		sess := &ParkedSession{
			Key:             "conv-v0922",
			ConversationKey: "conv-v0922",
			BaseConvKey:     "base-v0922",
			AuthID:          "acct-v0922",
			ThreadID:        "tid-v0922",
			OutpostID:       "op-v0922",
			Conn:            conn,
			Target:          quickapi.Target{TenantURL: "https://example.invalid", BearerToken: "tok-placeholder"},
		}
		pool.Park(sess, []string{"tc-1"}, nil, 0)
		pool.mu.Lock()
		expectedSeq := sess.parkSeq
		pool.mu.Unlock()

		var (
			wg       sync.WaitGroup
			borrowed *ParkedSession
		)
		wg.Add(2)
		go func() {
			defer wg.Done()
			pool.retireIfParkedSeq(sess, expectedSeq, false)
		}()
		go func() {
			defer wg.Done()
			borrowed = pool.BorrowForToolResultsScoped("acct-v0922", "conv-v0922", "base-v0922", []string{"tc-1"})
		}()
		wg.Wait()

		if borrowed != nil {
			if pool.IsSessionDead(borrowed) || conn.closed.Load() {
				t.Fatalf("iter %d: P2 #3 borrowed session was retired/closed underneath borrower", i)
			}
			pool.RetireSession(borrowed, false)
		}
		pool.DisposeAll(context.Background())
	}
}
