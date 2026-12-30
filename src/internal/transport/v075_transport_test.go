package transport

import (
	"encoding/json"
	"testing"
)

func TestV075IdleConnBroadcastRefusalGuard(t *testing.T) {
	c := &Conn{
		snap: AuthSnapshot{OutpostID: "out-self"},
	}
	c.SetLastThreadID("tid-self")

	// 1. Broadcast tool_call on idle/parked socket must NEVER be auto-refused.
	if c.shouldAutoRefuseWhileIdle(Frame{
		Type:    "tool_call",
		Payload: json.RawMessage(`{"tool_call_id":"tc1","tool_name":"Read","session_id":"tid-self"}`),
	}) {
		t.Fatalf("idle socket must never auto-refuse broadcast tool_call")
	}

	// 2. mcp__client_tools permission_request must NEVER be auto-refused while idle.
	if c.shouldAutoRefuseWhileIdle(Frame{
		Type:    "permission_request",
		Payload: json.RawMessage(`{"connectorId":"mcp__client_tools","actionId":"Read","sessionId":"tid-self"}`),
	}) {
		t.Fatalf("idle socket must never auto-refuse mcp__client_tools permission_request")
	}

	// 3. Foreign session permission_request must NEVER be auto-refused.
	if c.shouldAutoRefuseWhileIdle(Frame{
		Type:    "permission_request",
		Payload: json.RawMessage(`{"connectorId":"desktop_shell","actionId":"run","sessionId":"tid-sibling"}`),
	}) {
		t.Fatalf("idle socket must ignore foreign-session permission_request")
	}

	// 4. Own-session late non-client desktop permission_request IS auto-refused.
	if !c.shouldAutoRefuseWhileIdle(Frame{
		Type:    "permission_request",
		Payload: json.RawMessage(`{"connectorId":"desktop_shell","actionId":"run","sessionId":"tid-self"}`),
	}) {
		t.Fatalf("expected own-session desktop permission_request to be eligible for idle auto-refusal")
	}
}

func TestV075PoolEvictIdleForAccountPreservesInUseAndBackoff(t *testing.T) {
	p := NewPool(nil)
	defer p.CloseAll()

	activeConn := &Conn{stopCh: make(chan struct{}), doneCh: make(chan struct{}), configEpoch: 1}
	idleConn := &Conn{stopCh: make(chan struct{}), doneCh: make(chan struct{}), configEpoch: 1}
	kActive := ConvPoolKey{AuthID: "acct-1", ConversationKey: "conv-active"}
	kIdle := ConvPoolKey{AuthID: "acct-1", ConversationKey: "conv-idle"}

	p.mu.Lock()
	p.configEpoch = 1
	p.entries[kActive] = &poolEntry{key: kActive, conn: activeConn, inUse: true}
	p.entries[kIdle] = &poolEntry{key: kIdle, conn: idleConn, inUse: false}
	p.dialAttempts["acct-1"] = 3
	p.mu.Unlock()

	evicted := p.EvictIdleForAccount("acct-1")
	if evicted != 1 {
		t.Fatalf("expected 1 idle conn evicted, got %d", evicted)
	}
	if !activeConn.Alive() {
		t.Fatalf("EvictIdleForAccount must not close in-use conn")
	}
	_, activeCount, totalCount := p.AccountConnStats("acct-1")
	if activeCount != 1 || totalCount != 1 {
		t.Fatalf("expected active in-use conn preserved in AccountConnStats, got active=%d total=%d", activeCount, totalCount)
	}
	p.mu.Lock()
	attempts := p.dialAttempts["acct-1"]
	p.mu.Unlock()
	if attempts != 3 {
		t.Fatalf("EvictIdleForAccount must preserve dialAttempts backoff state, got %d", attempts)
	}

	// DropAccountIdle (auth invalidation) must move inUse conn into activeExtra with epoch=0 so
	// AccountConnStats still tracks it accurately until turn completion.
	_ = p.DropAccountIdle("acct-1")
	_, activeAfterDrop, totalAfterDrop := p.AccountConnStats("acct-1")
	if activeAfterDrop != 1 || totalAfterDrop != 1 {
		t.Fatalf("expected DropAccountIdle to retain inUse tracking via activeExtra, got active=%d total=%d", activeAfterDrop, totalAfterDrop)
	}
	if activeConn.configEpoch != 0 {
		t.Fatalf("expected detached inUse conn epoch reset to 0 so it closes on return")
	}
}
