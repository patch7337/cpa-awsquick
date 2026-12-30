package transport

import (
	"encoding/json"
	"testing"
	"time"
)

func TestV076PoolConfigEpochStartsAtOneAndDropConversationPoisonsInUse(t *testing.T) {
	pool := NewPool(nil)
	defer pool.CloseAll()

	if pool.configEpoch != 1 {
		t.Fatalf("expected NewPool configEpoch to start at 1 (non-zero), got %d", pool.configEpoch)
	}

	c := &Conn{
		events:      make(chan InboundEvent, 1),
		stopCh:      make(chan struct{}),
		configEpoch: pool.configEpoch,
	}
	key := ConvPoolKey{AuthID: "acct-1", ConversationKey: "conv-1"}
	entry := &poolEntry{
		key:   key,
		conn:  c,
		inUse: true,
	}
	pool.mu.Lock()
	pool.entries[key] = entry
	pool.mu.Unlock()

	// DropConversation while inUse must poison the connection and move it to activeExtra
	// without closing it prematurely, and releaseConversation must close it instead of caching.
	pool.DropConversation("acct-1", "conv-1")
	if !c.poisoned.Load() {
		t.Fatalf("expected DropConversation on inUse conn to set poisoned=true")
	}
	pool.mu.Lock()
	if _, exists := pool.entries[key]; exists {
		pool.mu.Unlock()
		t.Fatalf("expected inUse entry removed from entries after DropConversation")
	}
	if _, extra := pool.activeExtra[c]; !extra {
		pool.mu.Unlock()
		t.Fatalf("expected poisoned inUse conn tracked in activeExtra until released")
	}
	pool.mu.Unlock()

	toClose := pool.releaseConversation(key, c, true, time.Now())
	if len(toClose) != 1 || toClose[0] != c {
		t.Fatalf("expected releaseConversation to return poisoned connection for closing, got %v", toClose)
	}
	closeConns(toClose)
	if c.Alive() {
		t.Fatalf("expected poisoned connection closed after release")
	}
	pool.mu.Lock()
	if _, extra := pool.activeExtra[c]; extra {
		pool.mu.Unlock()
		t.Fatalf("expected released poisoned conn removed from activeExtra")
	}
	pool.mu.Unlock()
}

func TestV076IsForeignBroadcastFrameAndIdleFatalIsolation(t *testing.T) {
	// Frame carrying BOTH our own ThreadID and a stale SessionID must NOT be treated as foreign.
	ownFrame := Frame{
		Type:      "turn_completed",
		ThreadID:  "th-own",
		SessionID: "th-old",
	}
	if IsForeignBroadcastFrame(ownFrame, "th-own", "") {
		t.Fatalf("frame with matching ThreadID must not be classified as foreign")
	}

	// `_acp` sibling thread_id must be classified as foreign.
	acpForeign := Frame{
		Type:    "acp_permission_request",
		Payload: json.RawMessage(`{"_acp":{"thread_id":"th-sibling","request_id":"req-1"}}`),
	}
	if !IsForeignBroadcastFrame(acpForeign, "th-own", "") {
		t.Fatalf("expected _acp sibling thread_id frame to be classified as foreign")
	}

	// Sibling virtual outpost or mcp__client_tools frame must be classified as foreign on XML turn.
	nativeBroadcast := Frame{
		Type:    "approval_requested",
		Payload: json.RawMessage(`{"_sncs":{"connectorId":"mcp__client_tools","outpostId":"out-native-1","sessionId":"th-native"}}`),
	}
	if !IsForeignBroadcastFrame(nativeBroadcast, "th-own", "") {
		t.Fatalf("expected mcp__client_tools / foreign outpostId frame to be classified as foreign on XML turn")
	}
	if !IsForeignBroadcastFrame(nativeBroadcast, "th-native", "out-other") {
		t.Fatalf("expected mismatched outpostId frame to be classified as foreign on sibling native turn")
	}
	if IsForeignBroadcastFrame(nativeBroadcast, "th-native", "out-native-1") {
		t.Fatalf("expected matching outpostId frame to be accepted by its owning native turn")
	}

	// Idle socket must NOT auto-refuse session-less broadcasts or sibling session broadcasts.
	c := &Conn{}
	c.SetLastThreadID("th-own")
	if c.shouldAutoRefuseWhileIdle(Frame{Type: "tool_call", Payload: json.RawMessage(`{"tool_call_id":"tc-1","name":"bash"}`)}) {
		t.Fatalf("idle socket must not auto-refuse session-less broadcast frames")
	}
	if c.shouldAutoRefuseWhileIdle(acpForeign) {
		t.Fatalf("idle socket must not auto-refuse foreign _acp broadcast frames")
	}

	// Idle fatal frame filter: sibling session error must be ignored, while account-level auth_error is fatal.
	siblingErr := Frame{
		Type:     "error",
		ThreadID: "th-sibling",
		Payload:  json.RawMessage(`{"error":"turn_fatal","thread_id":"th-sibling"}`),
	}
	if c.isFatalIdleFrameForConn(siblingErr) {
		t.Fatalf("sibling thread error frame must not kill unrelated idle socket")
	}
	authErr := Frame{
		Type:     "auth_error",
		ThreadID: "th-sibling",
		Payload:  json.RawMessage(`{"error":"token expired"}`),
	}
	if !c.isFatalIdleFrameForConn(authErr) {
		t.Fatalf("account-level auth_error must remain fatal on idle sockets")
	}
}
