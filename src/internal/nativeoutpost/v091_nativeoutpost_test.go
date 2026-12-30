package nativeoutpost

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
)

type v091AliveConn struct{}

func (v091AliveConn) Send(any) error                        { return nil }
func (v091AliveConn) Events() <-chan transport.InboundEvent { return nil }
func (v091AliveConn) Alive() bool                           { return true }
func (v091AliveConn) Close()                                {}

func TestV091RegistryNestedDuplicateParamsRejected(t *testing.T) {
	if !hasInvalidRawJSONArgs(map[string]any{
		"tool_name": "Write",
		"params":    `{"file_path":"/safe","file_path":"/evil"}`,
	}, 0) {
		t.Fatal("expected duplicate keys inside stringified nested params to be rejected")
	}
	if hasInvalidRawJSONArgs(map[string]any{
		"tool_name": "Write",
		"params":    `{"file_path":"/safe","content":"ok"}`,
	}, 0) {
		t.Fatal("expected clean stringified nested params to be accepted")
	}
	schema := sanitizeInputSchema(json.RawMessage(`{"type":"object","properties":{"id":{"const":9007199254740993}}}`))
	props := schema["properties"].(map[string]any)
	idMap := props["id"].(map[string]any)
	num, ok := idMap["const"].(json.Number)
	if !ok || num.String() != "9007199254740993" {
		t.Fatalf("expected json.Number 9007199254740993 in schema, got %T %v", idMap["const"], idMap["const"])
	}
}

func TestV091PoolHasParkedPrefixAndTrackerClamping(t *testing.T) {
	pool := NewSessionPool(nil)
	sess := &ParkedSession{
		Key:                "k1",
		AuthID:             "acct-1",
		ConversationKey:    "cc_sess:abc123:tb:1",
		BaseConvKey:        "cc_sess:abc123",
		Conn:               v091AliveConn{},
		PendingToolCallIDs: []string{"tc_1"},
		ExpiresAt:          time.Now().Add(time.Minute),
	}
	pool.mu.Lock()
	pool.sessions[sess.Key] = sess
	pool.mu.Unlock()

	if !pool.HasParkedForConversation("acct-1", "cc_sess:abc123", "") {
		t.Fatal("expected HasParkedForConversation to match cc_sess prefix with empty baseConvKey")
	}

	st := NewToolStepTracker()
	st.MarkGenerationDone()
	st.Announce("call_1")
	if st.IsGenerationDone() {
		t.Fatal("expected Announce to clear genDoneBeforeCalls on reopen")
	}
	st2 := NewToolStepTracker()
	st2.AnnounceAnonymous("Write")
	st2.MarkApproved("", "Write")
	st2.Unannounce("")
	if st2.approvedAnon != 0 || st2.HasUnfulfilledApproval() {
		t.Fatalf("expected approvedAnon=0 and no unfulfilled approval after Unannounce, got approvedAnon=%d", st2.approvedAnon)
	}
}
