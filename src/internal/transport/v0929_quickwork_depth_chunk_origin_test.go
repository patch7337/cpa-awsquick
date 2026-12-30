package transport

import (
	"encoding/json"
	"testing"
)

func TestV0929Round29QuickworkDepthAndChunkOriginSplit(t *testing.T) {
	// [Auditor 3 P2-1] Bare outpost_id / offloadSessionId inside depth 1..3 tool arguments
	// must NOT be treated as frame ownership metadata (preserving TestV079 #4 invariant).
	fBiz1 := Frame{
		Type:     "tool_call",
		ThreadID: "th-active",
		Raw:      json.RawMessage(`{"arguments":{"thread_id":"db-row-99","outpost_id":"db-op-7"},"thread_id":"th-active","type":"tool_call"}`),
	}
	if th, op, _ := ExtractFrameSessionOwnership(fBiz1); th != "th-active" || op != "" {
		t.Fatalf("P2-1 biz outpost_id leaked into ownership: thread=%q outpost=%q", th, op)
	}
	if IsForeignBroadcastFrameMulti(fBiz1, map[string]struct{}{"th-active": {}}, "op-active") {
		t.Fatal("P2-1 legal tool_call with business outpost_id rejected as foreign")
	}

	fBiz3 := Frame{
		Type:     "tool_call",
		ThreadID: "th-active",
		Raw:      json.RawMessage(`{"type":"tool_call","thread_id":"th-active","arguments":{"params":{"input":{"outpost_id":"db-op-7","offloadSessionId":"db-val"}}}}`),
	}
	if th, op, _ := ExtractFrameSessionOwnership(fBiz3); th != "th-active" || op != "" {
		t.Fatalf("P2-1 depth-3 biz fields leaked into ownership: thread=%q outpost=%q", th, op)
	}
	if IsForeignBroadcastFrameMulti(fBiz3, map[string]struct{}{"th-active": {}}, "op-active") {
		t.Fatal("P2-1 depth-3 business fields rejected as foreign")
	}

	// Real _quickwork nested at depth 3 must still be detected.
	fQW3 := Frame{
		Type: "tool_call",
		Raw:  json.RawMessage(`{"type":"tool_call","arguments":{"params":{"input":{"_quickwork":{"offloadSessionId":"th-foreign"}}}}}`),
	}
	if !IsForeignBroadcastFrameMulti(fQW3, map[string]struct{}{"th-active": {}}, "") {
		t.Fatal("P2-1 depth-3 _quickwork.offloadSessionId must still be flagged foreign")
	}

	// [Auditor 3 P2-2A] Explicit conflicting chat thread_id in chunk0 must NOT be masked by outerSessMatched
	// on a non-dedicated socket.
	outerOwn := Frame{
		Type:      "_chunked_frame",
		SessionID: "th-1",
		Raw:       json.RawMessage(`{"type":"_chunked_frame","session_id":"th-1","outpost_id":"op-1"}`),
	}
	chunkForeignThread := `{"type":"tool_call","thread_id":"th-foreign","outpost_id":"op-1"}`
	v2a, f2a := ClassifyChunkOrigin(outerOwn, chunkForeignThread, map[string]struct{}{"th-1": {}}, "op-1", false)
	if v2a || !f2a {
		t.Fatalf("P2-2A conflicting chunk0 thread_id masked by outerSessMatched: verified=%v foreign=%v", v2a, f2a)
	}

	// [Auditor 3 P2-2B] Non-dedicated socket with outerOutMatched-only (no outer session_id) must NOT
	// falsely reject an own chunk whose _quickwork carries offloadSessionId.
	outerOutOnly := Frame{
		Type: "_chunked_frame",
		Raw:  json.RawMessage(`{"type":"_chunked_frame","outpost_id":"op-1"}`),
	}
	chunkOwnOffload := `{"type":"tool_call","outpost_id":"op-1","arguments":{"_quickwork":{"offloadSessionId":"offload-xyz","outpostId":"op-1"}}}`
	v2b, f2b := ClassifyChunkOrigin(outerOutOnly, chunkOwnOffload, map[string]struct{}{"th-1": {}}, "op-1", false)
	if !v2b || f2b {
		t.Fatalf("P2-2B own chunk with outerOutMatched+offloadSessionId falsely dropped: verified=%v foreign=%v", v2b, f2b)
	}
}
