package transport

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestV0927ChunkConflictStreamingRoutingAndIdleNonDedicated(t *testing.T) {
	// [Auditor 3 P2-1] ClassifyChunkOrigin must inspect chunk0Data even when outer matches ownOut/ownThreads.
	outerOwn := Frame{
		Type: "_chunked_frame",
		Raw:  json.RawMessage(`{"type":"_chunked_frame","chunk_id":"c1","chunk_index":0,"total_chunks":2,"outpost_id":"op-1"}`),
	}
	v1, f1 := ClassifyChunkOrigin(outerOwn, `{"type":"tool_call","outpost_id":"op-2"}`, map[string]struct{}{"th-1": {}}, "op-1", true)
	if v1 || !f1 {
		t.Fatalf("P2-1 outer matched ownOut but chunk0 conflicts: got verified=%v foreign=%v", v1, f1)
	}
	v2, f2 := ClassifyChunkOrigin(outerOwn, `{"type":"tool_call","outpost_id":"op-1","arguments":{"_quickwork":{"outpost_id":"op-2"}}}`, map[string]struct{}{"th-1": {}}, "op-1", true)
	if v2 || !f2 {
		t.Fatalf("P2-1 nested _quickwork conflict in chunk0 skipped: got verified=%v foreign=%v", v2, f2)
	}
	v3, f3 := ClassifyChunkOrigin(Frame{Type: "_chunked_frame", SessionID: "th-1"}, `{"type":"tool_call","outpost_id":"op-1","arguments":{"_quickwork":{"outpost_id":"op-2"}}}`, map[string]struct{}{"th-1": {}}, "op-1", false)
	if v3 || !f3 {
		t.Fatalf("P2-1 outer matched ownThreads but chunk0 conflicts: got verified=%v foreign=%v", v3, f3)
	}

	// [Auditor 3 P2-2] scanChunkEnvelopeStrings unwraps stringified JSON, _sncs._quickwork, and 3-layer args.
	for _, chunk0 := range []string{
		`{"type":"tool_call","outpost_id":"op-1","arguments":{"_quickwork":"{\"outpost_id\":\"op-2\"}"}}`,
		`{"type":"tool_call","outpost_id":"op-1","arguments":"{\"_quickwork\":{\"outpost_id\":\"op-2\"}}"}`,
		`{"type":"tool_call","outpost_id":"op-1","payload":{"_sncs":{"_quickwork":{"outpost_id":"op-2"}}}}`,
		`{"type":"tool_call","outpost_id":"op-1","arguments":{"params":{"input":{"_quickwork":{"outpost_id":"op-2"}}}}}`,
	} {
		v, f := ClassifyChunkOrigin(Frame{Type: "_chunked_frame"}, chunk0, map[string]struct{}{"th-1": {}}, "op-1", true)
		if v || !f {
			t.Fatalf("P2-2 expected provenForeign for %s, got verified=%v foreign=%v", chunk0, v, f)
		}
		// Ensure consistency with post-reassembly collectAllFrameOutpostIDs.
		ids := collectAllFrameOutpostIDs(Frame{Type: "tool_call", Raw: json.RawMessage(chunk0)})
		sawOp2 := false
		for _, id := range ids {
			if id == "op-2" {
				sawOp2 = true
			}
		}
		if !sawOp2 {
			t.Fatalf("P2-2 collectAllFrameOutpostIDs missed op-2 in %s (got %+v)", chunk0, ids)
		}
	}

	// [Auditor 3 P2-3] Deeply nested `payload` (object + stringified layers) cannot forge outpost proof or recurse unboundedly.
	deep := `{"outpost_id":"op-foreign"}`
	for i := 0; i < 40; i++ {
		deep = `{"payload":` + deep + `}`
	}
	for i := 0; i < 5; i++ {
		b, _ := json.Marshal(map[string]any{"payload": deep})
		deep = string(b)
	}
	if ids := collectAllFrameOutpostIDs(Frame{Type: "tool_call", Raw: json.RawMessage(deep)}); len(ids) != 0 {
		t.Fatalf("P2-3 deeply nested inner payload must NOT be treated as routing envelope, got %+v", ids)
	}
	if !strings.Contains(deep, "op-foreign") {
		t.Fatal("sanity")
	}

	// [Auditor 3 P2-4] `_sncs.params.name` virtual tool name is detected and never idle-refused.
	sncsFrame := Frame{
		Type:    "approval_requested",
		Payload: json.RawMessage(`{"session_id":"th-1","outpost_id":"op-1","_sncs":{"connectorId":"custom_mcp","actionId":"run","sessionId":"th-1","params":{"name":"mcp__client_tools__tool__0123456789abcdef_bash"}}}`),
	}
	if !HasAnyVirtualOutpostToolName(sncsFrame) {
		t.Fatal("P2-4 expected HasAnyVirtualOutpostToolName=true for _sncs.params.name")
	}
	idleDed := &Conn{stopCh: make(chan struct{}), snap: AuthSnapshot{OutpostID: "op-1"}, dedicatedOutpost: true}
	idleDed.SetLastThreadID("th-1")
	if idleDed.shouldAutoRefuseWhileIdle(sncsFrame) {
		t.Fatal("P2-4 shouldAutoRefuseWhileIdle must return false for _sncs.params.name virtual tool")
	}

	// [Auditor 3 P2-5] Session-less blocking RPC on a NON-dedicated shared-outpost Conn must NOT be idle-refused.
	sharedConn := &Conn{stopCh: make(chan struct{}), snap: AuthSnapshot{OutpostID: "op-shared"}, dedicatedOutpost: false}
	sharedRPC := Frame{Type: "credential_request", Payload: json.RawMessage(`{"request_id":"r1","outpost_id":"op-shared"}`)}
	if sharedConn.shouldAutoRefuseWhileIdle(sharedRPC) {
		t.Fatal("P2-5 non-dedicated shared outpost conn must NOT auto-refuse session-less blocking RPC")
	}
	dedConn := &Conn{stopCh: make(chan struct{}), snap: AuthSnapshot{OutpostID: "op-shared"}, dedicatedOutpost: true}
	if !dedConn.shouldAutoRefuseWhileIdle(sharedRPC) {
		t.Fatal("P2-5 dedicated outpost conn should still auto-refuse own session-less blocking RPC")
	}
}
