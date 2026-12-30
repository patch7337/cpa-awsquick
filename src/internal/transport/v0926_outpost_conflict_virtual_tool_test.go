package transport

import (
	"encoding/json"
	"testing"
)

func TestV0926OutpostConflictDedicatedChunkIdleAndVirtualTools(t *testing.T) {
	// [Auditor 3 P2-1] dedicatedOutpost Conn must NOT poison ownedThreadIDs or pass through
	// frames/chunks carrying conflicting nested _quickwork.outpost_id.
	nc := &Conn{
		snap:             AuthSnapshot{OutpostID: "op-1"},
		events:           make(chan InboundEvent, 4),
		assembler:        NewChunkAssembler(),
		stopCh:           make(chan struct{}),
		doneCh:           make(chan struct{}),
		dedicatedOutpost: true,
	}
	nc.SetLastThreadID("th-1")

	conflictFrame := Frame{
		Type:     "tool_call",
		ThreadID: "th-sibling",
		Payload:  json.RawMessage(`{"thread_id":"th-sibling","kernel_thread_id":"kt-sibling","outpost_id":"op-1","arguments":{"_quickwork":{"outpost_id":"op-2"}}}`),
	}
	nc.handleDecodedFrame(conflictFrame)
	owned := nc.OwnedThreadIDs()
	if _, bad := owned["th-sibling"]; bad {
		t.Fatalf("P2-1 conflict frame poisoned ownedThreadIDs with th-sibling: %+v", owned)
	}
	if _, bad := owned["kt-sibling"]; bad {
		t.Fatalf("P2-1 conflict frame poisoned ownedThreadIDs with kt-sibling: %+v", owned)
	}

	verified, foreign := ClassifyChunkOrigin(
		Frame{Type: "_chunked_frame", Raw: json.RawMessage(`{"type":"_chunked_frame","outpost_id":"op-1","payload":{"outpostId":"op-2"}}`)},
		`{"type":"tool_call","outpost_id":"op-1"}`,
		map[string]struct{}{"th-1": {}},
		"op-1",
		true,
	)
	if verified || !foreign {
		t.Fatalf("P2-1 outer conflict must be provenForeign, got verified=%v foreign=%v", verified, foreign)
	}

	verified2, foreign2 := ClassifyChunkOrigin(
		Frame{Type: "_chunked_frame"},
		`{"type":"tool_call","outpost_id":"op-1","arguments":{"_quickwork":{"outpost_id":"op-2"}}}`,
		map[string]struct{}{"th-1": {}},
		"op-1",
		true,
	)
	if verified2 || !foreign2 {
		t.Fatalf("P2-1 chunk0 nested _quickwork conflict must be provenForeign, got verified=%v foreign=%v", verified2, foreign2)
	}

	// [Auditor 3 P2-2] Raw vs Payload override and dual snake/camel keys inside one container must be detected.
	rawVsPayload := Frame{
		Type:    "permission_request",
		Raw:     json.RawMessage(`{"type":"permission_request","outpost_id":"op-FOREIGN","payload":{"outpost_id":"op-OWN","session_id":"th-OWN","connector_id":"custom_mcp"}}`),
		Payload: json.RawMessage(`{"outpost_id":"op-OWN","session_id":"th-OWN","connector_id":"custom_mcp"}`),
	}
	if !HasAnyForeignSessionIdentity(rawVsPayload, "op-OWN") {
		t.Fatal("P2-2A HasAnyForeignSessionIdentity missed conflicting Raw outpost_id")
	}
	if !IsForeignBroadcastFrameMulti(rawVsPayload, map[string]struct{}{"th-OWN": {}}, "op-OWN") {
		t.Fatal("P2-2A IsForeignBroadcastFrameMulti missed conflicting Raw outpost_id")
	}

	dualKeys := Frame{
		Type:    "permission_request",
		Payload: json.RawMessage(`{"outpost_id":"op-OWN","outpostId":"op-FOREIGN","session_id":"th-OWN","connector_id":"custom_mcp"}`),
	}
	if !IsForeignBroadcastFrameMulti(dualKeys, map[string]struct{}{"th-OWN": {}}, "op-OWN") {
		t.Fatal("P2-2B IsForeignBroadcastFrameMulti missed conflicting camelCase outpostId")
	}

	// [Auditor 3 P2-3] Idle Conn with NO bound threads must still refuse nothing for nested outpost conflict.
	idleNoThread := &Conn{
		stopCh: make(chan struct{}),
		snap:   AuthSnapshot{OutpostID: "op-1"},
	}
	idleConflict := Frame{
		Type:    "permission_request",
		Payload: json.RawMessage(`{"outpost_id":"op-1","connector_id":"custom_mcp","arguments":{"_quickwork":{"outpost_id":"op-2"}}}`),
	}
	if idleNoThread.shouldAutoRefuseWhileIdle(idleConflict) {
		t.Fatal("P2-3 idle Conn without threads must NOT auto-refuse frame with conflicting nested _quickwork.outpost_id")
	}

	// [Auditor 3 P2-4] Virtual outpost tool names in action_id, tool_name, _sncs.actionId, or params.name
	// must NOT be masked by a non-virtual connector_id.
	idleBound := &Conn{
		stopCh: make(chan struct{}),
		snap:   AuthSnapshot{OutpostID: "op-1"},
	}
	idleBound.SetLastThreadID("th-1")
	for _, pl := range []string{
		`{"session_id":"th-1","outpost_id":"op-1","connector_id":"custom_mcp","action_id":"tool__0123456789abcdef_bash"}`,
		`{"session_id":"th-1","outpost_id":"op-1","connector_id":"mcp__wrapper","tool_name":"device_0123456789abcdef_tool__fedcba9876543210_bash"}`,
		`{"session_id":"th-1","outpost_id":"op-1","_sncs":{"actionId":"tool__0123456789abcdef_read","sessionId":"th-1"}}`,
		`{"session_id":"th-1","outpost_id":"op-1","connector_id":"custom_mcp","params":{"name":"mcp__client_tools__tool__0123456789abcdef_read"}}`,
	} {
		f := Frame{Type: "permission_request", Payload: json.RawMessage(pl)}
		if !HasAnyVirtualOutpostToolName(f) {
			t.Fatalf("P2-4 expected HasAnyVirtualOutpostToolName=true for %s", pl)
		}
		if idleBound.shouldAutoRefuseWhileIdle(f) {
			t.Fatalf("P2-4 shouldAutoRefuseWhileIdle must return false for virtual outpost frame %s", pl)
		}
	}
}
