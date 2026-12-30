package transport

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestV0928ChunkOriginLargeUnwrapDepth3AndSessionless(t *testing.T) {
	// [Auditor 3 P2-1A] Non-dedicated outerSessMatched must NOT falsely drop own chunk carrying offloadSessionId.
	outerOwn := Frame{
		Type:      "_chunked_frame",
		SessionID: "th-1",
		Raw:       json.RawMessage(`{"type":"_chunked_frame","session_id":"th-1","outpost_id":"op-1"}`),
	}
	chunk0Own := `{"type":"tool_call","outpost_id":"op-1","arguments":{"_quickwork":{"offloadSessionId":"offload-xyz","outpostId":"op-1"}}}`
	v1a, f1a := ClassifyChunkOrigin(outerOwn, chunk0Own, map[string]struct{}{"th-1": {}}, "op-1", false)
	if !v1a || f1a {
		t.Fatalf("P2-1A own chunk with outerSessMatched dropped: verified=%v foreign=%v", v1a, f1a)
	}

	// [Auditor 3 P2-1B] Dedicated socket seeing foreign thread_id WITHOUT matching outpost_id in prefix must defer (false, false).
	v1b, f1b := ClassifyChunkOrigin(Frame{Type: "_chunked_frame"}, `{"type":"tool_call","thread_id":"th-foreign","payload":"..."}`, map[string]struct{}{"th-1": {}}, "op-1", true)
	if v1b || f1b {
		t.Fatalf("P2-1B unverified dedicated chunk must defer (false, false), got verified=%v foreign=%v", v1b, f1b)
	}

	// [Auditor 3 P2-2] >256 KiB stringified JSON routing container must NOT be silently skipped.
	pad := strings.Repeat("a", 260*1024)
	argsBytes, _ := json.Marshal(map[string]any{"content": pad, "_quickwork": map[string]any{"outpost_id": "op-2"}})
	rawBig, _ := json.Marshal(map[string]any{"type": "tool_call", "outpost_id": "op-1", "arguments": string(argsBytes)})
	fBig := Frame{Type: "tool_call", Raw: rawBig}
	if FrameMatchesDedicatedOutpost(fBig, "op-1") {
		t.Fatal("P2-2 >256KiB stringified _quickwork.outpost_id conflict was skipped")
	}
	if !IsForeignBroadcastFrameMulti(fBig, map[string]struct{}{"th-1": {}}, "op-1") {
		t.Fatal("P2-2 IsForeignBroadcastFrameMulti missed >256KiB stringified foreign outpost")
	}

	// [Auditor 3 P2-3] extractNestedQuickworkMeta matches argDepth=3 (arguments.params.input._quickwork).
	deepChunk := `{"type":"tool_call","arguments":{"params":{"input":{"_quickwork":{"offloadSessionId":"th-foreign"}}}}}`
	fDeep := Frame{Type: "tool_call", Raw: json.RawMessage(deepChunk)}
	if !IsForeignBroadcastFrameMulti(fDeep, map[string]struct{}{"th-1": {}}, "") {
		t.Fatal("P2-3 extractNestedQuickworkMeta missed 3-layer nested _quickwork.offloadSessionId")
	}

	// [Auditor 3 P2-4] Session-less socket must NOT auto-refuse shared-outpost credential_request or virtual tool approvals.
	sharedCredReq := Frame{Type: "credential_request", Payload: json.RawMessage(`{"request_id":"r1","outpost_id":"op-shared"}`)}
	if ShouldAutoRefuseOnSessionlessSocket(sharedCredReq, "op-shared", false) {
		t.Fatal("P2-4 non-dedicated session-less socket must NOT refuse shared-outpost credential_request")
	}
	virtApproval := Frame{
		Type:    "approval_requested",
		Payload: json.RawMessage(`{"outpost_id":"op-shared","_sncs":{"connectorId":"custom_mcp","params":{"name":"mcp__client_tools__tool__0123456789abcdef_bash"}}}`),
	}
	if !HasAnyForeignSessionIdentity(virtApproval, "op-shared") {
		t.Fatal("P2-4 HasAnyForeignSessionIdentity must unconditionally flag virtual outpost tool approval")
	}
	if ShouldAutoRefuseOnSessionlessSocket(virtApproval, "op-shared", true) {
		t.Fatal("P2-4 session-less socket must NOT refuse virtual outpost tool approval even when dedicated")
	}
}
