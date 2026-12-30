package transport

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestV0930Round30TransportRoutingAndChunkEviction(t *testing.T) {
	// [Auditor 3 P2-1A] Dedicated socket with conflicting chunk0 thread_id and NO chunk0 outpost_id
	// must defer (false, false), never return verifiedOwn=true on outerOutMatched alone.
	outerDed := Frame{
		Type: "_chunked_frame",
		Raw:  json.RawMessage(`{"type":"_chunked_frame","session_id":"th-1","outpost_id":"op-1"}`),
	}
	v1a, f1a := ClassifyChunkOrigin(outerDed, `{"type":"tool_call","thread_id":"th-foreign","payload":"..."}`, map[string]struct{}{"th-1": {}}, "op-1", true)
	if v1a || f1a {
		t.Fatalf("P2-1A dedicated conflicting thread without chunk0 outpost_id got (%v,%v), want (false,false)", v1a, f1a)
	}

	// [Auditor 3 P2-1B] Non-dedicated shared outpost with outerOutMatched only (no chunk0 outpost_id/thread_id)
	// must defer (false, false).
	outerShared := Frame{
		Type: "_chunked_frame",
		Raw:  json.RawMessage(`{"type":"_chunked_frame","outpost_id":"op-shared"}`),
	}
	v1b, f1b := ClassifyChunkOrigin(outerShared, `{"type":"tool_call","arguments":{"_quickwork":{"offloadSessionId":"th-foreign"}}}`, map[string]struct{}{"th-1": {}}, "op-shared", false)
	if v1b || f1b {
		t.Fatalf("P2-1B shared outerOutMatched-only offload got (%v,%v), want (false,false)", v1b, f1b)
	}
	v1c, f1c := ClassifyChunkOrigin(outerShared, "", map[string]struct{}{"th-1": {}}, "op-shared", false)
	if v1c || f1c {
		t.Fatalf("P2-1B empty chunk0 on shared outpost got (%v,%v), want (false,false)", v1c, f1c)
	}

	// [Auditor 3 P2-2] `_quickwork.sessionId` maps to offloadSessionId (consistent with extractNestedQuickworkMeta).
	outerOp := Frame{Type: "_chunked_frame", Raw: json.RawMessage(`{"type":"_chunked_frame","outpost_id":"op-1"}`)}
	chunkQW := `{"type":"tool_call","outpost_id":"op-1","arguments":{"_quickwork":{"sessionId":"offload-xyz","outpostId":"op-1"}}}`
	v2, f2 := ClassifyChunkOrigin(outerOp, chunkQW, map[string]struct{}{"th-1": {}}, "op-1", false)
	if !v2 || f2 {
		t.Fatalf("P2-2 _quickwork.sessionId misclassified as chat thread: (%v,%v)", v2, f2)
	}

	// [Auditor 3 P2-3] Non-root `"type":"text_delta"` inside _quickwork must NOT trigger verifiedOwn=true.
	chunkType := `{"arguments":{"_quickwork":{"type":"text_delta"}},"pad":"` + strings.Repeat("x", 4200) + `","thread_id":"th-foreign","type":"tool_call"}`
	v3, f3 := ClassifyChunkOrigin(Frame{Type: "_chunked_frame"}, chunkType, map[string]struct{}{"th-active": {}}, "op-1", false)
	if v3 || f3 {
		t.Fatalf("P2-3 nested _quickwork.type triggered false verifiedOwn: (%v,%v)", v3, f3)
	}

	// [Auditor 3 P2-4] _sncs/_acp stringified parsing, stringified payload in extractFrameMap,
	// 4-layer stringified unwrapDepth parity, and root_session_id in ExtractFrameSessionOwnership.
	fSNCSQW := Frame{Type: "tool_call", Raw: json.RawMessage(`{"type":"tool_call","_sncs":{"_quickwork":{"offloadSessionId":"th-foreign"}}}`)}
	if !IsForeignBroadcastFrameMulti(fSNCSQW, map[string]struct{}{"th-active": {}}, "") {
		t.Fatal("P2-4 _sncs._quickwork.offloadSessionId missed")
	}
	fACPStr := Frame{Type: "tool_call", Raw: json.RawMessage(`{"type":"tool_call","_acp":"{\"thread_id\":\"th-foreign\"}"}`)}
	if !IsForeignBroadcastFrameMulti(fACPStr, map[string]struct{}{"th-active": {}}, "") || !HasAnyForeignSessionIdentity(fACPStr, "") {
		t.Fatal("P2-4 stringified _acp.thread_id missed")
	}
	fSNCSStr := Frame{Type: "permission_request", Raw: json.RawMessage(`{"type":"permission_request","_sncs":"{\"sessionId\":\"th-foreign\"}"}`)}
	if !HasAnyForeignSessionIdentity(fSNCSStr, "") {
		t.Fatal("P2-4 stringified _sncs.sessionId missed")
	}
	fPlStr := Frame{Type: "tool_call", Raw: json.RawMessage(`{"type":"tool_call","payload":"{\"thread_id\":\"th-foreign\",\"arguments\":{\"_quickwork\":{\"offloadSessionId\":\"th-foreign\"}}}"}`)}
	if !IsForeignBroadcastFrameMulti(fPlStr, map[string]struct{}{"th-active": {}}, "") || !HasAnyForeignSessionIdentity(fPlStr, "") {
		t.Fatal("P2-4 stringified payload missed")
	}
	fDeep4 := Frame{Type: "tool_call", Raw: json.RawMessage(`{"type":"tool_call","outpost_id":"op-1","arguments":"{\"params\":\"{\\\"input\\\":\\\"{\\\\\\\"_quickwork\\\\\\\":\\\\\\\"{\\\\\\\\\\\\\\\"outpost_id\\\\\\\\\\\\\\\":\\\\\\\\\\\\\\\"op-2\\\\\\\\\\\\\\\"}\\\\\\\"}\\\"}\"}"}`)}
	if FrameMatchesDedicatedOutpost(fDeep4, "op-1") {
		t.Fatal("P2-4 4-layer stringified _quickwork.outpost_id conflict missed")
	}
	fRootSess := Frame{Type: "credential_request", Payload: json.RawMessage(`{"root_session_id":"th-foreign"}`)}
	if !HasAnyForeignSessionIdentity(fRootSess, "") {
		t.Fatal("P2-4 root_session_id missed in ExtractFrameSessionOwnership / HasAnyForeignSessionIdentity")
	}
	outerRoot := Frame{Type: "_chunked_frame", Raw: json.RawMessage(`{"type":"_chunked_frame","outpost_id":"op-1","root_session_id":"th-foreign"}`)}
	v4, f4 := ClassifyChunkOrigin(outerRoot, "", map[string]struct{}{"th-1": {}}, "op-1", false)
	if v4 || !f4 {
		t.Fatalf("P2-4 outer root_session_id conflict missed: (%v,%v)", v4, f4)
	}
	fRawCamel := Frame{
		Type:    "tool_call",
		Raw:     json.RawMessage(`{"type":"tool_call","threadId":"th-foreign","payload":{"threadId":"th-own"}}`),
		Payload: json.RawMessage(`{"threadId":"th-own"}`),
	}
	if sess, _, _ := ExtractFrameSessionOwnership(fRawCamel); sess != "th-foreign" {
		t.Fatalf("P2-4 outer camelCase threadId overwritten by payload: got %q", sess)
	}

	// [Auditor 3 P2-5] Nested 3-layer 22 MiB encoded frame must detect conflicting outpost_id.
	pad := strings.Repeat("a", 22<<20)
	paramsBytes, _ := json.Marshal(map[string]any{"pad": pad, "_quickwork": map[string]any{"outpost_id": "op-2"}})
	argsBytes, _ := json.Marshal(map[string]any{"params": string(paramsBytes)})
	plBytes, _ := json.Marshal(map[string]any{"arguments": string(argsBytes)})
	rawBig3, _ := json.Marshal(map[string]any{"type": "tool_call", "outpost_id": "op-1", "payload": string(plBytes)})
	fBig3 := Frame{Type: "tool_call", Raw: rawBig3}
	if FrameMatchesDedicatedOutpost(fBig3, "op-1") {
		t.Fatal("P2-5 3-layer 22 MiB nested _quickwork.outpost_id conflict missed")
	}
	if !IsForeignBroadcastFrameMulti(fBig3, map[string]struct{}{"th-1": {}}, "op-1") {
		t.Fatal("P2-5 IsForeignBroadcastFrameMulti missed 3-layer 22 MiB foreign outpost")
	}

	// [Auditor 3 P2-6] ChunkAssembler.feedCore must evict oldest unverified broadcast fragments
	// before rejecting a verified own chunk exceeding shared maxChunkAssemblyBytes.
	a := NewChunkAssembler()
	unverData := strings.Repeat("u", 31<<20)
	fUnver := Frame{
		Type:    "_chunked_frame",
		Payload: json.RawMessage(`{"chunk_id":"sib-big","chunk_index":1,"total_chunks":2,"data":"` + unverData + `"}`),
	}
	_, _, _, err, ver := a.FeedWithOriginCheckDetailed(fUnver, func(Frame, string) (bool, bool) { return false, false })
	if err != nil || ver {
		t.Fatalf("P2-6 unverified chunk setup failed: err=%v ver=%v", err, ver)
	}
	ownData := strings.Repeat("o", 2<<20)
	fOwn := Frame{
		Type:     "_chunked_frame",
		ThreadID: "th-active",
		Payload:  json.RawMessage(`{"chunk_id":"own-2mb","chunk_index":0,"total_chunks":1,"data":"` + ownData + `"}`),
	}
	_, _, _, errOwn, verOwn := a.FeedWithOriginCheckDetailed(fOwn, func(Frame, string) (bool, bool) { return true, false })
	// Note: ownData is non-JSON so json.Unmarshal returns an error only AFTER assembly succeeds (not max-size error).
	if !verOwn || (errOwn != nil && strings.Contains(errOwn.Error(), "exceeds max assembly size")) {
		t.Fatalf("P2-6 verified own chunk evicted/rejected by unverified fragment: verOwn=%v err=%v", verOwn, errOwn)
	}
}
