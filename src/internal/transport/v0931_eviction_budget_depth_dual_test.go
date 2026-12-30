package transport

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestV0931Round31TransportEvictionBudgetDepthAndDualSource(t *testing.T) {
	// [Auditor 3 P2-1] Full 16 verified slots must ignore incoming unverified chunk and reject >maxChunkAssemblyBytes
	// before slot eviction.
	a := NewChunkAssembler()
	for i := 1; i <= maxChunkAssemblies; i++ {
		f := Frame{
			Type:     "_chunked_frame",
			ThreadID: "th-own",
			Payload:  json.RawMessage(fmt.Sprintf(`{"chunk_id":"own-%d","chunk_index":0,"total_chunks":2,"data":"abc"}`, i)),
		}
		if _, _, _, err, ver := a.FeedWithOriginCheckDetailed(f, func(Frame, string) (bool, bool) { return true, false }); err != nil || !ver {
			t.Fatalf("P2-1 setup own-%d failed: err=%v ver=%v", i, err, ver)
		}
	}
	fSib := Frame{
		Type:    "_chunked_frame",
		Payload: json.RawMessage(`{"chunk_id":"sib-17","chunk_index":1,"total_chunks":2,"data":"x"}`),
	}
	_, _, _, errSib, _ := a.FeedWithOriginCheckDetailed(fSib, func(Frame, string) (bool, bool) { return false, false })
	if errSib != nil {
		t.Fatalf("P2-1 unexpected error ignoring unverified sib-17: %v", errSib)
	}
	if len(a.entries) != maxChunkAssemblies || a.entries["own-1"] == nil {
		t.Fatalf("P2-1 unverified sib-17 evicted verified own-1 (len=%d)", len(a.entries))
	}
	big := strings.Repeat("b", maxChunkAssemblyBytes+1)
	fBig := Frame{
		Type:     "_chunked_frame",
		ThreadID: "th-own",
		Payload:  json.RawMessage(`{"chunk_id":"bad-big","chunk_index":0,"total_chunks":2,"data":"` + big + `"}`),
	}
	if _, _, _, errBig, _ := a.FeedWithOriginCheckDetailed(fBig, func(Frame, string) (bool, bool) { return true, false }); errBig == nil {
		t.Fatal("P2-1 expected oversized chunk error")
	}
	if len(a.entries) != maxChunkAssemblies || a.entries["own-1"] == nil {
		t.Fatalf("P2-1 oversized chunk evicted verified own-1 (len=%d)", len(a.entries))
	}

	// [Auditor 3 P2-2] Single 41 MiB 4-layer frame where f.Payload is a sub-slice of f.Raw
	// must NOT be double-counted against the 320 MiB budget.
	pad41 := strings.Repeat("a", 41<<20)
	qwBytes, _ := json.Marshal(map[string]any{"outpost_id": "op-1", "pad": pad41})
	inBytes, _ := json.Marshal(map[string]any{"_quickwork": string(qwBytes)})
	pBytes, _ := json.Marshal(map[string]any{"input": string(inBytes)})
	aBytes, _ := json.Marshal(map[string]any{"params": string(pBytes)})
	plObj, _ := json.Marshal(map[string]any{"arguments": string(aBytes)})
	rawObj, _ := json.Marshal(map[string]any{"type": "tool_call", "outpost_id": "op-1", "payload": json.RawMessage(plObj)})
	f41 := Frame{Type: "tool_call", Raw: rawObj, Payload: plObj}
	if !FrameMatchesDedicatedOutpost(f41, "op-1") {
		t.Fatal("P2-2 legal 41 MiB frame failed FrameMatchesDedicatedOutpost due to Raw+Payload double counting")
	}
	if IsForeignBroadcastFrameMulti(f41, map[string]struct{}{"th-1": {}}, "op-1") {
		t.Fatal("P2-2 legal 41 MiB frame wrongly flagged foreign")
	}

	// [Auditor 3 P2-3] Depth > maxRoutingUnwrapDepth (6 layers) must fail-closed, never fail-open.
	deep6 := `{"type":"tool_call","outpost_id":"op-1","_sncs":"{\"_acp\":\"{\\\"_sncs\\\":\\\"{\\\\\\\"_acp\\\\\\\":\\\\\\\"{\\\\\\\\\\\\\\\"_sncs\\\\\\\\\\\\\\\":\\\\\\\\\\\\\\\"{\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\"_quickwork\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\":\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\"{\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\"outpost_id\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\":\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\"op-2\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\"}\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\"}\\\\\\\\\\\\\\\"}\\\\\\\"}\\\"}\"}"}`
	fDeep6 := Frame{Type: "tool_call", Raw: json.RawMessage(deep6)}
	if FrameMatchesDedicatedOutpost(fDeep6, "op-1") {
		t.Fatal("P2-3 6-layer frame failed OPEN on FrameMatchesDedicatedOutpost")
	}
	if !HasAnyVirtualOutpostToolName(fDeep6) {
		t.Fatal("P2-3 6-layer frame failed OPEN on HasAnyVirtualOutpostToolName")
	}
	if !IsForeignBroadcastFrameMulti(fDeep6, map[string]struct{}{"th-1": {}}, "op-1") {
		t.Fatal("P2-3 6-layer frame failed OPEN on IsForeignBroadcastFrameMulti")
	}

	// [Auditor 3 P2-4] Truncated stringified payload straddling 4096 B window must detect conflict in first 100 B.
	outer := Frame{Type: "_chunked_frame", Raw: json.RawMessage(`{"type":"_chunked_frame","outpost_id":"op-1"}`)}
	chunk0Trunc := `{"type":"tool_call","outpost_id":"op-1","payload":"{\"outpost_id\":\"op-2\",\"pad\":\"` + strings.Repeat("x", 5000) + `\"}"}`
	v4, f4 := ClassifyChunkOrigin(outer, chunk0Trunc, map[string]struct{}{"th-1": {}}, "op-1", true)
	if v4 || !f4 {
		t.Fatalf("P2-4 truncated stringified payload missed op-2 conflict: (%v,%v)", v4, f4)
	}

	// [Auditor 3 P2-5] Dedicated socket with outerOutMatched alone (empty chunk0 or outpost past 4096 B) must defer.
	v5a, f5a := ClassifyChunkOrigin(outer, "", map[string]struct{}{"th-1": {}}, "op-1", true)
	if v5a || f5a {
		t.Fatalf("P2-5 empty chunk0 on dedicated outerOutMatched-only got (%v,%v), want (false,false)", v5a, f5a)
	}
	chunk0Far := `{"type":"tool_call","pad":"` + strings.Repeat("x", 4200) + `","outpost_id":"op-2"}`
	v5b, f5b := ClassifyChunkOrigin(outer, chunk0Far, map[string]struct{}{"th-1": {}}, "op-1", true)
	if v5b || f5b {
		t.Fatalf("P2-5 dedicated chunk0 with outpost past 4096 B got (%v,%v), want (false,false)", v5b, f5b)
	}

	// [Auditor 3 P2-6] Payload nested containers must NOT overwrite outer Raw nested containers.
	fRawSNCS := Frame{
		Type:    "tool_call",
		Raw:     json.RawMessage(`{"type":"tool_call","_sncs":{"sessionId":"th-foreign"},"payload":{"_sncs":{"action":"ping"}}}`),
		Payload: json.RawMessage(`{"_sncs":{"action":"ping"}}`),
	}
	if !HasAnyForeignSessionIdentity(fRawSNCS, "") {
		t.Fatal("P2-6 payload._sncs overwrote raw._sncs.sessionId")
	}
	fRawArgs := Frame{
		Type:    "tool_call",
		Raw:     json.RawMessage(`{"type":"tool_call","arguments":{"_quickwork":{"offloadSessionId":"th-foreign"}},"payload":{"arguments":{"x":1}}}`),
		Payload: json.RawMessage(`{"arguments":{"x":1}}`),
	}
	if !IsForeignBroadcastFrameMulti(fRawArgs, map[string]struct{}{"th-active": {}}, "") || !HasAnyForeignSessionIdentity(fRawArgs, "") {
		t.Fatal("P2-6 payload.arguments overwrote raw.arguments._quickwork.offloadSessionId")
	}

	// [Auditor 3 P2-7] IsForeignBroadcastFrameMulti must detect _sncs.thread_id (while still ignoring _sncs.sessionId).
	fSNCSThread := Frame{
		Type: "permission_request",
		Raw:  json.RawMessage(`{"type":"permission_request","_sncs":{"thread_id":"th-foreign","sessionId":"conn-1"}}`),
	}
	if !IsForeignBroadcastFrameMulti(fSNCSThread, map[string]struct{}{"th-active": {}}, "") {
		t.Fatal("P2-7 _sncs.thread_id missed by IsForeignBroadcastFrameMulti")
	}
	fSNCSSessOnly := Frame{
		Type: "permission_request",
		Raw:  json.RawMessage(`{"type":"permission_request","_sncs":{"sessionId":"conn-1"}}`),
	}
	if IsForeignBroadcastFrameMulti(fSNCSSessOnly, map[string]struct{}{"th-active": {}}, "") {
		t.Fatal("P2-7 _sncs.sessionId alone must NOT trigger IsForeignBroadcastFrameMulti")
	}
}
