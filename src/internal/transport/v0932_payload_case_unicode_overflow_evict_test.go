package transport

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestV0932Round32PayloadCaseUnicodeOverflowAndEviction(t *testing.T) {
	// [R32-3 P1-1] payload coverage must NOT rely on bytes.Contains heuristic.
	fCase := Frame{
		Type:    "tool_call",
		Raw:     json.RawMessage(`{"type":"tool_call","outpost_id":"op-1","Payload":{"outpost_id":"op-2"}}`),
		Payload: json.RawMessage(`{"outpost_id":"op-2"}`),
	}
	if FrameMatchesDedicatedOutpost(fCase, "op-1") {
		t.Fatal("P1-1 uppercase Payload with foreign outpost_id must fail FrameMatchesDedicatedOutpost")
	}
	if !IsForeignBroadcastFrameMulti(fCase, map[string]struct{}{"th-1": {}}, "op-1") {
		t.Fatal("P1-1 uppercase Payload with foreign outpost_id must be foreign")
	}
	fExtra := Frame{
		Type:    "tool_call",
		Raw:     json.RawMessage(`{"type":"tool_call","outpost_id":"op-1","extra":{"outpost_id":"op-2"}}`),
		Payload: json.RawMessage(`{"outpost_id":"op-2"}`),
	}
	if FrameMatchesDedicatedOutpost(fExtra, "op-1") {
		t.Fatal("P1-1 non-routing extra substring must NOT skip scanning f.Payload")
	}
	fTool := Frame{
		Type:    "permission_request",
		Raw:     json.RawMessage(`{"type":"permission_request","Payload":{"tool_name":"mcp__client_tools__exec"}}`),
		Payload: json.RawMessage(`{"tool_name":"mcp__client_tools__exec"}`),
	}
	if !HasAnyVirtualOutpostToolName(fTool) {
		t.Fatal("P1-1 uppercase Payload virtual tool name must be detected")
	}
	fBadRaw := Frame{
		Type:    "tool_call",
		Raw:     json.RawMessage(`{"type":"tool_call","outpost_id":"op-1",broken,{"outpost_id":"op-2"}}`),
		Payload: json.RawMessage(`{"outpost_id":"op-2"}`),
	}
	if FrameMatchesDedicatedOutpost(fBadRaw, "op-1") {
		t.Fatal("P1-1 malformed Raw must NOT skip scanning f.Payload")
	}

	// [R32-3 P2-2] Truncated stringified container \uXXXX and surrogate pair decoding.
	outer := Frame{Type: "_chunked_frame", Raw: json.RawMessage(`{"type":"_chunked_frame","outpost_id":"op-1"}`)}
	chunk0a := `{"type":"tool_call","outpost_id":"op-1","payload":"{\"outpost_id\":\"op-1\u0032\",\"pad\":\"` + strings.Repeat("x", 5000) + `\"}"}`
	if verified, foreign := ClassifyChunkOrigin(outer, chunk0a, map[string]struct{}{"th-1": {}}, "op-1", true); verified || !foreign {
		t.Fatalf("P2-2a expected (false, true) for \\u0032 spoof, got (%t, %t)", verified, foreign)
	}
	chunk0b := `{"type":"tool_call","outpost_id":"op-1","payload":"{\"outpost\u005fid\":\"op-2\",\"pad\":\"` + strings.Repeat("x", 5000) + `\"}"}`
	if verified, foreign := ClassifyChunkOrigin(outer, chunk0b, map[string]struct{}{"th-1": {}}, "op-1", true); verified || !foreign {
		t.Fatalf("P2-2b expected (false, true) for \\u005f key escape, got (%t, %t)", verified, foreign)
	}

	// [R32-3 P2-3] __unwrap_overflow__ must block dedicatedOutpost && sawMatchedOutpost early verified return.
	deep := `{"outpost_id":"op-2"}`
	for i := 0; i < 6; i++ {
		b, _ := json.Marshal(map[string]any{"_sncs": deep})
		deep = string(b)
	}
	var chunkOverflow strings.Builder
	chunkOverflow.WriteString(`{"type":"tool_call","outpost_id":"op-1","thread_id":"th-foreign","_sncs":`)
	qDeep, _ := json.Marshal(deep)
	chunkOverflow.Write(qDeep)
	chunkOverflow.WriteByte('}')
	if verified, foreign := ClassifyChunkOrigin(outer, chunkOverflow.String(), map[string]struct{}{"th-1": {}}, "op-1", true); verified || foreign {
		t.Fatalf("P2-3 expected (false, false) on __unwrap_overflow__, got (%t, %t)", verified, foreign)
	}

	// [R32-3 P2-4] feedCore must NOT evict existing verified/unverified slots when byte budget cannot fit new chunk.
	a := NewChunkAssembler()
	for i := 1; i <= 15; i++ {
		f := Frame{Type: "_chunked_frame", Payload: json.RawMessage(fmt.Sprintf(`{"chunk_id":"own-%d","chunk_index":0,"total_chunks":2,"data":"0123456789"}`, i))}
		if _, _, _, err := a.FeedWithOriginCheck(f, func(Frame, string) (bool, bool) { return true, false }); err != nil {
			t.Fatalf("seed own-%d failed: %v", i, err)
		}
	}
	big20 := strings.Repeat("a", 20*1024*1024)
	f16 := Frame{Type: "_chunked_frame", Payload: json.RawMessage(fmt.Sprintf(`{"chunk_id":"own-16","chunk_index":0,"total_chunks":2,"data":"%s"}`, big20))}
	if _, _, _, err := a.FeedWithOriginCheck(f16, func(Frame, string) (bool, bool) { return true, false }); err != nil {
		t.Fatalf("seed own-16 failed: %v", err)
	}
	big15 := strings.Repeat("b", 15*1024*1024)
	f17 := Frame{Type: "_chunked_frame", Payload: json.RawMessage(fmt.Sprintf(`{"chunk_id":"own-17","chunk_index":0,"total_chunks":2,"data":"%s"}`, big15))}
	if _, _, _, err := a.FeedWithOriginCheck(f17, func(Frame, string) (bool, bool) { return true, false }); err == nil {
		t.Fatal("P2-4A expected over-budget error for own-17")
	}
	if _, still := a.entries["own-1"]; !still {
		t.Fatal("P2-4A own-1 must NOT be evicted when own-17 fails global byte budget")
	}

	bAsm := NewChunkAssembler()
	for _, spec := range []struct {
		id  string
		sz  int
		ver bool
	}{
		{"own-1", 20 * 1024 * 1024, true},
		{"unv-2", 6 * 1024 * 1024, false},
		{"unv-3", 5 * 1024 * 1024, false},
	} {
		data := strings.Repeat("c", spec.sz)
		f := Frame{Type: "_chunked_frame", Payload: json.RawMessage(fmt.Sprintf(`{"chunk_id":"%s","chunk_index":0,"total_chunks":2,"data":"%s"}`, spec.id, data))}
		ver := spec.ver
		if _, _, _, err := bAsm.FeedWithOriginCheck(f, func(Frame, string) (bool, bool) { return ver, false }); err != nil {
			t.Fatalf("seed %s failed: %v", spec.id, err)
		}
	}
	fOver := Frame{Type: "_chunked_frame", Payload: json.RawMessage(fmt.Sprintf(`{"chunk_id":"own-4","chunk_index":0,"total_chunks":2,"data":"%s"}`, big15))}
	if _, _, _, err := bAsm.FeedWithOriginCheck(fOver, func(Frame, string) (bool, bool) { return true, false }); err == nil {
		t.Fatal("P2-4B expected over-budget error for own-4")
	}
	if _, ok2 := bAsm.entries["unv-2"]; !ok2 {
		t.Fatal("P2-4B unv-2 must NOT be pointlessly evicted when own-4 still exceeds budget")
	}

	// [R32-3 P2-5] Distinct raw payload vs Payload, deep _sncs._acp / _sncs._sncs, and dual-source ClassifyChunkOrigin conflict.
	fDupPl := Frame{
		Type:    "tool_call",
		Raw:     json.RawMessage(`{"type":"tool_call","payload":{"thread_id":"th-foreign"},"Payload":{"action":"ping"}}`),
		Payload: json.RawMessage(`{"action":"ping"}`),
	}
	if !HasAnyForeignSessionIdentity(fDupPl, "op-1") || !IsForeignBroadcastFrameMulti(fDupPl, map[string]struct{}{"th-own": {}}, "op-1") {
		t.Fatal("P2-5a distinct rawObj[\"payload\"] foreign thread_id must be detected")
	}
	fSNCSACP := Frame{
		Type: "permission_request",
		Raw:  json.RawMessage(`{"type":"permission_request","_sncs":{"_acp":{"thread_id":"th-foreign"}}}`),
	}
	if !HasAnyForeignSessionIdentity(fSNCSACP, "") || !IsForeignBroadcastFrameMulti(fSNCSACP, map[string]struct{}{"th-own": {}}, "") {
		t.Fatal("P2-5b _sncs._acp thread_id must be detected")
	}
	fSNCSSNCS := Frame{
		Type: "permission_request",
		Raw:  json.RawMessage(`{"type":"permission_request","_sncs":{"_sncs":{"thread_id":"th-foreign"}}}`),
	}
	if !HasAnyForeignSessionIdentity(fSNCSSNCS, "") || !IsForeignBroadcastFrameMulti(fSNCSSNCS, map[string]struct{}{"th-own": {}}, "") {
		t.Fatal("P2-5c _sncs._sncs thread_id must be detected")
	}
	fSNCSOnlyConn := Frame{
		Type: "permission_request",
		Raw:  json.RawMessage(`{"type":"permission_request","_sncs":{"sessionId":"conn-123"}}`),
	}
	if IsForeignBroadcastFrameMulti(fSNCSOnlyConn, map[string]struct{}{"th-own": {}}, "") {
		t.Fatal("P2-5 locked contract: _sncs.sessionId must remain excluded from IsForeignBroadcastFrameMulti")
	}
	outerConflict := Frame{
		Type:    "_chunked_frame",
		Raw:     json.RawMessage(`{"type":"_chunked_frame","thread_id":"th-own","payload":{"thread_id":"th-foreign"}}`),
		Payload: json.RawMessage(`{"thread_id":"th-foreign"}`),
	}
	if verified, foreign := ClassifyChunkOrigin(outerConflict, `{"type":"text_delta","text":"hi"}`, map[string]struct{}{"th-own": {}}, "", false); verified || !foreign {
		t.Fatalf("P2-5d expected (false, true) for dual-source outer thread conflict, got (%t, %t)", verified, foreign)
	}
}
