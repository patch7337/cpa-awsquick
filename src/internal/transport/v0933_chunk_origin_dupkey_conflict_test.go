package transport

import (
	"encoding/json"
	"testing"
)

func TestV0933Round33ChunkOriginDupKeysAndThreadConflicts(t *testing.T) {
	// [R33-3 P1-1] ClassifyChunkOrigin must NOT fall back to _sncs.sessionId or _acp.acp_session_id.
	outerSNCS := Frame{
		Type: "_chunked_frame",
		Raw:  json.RawMessage(`{"type":"_chunked_frame","outpost_id":"op-1","_sncs":{"sessionId":"conn-99"}}`),
	}
	if verified, foreign := ClassifyChunkOrigin(
		outerSNCS,
		`{"type":"tool_call","outpost_id":"op-1","thread_id":"th-own","payload":"{}"}`,
		map[string]struct{}{"th-own": {}},
		"op-1",
		true,
	); !verified || foreign {
		t.Fatalf("P1-1A _sncs.sessionId must not reject legitimate chunk, got (%t, %t)", verified, foreign)
	}
	outerACP := Frame{
		Type: "_chunked_frame",
		Raw:  json.RawMessage(`{"type":"_chunked_frame","_acp":{"acp_session_id":"internal-acp-999"}}`),
	}
	if verified, foreign := ClassifyChunkOrigin(
		outerACP,
		`{"type":"text_delta","text":"hi"}`,
		map[string]struct{}{"th-own": {}},
		"",
		false,
	); !verified || foreign {
		t.Fatalf("P1-1B _acp.acp_session_id must not reject legitimate chunk, got (%t, %t)", verified, foreign)
	}

	// [R33-3 P2-2a] Duplicate exact `"payload"` keys must NOT lose the earlier foreign thread_id.
	fDupExact := Frame{
		Type:    "permission_request",
		Raw:     json.RawMessage(`{"type":"permission_request","payload":{"thread_id":"th-foreign"},"payload":{"thread_id":"th-own"}}`),
		Payload: json.RawMessage(`{"thread_id":"th-own"}`),
	}
	ids := collectExplicitChatThreadIDs(fDupExact)
	foundForeign := false
	for _, id := range ids {
		if id == "th-foreign" {
			foundForeign = true
			break
		}
	}
	if !foundForeign {
		t.Fatalf("P2-2a duplicate exact payload dropped th-foreign: %v", ids)
	}
	fDupExactPing := Frame{
		Type:    "permission_request",
		Raw:     json.RawMessage(`{"type":"permission_request","payload":{"thread_id":"th-foreign"},"payload":{"action":"ping"}}`),
		Payload: json.RawMessage(`{"action":"ping"}`),
	}
	if !HasAnyForeignSessionIdentity(fDupExactPing, "op-1") || !IsForeignBroadcastFrameMulti(fDupExactPing, map[string]struct{}{"th-own": {}}, "op-1") {
		t.Fatal("P2-2a duplicate exact payload with foreign thread must be detected")
	}

	// [R33-3 P2-2b] Deterministic wire-order extraction for `"payload"` vs `"Payload"`.
	fOrder := Frame{
		Type:    "tool_call",
		Raw:     json.RawMessage(`{"type":"tool_call","payload":{"outpost_id":"op-own"},"Payload":{"outpost_id":"op-foreign"}}`),
		Payload: json.RawMessage(`{"outpost_id":"op-own"}`),
	}
	for i := 0; i < 40; i++ {
		_, oid, _ := ExtractFrameSessionOwnership(fOrder)
		if oid != "op-own" {
			t.Fatalf("P2-2b iteration %d non-deterministic outpostID=%q, want op-own", i, oid)
		}
	}

	// [R33-3 P2-3] Dual-source/conflicting chat thread IDs inside chunk0 must NOT be marked verifiedOwn.
	outerOwn := Frame{Type: "_chunked_frame", Raw: json.RawMessage(`{"type":"_chunked_frame","thread_id":"th-own"}`)}
	chunkA := `{"type":"tool_call","thread_id":"th-own","payload":{"thread_id":"th-foreign"}}`
	if verified, foreign := ClassifyChunkOrigin(outerOwn, chunkA, map[string]struct{}{"th-own": {}}, "", false); verified || !foreign {
		t.Fatalf("P2-3A expected (false, true) for chunk0 payload thread conflict, got (%t, %t)", verified, foreign)
	}
	chunkB := `{"type":"tool_call","thread_id":"th-own","session_id":"th-foreign"}`
	if verified, foreign := ClassifyChunkOrigin(outerOwn, chunkB, map[string]struct{}{"th-own": {}}, "", false); verified || !foreign {
		t.Fatalf("P2-3B expected (false, true) for chunk0 cross-key thread conflict, got (%t, %t)", verified, foreign)
	}
	outerDed := Frame{Type: "_chunked_frame", Raw: json.RawMessage(`{"type":"_chunked_frame","outpost_id":"op-1"}`)}
	if verified, foreign := ClassifyChunkOrigin(outerDed, chunkA, map[string]struct{}{"th-own": {}}, "op-1", true); verified || foreign {
		t.Fatalf("P2-3C dedicated outpost conflict must defer (false, false), got (%t, %t)", verified, foreign)
	}

	// Trailing garbage after top-level `}` must NOT mark rawCoveredPayload=true.
	fTrail := Frame{
		Type:    "tool_call",
		Raw:     json.RawMessage(`{"type":"tool_call","outpost_id":"op-1","payload":{"outpost_id":"op-1"}}garbage`),
		Payload: json.RawMessage(`{"outpost_id":"op-1"}`),
	}
	if !FrameMatchesDedicatedOutpost(fTrail, "op-1") {
		t.Fatal("expected valid op-1 match even when trailing garbage forces Payload rescan")
	}
}
