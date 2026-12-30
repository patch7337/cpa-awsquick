package transport

import (
	"encoding/json"
	"testing"
)

func TestV0934Round34KernelThreadOffloadAndNestedDupKeys(t *testing.T) {
	// [R34-3 P2-1] Single unregistered kernel_thread_id with matching outpost_id on dedicated socket stays verifiedOwn=true.
	outerDed := Frame{Type: "_chunked_frame", Raw: json.RawMessage(`{"type":"_chunked_frame","outpost_id":"op-1"}`)}
	chunkKernel := `{"type":"tool_call","outpost_id":"op-1","thread_id":"kt-new-kernel","payload":"{}"}`
	if verified, foreign := ClassifyChunkOrigin(outerDed, chunkKernel, map[string]struct{}{"th-own": {}}, "op-1", true); !verified || foreign {
		t.Fatalf("P2-1 single unregistered kernel_thread_id on dedicated outpost expected (true, false), got (%t, %t)", verified, foreign)
	}
	// While a true multi-source conflict still defers (false, false) on dedicated outpost.
	chunkConflict := `{"type":"tool_call","outpost_id":"op-1","thread_id":"th-own","payload":{"thread_id":"th-foreign"}}`
	if verified, foreign := ClassifyChunkOrigin(outerDed, chunkConflict, map[string]struct{}{"th-own": {}}, "op-1", true); verified || foreign {
		t.Fatalf("P2-1 conflict on dedicated outpost expected (false, false), got (%t, %t)", verified, foreign)
	}

	// [R34-3 P2-2] Conflicting offloadSessionId / offload_session_id / _quickwork.sessionId must NOT mark verifiedOwn=true.
	outerEmpty := Frame{Type: "_chunked_frame", Raw: json.RawMessage(`{"type":"_chunked_frame"}`)}
	for _, tc := range []struct {
		name  string
		chunk string
	}{
		{"two_keys", `{"type":"tool_call","offloadSessionId":"th-own","offload_session_id":"th-foreign"}`},
		{"nested_payload", `{"type":"tool_call","offloadSessionId":"th-own","payload":{"offloadSessionId":"th-foreign"}}`},
		{"quickwork_vs_offload", `{"type":"tool_call","_quickwork":{"sessionId":"th-own"},"offload_session_id":"th-foreign"}`},
	} {
		if verified, foreign := ClassifyChunkOrigin(outerEmpty, tc.chunk, map[string]struct{}{"th-own": {}}, "", false); verified || !foreign {
			t.Fatalf("P2-2 %s expected (false, true), got (%t, %t)", tc.name, verified, foreign)
		}
	}

	// [R34-3 P2-3] Nested duplicate keys inside payload (`thread_id:"th-foreign","thread_id":""` or `"th-own"`) must NOT be lost.
	fDupEmpty := Frame{
		Type:    "permission_request",
		Raw:     json.RawMessage(`{"type":"permission_request","payload":{"thread_id":"th-foreign","thread_id":""}}`),
		Payload: json.RawMessage(`{"thread_id":"th-foreign","thread_id":""}`),
	}
	if !HasAnyForeignSessionIdentity(fDupEmpty, "op-1") || !IsForeignBroadcastFrameMulti(fDupEmpty, map[string]struct{}{"th-own": {}}, "op-1") {
		t.Fatal("P2-3A nested duplicate thread_id overridden by empty string must still be detected as foreign")
	}
	fDupOwn := Frame{
		Type:    "permission_request",
		Raw:     json.RawMessage(`{"type":"permission_request","payload":{"thread_id":"th-foreign","thread_id":"th-own"}}`),
		Payload: json.RawMessage(`{"thread_id":"th-foreign","thread_id":"th-own"}`),
	}
	ids := collectExplicitChatThreadIDs(fDupOwn)
	sawForeign := false
	for _, id := range ids {
		if id == "th-foreign" {
			sawForeign = true
			break
		}
	}
	if !sawForeign {
		t.Fatalf("P2-3B nested duplicate thread_id overridden by th-own dropped th-foreign: %v", ids)
	}
	// Locked contract: _sncs.sessionId must remain excluded from IsForeignBroadcastFrameMulti.
	fSNCS := Frame{
		Type:    "permission_request",
		Raw:     json.RawMessage(`{"type":"permission_request","payload":{"_sncs":{"sessionId":"conn-77"}}}`),
		Payload: json.RawMessage(`{"_sncs":{"sessionId":"conn-77"}}`),
	}
	if IsForeignBroadcastFrameMulti(fSNCS, map[string]struct{}{"th-own": {}}, "") {
		t.Fatal("P2-3 locked contract: _sncs.sessionId must stay excluded")
	}
}
