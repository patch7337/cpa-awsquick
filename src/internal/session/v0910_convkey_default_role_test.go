package session

import (
	"encoding/json"
	"testing"
)

func TestV0910ConvKeyDefaultUserRoleAndEmptyMsgSymmetry(t *testing.T) {
	// Turn 1 -> Turn 2 with omitted "role" on message 0 must keep the exact same conversation key.
	turn1 := []byte(`{"model":"claude-sonnet-4-6","messages":[{"content":"Fix bug"}]}`)
	turn2 := []byte(`{"model":"claude-sonnet-4-6","messages":[{"content":"Fix bug"},{"role":"assistant","content":"ok"},{"role":"user","content":"next"}]}`)
	k1 := ResolveConversationKey(nil, nil, turn1)
	k2 := ResolveConversationKey(nil, nil, turn2)
	if k1 != k2 {
		t.Fatalf("omitted default user role drifted across turns: turn1=%q turn2=%q", k1, k2)
	}

	// Empty first message {} with distinct system prompts must match ResolveConversationKeyFromParsed
	// and never collide onto constant hash:e3b0c44298fc.
	rawA := []byte(`{"model":"claude-sonnet-4-6","system":"sys-A","messages":[{}]}`)
	rawB := []byte(`{"model":"claude-sonnet-4-6","system":"sys-B","messages":[{}]}`)
	fA := ParsedConversationFields{
		RawSystemJSON:       json.RawMessage(`"sys-A"`),
		FirstMessageRole:    "user",
		FirstMessageRawJSON: nil,
		SystemPrompt:        "sys-A",
		FirstTurnCanonical:  "user:",
		HasTurns:            true,
	}
	fB := ParsedConversationFields{
		RawSystemJSON:       json.RawMessage(`"sys-B"`),
		FirstMessageRole:    "user",
		FirstMessageRawJSON: nil,
		SystemPrompt:        "sys-B",
		FirstTurnCanonical:  "user:",
		HasTurns:            true,
	}
	rkA := ResolveConversationKey(nil, nil, rawA)
	pkA := ResolveConversationKeyFromParsed(nil, nil, fA)
	rkB := ResolveConversationKey(nil, nil, rawB)
	pkB := ResolveConversationKeyFromParsed(nil, nil, fB)
	if rkA != pkA || rkB != pkB {
		t.Fatalf("empty message symmetry mismatch: rkA=%q pkA=%q rkB=%q pkB=%q", rkA, pkA, rkB, pkB)
	}
	if rkA == rkB || rkA == "hash:e3b0c44298fc" {
		t.Fatalf("distinct system prompts collided: rkA=%q rkB=%q", rkA, rkB)
	}
}
