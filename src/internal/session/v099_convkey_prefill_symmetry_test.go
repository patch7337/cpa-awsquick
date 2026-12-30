package session

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestV099ConvKeyPrefillAndGenericUserIDSymmetry(t *testing.T) {
	// Assistant-only prefill request (no user message -> empty raw user fingerprint).
	rawPrefill := []byte(`{"model":"quick-smart","messages":[{"role":"assistant","content":"prefill"}]}`)
	fieldsPrefill := ParsedConversationFields{
		FirstMessageRole:    "assistant",
		FirstMessageRawJSON: json.RawMessage(`"prefill"`),
		SystemPrompt:        "",
		FirstTurnCanonical:  "assistant:text:prefill",
		HasTurns:            true,
	}

	rawNoUID := ResolveConversationKey(nil, nil, rawPrefill)
	parsedNoUID := ResolveConversationKeyFromParsed(nil, nil, fieldsPrefill)
	if rawNoUID == "" || rawNoUID != parsedNoUID {
		t.Fatalf("assistant prefill mismatch without user_id: raw=%q parsed=%q", rawNoUID, parsedNoUID)
	}

	metaGeneric := map[string]any{"user_id": "user-42"}
	rawUID := ResolveConversationKey(nil, metaGeneric, rawPrefill)
	parsedUID := ResolveConversationKeyFromParsed(nil, metaGeneric, fieldsPrefill)
	if rawUID != parsedUID {
		t.Fatalf("assistant prefill mismatch with generic user_id: raw=%q parsed=%q", rawUID, parsedUID)
	}
	if !strings.Contains(rawUID, ":t0:") {
		t.Fatalf("expected :t0: thread isolation suffix for generic user_id, got %q", rawUID)
	}
	if IsExplicitConversationKey(rawUID) {
		t.Fatalf("generic user_id with prefill must NOT be classified as explicit conv key: %q", rawUID)
	}

	// Ensure distinct assistant prefill contents under the same generic user_id do not collide.
	rawOther := []byte(`{"model":"quick-smart","messages":[{"role":"assistant","content":"other-prefill"}]}`)
	if ResolveConversationKey(nil, metaGeneric, rawOther) == rawUID {
		t.Fatal("distinct prefill conversations under same generic user_id must not collide")
	}
}
