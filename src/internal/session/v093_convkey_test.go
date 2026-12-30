package session

import "testing"

func TestV093NestedExplicitThreadMetaKeys(t *testing.T) {
	// [P2-4] Nested metadata["metadata"] must also resolve explicitThreadMetaKeys.
	got := ExtractConversationKeyFromOptions(nil, map[string]any{
		"metadata": map[string]any{
			"conversation_id": "nested-conv-123",
		},
	})
	if got != "meta:nested-conv-123" {
		t.Fatalf("expected meta:nested-conv-123, got %q", got)
	}
}
