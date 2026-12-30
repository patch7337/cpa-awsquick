package session

import (
	"testing"
)

func TestV098EmptyFingerprintPreservesCallerScope(t *testing.T) {
	fields := ParsedConversationFields{
		HasTurns:           false,
		RawSystemJSON:      nil,
		FirstUserRawJSON:   nil,
		SystemPrompt:       "",
		FirstTurnCanonical: "",
	}
	keyA := ResolveConversationKeyFromParsed(nil, map[string]any{CallerScopeMetadataKey: "tenantA"}, fields)
	keyB := ResolveConversationKeyFromParsed(nil, map[string]any{CallerScopeMetadataKey: "tenantB"}, fields)
	if keyA == "" || keyB == "" || keyA == keyB {
		t.Fatalf("expected non-empty distinct caller-scoped keys on empty fingerprint, got A=%q B=%q", keyA, keyB)
	}

	raw := []byte(`{"model":"quick-smart","messages":[{"role":"assistant","content":"prefill"}]}`)
	rawA := ResolveConversationKey(nil, map[string]any{CallerScopeMetadataKey: "tenantA"}, raw)
	rawB := ResolveConversationKey(nil, map[string]any{CallerScopeMetadataKey: "tenantB"}, raw)
	if rawA == "" || rawB == "" || rawA == rawB {
		t.Fatalf("expected non-empty distinct caller-scoped keys for assistant-only payload, got A=%q B=%q", rawA, rawB)
	}
}
