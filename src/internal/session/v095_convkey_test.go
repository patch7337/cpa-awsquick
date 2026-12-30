package session

import (
	"testing"
)

func TestV095ConvKeySymmetryCamelCaseAndNestedMeta(t *testing.T) {
	// 1. Top-level camelCase conversationId matches between ResolveConversationKey and FromParsed.
	payloadTop := []byte(`{"model":"claude-sonnet-4-6","conversationId":"top-conv","messages":[{"role":"user","content":"hi"}]}`)
	kRaw := ResolveConversationKey(nil, nil, payloadTop)
	kParsed := ResolveConversationKeyFromParsed(nil, nil, ParsedConversationFields{
		ConversationID: "top-conv",
		HasTurns:       true,
	})
	if kRaw != "body:top-conv" || kParsed != kRaw {
		t.Fatalf("top-level camelCase mismatch: raw=%q parsed=%q", kRaw, kParsed)
	}

	// 2. metadata.userId camelCase matches across all three resolvers.
	uid := "acct_session_550e8400-e29b-41d4-a716-446655440000"
	payloadUID := []byte(`{"model":"claude-sonnet-4-6","metadata":{"userId":"` + uid + `"},"messages":[{"role":"user","content":"hi"}]}`)
	kUIDRaw := ResolveConversationKey(nil, nil, payloadUID)
	kUIDParsed := ResolveConversationKeyFromParsed(nil, nil, ParsedConversationFields{
		BodyMetadata: map[string]any{"userId": uid},
		HasTurns:     true,
	})
	kUIDOpt := ExtractConversationKeyFromOptions(nil, map[string]any{"userId": uid})
	wantUID := "cc_sess:550e8400-e29b-41d4-a716-446655440000"
	if kUIDRaw != wantUID || kUIDParsed != wantUID || kUIDOpt != wantUID {
		t.Fatalf("userId symmetry mismatch: want=%q raw=%q parsed=%q opt=%q", wantUID, kUIDRaw, kUIDParsed, kUIDOpt)
	}

	// 3. Nested metadata.metadata.conversation_id is honored even when outer user_id is generic.
	nestedMeta := map[string]any{
		"user_id":  "generic-user",
		"metadata": map[string]any{"conversation_id": "nested-c1"},
	}
	payloadNested := []byte(`{"model":"claude-sonnet-4-6","metadata":{"user_id":"generic-user","metadata":{"conversation_id":"nested-c1"}},"messages":[{"role":"user","content":"hi"}]}`)
	kNRaw := ResolveConversationKey(nil, nil, payloadNested)
	kNParsed := ResolveConversationKeyFromParsed(nil, nil, ParsedConversationFields{
		BodyMetadata: nestedMeta,
		HasTurns:     true,
	})
	kNOpt := ExtractConversationKeyFromOptions(nil, nestedMeta)
	if kNRaw != "body:nested-c1" || kNParsed != "body:nested-c1" {
		t.Fatalf("nested body metadata mismatch: raw=%q parsed=%q", kNRaw, kNParsed)
	}
	if kNOpt != "meta:nested-c1" {
		t.Fatalf("expected outer generic user_id NOT to shadow nested conversation_id, got %q", kNOpt)
	}
}
