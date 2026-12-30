package session

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestV096CallerScopeIsolationAndUpperIDKeys(t *testing.T) {
	hdr := http.Header{}
	hdr.Set("X-Session-Id", "shared-sid")
	metaA := map[string]any{CallerScopeMetadataKey: "scope:a/1%x"}
	metaB := map[string]any{CallerScopeMetadataKey: "scope:b/2%y"}
	metaEmpty := map[string]any{}

	// No caller_scope preserves exact legacy format.
	if got := ExtractConversationKeyFromOptions(hdr, metaEmpty); got != "cc_sess:shared-sid" {
		t.Fatalf("expected legacy unscoped key cc_sess:shared-sid, got %q", got)
	}

	kOptA := ExtractConversationKeyFromOptions(hdr, metaA)
	kOptB := ExtractConversationKeyFromOptions(hdr, metaB)
	if kOptA == kOptB {
		t.Fatalf("distinct caller_scopes collided: %q", kOptA)
	}
	if !strings.HasPrefix(kOptA, "cc_sess:scope%3Aa%2F1%25x/shared-sid") {
		t.Fatalf("expected encoded caller_scope segment in %q", kOptA)
	}
	if !IsExplicitConversationKey(kOptA) {
		t.Fatalf("expected scoped explicit key to remain explicit: %q", kOptA)
	}

	scopedA := ScopeConversationKeyForThread(kOptA, json.RawMessage(`"hello"`), "hello", "tools")
	scopedB := ScopeConversationKeyForThread(kOptB, json.RawMessage(`"hello"`), "hello", "tools")
	if !strings.HasPrefix(scopedA, kOptA+":tb:tools:f0:") || strings.HasPrefix(scopedB, kOptA) {
		t.Fatalf("unexpected scoped keys A=%q B=%q", scopedA, scopedB)
	}

	payload := []byte(`{"sessionID":"upper-sid","messages":[{"role":"user","content":"hi"}]}`)
	rkA := ResolveConversationKey(nil, metaA, payload)
	rkB := ResolveConversationKey(nil, metaB, payload)
	if rkA == rkB || !strings.Contains(rkA, "upper-sid") {
		t.Fatalf("expected upper sessionID isolated across caller_scopes, got A=%q B=%q", rkA, rkB)
	}

	parsedFields := ParsedConversationFields{
		SessionID:          "upper-sid",
		FirstUserRawJSON:   json.RawMessage(`"hi"`),
		FirstTurnCanonical: "hi",
		HasTurns:           true,
	}
	if pkA := ResolveConversationKeyFromParsed(nil, metaA, parsedFields); pkA != rkA {
		t.Fatalf("ResolveConversationKeyFromParsed mismatch: got %q want %q", pkA, rkA)
	}

	// Fingerprint-only requests must also isolate by caller_scope.
	fpPayload := []byte(`{"messages":[{"role":"user","content":"same question"}]}`)
	fpA := ResolveConversationKey(nil, metaA, fpPayload)
	fpB := ResolveConversationKey(nil, metaB, fpPayload)
	if !strings.HasPrefix(fpA, "hash:") || fpA == fpB {
		t.Fatalf("expected distinct caller-scoped hash keys, got A=%q B=%q", fpA, fpB)
	}

	// Uppercase ID variants inside metadata.user_id JSON and body metadata.
	if sid := ExtractSessionIDFromUserID(`{"sessionID":"u-upper-1"}`); sid != "u-upper-1" {
		t.Fatalf("expected sessionID extracted from user_id JSON, got %q", sid)
	}
	if sid := ExtractSessionIDFromUserID(`{"conversationID":"c-upper-2"}`); sid != "c-upper-2" {
		t.Fatalf("expected conversationID extracted from user_id JSON, got %q", sid)
	}
	if sid := ExtractSessionIDFromUserID(`{"threadID":"t-upper-3"}`); sid != "t-upper-3" {
		t.Fatalf("expected threadID extracted from user_id JSON, got %q", sid)
	}
	if k := ResolveConversationKey(nil, nil, []byte(`{"conversationID":"conv-U","messages":[]}`)); k != "body:conv-U" {
		t.Fatalf("expected body:conv-U, got %q", k)
	}
	if k := ResolveConversationKey(nil, nil, []byte(`{"threadID":"thr-U","messages":[]}`)); k != "body:thr-U" {
		t.Fatalf("expected body:thr-U, got %q", k)
	}
	if k := ExtractConversationKeyFromOptions(nil, map[string]any{"sessionID": "meta-S"}); k != "cc_sess:meta-S" {
		t.Fatalf("expected cc_sess:meta-S, got %q", k)
	}
	if k := ExtractConversationKeyFromOptions(nil, map[string]any{"conversationID": "meta-C"}); k != "meta:meta-C" {
		t.Fatalf("expected meta:meta-C, got %q", k)
	}
}
