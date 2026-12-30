package session

import "testing"

func TestV094ResolveConversationKeyCamelCaseSymmetry(t *testing.T) {
	for _, tc := range []struct {
		body string
		want string
	}{
		{`{"metadata":{"conversationId":"conv-1"}}`, "body:conv-1"},
		{`{"metadata":{"sessionId":"sess-1"}}`, "cc_sess:sess-1"},
		{`{"metadata":{"threadId":"th-1"}}`, "body:th-1"},
		{`{"conversationId":"top-conv"}`, "body:top-conv"},
	} {
		if got := ResolveConversationKey(nil, nil, []byte(tc.body)); got != tc.want {
			t.Fatalf("ResolveConversationKey(%s) = %q, want %q", tc.body, got, tc.want)
		}
	}
}
