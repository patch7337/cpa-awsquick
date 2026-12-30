package scheduler

import (
	"context"
	"net/http"
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
)

func TestSchedulerIsolationAndStickyRouting(t *testing.T) {
	s := New()
	ctx := context.Background()

	// 1. Foreign provider must return Handled=false.
	foreign, err := s.Pick(ctx, abi.SchedulerPickRequest{
		Provider: "codex",
		Candidates: []abi.SchedulerAuthCandidate{
			{ID: "codex-1", Provider: "codex", Status: "ready"},
		},
	})
	if err != nil || foreign.Handled {
		t.Fatalf("expected Handled=false for foreign provider, got %+v err=%v", foreign, err)
	}

	// 2. Sticky conversation pinning across multiple candidates.
	cands := []abi.SchedulerAuthCandidate{
		{ID: "aq-1", Provider: "awsquick", Priority: 10, Status: "ready"},
		{ID: "aq-2", Provider: "awsquick", Priority: 10, Status: "ready"},
		{ID: "aq-disabled", Provider: "awsquick", Priority: 99, Status: "disabled"},
	}
	pick1, err := s.Pick(ctx, abi.SchedulerPickRequest{
		Provider: "awsquick",
		Options: abi.SchedulerOptions{
			Headers: map[string][]string{"X-Conversation-Id": {"conv-sticky-99"}},
		},
		Candidates: cands,
	})
	if err != nil || !pick1.Handled || pick1.AuthID == "" || pick1.AuthID == "aq-disabled" {
		t.Fatalf("unexpected pick1: %+v err=%v", pick1, err)
	}

	for i := 0; i < 5; i++ {
		again, err := s.Pick(ctx, abi.SchedulerPickRequest{
			Provider: "awsquick",
			Options: abi.SchedulerOptions{
				Headers: map[string][]string{"x-conversation-id": {"conv-sticky-99"}},
			},
			Candidates: cands,
		})
		if err != nil || !again.Handled || again.AuthID != pick1.AuthID {
			t.Fatalf("sticky affinity broke on iteration %d: got %q want %q", i, again.AuthID, pick1.AuthID)
		}
	}

	// 3. Fallback ExtractConversationKey from payload first user message.
	key := ExtractConversationKey(http.Header{}, nil, []byte(`{
		"system":"sys-a",
		"messages":[
			{"role":"user","content":"first message"},
			{"role":"assistant","content":"reply"},
			{"role":"user","content":"second message"}
		]
	}`))
	key2 := ExtractConversationKey(http.Header{}, nil, []byte(`{
		"system":"sys-a",
		"messages":[
			{"role":"user","content":"first message"},
			{"role":"assistant","content":"reply"},
			{"role":"user","content":"different turn 3"}
		]
	}`))
	if key == "" || key != key2 {
		t.Fatalf("expected matching first-turn hash keys, got %q vs %q", key, key2)
	}

	// 4. Volatility in cache_control placement and x-anthropic-billing-header must preserve fingerprint hash.
	kCache1 := ExtractConversationKey(http.Header{}, nil, []byte(`{
		"system":[
			{"type":"text","text":"x-anthropic-billing-header: cc_version=2.1; cch=aaa\n"},
			{"type":"text","text":"Shared policy","cache_control":{"type":"ephemeral"}}
		],
		"messages":[{"role":"user","content":[{"type":"text","text":"Hello world","cache_control":{"type":"ephemeral"}}]}]
	}`))
	kCache2 := ExtractConversationKey(http.Header{}, nil, []byte(`{
		"system":[
			{"type":"text","text":"x-anthropic-billing-header: cc_version=2.1; cch=bbb\n"},
			{"type":"text","text":"Shared policy"}
		],
		"messages":[{"role":"user","content":[{"type":"text","text":"Hello world"}]}]
	}`))
	if kCache1 == "" || kCache1 != kCache2 {
		t.Fatalf("expected cache_control and billing header variations to yield identical keys, got %q vs %q", kCache1, kCache2)
	}

	// 5. Modern Claude Code JSON metadata.user_id and legacy _session_ format yield stable cc_sess: keys.
	ccJSONKey := ExtractConversationKey(http.Header{}, nil, []byte(`{
		"metadata":{"user_id":"{\"device_id\":\"dev-1\",\"account_uuid\":\"acc-1\",\"session_id\":\"11111111-2222-3333-4444-555555555555\"}"},
		"messages":[{"role":"user","content":"turn 1"}]
	}`))
	if ccJSONKey != "cc_sess:11111111-2222-3333-4444-555555555555" {
		t.Fatalf("expected cc_sess key from JSON metadata.user_id, got %q", ccJSONKey)
	}
	ccLegacyKey := ExtractConversationKey(http.Header{}, nil, []byte(`{
		"metadata":{"user_id":"user_abcdef_account_1234_session_aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"},
		"messages":[{"role":"user","content":"turn 1"}]
	}`))
	if ccLegacyKey != "cc_sess:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee" {
		t.Fatalf("expected cc_sess key from legacy metadata.user_id, got %q", ccLegacyKey)
	}
	if got := ExtractSessionIDFromUserID("plain-user-without-session"); got != "" {
		t.Fatalf("expected empty session_id for plain user_id, got %q", got)
	}

	// 6. v0.5.7: Multi-provider Pick must NOT hijack foreign providers (e.g. ["anthropic", "awsquick"]).
	sched := New()
	multiResp, err := sched.Pick(context.Background(), abi.SchedulerPickRequest{
		Providers: []string{"anthropic", "awsquick"},
		Candidates: []abi.SchedulerAuthCandidate{
			{ID: "anth-1", Provider: "anthropic", Priority: 100},
			{ID: "quick-1", Provider: "awsquick", Priority: 1},
		},
	})
	if err != nil {
		t.Fatalf("Pick err: %v", err)
	}
	if multiResp.Handled {
		t.Fatalf("scheduler hijacked multi-provider request containing anthropic: %+v", multiResp)
	}
	// Body thread_id must be extracted cleanly.
	if k := ExtractConversationKey(http.Header{}, nil, []byte(`{"thread_id":"thr-99","metadata":{"user_id":"u1"}}`)); k != "body:thr-99" {
		t.Fatalf("expected body:thr-99 from body.thread_id, got %q", k)
	}
}
