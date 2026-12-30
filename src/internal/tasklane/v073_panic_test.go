package tasklane

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickapi"
)

func TestV073EnsureAnchorRecoversPanicAndUnblocksInflight(t *testing.T) {
	mgr := NewAnchorManager()
	var calls atomic.Int32
	mgr.rpc = func(_ context.Context, _ config.Config, _ quickapi.Target, _, _ string, _ map[string]string, _ map[string]any) ([]byte, int, map[string]any, int, error) {
		n := calls.Add(1)
		if n == 1 {
			panic("simulated rpc boom")
		}
		return []byte(`{}`), 200, map[string]any{
			"frames": []any{
				map[string]any{
					"type": "agent_configs",
					"payload": map[string]any{
						"agents": []any{
							map[string]any{
								"id":              "agent-recovered-1",
								"name":            "cpa-opus-anchor",
								"type":            "scheduled",
								"model":           "smart",
								"visible":         true,
								"enabled":         true,
								"use_memory":      false,
								"skill_mode":      "none",
								"thinking_effort": "off",
								"prompt_override": DefaultAnchorPrompt,
								"tool_policy":     map[string]any{"default": "deny"},
							},
						},
					},
				},
			},
		}, 200, nil
	}

	cfg := config.Default()
	target := quickapi.Target{TenantURL: "https://tenant.example", BearerToken: "tok-1"}

	if _, err := mgr.EnsureAnchor(context.Background(), cfg, "acct-panic", target, "off"); err == nil {
		t.Fatalf("expected first call to return recovered panic error")
	}
	// Second call MUST NOT wedge on a stale m.inflight entry and should succeed cleanly.
	got, err := mgr.EnsureAnchor(context.Background(), cfg, "acct-panic", target, "off")
	if err != nil {
		t.Fatalf("expected second call after panic recovery to succeed, got %v", err)
	}
	if got.AgentID != "agent-recovered-1" {
		t.Fatalf("unexpected agent ID %q", got.AgentID)
	}
}
