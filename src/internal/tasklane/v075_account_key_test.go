package tasklane

import (
	"context"
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickapi"
)

func TestV075AnchorCacheIsolatesDistinctAWSAccountIDsOnSameAuthFile(t *testing.T) {
	cfg := config.Default()
	cfg.TaskLaneEnabled = true
	cfg.TaskLaneAnchorName = "cpa-opus-anchor"

	am := NewAnchorManager()
	am.rpc = func(_ context.Context, _ config.Config, target quickapi.Target, _ string, _ string, _ map[string]string, _ map[string]any) ([]byte, int, map[string]any, int, error) {
		id := "anchor-acct-" + target.AWSAccountID
		return nil, 200, map[string]any{
			"frames": []any{
				map[string]any{
					"type": "agent_configs",
					"payload": map[string]any{
						"agents": []any{
							map[string]any{
								"id":              id,
								"name":            FormatAnchorName(cfg.TaskLaneAnchorName, "high"),
								"type":            "scheduled",
								"model":           "smart",
								"visible":         true,
								"enabled":         true,
								"use_memory":      false,
								"thinking_effort": "high",
								"prompt_override": DefaultAnchorPrompt,
								"tool_policy":     map[string]any{"default": "deny"},
								"skill_mode":      "none",
							},
						},
					},
				},
			},
		}, 200, nil
	}

	a1, err := am.EnsureAnchor(context.Background(), cfg, "same-file.json", quickapi.Target{TenantURL: "https://t.example", AWSAccountID: "111111111111"}, "high")
	if err != nil || a1.AgentID != "anchor-acct-111111111111" {
		t.Fatalf("first account anchor failed: %+v err=%v", a1, err)
	}
	a2, err := am.EnsureAnchor(context.Background(), cfg, "same-file.json", quickapi.Target{TenantURL: "https://t.example", AWSAccountID: "222222222222"}, "high")
	if err != nil || a2.AgentID != "anchor-acct-222222222222" {
		t.Fatalf("second account anchor collided with first account: %+v err=%v", a2, err)
	}
}
