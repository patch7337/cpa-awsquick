package tasklane

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickapi"
)

func TestV078AnchorManagerInflightRespectsEpochAfterForgetAccount(t *testing.T) {
	am := NewAnchorManager()
	blockCh := make(chan struct{})
	var callNum atomic.Int32
	am.rpc = func(_ context.Context, _ config.Config, _ quickapi.Target, _, _ string, _ map[string]string, _ map[string]any) ([]byte, int, map[string]any, int, error) {
		n := callNum.Add(1)
		id := "new-anchor"
		if n == 1 {
			<-blockCh
			id = "old-anchor"
		}
		agentObj := map[string]any{
			"id":              id,
			"name":            "cpa-opus-anchor-medium",
			"type":            "scheduled",
			"model":           "smart",
			"visible":         true,
			"enabled":         true,
			"use_memory":      false,
			"thinking_effort": "medium",
			"prompt_override": DefaultAnchorPrompt,
			"tool_policy":     map[string]any{"default": "deny"},
			"skill_mode":      "none",
		}
		return nil, 200, map[string]any{
			"frames": []any{
				map[string]any{"type": "agent_configs", "payload": map[string]any{"agents": []any{agentObj}}},
			},
		}, 200, nil
	}

	cfg := config.Default()
	firstDone := make(chan struct{})
	go func() {
		_, _ = am.EnsureAnchor(context.Background(), cfg, "acct-tl", quickapi.Target{TenantURL: "https://t.example"}, "medium")
		close(firstDone)
	}()
	time.Sleep(20 * time.Millisecond)

	am.ForgetAccount("acct-tl")
	ensured2, err := am.EnsureAnchor(context.Background(), cfg, "acct-tl", quickapi.Target{TenantURL: "https://t.example"}, "medium")
	close(blockCh)
	<-firstDone
	if err != nil {
		t.Fatalf("post-ForgetAccount EnsureAnchor err=%v", err)
	}
	if ensured2.AgentID != "new-anchor" {
		t.Fatalf("expected post-ForgetAccount caller to bypass stale inflight and receive new-anchor, got %+v", ensured2)
	}
}
