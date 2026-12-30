package tasklane

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickapi"
)

func TestNormalizeThinkingEffortAndNames(t *testing.T) {
	if got := NormalizeThinkingEffort("low", false); got != "medium" {
		t.Fatalf("low -> %q, want medium", got)
	}
	if got := NormalizeThinkingEffort("medium", false); got != "medium" {
		t.Fatalf("medium -> %q, want medium", got)
	}
	if got := NormalizeThinkingEffort("high", false); got != "high" {
		t.Fatalf("high -> %q, want high", got)
	}
	if got := NormalizeThinkingEffort("max", false); got != "high" {
		t.Fatalf("max -> %q, want high", got)
	}
	if got := NormalizeThinkingEffort("high", true); got != "off" {
		t.Fatalf("implicit adaptive omitted -> %q, want off", got)
	}
	if got := FormatAnchorName("cpa-opus-anchor", "off"); got != "cpa-opus-anchor" {
		t.Fatalf("off name = %q", got)
	}
	if got := FormatAnchorName("cpa-opus-anchor", "medium"); got != "cpa-opus-anchor-medium" {
		t.Fatalf("medium name = %q", got)
	}
	if got := FormatAnchorName("cpa-opus-anchor", "high"); got != "cpa-opus-anchor-high" {
		t.Fatalf("high name = %q", got)
	}
	if !IsGatewayAnchorName("cpa-opus-anchor-high", "cpa-opus-anchor") || !IsGatewayAnchorName("opus-proxy-slot0", "cpa-opus-anchor") {
		t.Fatalf("expected gateway anchor names to match")
	}
	if IsGatewayAnchorName("my-custom-agent", "cpa-opus-anchor") {
		t.Fatalf("unexpected match for unrelated agent name")
	}

	tid := BuildThreadID("agent-abc123")
	if !strings.HasPrefix(tid, "scheduled-agent-abc123--") || len(tid) != len("scheduled-agent-abc123--")+16 {
		t.Fatalf("unexpected thread id format: %q", tid)
	}
	if !IsTaskLaneThreadID(tid) || IsTaskLaneThreadID("550e8400-e29b-41d4-a716-446655440000") {
		t.Fatalf("IsTaskLaneThreadID mismatch")
	}
}

func TestAnchorManagerCreateCacheSingleFlightAndRepair(t *testing.T) {
	cfg := config.Default()
	cfg.TaskLaneEnabled = true
	cfg.TaskLaneAnchorName = "cpa-opus-anchor"

	var (
		getCalls    atomic.Int32
		createCalls atomic.Int32
		updateCalls atomic.Int32
		mu          sync.Mutex
		createdBody map[string]any
		agents      []any
	)

	mgr := NewAnchorManager()
	mgr.rpc = func(_ context.Context, _ config.Config, _ quickapi.Target, innerPath, method string, _ map[string]string, body map[string]any) ([]byte, int, map[string]any, int, error) {
		if innerPath != "api/ws-rpc" || method != "POST" {
			t.Fatalf("unexpected rpc call %s %s", method, innerPath)
		}
		typ, _ := body["type"].(string)
		switch typ {
		case "get_agent_configs":
			getCalls.Add(1)
			time.Sleep(15 * time.Millisecond) // allow concurrent single-flight callers to coalesce
			mu.Lock()
			cp := append([]any(nil), agents...)
			mu.Unlock()
			return nil, 200, map[string]any{
				"frames": []any{
					map[string]any{"type": "agent_configs", "payload": map[string]any{"agents": cp}},
				},
			}, 200, nil

		case "create_agent":
			createCalls.Add(1)
			payload, _ := body["payload"].(map[string]any)
			mu.Lock()
			createdBody = payload
			agents = append(agents, map[string]any{
				"id":              "sched-high-1",
				"name":            payload["name"],
				"type":            "scheduled",
				"model":           "smart",
				"visible":         true,
				"enabled":         true,
				"use_memory":      false,
				"thinking_effort": payload["thinking_effort"],
				"prompt_override": payload["prompt_override"],
				"tool_policy":     map[string]any{"default": "deny"},
				"skill_mode":      "none",
			})
			mu.Unlock()
			return nil, 200, map[string]any{
				"frames": []any{
					map[string]any{
						"type": "agent_config_updated",
						"payload": map[string]any{
							"success": true,
							"agent":   map[string]any{"id": "sched-high-1"},
						},
					},
				},
			}, 200, nil

		case "update_agent_config":
			updateCalls.Add(1)
			return nil, 200, map[string]any{
				"frames": []any{
					map[string]any{
						"type":    "agent_config_updated",
						"payload": map[string]any{"success": true},
					},
				},
			}, 200, nil
		}
		t.Fatalf("unexpected ws-rpc type %q", typ)
		return nil, 400, nil, 400, nil
	}

	target := quickapi.Target{TenantURL: "https://example.test", BearerToken: "tok"}

	// Concurrent single-flight for "max" -> "high" tier: should issue exactly 1 create_agent.
	var wg sync.WaitGroup
	results := make([]EnsuredAnchor, 4)
	errs := make([]error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx], errs[idx] = mgr.EnsureAnchor(context.Background(), cfg, "acct-1", target, "max")
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("caller %d failed: %v", i, err)
		}
		if results[i].AgentID != "sched-high-1" || results[i].ThinkingEffort != "high" {
			t.Fatalf("caller %d unexpected result: %+v", i, results[i])
		}
	}
	if getCalls.Load() != 1 || createCalls.Load() != 1 {
		t.Fatalf("expected single-flight 1 get + 1 create, got get=%d create=%d", getCalls.Load(), createCalls.Load())
	}
	mu.Lock()
	if createdBody["name"] != "cpa-opus-anchor-high" || createdBody["use_memory"] != false || createdBody["visible"] != true {
		t.Fatalf("unexpected create_agent payload: %+v", createdBody)
	}
	mu.Unlock()

	// Cached hit: 0 additional RPCs.
	res2, err := mgr.EnsureAnchor(context.Background(), cfg, "acct-1", target, "high")
	if err != nil || res2.AgentID != "sched-high-1" || getCalls.Load() != 1 {
		t.Fatalf("expected cached hit without RPC, got res=%+v err=%v gets=%d", res2, err, getCalls.Load())
	}

	// Simulate anchor drift (use_memory=true) + ForgetAccount -> should call update_agent_config to repair!
	mu.Lock()
	agents[0].(map[string]any)["use_memory"] = true
	mu.Unlock()
	mgr.ForgetAccount("acct-1")

	repaired, err := mgr.EnsureAnchor(context.Background(), cfg, "acct-1", target, "high")
	if err != nil {
		t.Fatalf("repair failed: %v", err)
	}
	if !repaired.Repaired || updateCalls.Load() != 1 {
		t.Fatalf("expected anchor repaired via update_agent_config, got %+v updates=%d", repaired, updateCalls.Load())
	}

	// Gateway target must be rejected cleanly.
	if _, err := mgr.EnsureAnchor(context.Background(), cfg, "acct-gw", quickapi.Target{IsGateway: true}, "off"); err == nil {
		t.Fatalf("expected Gateway target to fail EnsureAnchor")
	}
}
