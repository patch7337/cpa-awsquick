package tasklane

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickapi"
)

func TestV072SingleFlightLeaderCancelAndUpdateErrorFrame(t *testing.T) {
	mgr := NewAnchorManager()
	entered := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32

	mgr.rpc = func(ctx context.Context, _ config.Config, _ quickapi.Target, _ string, _ string, _ map[string]string, body map[string]any) ([]byte, int, map[string]any, int, error) {
		n := calls.Add(1)
		if n == 1 {
			close(entered)
			select {
			case <-release:
			case <-ctx.Done():
				return nil, 0, nil, 0, ctx.Err()
			}
		}
		typ, _ := body["type"].(string)
		if typ == "get_agent_configs" {
			return nil, 200, map[string]any{
				"frames": []any{
					map[string]any{
						"type": "agent_configs",
						"payload": map[string]any{
							"agents": []any{
								map[string]any{
									"id":              "anchor-ok-1",
									"name":            "cpa-opus-anchor-high",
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
		return nil, 200, map[string]any{}, 200, nil
	}

	cfg := config.Default()
	target := quickapi.Target{TenantURL: "https://tenant.example", BearerToken: "tok"}

	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	leaderDone := make(chan error, 1)
	go func() {
		_, err := mgr.EnsureAnchor(leaderCtx, cfg, "acct-sf", target, "high")
		leaderDone <- err
	}()
	<-entered

	followerDone := make(chan EnsuredAnchor, 1)
	followerErr := make(chan error, 1)
	go func() {
		res, err := mgr.EnsureAnchor(context.Background(), cfg, "acct-sf", target, "high")
		if err != nil {
			followerErr <- err
			return
		}
		followerDone <- res
	}()

	// Let follower attach to inflight, then cancel leader and release RPC.
	time.Sleep(25 * time.Millisecond)
	cancelLeader()
	close(release)

	if err := <-leaderDone; err == nil {
		t.Fatalf("expected leader to observe context.Canceled")
	}
	select {
	case err := <-followerErr:
		t.Fatalf("follower should NOT be poisoned by leader cancellation: %v", err)
	case res := <-followerDone:
		if res.AgentID != "anchor-ok-1" {
			t.Fatalf("unexpected follower anchor result: %+v", res)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for follower result")
	}

	// Verify updateAnchorAgent surfaces error frames instead of returning (false, nil).
	mgrErr := NewAnchorManager()
	mgrErr.rpc = func(_ context.Context, _ config.Config, _ quickapi.Target, _ string, _ string, _ map[string]string, _ map[string]any) ([]byte, int, map[string]any, int, error) {
		return nil, 200, map[string]any{
			"frames": []any{
				map[string]any{
					"type":    "error",
					"payload": map[string]any{"message": "401 unauthorized update"},
				},
			},
		}, 200, nil
	}
	ok, err := mgrErr.updateAnchorAgent(context.Background(), cfg, target, "anchor-1", map[string]any{"enabled": true})
	if ok || err == nil || !strings.Contains(err.Error(), "401 unauthorized") {
		t.Fatalf("expected updateAnchorAgent to return error frame, ok=%v err=%v", ok, err)
	}
}
