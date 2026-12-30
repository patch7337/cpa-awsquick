package claude

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/nativeoutpost"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickapi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
)

func TestV0918NativeParallelPrefixNestedTailAndEpochFence(t *testing.T) {
	// [Auditor 2 #1 P1] Nested closing tail probes must reject array/object closing tails
	// while keeping incomplete fragments coalescing.
	for _, tail := range []string{`"]}`, `"}]}`, `]]}`, `true}]}`, `null}]}`, `"}}}`} {
		if canCoalesceIncompleteDelta(tail, `"]}`) {
			t.Fatalf("P1: canCoalesceIncompleteDelta allowed coalescing after nested tail %q", tail)
		}
	}
	for _, inc := range []string{`{"content":"func() {}"`, `,"sub":{"a":1}`, `foo","msg":"brace }`} {
		if !canCoalesceIncompleteDelta(inc, `,"x":1}`) {
			t.Fatalf("P1: canCoalesceIncompleteDelta blocked incomplete fragment %q", inc)
		}
	}

	cfg := config.Default()
	cfg.ToolBridgeMode = config.ToolBridgeModeNativeOutpost
	cfg.NativeOutpostToolSettleMS = 80
	cfg.FirstEventTimeoutSeconds = 2
	cfg.StreamIdleTimeoutSeconds = 2
	cfg.AllowCloudSandboxTools = false

	authJSON := json.RawMessage(`{"type":"awsquick","provider":"social","tenant_url":"https://tenant.example.aws.dev","access_token":"tok-placeholder","client_id":"c1"}`)
	decls := []tools.ToolDecl{
		{Name: "Read", InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}`)},
		{Name: "Write", InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"},"content":{"type":"string"}},"required":["file_path","content"]}`)},
	}
	wireFor := func(tid, target string) string {
		devName := nativeoutpost.DeriveOutpostDeviceName(tid)
		reg := nativeoutpost.NewToolRegistry(decls, devName, "", 0)
		for n := range reg.RegisteredModelToolNames() {
			if reg.ResolveClientName(n) == target {
				return n
			}
		}
		return target
	}
	reqPayload := []byte(`{"model":"claude-sonnet-4-6","max_tokens":128,"tools":[{"name":"Read","input_schema":{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}},{"name":"Write","input_schema":{"type":"object","properties":{"file_path":{"type":"string"},"content":{"type":"string"}},"required":["file_path","content"]}}],"messages":[{"role":"user","content":"v0918"}]}`)

	exec := NewExecutor(config.NewStore(cfg), nil, nil, nil, nil, session.NewManager(), nil)
	defer exec.Shutdown()
	api := &testNativeAPI{}
	exec.nativeAPI = api
	exec.nativePool = nativeoutpost.NewSessionPool(nil, nativeoutpost.WithPoolAPI(api))
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, opID string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				wireWrite := wireFor(tid, "Write")
				c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
				// Both Write tool_starts arrive BEFORE either prefix delta.
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": wireWrite, "outpost_id": opID})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": wireWrite, "outpost_id": opID})
				c.push("tool_arguments", map[string]any{"thread_id": tid, "delta": `{"file_path":"a.md"`})
				c.push("tool_arguments", map[string]any{"thread_id": tid, "delta": `{"file_path":"b.md"`})
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_name": "file_read", "arguments": map[string]any{"path": "/attachments/context_part_1.txt"}})
				c.push("permission_request", map[string]any{"thread_id": tid, "outpost_id": opID, "connector_id": nativeoutpost.NativeClientConnectorName, "action_id": wireWrite})
				c.push("tool_arguments", map[string]any{"thread_id": tid, "delta": `,"content":"1"}`})
				c.push("tool_arguments", map[string]any{"thread_id": tid, "delta": `,"content":"2"}`})
				c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "w-1", "tool_name": wireWrite, "outpost_id": opID, "arguments": map[string]any{"file_path": "a.md", "content": "1"}})
				c.push("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "w-2", "tool_name": wireWrite, "outpost_id": opID, "arguments": map[string]any{"file_path": "b.md", "content": "2"}})
				c.push("tool_complete", map[string]any{"thread_id": tid, "tool_name": "file_read", "result": "ok"})
				c.push("turn_completed", map[string]any{"thread_id": tid})
			}
		}), nil
	}
	if _, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID: "acct-v0918-par", AuthProvider: "awsquick", Model: "claude-sonnet-4-6",
		StorageJSON: authJSON, Payload: reqPayload,
	}); err != nil {
		t.Fatalf("P1: parallel prefix starts before deltas failed: %v", err)
	}

	// [Auditor 2 #2 P1] refreshNativeTarget fails closed when lineageKey differs and AWSAccountID is empty.
	now := time.Now().UTC()
	mgr := auth.NewManager(config.NewStore(cfg), nil)
	defer mgr.Shutdown()
	credB := auth.Credential{
		Type: auth.ProviderID, Provider: "social", ClientID: "cid-b",
		AccessToken: "tok-b", RefreshToken: "rt-b", ExpiresAt: now.Add(time.Hour),
	}
	mgr.RememberCredential("work.json", credB)
	exec2 := NewExecutor(config.NewStore(cfg), nil, mgr, nil, nil, session.NewManager(), nil)
	defer exec2.Shutdown()
	exec2.outpostJanitor.RememberAccountWithLineage("work.json", mgr.AccountEpoch("work.json"), "lk-old-a", cfg, quickapi.Target{TenantURL: "https://social.example.invalid"})
	sum1 := exec2.outpostJanitor.SweepOnce(context.Background())
	sum2 := exec2.outpostJanitor.SweepOnce(context.Background())
	if sum1.ScannedAccounts != 1 || sum1.FailedAccounts != 0 || sum2.ScannedAccounts != 0 {
		t.Fatalf("P1: expected refreshNativeTarget to return ErrJanitorAccountRemoved and forget stale lineage (sum1=%+v sum2=%+v)", sum1, sum2)
	}

	// [Auditor 2 #4 P2] removeSlot MUST NOT relax a concrete approved Write key into wildcard "".
	prep := &preparedNativeAttempt{stepTracker: nativeoutpost.NewToolStepTracker()}
	prep.stepTracker.MarkApproved("", "Write")
	prep.stepTracker.MarkApproved("", "Write")
	k1 := prep.stepTracker.AnnounceAnonymous("")
	prep.anonNativePendingSlots = append(prep.anonNativePendingSlots, anonNativePendingSlot{trackerKey: k1, toolName: ""})
	k2 := prep.stepTracker.AnnounceAnonymous("Write")
	prep.anonNativePendingSlots = append(prep.anonNativePendingSlots, anonNativePendingSlot{trackerKey: k2, toolName: "write"})

	_, consW := prep.stepTracker.RecordDispatchedWithConsumedAnonKey(tools.ParsedToolCall{ID: "w-1", Name: "Write"})
	prep.consumeMatchingAmbiguousArgFrames("Write", json.RawMessage(`{"file_path":"a.md","content":"1"}`), consW)
	prep.stepTracker.RecordDispatchedWithConsumedAnonKey(tools.ParsedToolCall{ID: "r-1", Name: "Read"})
	prep.stepTracker.MarkGenerationDone()
	if !prep.stepTracker.HasUnfulfilledApproval() || prep.stepTracker.IsStepComplete() {
		t.Fatalf("P2: Read prematurely satisfied second concrete Write approval (unfulfilled=%v complete=%v)",
			prep.stepTracker.HasUnfulfilledApproval(), prep.stepTracker.IsStepComplete())
	}
}
