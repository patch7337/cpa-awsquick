package claude

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/nativeoutpost"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
)

func TestV0923GuardrailRawStrictEventMixedPayloadAndInvalidEpoch(t *testing.T) {
	// [Auditor 2 P1-1 & P2-3] Real WS frames populate Frame.Raw["type"].
	emptyRawFrame := transport.Frame{
		Type:    "guardrail_intervention",
		Raw:     json.RawMessage(`{"type":"guardrail_intervention","payload":{"thread_id":"t1","message":""}}`),
		Payload: json.RawMessage(`{"thread_id":"t1","message":""}`),
	}
	if !isRetryableGuardrailBlockedFrame(emptyRawFrame) {
		t.Fatal("P1-1/P2-3 expected empty guardrail_intervention with Raw.type to be retryable")
	}
	nestedHardRefusal := transport.Frame{
		Type:    "guardrail_blocked",
		Raw:     json.RawMessage(`{"type":"guardrail_blocked","payload":{"type":"error","error":{"message":"Policy violation: disallowed topic"}}}`),
		Payload: json.RawMessage(`{"type":"error","error":{"message":"Policy violation: disallowed topic"}}`),
	}
	if isRetryableGuardrailBlockedFrame(nestedHardRefusal) {
		t.Fatal("P1-1 expected nested policy violation refusal to NOT be retryable")
	}
	emptyBlockedRaw := transport.Frame{
		Type:    "guardrail_blocked",
		Raw:     json.RawMessage(`{"type":"guardrail_blocked","payload":{}}`),
		Payload: json.RawMessage(`{}`),
	}
	if !isRetryableGuardrailBlockedFrame(emptyBlockedRaw) {
		t.Fatal("P2-3 expected empty guardrail_blocked with Raw.type to be retryable")
	}

	// [Auditor 2 P1-2] Unverified broadcast frames must reject device-less `mcp__client_tools__*` / bare alias.
	decls := []tools.ToolDecl{
		{Name: "Bash", InputSchema: json.RawMessage(`{"type":"object","properties":{"command":{"type":"string"}},"additionalProperties":false,"required":["command"]}`)},
		{Name: "Read", InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}},"additionalProperties":false,"required":["path"]}`)},
	}
	reg := nativeoutpost.NewToolRegistry(decls, "dev-v0923", "", nativeoutpost.MaxNativeOutpostTools)
	aliasRead := reg.GetAlias("Read")
	tr := nativeoutpost.NewToolStepTracker()
	if isNativeOutpostToolEvent(reg, tr, "b-1", nativeoutpost.NativeClientConnectorName+"__"+aliasRead, nil, false, false, false) {
		t.Fatal("P1-2 expected unverified mcp__client_tools__<alias> rejected")
	}
	if isNativeOutpostToolEvent(reg, tr, "b-2", aliasRead, nil, false, false, false) {
		t.Fatal("P1-2 expected unverified bare <alias> rejected")
	}
	if isNativeOutpostToolEvent(reg, tr, "b-3", nativeoutpost.NativeClientConnectorName, map[string]any{"params": map[string]any{"name": aliasRead}}, false, false, false) {
		t.Fatal("P1-2 expected unverified connector with nested bare <alias> rejected")
	}
	if !isNativeOutpostToolEvent(reg, tr, "own-1", nativeoutpost.NativeClientConnectorName+"__"+aliasRead, nil, false, false, true) {
		t.Fatal("P1-2 expected verified mcp__client_tools__<alias> accepted")
	}

	// [Auditor 2 P2-4] Mixed delta+arg prefers direct arg object without polluting delta; multi-carrier and dup keys fail closed.
	newAttempt := func() *preparedNativeAttempt {
		return &preparedNativeAttempt{
			reg: reg,
			anonNativePendingSlots: []anonNativePendingSlot{
				{toolName: "bash", startSeq: 1},
				{toolName: "read", startSeq: 2},
			},
		}
	}
	pMixed := newAttempt()
	plMixed := json.RawMessage(`{"_quickwork":{"outpost_id":"op-1"},"delta":"working...","arguments":{"command":"ls"}}`)
	var mMixed map[string]any
	_ = json.Unmarshal(plMixed, &mMixed)
	pMixed.noteUnambiguousAnonNativeArgFrameWithToolName("", mMixed, plMixed)
	if !pMixed.anonNativePendingSlots[0].sawUnambiguous || pMixed.anonNativePendingSlots[1].sawUnambiguous {
		t.Fatalf("P2-4 mixed delta+arguments did not route to bash slot: %+v", pMixed.anonNativePendingSlots)
	}
	if pMixed.anonNativePendingSlots[0].unambiguousDelta != "" || pMixed.anonNativePendingSlots[1].unambiguousDelta != "" {
		t.Fatalf("P2-4 mixed delta polluted unambiguousDelta: %+v", pMixed.anonNativePendingSlots)
	}
	if _, okMulti := extractConcreteArgObjectFromNativePayload(nil, json.RawMessage(`{"_quickwork":{"outpost_id":"op-1"},"Arguments":{"path":"a.go"},"arguments":{"command":"ls"}}`)); okMulti {
		t.Fatal("P2-4 expected multi-carrier case-variant Arguments+arguments rejected")
	}
	if _, okDup := extractConcreteArgObjectFromNativePayload(nil, json.RawMessage(`{"arguments":{"path":"a.go"},"arguments":{"command":"ls"}}`)); okDup {
		t.Fatal("P2-4 expected duplicate-key JSON rejected")
	}
	if _, okMixDelta := extractUnambiguousDeltaFromNativePayload(nil, json.RawMessage(`{"_quickwork":{"outpost_id":"op-1"},"Delta":"{\"path\":\"a.go\"}","delta":"{\"command\":\"ls\"}"}`)); okMixDelta {
		t.Fatal("P2-4 expected multi-carrier Delta+delta rejected")
	}

	// [Auditor 2 P1-1 end-to-end] Nested hard refusal fails HTTP 400 with 1 attempt (zero retry/OOB upload).
	cfg := config.Default()
	cfg.ToolBridgeMode = config.ToolBridgeModeNativeOutpost
	cfg.NativeOutpostToolSettleMS = 40
	cfg.FirstEventTimeoutSeconds = 2
	cfg.StreamIdleTimeoutSeconds = 2
	authJSON := json.RawMessage(`{"type":"awsquick","provider":"social","tenant_url":"https://tenant.example.aws.dev","access_token":"tok-placeholder","client_id":"c1"}`)
	reqPayload := []byte(`{"model":"claude-sonnet-4-6","max_tokens":64,"tools":[{"name":"Read","input_schema":{"type":"object","properties":{"path":{"type":"string"}},"additionalProperties":false,"required":["path"]}}],"messages":[{"role":"user","content":"hi"}]}`)
	exec := NewExecutor(config.NewStore(cfg), nil, nil, nil, nil, session.NewManager(), nil)
	defer exec.Shutdown()
	api := &testNativeAPI{}
	exec.nativeAPI = api
	exec.nativePool = nativeoutpost.NewSessionPool(nil, nativeoutpost.WithPoolAPI(api))
	attempts := 0
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, _ string) (nativeoutpost.Conn, error) {
		attempts++
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				c.push("guardrail_blocked", map[string]any{
					"thread_id": tid,
					"type":      "error",
					"error":     map[string]any{"message": "Policy violation: disallowed topic"},
				})
			}
		}), nil
	}
	_, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID: "acct-v0923-hard-refusal", AuthProvider: "awsquick", Model: "claude-sonnet-4-6",
		StorageJSON: authJSON, Payload: reqPayload,
	})
	if err == nil || attempts != 1 {
		t.Fatalf("P1-1 expected hard refusal to fail without retry (attempts=1), got attempts=%d err=%v", attempts, err)
	}
	if pe := abi.AsError(err); pe == nil || pe.HTTPStatus != http.StatusBadRequest || !strings.Contains(pe.Message, "Policy violation") {
		t.Fatalf("P1-1 expected 400 Policy violation, got %+v", err)
	}
}
