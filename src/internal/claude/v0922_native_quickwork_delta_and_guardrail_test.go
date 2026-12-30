package claude

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/nativeoutpost"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
)

func TestV0922NativeQuickworkMixedCaseDeltaRejectAndGuardrailRetry(t *testing.T) {
	decls := []tools.ToolDecl{
		{Name: "Bash", InputSchema: json.RawMessage(`{"type":"object","properties":{"command":{"type":"string"}},"additionalProperties":false,"required":["command"]}`)},
		{Name: "Read", InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}},"additionalProperties":false,"required":["path"]}`)},
	}
	reg := nativeoutpost.NewToolRegistry(decls, "dev-v0922", "", 0)

	newAttempt := func() *preparedNativeAttempt {
		return &preparedNativeAttempt{
			reg: reg,
			anonNativePendingSlots: []anonNativePendingSlot{
				{toolName: "bash", startSeq: 1},
				{toolName: "read", startSeq: 2},
			},
		}
	}

	// [Auditor 2 P1 #1a] `_quickwork`-annotated mixed-case "Arguments" routes strictly to "read" slot.
	pArgs := newAttempt()
	plArgs := json.RawMessage(`{"_quickwork":{"outpost_id":"op-1"},"Arguments":{"path":"a.go"}}`)
	var mArgs map[string]any
	_ = json.Unmarshal(plArgs, &mArgs)
	pArgs.noteUnambiguousAnonNativeArgFrameWithToolName("", mArgs, plArgs)
	if pArgs.anonNativePendingSlots[0].sawUnambiguous || !pArgs.anonNativePendingSlots[1].sawUnambiguous {
		t.Fatalf("P1 #1a mixed-case _quickwork Arguments misrouted: slots=%+v", pArgs.anonNativePendingSlots)
	}

	// [Auditor 2 P1 #1b] `_quickwork`-annotated single-frame delta routes strictly to "read" slot.
	pSingleDelta := newAttempt()
	plSD := json.RawMessage(`{"_quickwork":{"outpost_id":"op-1"},"delta":"{\"path\":\"a.go\"}"}`)
	var mSD map[string]any
	_ = json.Unmarshal(plSD, &mSD)
	pSingleDelta.noteUnambiguousAnonNativeArgFrameWithToolName("", mSD, plSD)
	if pSingleDelta.anonNativePendingSlots[0].sawUnambiguous || !pSingleDelta.anonNativePendingSlots[1].sawUnambiguous {
		t.Fatalf("P1 #1b _quickwork single-frame delta misrouted: slots=%+v", pSingleDelta.anonNativePendingSlots)
	}

	// [Auditor 2 P1 #1c] `_quickwork`-annotated multi-frame delta accumulates and reassigns to "read" without prematurely marking "bash".
	pMultiDelta := newAttempt()
	plMD1 := json.RawMessage(`{"_quickwork":{"outpost_id":"op-1"},"delta":"{\"path\":"}`)
	var mMD1 map[string]any
	_ = json.Unmarshal(plMD1, &mMD1)
	pMultiDelta.noteUnambiguousAnonNativeArgFrameWithToolName("", mMD1, plMD1)
	if pMultiDelta.anonNativePendingSlots[0].sawUnambiguous || pMultiDelta.anonNativePendingSlots[1].sawUnambiguous {
		t.Fatalf("P1 #1c partial _quickwork delta prematurely marked a slot unambiguous: slots=%+v", pMultiDelta.anonNativePendingSlots)
	}
	plMD2 := json.RawMessage(`{"_quickwork":{"outpost_id":"op-1"},"delta":"\"a.go\"}"}`)
	var mMD2 map[string]any
	_ = json.Unmarshal(plMD2, &mMD2)
	pMultiDelta.noteUnambiguousAnonNativeArgFrameWithToolName("", mMD2, plMD2)
	if pMultiDelta.anonNativePendingSlots[0].sawUnambiguous || !pMultiDelta.anonNativePendingSlots[1].sawUnambiguous {
		t.Fatalf("P1 #1c completed _quickwork multi-frame delta misrouted: slots=%+v", pMultiDelta.anonNativePendingSlots)
	}

	// [Auditor 2 P2 #4] Incompatible completed delta leaves BOTH schema-rejecting slots `!sawUnambiguous`.
	pReject := newAttempt()
	plBad := json.RawMessage(`{"delta":"{\"unknown_cloud_key\":1}"}`)
	var mBad map[string]any
	_ = json.Unmarshal(plBad, &mBad)
	pReject.noteUnambiguousAnonNativeArgFrameWithToolName("", mBad, plBad)
	if pReject.anonNativePendingSlots[0].sawUnambiguous || pReject.anonNativePendingSlots[1].sawUnambiguous {
		t.Fatalf("P2 #4 incompatible delta force-marked a slot: slots=%+v", pReject.anonNativePendingSlots)
	}

	// [Auditor 2 P2 #5] Native pre-commit guardrail_intervention retries identically to guardrail_blocked.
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
	attempt := 0
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, _ string) (nativeoutpost.Conn, error) {
		attempt++
		cur := attempt
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				if cur == 1 {
					c.push("guardrail_intervention", map[string]any{"thread_id": tid, "message": ""})
					return
				}
				c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
				c.push("text_delta", map[string]any{"thread_id": tid, "delta": "recovered"})
				c.push("turn_completed", map[string]any{"thread_id": tid})
			}
		}), nil
	}
	resp, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID: "acct-v0922-guardrail", AuthProvider: "awsquick", Model: "claude-sonnet-4-6",
		StorageJSON: authJSON, Payload: reqPayload,
	})
	if err != nil {
		t.Fatalf("P2 #5 expected retry recovery on guardrail_intervention, got err=%v (attempts=%d)", err, attempt)
	}
	if attempt != 2 || !strings.Contains(string(resp.Payload), "recovered") {
		t.Fatalf("P2 #5 expected 2 attempts and 'recovered' payload, got attempts=%d payload=%s", attempt, string(resp.Payload))
	}
}
