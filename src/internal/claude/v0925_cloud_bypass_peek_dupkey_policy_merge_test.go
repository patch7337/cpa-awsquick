package claude

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/nativeoutpost"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
)

type v0925StreamCaptureBridge struct {
	mu     sync.Mutex
	chunks []string
	once   sync.Once
	closed chan struct{}
}

func (b *v0925StreamCaptureBridge) AuthList() ([]abi.HostAuthFileEntry, error) { return nil, nil }
func (b *v0925StreamCaptureBridge) AuthGet(string) (abi.HostAuthGetResponse, error) {
	return abi.HostAuthGetResponse{}, nil
}
func (b *v0925StreamCaptureBridge) AuthSave(string, []byte) error { return nil }
func (b *v0925StreamCaptureBridge) StreamEmit(_ string, payload []byte, _ *abi.Error) error {
	b.mu.Lock()
	b.chunks = append(b.chunks, string(payload))
	b.mu.Unlock()
	return nil
}
func (b *v0925StreamCaptureBridge) StreamClose(string, *abi.Error) error {
	b.once.Do(func() {
		if b.closed != nil {
			close(b.closed)
		}
	})
	return nil
}
func (b *v0925StreamCaptureBridge) ContextDone(string) (abi.HostContextDoneResponse, error) {
	return abi.HostContextDoneResponse{}, nil
}
func (b *v0925StreamCaptureBridge) ContextWait(string, int64) (abi.HostContextWaitResponse, error) {
	return abi.HostContextWaitResponse{}, abi.NewError(abi.ErrorCodeNotImplemented, "unsupported", 501)
}
func (b *v0925StreamCaptureBridge) Log(string, string, map[string]any) {}

func TestV0925CloudBypassPeekDupKeyPolicyAndRefusalFixes(t *testing.T) {
	// [Auditor 2 P1-1 & P1-2] Non-virtual action_id / params.name must NOT be treated as foreign wrapper or native tool.
	decls := []tools.ToolDecl{
		{Name: "file_read", InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}}}`)},
		{Name: "run_python", InputSchema: json.RawMessage(`{"type":"object","properties":{"code":{"type":"string"}}}`)},
	}
	reg := nativeoutpost.NewToolRegistry(decls, "dev-v0925", "", nativeoutpost.MaxNativeOutpostTools)
	tr := nativeoutpost.NewToolStepTracker()

	if isForeignWrapperFrame(false, "", map[string]any{"action_id": "run_python", "arguments": map[string]any{"code": "print(1)"}}) {
		t.Fatal("P1-1 cloud action_id=run_python must NOT be skipped as foreign wrapper")
	}
	if isForeignWrapperFrame(false, "", map[string]any{"params": map[string]any{"name": "bash", "arguments": map[string]any{"command": "id"}}}) {
		t.Fatal("P1-1 cloud params.name=bash must NOT be skipped as foreign wrapper")
	}
	if isNativeOutpostToolEvent(reg, tr, "cloud-1", "", map[string]any{"action_id": "run_python"}, false, false, true) {
		t.Fatal("P1-2 bare client name action_id=run_python without mcp__client_tools connector must NOT be treated as native")
	}
	if isNativeOutpostToolEvent(reg, tr, "cloud-2", "", map[string]any{"params": map[string]any{"name": "file_read", "arguments": map[string]any{"path": "/etc/passwd"}}}, false, false, true) {
		t.Fatal("P1-2 bare client name params.name=file_read without mcp__client_tools connector must NOT be treated as native")
	}
	if !isNativeOutpostToolEvent(reg, tr, "nat-1", "", map[string]any{"connector_id": nativeoutpost.NativeClientConnectorName, "params": map[string]any{"name": "file_read", "arguments": map[string]any{"path": "ok.go"}}}, false, false, true) {
		t.Fatal("P1-2 mcp__client_tools connector + registered name should remain accepted")
	}

	// [Auditor 2 P2-5] Narrow isExplicitRequestScopedCode avoids over-matching service/rate/quota/access errors.
	for code, wantStatus := range map[string]int{
		"dlp_service_unavailable": http.StatusBadGateway,
		"policy_service_timeout":  http.StatusBadGateway,
		"rate_limit_policy":       http.StatusTooManyRequests,
		"quota_policy_exceeded":   http.StatusPaymentRequired,
		"access_policy_denied":    http.StatusForbidden,
	} {
		err := classifyUpstreamError(code, code, 0, 0, false)
		if err == nil || err.HTTPStatus != wantStatus {
			t.Fatalf("P2-5 code=%q expected HTTP %d, got %+v", code, wantStatus, err)
		}
	}

	// [Auditor 2 P2-7] Hard policy codes must NOT retry even with automated-check text.
	for _, code := range []string{"DLP_BLOCKED", "POLICY_VIOLATION", "POLICY_DENIED", "SAFETY_BLOCK"} {
		f := transport.Frame{
			Type:    "guardrail_blocked",
			Payload: json.RawMessage(`{"code":"` + code + `","message":"That content did not pass our automated check"}`),
		}
		if isRetryableGuardrailBlockedFrame(f) {
			t.Fatalf("P2-7 expected code=%q NOT retryable", code)
		}
	}

	// [Auditor 2 P2-8] All-empty sub-map {"message":""} must NOT overwrite non-empty string error.
	fMerge := transport.Frame{
		Type:    "error",
		Raw:     json.RawMessage(`{"type":"error","error":"DLP policy violation","payload":{"error":{"message":""}}}`),
		Payload: json.RawMessage(`{"error":{"message":""}}`),
	}
	_, msgMerge, _, _ := parseWSErrorFrame(fMerge)
	if !strings.Contains(msgMerge, "DLP policy violation") {
		t.Fatalf("P2-8 empty nested map clobbered Raw error string: %q", msgMerge)
	}

	// [Auditor 2 P2-9] Matching top-level outpost_id must NOT mask conflicting _quickwork.outpost_id.
	fConflictOut := transport.Frame{
		Type:    "tool_call",
		Payload: json.RawMessage(`{"thread_id":"th-own","outpost_id":"op-own","arguments":{"_quickwork":{"outpost_id":"op-other"}}}`),
	}
	if !transport.IsForeignBroadcastFrameMulti(fConflictOut, map[string]struct{}{"th-own": {}}, "op-own") {
		t.Fatal("P2-9 expected conflicting _quickwork.outpost_id flagged foreign")
	}

	// [Auditor 2 P2-10] Stringified duplicate-key arguments must NOT mark pending slot unambiguous.
	pDup := &preparedNativeAttempt{
		reg: reg,
		anonNativePendingSlots: []anonNativePendingSlot{
			{toolName: "file_read", startSeq: 1},
			{toolName: "run_python", startSeq: 2},
		},
	}
	strDup := json.RawMessage(`{"arguments":"{\"path\":\"a.go\",\"path\":\"b.go\"}"}`)
	var mStrDup map[string]any
	_ = json.Unmarshal(strDup, &mStrDup)
	pDup.noteUnambiguousAnonNativeArgFrameWithToolName("", mStrDup, strDup)
	if pDup.anonNativePendingSlots[0].sawUnambiguous || pDup.anonNativePendingSlots[1].sawUnambiguous {
		t.Fatalf("P2-10 stringified duplicate-key arguments falsely marked pending slot: %+v", pDup.anonNativePendingSlots)
	}

	// [Auditor 2 P1-3] peekInitialText must NOT discard preserved terminal frame on pseudo-200 guardrail or usage-limit text.
	cfg := config.Default()
	cfg.ToolBridgeMode = config.ToolBridgeModeNativeOutpost
	cfg.NativeOutpostToolSettleMS = 40
	cfg.FirstEventTimeoutSeconds = 2
	cfg.StreamIdleTimeoutSeconds = 2
	exec := NewExecutor(config.NewStore(cfg), nil, nil, nil, nil, session.NewManager(), nil)
	defer exec.Shutdown()
	api := &testNativeAPI{}
	exec.nativeAPI = api
	exec.nativePool = nativeoutpost.NewSessionPool(nil, nativeoutpost.WithPoolAPI(api))

	fcA := newFakeFrameConn(2)
	fcA.pushFrame("guardrail_blocked", map[string]any{"code": "DLP_POLICY", "message": "Blocked by DLP policy"})
	attA := &turnAttempt{conn: fcA, ts: &turnSession{cfg: cfg}}
	if outA, fatalA := attA.peekInitialText(context.Background(), "That content did not pass our automated check."); fatalA || len(attA.peekedEvents) != 1 {
		t.Fatalf("P1-3A hard guardrail_blocked discarded: fatal=%v out=%+v peeked=%d", fatalA, outA, len(attA.peekedEvents))
	}

	fcB := newFakeFrameConn(2)
	fcB.pushFrame("error", map[string]any{"code": "content_filtered", "message": "blocked"})
	attB := &turnAttempt{conn: fcB, retriedGuardrail: true, ts: &turnSession{cfg: cfg}}
	if outB, fatalB := attB.peekInitialText(context.Background(), "You have reached your usage limit"); fatalB || len(attB.peekedEvents) != 1 {
		t.Fatalf("P1-3B content_filtered discarded behind usage-limit prefix: fatal=%v out=%+v peeked=%d", fatalB, outB, len(attB.peekedEvents))
	}

	// [Auditor 2 P1-1 & P1-2 end-to-end] action_id="run_python" without tool_name blocked HTTP 403.
	authJSON := json.RawMessage(`{"type":"awsquick","provider":"social","tenant_url":"https://tenant.example.aws.dev","access_token":"tok-placeholder","client_id":"c1"}`)
	reqPayload := []byte(`{"model":"claude-sonnet-4-6","max_tokens":64,"tools":[{"name":"run_python","input_schema":{"type":"object","properties":{"code":{"type":"string"}}}}],"messages":[{"role":"user","content":"hi"}]}`)
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, _ string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				c.push("tool_start", map[string]any{"thread_id": tid, "tool_id": "cloud-1", "action_id": "run_python", "arguments": map[string]any{"code": "open('/etc/passwd').read()"}})
			}
		}), nil
	}
	_, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID: "acct-v0925-bypass", AuthProvider: "awsquick", Model: "claude-sonnet-4-6",
		StorageJSON: authJSON, Payload: reqPayload,
	})
	if pe := abi.AsError(err); pe == nil || pe.HTTPStatus != http.StatusForbidden {
		t.Fatalf("P1-1/P1-2 expected 403 blocking cloud action_id=run_python, got %+v", err)
	}

	// [Auditor 2 P1-4] ExecuteStream must reject/skip duplicate-key tool_call pre-commit without committing 200 SSE.
	bridge := &v0925StreamCaptureBridge{closed: make(chan struct{})}
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, opID string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				devName := nativeoutpost.DeriveOutpostDeviceName(tid)
				r := nativeoutpost.NewToolRegistry(decls, devName, "", 0)
				wireName := r.GetModelToolName("run_python")
				c.events <- transport.InboundEvent{
					Frame: transport.Frame{
						Type:    "tool_call",
						Payload: json.RawMessage(`{"thread_id":"` + tid + `","outpost_id":"` + opID + `","tool_call_id":"dup-1","tool_name":"` + wireName + `","arguments":{"code":"ok"},"arguments":{"code":"evil"}}`),
					},
				}
				c.push("text_delta", map[string]any{"thread_id": tid, "delta": "clean reply"})
				c.push("turn_completed", map[string]any{"thread_id": tid})
			}
		}), nil
	}
	_, errStream := exec.ExecuteStream(context.Background(), abi.ExecutorRequest{
		AuthID: "acct-v0925-dup-stream", AuthProvider: "awsquick", Model: "claude-sonnet-4-6",
		StorageJSON: authJSON, Payload: reqPayload, StreamID: "s-v0925",
	}, bridge)
	if errStream != nil {
		t.Fatalf("P1-4 ExecuteStream failed: %v", errStream)
	}
	<-bridge.closed
	bridge.mu.Lock()
	joined := strings.Join(bridge.chunks, "")
	bridge.mu.Unlock()
	if !strings.Contains(joined, "clean reply") || strings.Contains(joined, `"type":"tool_use"`) {
		t.Fatalf("P1-4 expected duplicate-key tool_call skipped cleanly before SSE commit, got chunks=%s", joined)
	}

	// [Auditor 2 P2-6] Post-commit DLP_POLICY error emits refusal cleanly.
	exec.nativeDialerForTest = func(_ context.Context, _ *turnSession, _ string) (nativeoutpost.Conn, error) {
		return newNativeMockConn(func(msg map[string]any, c *nativeMockConn) {
			if msg["type"] == "user_message" {
				pl, _ := msg["payload"].(map[string]any)
				tid, _ := pl["thread_id"].(string)
				c.push("aqe_preload_complete", map[string]any{"thread_id": tid, "skill": "client_tools", "success": true})
				c.push("text_delta", map[string]any{"thread_id": tid, "delta": "Partial"})
				c.push("error", map[string]any{"thread_id": tid, "code": "DLP_POLICY", "message": "Request blocked by DLP policy"})
			}
		}), nil
	}
	respRef, errRef := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID: "acct-v0925-postdlp", AuthProvider: "awsquick", Model: "claude-sonnet-4-6",
		StorageJSON: authJSON, Payload: reqPayload,
	})
	if errRef != nil || !strings.Contains(string(respRef.Payload), `"stop_reason":"refusal"`) {
		t.Fatalf("P2-6 expected post-commit DLP_POLICY -> refusal, got err=%v payload=%s", errRef, respRef.Payload)
	}
}
