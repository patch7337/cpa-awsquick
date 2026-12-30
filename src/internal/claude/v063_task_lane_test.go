package claude

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/attachment"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/eventstream"
	"github.com/cpa-awsquick/cpa-awsquick/internal/models"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tasklane"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
	"github.com/gorilla/websocket"
)

func TestV063TaskLaneCatalogAndDefaultDisabledGate(t *testing.T) {
	defCfg := config.Default()
	if defCfg.TaskLaneEnabled || defCfg.TaskLaneAutoCleanup {
		t.Fatalf("task_lane_enabled and task_lane_auto_cleanup must default to false")
	}
	for _, m := range models.Catalog(defCfg) {
		if m.ID == models.ModelOpus55 {
			t.Fatalf("quick-opus55 must not appear in catalog when task_lane_enabled=false")
		}
	}

	// Requesting quick-opus55 when task_lane_enabled=false must fail with 404 model_not_found.
	exec := NewExecutor(config.NewStore(defCfg), models.NewProvider(config.NewStore(defCfg)), nil, transport.NewPool(nil), nil, session.NewManager(), nil)
	credJSON, _ := json.Marshal(auth.Credential{Type: "awsquick", Provider: "social", IDToken: "tok"})
	_, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-disabled",
		Model:       models.ModelOpus55,
		StorageJSON: credJSON,
		Payload:     []byte(`{"model":"quick-opus55","messages":[{"role":"user","content":"Hi"}]}`),
	})
	abiErr := AsABIOrNil(err)
	if abiErr == nil || abiErr.Code != abi.ErrorCodeModelNotFound || abiErr.HTTPStatus != http.StatusNotFound {
		t.Fatalf("expected 404 model_not_found when task_lane_enabled=false, got %+v", err)
	}

	enabledCfg := defCfg.Clone()
	enabledCfg.TaskLaneEnabled = true
	found := false
	for _, m := range models.Catalog(enabledCfg) {
		if m.ID == models.ModelOpus55 {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected quick-opus55 in catalog when task_lane_enabled=true")
	}
}

func TestV063TaskLaneEndToEndStatefulAndAnchorRecovery(t *testing.T) {
	var (
		mu                  sync.Mutex
		anchorSeq           atomic.Int32
		createAgentPayloads []map[string]any
		seenFrameTypes      []string
		seenUserMessages    []map[string]any
		injectAnchorMissing atomic.Bool
		upgrader            = websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/integration/quick-work/qbs-event") {
			raw, _ := io.ReadAll(r.Body)
			var req struct {
				EventBody struct {
					InvokeAgent struct {
						Path string         `json:"path"`
						Body map[string]any `json:"body"`
					} `json:"invokeAgent"`
				} `json:"eventBody"`
			}
			_ = json.Unmarshal(raw, &req)
			typ, _ := req.EventBody.InvokeAgent.Body["type"].(string)
			w.Header().Set("Content-Type", "application/json")
			switch typ {
			case "get_agent_configs":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"eventResponse": map[string]any{
						"invokeAgentResponse": map[string]any{
							"statusCode": 200,
							"body": map[string]any{
								"frames": []any{
									map[string]any{"type": "agent_configs", "payload": map[string]any{"agents": []any{}}},
								},
							},
						},
					},
				})
				return
			case "create_agent":
				idNum := anchorSeq.Add(1)
				anchorID := "anchor-opus-" + string(rune('0'+idNum))
				payload, _ := req.EventBody.InvokeAgent.Body["payload"].(map[string]any)
				mu.Lock()
				createAgentPayloads = append(createAgentPayloads, payload)
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]any{
					"eventResponse": map[string]any{
						"invokeAgentResponse": map[string]any{
							"statusCode": 200,
							"body": map[string]any{
								"frames": []any{
									map[string]any{
										"type": "agent_config_updated",
										"payload": map[string]any{
											"success": true,
											"agent":   map[string]any{"id": anchorID},
										},
									},
								},
							},
						},
					},
				})
				return
			}
			w.WriteHeader(http.StatusNotFound)
			return
		}

		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			_, raw, err := conn.ReadMessage()
			if err != nil {
				return
			}
			inner, ok, err := eventstream.DecodeEnvelopePayload(raw)
			if err != nil || !ok {
				continue
			}
			var env struct {
				Type    string         `json:"type"`
				Payload map[string]any `json:"payload"`
			}
			_ = json.Unmarshal(inner, &env)
			mu.Lock()
			seenFrameTypes = append(seenFrameTypes, env.Type)
			mu.Unlock()
			switch env.Type {
			case "session_connect", "federate_status":
				if sid, _ := env.Payload["session_id"].(string); sid == "" {
					_ = writeAIDPBin(conn, "session_established", map[string]any{})
					_ = writeAIDPBin(conn, "connected", map[string]any{})
				}
			case "user_message":
				mu.Lock()
				seenUserMessages = append(seenUserMessages, env.Payload)
				mu.Unlock()
				if injectAnchorMissing.Swap(false) {
					_ = writeAIDPBin(conn, "error", map[string]any{
						"code":    "not_found",
						"message": "This scheduled task no longer exists",
					})
					continue
				}
				// Emit frames with scope="task_stream" as AWS Quick does on scheduled-* threads.
				_ = writeAIDPBin(conn, "message_start", map[string]any{"scope": "task_stream", "model": "us.anthropic.claude-opus-5-5"})
				_ = writeAIDPBin(conn, "text_delta", map[string]any{"scope": "task_stream", "delta": "Opus task lane reply."})
				_ = writeAIDPBin(conn, "message_complete", map[string]any{"scope": "task_stream"})
				_ = writeAIDPBin(conn, "turn_completed", map[string]any{"scope": "task_stream"})
			}
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.WSHost = u.Host
	cfg.TenantURL = srv.URL
	cfg.ChatAgentName = ""
	cfg.AutoProvisionAgent = false
	cfg.Incognito = true // Task Lane MUST ignore global incognito
	cfg.SystemPromptMode = "custom_prompt"
	cfg.TaskLaneEnabled = true
	cfg.TaskLaneStateful = true

	pool := transport.NewPool(nil)
	defer pool.CloseAll()
	exec := NewExecutor(config.NewStore(cfg), models.NewProvider(config.NewStore(cfg)), nil, pool, attachment.NewUploader(), session.NewManager(), nil)
	exec.postCompleteDrainTime = 20 * time.Millisecond
	credJSON, _ := json.Marshal(auth.Credential{Type: "awsquick", Provider: "social", TenantURL: srv.URL, WSHost: u.Host, IDToken: "tok-task"})

	// Turn 1: high effort ("max" clamped to "high") -> provisions cpa-opus-anchor-high, no session_create.
	resp1, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-task-1",
		Model:       models.ModelOpus55,
		StorageJSON: credJSON,
		Headers:     http.Header{"X-Conversation-Id": []string{"conv-task-1"}},
		Payload:     []byte(`{"model":"quick-opus55","output_config":{"effort":"max"},"system":"Be concise.","messages":[{"role":"user","content":"First prompt"}]}`),
	})
	if err != nil {
		t.Fatalf("Task Lane Turn 1 failed: %v", err)
	}
	if !strings.Contains(string(resp1.Payload), "Opus task lane reply.") {
		t.Fatalf("unexpected Turn 1 reply: %s", string(resp1.Payload))
	}

	mu.Lock()
	if len(createAgentPayloads) != 1 || createAgentPayloads[0]["name"] != "cpa-opus-anchor-high" || createAgentPayloads[0]["thinking_effort"] != "high" {
		t.Fatalf("unexpected create_agent payload: %+v", createAgentPayloads)
	}
	for _, ft := range seenFrameTypes {
		if ft == "session_create" {
			t.Fatalf("task_lane must NOT send session_create frame")
		}
	}
	if len(seenUserMessages) != 1 {
		t.Fatalf("expected 1 user_message, got %d", len(seenUserMessages))
	}
	um1 := seenUserMessages[0]
	tid1, _ := um1["thread_id"].(string)
	if !tasklane.IsTaskLaneThreadID(tid1) || !strings.HasPrefix(tid1, "scheduled-anchor-opus-1--") {
		t.Fatalf("expected scheduled-anchor-opus-1--* thread_id, got %q", tid1)
	}
	if um1["chat_agent_id"] != nil {
		t.Fatalf("task_lane must send chat_agent_id=nil, got %#v", um1["chat_agent_id"])
	}
	if um1["custom_prompt"] != nil {
		t.Fatalf("task_lane must force inline system prompt (custom_prompt=nil), got %#v", um1["custom_prompt"])
	}
	if _, hasInc := um1["incognito"]; hasInc {
		t.Fatalf("task_lane must omit incognito flag, got %#v", um1["incognito"])
	}
	mu.Unlock()

	// Turn 2 on same conversation: reuses exact same scheduled-* thread_id!
	_, err = exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-task-1",
		Model:       models.ModelOpus55,
		StorageJSON: credJSON,
		Headers:     http.Header{"X-Conversation-Id": []string{"conv-task-1"}},
		Payload:     []byte(`{"model":"quick-opus55","output_config":{"effort":"max"},"system":"Be concise.","messages":[{"role":"user","content":"First prompt"},{"role":"assistant","content":"Opus task lane reply."},{"role":"user","content":"Follow up"}]}`),
	})
	if err != nil {
		t.Fatalf("Task Lane Turn 2 failed: %v", err)
	}
	mu.Lock()
	tid2, _ := seenUserMessages[1]["thread_id"].(string)
	mu.Unlock()
	if tid2 != tid1 {
		t.Fatalf("expected stateful Task Lane Turn 2 to reuse thread %q, got %q", tid1, tid2)
	}

	// Turn 3: inject "This scheduled task no longer exists" -> forgets anchor cache, re-provisions anchor-opus-2, and succeeds!
	injectAnchorMissing.Store(true)
	resp3, err := exec.Execute(context.Background(), abi.ExecutorRequest{
		AuthID:      "acct-task-1",
		Model:       models.ModelOpus55,
		StorageJSON: credJSON,
		Headers:     http.Header{"X-Conversation-Id": []string{"conv-task-2"}},
		Payload:     []byte(`{"model":"quick-opus55","output_config":{"effort":"max"},"messages":[{"role":"user","content":"Recover me"}]}`),
	})
	if err != nil {
		t.Fatalf("Task Lane anchor recovery failed: %v", err)
	}
	if !strings.Contains(string(resp3.Payload), "Opus task lane reply.") {
		t.Fatalf("unexpected Turn 3 reply: %s", string(resp3.Payload))
	}
	mu.Lock()
	lastTid, _ := seenUserMessages[len(seenUserMessages)-1]["thread_id"].(string)
	mu.Unlock()
	if !strings.HasPrefix(lastTid, "scheduled-anchor-opus-2--") {
		t.Fatalf("expected re-provisioned anchor-opus-2 thread_id, got %q", lastTid)
	}
}

func TestV063CloudTurnDropsForeignTaskStreamFrames(t *testing.T) {
	attCloud := &turnAttempt{
		ts: &turnSession{isTaskLane: false},
	}
	attTask := &turnAttempt{
		ts: &turnSession{isTaskLane: true},
	}
	taskFrame := transport.Frame{
		Type:    "text_delta",
		Payload: json.RawMessage(`{"scope":"task_stream","delta":"background anchor text"}`),
	}
	if !attCloud.isForeignTaskStreamFrame(taskFrame) {
		t.Fatalf("expected normal cloud turn to drop foreign scope=task_stream frame")
	}
	if attTask.isForeignTaskStreamFrame(taskFrame) {
		t.Fatalf("expected task_lane turn to accept scope=task_stream frame")
	}
}
