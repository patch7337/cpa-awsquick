package tests

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"hash/crc32"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

type recordedUserMessage struct {
	ThreadID         string           `json:"thread_id"`
	Content          string           `json:"text"`
	SendOrigin       string           `json:"send_origin"`
	HadPhysicalInput bool             `json:"had_physical_input"`
	AgentMode        string           `json:"agent_mode"`
	ThinkingEffort   string           `json:"thinking_effort"`
	SurfaceType      string           `json:"surfaceType"`
	OutpostID        string           `json:"outpostId"`
	AppVersion       string           `json:"appVersion"`
	ClientInstanceID string           `json:"clientInstanceId"`
	ACPFirstText     int              `json:"acp_first_text"`
	ChatAgentID      string           `json:"chat_agent_id,omitempty"`
	Incognito        *bool            `json:"incognito,omitempty"`
	Attachments      []map[string]any `json:"attachments,omitempty"`
}

type mockAIDPServer struct {
	srv *httptest.Server

	mu                    sync.Mutex
	wsOriginHeaders       []string
	wsAuthHeaders         []string
	wsUserAgents          []string
	userMessages          []recordedUserMessage
	deletedSessionIDs     []string
	uploadedFilenames     []string
	s3PutContentTypes     []string
	s3PutAuthHeaders      []string
	qbsStatusBodyIsObject []bool
	autoRefusalTypes      []string
	createdAgents         map[string]map[string]any
	agentSearchCalls      atomic.Int32
	agentCreateCalls      atomic.Int32
	sessionCreatedCount   atomic.Int32
	capabilityDeniedCount atomic.Int32
	tokenRefreshCalls     atomic.Int32
	gatewayWSCalls        atomic.Int32
	gatewayQuotaCalls     atomic.Int32
	entRefreshCalls       atomic.Int32
	nextWSMode            string // "", "quota", "rate_limit", "bad_request", "truncate", "pong_only", "no_thread_id", "chunked_and_refusals"
}

func newMockAIDPServer() *mockAIDPServer {
	m := &mockAIDPServer{
		createdAgents: make(map[string]map[string]any),
	}
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}

	m.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/oidc/client/register":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"clientId":              "mock-client-id",
				"clientSecret":          "mock-client-secret-topsecret",
				"clientSecretExpiresAt": time.Now().Add(24 * time.Hour).Unix(),
			})

		case r.URL.Path == "/oidc/token":
			n := m.tokenRefreshCalls.Add(1)
			var req map[string]any
			_ = json.NewDecoder(r.Body).Decode(&req)
			gt, _ := req["grantType"].(string)
			w.Header().Set("Content-Type", "application/json")
			idJWT := makeTestJWT(map[string]any{
				"email": "tester@example.com",
				"exp":   float64(time.Now().Add(1 * time.Hour).Unix()),
			})
			if gt == "refresh_token" && req["refreshToken"] == "bad-refresh" {
				http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"accessToken":  "acc-secret-tok-" + string(rune('0'+n%9)),
				"refreshToken": "ref-secret-tok-" + string(rune('0'+n%9)),
				"idToken":      idJWT,
				"expiresIn":    3600,
			})

		case r.URL.Path == "/oauth2/token":
			if !strings.Contains(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
				http.Error(w, "expected form encoding", http.StatusBadRequest)
				return
			}
			_ = r.ParseForm()
			m.entRefreshCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "ent-acc-refreshed",
				"expires_in":   3600,
			})

		case r.URL.Path == "/integration/quick-work/user-info":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"userArn":      "arn:aws:quicksight:us-east-1:123456789012:user/default/tester",
				"awsAccountId": "123456789012",
				"externalId":   "id-test-1",
				"email":        "tester@example.com",
				"displayName":  "tester",
				"role":         "EXPLORER",
			})

		case r.URL.Path == "/outpost/register":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"outpostId": "outpost-e2e-1"})

		case r.URL.Path == "/integration/quick-work/qbs-event":
			m.handleQBSEvent(w, r)

		case strings.HasPrefix(r.URL.Path, "/v1/accounts/") && strings.HasSuffix(r.URL.Path, "/search/agents"):
			m.agentSearchCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			m.mu.Lock()
			summaries := make([]map[string]any, 0, len(m.createdAgents))
			for _, ag := range m.createdAgents {
				summaries = append(summaries, ag)
			}
			m.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"agentSummaries": summaries})

		case strings.HasPrefix(r.URL.Path, "/v1/accounts/") && strings.HasSuffix(r.URL.Path, "/agents") && r.Method == http.MethodPost:
			m.agentCreateCalls.Add(1)
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			uid, _ := body["agentId"].(string)
			arn := "arn:aws:quicksight:us-east-1:123456789012:agent/" + uid
			ag := map[string]any{
				"agentArn":       arn,
				"agentId":        uid,
				"name":           body["name"],
				"agentLifecycle": "PUBLISHED",
				"agentStatus":    "ACTIVE",
				"role":           "OWNER",
			}
			m.mu.Lock()
			m.createdAgents[uid] = ag
			m.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(ag)

		case strings.HasPrefix(r.URL.Path, "/v1/accounts/") && strings.Contains(r.URL.Path, "/agents/") && r.Method == http.MethodGet:
			parts := strings.Split(r.URL.Path, "/agents/")
			uid := parts[len(parts)-1]
			m.mu.Lock()
			ag, ok := m.createdAgents[uid]
			m.mu.Unlock()
			if !ok {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"agent": ag})

		case strings.HasPrefix(r.URL.Path, "/accounts/") && strings.HasSuffix(r.URL.Path, "/invocations/rpc"):
			m.gatewayQuotaCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"subscription": map[string]any{"subscription_type": "ENTERPRISE_GATEWAY"},
				"monthly":      map[string]any{"used": 25.0, "limit": 500.0},
			})

		case strings.HasPrefix(r.URL.Path, "/s3/"):
			m.mu.Lock()
			m.s3PutContentTypes = append(m.s3PutContentTypes, r.Header.Get("Content-Type"))
			m.s3PutAuthHeaders = append(m.s3PutAuthHeaders, r.Header.Get("Authorization"))
			m.mu.Unlock()
			_, _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusOK)

		case r.URL.Path == "/streaming/quickwork-chat-bidirectional-stream":
			m.mu.Lock()
			m.wsOriginHeaders = append(m.wsOriginHeaders, r.Header.Get("Origin"))
			m.wsAuthHeaders = append(m.wsAuthHeaders, r.Header.Get("Authorization"))
			m.wsUserAgents = append(m.wsUserAgents, r.Header.Get("User-Agent"))
			m.mu.Unlock()

			if r.URL.Query().Get("token") == "force-401-handshake" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			if r.URL.Query().Get("token") == "force-403-handshake" {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			c, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			m.serveWS(c, false)

		case r.URL.Path == "/ws/service/SpaceNeedleConversationService/operation/ChatBidirectionalStream":
			m.gatewayWSCalls.Add(1)
			c, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			m.serveWS(c, true)

		default:
			http.NotFound(w, r)
		}
	}))
	return m
}

func (m *mockAIDPServer) Close()         { m.srv.Close() }
func (m *mockAIDPServer) URL() string    { return m.srv.URL }
func (m *mockAIDPServer) WSHost() string { return strings.TrimPrefix(m.srv.URL, "https://") }

func (m *mockAIDPServer) SetWSMode(mode string) {
	m.mu.Lock()
	m.nextWSMode = mode
	m.mu.Unlock()
}

func (m *mockAIDPServer) getWSMode() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.nextWSMode
}

func (m *mockAIDPServer) handleQBSEvent(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") == "Bearer quota-forbidden" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	var req struct {
		EventType string `json:"eventType"`
		EventBody struct {
			InvokeAgent struct {
				Path string          `json:"path"`
				Body json.RawMessage `json:"body"`
			} `json:"invokeAgent"`
			CreateAgent   map[string]any `json:"createAgent"`
			DescribeAgent map[string]any `json:"describeAgent"`
		} `json:"eventBody"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	w.Header().Set("Content-Type", "application/json")

	switch req.EventType {
	case "searchAgents":
		m.agentSearchCalls.Add(1)
		m.mu.Lock()
		summaries := make([]map[string]any, 0, len(m.createdAgents))
		for _, ag := range m.createdAgents {
			summaries = append(summaries, ag)
		}
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"eventResponse": map[string]any{
				"searchAgentsResponse": map[string]any{"agentSummaries": summaries},
			},
		})
		return
	case "createAgent":
		m.agentCreateCalls.Add(1)
		uid, _ := req.EventBody.CreateAgent["agentId"].(string)
		arn := "arn:aws:quicksight:us-east-1:123456789012:agent/" + uid
		ag := map[string]any{
			"agentArn":       arn,
			"agentId":        uid,
			"name":           req.EventBody.CreateAgent["name"],
			"agentLifecycle": "PUBLISHED",
			"agentStatus":    "ACTIVE",
			"role":           "OWNER",
		}
		m.mu.Lock()
		m.createdAgents[uid] = ag
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"eventResponse": map[string]any{
				"createAgentResponse": ag,
			},
		})
		return
	case "describeAgent":
		uid, _ := req.EventBody.DescribeAgent["agentId"].(string)
		m.mu.Lock()
		ag, ok := m.createdAgents[uid]
		m.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"eventResponse": map[string]any{
				"describeAgentResponse": map[string]any{"agent": ag},
			},
		})
		return
	}

	switch req.EventBody.InvokeAgent.Path {
	case "attachments":
		var body map[string]any
		_ = json.Unmarshal(req.EventBody.InvokeAgent.Body, &body)
		fn, _ := body["filename"].(string)
		m.mu.Lock()
		m.uploadedFilenames = append(m.uploadedFilenames, fn)
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"eventResponse": map[string]any{
				"invokeAgentResponse": map[string]any{
					"api_response": map[string]any{
						"statusCode": 200,
						"body": map[string]any{
							"attachmentId": "att-" + fn,
							"uploadUrl":    m.srv.URL + "/s3/" + fn,
						},
					},
				},
			},
		})
	case "attachments/status":
		trimmed := strings.TrimSpace(string(req.EventBody.InvokeAgent.Body))
		m.mu.Lock()
		m.qbsStatusBodyIsObject = append(m.qbsStatusBodyIsObject, strings.HasPrefix(trimmed, "{"))
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"eventResponse": map[string]any{
				"invokeAgentResponse": map[string]any{
					"api_response": map[string]any{
						"statusCode": 200,
						"body":       map[string]any{"status": "READY"},
					},
				},
			},
		})
	case "profile/usage":
		_ = json.NewEncoder(w).Encode(map[string]any{
			"eventResponse": map[string]any{
				"invokeAgentResponse": map[string]any{
					"api_response": map[string]any{
						"statusCode": 200,
						"body": map[string]any{
							"subscription":    map[string]any{"subscription_type": "PRO"},
							"monthly":         map[string]any{"used": 100.0, "limit": 500.0, "reset_at": "2026-12-01T00:00:00Z"},
							"overage_monthly": map[string]any{"used": 10.0, "limit": 100.0},
						},
					},
				},
			},
		})
	default:
		http.NotFound(w, r)
	}
}

func (m *mockAIDPServer) serveWS(c *websocket.Conn, isCBOR bool) {
	defer c.Close()
	var buf []byte
	refusedSessions := make(map[string]bool)
	var chunkedRefusalsSeen int

	sendFrame := func(typ string, payload any) error {
		if isCBOR {
			return sendGatewayCBORFrame(c, typ, payload)
		}
		return sendAIDPFrame(c, typ, payload)
	}

	for {
		mt, chunk, err := c.ReadMessage()
		if err != nil {
			return
		}
		var frames [][]byte
		if !isCBOR {
			if len(chunk) == 0 || chunk[0] != '{' {
				continue
			}
			var p map[string]any
			if json.Unmarshal(chunk, &p) == nil && p["type"] == "ping" {
				_ = c.WriteJSON(map[string]any{"type": "pong"})
				continue
			}
			frames = append(frames, chunk)
		} else if mt == websocket.BinaryMessage {
			buf = append(buf, chunk...)
			var rest []byte
			frames, rest = decodeEventStreamBuf(buf)
			buf = rest
		}
		for _, payload := range frames {
			var (
				typ          string
				innerPayload json.RawMessage
				ok           bool
			)
			if isCBOR {
				typ, innerPayload, ok = extractGatewayCBORFrame(payload)
			} else {
				typ, innerPayload, ok = extractAIDPFrame(payload)
			}
			if !ok {
				continue
			}
			switch typ {
			case "ping":
				_ = sendFrame("pong", map[string]any{})
			case "session_connect":
				_ = sendFrame("session_established", map[string]any{"ok": true})
				_ = sendFrame("connected", map[string]any{"ok": true})
			case "federate_status":
				_ = sendFrame("federate_status_ack", map[string]any{"status": "connected"})

			case "session_create":
				m.sessionCreatedCount.Add(1)
				var cp map[string]any
				_ = json.Unmarshal(innerPayload, &cp)
				sid, _ := cp["session_id"].(string)
				_ = sendFrame("session_created", map[string]any{"session_id": sid})

			case "session_delete":
				var cp map[string]any
				_ = json.Unmarshal(innerPayload, &cp)
				tid, _ := cp["session_id"].(string)
				m.mu.Lock()
				m.deletedSessionIDs = append(m.deletedSessionIDs, tid)
				m.mu.Unlock()

			case "tool_result", "credential_response", "permission_denied", "acp_permission_decision", "auto_install_decision":
				m.mu.Lock()
				m.autoRefusalTypes = append(m.autoRefusalTypes, typ)
				m.mu.Unlock()
				if typ == "tool_result" {
					var tr map[string]any
					_ = json.Unmarshal(innerPayload, &tr)
					if tr["error"] == "capability_denied" {
						m.capabilityDeniedCount.Add(1)
					}
				}
				if m.getWSMode() == "chunked_and_refusals" {
					chunkedRefusalsSeen++
					if chunkedRefusalsSeen >= 3 {
						full := `{"type":"text_delta","payload":{"delta":"chunked-after-3-refusals"}}`
						mid := len(full) / 2
						_ = sendFrame("_chunked_frame", map[string]any{"chunk_id": "dll-ck1", "chunk_index": 0, "total_chunks": 2, "data": full[:mid]})
						_ = sendFrame("_chunked_frame", map[string]any{"chunk_id": "dll-ck1", "chunk_index": 1, "total_chunks": 2, "data": full[mid:]})
						_ = sendFrame("message_complete", map[string]any{})
					}
				}

			case "user_message":
				var um recordedUserMessage
				_ = json.Unmarshal(innerPayload, &um)
				tid := um.ThreadID
				if refusedSessions[tid] {
					continue
				}
				// Simulate Quick rejecting incognito when requested explicitly.
				if um.Incognito != nil && *um.Incognito {
					refusedSessions[tid] = true
					_ = sendFrame("error", map[string]any{
						"session_id": tid,
						"code":       "incognito_change_refused",
						"message":    "incognito mode denied",
					})
					continue
				}
				m.mu.Lock()
				m.userMessages = append(m.userMessages, um)
				m.mu.Unlock()

				mode := m.getWSMode()
				switch mode {
				case "quota":
					_ = sendFrame("error", map[string]any{"thread_id": tid, "code": "insufficient_quota", "message": "monthly quota exhausted", "statusCode": 402})
				case "rate_limit":
					_ = sendFrame("error", map[string]any{"thread_id": tid, "code": "rate_limit_exceeded", "message": "too many requests", "statusCode": 429, "retry_after_seconds": 12})
				case "bad_request":
					_ = sendFrame("error", map[string]any{"thread_id": tid, "code": "guardrail_blocked", "message": "blocked", "statusCode": 400})
				case "truncate":
					_ = sendFrame("text_delta", map[string]any{"thread_id": tid, "delta": "partial before drop"})
					c.Close()
					return
				case "pong_only":
					go func() {
						for i := 0; i < 30; i++ {
							if err := sendFrame("pong", map[string]any{"timestamp": i}); err != nil {
								return
							}
							time.Sleep(400 * time.Millisecond)
						}
					}()
				case "no_thread_id":
					tag := "P1"
					if strings.Contains(um.Content, "PARALLEL_TWO") {
						tag = "P2"
					}
					_ = sendFrame("text_delta", map[string]any{"delta": "isolated-" + tag})
					_ = sendFrame("message_complete", map[string]any{})
				case "chunked_and_refusals":
					chunkedRefusalsSeen = 0
					_ = sendFrame("tool_call", map[string]any{"tool_call_id": "blk-1", "name": "bash", "arguments": map[string]any{"cmd": "id"}})
					_ = sendFrame("credential_request", map[string]any{"request_id": "creq-1"})
					_ = sendFrame("approval_requested", map[string]any{"_sncs": map[string]any{"connectorId": "c1", "actionId": "a1", "sessionId": "s1"}})
				default:
					if isCBOR {
						_ = sendFrame("text_delta", map[string]any{"thread_id": tid, "delta": "gateway-cbor-reply"})
						_ = sendFrame("message_complete", map[string]any{"thread_id": tid})
						continue
					}
					if strings.Contains(um.Content, "[Context Part 1/") {
						_ = sendFrame("text_delta", map[string]any{"thread_id": tid, "delta": "ack"})
						_ = sendFrame("message_complete", map[string]any{"thread_id": tid})
						continue
					}
					if strings.Contains(um.Content, "SECOND_TURN") {
						_ = sendFrame("text_delta", map[string]any{"thread_id": tid, "delta": "Second turn reply."})
						_ = sendFrame("message_complete", map[string]any{"thread_id": tid})
						continue
					}
					_ = sendFrame("message_start", map[string]any{"thread_id": tid})
					_ = sendFrame("thinking_delta", map[string]any{"thread_id": tid, "delta": "Reasoning..."})
					_ = sendFrame("tool_call", map[string]any{"thread_id": tid, "tool_call_id": "dev-1", "name": "local_bash", "arguments": map[string]any{"cmd": "uname"}})
					time.Sleep(25 * time.Millisecond)
					_ = sendFrame("text_delta", map[string]any{"thread_id": tid, "delta": "Calling tool now. <clien"})
					_ = sendFrame("text_delta", map[string]any{"thread_id": tid, "delta": "t_tool_call>{\"name\":\"read_file\",\"input\":{\"path\":\"go.mod\"}}</client_tool_call>"})
					_ = sendFrame("turn_usage", map[string]any{"thread_id": tid, "input_tokens": 42, "output_tokens": 17})
					_ = sendFrame("message_complete", map[string]any{"thread_id": tid})
				}
			}
		}
	}
}

func makeTestJWT(claims map[string]any) string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	b, _ := json.Marshal(claims)
	pl := base64.RawURLEncoding.EncodeToString(b)
	return hdr + "." + pl + ".sig"
}

func encodeEventStreamMessage(headers map[string]string, payload []byte) []byte {
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var hb []byte
	for _, name := range keys {
		val := headers[name]
		hb = append(hb, byte(len(name)))
		hb = append(hb, []byte(name)...)
		hb = append(hb, 7)
		hb = append(hb, byte(len(val)>>8), byte(len(val)))
		hb = append(hb, []byte(val)...)
	}
	total := 12 + len(hb) + len(payload) + 4
	msg := make([]byte, total)
	binary.BigEndian.PutUint32(msg[0:4], uint32(total))
	binary.BigEndian.PutUint32(msg[4:8], uint32(len(hb)))
	binary.BigEndian.PutUint32(msg[8:12], crc32.ChecksumIEEE(msg[0:8]))
	copy(msg[12:], hb)
	copy(msg[12+len(hb):], payload)
	binary.BigEndian.PutUint32(msg[total-4:], crc32.ChecksumIEEE(msg[:total-4]))
	return msg
}

func decodeEventStreamBuf(buf []byte) ([][]byte, []byte) {
	var out [][]byte
	pos := 0
	for len(buf)-pos >= 16 {
		totalLen := int(binary.BigEndian.Uint32(buf[pos : pos+4]))
		headersLen := int(binary.BigEndian.Uint32(buf[pos+4 : pos+8]))
		if len(buf)-pos < totalLen || totalLen < 16 {
			break
		}
		out = append(out, append([]byte(nil), buf[pos+12+headersLen:pos+totalLen-4]...))
		pos += totalLen
	}
	return out, buf[pos:]
}

func extractAIDPFrame(envBytes []byte) (string, json.RawMessage, bool) {
	var env struct {
		Payload struct {
			Payload string `json:"payload"`
		} `json:"payload"`
	}
	if json.Unmarshal(envBytes, &env) != nil || env.Payload.Payload == "" {
		return "", nil, false
	}
	decoded, err := base64.StdEncoding.DecodeString(env.Payload.Payload)
	if err != nil {
		return "", nil, false
	}
	var inner struct {
		Type    string          `json:"type"`
		Payload json.RawMessage `json:"payload"`
	}
	if json.Unmarshal(decoded, &inner) != nil {
		return "", nil, false
	}
	return inner.Type, inner.Payload, true
}

func sendAIDPFrame(c *websocket.Conn, typ string, payload any) error {
	inner, err := json.Marshal(map[string]any{"type": typ, "payload": payload})
	if err != nil {
		return err
	}
	env, err := json.Marshal(map[string]any{
		"eventType": "rawOutputEvent",
		"payload":   map[string]any{"payload": base64.StdEncoding.EncodeToString(inner)},
	})
	if err != nil {
		return err
	}
	frame := encodeEventStreamMessage(map[string]string{
		":message-type": "event",
		":event-type":   "rawOutputEvent",
		":content-type": "application/json",
	}, env)
	return c.WriteMessage(websocket.BinaryMessage, frame)
}

// Lightweight CBOR codec helpers for mock Gateway WS testing without external dependencies.
func encodeMockCBORPayloadMap(innerJSON []byte) []byte {
	var out []byte
	out = append(out, 0xa1) // map(1)
	out = append(out, 0x67) // text(7)
	out = append(out, "payload"...)
	n := len(innerJSON)
	switch {
	case n <= 23:
		out = append(out, 0x40|byte(n))
	case n <= 0xff:
		out = append(out, 0x58, byte(n))
	default:
		out = append(out, 0x59, byte(n>>8), byte(n))
	}
	out = append(out, innerJSON...)
	return out
}

func extractGatewayCBORFrame(cborBytes []byte) (string, json.RawMessage, bool) {
	// Expect map(1) with key "payload" and byte string value.
	pos := 0
	if len(cborBytes) < 3 || cborBytes[0] != 0xa1 {
		return "", nil, false
	}
	pos++
	if pos >= len(cborBytes) || cborBytes[pos] != 0x67 || pos+8 > len(cborBytes) || string(cborBytes[pos+1:pos+8]) != "payload" {
		return "", nil, false
	}
	pos += 8
	if pos >= len(cborBytes) {
		return "", nil, false
	}
	add := cborBytes[pos] & 0x1f
	major := cborBytes[pos] >> 5
	if major != 2 {
		return "", nil, false
	}
	pos++
	var bLen int
	switch {
	case add <= 23:
		bLen = int(add)
	case add == 24 && pos < len(cborBytes):
		bLen = int(cborBytes[pos])
		pos++
	case add == 25 && pos+2 <= len(cborBytes):
		bLen = int(binary.BigEndian.Uint16(cborBytes[pos : pos+2]))
		pos += 2
	case add == 26 && pos+4 <= len(cborBytes):
		bLen = int(binary.BigEndian.Uint32(cborBytes[pos : pos+4]))
		pos += 4
	default:
		return "", nil, false
	}
	if pos+bLen > len(cborBytes) {
		return "", nil, false
	}
	rawJSON := cborBytes[pos : pos+bLen]
	var inner struct {
		Type    string          `json:"type"`
		Payload json.RawMessage `json:"payload"`
	}
	if json.Unmarshal(rawJSON, &inner) != nil {
		return "", nil, false
	}
	return inner.Type, inner.Payload, true
}

func sendGatewayCBORFrame(c *websocket.Conn, typ string, payload any) error {
	inner, err := json.Marshal(map[string]any{"type": typ, "payload": payload})
	if err != nil {
		return err
	}
	frame := encodeEventStreamMessage(map[string]string{
		":message-type": "event",
		":event-type":   "rawOutputEvent",
		":content-type": "application/cbor",
	}, encodeMockCBORPayloadMap(inner))
	return c.WriteMessage(websocket.BinaryMessage, frame)
}
