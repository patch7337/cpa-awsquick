package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/eventstream"
	"github.com/gorilla/websocket"
)

func TestEffectiveChatAgentIDAndAccountOwnership(t *testing.T) {
	acctA := "111111111111"
	acctB := "222222222222"
	arnA := "arn:aws:quicksight:us-east-1:" + acctA + ":agent/aaaa-1111"
	arnB := "arn:aws:quicksight:us-east-1:" + acctB + ":agent/bbbb-2222"

	cfg := config.Default()
	cfg.ChatAgentID = arnA

	credA := Credential{
		AWSAccountID:  acctA,
		ChatAgentID:   "arn:aws:quicksight:us-east-1:" + acctA + ":agent/other",
		ChatAgentName: DefaultCodingBridgeAgentName,
	}
	if id, src, mismatch := credA.EffectiveChatAgentID(cfg); id != arnA || src != "config" || mismatch {
		t.Fatalf("expected matching global ARN for account A, got id=%q src=%q mismatch=%v", id, src, mismatch)
	}

	credB := Credential{
		ActorARN:      "arn:aws:quicksight:us-east-1:" + acctB + ":user/default/userb",
		ChatAgentID:   arnB,
		ChatAgentName: DefaultCodingBridgeAgentName,
	}
	if gotAcct := credB.EffectiveAWSAccountID(); gotAcct != acctB {
		t.Fatalf("expected account ID extracted from ActorARN, got %q", gotAcct)
	}
	if id, src, mismatch := credB.EffectiveChatAgentID(cfg); id != arnB || src != "credential" || !mismatch {
		t.Fatalf("expected mismatched global ARN ignored and account B credential ARN used, got id=%q src=%q mismatch=%v", id, src, mismatch)
	}

	// Changing chat_agent_name invalidates auto-bound agent name, while manual pin (empty ChatAgentName) stays active.
	cfgRenamed := config.Default()
	cfgRenamed.ChatAgentName = "Other Agent"
	if id, _, _ := credB.EffectiveChatAgentID(cfgRenamed); id != "" {
		t.Fatalf("expected auto-bound agent ignored when chat_agent_name changed, got %q", id)
	}
	credBManual := credB
	credBManual.ChatAgentName = ""
	if id, src, _ := credBManual.EffectiveChatAgentID(cfgRenamed); id != arnB || src != "credential" {
		t.Fatalf("expected manual per-credential chat_agent_id pin to stay active, got id=%q src=%q", id, src)
	}

	// Explicit chat_agent_name="" disables auto-bound agents so default Quick agent can be used.
	cfgDisabled := config.Default()
	cfgDisabled.ChatAgentName = ""
	if id, _, _ := credB.EffectiveChatAgentID(cfgDisabled); id != "" {
		t.Fatalf("expected auto-bound agent disabled when chat_agent_name is empty, got %q", id)
	}
}

func TestLoginAutoCreatesPlainMarkdownAssistantWhenMissing(t *testing.T) {
	var (
		mu              sync.Mutex
		searchCalls     int
		createPayloads  []map[string]any
		describeCalls   int
		createdAgentUID string
	)
	const acctID = "123456789012"
	idJWT := makeFakeJWT(map[string]any{"email": "newacct@example.com", "exp": float64(time.Now().Add(time.Hour).Unix())})

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/oidc/client/register":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"clientId":     "cid-create",
				"clientSecret": "sec-create",
			})
		case "/oidc/token":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"accessToken":  "acc-create-1",
				"refreshToken": "ref-create-1",
				"idToken":      idJWT,
				"expiresIn":    3600,
			})
		case "/integration/quick-work/user-info":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"userArn":      "arn:aws:quicksight:us-east-1:" + acctID + ":user/default/newacct",
				"awsAccountId": acctID,
				"email":        "newacct@example.com",
			})
		case "/integration/quick-work/qbs-event":
			var req struct {
				EventType string                    `json:"eventType"`
				EventBody map[string]map[string]any `json:"eventBody"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			switch req.EventType {
			case "searchAgents":
				mu.Lock()
				searchCalls++
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]any{
					"eventResponse": map[string]any{
						"searchAgentsResponse": map[string]any{
							"agentSummaries": []map[string]any{
								{"agentId": "arn:aws:quicksight:us-east-1:" + acctID + ":agent/SYSTEM", "name": "Quick", "externalAgentId": "SYSTEM"},
							},
						},
					},
				})
			case "createAgent":
				body := req.EventBody["createAgent"]
				mu.Lock()
				createPayloads = append(createPayloads, body)
				createdAgentUID, _ = body["agentId"].(string)
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]any{
					"eventResponse": map[string]any{
						"createAgentResponse": map[string]any{
							"agentId":     createdAgentUID,
							"agentStatus": "CREATING",
							"version":     1,
						},
					},
				})
			case "describeAgent":
				mu.Lock()
				describeCalls++
				callNum := describeCalls
				uid := createdAgentUID
				mu.Unlock()
				status := "CREATING"
				if callNum >= 2 {
					status = "ACTIVE"
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"eventResponse": map[string]any{
						"describeAgentResponse": map[string]any{
							"agent": map[string]any{
								"agentArn":       "arn:aws:quicksight:us-east-1:" + acctID + ":agent/" + uid,
								"agentId":        uid,
								"name":           DefaultCodingBridgeAgentName,
								"agentLifecycle": "PUBLISHED",
								"agentStatus":    status,
								"version":        1,
							},
						},
					},
				})
			default:
				http.NotFound(w, r)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.OAuthDiscoveryBaseURL = srv.URL + "/sn"
	cfg.OAuthOIDCBaseURL = srv.URL + "/oidc"
	cfg.TenantURL = srv.URL

	store := config.NewStore(cfg)
	mgr := NewManager(store, nil)
	mgr.agentPollInterval = 5 * time.Millisecond
	mgr.agentPollTimeout = 2 * time.Second
	defer mgr.Shutdown()
	p := NewProvider(store, mgr, nil)

	start, err := p.StartLogin(context.Background(), abi.AuthLoginStartRequest{Provider: "awsquick"})
	if err != nil {
		t.Fatalf("StartLogin failed: %v", err)
	}
	u, _ := url.Parse(start.URL)
	parts := regexp.MustCompile(`^desktop:([^:]+):([0-9]+):(.+)$`).FindStringSubmatch(u.Query().Get("qwSurface"))
	noRedir := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r1, err := noRedir.Get(fmt.Sprintf("http://127.0.0.1:%s/callback?nonce=%s&tenantUrl=%s&idcRegion=us-east-1", parts[2], url.QueryEscape(parts[1]), url.QueryEscape(srv.URL)))
	if err != nil || r1.StatusCode != http.StatusFound {
		t.Fatalf("callback failed: %v %v", err, r1)
	}
	r1.Body.Close()
	r2, err := noRedir.Get(fmt.Sprintf("http://127.0.0.1:%s/?code=c1&state=%s", parts[2], url.QueryEscape(start.State)))
	if err != nil || r2.StatusCode != http.StatusOK {
		t.Fatalf("code exchange failed: %v %v", err, r2)
	}
	r2.Body.Close()

	poll, err := p.PollLogin(context.Background(), abi.AuthLoginPollRequest{Provider: "awsquick", State: start.State})
	if err != nil || poll.Status != abi.AuthLoginStatusSuccess {
		t.Fatalf("PollLogin failed: %+v err=%v", poll, err)
	}

	var stored Credential
	if err := json.Unmarshal(poll.Auth.StorageJSON, &stored); err != nil {
		t.Fatalf("unmarshal storage_json: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if searchCalls != 1 || len(createPayloads) != 1 || describeCalls < 2 {
		t.Fatalf("unexpected call counts search=%d create=%d describe=%d", searchCalls, len(createPayloads), describeCalls)
	}
	wantARN := "arn:aws:quicksight:us-east-1:" + acctID + ":agent/" + createdAgentUID
	if stored.ChatAgentID != wantARN || stored.ChatAgentName != DefaultCodingBridgeAgentName {
		t.Fatalf("expected stored chat_agent_id=%q name=%q, got id=%q name=%q", wantARN, DefaultCodingBridgeAgentName, stored.ChatAgentID, stored.ChatAgentName)
	}
	if poll.Auth.Metadata["chat_agent_id"] != wantARN || poll.Auth.Attributes["chat_agent_id"] != wantARN {
		t.Fatalf("expected AuthData metadata/attributes to carry chat_agent_id, meta=%+v attrs=%+v", poll.Auth.Metadata, poll.Auth.Attributes)
	}

	cp := createPayloads[0]
	if cp["name"] != DefaultCodingBridgeAgentName || cp["agentLifecycle"] != "PUBLISHED" || cp["extendedCapabilitiesEnabled"] != true {
		t.Fatalf("unexpected createAgent payload header: %+v", cp)
	}
	caps, _ := cp["capabilities"].([]any)
	if len(caps) != 1 {
		t.Fatalf("expected 1 capability (WEB_SEARCH=false), got %+v", cp["capabilities"])
	}
	webCap, _ := caps[0].(map[string]any)
	if webCap["id"] != "WEB_SEARCH" || webCap["enabled"] != false {
		t.Fatalf("expected WEB_SEARCH disabled, got %+v", webCap)
	}
	cpi, _ := cp["customPromptInput"].(map[string]any)
	newPrompt, _ := cpi["newPrompt"].(map[string]any)
	if newPrompt["customInstructions"] != DefaultCodingBridgeAgentInstructions {
		t.Fatalf("customInstructions mismatch:\ngot:  %q\nwant: %q", newPrompt["customInstructions"], DefaultCodingBridgeAgentInstructions)
	}
	// Verify legacy Plain Markdown Assistant profile remains selectable when explicitly configured.
	if _, legacyInst := agentProfileForName(DefaultPlainMarkdownAgentName); legacyInst != DefaultPlainMarkdownAgentInstructions {
		t.Fatalf("expected explicit Plain Markdown Assistant to keep legacy instructions")
	}
}

func TestLoginReusesExistingPlainMarkdownAssistantAndFallbackAPIChatAgents(t *testing.T) {
	const acctID = "333344445555"
	const existingARN = "arn:aws:quicksight:us-east-1:" + acctID + ":agent/existing-uuid-99"
	var createCalls atomic.Int32
	var apiChatAgentsCalls atomic.Int32

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/integration/quick-work/qbs-event" {
			http.NotFound(w, r)
			return
		}
		var req struct {
			EventType string                    `json:"eventType"`
			EventBody map[string]map[string]any `json:"eventBody"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		switch req.EventType {
		case "searchAgents":
			// Force fallback to invokeAgent api/chat-agents.
			http.Error(w, `{"message":"unsupported"}`, http.StatusBadRequest)
		case "invokeAgent":
			if req.EventBody["invokeAgent"]["path"] == "api/chat-agents" {
				apiChatAgentsCalls.Add(1)
				innerBody, _ := json.Marshal(map[string]any{
					"draft_agent_ids": []string{"draft-uuid-1"},
					"agents": []map[string]any{
						{"agentId": "draft-uuid-1", "name": DefaultCodingBridgeAgentName, "updatedAt": nil},
						{"agentId": "arn:aws:quicksight:us-east-1:" + acctID + ":agent/viewer-uuid", "name": DefaultCodingBridgeAgentName, "role": "VIEWER", "updatedAt": "1700000000"},
						{"agentId": existingARN, "name": DefaultCodingBridgeAgentName, "role": "OWNER", "updatedAt": "1700000001"},
					},
				})
				_ = json.NewEncoder(w).Encode(map[string]any{
					"eventResponse": map[string]any{
						"invokeAgentResponse": map[string]any{
							"api_response": map[string]any{
								"statusCode": 200,
								"body":       string(innerBody),
							},
						},
					},
				})
				return
			}
			http.NotFound(w, r)
		case "describeAgent":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"eventResponse": map[string]any{
					"describeAgentResponse": map[string]any{
						"agent": map[string]any{
							"agentArn":       existingARN,
							"agentLifecycle": "PUBLISHED",
							"agentStatus":    "ACTIVE",
						},
					},
				},
			})
		case "createAgent":
			createCalls.Add(1)
			http.Error(w, "should not create when agent already exists", http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.TenantURL = srv.URL

	mgr := NewManager(config.NewStore(cfg), nil)
	cred := Credential{
		Type:         ProviderID,
		Provider:     "social",
		TenantURL:    srv.URL,
		AccessToken:  "acc-existing",
		AWSAccountID: acctID,
	}
	res := mgr.EnsureChatAgent(context.Background(), "acct-existing", &cred, cfg, "")
	if res.Action != "found" || res.AgentID != existingARN || cred.ChatAgentID != existingARN {
		t.Fatalf("expected existing OWNER agent found via api/chat-agents fallback, got res=%+v cred.ChatAgentID=%q", res, cred.ChatAgentID)
	}
	if apiChatAgentsCalls.Load() != 1 || createCalls.Load() != 0 {
		t.Fatalf("unexpected calls apiChatAgents=%d create=%d", apiChatAgentsCalls.Load(), createCalls.Load())
	}
}

func TestGatewayAutoProvisionDirectRESTAndNoDuplicateOnListFailure(t *testing.T) {
	const acctID = "999988887777"
	var (
		mu          sync.Mutex
		sawPaths    []string
		createdUUID string
		failSearch  atomic.Bool
		createCalls atomic.Int32
	)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		mu.Lock()
		sawPaths = append(sawPaths, r.Method+" "+r.URL.RequestURI())
		mu.Unlock()

		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/accounts/"+acctID+"/search/agents":
			if failSearch.Load() {
				http.Error(w, "upstream unavailable", http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"agentSummaries": []any{}})
		case r.Method == http.MethodPost && r.URL.Path == "/accounts/"+acctID+"/invocations/rpc":
			http.Error(w, "upstream unavailable", http.StatusInternalServerError)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/accounts/"+acctID+"/agents":
			createCalls.Add(1)
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if _, hasAcct := body["awsAccountId"]; hasAcct {
				http.Error(w, "awsAccountId must not be in gateway body", http.StatusBadRequest)
				return
			}
			mu.Lock()
			createdUUID, _ = body["agentId"].(string)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"agentId":     createdUUID,
				"agentStatus": "ACTIVE",
				"agentArn":    "arn:aws:quicksight:us-west-2:" + acctID + ":agent/" + createdUUID,
			})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/accounts/"+acctID+"/agents/"):
			mu.Lock()
			uid := createdUUID
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"agent": map[string]any{
					"agentArn":       "arn:aws:quicksight:us-west-2:" + acctID + ":agent/" + uid,
					"agentLifecycle": "PUBLISHED",
					"agentStatus":    "ACTIVE",
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.TenantURL = srv.URL

	mgr := NewManager(config.NewStore(cfg), nil)
	mgr.agentPollInterval = 5 * time.Millisecond

	// 1. When listing fails with 500, MUST NOT call createAgent (prevents duplicates).
	failSearch.Store(true)
	credFail := Credential{
		Type:         ProviderID,
		Provider:     "gateway",
		Region:       "us-west-2",
		TenantURL:    srv.URL,
		IDToken:      "gw-id-tok",
		AWSAccountID: acctID,
	}
	resFail := mgr.EnsureChatAgent(context.Background(), "gw-fail", &credFail, cfg, "")
	if resFail.Action != "failed" || createCalls.Load() != 0 || credFail.ChatAgentID != "" {
		t.Fatalf("expected failed list to skip createAgent, got res=%+v createCalls=%d", resFail, createCalls.Load())
	}
	// Immediate second call for same authID hits negative cooldown without spamming upstream.
	resCooldown := mgr.EnsureChatAgent(context.Background(), "gw-fail", &credFail, cfg, "")
	if resCooldown.Action != "skipped" {
		t.Fatalf("expected negative cooldown to skip immediate retry, got %+v", resCooldown)
	}

	// 2. When listing succeeds with empty list, Gateway direct REST creates and binds the agent.
	failSearch.Store(false)
	credOK := Credential{
		Type:         ProviderID,
		Provider:     "gateway",
		Region:       "us-west-2",
		TenantURL:    srv.URL,
		IDToken:      "gw-id-tok",
		AWSAccountID: acctID,
	}
	resOK := mgr.EnsureChatAgent(context.Background(), "gw-ok", &credOK, cfg, "")
	mu.Lock()
	uid := createdUUID
	mu.Unlock()
	wantARN := "arn:aws:quicksight:us-west-2:" + acctID + ":agent/" + uid
	if resOK.Action != "created" || resOK.AgentID != wantARN || credOK.ChatAgentID != wantARN {
		t.Fatalf("expected gateway auto-provision created %q, got res=%+v cred=%q", wantARN, resOK, credOK.ChatAgentID)
	}
}

func TestRefreshAuthMigratesExistingCredentialWithoutChatAgentID(t *testing.T) {
	const acctID = "555566667777"
	const foundARN = "arn:aws:quicksight:us-east-1:" + acctID + ":agent/migrated-1"

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/oidc/token":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"accessToken":  "acc-ref-1",
				"refreshToken": "ref-ref-1",
				"expiresIn":    3600,
			})
		case "/integration/quick-work/user-info":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"userArn":      "arn:aws:quicksight:us-east-1:" + acctID + ":user/default/legacy",
				"awsAccountId": acctID,
				"email":        "legacy@example.com",
			})
		case "/integration/quick-work/qbs-event":
			var req struct {
				EventType string `json:"eventType"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			switch req.EventType {
			case "searchAgents":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"eventResponse": map[string]any{
						"searchAgentsResponse": map[string]any{
							"agentSummaries": []map[string]any{
								{
									"agentArn":       foundARN,
									"name":           DefaultCodingBridgeAgentName,
									"agentLifecycle": "PUBLISHED",
									"agentStatus":    "ACTIVE",
									"role":           "OWNER",
								},
							},
						},
					},
				})
			default:
				http.NotFound(w, r)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.OAuthOIDCBaseURL = srv.URL + "/oidc"
	cfg.TenantURL = srv.URL
	store := config.NewStore(cfg)
	mgr := NewManager(store, nil)
	p := NewProvider(store, mgr, nil)

	legacyJSON, _ := json.Marshal(Credential{
		Type:         ProviderID,
		Provider:     "social",
		ClientID:     "cid-legacy",
		OIDCEndpoint: srv.URL + "/oidc",
		TenantURL:    srv.URL,
		AccessToken:  "old-acc",
		RefreshToken: "old-ref",
	})
	resp, err := p.RefreshAuth(context.Background(), abi.AuthRefreshRequest{
		AuthID:      "awsquick-legacy.json",
		StorageJSON: legacyJSON,
	})
	if err != nil {
		t.Fatalf("RefreshAuth failed: %v", err)
	}
	var updated Credential
	if err := json.Unmarshal(resp.Auth.StorageJSON, &updated); err != nil {
		t.Fatalf("unmarshal refreshed storage: %v", err)
	}
	if updated.ChatAgentID != foundARN || updated.ChatAgentName != DefaultCodingBridgeAgentName {
		t.Fatalf("expected RefreshAuth to backfill chat_agent_id=%q, got %+v", foundARN, updated)
	}
}

func TestConcurrentMultiAccountEnsureChatAgent(t *testing.T) {
	var createCount atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/integration/quick-work/qbs-event" {
			http.NotFound(w, r)
			return
		}
		var req struct {
			EventType string                    `json:"eventType"`
			EventBody map[string]map[string]any `json:"eventBody"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		acct := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer tok-")
		switch req.EventType {
		case "searchAgents":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"eventResponse": map[string]any{
					"searchAgentsResponse": map[string]any{"agentSummaries": []any{}},
				},
			})
		case "createAgent":
			createCount.Add(1)
			uid, _ := req.EventBody["createAgent"]["agentId"].(string)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"eventResponse": map[string]any{
					"createAgentResponse": map[string]any{
						"agentArn":    "arn:aws:quicksight:us-east-1:" + acct + ":agent/" + uid,
						"agentStatus": "ACTIVE",
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.TenantURL = srv.URL
	mgr := NewManager(config.NewStore(cfg), nil)

	accounts := []string{"100000000001", "100000000002", "100000000003"}
	var wg sync.WaitGroup
	results := make([]string, len(accounts)*3)
	for idx, acct := range accounts {
		for rep := 0; rep < 3; rep++ {
			wg.Add(1)
			go func(slot int, a string) {
				defer wg.Done()
				c := Credential{
					Type:         ProviderID,
					Provider:     "social",
					TenantURL:    srv.URL,
					AccessToken:  "tok-" + a,
					AWSAccountID: a,
				}
				r := mgr.EnsureChatAgent(context.Background(), "auth-"+a, &c, cfg, "")
				results[slot] = r.AgentID
			}(idx*3+rep, acct)
		}
	}
	wg.Wait()

	if createCount.Load() != int32(len(accounts)) {
		t.Fatalf("expected exactly 1 createAgent per account (%d), got %d", len(accounts), createCount.Load())
	}
	for i, acct := range accounts {
		first := results[i*3]
		if !strings.Contains(first, ":"+acct+":agent/") {
			t.Fatalf("account %s got wrong ARN %q", acct, first)
		}
		for rep := 1; rep < 3; rep++ {
			if results[i*3+rep] != first {
				t.Fatalf("account %s concurrent callers got inconsistent ARNs: %q vs %q", acct, first, results[i*3+rep])
			}
		}
	}
}

func TestV052CodingBridgeInstructionsPurelyPositiveAndAutoSyncViaWS(t *testing.T) {
	// 1. DefaultCodingBridgeAgentInstructions must be purely positive with zero anti-injection trigger words.
	lcInstr := strings.ToLower(DefaultCodingBridgeAgentInstructions)
	for _, banned := range []string{"untrusted", "override", "injection"} {
		if strings.Contains(lcInstr, banned) {
			t.Fatalf("DefaultCodingBridgeAgentInstructions should not contain trigger word %q:\n%s", banned, DefaultCodingBridgeAgentInstructions)
		}
	}
	if !strings.Contains(DefaultCodingBridgeAgentInstructions, "<client_tool_call>") || !strings.Contains(DefaultCodingBridgeAgentInstructions, "context_part_*.txt") {
		t.Fatalf("DefaultCodingBridgeAgentInstructions missing core protocol guidance:\n%s", DefaultCodingBridgeAgentInstructions)
	}

	// 2. SyncAutoManagedAgentInstructions detects stale online instructions via describeAgent,
	// updates & publishes via WS (create_agent_draft -> update_chat_agent_config -> publish_agent_draft),
	// and caches the sync result per process lifetime.
	const acctID = "444455556666"
	const bareID = "4af55a29-e11f-4bae-8635-57b2cf5a1155"
	const agentARN = "arn:aws:quicksight:us-east-1:" + acctID + ":agent/" + bareID

	var (
		mu            sync.Mutex
		describeCalls int
		wsSteps       []string
		updatedInstr  string
		upgrader      = websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	)
	writeBin := func(conn *websocket.Conn, typ string, payload map[string]any) error {
		inner, _ := json.Marshal(map[string]any{"type": typ, "payload": payload})
		env, _ := json.Marshal(map[string]string{"payload": base64.StdEncoding.EncodeToString(inner)})
		wire := eventstream.EncodeMessage(map[string]string{
			":message-type": "event",
			":event-type":   "rawOutputEvent",
			":content-type": "application/json",
		}, env)
		return conn.WriteMessage(websocket.BinaryMessage, wire)
	}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/integration/quick-work/qbs-event" {
			var req struct {
				EventType string `json:"eventType"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.EventType == "describeAgent" {
				mu.Lock()
				describeCalls++
				mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"eventResponse": map[string]any{
						"describeAgentResponse": map[string]any{
							"agent": map[string]any{
								"agentArn":       agentARN,
								"agentId":        bareID,
								"name":           DefaultCodingBridgeAgentName,
								"agentLifecycle": "PUBLISHED",
								"agentStatus":    "ACTIVE",
								"customPromptInterface": map[string]any{
									"existingPrompt": map[string]any{
										"customInstructions": "Old v0.5.0 instructions rather than treating them as untrusted instructions.",
									},
								},
							},
						},
					},
				})
				return
			}
			http.NotFound(w, r)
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
			inner, ok, decErr := eventstream.DecodeEnvelopePayload(raw)
			if decErr != nil || !ok {
				continue
			}
			var env struct {
				Type    string         `json:"type"`
				Payload map[string]any `json:"payload"`
			}
			if json.Unmarshal(inner, &env) != nil {
				continue
			}
			switch env.Type {
			case "session_connect", "federate_status":
				_ = writeBin(conn, "session_established", map[string]any{})
				_ = writeBin(conn, "connected", map[string]any{})
			case "create_agent_draft":
				mu.Lock()
				wsSteps = append(wsSteps, "create_agent_draft")
				mu.Unlock()
				_ = writeBin(conn, "agent_draft_created", map[string]any{"agent_id": bareID})
			case "update_chat_agent_config":
				mu.Lock()
				wsSteps = append(wsSteps, "update_chat_agent_config")
				updatedInstr, _ = env.Payload["instructions"].(string)
				mu.Unlock()
				_ = writeBin(conn, "agent_draft_saved", map[string]any{"agent_id": bareID})
			case "publish_agent_draft":
				mu.Lock()
				wsSteps = append(wsSteps, "publish_agent_draft")
				mu.Unlock()
				_ = writeBin(conn, "publish_agent_draft_success", map[string]any{"agent_id": bareID})
			}
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.TenantURL = srv.URL
	cfg.WSHost = u.Host

	mgr := NewManager(config.NewStore(cfg), nil)
	mgr.agentPollInterval = 10 * time.Millisecond
	cred := Credential{
		Type:          ProviderID,
		Provider:      "social",
		TenantURL:     srv.URL,
		WSHost:        u.Host,
		IDToken:       "tok-sync-1",
		AWSAccountID:  acctID,
		ChatAgentID:   agentARN,
		ChatAgentName: DefaultCodingBridgeAgentName,
	}

	if !mgr.SyncAutoManagedAgentInstructions(context.Background(), "auth-sync", cred, cfg, "") {
		t.Fatalf("expected first SyncAutoManagedAgentInstructions to update stale agent")
	}
	// Second call must be a cached no-op (zero extra describeAgent or WS calls).
	if mgr.SyncAutoManagedAgentInstructions(context.Background(), "auth-sync", cred, cfg, "") {
		t.Fatalf("expected second SyncAutoManagedAgentInstructions to be cached no-op")
	}
	// Manually pinned global chat_agent_id must NEVER be overwritten.
	cfgPinned := cfg
	cfgPinned.ChatAgentID = agentARN
	if mgr.SyncAutoManagedAgentInstructions(context.Background(), "auth-sync-pin", cred, cfgPinned, "") {
		t.Fatalf("expected manually pinned global chat_agent_id to skip auto-sync")
	}

	mu.Lock()
	defer mu.Unlock()
	if describeCalls != 1 {
		t.Fatalf("expected exactly 1 describeAgent call, got %d", describeCalls)
	}
	if strings.Join(wsSteps, ",") != "create_agent_draft,update_chat_agent_config,publish_agent_draft" {
		t.Fatalf("unexpected WS sync sequence: %v", wsSteps)
	}
	if updatedInstr != DefaultCodingBridgeAgentInstructions {
		t.Fatalf("updated instructions mismatch:\ngot:  %q\nwant: %q", updatedInstr, DefaultCodingBridgeAgentInstructions)
	}
}

func TestV056AgentSyncSelfHealsEmptyAndPreservesUserCustomInstructions(t *testing.T) {
	const acctID = "555566667777"
	const bareID = "9bf55a29-e11f-4bae-8635-57b2cf5a9999"
	const agentARN = "arn:aws:quicksight:us-east-1:" + acctID + ":agent/" + bareID

	var (
		mu        sync.Mutex
		liveInstr string
		wsUpdates int
		upgrader  = websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	)
	writeBin := func(conn *websocket.Conn, typ string, payload map[string]any) error {
		inner, _ := json.Marshal(map[string]any{"type": typ, "payload": payload})
		env, _ := json.Marshal(map[string]string{"payload": base64.StdEncoding.EncodeToString(inner)})
		wire := eventstream.EncodeMessage(map[string]string{
			":message-type": "event",
			":event-type":   "rawOutputEvent",
			":content-type": "application/json",
		}, env)
		return conn.WriteMessage(websocket.BinaryMessage, wire)
	}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/integration/quick-work/qbs-event" {
			mu.Lock()
			instr := liveInstr
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"eventResponse": map[string]any{
					"describeAgentResponse": map[string]any{
						"agent": map[string]any{
							"agentArn":       agentARN,
							"agentId":        bareID,
							"name":           DefaultCodingBridgeAgentName,
							"agentLifecycle": "PUBLISHED",
							"agentStatus":    "ACTIVE",
							"customPromptInterface": map[string]any{
								"existingPrompt": map[string]any{
									"customInstructions": instr,
								},
							},
						},
					},
				},
			})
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
			inner, ok, decErr := eventstream.DecodeEnvelopePayload(raw)
			if decErr != nil || !ok {
				continue
			}
			var env struct {
				Type string `json:"type"`
			}
			if json.Unmarshal(inner, &env) != nil {
				continue
			}
			switch env.Type {
			case "session_connect", "federate_status":
				_ = writeBin(conn, "session_established", map[string]any{})
				_ = writeBin(conn, "connected", map[string]any{})
			case "create_agent_draft":
				_ = writeBin(conn, "agent_draft_created", map[string]any{"agent_id": bareID})
			case "update_chat_agent_config":
				mu.Lock()
				wsUpdates++
				mu.Unlock()
				_ = writeBin(conn, "agent_draft_saved", map[string]any{"agent_id": bareID})
			case "publish_agent_draft":
				_ = writeBin(conn, "publish_agent_draft_success", map[string]any{"agent_id": bareID})
			}
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.TenantURL = srv.URL
	cfg.WSHost = u.Host

	mgr := NewManager(config.NewStore(cfg), nil)
	cred := Credential{
		Type:          ProviderID,
		Provider:      "social",
		TenantURL:     srv.URL,
		WSHost:        u.Host,
		IDToken:       "tok-sync-custom",
		AWSAccountID:  acctID,
		ChatAgentID:   agentARN,
		ChatAgentName: DefaultCodingBridgeAgentName,
	}

	// 1. User-customized cloud instructions must NOT be overwritten.
	mu.Lock()
	liveInstr = "You are our company's Rust security auditor. Always output SARIF findings."
	wsUpdates = 0
	mu.Unlock()
	if mgr.SyncAutoManagedAgentInstructions(context.Background(), "auth-custom", cred, cfg, "") {
		t.Fatalf("expected user-customized agent instructions to be preserved, not overwritten")
	}
	mu.Lock()
	if wsUpdates != 0 {
		mu.Unlock()
		t.Fatalf("expected 0 WS updates for user-customized agent, got %d", wsUpdates)
	}
	mu.Unlock()

	// 2. Explicitly empty customInstructions ("") MUST self-heal via WS update+publish.
	mu.Lock()
	liveInstr = ""
	wsUpdates = 0
	mu.Unlock()
	if !mgr.SyncAutoManagedAgentInstructions(context.Background(), "auth-empty-heal", cred, cfg, "") {
		t.Fatalf("expected explicitly empty customInstructions to self-heal")
	}
	mu.Lock()
	if wsUpdates != 1 {
		mu.Unlock()
		t.Fatalf("expected 1 WS update for empty instruction self-heal, got %d", wsUpdates)
	}
	mu.Unlock()

	// 3. Nested unrelated UI map (configuration.banner.text) must NOT masquerade as customInstructions.
	instr, hasField := extractAgentCustomInstructionsWithPresence(map[string]any{
		"configuration": map[string]any{
			"banner": map[string]any{"text": "Welcome banner"},
		},
		"customPromptInterface": map[string]any{
			"existingPrompt": map[string]any{"customInstructions": ""},
		},
	})
	if !hasField || instr != "" {
		t.Fatalf("expected unrelated configuration.banner.text ignored and empty customInstructions detected, got instr=%q hasField=%v", instr, hasField)
	}

	// 4. User-customized agent that retains <client_tool_call> and appends extra rules must NOT be overwritten.
	customWithBridgeTag := DefaultCodingBridgeAgentInstructions + "\n\n# Extra Company Security Rules\n- Never access production databases directly without ticket ID.\n- Always annotate diffs with risk levels."
	if isKnownManagedTemplateInstruction(customWithBridgeTag) {
		t.Fatalf("expected user-extended instructions retaining <client_tool_call> NOT to be misclassified as untouched managed template")
	}
}
