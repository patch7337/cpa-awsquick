package quickapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func TestV060InvokeAgentRPCDataPlaneAndGateway(t *testing.T) {
	var lastPath string
	var lastQuery url.Values
	var lastReqBody map[string]any

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastPath = r.URL.Path
		lastQuery = r.URL.Query()
		lastReqBody = nil
		_ = json.NewDecoder(r.Body).Decode(&lastReqBody)

		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/integration/quick-work/qbs-event":
			// DataPlane returns base64-encoded JSON inside api_response.body with body_encoding=base64.
			encoded := base64.StdEncoding.EncodeToString([]byte(`{"usage":"ok","remaining":42}`))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"eventResponse": map[string]any{
					"invokeAgentResponse": map[string]any{
						"api_response": map[string]any{
							"statusCode":    200,
							"body_encoding": "base64",
							"body":          encoded,
						},
					},
				},
			})
		case "/accounts/123456789012/invocations/rpc":
			if r.URL.Query().Get("innerPath") == "/fail-401" {
				http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"statusCode": 201,
				"body":       `{"path":"/uploads/file.txt"}`,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true

	// 1. DataPlane mode
	_, status, apiBody, innerStatus, err := InvokeAgentRPC(
		context.Background(), cfg,
		Target{TenantURL: srv.URL, BearerToken: "tok-dp", OutpostID: "op-1"},
		"/profile/usage", http.MethodGet, map[string]string{"extra": "1"}, nil,
	)
	if err != nil || status != 200 || innerStatus != 200 {
		t.Fatalf("DataPlane InvokeAgentRPC failed: status=%d inner=%d err=%v", status, innerStatus, err)
	}
	if lastPath != "/integration/quick-work/qbs-event" || apiBody["usage"] != "ok" {
		t.Fatalf("unexpected DataPlane result: path=%s body=%+v", lastPath, apiBody)
	}

	// 2. Gateway mode
	_, status, apiBody, innerStatus, err = InvokeAgentRPC(
		context.Background(), cfg,
		Target{TenantURL: srv.URL, BearerToken: "tok-gw", IsGateway: true, AWSAccountID: "123456789012", OutpostID: "op-2"},
		"/sessions/s1/files/upload", http.MethodPost, nil, map[string]any{"attachmentId": "att-1"},
	)
	if err != nil || status != 200 || innerStatus != 201 {
		t.Fatalf("Gateway InvokeAgentRPC failed: status=%d inner=%d err=%v", status, innerStatus, err)
	}
	if lastPath != "/accounts/123456789012/invocations/rpc" || lastQuery.Get("innerPath") != "/sessions/s1/files/upload" || apiBody["path"] != "/uploads/file.txt" {
		t.Fatalf("unexpected Gateway result: path=%s q=%v body=%+v", lastPath, lastQuery, apiBody)
	}

	// 3. Non-2xx outer status returns directly without unwrapping error.
	raw, status, apiBody, _, err := InvokeAgentRPC(
		context.Background(), cfg,
		Target{TenantURL: srv.URL, BearerToken: "tok-gw", IsGateway: true, AWSAccountID: "123456789012"},
		"/fail-401", http.MethodGet, nil, nil,
	)
	if err != nil || status != http.StatusUnauthorized || apiBody != nil || !strings.Contains(string(raw), "unauthorized") {
		t.Fatalf("expected non-2xx passthrough, got status=%d apiBody=%+v err=%v raw=%s", status, apiBody, err, string(raw))
	}
}

func TestV060CallControlPlaneDataPlaneAndGateway(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/integration/quick-work/qbs-event":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"eventResponse": map[string]any{
					"searchAgentsResponse": map[string]any{
						"agents": []any{map[string]any{"name": "dp-agent"}},
					},
				},
			})
		case "/v1/accounts/123456789012/agents":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"agents": []any{map[string]any{"name": "gw-agent"}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true

	// DataPlane
	dpMap, st, _, err := CallControlPlane(
		context.Background(), cfg,
		Target{TenantURL: srv.URL, BearerToken: "tok-dp"},
		"searchAgents", http.MethodPost, "agents", nil, map[string]any{"maxResults": 10},
	)
	if err != nil || st != 200 || len(dpMap) == 0 {
		t.Fatalf("DataPlane CallControlPlane failed: st=%d err=%v map=%+v", st, err, dpMap)
	}

	// Gateway
	gwMap, st, _, err := CallControlPlane(
		context.Background(), cfg,
		Target{TenantURL: srv.URL, BearerToken: "tok-gw", IsGateway: true, AWSAccountID: "123456789012"},
		"searchAgents", http.MethodGet, "agents", url.Values{"maxResults": {"10"}}, nil,
	)
	if err != nil || st != 200 || len(gwMap) == 0 {
		t.Fatalf("Gateway CallControlPlane failed: st=%d err=%v map=%+v", st, err, gwMap)
	}
}
