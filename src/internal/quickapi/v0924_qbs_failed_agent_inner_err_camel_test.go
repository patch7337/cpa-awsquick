package quickapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func TestV0924FailedAgentResourceInnerResponseAndCamelAPIResponse(t *testing.T) {
	// [Auditor 3 P2-5a] FAILED agent resource payload carrying errorMessage must NOT be misclassified as transport/auth error.
	failedAgentRaw := `{"agentId":"ag-1","agentStatus":"FAILED","errorMessage":"prompt rejected"}`
	srvGW := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(failedAgentRaw))
	}))
	defer srvGW.Close()
	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	resMap, st, _, err := CallControlPlane(
		context.Background(), cfg,
		Target{IsGateway: true, TenantURL: srvGW.URL, AWSAccountID: "111111111111", BearerToken: "tok-placeholder"},
		"describeAgent", http.MethodGet, "agents/ag-1", nil, nil,
	)
	if err != nil || st != http.StatusOK || findStringField(resMap, "agentStatus") != "FAILED" {
		t.Fatalf("P2-5a expected FAILED agent resource returned intact, got st=%d err=%v map=%+v", st, err, resMap)
	}

	// [Auditor 3 P2-5b] Inner eventResponse.<eventType>Response QBS exception must error and infer 401.
	srvDP := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"eventResponse":{"listAgentsResponse":{"__type":"ExpiredTokenException","message":"Token expired"}}}`))
	}))
	defer srvDP.Close()
	_, dpStatus, _, dpErr := CallControlPlane(
		context.Background(), cfg,
		Target{IsGateway: false, TenantURL: srvDP.URL, BearerToken: "tok-placeholder"},
		"listAgents", http.MethodGet, "agents", nil, nil,
	)
	if dpErr == nil || dpStatus != http.StatusUnauthorized {
		t.Fatalf("P2-5b expected inner listAgentsResponse ExpiredTokenException -> 401, got status=%d err=%v", dpStatus, dpErr)
	}

	// DataPlane FAILED describeAgentResponse still returns intact resource map.
	failedDPRaw := []byte(`{"eventResponse":{"describeAgentResponse":{"agentId":"ag-1","agentStatus":"FAILED","errorMessage":"prompt rejected"}}}`)
	obj, errDP := UnwrapQBSUserEventResponse(failedDPRaw, "describeAgent")
	if errDP != nil || findStringField(obj, "agentStatus") != "FAILED" {
		t.Fatalf("P2-5b DataPlane FAILED agent resource rejected: err=%v obj=%+v", errDP, obj)
	}

	// [Auditor 3 P2-5c] UnwrapQBSEventResponse handles camelCase apiResponse wrapper.
	_, innerSt, errCamel := UnwrapQBSEventResponse([]byte(`{"eventResponse":{"invokeAgentResponse":{"apiResponse":{"statusCode":403,"body":"{\"message\":\"denied\"}"}}}}`))
	if errCamel != nil || innerSt != http.StatusForbidden {
		t.Fatalf("P2-5c expected camelCase apiResponse unwrapped with status=403, got status=%d err=%v", innerSt, errCamel)
	}
}
