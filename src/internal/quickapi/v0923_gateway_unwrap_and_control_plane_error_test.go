package quickapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func TestV0923GatewayUnwrapBeforeEnvelopeAndControlPlaneErrors(t *testing.T) {
	cases := []struct {
		name       string
		raw        string
		wantStatus int
	}{
		{
			name:       "statusCode_200_errorMessage_expired",
			raw:        `{"statusCode":200,"errorMessage":"ExpiredTokenException: token expired"}`,
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "statusCode_401_errorMessage",
			raw:        `{"statusCode":401,"errorMessage":"ExpiredTokenException"}`,
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "api_response_200_errorMessage",
			raw:        `{"api_response":{"statusCode":200,"errorMessage":"ExpiredTokenException"}}`,
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "statusCode_200_body_aws_type",
			raw:        `{"statusCode":200,"body":"{\"__type\":\"ExpiredTokenException\",\"message\":\"expired\"}"}`,
			wantStatus: http.StatusUnauthorized,
		},
		{
			name:       "status_code_200_throttling",
			raw:        `{"status_code":200,"__type":"ThrottlingException","message":"throttled"}`,
			wantStatus: http.StatusTooManyRequests,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, status, err := UnwrapRPCResponse(true, []byte(tc.raw))
			if err == nil {
				t.Fatalf("expected error for %s, got nil (status=%d)", tc.name, status)
			}
			if status != tc.wantStatus {
				t.Fatalf("expected status=%d, got %d (err=%v)", tc.wantStatus, status, err)
			}
		})
	}

	// Gateway control-plane HTTP 200 wrapped exception MUST return error + 401.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"errorCode":"ExpiredTokenException","message":"expired"}`))
	}))
	defer srv.Close()
	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	_, status, _, err := CallControlPlane(
		context.Background(), cfg,
		Target{IsGateway: true, TenantURL: srv.URL, AWSAccountID: "111111111111", BearerToken: "tok-placeholder"},
		"searchAgents", http.MethodGet, "agents", nil, nil,
	)
	if err == nil || status != http.StatusUnauthorized {
		t.Fatalf("expected Gateway control-plane HTTP 200 exception -> 401 + err, got status=%d err=%v", status, err)
	}
}
