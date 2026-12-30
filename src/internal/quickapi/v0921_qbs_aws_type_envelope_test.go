package quickapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func TestV0921QBSUserEventAWSTypeEnvelopeReturns401(t *testing.T) {
	bodies := []string{
		`{"__type":"ExpiredTokenException","message":"The security token included in the request is expired"}`,
		`{"eventResponse":{"__type":"ExpiredTokenException","message":"The security token included in the request is expired"}}`,
	}
	for idx, body := range bodies {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(body))
		}))
		cfg := config.Default()
		cfg.AllowInsecureLocalTLS = true
		_, status, _, err := CallControlPlane(
			context.Background(), cfg,
			Target{TenantURL: srv.URL, BearerToken: "tok-placeholder"},
			"searchAgents", http.MethodGet, "", nil, nil,
		)
		srv.Close()
		if err == nil || status != http.StatusUnauthorized {
			t.Fatalf("P2 #2 case %d expected status=401, got status=%d err=%v", idx, status, err)
		}
	}
}
