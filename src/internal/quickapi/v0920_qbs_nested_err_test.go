package quickapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func TestV0920UnwrapQBSUserEventNestedErrorInfers401(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"eventResponse":{"errorMessage":"ExpiredTokenException: token expired"}}`))
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	raw := []byte(`{"eventResponse":{"errorMessage":"ExpiredTokenException: token expired"}}`)
	if _, err := UnwrapQBSUserEventResponse(raw, "searchAgents"); err == nil {
		t.Fatal("P2 #6a expected UnwrapQBSUserEventResponse to return error on nested errorMessage")
	}
	_, status, _, err := CallControlPlane(
		context.Background(), cfg,
		Target{TenantURL: srv.URL, BearerToken: "tok-placeholder"},
		"searchAgents", http.MethodGet, "", nil, nil,
	)
	if err == nil || status != http.StatusUnauthorized {
		t.Fatalf("P2 #6a expected status=401 from CallControlPlane, got status=%d err=%v", status, err)
	}
}
