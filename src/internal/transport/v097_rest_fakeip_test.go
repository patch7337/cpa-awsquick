package transport

import (
	"context"
	"errors"
	"testing"
)

func TestV097ValidateQuickRESTEndpointRemoteProxyVerifiedSuffix(t *testing.T) {
	// Verified AWS suffix routed via remote proxy must match conn.go / safe_fetch.go contract
	// (tolerating local OS TUN Fake-IP 198.18.0.0/15), while unverified hosts fail closed.
	if err := validateQuickRESTEndpoint(context.Background(), "https://q.us-east-1.amazonaws.com/v1/test", "http://proxy.corp.invalid:8080", false); err != nil {
		t.Fatalf("expected verified AWS REST host allowed over remote proxy, got %v", err)
	}
	if err := validateQuickRESTEndpoint(context.Background(), "https://unverified.invalid/v1/test", "http://proxy.corp.invalid:8080", false); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked for unverified REST host over remote proxy, got %v", err)
	}
}
