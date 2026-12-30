package transport

import (
	"context"
	"errors"
	"testing"
)

func TestV095RemoteProxyRejectsFakeIPAndPinsCustomHost(t *testing.T) {
	if proxyHostIsLocal("http://proxy.corp.invalid:8080") {
		t.Fatal("expected remote proxy host NOT classified as local")
	}
	// Remote proxy accessing a non-AWS host whose DNS resolves to benchmark Fake-IP (198.18.x.x)
	// must be rejected (ErrSSRFBlocked), while verified AWS suffixes bypass DNS.
	verifiedTargets, sni, err := resolvePinnedProxyTargets(context.Background(), "q.us-east-1.amazonaws.com:443", "http://proxy.corp.invalid:8080", quickVerifiedHostSuffixes)
	if err != nil || sni != "q.us-east-1.amazonaws.com" || len(verifiedTargets) != 1 || verifiedTargets[0] != "q.us-east-1.amazonaws.com:443" {
		t.Fatalf("expected verified AWS host to pass pure-proxy target resolution, got targets=%v sni=%q err=%v", verifiedTargets, sni, err)
	}
	// Unresolvable / Fake-IP non-AWS host via remote proxy must fail closed with ErrSSRFBlocked.
	_, _, errBlock := resolvePinnedProxyTargets(context.Background(), "rebind.invalid:443", "http://proxy.corp.invalid:8080", quickVerifiedHostSuffixes)
	if !errors.Is(errBlock, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked for non-AWS host over remote proxy, got %v", errBlock)
	}
	// IP literal Fake-IP 198.18.0.1 over remote proxy must fail closed with ErrSSRFBlocked.
	_, _, errFake := resolvePinnedProxyTargets(context.Background(), "198.18.0.1:443", "http://proxy.corp.invalid:8080", quickVerifiedHostSuffixes)
	if !errors.Is(errFake, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked for 198.18.0.1 over remote proxy, got %v", errFake)
	}
	// validateQuickRESTEndpoint must reject 198.18.0.1 when proxy is remote.
	if err := validateQuickRESTEndpoint(context.Background(), "https://198.18.0.1/usage", "http://proxy.corp.invalid:8080", false); !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected validateQuickRESTEndpoint to block 198.18.0.1 via remote proxy, got %v", err)
	}
}
