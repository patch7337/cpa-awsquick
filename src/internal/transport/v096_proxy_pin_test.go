package transport

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func TestV096PinnedPlainHTTPProxyAndVerifiedSuffixFakeIP(t *testing.T) {
	// [Sub2-P1-1] buildHTTPTransport with pinned=true and an http:// proxy must NOT set tr.Proxy
	// or bypass resolvePinnedProxyTargets on plain http:// requests to unverified hosts.
	var proxyHit bool
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHit = true
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer proxySrv.Close()

	tr := buildHTTPTransport(proxySrv.URL, 5*time.Second, TLSOptions{UseStandardTLS: true}, true, false)
	if tr.Proxy != nil {
		t.Fatal("expected pinned transport to keep tr.Proxy nil so http:// routes via DialContext/resolvePinnedProxyTargets")
	}
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	_, err := client.Get("http://169.254.169.254/latest/meta-data/")
	if err == nil || (!errors.Is(err, ErrSSRFBlocked) && !strings.Contains(err.Error(), ErrSSRFBlocked.Error())) {
		t.Fatalf("expected ErrSSRFBlocked on pinned plain http:// request to IMDS via http proxy, got %v", err)
	}
	if proxyHit {
		t.Fatal("expected pinned plain http:// request to IMDS blocked before dialing proxy")
	}

	cfg := config.Default()
	// [Sub2-P1-2] NewSafePinnedHTTPClientWithOptions must block 198.18.0.1 over a remote proxy
	// (even when AllowFakeIP=true), while allowing verified AWS suffixes when local TUN Fake-IP applies.
	_, _, errRemoteFake := NewSafePinnedHTTPClientWithOptions(
		context.Background(),
		cfg,
		"http://proxy.corp.invalid:8080",
		"https://198.18.0.1/token",
		5*time.Second,
		SafeClientOptions{AllowFakeIP: true, VerifiedProxyHostSuffixes: quickVerifiedHostSuffixes},
	)
	if !errors.Is(errRemoteFake, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked for 198.18.0.1 over remote proxy, got %v", errRemoteFake)
	}

	verifiedClient, closeFn, errVerified := NewSafePinnedHTTPClientWithOptions(
		context.Background(),
		cfg,
		"http://proxy.corp.invalid:8080",
		"https://q.us-east-1.amazonaws.com/token",
		5*time.Second,
		SafeClientOptions{AllowFakeIP: true, VerifiedProxyHostSuffixes: quickVerifiedHostSuffixes},
	)
	if errVerified != nil || verifiedClient == nil {
		t.Fatalf("expected verified AWS host allowed over remote proxy despite local Fake-IP TUN, got %v", errVerified)
	}
	if closeFn != nil {
		closeFn()
	}

	// Non-verified host over remote proxy must fail closed via resolvePinnedProxyTargets.
	if _, _, errUnverified := resolvePinnedProxyTargets(context.Background(), "unverified.invalid:443", "http://proxy.corp.invalid:8080", quickVerifiedHostSuffixes); !errors.Is(errUnverified, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked for unverified host via remote proxy, got %v", errUnverified)
	}
}
