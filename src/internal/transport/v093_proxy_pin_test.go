package transport

import (
	"context"
	"errors"
	"testing"
)

func TestV093SSRFDisallowedHostsAndProxyHostIsLocal(t *testing.T) {
	// [P2-11a] resolveAndValidateRemoteIPsCore uses full isSyntacticallyDisallowedHost.
	for _, host := range []string{
		"127.0.0.1.nip.io",
		"router.home.arpa",
		"instance-data",
		"printer.local",
		"svc.localdomain",
	} {
		if _, err := resolveAndValidateRemoteIPsCore(context.Background(), host, true); !errors.Is(err, ErrSSRFBlocked) {
			t.Fatalf("expected ErrSSRFBlocked for %q, got %v", host, err)
		}
	}

	// [P2-11b] proxyHostIsLocal permits Fake-IP unpinning ONLY for local/loopback proxies.
	if !proxyHostIsLocal("http://127.0.0.1:7890") || !proxyHostIsLocal("socks5://[::1]:1080") {
		t.Fatal("expected loopback proxies classified as local")
	}
	if proxyHostIsLocal("http://proxy.corp.example:8080") || proxyHostIsLocal("http://198.51.100.10:3128") || proxyHostIsLocal("direct") {
		t.Fatal("expected remote/direct proxies NOT classified as local")
	}
}
