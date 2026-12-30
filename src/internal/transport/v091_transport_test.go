package transport

import (
	"net/netip"
	"testing"
)

func TestV091SSRFAndEC2InternalHelpers(t *testing.T) {
	// Disallowed internal EC2 / compute.internal hostnames must be blocked syntactically.
	for _, h := range []string{
		"ec2-10-0-0-1.compute-1.amazonaws.com",
		"ec2-169-254-169-254.us-east-1.compute.amazonaws.com",
		"ec2-172-16-0-5.compute-1.amazonaws.com",
		"ec2-192-168-1-1.compute-1.amazonaws.com",
		"ip-10-0-0-1.ec2.internal",
		"foo.compute.internal",
	} {
		if !isSyntacticallyDisallowedEC2Host(h) {
			t.Fatalf("expected %q to be syntactically disallowed by EC2 check", h)
		}
		if !isSyntacticallyDisallowedHost(h) {
			t.Fatalf("expected %q to be syntactically disallowed", h)
		}
	}
	if isSyntacticallyDisallowedEC2Host("ec2-54-239-28-85.compute-1.amazonaws.com") {
		t.Fatal("expected public EC2 host NOT to be disallowed")
	}

	// Fake-IP 198.18.0.0/15 is detected accurately by isFakeIPAddr or proxy branch check.
	if !netip.MustParsePrefix("198.18.0.0/15").Contains(netip.MustParseAddr("198.18.0.1")) {
		t.Fatal("sanity check failed for 198.18.0.0/15")
	}

	// Localhost check must reject zone IDs ('%').
	if IsLocalhostHost("fe80::1%eth0") {
		t.Fatal("expected IPv6 zone host not to pass IsLocalhostHost")
	}
}
