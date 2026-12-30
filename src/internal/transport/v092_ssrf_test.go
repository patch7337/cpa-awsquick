package transport

import "testing"

func TestV092SyntacticallyDisallowedHostsAndRebindingSuffixes(t *testing.T) {
	blocked := []string{
		"127.0.0.1.nip.io",
		"10.0.0.1.sslip.io",
		"192.168.1.1.xip.io",
		"sub.lvh.me",
		"localtest.me.",
		"dev.traefik.me",
		"instance-data",
		"foo.home.arpa",
		"foo.localdomain",
		"ec2-169-254-169-254.compute-1.amazonaws.com",
	}
	for _, h := range blocked {
		if !IsSyntacticallyDisallowedHost(h) {
			t.Fatalf("expected IsSyntacticallyDisallowedHost(%q) == true", h)
		}
	}
	if IsSyntacticallyDisallowedHost("api.example.com") {
		t.Fatal("expected api.example.com allowed syntactically")
	}
}
