package transport

import (
	"context"
	"testing"
)

func TestV098BlocksAWSChinaVPCPrivateDNSHosts(t *testing.T) {
	for _, host := range []string{
		"ip-10-0-0-10.cn-north-1.compute.amazonaws.com.cn",
		"ip-169-254-169-254.cn-northwest-1.compute.amazonaws.com.cn",
		"ip-172-16-0-5.us-east-1.compute.amazonaws.com",
	} {
		if !isSyntacticallyDisallowedHost(host) {
			t.Fatalf("expected AWS VPC private DNS host %q syntactically blocked", host)
		}
		if !isDisallowedRemoteHostWithOptions(context.Background(), host, true, true) {
			t.Fatalf("expected AWS VPC private DNS host %q blocked even with verified proxy suffix exemption", host)
		}
	}
	if isSyntacticallyDisallowedHost("q.cn-north-1.amazonaws.com.cn") {
		t.Fatal("expected legitimate official AWS China service endpoint allowed")
	}
}
