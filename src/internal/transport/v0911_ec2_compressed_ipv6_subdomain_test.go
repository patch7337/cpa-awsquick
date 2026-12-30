package transport

import "testing"

func TestV0911EC2CompressedIPv6MappedAndSubdomainNestedHosts(t *testing.T) {
	blocked := []string{
		"ec2-fd00-ec2--254.cn-north-1.compute.amazonaws.com.cn",
		"ip-fe80--1.us-east-1.compute.amazonaws.com",
		"ec2-64-ff9b--a9fe-a9fe.us-east-1.compute.amazonaws.com",
		"ip-0-0-0-0-0-ffff-169-254-169-254.us-east-1.compute.amazonaws.com",
		"a.i-0123456789abcdef0.cn-north-1.compute.amazonaws.com.cn",
	}
	for _, h := range blocked {
		if !IsSyntacticallyDisallowedHost(h) {
			t.Fatalf("expected %q to be syntactically disallowed", h)
		}
	}
	allowed := []string{
		"ec2-54-239-28-85.compute-1.amazonaws.com",
		"quick.us-east-1.amazonaws.com",
	}
	for _, h := range allowed {
		if IsSyntacticallyDisallowedHost(h) {
			t.Fatalf("expected public host %q to stay allowed", h)
		}
	}
}
