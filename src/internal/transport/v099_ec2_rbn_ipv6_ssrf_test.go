package transport

import "testing"

func TestV099EC2RBNAndIPv6SSRFBlocking(t *testing.T) {
	blocked := []string{
		"i-0123456789abcdef0.cn-north-1.compute.amazonaws.com.cn",
		"i-deadbeef.cn-northwest-1.compute.amazonaws.com.cn",
		"i-01234567.us-east-1.compute.amazonaws.com",
		"ip-fd00-ec2-0-0-0-0-0-254.cn-north-1.compute.amazonaws.com.cn",
		"ec2-fe80-0-0-0-0-0-0-1.us-east-1.compute.amazonaws.com",
		"ip-0-0-0-0-0-0-0-1.compute.amazonaws.com",
	}
	for _, host := range blocked {
		if !IsSyntacticallyDisallowedHost(host) {
			t.Fatalf("expected private/RBN/IPv6 EC2 host %q blocked syntactically", host)
		}
	}

	allowed := []string{
		"ec2-2001-4860-4860-0-0-0-0-8888.us-east-1.compute.amazonaws.com",
		"ip-2606-2800-220-1-248-1893-25c8-1946.cn-north-1.compute.amazonaws.com.cn",
	}
	for _, host := range allowed {
		if IsSyntacticallyDisallowedHost(host) {
			t.Fatalf("expected public IPv6 EC2 host %q allowed syntactically", host)
		}
	}
}
