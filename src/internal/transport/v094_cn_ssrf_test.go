package transport

import "testing"

func TestV094ChinaAWSSuffixAndEC2HostBlock(t *testing.T) {
	blocked := []string{
		"ec2-169-254-169-254.cn-north-1.compute.amazonaws.com.cn",
		"ec2-10-0-0-1.cn-northwest-1.compute.amazonaws.com.cn",
		"ec2-127-0-0-1.amazonaws.com.cn",
	}
	for _, h := range blocked {
		if !isSyntacticallyDisallowedEC2Host(h) {
			t.Fatalf("expected isSyntacticallyDisallowedEC2Host(%q) == true", h)
		}
		if !IsSyntacticallyDisallowedHost(h) {
			t.Fatalf("expected IsSyntacticallyDisallowedHost(%q) == true", h)
		}
	}

	foundCN := false
	for _, suffix := range quickVerifiedHostSuffixes {
		if suffix == "amazonaws.com.cn" {
			foundCN = true
			break
		}
	}
	if !foundCN {
		t.Fatalf("expected quickVerifiedHostSuffixes to include amazonaws.com.cn, got %v", quickVerifiedHostSuffixes)
	}
}
