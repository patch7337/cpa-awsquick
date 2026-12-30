package transport

import (
	"testing"
)

func TestV0912LineageEpochSeparatedFromPoolDropEpoch(t *testing.T) {
	p := NewPool(nil)
	defer p.CloseAll()

	_ = p.DropAccountIdle("acct-ep-sep")
	_ = p.DropAccountIdle("acct-ep-sep")

	p.mu.Lock()
	ae := p.accountEpoch["acct-ep-sep"]
	le := p.lineageEpoch["acct-ep-sep"]
	p.mu.Unlock()
	if ae != 2 {
		t.Fatalf("expected accountEpoch=2 after two DropAccountIdle calls, got %d", ae)
	}
	if le != 0 {
		t.Fatalf("expected lineageEpoch=0 after routine DropAccountIdle calls, got %d", le)
	}

	_ = p.DropAccountForLineageChange("acct-ep-sep", 3)
	p.mu.Lock()
	ae2 := p.accountEpoch["acct-ep-sep"]
	le2 := p.lineageEpoch["acct-ep-sep"]
	p.mu.Unlock()
	if ae2 != 3 || le2 != 3 {
		t.Fatalf("expected accountEpoch=3 lineageEpoch=3 after DropAccountForLineageChange(3), got ae=%d le=%d", ae2, le2)
	}

	// Verify routine snap.AccountEpoch=1 is no longer poisoned by DropAccountIdle alone,
	// while it IS < lineageEpoch(3) after DropAccountForLineageChange(3).
	p2 := NewPool(nil)
	defer p2.CloseAll()
	_ = p2.DropAccountIdle("acct-401")
	p2.mu.Lock()
	if 1 < p2.lineageEpoch["acct-401"] {
		p2.mu.Unlock()
		t.Fatal("routine DropAccountIdle poisoned snap.AccountEpoch=1")
	}
	p2.mu.Unlock()
	_ = p2.DropAccountForLineageChange("acct-401", 2)
	p2.mu.Lock()
	if !(1 < p2.lineageEpoch["acct-401"]) {
		p2.mu.Unlock()
		t.Fatal("DropAccountForLineageChange failed to fence snap.AccountEpoch=1")
	}
	p2.mu.Unlock()
}
