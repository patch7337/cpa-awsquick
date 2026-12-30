package nativeoutpost

import (
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
)

func TestV0916TrackerRestoreUpgradeLinkAndDeterministicFIFO(t *testing.T) {
	// [Auditor 2 P2-1] restoreAnonymousApproval must record upgradedAnonKeys so
	// HasAnonymousStartedKey(origStartKey) and ResolveAnonymousKey stay valid.
	tr := NewToolStepTracker()
	tr.MarkApproved("", "read")
	tr.AnnounceToolStart("call-1", "read")
	origStartKey := tr.AnnounceAnonymous("read")
	if !tr.HasAnonymousStartedKey(origStartKey) {
		t.Fatalf("expected origStartKey %q active before restore", origStartKey)
	}
	// MarkApproved("call-1", "read") restores the borrowed anonymous approval onto origStartKey,
	// upgrading it to a new __anon_approved_* key.
	tr.MarkApproved("call-1", "read")
	if !tr.HasAnonymousStartedKey(origStartKey) {
		t.Fatalf("P2-1: HasAnonymousStartedKey(%q) returned false after restoreAnonymousApproval", origStartKey)
	}
	resolved := tr.ResolveAnonymousKey(origStartKey)
	if !isAnonApprovedKey(resolved) {
		t.Fatalf("P2-1: expected resolved key to be __anon_approved_*, got %q", resolved)
	}

	// Deterministic FIFO across 100 iterations for MarkApproved("", name),
	// restoreAnonymousApproval, AnnounceAnonymous, and RecordDispatchedWithConsumedAnonKey.
	for iter := 0; iter < 100; iter++ {
		tr2 := NewToolStepTracker()
		k1 := tr2.AnnounceAnonymous("read")
		k2 := tr2.AnnounceAnonymous("read")
		tr2.MarkApproved("", "read")
		// Smallest key (k1) must be upgraded first deterministically.
		if !isAnonApprovedKey(tr2.ResolveAnonymousKey(k1)) {
			t.Fatalf("P2-1 iter=%d: expected FIFO k1=%q to be upgraded first (k1->%q, k2->%q)",
				iter, k1, tr2.ResolveAnonymousKey(k1), tr2.ResolveAnonymousKey(k2))
		}
		if tr2.ResolveAnonymousKey(k2) != k2 {
			t.Fatalf("P2-1 iter=%d: expected k2=%q to remain un-upgraded", iter, k2)
		}
		ok, consumedKey := tr2.RecordDispatchedWithConsumedAnonKey(tools.ParsedToolCall{ID: "r-1", Name: "read"})
		if !ok || consumedKey != tr2.ResolveAnonymousKey(k1) {
			t.Fatalf("P2-1 iter=%d: expected RecordDispatchedWithConsumedAnonKey to consume %q, got ok=%v key=%q",
				iter, tr2.ResolveAnonymousKey(k1), ok, consumedKey)
		}
		if !tr2.HasAnonymousStartedKey(k2) {
			t.Fatalf("P2-1 iter=%d: expected surviving sibling k2=%q to stay active", iter, k2)
		}
	}
}
