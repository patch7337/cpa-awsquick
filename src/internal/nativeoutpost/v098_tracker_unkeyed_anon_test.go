package nativeoutpost

import (
	"encoding/json"
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
)

func TestV098TrackerPerNameUnkeyedAndSymmetricAnonPairing(t *testing.T) {
	// [2.1a] Separate unkeyed approvals for distinct tool names must not subtract globally.
	tr1 := NewToolStepTracker()
	tr1.AnnounceToolStart("tc-read", "Read")
	tr1.AnnounceToolStart("tc-bash", "Bash")
	tr1.MarkApproved("", "Read")
	tr1.MarkApproved("", "Bash")
	if tr1.AnnouncedCount() != 2 || tr1.HasAnonymousAnnounced() {
		t.Fatalf("expected 2 named slots without extra anon key, got count=%d hasAnon=%v", tr1.AnnouncedCount(), tr1.HasAnonymousAnnounced())
	}

	// [2.1b] Unannounce clamps unkeyedApproved per tool name and ignores __anon_start_ siblings.
	tr2 := NewToolStepTracker()
	tr2.AnnounceToolStart("tc-bash", "Bash")
	tr2.MarkApproved("", "Bash")
	tr2.AnnounceToolStart("tc-read", "Read")
	tr2.Unannounce("tc-bash")
	if tr2.HasUnfulfilledApproval() {
		t.Fatalf("expected Bash unkeyed approval cleared when only incompatible Read remains, got approvedAnon=%d", tr2.approvedAnon)
	}

	tr2b := NewToolStepTracker()
	tr2b.AnnounceToolStart("tc-bash", "Bash")
	tr2b.MarkApproved("", "Bash")
	tr2b.AnnounceAnonymous("Read")
	tr2b.Unannounce("tc-bash")
	if tr2b.HasUnfulfilledApproval() {
		t.Fatalf("expected Bash unkeyed approval cleared ignoring __anon_start_ sibling, got approvedAnon=%d", tr2b.approvedAnon)
	}

	// [2.1c] Unannounced sibling RecordDispatched must NOT steal unkeyedApproved bound to tc-1.
	tr3 := NewToolStepTracker()
	tr3.AnnounceToolStart("tc-1", "Bash")
	tr3.MarkApproved("", "Bash")
	tr3.AnnounceAnonymous("Bash")
	tr3.RecordDispatched(tools.ParsedToolCall{ID: "tc-2", Name: "Bash", InputJSON: json.RawMessage(`{}`)})
	if !tr3.HasUnfulfilledApproval() || tr3.AnnouncedCount() != 2 {
		t.Fatalf("expected tc-2 to consume __anon_start_ and preserve tc-1 unkeyed approval (count=2), got unfulfilled=%v count=%d", tr3.HasUnfulfilledApproval(), tr3.AnnouncedCount())
	}

	// [2.1d] Reverse order: anon permission_request followed by anon tool_start pairs into 1 slot.
	tr4 := NewToolStepTracker()
	tr4.MarkApproved("", "Read")
	tr4.AnnounceAnonymous("Read")
	if tr4.AnnouncedCount() != 1 {
		t.Fatalf("expected anon perm + anon start paired into 1 slot, got %d", tr4.AnnouncedCount())
	}

	// [2.1e] Restoring borrowed anon approval upgrades waiting __anon_start_ instead of inflating count.
	tr5 := NewToolStepTracker()
	tr5.MarkApproved("", "Bash")
	tr5.AnnounceToolStart("tc-a", "Bash")
	tr5.AnnounceAnonymous("Bash")
	tr5.MarkApproved("tc-a", "Bash")
	if tr5.AnnouncedCount() != 2 {
		t.Fatalf("expected restored borrowed approval to pair with waiting __anon_start_ (count=2), got %d", tr5.AnnouncedCount())
	}
}
