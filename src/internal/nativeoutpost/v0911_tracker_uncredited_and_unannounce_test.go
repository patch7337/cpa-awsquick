package nativeoutpost

import (
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
)

func TestV0911TrackerUncreditedDispatchAndUnannounceWithNameMaterialize(t *testing.T) {
	// [Auditor 2 P2-2] Direct un-preannounced Bash call under two wildcard slots satisfies
	// unkeyedApproved["bash"] when the two wildcard slots later converge to Read and Write.
	tr1 := NewToolStepTracker()
	tr1.AnnounceToolStart("tc-1", "")
	tr1.AnnounceToolStart("tc-2", "")
	tr1.MarkApproved("", "Bash")
	tr1.RecordDispatched(tools.ParsedToolCall{ID: "tc-3", Name: "Bash"})
	tr1.RecordDispatched(tools.ParsedToolCall{ID: "tc-1", Name: "Read"})
	tr1.RecordDispatched(tools.ParsedToolCall{ID: "tc-2", Name: "Write"})
	tr1.MarkGenerationDone()
	if tr1.HasUnfulfilledApproval() {
		t.Fatal("P2-2: expected uncredited dispatched tc-3(Bash) to credit overflow unkeyedApproved[bash]")
	}
	if !tr1.IsStepComplete() {
		t.Fatal("P2-2: expected step complete without 15s approvedWait stall")
	}

	// [Auditor 2 P2-3] UnannounceWithName("tc-1", "Read") on wildcard tc-1 must NOT erase
	// unrelated unkeyedApproved["bash"].
	tr2 := NewToolStepTracker()
	tr2.AnnounceToolStart("tc-1", "")
	tr2.MarkApproved("", "Bash")
	tr2.UnannounceWithName("tc-1", "Read")
	tr2.MarkGenerationDone()
	if !tr2.HasUnfulfilledApproval() {
		t.Fatal("P2-3: UnannounceWithName(tc-1, Read) silently erased unrelated unkeyedApproved[bash]")
	}
}
