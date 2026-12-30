package nativeoutpost

import (
	"encoding/json"
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
)

func TestV0910TrackerRecordDispatchedAndForeignMaterialization(t *testing.T) {
	// [P1-2 Path A] Wildcard tc-1 dispatched as Read must materialize displaced unkeyed Bash approval
	// so subsequent unannounced tc-2 (Bash) completes cleanly with zero unfulfilled approval.
	tr := NewToolStepTracker()
	tr.AnnounceToolStart("tc-1", "")
	tr.MarkApproved("", "Bash")
	tr.RecordDispatched(tools.ParsedToolCall{ID: "tc-1", Name: "Read", InputJSON: json.RawMessage(`{}`)})
	if tr.AnnouncedCount() != 2 || !tr.HasUnfulfilledApproval() {
		t.Fatalf("expected displaced Bash approval materialized after tc-1 Read dispatch, count=%d unfulfilled=%v", tr.AnnouncedCount(), tr.HasUnfulfilledApproval())
	}
	tr.RecordDispatched(tools.ParsedToolCall{ID: "tc-2", Name: "Bash", InputJSON: json.RawMessage(`{}`)})
	tr.MarkGenerationDone()
	if tr.HasUnfulfilledApproval() || !tr.IsStepComplete() {
		t.Fatalf("expected tc-2 Bash to fulfill materialized approval, unfulfilled=%v complete=%v", tr.HasUnfulfilledApproval(), tr.IsStepComplete())
	}

	// [P1-2 Path B-1] Dropping a foreign wildcard wrapper slot must materialize (not delete)
	// a session unkeyed approval for Bash that had tentatively borrowed that slot.
	trF := NewToolStepTracker()
	trF.AnnounceToolStart("foreign-1", "")
	trF.MarkApproved("", "Bash")
	if !trF.UnannounceForeign("foreign-1") {
		t.Fatal("expected UnannounceForeign to remove foreign-1")
	}
	if !trF.HasUnfulfilledApproval() || trF.AnnouncedCount() != 1 {
		t.Fatalf("expected Bash unkeyed approval preserved after foreign-1 drop, count=%d unfulfilled=%v", trF.AnnouncedCount(), trF.HasUnfulfilledApproval())
	}
	trF.RecordDispatched(tools.ParsedToolCall{ID: "local-bash", Name: "Bash", InputJSON: json.RawMessage(`{}`)})
	trF.MarkGenerationDone()
	if trF.HasUnfulfilledApproval() || !trF.IsStepComplete() {
		t.Fatalf("expected local-bash to fulfill preserved approval, unfulfilled=%v complete=%v", trF.HasUnfulfilledApproval(), trF.IsStepComplete())
	}
}
