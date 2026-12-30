package nativeoutpost

import (
	"encoding/json"
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
)

func TestV099TrackerUnannounceKeyedAndOverflowMaterialization(t *testing.T) {
	// [3A] Anonymous permission_request cleared by a late keyed UnannounceWithName / Unannounce.
	tr1 := NewToolStepTracker()
	tr1.MarkApproved("", "Read")
	tr1.AnnounceAnonymous("Read")
	tr1.UnannounceWithName("call-1", "Read")
	if tr1.HasUnfulfilledApproval() || tr1.AnnouncedCount() != 0 {
		t.Fatalf("expected anon approved slot cleared on keyed UnannounceWithName, got unfulfilled=%v count=%d", tr1.HasUnfulfilledApproval(), tr1.AnnouncedCount())
	}

	// Also verify plain Unannounce("call-2") clears an anonymous approval slot.
	tr1b := NewToolStepTracker()
	tr1b.MarkApproved("", "Read")
	tr1b.Unannounce("call-2")
	if tr1b.HasUnfulfilledApproval() || tr1b.AnnouncedCount() != 0 {
		t.Fatalf("expected anon approved slot cleared on keyed Unannounce, got unfulfilled=%v count=%d", tr1b.HasUnfulfilledApproval(), tr1b.AnnouncedCount())
	}

	// [3B-1] Named tool_start -> anonymous permission_request -> named permission_request
	// materializes the displaced unkeyed approval into an __anon_approved_ slot.
	tr2 := NewToolStepTracker()
	tr2.AnnounceToolStart("tc-1", "Bash")
	tr2.MarkApproved("", "Bash")
	tr2.MarkApproved("tc-1", "Bash")
	if tr2.AnnouncedCount() != 2 || !tr2.HasUnfulfilledApproval() {
		t.Fatalf("expected overflow unkeyed approval materialized (count=2), got count=%d unfulfilled=%v", tr2.AnnouncedCount(), tr2.HasUnfulfilledApproval())
	}
	tr2.RecordDispatched(tools.ParsedToolCall{ID: "tc-1", Name: "Bash", InputJSON: json.RawMessage(`{}`)})
	tr2.RecordDispatched(tools.ParsedToolCall{ID: "tc-2", Name: "Bash", InputJSON: json.RawMessage(`{}`)})
	tr2.MarkGenerationDone()
	if tr2.HasUnfulfilledApproval() || !tr2.IsStepComplete() {
		t.Fatalf("expected both dispatched calls to satisfy materialized approval, got unfulfilled=%v complete=%v", tr2.HasUnfulfilledApproval(), tr2.IsStepComplete())
	}

	// [3B-2] Wildcard mcp__client_tools slot converging to Read materializes incompatible Bash unkeyed approval.
	tr3 := NewToolStepTracker()
	tr3.AnnounceToolStart("tc-1", "")
	tr3.MarkApproved("", "Bash")
	tr3.AnnounceWithName("tc-1", "Read")
	if tr3.AnnouncedCount() != 2 || !tr3.HasUnfulfilledApproval() {
		t.Fatalf("expected wildcard convergence to materialize incompatible Bash approval (count=2), got count=%d unfulfilled=%v", tr3.AnnouncedCount(), tr3.HasUnfulfilledApproval())
	}
	tr3.RecordDispatched(tools.ParsedToolCall{ID: "tc-1", Name: "Read", InputJSON: json.RawMessage(`{}`)})
	if !tr3.HasUnfulfilledApproval() {
		t.Fatal("expected Bash approval to remain unfulfilled after only Read dispatched")
	}
	tr3.RecordDispatched(tools.ParsedToolCall{ID: "tc-2", Name: "Bash", InputJSON: json.RawMessage(`{}`)})
	tr3.MarkGenerationDone()
	if tr3.HasUnfulfilledApproval() || !tr3.IsStepComplete() {
		t.Fatalf("expected both Read and Bash to complete step, got unfulfilled=%v complete=%v", tr3.HasUnfulfilledApproval(), tr3.IsStepComplete())
	}
}
