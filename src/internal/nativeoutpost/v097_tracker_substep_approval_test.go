package nativeoutpost

import (
	"encoding/json"
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
)

func TestV097TrackerSubstepUsageAndApprovalIsolation(t *testing.T) {
	// [Item 8a] When substep 1 emits turn_usage BEFORE tool_complete (and before continuation_expected),
	// MarkSubstepBoundaryIfNoNativeCalls must NOT set awaitingSubstepContinuation, so substep 2's
	// sole turn_usage closes generation immediately instead of hanging 120s.
	tr := NewToolStepTracker()
	tr.NoteSubstepToolActivity()
	tr.OnUsageFrame() // substep 1 billing arrives first
	tr.MarkSubstepBoundaryIfNoNativeCalls()
	tr.MarkSubstepBoundaryIfNoNativeCalls() // continuation_expected on substep 1
	if tr.HasSeenGenerationDone() {
		t.Fatal("expected reopened substep after boundary")
	}
	tr.OnUsageFrame() // substep 2 sole turn_usage (no text_delta / message_start / turn_completed)
	if !tr.HasSeenGenerationDone() || !tr.IsGenerationDone() {
		t.Fatal("substep 2 sole turn_usage must close generation when substep 1 already consumed usage")
	}

	// [Item 8b] UI tool without turn_usage followed by substep 2 native tool_start + turn_usage.
	trUI := NewToolStepTracker()
	trUI.MarkSubstepBoundaryIfNoNativeCalls()
	trUI.NoteSubstepToolActivity() // substep 2 begins with tool_start
	trUI.AnnounceToolStart("u1", "Read")
	trUI.OnUsageFrame()
	if !trUI.IsGenerationDone() {
		t.Fatal("substep 2 turn_usage after NoteSubstepToolActivity must close generation")
	}

	// [Item 9a] AnnounceToolStart must NOT swallow sibling anonymous tool_start.
	trStart := NewToolStepTracker()
	trStart.AnnounceAnonymous("Write")
	trStart.AnnounceToolStart("tc-w2", "Write")
	if trStart.AnnouncedCount() != 2 {
		t.Fatalf("expected AnnounceToolStart to preserve sibling anonymous tool_start (count=2), got %d", trStart.AnnouncedCount())
	}

	// [Item 9b] Named MarkApproved must NOT swallow sibling anonymous permission_request or tool_start.
	trPerm := NewToolStepTracker()
	trPerm.MarkApproved("", "Bash")
	trPerm.MarkApproved("tc-b2", "Bash")
	if trPerm.AnnouncedCount() != 2 || !trPerm.HasUnfulfilledApproval() {
		t.Fatalf("expected named MarkApproved to keep sibling anon approval (count=2), got %d", trPerm.AnnouncedCount())
	}
	trPerm.RecordDispatched(tools.ParsedToolCall{ID: "tc-b2", Name: "Bash", InputJSON: json.RawMessage(`{}`)})
	if !trPerm.HasUnfulfilledApproval() {
		t.Fatal("dispatching tc-b2 must not clear sibling anonymous Bash approval")
	}

	// [Item 9c] AnnounceToolStart borrowing an anon approval restores it when named MarkApproved arrives later.
	trBorrow := NewToolStepTracker()
	trBorrow.MarkApproved("", "Bash")
	trBorrow.AnnounceToolStart("tc-b1", "Bash")
	trBorrow.MarkApproved("tc-b1", "Bash")
	if trBorrow.AnnouncedCount() != 2 {
		t.Fatalf("expected borrowed anon approval restored on late named MarkApproved (count=2), got %d", trBorrow.AnnouncedCount())
	}
	trBorrow.RecordDispatched(tools.ParsedToolCall{ID: "tc-b1", Name: "Bash", InputJSON: json.RawMessage(`{}`)})
	trBorrow.MarkGenerationDone()
	if !trBorrow.HasUnfulfilledApproval() || trBorrow.IsStepComplete() {
		t.Fatal("expected IsStepComplete()==false while restored anon approval remains unfulfilled")
	}

	// [Item 9d] Anonymous MarkApproved must NOT misclaim an incompatible named tool_start.
	trCompat := NewToolStepTracker()
	trCompat.AnnounceToolStart("tc-read", "Read")
	trCompat.MarkApproved("", "Bash")
	if trCompat.AnnouncedCount() != 2 {
		t.Fatalf("expected incompatible anon Bash approval not to claim named Read (count=2), got %d", trCompat.AnnouncedCount())
	}
	trCompat.RecordDispatched(tools.ParsedToolCall{ID: "tc-read", Name: "Read", InputJSON: json.RawMessage(`{}`)})
	trCompat.MarkGenerationDone()
	if !trCompat.HasUnfulfilledApproval() || trCompat.IsStepComplete() {
		t.Fatal("dispatching Read must not clear unfulfilled Bash approval or complete step")
	}
}
