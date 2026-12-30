package nativeoutpost

import (
	"encoding/json"
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
)

func TestV096TrackerDispatchedInvariantAndSubstepUsage(t *testing.T) {
	// [Sub1-P1-1A] Direct tool_call without prior tool_start preserves dispatchedIDs ⊆ announced.
	tr := NewToolStepTracker()
	if !tr.RecordDispatched(tools.ParsedToolCall{ID: "call_1", Name: "Read", InputJSON: json.RawMessage(`{}`)}) {
		t.Fatal("expected call_1 dispatched")
	}
	if !tr.HasAnnounced("call_1") || !tr.HasDispatchedID("call_1") {
		t.Fatalf("expected call_1 in both announced and dispatchedIDs")
	}
	tr.Announce("call_2")
	tr.MarkGenerationDone()
	if tr.IsStepComplete() {
		t.Fatal("expected step incomplete while call_2 is still announced and undispatched")
	}
	tr.RecordDispatched(tools.ParsedToolCall{ID: "call_2", Name: "Write", InputJSON: json.RawMessage(`{}`)})
	if !tr.IsStepComplete() {
		t.Fatal("expected step complete once both call_1 and call_2 are dispatched")
	}

	// [Sub1-P1-1B] Unannounce on an already-dispatched ID must NOT remove it or steal anon siblings.
	tr2 := NewToolStepTracker()
	tr2.Announce("c1")
	tr2.AnnounceAnonymous("Write")
	tr2.RecordDispatched(tools.ParsedToolCall{ID: "c1", Name: "Read", InputJSON: json.RawMessage(`{}`)})
	tr2.Unannounce("c1")
	tr2.MarkGenerationDone()
	if !tr2.HasAnnounced("c1") || !tr2.HasAnonymousAnnounced() {
		t.Fatal("Unannounce on dispatched c1 must preserve c1 and anonymous sibling")
	}
	if tr2.IsStepComplete() {
		t.Fatal("expected step incomplete while anonymous sibling remains pending")
	}

	// [Sub1-P1-2] Trailing turn_usage right after a cloud-tool substep boundary must NOT poison
	// the next substep with prematureDoneReopened=true.
	tr3 := NewToolStepTracker()
	tr3.MarkSubstepBoundaryIfNoNativeCalls()
	tr3.OnUsageFrame() // late billing frame from cloud substep 1
	if tr3.HasSeenGenerationDone() {
		t.Fatal("late usage after substep boundary must not mark step done")
	}
	tr3.NoteSubstepActivity() // substep 2 begins without message_start
	tr3.Announce("local_1")
	if tr3.HasSeenGenerationDone() {
		t.Fatal("substep 2 tool announcement after swallowed cloud usage must NOT set prematureDoneReopened")
	}
	// Single-substep premature usage (no substep boundary) MUST still converge as before.
	tr4 := NewToolStepTracker()
	tr4.OnUsageFrame()
	tr4.Announce("late_1")
	if !tr4.HasSeenGenerationDone() {
		t.Fatal("single-substep premature usage must still report HasSeenGenerationDone()==true")
	}
}
