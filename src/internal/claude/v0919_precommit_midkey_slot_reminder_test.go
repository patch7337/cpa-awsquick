package claude

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/nativeoutpost"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
)

func TestV0919PrecommitMidKeyExactSlotAndFencedReminder(t *testing.T) {
	// [Auditor 2 #1 P1] Mid-key split object closing tails MUST block coalescing.
	for _, tail := range []string{`ath":"a.md","content":"1"}`, `a":1}]}`} {
		if canCoalesceIncompleteDelta(tail, `{"next":1}`) {
			t.Fatalf("P1: expected mid-key closing tail %q to block coalescing", tail)
		}
	}
	if !canCoalesceIncompleteDelta(`{"file_path":"/tmp/a.md"`, `,"content":"ok"}`) {
		t.Fatal("P1: expected genuine incomplete object prefix to allow coalescing")
	}

	// [Auditor 2 #2 P1] Exact toolName slot MUST win over earlier wildcard "" slot.
	decls := []tools.ToolDecl{
		{Name: "Read", InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}`)},
		{Name: "Write", InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"},"content":{"type":"string"}},"required":["file_path","content"]}`)},
	}
	reg := nativeoutpost.NewToolRegistry(decls, "dev-v0919", "", 0)
	wireWrite := ""
	for n := range reg.RegisteredModelToolNames() {
		if reg.ResolveClientName(n) == "Write" {
			wireWrite = n
			break
		}
	}
	if wireWrite == "" {
		t.Fatal("failed to find wireWrite tool name")
	}

	prep := &preparedNativeAttempt{
		reg:         reg,
		stepTracker: nativeoutpost.NewToolStepTracker(),
	}
	kAnon := prep.stepTracker.AnnounceAnonymous("")
	kWrite := prep.stepTracker.AnnounceAnonymous("Write")
	prep.anonNativePendingSlots = []anonNativePendingSlot{
		{trackerKey: kAnon, toolName: "", startSeq: 1},
		{trackerKey: kWrite, toolName: "write", startSeq: 2},
	}

	// Complete object carrying nested Write name MUST mark slot 1, leaving slot 0 untouched.
	prep.noteUnambiguousAnonNativeArgFrame(
		map[string]any{"tool_name": wireWrite},
		json.RawMessage(`{"tool_name":"`+wireWrite+`","arguments":{"file_path":"a.md","content":"1"}}`),
	)
	if prep.anonNativePendingSlots[0].sawUnambiguous || !prep.anonNativePendingSlots[1].sawUnambiguous {
		t.Fatalf("P1: complete obj with nested Write picked wrong slot: %+v", prep.anonNativePendingSlots)
	}

	// Prefix delta carrying nested Write name MUST also prefer exact slot 1 over wildcard slot 0.
	prep.anonNativePendingSlots[0].sawUnambiguous = false
	prep.anonNativePendingSlots[1].sawUnambiguous = false
	prep.noteUnambiguousAnonNativeArgFrame(
		map[string]any{"tool_name": wireWrite},
		json.RawMessage(`{"tool_name":"`+wireWrite+`","delta":"{\"file_path\":\"b.md\""}`),
	)
	if prep.anonNativePendingSlots[0].unambiguousDelta != "" || prep.anonNativePendingSlots[1].unambiguousDelta == "" {
		t.Fatalf("P1: delta with nested Write picked wrong slot: %+v", prep.anonNativePendingSlots)
	}

	// [Auditor 2 #3 P2] removeSlot preserving an approved concrete key MUST sync slot.toolName.
	prepSync := &preparedNativeAttempt{stepTracker: nativeoutpost.NewToolStepTracker()}
	prepSync.stepTracker.MarkApproved("", "Write")
	prepSync.stepTracker.MarkApproved("", "Write")
	s0 := prepSync.stepTracker.AnnounceAnonymous("")
	s1 := prepSync.stepTracker.AnnounceAnonymous("Write")
	prepSync.anonNativePendingSlots = []anonNativePendingSlot{
		{trackerKey: s0, toolName: "", startSeq: 1},
		{trackerKey: s1, toolName: "write", startSeq: 2},
	}
	_, consW := prepSync.stepTracker.RecordDispatchedWithConsumedAnonKey(tools.ParsedToolCall{ID: "w-1", Name: "Write"})
	prepSync.consumeMatchingAmbiguousArgFrames("Write", json.RawMessage(`{"file_path":"a.md","content":"1"}`), consW)
	if len(prepSync.anonNativePendingSlots) != 1 || prepSync.anonNativePendingSlots[0].toolName != "write" {
		t.Fatalf("P2: expected surviving slot toolName synced to 'write', got %+v", prepSync.anonNativePendingSlots)
	}

	// [Auditor 2 #6 P2] splitLargeSystemReminders skips fenced literal </system-reminder>.
	fencedBlock := "```xml\n</system-reminder>\n```\n"
	largeReminder := "<system-reminder>\n" + fencedBlock + strings.Repeat("rule line\n", 140) + "</system-reminder>"
	msg := "user task\n" + largeReminder + "\n" + strings.Repeat("context ", 360)
	rems, rem := splitLargeSystemReminders(msg)
	if len(rems) != 1 {
		t.Fatalf("P2: expected 1 extracted reminder, got %d", len(rems))
	}
	if !strings.Contains(rems[0], "```xml\n</system-reminder>\n```") || !strings.HasSuffix(rems[0], "</system-reminder>") {
		t.Fatalf("P2: reminder truncated at fenced close tag: %q", rems[0][:min(len(rems[0]), 120)])
	}
	if strings.Contains(rem, "rule line") {
		t.Fatalf("P2: reminder body leaked into remainder: %q", rem[:min(len(rem), 120)])
	}
}
