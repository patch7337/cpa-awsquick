package nativeoutpost

import (
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
)

func TestV0917TrackerTrueFIFOAndDeterministicWildcard(t *testing.T) {
	// 1. Mixed case ("read" before "Read") must keep strict FIFO order.
	trCase := NewToolStepTracker()
	k1 := trCase.AnnounceAnonymous("read")
	k2 := trCase.AnnounceAnonymous("Read")
	trCase.MarkApproved("", "read")
	if !isAnonApprovedKey(trCase.ResolveAnonymousKey(k1)) {
		t.Fatalf("expected FIFO k1=%q upgraded before k2=%q (got k1->%q, k2->%q)",
			k1, k2, trCase.ResolveAnonymousKey(k1), trCase.ResolveAnonymousKey(k2))
	}
	if trCase.ResolveAnonymousKey(k2) != k2 {
		t.Fatalf("expected newer k2=%q to remain un-upgraded", k2)
	}

	// 2. >=10 slots starting with "z" must keep FIFO (slot 1 before slot 10).
	trMany := NewToolStepTracker()
	keys := make([]string, 12)
	for i := range keys {
		keys[i] = trMany.AnnounceAnonymous("zsh")
	}
	ok, consumed := trMany.RecordDispatchedWithConsumedAnonKey(tools.ParsedToolCall{ID: "z-1", Name: "zsh"})
	if !ok || consumed != keys[0] {
		t.Fatalf("expected FIFO consumption of keys[0]=%q, got ok=%v consumed=%q", keys[0], ok, consumed)
	}

	// 3. Different names with wildcard consume must still respect FIFO ("Write" before "Bash").
	trWild := NewToolStepTracker()
	kw := trWild.AnnounceAnonymous("Write")
	kb := trWild.AnnounceAnonymous("Bash")
	okW, consumedW := trWild.RecordDispatchedWithConsumedAnonKey(tools.ParsedToolCall{ID: "any-1", Name: ""})
	if !okW || consumedW != kw {
		t.Fatalf("expected wildcard FIFO to consume Write=%q before Bash=%q, got ok=%v consumed=%q", kw, kb, okW, consumedW)
	}

	// 4. UnannounceWildcardAnonymous deterministically removes oldest unnamed slot across 100 iterations.
	for iter := 0; iter < 100; iter++ {
		trU := NewToolStepTracker()
		u1 := trU.AnnounceAnonymous("")
		u2 := trU.AnnounceAnonymous("")
		if !trU.UnannounceWildcardAnonymous() {
			t.Fatalf("iter=%d: expected UnannounceWildcardAnonymous true", iter)
		}
		if trU.HasAnonymousStartedKey(u1) || !trU.HasAnonymousStartedKey(u2) {
			t.Fatalf("iter=%d: expected oldest u1=%q removed and u2=%q kept", iter, u1, u2)
		}
	}

	// 5. SetAnonymousKeyToolName updates active anonymous key name across upgrade links.
	trRename := NewToolStepTracker()
	orig := trRename.AnnounceAnonymous("Write")
	trRename.MarkApproved("", "Write")
	trRename.SetAnonymousKeyToolName(orig, "")
	okR, consR := trRename.RecordDispatchedWithConsumedAnonKey(tools.ParsedToolCall{ID: "r-1", Name: "Read"})
	if !okR || consR != trRename.ResolveAnonymousKey(orig) {
		t.Fatalf("expected renamed anon key to match Read, got ok=%v cons=%q want=%q", okR, consR, trRename.ResolveAnonymousKey(orig))
	}
}
