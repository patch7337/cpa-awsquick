package session

import (
	"fmt"
	"testing"
	"time"
)

func TestShadowTranscriptDeltaAndPrefixMismatch(t *testing.T) {
	mgr := NewManager()
	key := SessionKey{AuthID: "acct-1", ConversationKey: "conv-alpha"}

	// Turn 1: cold start
	msgs1 := []string{"user:hello"}
	p1 := mgr.PrepareTurn(key, msgs1, true, true)
	if p1.IsDelta || p1.AlreadyCreated || !p1.Incognito || p1.StartIndex != 0 {
		t.Fatalf("unexpected Turn 1 plan: %+v", p1)
	}
	mgr.CommitTurn(key, p1.ThreadID, append(msgs1, "assistant:hi there"))

	// Turn 2: matching prefix + new turn -> Delta!
	msgs2 := []string{"user:hello", "assistant:hi there", "user:next question"}
	p2 := mgr.PrepareTurn(key, msgs2, true, true)
	if !p2.IsDelta || !p2.AlreadyCreated || p2.ThreadID != p1.ThreadID || p2.StartIndex != 2 {
		t.Fatalf("expected delta hit on Turn 2, got %+v", p2)
	}

	// Turn 3: edited earlier message -> fresh thread, no delta!
	msgsEdited := []string{"user:CHANGED", "assistant:hi there", "user:next question", "assistant:ok", "user:third"}
	p3 := mgr.PrepareTurn(key, msgsEdited, true, true)
	if p3.IsDelta || p3.ThreadID == p1.ThreadID || p3.StartIndex != 0 || p3.DeltaMissReason != "prefix_mismatch" || p3.MismatchTurnIndex != 0 {
		t.Fatalf("expected prefix mismatch@0 to start fresh thread, got %+v", p3)
	}

	// Isolation: different AuthID gets separate thread
	keyOther := SessionKey{AuthID: "acct-2", ConversationKey: "conv-alpha"}
	pOther := mgr.PrepareTurn(keyOther, msgs2, true, true)
	if pOther.IsDelta || pOther.ThreadID == p1.ThreadID || pOther.ThreadID == p3.ThreadID {
		t.Fatalf("expected strict AuthID isolation, got %+v", pOther)
	}
}

func TestIncognitoDowngradeAndEphemeralSessionDelete(t *testing.T) {
	mgr := NewManager()
	key := SessionKey{AuthID: "acct-1", ConversationKey: "conv-inc"}

	p1 := mgr.PrepareTurn(key, []string{"user:hi"}, true, true)
	if !p1.Incognito || p1.IncognitoDowngraded {
		t.Fatalf("expected initial incognito=true, got %+v", p1)
	}
	mgr.CommitTurn(key, p1.ThreadID, []string{"user:hi", "assistant:ok"})

	pDown := mgr.DowngradeIncognito(key)
	if pDown.Incognito || !pDown.IncognitoDowngraded || pDown.ThreadID == p1.ThreadID || pDown.StartIndex != 0 {
		t.Fatalf("unexpected downgrade plan: %+v", pDown)
	}

	// Subsequent turn remembers downgrade.
	pNext := mgr.PrepareTurn(key, []string{"user:hi", "assistant:ok", "user:again"}, true, true)
	if pNext.Incognito || !pNext.IncognitoDowngraded {
		t.Fatalf("expected persisted incognito downgrade, got %+v", pNext)
	}

	// Non-reuse mode forces ShouldDeleteAfterTurn and full history.
	pEph := mgr.PrepareTurn(key, []string{"user:1", "assistant:2", "user:3"}, false, true)
	if !pEph.ShouldDeleteAfterTurn || pEph.IsDelta || pEph.StartIndex != 0 {
		t.Fatalf("expected ephemeral delete plan, got %+v", pEph)
	}
}

func TestLRUAndTTLEviction(t *testing.T) {
	mgr := NewManagerWithLimits(2, 50*time.Millisecond)
	mgr.PrepareTurn(SessionKey{AuthID: "a", ConversationKey: "1"}, []string{"u"}, true, false)
	time.Sleep(5 * time.Millisecond)
	mgr.PrepareTurn(SessionKey{AuthID: "a", ConversationKey: "2"}, []string{"u"}, true, false)
	time.Sleep(5 * time.Millisecond)
	mgr.PrepareTurn(SessionKey{AuthID: "a", ConversationKey: "3"}, []string{"u"}, true, false)
	if mgr.Len() != 2 {
		t.Fatalf("expected LRU cap 2, got %d", mgr.Len())
	}

	time.Sleep(60 * time.Millisecond)
	// Next PrepareTurn triggers expired sweep.
	mgr.PrepareTurn(SessionKey{AuthID: "b", ConversationKey: fmt.Sprintf("fresh-%d", 4)}, []string{"u"}, true, false)
	if mgr.Len() != 1 {
		t.Fatalf("expected expired entries evicted leaving 1, got %d", mgr.Len())
	}
}

func TestToolsSignatureTrackingAndUncommittedReset(t *testing.T) {
	mgr := NewManager()
	key := SessionKey{AuthID: "acct-1", ConversationKey: "conv-tools"}

	p1 := mgr.PrepareTurnWithTools(key, []string{"user:1"}, true, true, "hash-A")
	mgr.MarkThreadCreated(key, p1.ThreadID)
	// Uncommitted initial failure should rotate ThreadID cleanly while preserving incognito state.
	_ = mgr.DowngradeIncognito(key)
	pReset := mgr.ResetUncommittedThread(key)
	if pReset.ThreadID == p1.ThreadID || !pReset.IncognitoDowngraded || pReset.Incognito || pReset.IsDelta {
		t.Fatalf("unexpected uncommitted reset plan: %+v", pReset)
	}
	mgr.CommitTurnWithTools(key, pReset.ThreadID, []string{"user:1", "assistant:ok"}, "hash-A")

	p2 := mgr.PrepareTurnWithTools(key, []string{"user:1", "assistant:ok", "user:2"}, true, true, "hash-A")
	if !p2.IsDelta || !p2.ToolsUnchanged {
		t.Fatalf("expected IsDelta + ToolsUnchanged on matching tools hash, got %+v", p2)
	}

	p3 := mgr.PrepareTurnWithTools(key, []string{"user:1", "assistant:ok", "user:2"}, true, true, "hash-B")
	if !p3.IsDelta || p3.ToolsUnchanged {
		t.Fatalf("expected ToolsUnchanged=false when dynamic tools changed, got %+v", p3)
	}

	// System prompt hash change preserves delta reuse while flagging SystemChanged=true.
	keySys := SessionKey{AuthID: "acct-1", ConversationKey: "conv-sys"}
	sysHashA := ComputeTextHash("inline\x00SysA")
	sysHashB := ComputeTextHash("inline\x00SysB")
	ps1 := mgr.PrepareTurnWithContext(keySys, []string{"user:1"}, true, false, "hash-A", sysHashA)
	mgr.CommitTurnWithContext(keySys, ps1.ThreadID, []string{"user:1", "assistant:ok"}, "hash-A", sysHashA)

	ps2 := mgr.PrepareTurnWithContext(keySys, []string{"user:1", "assistant:ok", "user:2"}, true, false, "hash-A", sysHashA)
	if !ps2.IsDelta || ps2.ThreadID != ps1.ThreadID || ps2.StartIndex != 2 || ps2.SystemChanged {
		t.Fatalf("expected delta hit with SystemChanged=false when system hash matches, got %+v", ps2)
	}

	ps3 := mgr.PrepareTurnWithContext(keySys, []string{"user:1", "assistant:ok", "user:2"}, true, false, "hash-A", sysHashB)
	if !ps3.IsDelta || ps3.ThreadID != ps1.ThreadID || ps3.StartIndex != 2 || !ps3.SystemChanged || !ps3.ToolsUnchanged {
		t.Fatalf("expected system prompt change to keep delta reuse and set SystemChanged=true, got %+v", ps3)
	}
}

func TestCommitTurnWithVariantsAllowsThinkingDowngradedToText(t *testing.T) {
	mgr := NewManager()
	key := SessionKey{AuthID: "acct-1", ConversationKey: "conv-pi-ai"}

	// Turn 1: initial user prompt
	p1 := mgr.PrepareTurnWithContext(key, []string{"user:text:read calc.py"}, true, false, "tools-1", "sys-1")
	if p1.IsDelta {
		t.Fatalf("expected new session on Turn 1, got %+v", p1)
	}
	primaryAsst1 := `assistant:tool_use:toolu_1:read:{"file_path":"calc.py"}`
	downgradedAsst1 := `assistant:text:Let me inspect calc.py|tool_use:toolu_1:read:{"file_path":"calc.py"}`
	mgr.CommitTurnWithVariants(key, p1.ThreadID, []string{"user:text:read calc.py", primaryAsst1}, []string{downgradedAsst1}, "tools-1", "sys-1")

	// Turn 2: client downgraded unsigned thinking into a text block -> must STILL hit delta!
	msgs2 := []string{"user:text:read calc.py", downgradedAsst1, "user:tool_result:toolu_1:false:text:def foo(): pass"}
	p2 := mgr.PrepareTurnWithContext(key, msgs2, true, false, "tools-1", "sys-1")
	if !p2.IsDelta || p2.ThreadID != p1.ThreadID || p2.StartIndex != 2 {
		t.Fatalf("expected delta hit when client echoes downgraded thinking-as-text variant, got %+v", p2)
	}

	// Commit Turn 2 preserving client's echoed msgs2 plus new Turn 2 assistant variants.
	primaryAsst2 := `assistant:text:Fixed.`
	downgradedAsst2 := `assistant:text:Everything looks good|text:Fixed.`
	mgr.CommitTurnWithVariants(key, p2.ThreadID, append(msgs2, primaryAsst2), []string{downgradedAsst2}, "tools-1", "sys-1")

	// Turn 3: client echoes msgs2 (with downgradedAsst1) AND downgradedAsst2 -> still hits delta!
	msgs3 := append(append([]string(nil), msgs2...), downgradedAsst2, "user:text:thanks")
	p3 := mgr.PrepareTurnWithContext(key, msgs3, true, false, "tools-1", "sys-1")
	if !p3.IsDelta || p3.ThreadID != p1.ThreadID || p3.StartIndex != 4 {
		t.Fatalf("expected Turn 3 delta hit across multi-turn downgraded variants, got %+v", p3)
	}

	// Genuine user edit on earlier turn must still trigger prefix_mismatch@0.
	msgsEdited := append([]string(nil), msgs3...)
	msgsEdited[0] = "user:text:EDITED PROMPT"
	pEdit := mgr.PrepareTurnWithContext(key, msgsEdited, true, false, "tools-1", "sys-1")
	if pEdit.IsDelta || pEdit.DeltaMissReason != "prefix_mismatch" || pEdit.MismatchTurnIndex != 0 {
		t.Fatalf("expected prefix_mismatch@0 on edited history, got %+v", pEdit)
	}
}

func TestCommitTurnWithVariantsPreservesHistoricalAltsAcrossFiveTurnsAndResetForNewSession(t *testing.T) {
	mgr := NewManager()
	key := SessionKey{AuthID: "acct-1", ConversationKey: "conv-5turn"}

	// Turn 1
	p1 := mgr.PrepareTurnWithContext(key, []string{"u1"}, true, false, "t1", "s1")
	mgr.CommitTurnWithVariants(key, p1.ThreadID, []string{"u1", "a1_primary"}, []string{"a1_alt"}, "t1", "s1")

	// Turn 2 echoes primary a1_primary
	p2 := mgr.PrepareTurnWithContext(key, []string{"u1", "a1_primary", "u2"}, true, false, "t1", "s1")
	if !p2.IsDelta || p2.ThreadID != p1.ThreadID || p2.StartIndex != 2 {
		t.Fatalf("Turn 2 expected delta, got %+v", p2)
	}
	mgr.CommitTurnWithVariants(key, p2.ThreadID, []string{"u1", "a1_primary", "u2", "a2_primary"}, []string{"a2_alt"}, "t1", "s1")

	// Turn 3 echoes a2_alt (variant of turn 3) while still keeping a1_primary
	p3 := mgr.PrepareTurnWithContext(key, []string{"u1", "a1_primary", "u2", "a2_alt", "u3"}, true, false, "t1", "s1")
	if !p3.IsDelta || p3.ThreadID != p1.ThreadID || p3.StartIndex != 4 {
		t.Fatalf("Turn 3 expected delta with a2_alt, got %+v", p3)
	}
	mgr.CommitTurnWithVariants(key, p3.ThreadID, []string{"u1", "a1_primary", "u2", "a2_alt", "u3", "a3_primary"}, []string{"a3_alt"}, "t1", "s1")

	// Turn 4 switches historical turn 1 to a1_alt AND historical turn 3 back to a2_primary AND turn 5 to a3_alt!
	// Previously in v0.4.x CommitTurnWithVariants wiped alts[0..lastIdx-1], causing prefix_mismatch@turn=1/3!
	msgs4 := []string{"u1", "a1_alt", "u2", "a2_primary", "u3", "a3_alt", "u4"}
	p4 := mgr.PrepareTurnWithContext(key, msgs4, true, false, "t1", "s1")
	if !p4.IsDelta || p4.ThreadID != p1.ThreadID || p4.StartIndex != 6 {
		t.Fatalf("Turn 4 expected delta preserving historical alts across 4 turns, got %+v", p4)
	}
	mgr.CommitTurnWithVariants(key, p4.ThreadID, append(msgs4, "a4_primary"), []string{"a4_alt"}, "t1", "s1")

	// Turn 5 still hits delta with original primary hashes
	msgs5 := []string{"u1", "a1_primary", "u2", "a2_alt", "u3", "a3_primary", "u4", "a4_alt", "u5"}
	p5 := mgr.PrepareTurnWithContext(key, msgs5, true, false, "t1", "s1")
	if !p5.IsDelta || p5.ThreadID != p1.ThreadID || p5.StartIndex != 8 {
		t.Fatalf("Turn 5 expected delta preserving all historical variants, got %+v", p5)
	}

	// ResetForNewSession rotates thread ID and resets StartIndex=0 for transparent full-history replay.
	pReset := mgr.ResetForNewSession(key, true, false)
	if pReset.IsDelta || pReset.AlreadyCreated || pReset.StartIndex != 0 || pReset.ThreadID == p1.ThreadID || pReset.DeltaMissReason != "session_not_found_reset" {
		t.Fatalf("unexpected ResetForNewSession plan: %+v", pReset)
	}
}

func TestPhaseAHasAttachmentsClearedOnAllThreadResets(t *testing.T) {
	mgr := NewManager()
	key := SessionKey{AuthID: "acct-att", ConversationKey: "conv-att"}

	p1 := mgr.PrepareTurnWithContext(key, []string{"u1"}, true, true, "t1", "s1")
	mgr.CommitTurn(key, p1.ThreadID, []string{"u1", "a1"})
	mgr.MarkThreadHasAttachments(key, p1.ThreadID)

	p2 := mgr.PrepareTurnWithContext(key, []string{"u1", "a1", "u2"}, true, true, "t1", "s1")
	if !p2.HasThreadAttachments {
		t.Fatal("expected HasThreadAttachments=true before reset")
	}

	// 1. DowngradeIncognito must clear HasAttachments.
	pDown := mgr.DowngradeIncognito(key)
	if pDown.HasThreadAttachments {
		t.Fatal("DowngradeIncognito returned HasThreadAttachments=true")
	}
	pAfterDown := mgr.PrepareTurnWithContext(key, []string{"u1"}, true, true, "t1", "s1")
	if pAfterDown.HasThreadAttachments {
		t.Fatal("session still retained HasAttachments=true after DowngradeIncognito")
	}

	// 2. ResetForNewSession must clear HasAttachments.
	mgr.CommitTurn(key, pDown.ThreadID, []string{"u1", "a1"})
	mgr.MarkThreadHasAttachments(key, pDown.ThreadID)
	pNew := mgr.ResetForNewSession(key, true, false)
	if pNew.HasThreadAttachments {
		t.Fatal("ResetForNewSession returned HasThreadAttachments=true")
	}
	pAfterNew := mgr.PrepareTurnWithContext(key, []string{"u1"}, true, false, "t1", "s1")
	if pAfterNew.HasThreadAttachments {
		t.Fatal("session still retained HasAttachments=true after ResetForNewSession")
	}
}
