package session

import "testing"

func TestV061EditMessageBranchMatchingAndPrivacyGuard(t *testing.T) {
	mgr := NewManager()

	// 1. Explicit conversation key allows even Turn-1 edit_message branching.
	expKey := SessionKey{AuthID: "acct-1", ConversationKey: "hdr:conv-explicit-1"}
	p1 := mgr.PrepareTurnWithContext(expKey, []string{"user:text:hello v1"}, true, false, "th1", "sh1")
	mgr.MarkThreadCreated(expKey, p1.ThreadID)
	mgr.CommitTurnWithMetadata(expKey, p1.ThreadID, []string{"user:text:hello v1", "assistant:text:hi"}, nil, "th1", "sh1", "msg-turn-1")

	pEdit := mgr.PrepareTurnWithContext(expKey, []string{"user:text:hello v2"}, true, false, "th1", "sh1")
	if !pEdit.IsEditBranch || pEdit.EditOriginalMessageID != "msg-turn-1" || pEdit.ThreadID != p1.ThreadID || pEdit.StartIndex != 0 {
		t.Fatalf("expected explicit key Turn-1 edit branch, got %+v", pEdit)
	}

	// 2. Non-explicit fingerprint key blocks Turn-1 edit (privacy guard), but permits Turn-2+ edit (EditPrefixCount >= 2).
	fpKey := SessionKey{AuthID: "acct-1", ConversationKey: "fp:abcdef123456"}
	fp1 := mgr.PrepareTurnWithContext(fpKey, []string{"user:text:q1"}, true, false, "th1", "sh1")
	mgr.MarkThreadCreated(fpKey, fp1.ThreadID)
	mgr.CommitTurnWithMetadata(fpKey, fp1.ThreadID, []string{"user:text:q1", "assistant:text:a1"}, nil, "th1", "sh1", "msg-fp-1")

	// Editing Turn 1 on non-explicit key MUST NOT branch (must reset cleanly).
	fpEdit1 := mgr.PrepareTurnWithContext(fpKey, []string{"user:text:q1-edited"}, true, false, "th1", "sh1")
	if fpEdit1.IsEditBranch || fpEdit1.ThreadID == fp1.ThreadID {
		t.Fatalf("privacy guard must reject Turn-1 edit branch on non-explicit key, got %+v", fpEdit1)
	}

	// Commit Turn 1 + Turn 2 on the fresh thread, then edit Turn 2 -> MUST branch cleanly!
	mgr.MarkThreadCreated(fpKey, fpEdit1.ThreadID)
	mgr.CommitTurnWithMetadata(fpKey, fpEdit1.ThreadID, []string{"user:text:q1-edited", "assistant:text:a1"}, nil, "th1", "sh1", "msg-fp-2a")
	mgr.CommitTurnWithMetadata(fpKey, fpEdit1.ThreadID, []string{"user:text:q1-edited", "assistant:text:a1", "user:text:q2", "assistant:text:a2"}, nil, "th1", "sh1", "msg-fp-2b")

	fpEdit2 := mgr.PrepareTurnWithContext(fpKey, []string{"user:text:q1-edited", "assistant:text:a1", "user:text:q2-edited"}, true, false, "th1", "sh1")
	if !fpEdit2.IsEditBranch || fpEdit2.EditOriginalMessageID != "msg-fp-2b" || fpEdit2.StartIndex != 2 || fpEdit2.ThreadID != fpEdit1.ThreadID {
		t.Fatalf("expected Turn-2 edit branch on non-explicit key with >=2 prior turns, got %+v", fpEdit2)
	}

	// 3. Changing toolsHash on an edit_message branch is permitted (P0-3) and forces full
	// tool-spec re-injection (ToolsUnchanged=false, NeedsToolSpecRefresh=true) without losing state.
	fpToolsChanged := mgr.PrepareTurnWithContext(fpKey, []string{"user:text:q1-edited", "assistant:text:a1", "user:text:q2-edited2"}, true, false, "th2-new", "sh1")
	if !fpToolsChanged.IsEditBranch || fpToolsChanged.ToolsUnchanged || !fpToolsChanged.NeedsToolSpecRefresh || fpToolsChanged.SystemChanged {
		t.Fatalf("expected toolsHash change on edit branch to keep branch and force tool refresh, got %+v", fpToolsChanged)
	}
}
