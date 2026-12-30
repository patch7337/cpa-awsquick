package claude

import (
	"strings"

	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
)

// canSendEditMessage reports whether the planned edit branch can be delivered as one native
// edit_message frame. edit_message replaces exactly one upstream message, so multi-part prompts
// (intermediate chunks would be appended) and Gateway CBOR accounts (no edit_message frame) are
// not eligible and must fall back to a fresh-thread full replay.
func canSendEditMessage(plan session.AcquirePlan, parts []string, isGateway bool) bool {
	if !plan.IsEditBranch || strings.TrimSpace(plan.EditOriginalMessageID) == "" {
		return false
	}
	return editAnchorEligible(parts, isGateway)
}

// editAnchorEligible reports whether a just-sent turn may be recorded as a future edit_message
// anchor: it must have been delivered as a single frame on a non-Gateway account.
func editAnchorEligible(parts []string, isGateway bool) bool {
	return !isGateway && len(parts) == 1
}

// editAnchorEligibleForTurn additionally requires that the single frame carried exactly
// one new conversation turn (preventing cold-start merged multi-turn replays from being
// overwritten by a subsequent single-turn edit_message).
func editAnchorEligibleForTurn(parts []string, isGateway bool, deltaTurnCount int) bool {
	return editAnchorEligible(parts, isGateway) && deltaTurnCount == 1
}
