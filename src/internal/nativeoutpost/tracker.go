package nativeoutpost

import (
	"fmt"
	"sort"
	"strings"

	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
)

// QuickworkMetadata carries ownership identifiers extracted from inbound `tool_call` payloads.
type QuickworkMetadata struct {
	OffloadSessionID string
	OutpostID        string
}

func readQuickworkFields(container map[string]any) QuickworkMetadata {
	if container == nil {
		return QuickworkMetadata{}
	}
	qw := parseJSONObjectAny(container["_quickwork"])
	if qw == nil {
		return QuickworkMetadata{}
	}
	return QuickworkMetadata{
		OffloadSessionID: firstStr(qw, "offload_session_id", "offloadSessionId"),
		OutpostID:        firstStr(qw, "outpost_id", "outpostId"),
	}
}

// ExtractQuickworkMetadata inspects `arguments`, `params`, `input`, `parameters`, and top-level
// `_quickwork` (supporting both JSON objects and stringified JSON) to verify tool_call ownership.
func ExtractQuickworkMetadata(payload map[string]any) QuickworkMetadata {
	var meta QuickworkMetadata
	absorb := func(m QuickworkMetadata) {
		if meta.OffloadSessionID == "" && m.OffloadSessionID != "" {
			meta.OffloadSessionID = m.OffloadSessionID
		}
		if meta.OutpostID == "" && m.OutpostID != "" {
			meta.OutpostID = m.OutpostID
		}
	}
	var inspect func(raw any, depth int)
	inspect = func(raw any, depth int) {
		obj := parseJSONObjectAny(raw)
		if obj == nil {
			return
		}
		absorb(readQuickworkFields(obj))
		if depth >= 2 {
			return
		}
		for _, subKey := range []string{"params", "arguments", "input", "parameters"} {
			if v, ok := obj[subKey]; ok {
				inspect(v, depth+1)
			}
		}
	}

	for _, k := range []string{"arguments", "params", "input", "parameters"} {
		inspect(payload[k], 0)
	}
	absorb(readQuickworkFields(payload))
	if meta.OffloadSessionID == "" {
		meta.OffloadSessionID = firstStr(payload, "offload_session_id", "offloadSessionId")
	}
	if meta.OutpostID == "" {
		meta.OutpostID = firstStr(payload, "outpost_id", "outpostId")
	}
	return meta
}

type PreloadSkillStatus int

const (
	PreloadPending PreloadSkillStatus = iota
	PreloadConfirmed
	PreloadFailed
)

// PreloadSkillWatcher watches for AWS Quick's `aqe_preload_complete` acknowledgement on cold
// native outpost turns before any model output starts.
type PreloadSkillWatcher struct {
	enabled       bool
	expectedSkill string
	status        PreloadSkillStatus
}

func NewPreloadSkillWatcher(enabled bool, expectedSkill string) *PreloadSkillWatcher {
	if strings.TrimSpace(expectedSkill) == "" {
		expectedSkill = "client_tools"
	}
	st := PreloadConfirmed
	if enabled {
		st = PreloadPending
	}
	return &PreloadSkillWatcher{
		enabled:       enabled,
		expectedSkill: expectedSkill,
		status:        st,
	}
}

func (w *PreloadSkillWatcher) IsPending() bool {
	return w != nil && w.status == PreloadPending
}

func (w *PreloadSkillWatcher) Status() PreloadSkillStatus {
	if w == nil {
		return PreloadConfirmed
	}
	return w.status
}

// Confirm marks the expected skill as confirmed (e.g. when a verified native outpost tool
// already fired cleanly even if upstream delayed or omitted `aqe_preload_complete`).
func (w *PreloadSkillWatcher) Confirm() {
	if w == nil || !w.enabled {
		return
	}
	if w.status == PreloadPending {
		w.status = PreloadConfirmed
	}
}

func (w *PreloadSkillWatcher) OnFrame(frameType string, payload map[string]any) PreloadSkillStatus {
	if w == nil || !w.enabled || w.status != PreloadPending {
		return w.Status()
	}
	norm := strings.ToLower(strings.TrimSpace(frameType))
	if norm == "aqe_preload_complete" {
		skill := firstStr(payload, "skill", "skill_name", "skillName")
		if skill == "" || skill == w.expectedSkill {
			if okVal, exists := payload["success"].(bool); exists {
				if okVal {
					w.status = PreloadConfirmed
					return PreloadConfirmed
				}
				w.status = PreloadFailed
				return PreloadFailed
			}
			// If AWS Quick omits `success` on `aqe_preload_complete`, treat as confirmed unless
			// an explicit error/failed status is signaled.
			stStr := strings.ToLower(firstStr(payload, "status", "result"))
			if firstStr(payload, "error", "error_message") != "" || stStr == "error" || stStr == "failed" || stStr == "failure" {
				w.status = PreloadFailed
				return PreloadFailed
			}
			w.status = PreloadConfirmed
			return PreloadConfirmed
		}
		return PreloadPending
	}
	switch norm {
	case "text_delta", "content_block_delta",
		"thinking_delta", "thought_delta", "reasoning_delta",
		"tool_start", "tool_arguments", "tool_arguments_edited", "tool_call_update", "tool_call",
		"text_complete", "message_complete",
		"turn_completed", "turn_ended", "turn_complete", "done":
		w.status = PreloadFailed
		return PreloadFailed
	}
	return PreloadPending
}

// ToolStepTracker coordinates parallel native client tool-call collection within one generation step.
type ToolStepTracker struct {
	announced                    map[string]struct{}
	announcedNames               map[string]string
	anonClaimedNamed             map[string]string
	anonApprovedStarted          map[string]bool
	upgradedAnonKeys             map[string]string
	unkeyedApproved              map[string]int
	anonSeq                      int
	approvedIDs                  map[string]struct{}
	approvedAnon                 int
	dispatched                   []tools.ParsedToolCall
	dispatchedIDs                map[string]struct{}
	uncreditedDispatched         map[string]int
	uncreditedWildcardDispatched int
	open                         bool
	genDoneBeforeCalls           bool
	prematureDoneReopened        bool
	awaitingSubstepContinuation  bool
	substepUsageConsumed         bool
}

func NewToolStepTracker() *ToolStepTracker {
	return &ToolStepTracker{
		announced:            make(map[string]struct{}),
		announcedNames:       make(map[string]string),
		anonClaimedNamed:     make(map[string]string),
		anonApprovedStarted:  make(map[string]bool),
		upgradedAnonKeys:     make(map[string]string),
		unkeyedApproved:      make(map[string]int),
		approvedIDs:          make(map[string]struct{}),
		dispatchedIDs:        make(map[string]struct{}),
		uncreditedDispatched: make(map[string]int),
		open:                 true,
	}
}

const (
	anonStartPrefix    = "__anon_start_"
	anonApprovedPrefix = "__anon_approved_"
)

func isAnonKey(k string) bool {
	return strings.HasPrefix(k, "__anon_")
}

func isAnonApprovedKey(k string) bool {
	return strings.HasPrefix(k, anonApprovedPrefix)
}

func isAnonStartKey(k string) bool {
	return strings.HasPrefix(k, anonStartPrefix)
}

func normTrackerName(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

func namesCompatible(slotName, wantName string) bool {
	if slotName == "" || wantName == "" {
		return true
	}
	return slotName == wantName
}

func (t *ToolStepTracker) ensureMaps() {
	if t.announced == nil {
		t.announced = make(map[string]struct{})
	}
	if t.announcedNames == nil {
		t.announcedNames = make(map[string]string)
	}
	if t.anonClaimedNamed == nil {
		t.anonClaimedNamed = make(map[string]string)
	}
	if t.anonApprovedStarted == nil {
		t.anonApprovedStarted = make(map[string]bool)
	}
	if t.upgradedAnonKeys == nil {
		t.upgradedAnonKeys = make(map[string]string)
	}
	if t.unkeyedApproved == nil {
		t.unkeyedApproved = make(map[string]int)
	}
	if t.approvedIDs == nil {
		t.approvedIDs = make(map[string]struct{})
	}
	if t.dispatchedIDs == nil {
		t.dispatchedIDs = make(map[string]struct{})
	}
	if t.uncreditedDispatched == nil {
		t.uncreditedDispatched = make(map[string]int)
	}
}

func (t *ToolStepTracker) makeAnonKey(prefix, actionClean string) string {
	t.anonSeq++
	return fmt.Sprintf("%s%012d_%s", prefix, t.anonSeq, normTrackerName(actionClean))
}

func (t *ToolStepTracker) addAnonApprovedKey(actionClean string) {
	t.addAnonApprovedKeyWithStart(actionClean, false)
}

func (t *ToolStepTracker) addAnonApprovedKeyWithStart(actionClean string, started bool) string {
	t.ensureMaps()
	key := t.makeAnonKey(anonApprovedPrefix, actionClean)
	t.announced[key] = struct{}{}
	t.announcedNames[key] = normTrackerName(actionClean)
	if started {
		t.anonApprovedStarted[key] = true
	}
	t.approvedAnon++
	return key
}

func (t *ToolStepTracker) freeCompatibleNamedSlots(normAction string) int {
	exactFree := make(map[string]int)
	wildFree := 0
	for k := range t.announced {
		if isAnonKey(k) {
			continue
		}
		if _, d := t.dispatchedIDs[k]; d {
			continue
		}
		if _, a := t.approvedIDs[k]; a {
			continue
		}
		if name := t.announcedNames[k]; name == "" {
			wildFree++
		} else {
			exactFree[name]++
		}
	}
	uNames := make([]string, 0, len(t.unkeyedApproved))
	for uName, uCnt := range t.unkeyedApproved {
		if uName != "" && uCnt > 0 {
			uNames = append(uNames, uName)
		}
	}
	sort.Strings(uNames)
	for _, uName := range uNames {
		uCnt := t.unkeyedApproved[uName]
		useExact := uCnt
		if useExact > exactFree[uName] {
			useExact = exactFree[uName]
		}
		exactFree[uName] -= useExact
		if rem := uCnt - useExact; rem > 0 {
			wildFree -= rem
			if wildFree < 0 {
				wildFree = 0
			}
		}
	}
	if wCnt := t.unkeyedApproved[""]; wCnt > 0 {
		// Consume exact-named open slots first (preferring names other than normAction, then normAction)
		// before wildFree so wildcard approvals preserve wildcard slots for incompatible named requests.
		rem := wCnt
		otherNames := make([]string, 0, len(exactFree))
		for name := range exactFree {
			if name != normAction {
				otherNames = append(otherNames, name)
			}
		}
		sort.Strings(otherNames)
		for _, name := range otherNames {
			if rem <= 0 {
				break
			}
			cnt := exactFree[name]
			use := rem
			if use > cnt {
				use = cnt
			}
			exactFree[name] = cnt - use
			rem -= use
		}
		if rem > 0 && normAction != "" && exactFree[normAction] > 0 {
			use := rem
			if use > exactFree[normAction] {
				use = exactFree[normAction]
			}
			exactFree[normAction] -= use
			rem -= use
		}
		if rem > 0 {
			wildFree -= rem
			if wildFree < 0 {
				wildFree = 0
			}
		}
	}
	if normAction == "" {
		total := wildFree
		for _, cnt := range exactFree {
			total += cnt
		}
		return total
	}
	return exactFree[normAction] + wildFree
}

func (t *ToolStepTracker) reconcileUnkeyedApproved() {
	exactNamed := make(map[string]int)
	wildcardNamed := 0
	for k := range t.announced {
		if isAnonKey(k) {
			continue
		}
		if _, d := t.dispatchedIDs[k]; d {
			continue
		}
		if _, a := t.approvedIDs[k]; a {
			continue
		}
		if name := t.announcedNames[k]; name == "" {
			wildcardNamed++
		} else {
			exactNamed[name]++
		}
	}
	names := make([]string, 0, len(t.unkeyedApproved))
	for name := range t.unkeyedApproved {
		if name != "" {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	for _, uName := range names {
		uCnt := t.unkeyedApproved[uName]
		availExact := exactNamed[uName]
		useExact := uCnt
		if useExact > availExact {
			useExact = availExact
		}
		exactNamed[uName] -= useExact
		useWild := uCnt - useExact
		if useWild > wildcardNamed {
			useWild = wildcardNamed
		}
		wildcardNamed -= useWild
		keep := useExact + useWild
		if keep <= 0 {
			delete(t.unkeyedApproved, uName)
		} else {
			t.unkeyedApproved[uName] = keep
		}
	}
	spareExact := 0
	for _, cnt := range exactNamed {
		spareExact += cnt
	}
	if wCnt := t.unkeyedApproved[""]; wCnt > 0 {
		maxW := wildcardNamed + spareExact
		if wCnt > maxW {
			wCnt = maxW
		}
		if wCnt <= 0 {
			delete(t.unkeyedApproved, "")
		} else {
			t.unkeyedApproved[""] = wCnt
		}
	}
	t.clampUncreditedDispatched()
}

func (t *ToolStepTracker) clampUncreditedDispatched() {
	for k, cnt := range t.uncreditedDispatched {
		maxKeep := t.unkeyedApproved[k]
		if cnt > maxKeep {
			if maxKeep <= 0 {
				delete(t.uncreditedDispatched, k)
			} else {
				t.uncreditedDispatched[k] = maxKeep
			}
		}
	}
	if t.uncreditedWildcardDispatched > t.unkeyedApproved[""] {
		t.uncreditedWildcardDispatched = t.unkeyedApproved[""]
	}
	if t.uncreditedWildcardDispatched < 0 {
		t.uncreditedWildcardDispatched = 0
	}
}

func (t *ToolStepTracker) pickAnonKeyDeterministic(wantName string, matchFn func(k string) bool) string {
	normWant := normTrackerName(wantName)
	bestExact := ""
	bestAny := ""
	for k := range t.announced {
		if !matchFn(k) || !namesCompatible(t.announcedNames[k], normWant) {
			continue
		}
		if t.announcedNames[k] == normWant {
			if bestExact == "" || k < bestExact {
				bestExact = k
			}
		} else if bestAny == "" || k < bestAny {
			bestAny = k
		}
	}
	if bestExact != "" {
		return bestExact
	}
	return bestAny
}

func (t *ToolStepTracker) consumeOneAnonymousForName(wantName string, allowAnonApproved bool, allowAnonStart bool) (consumed bool, wasApproved bool, claimedName string, consumedKey string) {
	if allowAnonApproved {
		if k := t.pickAnonKeyDeterministic(wantName, isAnonApprovedKey); k != "" {
			name := t.announcedNames[k]
			delete(t.announced, k)
			delete(t.announcedNames, k)
			delete(t.anonApprovedStarted, k)
			if t.approvedAnon > 0 {
				t.approvedAnon--
			}
			return true, true, name, k
		}
	}
	if allowAnonStart {
		if k := t.pickAnonKeyDeterministic(wantName, isAnonStartKey); k != "" {
			name := t.announcedNames[k]
			delete(t.announced, k)
			delete(t.announcedNames, k)
			return true, false, name, k
		}
	}
	return false, false, "", ""
}

func (t *ToolStepTracker) countOpenExactAndWildcardSlots() (exactNamed map[string]int, wildcardNamed int) {
	exactNamed = make(map[string]int)
	for k := range t.announced {
		if isAnonKey(k) {
			continue
		}
		if _, d := t.dispatchedIDs[k]; d {
			continue
		}
		if _, a := t.approvedIDs[k]; a {
			continue
		}
		if name := t.announcedNames[k]; name == "" {
			wildcardNamed++
		} else {
			exactNamed[name]++
		}
	}
	return exactNamed, wildcardNamed
}

func (t *ToolStepTracker) findOrphanedUnkeyedApprovalName() (string, bool) {
	exactNamed, wildcardNamed := t.countOpenExactAndWildcardSlots()
	namedKeys := make([]string, 0, len(t.unkeyedApproved))
	for name, cnt := range t.unkeyedApproved {
		if name != "" && cnt > 0 {
			namedKeys = append(namedKeys, name)
		}
	}
	sort.Strings(namedKeys)
	for _, uName := range namedKeys {
		uCnt := t.unkeyedApproved[uName]
		useExact := uCnt
		if useExact > exactNamed[uName] {
			useExact = exactNamed[uName]
		}
		exactNamed[uName] -= useExact
		rem := uCnt - useExact
		if rem > wildcardNamed {
			return uName, true
		}
		wildcardNamed -= rem
	}
	spareExact := 0
	for _, cnt := range exactNamed {
		spareExact += cnt
	}
	if t.unkeyedApproved[""] > wildcardNamed+spareExact {
		return "", true
	}
	return "", false
}

func (t *ToolStepTracker) consumeUnkeyedApprovedForName(wantName string) bool {
	if len(t.unkeyedApproved) == 0 || t.approvedAnon <= 0 {
		return false
	}
	defer t.clampUncreditedDispatched()
	normWant := normTrackerName(wantName)
	if normWant != "" {
		if t.unkeyedApproved[normWant] > 0 {
			t.unkeyedApproved[normWant]--
			if t.unkeyedApproved[normWant] == 0 {
				delete(t.unkeyedApproved, normWant)
			}
			t.approvedAnon--
			return true
		}
		if t.unkeyedApproved[""] > 0 {
			t.unkeyedApproved[""]--
			if t.unkeyedApproved[""] == 0 {
				delete(t.unkeyedApproved, "")
			}
			t.approvedAnon--
			return true
		}
		return false
	}
	// When removing an unnamed wildcard slot, ALWAYS prefer cancelling an orphaned named
	// approval first (even when unkeyedApproved[""] == 0) so we never wipe a sibling's real
	// approval by alphabetical order.
	if orphanName, hasOrphan := t.findOrphanedUnkeyedApprovalName(); hasOrphan {
		t.unkeyedApproved[orphanName]--
		if t.unkeyedApproved[orphanName] == 0 {
			delete(t.unkeyedApproved, orphanName)
		}
		t.approvedAnon--
		return true
	}
	// Before consuming an unnamed wildcard approval `""`, prefer a named approval that actually
	// depends on a wildcard slot (unkeyedApproved[name] > exactNamed[name]) over `""` or an
	// exact-slot-covered approval so dispatching/failing the wildcard never leaves a ghost approval.
	keys := make([]string, 0, len(t.unkeyedApproved))
	for name, cnt := range t.unkeyedApproved {
		if cnt > 0 {
			keys = append(keys, name)
		}
	}
	sort.Strings(keys)
	exactNamed, _ := t.countOpenExactAndWildcardSlots()
	for _, name := range keys {
		if name != "" && t.unkeyedApproved[name] > exactNamed[name] {
			t.unkeyedApproved[name]--
			if t.unkeyedApproved[name] == 0 {
				delete(t.unkeyedApproved, name)
			}
			t.approvedAnon--
			return true
		}
	}
	if t.unkeyedApproved[""] > 0 {
		t.unkeyedApproved[""]--
		if t.unkeyedApproved[""] == 0 {
			delete(t.unkeyedApproved, "")
		}
		t.approvedAnon--
		return true
	}
	if len(keys) > 0 {
		name := keys[0]
		t.unkeyedApproved[name]--
		if t.unkeyedApproved[name] == 0 {
			delete(t.unkeyedApproved, name)
		}
		t.approvedAnon--
		return true
	}
	return false
}

func (t *ToolStepTracker) countAnonApprovedKeys() int {
	n := 0
	for k := range t.announced {
		if isAnonApprovedKey(k) {
			n++
		}
	}
	return n
}

func (t *ToolStepTracker) totalUnkeyedApproved() int {
	n := 0
	for _, cnt := range t.unkeyedApproved {
		n += cnt
	}
	return n
}

func (t *ToolStepTracker) restoreAnonymousApproval(borrowedName string) {
	matchKey := t.pickAnonKeyDeterministic(borrowedName, isAnonStartKey)
	if matchKey != "" {
		startName := t.announcedNames[matchKey]
		delete(t.announced, matchKey)
		delete(t.announcedNames, matchKey)
		restored := borrowedName
		if restored == "" {
			restored = startName
		}
		newKey := t.addAnonApprovedKeyWithStart(restored, true)
		t.upgradedAnonKeys[matchKey] = newKey
		return
	}
	t.addAnonApprovedKey(borrowedName)
}

func (t *ToolStepTracker) materializeOverflowUnkeyedApproved() {
	if len(t.unkeyedApproved) == 0 {
		t.approvedAnon = t.countAnonApprovedKeys()
		return
	}
	exactNamed := make(map[string]int)
	wildcardNamed := 0
	for k := range t.announced {
		if isAnonKey(k) {
			continue
		}
		if _, d := t.dispatchedIDs[k]; d {
			continue
		}
		if _, a := t.approvedIDs[k]; a {
			continue
		}
		if name := t.announcedNames[k]; name == "" {
			wildcardNamed++
		} else {
			exactNamed[name]++
		}
	}
	names := make([]string, 0, len(t.unkeyedApproved))
	for name := range t.unkeyedApproved {
		if name != "" {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	var overflow []string
	for _, uName := range names {
		uCnt := t.unkeyedApproved[uName]
		availExact := exactNamed[uName]
		useExact := uCnt
		if useExact > availExact {
			useExact = availExact
		}
		exactNamed[uName] -= useExact
		useWild := uCnt - useExact
		if useWild > wildcardNamed {
			useWild = wildcardNamed
		}
		wildcardNamed -= useWild
		keep := useExact + useWild
		drop := uCnt - keep
		if keep <= 0 {
			delete(t.unkeyedApproved, uName)
		} else {
			t.unkeyedApproved[uName] = keep
		}
		for i := 0; i < drop; i++ {
			overflow = append(overflow, uName)
		}
	}
	spareExact := 0
	for _, cnt := range exactNamed {
		spareExact += cnt
	}
	if wCnt := t.unkeyedApproved[""]; wCnt > 0 {
		maxW := wildcardNamed + spareExact
		keepW := wCnt
		if keepW > maxW {
			keepW = maxW
		}
		dropW := wCnt - keepW
		if keepW <= 0 {
			delete(t.unkeyedApproved, "")
		} else {
			t.unkeyedApproved[""] = keepW
		}
		for i := 0; i < dropW; i++ {
			overflow = append(overflow, "")
		}
	}
	for _, uName := range overflow {
		if uName != "" && t.uncreditedDispatched[uName] > 0 {
			t.uncreditedDispatched[uName]--
			if t.uncreditedDispatched[uName] == 0 {
				delete(t.uncreditedDispatched, uName)
			}
			continue
		}
		if uName == "" && t.uncreditedWildcardDispatched > 0 {
			t.uncreditedWildcardDispatched--
			continue
		}
		t.restoreAnonymousApproval(uName)
	}
	t.clampUncreditedDispatched()
	t.approvedAnon = t.countAnonApprovedKeys() + t.totalUnkeyedApproved()
}

func (t *ToolStepTracker) hasOrphanedCompatibleUnkeyedApproval(effectiveName string) bool {
	if len(t.unkeyedApproved) == 0 {
		return false
	}
	exactNamed := make(map[string]int)
	wildcardNamed := 0
	totalRemainingNamed := 0
	for k := range t.announced {
		if isAnonKey(k) {
			continue
		}
		if _, d := t.dispatchedIDs[k]; d {
			continue
		}
		if _, a := t.approvedIDs[k]; a {
			continue
		}
		totalRemainingNamed++
		if name := t.announcedNames[k]; name == "" {
			wildcardNamed++
		} else {
			exactNamed[name]++
		}
	}
	if effectiveName != "" {
		// Mirror materializeOverflowUnkeyedApproved: deduct OTHER named unkeyed approvals
		// against exactNamed and wildcardNamed before checking whether effectiveName overflows.
		otherNames := make([]string, 0, len(t.unkeyedApproved))
		for uName := range t.unkeyedApproved {
			if uName != "" && uName != effectiveName {
				otherNames = append(otherNames, uName)
			}
		}
		sort.Strings(otherNames)
		for _, uName := range otherNames {
			uCnt := t.unkeyedApproved[uName]
			useExact := uCnt
			if useExact > exactNamed[uName] {
				useExact = exactNamed[uName]
			}
			exactNamed[uName] -= useExact
			rem := uCnt - useExact
			useWild := rem
			if useWild > wildcardNamed {
				useWild = wildcardNamed
			}
			wildcardNamed -= useWild
		}
		if t.unkeyedApproved[effectiveName] > exactNamed[effectiveName]+wildcardNamed {
			return true
		}
		return t.unkeyedApproved[""] > 0 && t.totalUnkeyedApproved() > totalRemainingNamed
	}
	_, hasOrphan := t.findOrphanedUnkeyedApprovalName()
	return hasOrphan
}

func (t *ToolStepTracker) announceInternal(toolID, toolName string, allowAnonApproved, allowAnonStart bool) {
	t.ensureMaps()
	if !t.open && len(t.dispatched) == 0 && len(t.announced) == 0 {
		if t.genDoneBeforeCalls {
			t.prematureDoneReopened = true
		}
		t.open = true
		t.genDoneBeforeCalls = false
	}
	clean := strings.TrimSpace(toolID)
	if clean == "" {
		return
	}
	normName := normTrackerName(toolName)
	if _, already := t.announced[clean]; already {
		if normName != "" && t.announcedNames[clean] == "" {
			t.announcedNames[clean] = normName
			if t.totalUnkeyedApproved() > 0 {
				t.materializeOverflowUnkeyedApproved()
			}
		}
		return
	}
	if _, alreadyDisp := t.dispatchedIDs[clean]; !alreadyDisp && !isAnonKey(clean) {
		if _, wasAppr, claimedName, _ := t.consumeOneAnonymousForName(toolName, allowAnonApproved, allowAnonStart); wasAppr {
			t.approvedIDs[clean] = struct{}{}
			t.anonClaimedNamed[clean] = claimedName
		}
	}
	t.announced[clean] = struct{}{}
	if normName != "" {
		t.announcedNames[clean] = normName
	}
}

func (t *ToolStepTracker) Announce(toolID string) {
	t.announceInternal(toolID, "", true, true)
}

// AnnounceToolStart records a named `tool_start` frame without swallowing sibling
// anonymous `tool_start` announcements. It may still claim a name-compatible anonymous
// `permission_request`, recording the borrow so a later named `MarkApproved` restores it.
func (t *ToolStepTracker) AnnounceToolStart(toolID, toolName string) {
	t.announceInternal(toolID, toolName, true, false)
}

// AnnounceWithName records a named `tool_arguments` or `tool_call_update` frame, allowing
// name-compatible pairing with prior anonymous `tool_start` or `permission_request` slots.
func (t *ToolStepTracker) AnnounceWithName(toolID, toolName string) {
	t.announceInternal(toolID, toolName, true, true)
}

// MarkApproved records an outbound `tool_approval` sent for this session so the stream
// waits with the longer approval-delivery timeout and never silently turns an unfulfilled
// approval into `end_turn`. Idempotent for duplicate approvals on the same toolUseID.
func (t *ToolStepTracker) MarkApproved(toolUseID, actionName string) {
	t.ensureMaps()
	clean := strings.TrimSpace(toolUseID)
	actionClean := strings.TrimSpace(actionName)
	normAction := normTrackerName(actionClean)
	if clean != "" {
		// Named approvals never swallow sibling anonymous `permission_request` or `tool_start` slots.
		if borrowedName, borrowed := t.anonClaimedNamed[clean]; borrowed {
			delete(t.anonClaimedNamed, clean)
			t.restoreAnonymousApproval(borrowedName)
		}
		t.announceInternal(clean, actionClean, false, false)
		if _, alreadyDisp := t.dispatchedIDs[clean]; !alreadyDisp {
			t.approvedIDs[clean] = struct{}{}
		}
		if t.totalUnkeyedApproved() > 0 {
			t.materializeOverflowUnkeyedApproved()
		}
		return
	}
	if !t.open && len(t.dispatched) == 0 && len(t.announced) == 0 {
		if t.genDoneBeforeCalls {
			t.prematureDoneReopened = true
		}
		t.open = true
		t.genDoneBeforeCalls = false
	}
	matchStart := t.pickAnonKeyDeterministic(actionClean, isAnonStartKey)
	if matchStart != "" {
		upgradedName := actionClean
		if upgradedName == "" {
			upgradedName = t.announcedNames[matchStart]
		}
		delete(t.announced, matchStart)
		delete(t.announcedNames, matchStart)
		newKey := t.addAnonApprovedKeyWithStart(upgradedName, true)
		t.upgradedAnonKeys[matchStart] = newKey
		return
	}
	if t.freeCompatibleNamedSlots(normAction) > 0 {
		t.unkeyedApproved[normAction]++
		t.approvedAnon++
		return
	}
	t.addAnonApprovedKey(actionClean)
}

// HasUnfulfilledApproval reports whether at least one approved native client tool call
// has not yet been delivered via `tool_call` or cleared via `tool_error`.
func (t *ToolStepTracker) HasUnfulfilledApproval() bool {
	return len(t.approvedIDs) > 0 || t.approvedAnon > 0
}

// AnnounceAnonymous records an announced tool_start that carried no tool_id/tool_call_id so
// parallel calls to the same tool name do not collapse into a single set entry.
// It returns the tracker key assigned to the anonymous start slot.
func (t *ToolStepTracker) AnnounceAnonymous(toolName string) string {
	t.ensureMaps()
	if !t.open && len(t.dispatched) == 0 && len(t.announced) == 0 {
		if t.genDoneBeforeCalls {
			t.prematureDoneReopened = true
		}
		t.open = true
		t.genDoneBeforeCalls = false
	}
	actionClean := strings.TrimSpace(toolName)
	normName := normTrackerName(actionClean)
	matchAppr := t.pickAnonKeyDeterministic(actionClean, func(k string) bool {
		return isAnonApprovedKey(k) && !t.anonApprovedStarted[k]
	})
	if matchAppr != "" {
		t.anonApprovedStarted[matchAppr] = true
		if t.announcedNames[matchAppr] == "" && normName != "" {
			t.announcedNames[matchAppr] = normName
		}
		return matchAppr
	}
	key := t.makeAnonKey(anonStartPrefix, actionClean)
	t.announced[key] = struct{}{}
	t.announcedNames[key] = normName
	return key
}

// ResolveAnonymousKey follows any MarkApproved/restoreAnonymousApproval upgrade links
// (up to 4 hops) and returns the terminal anonymous tracker key.
func (t *ToolStepTracker) ResolveAnonymousKey(key string) string {
	if t == nil || key == "" {
		return ""
	}
	cur := key
	for hop := 0; hop < 4; hop++ {
		next, mapped := t.upgradedAnonKeys[cur]
		if !mapped || next == "" || next == cur {
			break
		}
		cur = next
	}
	return cur
}

// SetAnonymousKeyToolName synchronizes the tracker's recorded tool name for an active
// anonymous key after native_precommit transfers a surviving trackerKey across slots.
func (t *ToolStepTracker) SetAnonymousKeyToolName(key, toolName string) {
	if t == nil || key == "" {
		return
	}
	cur := t.ResolveAnonymousKey(key)
	if _, ok := t.announced[cur]; ok && isAnonKey(cur) {
		t.announcedNames[cur] = normTrackerName(toolName)
	}
}

// AnonymousKeyToolName returns the normalized tool name recorded for an active
// anonymous tracker key (following any upgrade links).
func (t *ToolStepTracker) AnonymousKeyToolName(key string) string {
	if t == nil || key == "" {
		return ""
	}
	cur := t.ResolveAnonymousKey(key)
	if _, ok := t.announced[cur]; ok && isAnonKey(cur) {
		return t.announcedNames[cur]
	}
	return ""
}

// HasAnonymousApprovedKey reports whether key (following any upgrade link) still
// identifies an active approved anonymous slot (`__anon_approved_*`) in t.announced.
func (t *ToolStepTracker) HasAnonymousApprovedKey(key string) bool {
	if t == nil || key == "" {
		return false
	}
	cur := t.ResolveAnonymousKey(key)
	_, ok := t.announced[cur]
	return ok && isAnonApprovedKey(cur)
}

// HasAnonymousStartedKey reports whether key (following any MarkApproved upgrade link)
// still identifies an active started anonymous slot in t.announced.
func (t *ToolStepTracker) HasAnonymousStartedKey(key string) bool {
	if t == nil || key == "" {
		return false
	}
	cur := t.ResolveAnonymousKey(key)
	if _, ok := t.announced[cur]; ok {
		return isAnonStartKey(cur) || (isAnonApprovedKey(cur) && t.anonApprovedStarted[cur])
	}
	return false
}

// ReopenIfNoNativeCalls re-opens step tracking after an intermediate cloud-tool sub-step
// (e.g. `file_read` on spilled tool output or `web_search`) completed with zero native calls.
func (t *ToolStepTracker) ReopenIfNoNativeCalls() {
	if len(t.dispatched) == 0 && len(t.announced) == 0 {
		t.open = true
		t.genDoneBeforeCalls = false
		t.prematureDoneReopened = false
		t.awaitingSubstepContinuation = false
		t.substepUsageConsumed = false
	}
}

// MarkSubstepBoundaryIfNoNativeCalls re-opens step tracking across a cloud-tool completion or
// `message_complete(continuation_expected: true)` boundary and remembers to swallow one trailing
// billing `turn_usage` belonging to the finished cloud sub-step only if usage has not already
// been consumed for the finished sub-step.
func (t *ToolStepTracker) MarkSubstepBoundaryIfNoNativeCalls() {
	if len(t.dispatched) == 0 && len(t.announced) == 0 {
		t.open = true
		t.genDoneBeforeCalls = false
		t.prematureDoneReopened = false
		if t.substepUsageConsumed {
			t.awaitingSubstepContinuation = false
		} else {
			t.awaitingSubstepContinuation = true
		}
	}
}

// NoteSubstepProseOrStart marks that prose, thinking, or message_start for a new sub-step
// has begun, so any subsequent `turn_usage` applies to the active sub-step.
func (t *ToolStepTracker) NoteSubstepProseOrStart() {
	t.awaitingSubstepContinuation = false
	t.substepUsageConsumed = false
}

// NoteSubstepToolActivity marks that tool activity for a new sub-step has begun,
// so any subsequent `turn_usage` applies to the active sub-step rather than a finished one.
func (t *ToolStepTracker) NoteSubstepToolActivity() {
	t.awaitingSubstepContinuation = false
	t.substepUsageConsumed = false
}

// NoteSubstepActivity marks that output or tool activity for a new sub-step has started,
// so any subsequent `turn_usage` frame applies to the active sub-step rather than a finished one.
func (t *ToolStepTracker) NoteSubstepActivity() {
	t.NoteSubstepProseOrStart()
}

// OnUsageFrame processes a `turn_usage` frame. When it arrives immediately after an intermediate
// cloud-tool completion or `continuation_expected` boundary (before new sub-step activity),
// it closes out the completed sub-step without setting `genDoneBeforeCalls` for the next sub-step.
func (t *ToolStepTracker) OnUsageFrame() {
	if t.awaitingSubstepContinuation && len(t.dispatched) == 0 && len(t.announced) == 0 {
		t.awaitingSubstepContinuation = false
		t.substepUsageConsumed = true
		return
	}
	t.substepUsageConsumed = true
	t.MarkGenerationDone()
}

// HasSeenGenerationDone reports whether MarkGenerationDone has fired on this step
// (including when reopened for late tool announcements after a premature turn_usage frame).
func (t *ToolStepTracker) HasSeenGenerationDone() bool {
	return t != nil && (!t.open || t.prematureDoneReopened)
}

func (t *ToolStepTracker) HasAnnounced(toolID string) bool {
	clean := strings.TrimSpace(toolID)
	if clean == "" {
		return false
	}
	_, ok := t.announced[clean]
	return ok
}

// HasConcreteAnnouncedName reports whether toolID is already announced with a non-empty
// concrete client tool name (so subsequent user payload keys named "name" never confuse routing).
func (t *ToolStepTracker) HasConcreteAnnouncedName(toolID string) bool {
	if t == nil {
		return false
	}
	clean := strings.TrimSpace(toolID)
	if clean == "" {
		return false
	}
	if _, ok := t.announced[clean]; !ok {
		return false
	}
	return t.announcedNames[clean] != ""
}

// HasAnonymousAnnounced reports whether at least one anonymous tool announcement is pending.
func (t *ToolStepTracker) HasAnonymousAnnounced() bool {
	if t == nil {
		return false
	}
	for k := range t.announced {
		if isAnonKey(k) {
			return true
		}
	}
	return false
}

// AnonymousStartedCount returns the number of pending anonymous `tool_start` slots
// (matching HasAnonymousStarted's criteria for 1-to-1 slot tracking in native_precommit).
func (t *ToolStepTracker) AnonymousStartedCount() int {
	if t == nil {
		return 0
	}
	n := 0
	for k := range t.announced {
		if isAnonStartKey(k) || (isAnonApprovedKey(k) && t.anonApprovedStarted[k]) {
			n++
		}
	}
	return n
}

// HasAnonymousStarted reports whether at least one anonymous `tool_start` slot is pending
// (excluding bare anonymous `permission_request` slots that have not sent `tool_start`).
func (t *ToolStepTracker) HasAnonymousStarted() bool {
	if t == nil {
		return false
	}
	for k := range t.announced {
		if isAnonStartKey(k) {
			return true
		}
		if isAnonApprovedKey(k) && t.anonApprovedStarted[k] {
			return true
		}
	}
	return false
}

// HasWildcardAnonymousAnnounced reports whether an unnamed anonymous placeholder slot is pending.
func (t *ToolStepTracker) HasWildcardAnonymousAnnounced() bool {
	if t == nil {
		return false
	}
	for k := range t.announced {
		if isAnonKey(k) && t.announcedNames[k] == "" {
			return true
		}
	}
	return false
}

// UnannounceWildcardAnonymous removes one unnamed anonymous placeholder slot (preferring
// `__anon_start_`, falling back to `__anon_approved_`) when a connector wrapper reveals a foreign device.
func (t *ToolStepTracker) UnannounceWildcardAnonymous() bool {
	t.ensureMaps()
	target := t.pickAnonKeyDeterministic("", func(k string) bool {
		return isAnonStartKey(k) && t.announcedNames[k] == ""
	})
	if target == "" {
		target = t.pickAnonKeyDeterministic("", func(k string) bool {
			return isAnonApprovedKey(k) && t.announcedNames[k] == ""
		})
	}
	if target == "" {
		return false
	}
	delete(t.announced, target)
	delete(t.announcedNames, target)
	delete(t.anonApprovedStarted, target)
	if t.totalUnkeyedApproved() > 0 {
		t.materializeOverflowUnkeyedApproved()
	}
	t.approvedAnon = t.countAnonApprovedKeys() + t.totalUnkeyedApproved()
	if t.prematureDoneReopened && len(t.announced) == 0 && len(t.dispatched) == 0 {
		t.open = false
		t.prematureDoneReopened = false
	}
	return true
}

// UnannounceForeign removes a named or anonymous foreign-device `mcp__client_tools`
// placeholder while materializing any compatible session unkeyed approvals that had
// tentatively borrowed that wildcard slot so local approvals are never prematurely wiped.
func (t *ToolStepTracker) UnannounceForeign(toolID string) bool {
	t.ensureMaps()
	clean := strings.TrimSpace(toolID)
	if clean == "" {
		return t.UnannounceWildcardAnonymous()
	}
	if _, alreadyDisp := t.dispatchedIDs[clean]; alreadyDisp {
		return false
	}
	_, hadAnn := t.announced[clean]
	if !hadAnn {
		return false
	}
	delete(t.announced, clean)
	delete(t.announcedNames, clean)
	if borrowedName, borrowed := t.anonClaimedNamed[clean]; borrowed {
		delete(t.anonClaimedNamed, clean)
		delete(t.approvedIDs, clean)
		t.restoreAnonymousApproval(borrowedName)
	} else {
		delete(t.approvedIDs, clean)
		delete(t.anonClaimedNamed, clean)
	}
	if t.totalUnkeyedApproved() > 0 {
		t.materializeOverflowUnkeyedApproved()
	}
	t.approvedAnon = t.countAnonApprovedKeys() + t.totalUnkeyedApproved()
	if t.prematureDoneReopened && len(t.announced) == 0 && len(t.dispatched) == 0 {
		t.open = false
		t.prematureDoneReopened = false
	}
	return true
}

// HasExactKeyedPending reports whether toolID identifies an active, non-anonymous,
// not-yet-dispatched entry registered in t.announced or t.approvedIDs.
func (t *ToolStepTracker) HasExactKeyedPending(toolID string) bool {
	if t == nil {
		return false
	}
	clean := strings.TrimSpace(toolID)
	if clean == "" || isAnonKey(clean) {
		return false
	}
	if _, disp := t.dispatchedIDs[clean]; disp {
		return false
	}
	_, hadAnn := t.announced[clean]
	_, hadAppr := t.approvedIDs[clean]
	return hadAnn || hadAppr
}

// UnannounceExactKeyed removes strictly an exact, already-registered keyed pending slot
// without falling back to consuming unrelated anonymous starts or unkeyed approvals.
func (t *ToolStepTracker) UnannounceExactKeyed(toolID string) bool {
	t.ensureMaps()
	clean := strings.TrimSpace(toolID)
	if !t.HasExactKeyedPending(clean) {
		return false
	}
	_, hadAnn := t.announced[clean]
	_, hadAppr := t.approvedIDs[clean]
	slotName := t.announcedNames[clean]
	delete(t.announced, clean)
	delete(t.announcedNames, clean)
	delete(t.approvedIDs, clean)
	delete(t.anonClaimedNamed, clean)
	if hadAnn && !hadAppr && t.hasOrphanedCompatibleUnkeyedApproval(slotName) {
		_ = t.consumeUnkeyedApprovedForName(slotName)
	}
	if t.totalUnkeyedApproved() > 0 {
		t.materializeOverflowUnkeyedApproved()
	}
	t.approvedAnon = t.countAnonApprovedKeys() + t.totalUnkeyedApproved()
	if t.prematureDoneReopened && len(t.announced) == 0 && len(t.dispatched) == 0 {
		t.open = false
		t.prematureDoneReopened = false
	}
	return true
}

// Unannounce removes a previously announced tool call that failed upstream (`tool_error`)
// or was dropped by validation (`!keep`) so generation completion does not wait forever for it.
// Already-dispatched IDs stay registered in `announced` to preserve the `dispatchedIDs ⊆ announced`
// invariant and avoid consuming unrelated anonymous sibling slots.
func (t *ToolStepTracker) Unannounce(toolID string) {
	t.UnannounceWithName(toolID, "")
}

// UnannounceWithName removes a named or anonymous announced/approved slot, matching
// name-compatible anonymous starts, unkeyed approvals, and `__anon_approved_` slots so
// a late keyed `tool_error` / filtered `tool_call` never leaves an unfulfilled approval stuck.
func (t *ToolStepTracker) UnannounceWithName(toolID, toolName string) {
	t.ensureMaps()
	clean := strings.TrimSpace(toolID)
	normName := normTrackerName(toolName)
	if clean != "" {
		if _, alreadyDisp := t.dispatchedIDs[clean]; alreadyDisp {
			delete(t.approvedIDs, clean)
			delete(t.anonClaimedNamed, clean)
			return
		}
		_, hadAnn := t.announced[clean]
		_, hadAppr := t.approvedIDs[clean]
		slotName := t.announcedNames[clean]
		effectiveName := normName
		if effectiveName == "" {
			effectiveName = slotName
		}
		delete(t.announced, clean)
		delete(t.announcedNames, clean)
		delete(t.approvedIDs, clean)
		delete(t.anonClaimedNamed, clean)
		if !hadAnn && !hadAppr {
			consumed := false
			if normName != "" {
				consumed, _, _, _ = t.consumeOneAnonymousForName(normName, false, true)
				if !consumed {
					consumed = t.consumeUnkeyedApprovedForName(normName)
				}
				if !consumed {
					consumed, _, _, _ = t.consumeOneAnonymousForName(normName, true, false)
				}
			}
			if !consumed {
				if c, _, _, _ := t.consumeOneAnonymousForName("", false, true); !c {
					if !t.consumeUnkeyedApprovedForName("") {
						_, _, _, _ = t.consumeOneAnonymousForName("", true, false)
					}
				}
			}
		} else if hadAnn && !hadAppr && t.hasOrphanedCompatibleUnkeyedApproval(effectiveName) {
			// Cancel at most one compatible unkeyed approval orphaned by removing this named slot;
			// incompatible unkeyed approvals (e.g. Bash when Read is removed) are materialized below.
			_ = t.consumeUnkeyedApprovedForName(effectiveName)
		}
	} else {
		consumed := false
		if normName != "" {
			consumed, _, _, _ = t.consumeOneAnonymousForName(normName, false, true)
			if !consumed {
				consumed = t.consumeUnkeyedApprovedForName(normName)
			}
			if !consumed {
				consumed, _, _, _ = t.consumeOneAnonymousForName(normName, true, false)
			}
		}
		if !consumed {
			if c, _, _, _ := t.consumeOneAnonymousForName("", false, true); !c {
				if !t.consumeUnkeyedApprovedForName("") {
					_, _, _, _ = t.consumeOneAnonymousForName("", true, false)
				}
			}
		}
	}
	// Preserve any unkeyed approvals incompatible with the removed slot by materializing them
	// into keyed `__anon_approved_` entries instead of silently wiping them.
	if t.totalUnkeyedApproved() > 0 {
		t.materializeOverflowUnkeyedApproved()
	}
	t.approvedAnon = t.countAnonApprovedKeys() + t.totalUnkeyedApproved()
	// If the only late-announced tool after a premature turn_usage was dropped or errored,
	// immediately restore done state so the stream exits cleanly without hanging.
	if t.prematureDoneReopened && len(t.announced) == 0 && len(t.dispatched) == 0 {
		t.open = false
		t.prematureDoneReopened = false
	}
}

func (t *ToolStepTracker) MarkGenerationDone() {
	t.awaitingSubstepContinuation = false
	if t.open && len(t.announced) == 0 && len(t.dispatched) == 0 {
		t.genDoneBeforeCalls = true
	}
	t.open = false
	t.prematureDoneReopened = false
}
func (t *ToolStepTracker) IsGenerationDone() bool {
	return !t.open
}

func (t *ToolStepTracker) RecordDispatched(call tools.ParsedToolCall) bool {
	recorded, _ := t.RecordDispatchedWithConsumedAnonKey(call)
	return recorded
}

// RecordDispatchedWithConsumedAnonKey records a dispatched tool call and returns the exact
// anonymous tracker key consumed from t.announced (if any) so callers can keep surviving
// sibling pending slots synchronized even under out-of-order completions.
func (t *ToolStepTracker) RecordDispatchedWithConsumedAnonKey(call tools.ParsedToolCall) (bool, string) {
	t.ensureMaps()
	if call.ID == "" {
		return false, ""
	}
	if _, dup := t.dispatchedIDs[call.ID]; dup {
		return false, ""
	}
	normCall := normTrackerName(call.Name)
	creditedApproval := false
	consumedAnonKey := ""
	if _, isApprID := t.approvedIDs[call.ID]; isApprID {
		delete(t.approvedIDs, call.ID)
		delete(t.anonClaimedNamed, call.ID)
		creditedApproval = true
	} else if t.approvedAnon > 0 {
		// Prefer clearing a name-compatible unkeyed anonymous approval bound to a pre-announced ID,
		// otherwise consume a name-compatible keyed `__anon_approved_` slot.
		_, alreadyAnnounced := t.announced[call.ID]
		if alreadyAnnounced && t.consumeUnkeyedApprovedForName(call.Name) {
			creditedApproval = true
		} else {
			consumed, wasAppr, _, cKey := t.consumeOneAnonymousForName(call.Name, true, false)
			if consumed {
				consumedAnonKey = cKey
			}
			if wasAppr {
				creditedApproval = true
			}
			if !consumed && !alreadyAnnounced && !isAnonKey(call.ID) {
				if c, _, _, cKeyStart := t.consumeOneAnonymousForName(call.Name, false, true); c {
					consumedAnonKey = cKeyStart
				} else if t.totalUnkeyedApproved() > 0 && t.freeCompatibleNamedSlots(normCall) == 0 {
					if t.consumeUnkeyedApprovedForName(call.Name) {
						creditedApproval = true
					}
				}
			}
		}
		if !alreadyAnnounced && !isAnonKey(call.ID) {
			t.announced[call.ID] = struct{}{}
			if normCall != "" {
				t.announcedNames[call.ID] = normCall
			}
		}
	} else if _, alreadyAnnounced := t.announced[call.ID]; !alreadyAnnounced && !isAnonKey(call.ID) {
		if c, wasAppr, _, cKey := t.consumeOneAnonymousForName(call.Name, true, true); c {
			consumedAnonKey = cKey
			if wasAppr {
				creditedApproval = true
			}
		}
	}
	// Always preserve `dispatchedIDs ⊆ announced` even for direct `tool_call` frames
	// that arrived without a prior `tool_start`, so concurrent sibling announcements
	// never satisfy `len(dispatched) >= len(announced)` prematurely.
	if !isAnonKey(call.ID) {
		t.announced[call.ID] = struct{}{}
		if normCall != "" {
			t.announcedNames[call.ID] = normCall
		}
	}
	t.dispatchedIDs[call.ID] = struct{}{}
	t.dispatched = append(t.dispatched, call)
	if !creditedApproval && normCall != "" {
		if t.unkeyedApproved[normCall] > t.uncreditedDispatched[normCall] {
			t.uncreditedDispatched[normCall]++
		} else if t.unkeyedApproved[""] > t.uncreditedWildcardDispatched {
			t.uncreditedWildcardDispatched++
		}
	}
	// Materialize any unkeyed anonymous approval displaced by dispatching or converging a wildcard slot.
	if t.totalUnkeyedApproved() > 0 {
		t.materializeOverflowUnkeyedApproved()
	}
	return true, consumedAnonKey
}

// HasDispatchedID reports whether a tool call with the given ID has already been dispatched.
func (t *ToolStepTracker) HasDispatchedID(toolID string) bool {
	if t == nil {
		return false
	}
	clean := strings.TrimSpace(toolID)
	if clean == "" {
		return false
	}
	_, ok := t.dispatchedIDs[clean]
	return ok
}

// IsStepComplete returns true when generation has ended AND all expected tool calls have
// been dispatched, EXCEPT when turn_usage arrived before any tool_start/tool_call
// (genDoneBeforeCalls == true), in which case callers must wait on settleTimer so sibling
// parallel tool_calls arriving after turn_usage are not dropped.
func (t *ToolStepTracker) IsStepComplete() bool {
	if t.open || t.genDoneBeforeCalls || t.HasUnfulfilledApproval() {
		return false
	}
	needed := len(t.announced)
	if needed < 1 {
		needed = 1
	}
	return len(t.dispatched) > 0 && len(t.dispatched) >= needed
}

func (t *ToolStepTracker) HasDispatched() bool { return len(t.dispatched) > 0 }
func (t *ToolStepTracker) Dispatched() []tools.ParsedToolCall {
	return append([]tools.ParsedToolCall(nil), t.dispatched...)
}
func (t *ToolStepTracker) AnnouncedCount() int { return len(t.announced) }
