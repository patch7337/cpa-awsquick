package claude

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/attachment"
	"github.com/cpa-awsquick/cpa-awsquick/internal/claudestream"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/nativeoutpost"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickclean"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
)

type anonCloudToolInstance struct {
	name     string
	startSeq uint64
}

type ambiguousAnonArgFrame struct {
	frameType   string
	payload     json.RawMessage
	seq         uint64
	isPureDelta bool
	deltaText   string
}

type anonNativePendingSlot struct {
	trackerKey       string
	toolName         string
	startSeq         uint64
	sawUnambiguous   bool
	unambiguousDelta string
}

type preparedNativeAttempt struct {
	sess                      *nativeoutpost.ParkedSession
	reg                       *nativeoutpost.ToolRegistry
	piiRedactor               *quickclean.AccountPIIRedactor
	turnStart                 time.Time
	suppressOutboundThinking  bool
	singleToolOnly            bool
	retriedUI                 bool
	retriedGuardrail          bool
	resolvedModel             string
	ownThreadIDs              map[string]struct{}
	preloadWatcher            *nativeoutpost.PreloadSkillWatcher
	stepTracker               *nativeoutpost.ToolStepTracker
	cloudToolNames            map[string]string
	approvedCloudToolIDs      map[string]bool
	lastAnonIsNative          bool
	activeAnonRetryableUITool string
	activeAnonCloudTools      []anonCloudToolInstance
	anonNativePendingSlots    []anonNativePendingSlot
	anonEventSeq              uint64
	ambiguousAnonArgFrames    []ambiguousAnonArgFrame
	ambiguousAnonBytes        int
	nativeScope               tools.CloudToolAuditScope
	cloudAuditor              *tools.CloudToolAuditor
	firstEvent                *transport.InboundEvent
	bufferedEvents            []transport.InboundEvent
	bufferedUsage             []transport.Frame
	interactiveDenials        int
	usageAcc                  *claudestream.UsageAccumulator
}

func (e *Executor) newPreparedNativeAttempt(
	ts *turnSession,
	sess *nativeoutpost.ParkedSession,
	reg *nativeoutpost.ToolRegistry,
	knownAtts []attachment.AttachmentRef,
	watchPreload bool,
	singleToolOnly bool,
	retriedUI bool,
	retriedGuardrail bool,
) *preparedNativeAttempt {
	ownThreadIDs := map[string]struct{}{sess.ThreadID: {}}
	sawRaster, rasterPaths := e.nativePool.SnapshotRasterState(sess)
	nativeScope := tools.CloudToolAuditScope{
		HasAttachments:        len(knownAtts) > 0,
		SawRasterTool:         sawRaster,
		OwnThreadIDs:          ownThreadIDs,
		NativeToolResultNames: reg.RegisteredModelToolNames(),
		WebSearchEnabled:      ts.effectiveWebSearchEnabled(),
		WebFetchEnabled:       ts.effectiveWebSearchEnabled() || ts.parsed.HasNativeWebFetch,
		PreferClientWebFetch:  tools.HasClientWebFetchTool(ts.parsed.Raw.Tools),
		EnforceDefaultDeny:    !ts.cfg.AllowCloudSandboxTools,
	}
	if len(rasterPaths) > 0 {
		nativeScope.DynamicRasterPaths = make(map[string]struct{}, len(rasterPaths))
		for _, p := range rasterPaths {
			if norm := tools.NormalizeAttachmentPath(p); norm != "" {
				nativeScope.DynamicRasterPaths[norm] = struct{}{}
			}
		}
	}
	if len(knownAtts) > 0 {
		nativeScope.AllowedAttachmentNames = make(map[string]struct{}, len(knownAtts))
		nativeScope.AllowedExactPaths = make(map[string]struct{}, len(knownAtts))
		for _, att := range knownAtts {
			if n := strings.ToLower(strings.TrimSpace(att.Filename)); n != "" {
				nativeScope.AllowedAttachmentNames[n] = struct{}{}
			}
			if p := tools.NormalizeAttachmentPath(att.Path); p != "" {
				nativeScope.AllowedExactPaths[p] = struct{}{}
				if idx := strings.LastIndexByte(p, '/'); idx >= 0 && idx+1 < len(p) {
					nativeScope.AllowedAttachmentNames[strings.ToLower(p[idx+1:])] = struct{}{}
				}
			}
		}
	}
	var callerInputs []string
	if ts.cfg.RedactUpstreamAccountPII {
		if ts.parsed.SystemPrompt != "" {
			callerInputs = append(callerInputs, ts.parsed.SystemPrompt)
		}
		for _, t := range ts.parsed.Turns {
			if t.RenderedText != "" {
				callerInputs = append(callerInputs, t.RenderedText)
			}
		}
		for _, m := range ts.parsed.Media {
			if m.Title != "" {
				callerInputs = append(callerInputs, m.Title)
			}
			if m.Context != "" {
				callerInputs = append(callerInputs, m.Context)
			}
		}
		for _, d := range ts.parsed.Raw.Tools {
			if d.Description != "" {
				callerInputs = append(callerInputs, d.Description)
			}
			if len(d.InputSchema) > 0 {
				callerInputs = append(callerInputs, string(d.InputSchema))
			}
		}
	}
	piiRedactor := quickclean.NewAccountPIIRedactor(
		ts.cfg.RedactUpstreamAccountPII,
		quickclean.AccountIdentity{
			Email:        ts.cred.Email,
			AWSAccountID: ts.cred.EffectiveAWSAccountID(),
			ActorARN:     ts.cred.ActorARN,
		},
		callerInputs...,
	)
	if sess != nil {
		if tc, ok := sess.Conn.(*transport.Conn); ok {
			if sess.ThreadID != "" {
				tc.SetLastThreadID(sess.ThreadID)
			}
			boundEpoch := tc.Snapshot().AccountEpoch
			boundCred := ts.cred
			tc.SetIdentityCallback(func(ci transport.ConnectedIdentity) {
				piiRedactor.UpdateIdentity(quickclean.AccountIdentity{
					Email:        ci.Email,
					AWSAccountID: ci.AWSAccountID,
					ActorARN:     ci.ActorARN,
				})
				if e.authMgr != nil && boundEpoch > 0 {
					e.authMgr.UpdateCachedIdentityForSession(ts.authID, boundEpoch, &boundCred, ci.Email, ci.ActorARN, ci.AWSAccountID)
				}
			})
		}
	}
	suppressOutboundThinking := ts.parsed.Raw.Thinking != nil &&
		(strings.EqualFold(strings.TrimSpace(ts.parsed.Raw.Thinking.Type), "disabled") ||
			strings.EqualFold(strings.TrimSpace(ts.parsed.Raw.Thinking.Display), "omitted"))

	return &preparedNativeAttempt{
		sess:                     sess,
		reg:                      reg,
		piiRedactor:              piiRedactor,
		turnStart:                time.Now(),
		suppressOutboundThinking: suppressOutboundThinking,
		singleToolOnly:           singleToolOnly,
		retriedUI:                retriedUI,
		retriedGuardrail:         retriedGuardrail,
		ownThreadIDs:             ownThreadIDs,
		preloadWatcher:           nativeoutpost.NewPreloadSkillWatcher(watchPreload, "client_tools"),
		stepTracker:              nativeoutpost.NewToolStepTracker(),
		cloudToolNames:           make(map[string]string),
		approvedCloudToolIDs:     make(map[string]bool),
		nativeScope:              nativeScope,
		cloudAuditor:             tools.NewCloudToolAuditor(nativeScope),
		usageAcc:                 claudestream.NewUsageAccumulator(),
	}
}

func isRetryableNativeUITool(toolName string) bool {
	_, ok := retryableNativeUIReactionTools[strings.ToLower(strings.TrimSpace(toolName))]
	return ok
}

func (p *preparedNativeAttempt) hasVerifiedFrameSessionOwnership(frame transport.Frame, plMap map[string]any) bool {
	if p == nil || p.sess == nil {
		return false
	}
	_, ownOutFromMeta, _ := transport.ExtractFrameSessionOwnership(frame)
	qw := nativeoutpost.ExtractQuickworkMetadata(plMap)
	qwOut := strings.TrimSpace(qw.OutpostID)
	topOut := ""
	if plMap != nil {
		for _, k := range []string{"outpost_id", "outpostId"} {
			if s, ok := plMap[k].(string); ok && strings.TrimSpace(s) != "" {
				topOut = strings.TrimSpace(s)
				break
			}
		}
	}
	// Independently verify every present outpost ID so a matching top-level outpost_id
	// never masks a conflicting nested _quickwork.outpost_id (or vice versa).
	if (ownOutFromMeta != "" && (p.sess.OutpostID == "" || ownOutFromMeta != p.sess.OutpostID)) ||
		(topOut != "" && (p.sess.OutpostID == "" || topOut != p.sess.OutpostID)) ||
		(qwOut != "" && (p.sess.OutpostID == "" || qwOut != p.sess.OutpostID)) {
		return false
	}
	if ownOutFromMeta != "" || topOut != "" || qwOut != "" {
		return p.sess.OutpostID != ""
	}
	outerTID := extractNativeOuterThreadID(frame, plMap)
	if outerTID != "" {
		if _, owned := p.ownThreadIDs[outerTID]; owned {
			return true
		}
		if outerTID == p.sess.ThreadID || (p.sess.WorkingSessionID != "" && outerTID == p.sess.WorkingSessionID) {
			return true
		}
	}
	return false
}

func hasNativeClientConnector(plMap map[string]any) bool {
	if len(plMap) == 0 {
		return false
	}
	for _, k := range []string{"connector_id", "connectorId"} {
		if s, ok := plMap[k].(string); ok && strings.EqualFold(strings.TrimSpace(s), nativeoutpost.NativeClientConnectorName) {
			return true
		}
	}
	if sncs, okS := plMap["_sncs"].(map[string]any); okS {
		for _, k := range []string{"connector_id", "connectorId"} {
			if s, ok := sncs[k].(string); ok && strings.EqualFold(strings.TrimSpace(s), nativeoutpost.NativeClientConnectorName) {
				return true
			}
		}
	}
	return false
}

func extractFallbackCloudToolName(plMap map[string]any) string {
	if len(plMap) == 0 {
		return ""
	}
	if s := extractNestedNativeToolName(plMap); s != "" && !strings.EqualFold(s, nativeoutpost.NativeClientConnectorName) && !transport.IsVirtualOutpostToolName(s) {
		return s
	}
	return ""
}

func isNativeOutpostToolEvent(
	reg *nativeoutpost.ToolRegistry,
	stepTracker *nativeoutpost.ToolStepTracker,
	toolID string,
	toolName string,
	plMap map[string]any,
	lastAnonIsNative bool,
	allowAnonFallback bool,
	hasVerifiedSessionOutpost bool,
) bool {
	if toolID != "" && stepTracker != nil && stepTracker.HasConcreteAnnouncedName(toolID) {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(toolName), nativeoutpost.NativeClientConnectorName) {
		nested := extractNestedNativeToolName(plMap)
		if nested == "" {
			return hasVerifiedSessionOutpost || !reg.HasDeviceSlug()
		}
		return reg.ResolveClientNameStrict(nested, hasVerifiedSessionOutpost) != ""
	}
	if toolName != "" && reg.IsRegisteredModelToolNameStrict(toolName, hasVerifiedSessionOutpost) {
		return true
	}
	if toolName == "" && plMap != nil {
		if hasNativeClientConnector(plMap) {
			nested := extractNestedNativeToolName(plMap)
			if nested == "" {
				return hasVerifiedSessionOutpost || !reg.HasDeviceSlug()
			}
			return reg.ResolveClientNameStrict(nested, hasVerifiedSessionOutpost) != ""
		}
		if nested := extractNestedNativeToolName(plMap); nested != "" {
			return reg.IsRegisteredModelToolNameStrict(nested, hasVerifiedSessionOutpost)
		}
		for _, k := range []string{"tool_name", "toolName", "name", "action_id", "actionId"} {
			if s, ok := plMap[k].(string); ok && strings.TrimSpace(s) != "" && reg.IsRegisteredModelToolNameStrict(strings.TrimSpace(s), hasVerifiedSessionOutpost) {
				return true
			}
		}
	}
	if toolID != "" && stepTracker.HasAnnounced(toolID) {
		return true
	}
	if allowAnonFallback && toolID == "" && toolName == "" && lastAnonIsNative && stepTracker != nil && stepTracker.HasAnonymousStarted() {
		return true
	}
	return false
}

const (
	maxAmbiguousAnonArgFrames = 4096
	maxAmbiguousAnonArgBytes  = 2 << 20
)

func (p *preparedNativeAttempt) nextAnonSeq() uint64 {
	p.anonEventSeq++
	return p.anonEventSeq
}

func (p *preparedNativeAttempt) hasActiveAnonCloud() bool {
	return p != nil && (p.activeAnonRetryableUITool != "" || len(p.activeAnonCloudTools) > 0 || (p.cloudAuditor != nil && p.cloudAuditor.HasActiveAnonymous()))
}

func (p *preparedNativeAttempt) hasActiveAnonCloudWorkspaceTool() bool {
	return p != nil && (len(p.activeAnonCloudTools) > 0 || (p.cloudAuditor != nil && p.cloudAuditor.HasActiveAnonymous()))
}

func (p *preparedNativeAttempt) primaryAnonCloudToolName() string {
	if p == nil {
		return ""
	}
	for _, slot := range p.activeAnonCloudTools {
		if slot.name != "" {
			return slot.name
		}
	}
	if p.activeAnonRetryableUITool != "" {
		return p.activeAnonRetryableUITool
	}
	return ""
}

func (p *preparedNativeAttempt) pushAnonCloudToolStart(normTool string) {
	if p == nil {
		return
	}
	p.activeAnonCloudTools = append(p.activeAnonCloudTools, anonCloudToolInstance{
		name:     normTool,
		startSeq: p.nextAnonSeq(),
	})
}

func (p *preparedNativeAttempt) hasAnonNativePendingSlots() bool {
	return p != nil && len(p.anonNativePendingSlots) > 0
}

func (p *preparedNativeAttempt) noteAnonNativeToolStart(trackerKey, clientToolName string, hasInlineArgs bool) {
	if p == nil {
		return
	}
	p.anonNativePendingSlots = append(p.anonNativePendingSlots, anonNativePendingSlot{
		trackerKey:     trackerKey,
		toolName:       strings.ToLower(strings.TrimSpace(clientToolName)),
		startSeq:       p.nextAnonSeq(),
		sawUnambiguous: hasInlineArgs,
	})
}

func (p *preparedNativeAttempt) syncAnonPendingSlotToolNames() {
	if p == nil || p.stepTracker == nil {
		return
	}
	for i := range p.anonNativePendingSlots {
		if p.anonNativePendingSlots[i].toolName == "" && p.anonNativePendingSlots[i].trackerKey != "" {
			if name := p.stepTracker.AnonymousKeyToolName(p.anonNativePendingSlots[i].trackerKey); name != "" {
				p.anonNativePendingSlots[i].toolName = name
			}
		}
	}
}

func (p *preparedNativeAttempt) pickPendingSlotForCompleteObj(nestedClientName string, obj map[string]any) int {
	if p == nil || len(p.anonNativePendingSlots) == 0 {
		return -1
	}
	p.syncAnonPendingSlotToolNames()
	normNested := strings.ToLower(strings.TrimSpace(nestedClientName))
	if normNested != "" {
		for i, s := range p.anonNativePendingSlots {
			if !s.sawUnambiguous && s.toolName == normNested {
				return i
			}
		}
		for i, s := range p.anonNativePendingSlots {
			if !s.sawUnambiguous && s.toolName == "" {
				return i
			}
		}
		return -1
	}
	if len(obj) > 0 && p.reg != nil {
		bestIdx := -1
		bestReq := -1
		for i, s := range p.anonNativePendingSlots {
			if s.sawUnambiguous || s.toolName == "" {
				continue
			}
			if allKnown, reqMatched := p.reg.ToolMatchesArgKeys(s.toolName, obj); allKnown {
				if bestIdx < 0 || reqMatched > bestReq {
					bestIdx = i
					bestReq = reqMatched
				}
			}
		}
		if bestIdx >= 0 {
			return bestIdx
		}
	}
	// Prefer wildcard slots before falling back to any named slot, and never pick a
	// named slot whose schema explicitly rejects obj's argument keys.
	for i, s := range p.anonNativePendingSlots {
		if !s.sawUnambiguous && s.toolName == "" {
			return i
		}
	}
	for i, s := range p.anonNativePendingSlots {
		if !s.sawUnambiguous && (len(obj) == 0 || p.reg == nil || !p.reg.ToolRejectsArgKeys(s.toolName, obj)) {
			return i
		}
	}
	return -1
}

const maxUnambiguousDeltaBytes = 256 << 10

func (p *preparedNativeAttempt) noteUnambiguousAnonNativeArgFrame(plMap map[string]any, payload json.RawMessage) {
	p.noteUnambiguousAnonNativeArgFrameWithToolName("", plMap, payload)
}

func (p *preparedNativeAttempt) noteUnambiguousAnonNativeArgFrameWithToolName(topToolName string, plMap map[string]any, payload json.RawMessage) {
	if p == nil || len(p.anonNativePendingSlots) == 0 {
		return
	}
	if hasConflictingOrDuplicateNativeArgPayload(plMap, payload) {
		return
	}
	p.syncAnonPendingSlotToolNames()
	nestedName := resolveNativeTrackerClientName(p.reg, topToolName, plMap)
	if obj, okObj := extractStrictSingleArgObjectFromRawFrame(payload); okObj {
		if idx := p.pickPendingSlotForCompleteObj(nestedName, obj); idx >= 0 {
			p.anonNativePendingSlots[idx].sawUnambiguous = true
			p.anonNativePendingSlots[idx].unambiguousDelta = ""
		}
		return
	}
	if obj, okObj := extractConcreteArgObjectFromNativePayload(plMap, payload); okObj {
		if idx := p.pickPendingSlotForCompleteObj(nestedName, obj); idx >= 0 {
			p.anonNativePendingSlots[idx].sawUnambiguous = true
			p.anonNativePendingSlots[idx].unambiguousDelta = ""
		}
		return
	}
	d, okD := extractPureAmbiguousDelta(payload)
	if !okD || d == "" {
		d, okD = extractUnambiguousDeltaFromNativePayload(plMap, payload)
	}
	if okD && d != "" {
		normNested := strings.ToLower(strings.TrimSpace(nestedName))
		startsNewObj := strings.HasPrefix(strings.TrimLeft(d, " \t\r\n"), "{")
		compat := func(s anonNativePendingSlot) bool {
			return !s.sawUnambiguous && (normNested == "" || s.toolName == "" || s.toolName == normNested)
		}
		idx := -1
		if startsNewObj {
			// Always start a new '{' prefix on an empty pending slot so parallel prefixes never corrupt each other.
			if normNested != "" {
				for i, s := range p.anonNativePendingSlots {
					if !s.sawUnambiguous && s.toolName == normNested && s.unambiguousDelta == "" {
						idx = i
						break
					}
				}
				if idx < 0 {
					for i, s := range p.anonNativePendingSlots {
						if !s.sawUnambiguous && s.toolName == "" && s.unambiguousDelta == "" {
							idx = i
							break
						}
					}
				}
			} else {
				// Prefer empty wildcard pending slots before falling back to named slots.
				for i, s := range p.anonNativePendingSlots {
					if !s.sawUnambiguous && s.toolName == "" && s.unambiguousDelta == "" {
						idx = i
						break
					}
				}
				if idx < 0 {
					for i, s := range p.anonNativePendingSlots {
						if compat(s) && s.unambiguousDelta == "" {
							idx = i
							break
						}
					}
				}
			}
		} else if normNested != "" {
			for i, s := range p.anonNativePendingSlots {
				if !s.sawUnambiguous && s.toolName == normNested && s.unambiguousDelta != "" {
					idx = i
					break
				}
			}
			if idx < 0 {
				for i, s := range p.anonNativePendingSlots {
					if !s.sawUnambiguous && s.toolName == "" && s.unambiguousDelta != "" {
						idx = i
						break
					}
				}
			}
			if idx < 0 {
				for i, s := range p.anonNativePendingSlots {
					if !s.sawUnambiguous && s.toolName == normNested {
						idx = i
						break
					}
				}
			}
			if idx < 0 {
				for i, s := range p.anonNativePendingSlots {
					if !s.sawUnambiguous && s.toolName == "" {
						idx = i
						break
					}
				}
			}
		} else {
			for i := len(p.anonNativePendingSlots) - 1; i >= 0; i-- {
				if compat(p.anonNativePendingSlots[i]) && p.anonNativePendingSlots[i].unambiguousDelta != "" {
					idx = i
					break
				}
			}
			if idx < 0 {
				for i := len(p.anonNativePendingSlots) - 1; i >= 0; i-- {
					if compat(p.anonNativePendingSlots[i]) {
						idx = i
						break
					}
				}
			}
		}
		if idx >= 0 {
			slot := &p.anonNativePendingSlots[idx]
			if len(slot.unambiguousDelta)+len(d) > maxUnambiguousDeltaBytes {
				slot.sawUnambiguous = true
				slot.unambiguousDelta = ""
				return
			}
			slot.unambiguousDelta += d
			trimmed := strings.TrimSpace(slot.unambiguousDelta)
			if len(trimmed) >= 2 && trimmed[0] == '{' && tools.ValidateJSONNoDuplicateKeys([]byte(trimmed)) == nil && json.Valid([]byte(trimmed)) {
				var built map[string]any
				if decodeJSONUseNumber([]byte(trimmed), &built) == nil && len(built) > 0 {
					slot.unambiguousDelta = ""
					targetIdx := p.pickPendingSlotForCompleteObj(nestedName, built)
					if targetIdx >= 0 {
						if targetIdx != idx && p.anonNativePendingSlots[targetIdx].unambiguousDelta != "" {
							slot.unambiguousDelta = p.anonNativePendingSlots[targetIdx].unambiguousDelta
						}
						p.anonNativePendingSlots[targetIdx].sawUnambiguous = true
						p.anonNativePendingSlots[targetIdx].unambiguousDelta = ""
					}
				}
			}
		}
		return
	}
	if tools.HasConcreteArgsInPayload(payload, "") {
		normNested := strings.ToLower(strings.TrimSpace(nestedName))
		idx := -1
		if obj, okObj := extractConcreteArgObjectFromNativePayload(plMap, payload); okObj {
			idx = p.pickPendingSlotForCompleteObj(nestedName, obj)
		} else if normNested != "" {
			for i, s := range p.anonNativePendingSlots {
				if !s.sawUnambiguous && s.toolName == normNested {
					idx = i
					break
				}
			}
			if idx < 0 {
				for i, s := range p.anonNativePendingSlots {
					if !s.sawUnambiguous && s.toolName == "" {
						idx = i
						break
					}
				}
			}
		} else {
			for i, s := range p.anonNativePendingSlots {
				if !s.sawUnambiguous && s.toolName == "" {
					idx = i
					break
				}
			}
			if idx < 0 {
				for i, s := range p.anonNativePendingSlots {
					if !s.sawUnambiguous {
						idx = i
						break
					}
				}
			}
		}
		if idx >= 0 {
			p.anonNativePendingSlots[idx].sawUnambiguous = true
			p.anonNativePendingSlots[idx].unambiguousDelta = ""
		}
	}
}

func isDirectNativeArgCarrierKey(lk string) bool {
	switch lk {
	case "arguments", "input", "parameters", "params", "args", "rawinput", "raw_input":
		return true
	default:
		return false
	}
}

func decodeNativeArgPayloadMap(plMap map[string]any, payload json.RawMessage) (map[string]any, bool) {
	if len(payload) > 0 {
		if tools.ValidateJSONNoDuplicateKeys(payload) != nil {
			return nil, false
		}
		var m map[string]any
		if decodeJSONUseNumber(payload, &m) != nil || len(m) == 0 {
			return nil, false
		}
		return m, true
	}
	if len(plMap) == 0 {
		return nil, false
	}
	return plMap, true
}

func extractUnambiguousDeltaFromNativePayload(plMap map[string]any, payload json.RawMessage) (string, bool) {
	m, okM := decodeNativeArgPayloadMap(plMap, payload)
	if !okM {
		return "", false
	}
	deltaCount := 0
	foundDelta := ""
	progressCount := 0
	for k, v := range m {
		lk := strings.ToLower(strings.TrimSpace(k))
		if isDirectNativeArgCarrierKey(lk) && v != nil {
			return "", false
		}
		if isStrictDeltaCarrierKey(lk) {
			deltaCount++
			if deltaCount > 1 {
				return "", false
			}
			if s, ok := v.(string); ok && s != "" {
				foundDelta = s
			} else {
				return "", false
			}
		}
		if lk == "progress" {
			progressCount++
			if progressCount > 1 {
				return "", false
			}
			pm, ok := v.(map[string]any)
			if !ok {
				continue
			}
			for pk, pv := range pm {
				lpk := strings.ToLower(strings.TrimSpace(pk))
				if isDirectNativeArgCarrierKey(lpk) && pv != nil {
					return "", false
				}
				if isStrictDeltaCarrierKey(lpk) {
					deltaCount++
					if deltaCount > 1 {
						return "", false
					}
					if s, okS := pv.(string); okS && s != "" {
						foundDelta = s
					} else {
						return "", false
					}
				}
			}
		}
	}
	if deltaCount != 1 || foundDelta == "" {
		return "", false
	}
	return foundDelta, true
}

func extractConcreteArgObjectFromNativePayload(plMap map[string]any, payload json.RawMessage) (map[string]any, bool) {
	m, okM := decodeNativeArgPayloadMap(plMap, payload)
	if !okM {
		return nil, false
	}
	decodeArgVal := func(v any) (map[string]any, bool) {
		switch tv := v.(type) {
		case map[string]any:
			if len(tv) > 0 {
				return tv, true
			}
		case string:
			trimmed := strings.TrimSpace(tv)
			if len(trimmed) >= 2 && trimmed[0] == '{' && tools.ValidateJSONNoDuplicateKeys([]byte(trimmed)) == nil {
				var sub map[string]any
				if decodeJSONUseNumber([]byte(trimmed), &sub) == nil && len(sub) > 0 {
					return sub, true
				}
			}
		}
		return nil, false
	}
	directCount := 0
	var directVal any
	progressCount := 0
	var progressMap map[string]any
	for k, v := range m {
		if v == nil {
			continue
		}
		lk := strings.ToLower(strings.TrimSpace(k))
		if isDirectNativeArgCarrierKey(lk) {
			directCount++
			if directCount > 1 {
				return nil, false
			}
			directVal = v
		}
		if lk == "progress" {
			progressCount++
			if progressCount > 1 {
				return nil, false
			}
			if pm, ok := v.(map[string]any); ok {
				progressMap = pm
			}
		}
	}
	pCount := 0
	var pVal any
	if progressMap != nil {
		for pk, pv := range progressMap {
			if pv == nil {
				continue
			}
			if isDirectNativeArgCarrierKey(strings.ToLower(strings.TrimSpace(pk))) {
				pCount++
				if pCount > 1 {
					return nil, false
				}
				pVal = pv
			}
		}
	}
	if directCount+pCount != 1 {
		return nil, false
	}
	if directCount == 1 {
		return decodeArgVal(directVal)
	}
	return decodeArgVal(pVal)
}

func hasStringifiedDuplicateJSONKeys(v any) bool {
	s, ok := v.(string)
	if !ok {
		return false
	}
	trimmed := strings.TrimSpace(s)
	if len(trimmed) < 2 || (trimmed[0] != '{' && trimmed[0] != '[') {
		return false
	}
	return json.Valid([]byte(trimmed)) && tools.ValidateJSONNoDuplicateKeys([]byte(trimmed)) != nil
}

func hasConflictingOrDuplicateNativeArgPayload(plMap map[string]any, payload json.RawMessage) bool {
	if len(payload) > 0 && tools.ValidateJSONNoDuplicateKeys(payload) != nil {
		return true
	}
	m, okM := decodeNativeArgPayloadMap(plMap, payload)
	if !okM {
		return false
	}
	directTotal := 0
	deltaTotal := 0
	for k, v := range m {
		if v == nil {
			continue
		}
		lk := strings.ToLower(strings.TrimSpace(k))
		if isDirectNativeArgCarrierKey(lk) {
			if hasStringifiedDuplicateJSONKeys(v) {
				return true
			}
			directTotal++
		} else if isStrictDeltaCarrierKey(lk) {
			if hasStringifiedDuplicateJSONKeys(v) {
				return true
			}
			deltaTotal++
		} else if lk == "progress" {
			if pm, ok := v.(map[string]any); ok {
				for pk, pv := range pm {
					if pv == nil {
						continue
					}
					lpk := strings.ToLower(strings.TrimSpace(pk))
					if isDirectNativeArgCarrierKey(lpk) {
						if hasStringifiedDuplicateJSONKeys(pv) {
							return true
						}
						directTotal++
					} else if isStrictDeltaCarrierKey(lpk) {
						if hasStringifiedDuplicateJSONKeys(pv) {
							return true
						}
						deltaTotal++
					}
				}
			}
		}
	}
	return directTotal > 1 || (directTotal == 0 && deltaTotal > 1)
}

func (p *preparedNativeAttempt) reconcileAnonNativePendingSlots(hintClientToolName string) {
	if p == nil {
		return
	}
	if p.stepTracker == nil || !p.stepTracker.HasAnonymousStarted() {
		p.anonNativePendingSlots = nil
		return
	}
	p.syncAnonPendingSlotToolNames()
	// Step 1: Drop any slot whose bound trackerKey is no longer an active started anonymous slot.
	kept := p.anonNativePendingSlots[:0]
	for _, s := range p.anonNativePendingSlots {
		if s.trackerKey != "" && !p.stepTracker.HasAnonymousStartedKey(s.trackerKey) {
			continue
		}
		kept = append(kept, s)
	}
	p.anonNativePendingSlots = kept
	// Step 2: Fallback count reconciliation for slots without a bound trackerKey.
	wantCount := p.stepTracker.AnonymousStartedCount()
	norm := strings.ToLower(strings.TrimSpace(hintClientToolName))
	for len(p.anonNativePendingSlots) > wantCount {
		rmIdx := -1
		if norm != "" {
			for i, s := range p.anonNativePendingSlots {
				if !s.sawUnambiguous && s.toolName == norm {
					rmIdx = i
					break
				}
			}
		}
		if rmIdx < 0 {
			for i, s := range p.anonNativePendingSlots {
				if !s.sawUnambiguous && (norm == "" || s.toolName == "") {
					rmIdx = i
					break
				}
			}
		}
		if rmIdx < 0 && norm != "" {
			for i, s := range p.anonNativePendingSlots {
				if s.toolName == norm {
					rmIdx = i
					break
				}
			}
		}
		if rmIdx < 0 {
			rmIdx = 0
		}
		p.anonNativePendingSlots = append(p.anonNativePendingSlots[:rmIdx], p.anonNativePendingSlots[rmIdx+1:]...)
	}
}

func (p *preparedNativeAttempt) syncAnonNativePendingSlots() {
	p.reconcileAnonNativePendingSlots("")
}

func isForeignWrapperFrame(isNative bool, toolName string, plMap map[string]any) bool {
	if isNative {
		return false
	}
	tn := strings.TrimSpace(toolName)
	if tn != "" {
		return strings.EqualFold(tn, nativeoutpost.NativeClientConnectorName) || transport.IsVirtualOutpostToolName(tn)
	}
	if hasNativeClientConnector(plMap) {
		return true
	}
	if nested := extractNestedNativeToolName(plMap); nested != "" && transport.IsVirtualOutpostToolName(nested) {
		return true
	}
	for _, k := range []string{"tool_name", "toolName", "name", "action_id", "actionId"} {
		if s, ok := plMap[k].(string); ok && transport.IsVirtualOutpostToolName(s) {
			return true
		}
	}
	return false
}

func decodeJSONUseNumber(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	return dec.Decode(dst)
}

func isStrictAmbiguousFrameMeta(k string, v any) bool {
	lk := strings.ToLower(strings.TrimSpace(k))
	switch lk {
	case "type", "id", "tool_id", "toolid", "tool_call_id", "toolcallid",
		"call_id", "callid", "tool_use_id", "tooluseid",
		"tool_name", "toolname", "title", "status", "scope",
		"thread_id", "threadid", "session_id", "sessionid",
		"kernel_thread_id", "kernelthreadid", "root_session_id", "rootsessionid",
		"outpost_id", "outpostid", "message_id", "messageid",
		"is_error", "iserror":
		switch v.(type) {
		case nil, bool, json.Number, string:
			return true
		default:
			return false
		}
	case "turn_id", "turnid", "seq", "sequence", "timestamp",
		"index", "content_block_index", "contentblockindex":
		return tools.IsSafeTelemetryScalarForAudit(v)
	default:
		return false
	}
}

func isStrictDeltaCarrierKey(lk string) bool {
	switch lk {
	case "delta", "partial_json", "arguments_delta", "argumentsdelta", "input_delta", "inputdelta":
		return true
	default:
		return false
	}
}

func canCoalesceIncompleteDelta(prevText, nextDelta string) bool {
	prevTrim := strings.TrimSpace(prevText)
	if prevTrim == "" {
		return true
	}
	if json.Valid([]byte(prevTrim)) {
		return false
	}
	nextTrimLeft := strings.TrimLeft(nextDelta, " \t\r\n")
	if strings.HasPrefix(nextTrimLeft, "{") {
		return false
	}
	if isValidJSONObjectClosingTail(prevTrim) {
		return false
	}
	return true
}

// isValidJSONObjectClosingTail reports whether prevTrim ends with an unquoted '}' that
// syntactically closes an outer JSON object (even across nested arrays/objects and string
// boundaries), preventing adjacent parallel delta tails from coalescing into invalid JSON.
func isValidJSONObjectClosingTail(prevTrim string) bool {
	if !strings.HasSuffix(prevTrim, "}") {
		return false
	}
	const maxCloseDepth = 64
	startStates := []struct {
		inStr bool
		esc   bool
	}{
		{inStr: false, esc: false},
		{inStr: true, esc: false},
		{inStr: true, esc: true},
	}
	for _, st := range startStates {
		inStr := st.inStr
		esc := st.esc
		var openStack []byte
		var unmatchedCloses []byte
		overflow := false
		for i := 0; i < len(prevTrim); i++ {
			c := prevTrim[i]
			if inStr {
				if esc {
					esc = false
					continue
				}
				if c == '\\' {
					esc = true
					continue
				}
				if c == '"' {
					inStr = false
				}
				continue
			}
			switch c {
			case '"':
				inStr = true
			case '{', '[':
				if len(openStack) >= maxCloseDepth {
					overflow = true
					break
				}
				openStack = append(openStack, c)
			case '}':
				if len(openStack) > 0 {
					if openStack[len(openStack)-1] != '{' {
						overflow = true
						break
					}
					openStack = openStack[:len(openStack)-1]
				} else {
					if len(unmatchedCloses) >= maxCloseDepth {
						overflow = true
						break
					}
					unmatchedCloses = append(unmatchedCloses, '}')
				}
			case ']':
				if len(openStack) > 0 {
					if openStack[len(openStack)-1] != '[' {
						overflow = true
						break
					}
					openStack = openStack[:len(openStack)-1]
				} else {
					if len(unmatchedCloses) >= maxCloseDepth {
						overflow = true
						break
					}
					unmatchedCloses = append(unmatchedCloses, ']')
				}
			}
			if overflow {
				break
			}
		}
		if overflow || inStr || esc || len(openStack) != 0 || len(unmatchedCloses) == 0 || unmatchedCloses[len(unmatchedCloses)-1] != '}' {
			continue
		}
		var outer strings.Builder
		for i := len(unmatchedCloses) - 1; i >= 1; i-- {
			if unmatchedCloses[i] == '}' {
				outer.WriteString(`{"_":`)
			} else {
				outer.WriteByte('[')
			}
		}
		outerPrefix := outer.String()
		var innerPrefixes []string
		if unmatchedCloses[0] == '}' {
			if st.inStr && st.esc {
				innerPrefixes = []string{`{"_":"\`, `{"\`}
			} else if st.inStr {
				innerPrefixes = []string{`{"_":"`, `{"`}
			} else {
				innerPrefixes = []string{
					`{`, `{"_"`, `{"_":`, `{"_":1`, `{"_":0`, `{"_":1e`,
					`{"_":t`, `{"_":tr`, `{"_":tru`,
					`{"_":f`, `{"_":fa`, `{"_":fal`, `{"_":fals`,
					`{"_":n`, `{"_":nu`, `{"_":nul`,
				}
			}
		} else {
			if st.inStr && st.esc {
				innerPrefixes = []string{`["\`}
			} else if st.inStr {
				innerPrefixes = []string{`["`}
			} else {
				innerPrefixes = []string{
					`[`, `[1`, `[0`, `[1e`,
					`[t`, `[tr`, `[tru`,
					`[f`, `[fa`, `[fal`, `[fals`,
					`[n`, `[nu`, `[nul`,
				}
			}
		}
		for _, ip := range innerPrefixes {
			if json.Valid([]byte(outerPrefix + ip + prevTrim)) {
				return true
			}
		}
	}
	return false
}

func extractPureAmbiguousDelta(payload json.RawMessage) (string, bool) {
	if len(payload) == 0 || tools.ValidateJSONNoDuplicateKeys(payload) != nil {
		return "", false
	}
	var m map[string]any
	if decodeJSONUseNumber(payload, &m) != nil || len(m) == 0 {
		return "", false
	}
	var (
		foundDelta bool
		deltaText  string
	)
	for k, v := range m {
		lk := strings.ToLower(strings.TrimSpace(k))
		if isStrictDeltaCarrierKey(lk) {
			s, ok := v.(string)
			if !ok || foundDelta {
				return "", false
			}
			deltaText = s
			foundDelta = true
			continue
		}
		if lk == "progress" {
			pm, ok := v.(map[string]any)
			if !ok || len(pm) == 0 {
				return "", false
			}
			for pk, pv := range pm {
				lpk := strings.ToLower(strings.TrimSpace(pk))
				if isStrictDeltaCarrierKey(lpk) {
					s, okS := pv.(string)
					if !okS || foundDelta {
						return "", false
					}
					deltaText = s
					foundDelta = true
					continue
				}
				if (lpk == "status" || lpk == "message" || lpk == "phase" || lpk == "percent") && tools.IsSafeTelemetryScalarForAudit(pv) {
					continue
				}
				return "", false
			}
			continue
		}
		if isStrictAmbiguousFrameMeta(k, v) {
			continue
		}
		return "", false
	}
	if !foundDelta {
		return "", false
	}
	return deltaText, true
}

func (p *preparedNativeAttempt) recordAmbiguousAnonArgFrame(frameType string, payload json.RawMessage) bool {
	if p == nil {
		return false
	}
	if d, okPure := extractPureAmbiguousDelta(payload); okPure && len(p.ambiguousAnonArgFrames) > 0 {
		last := &p.ambiguousAnonArgFrames[len(p.ambiguousAnonArgFrames)-1]
		if last.isPureDelta && last.frameType == frameType && last.seq == p.anonEventSeq &&
			canCoalesceIncompleteDelta(last.deltaText, d) {
			completesPendingSlot := false
			for _, s := range p.anonNativePendingSlots {
				if !s.sawUnambiguous && s.unambiguousDelta != "" {
					cand := strings.TrimSpace(s.unambiguousDelta + last.deltaText)
					if len(cand) >= 2 && cand[0] == '{' && json.Valid([]byte(cand)) {
						completesPendingSlot = true
						break
					}
				}
			}
			if !completesPendingSlot {
				nextText := last.deltaText + d
				rebuilt, err := tools.MarshalJSONNoEscapeHTML(map[string]any{"delta": nextText})
				if err == nil {
					newTotal := p.ambiguousAnonBytes - len(last.payload) + len(rebuilt)
					if newTotal > maxAmbiguousAnonArgBytes {
						return false
					}
					last.deltaText = nextText
					last.payload = rebuilt
					p.ambiguousAnonBytes = newTotal
					return true
				}
			}
		}
	}
	if len(p.ambiguousAnonArgFrames) >= maxAmbiguousAnonArgFrames || p.ambiguousAnonBytes+len(payload) > maxAmbiguousAnonArgBytes {
		return false
	}
	cp := append(json.RawMessage(nil), payload...)
	d, okPure := extractPureAmbiguousDelta(cp)
	p.ambiguousAnonArgFrames = append(p.ambiguousAnonArgFrames, ambiguousAnonArgFrame{
		frameType:   frameType,
		payload:     cp,
		seq:         p.nextAnonSeq(),
		isPureDelta: okPure,
		deltaText:   d,
	})
	p.ambiguousAnonBytes += len(cp)
	return true
}

func jsonValuesCanonicalEqual(a, b any) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	switch va := a.(type) {
	case map[string]any:
		vb, ok := b.(map[string]any)
		if !ok || len(va) != len(vb) {
			return false
		}
		for k, av := range va {
			bv, exists := vb[k]
			if !exists || !jsonValuesCanonicalEqual(av, bv) {
				return false
			}
		}
		return true
	case []any:
		vb, ok := b.([]any)
		if !ok || len(va) != len(vb) {
			return false
		}
		for i := range va {
			if !jsonValuesCanonicalEqual(va[i], vb[i]) {
				return false
			}
		}
		return true
	case json.Number:
		vb, ok := b.(json.Number)
		return ok && va.String() == vb.String()
	case string:
		vb, ok := b.(string)
		return ok && va == vb
	case bool:
		vb, ok := b.(bool)
		return ok && va == vb
	default:
		return false
	}
}

func extractStrictSingleArgObjectFromRawFrame(payload json.RawMessage) (map[string]any, bool) {
	if len(payload) == 0 || tools.ValidateJSONNoDuplicateKeys(payload) != nil {
		return nil, false
	}
	var m map[string]any
	if decodeJSONUseNumber(payload, &m) != nil || len(m) == 0 {
		return nil, false
	}
	isCarrier := func(lk string) bool {
		switch lk {
		case "arguments", "input", "parameters", "params", "args", "rawinput", "raw_input",
			"delta", "input_delta", "inputdelta", "arguments_delta", "argumentsdelta", "partial_json", "progress":
			return true
		default:
			return false
		}
	}
	carrierKey := ""
	carrierLower := ""
	var carrierVal any
	for k, v := range m {
		lk := strings.ToLower(strings.TrimSpace(k))
		if isCarrier(lk) {
			if carrierKey != "" {
				return nil, false
			}
			carrierKey = k
			carrierLower = lk
			carrierVal = v
			continue
		}
		if !isStrictAmbiguousFrameMeta(k, v) {
			return nil, false
		}
	}
	if carrierKey == "" || carrierVal == nil {
		return nil, false
	}
	decodeObjStr := func(raw string) (map[string]any, bool) {
		trimmed := strings.TrimSpace(raw)
		if len(trimmed) < 2 || trimmed[0] != '{' || tools.ValidateJSONNoDuplicateKeys([]byte(trimmed)) != nil {
			return nil, false
		}
		var sub map[string]any
		if decodeJSONUseNumber([]byte(trimmed), &sub) != nil || len(sub) == 0 {
			return nil, false
		}
		return sub, true
	}
	switch carrierLower {
	case "delta", "input_delta", "inputdelta", "arguments_delta", "argumentsdelta", "partial_json":
		s, ok := carrierVal.(string)
		if !ok {
			return nil, false
		}
		return decodeObjStr(s)
	case "progress":
		pm, ok := carrierVal.(map[string]any)
		if !ok || len(pm) == 0 {
			return nil, false
		}
		deltaStr := ""
		foundDelta := false
		for pk, pv := range pm {
			lpk := strings.ToLower(strings.TrimSpace(pk))
			if isStrictDeltaCarrierKey(lpk) {
				s, okS := pv.(string)
				if !okS || foundDelta {
					return nil, false
				}
				deltaStr = s
				foundDelta = true
				continue
			}
			if (lpk == "status" || lpk == "message" || lpk == "phase" || lpk == "percent") && tools.IsSafeTelemetryScalarForAudit(pv) {
				continue
			}
			return nil, false
		}
		if !foundDelta {
			return nil, false
		}
		return decodeObjStr(deltaStr)
	default:
		switch x := carrierVal.(type) {
		case map[string]any:
			if len(x) == 0 {
				return nil, false
			}
			return x, true
		case string:
			return decodeObjStr(x)
		default:
			return nil, false
		}
	}
}

func (p *preparedNativeAttempt) consumeMatchingAmbiguousArgFrames(callToolName string, callInput json.RawMessage, consumedAnonKey string) {
	if p == nil || len(p.anonNativePendingSlots) == 0 {
		return
	}
	normCall := strings.ToLower(strings.TrimSpace(callToolName))
	consumedIdx := -1
	if consumedAnonKey != "" && p.stepTracker != nil {
		resolvedConsumed := p.stepTracker.ResolveAnonymousKey(consumedAnonKey)
		for i, s := range p.anonNativePendingSlots {
			if s.trackerKey != "" && p.stepTracker.ResolveAnonymousKey(s.trackerKey) == resolvedConsumed {
				consumedIdx = i
				break
			}
		}
	}
	hasExact := false
	if normCall != "" {
		for _, s := range p.anonNativePendingSlots {
			if s.toolName == normCall {
				hasExact = true
				break
			}
		}
	}
	isCompatible := func(s anonNativePendingSlot) bool {
		if hasExact {
			return s.toolName == normCall
		}
		return s.toolName == "" || normCall == ""
	}
	hasAnyCompat := false
	for _, s := range p.anonNativePendingSlots {
		if isCompatible(s) {
			hasAnyCompat = true
			break
		}
	}
	if !hasAnyCompat {
		return
	}

	removeSlot := func(slotIdx int) {
		popped := p.anonNativePendingSlots[slotIdx]
		if consumedIdx >= 0 && consumedIdx != slotIdx && popped.trackerKey != "" && p.stepTracker != nil && p.stepTracker.HasAnonymousStartedKey(popped.trackerKey) {
			survivingName := p.anonNativePendingSlots[consumedIdx].toolName
			p.anonNativePendingSlots[consumedIdx].trackerKey = popped.trackerKey
			if survivingName != "" || !p.stepTracker.HasAnonymousApprovedKey(popped.trackerKey) {
				p.stepTracker.SetAnonymousKeyToolName(popped.trackerKey, survivingName)
			} else if popped.toolName != "" {
				p.anonNativePendingSlots[consumedIdx].toolName = popped.toolName
			}
		}
		p.anonNativePendingSlots = append(p.anonNativePendingSlots[:slotIdx], p.anonNativePendingSlots[slotIdx+1:]...)
	}

	var callObj map[string]any
	if len(p.ambiguousAnonArgFrames) > 0 && len(callInput) > 0 && decodeJSONUseNumber(callInput, &callObj) == nil && len(callObj) > 0 {
		bestSlotForSeq := func(frameSeq uint64, requirePrefix bool) int {
			best := -1
			for i, s := range p.anonNativePendingSlots {
				if s.sawUnambiguous || !isCompatible(s) || s.startSeq >= frameSeq {
					continue
				}
				if requirePrefix && s.unambiguousDelta == "" {
					continue
				}
				if best < 0 || s.startSeq > p.anonNativePendingSlots[best].startSeq {
					best = i
				}
			}
			return best
		}
		// Pass 1: exact canonical match on a single frame strictly after a compatible !sawUnambiguous slot's startSeq.
		for i, f := range p.ambiguousAnonArgFrames {
			if obj, ok := extractStrictSingleArgObjectFromRawFrame(f.payload); ok && jsonValuesCanonicalEqual(obj, callObj) {
				if idx := bestSlotForSeq(f.seq, false); idx >= 0 {
					p.ambiguousAnonBytes -= len(f.payload)
					if p.ambiguousAnonBytes < 0 {
						p.ambiguousAnonBytes = 0
					}
					p.ambiguousAnonArgFrames = append(p.ambiguousAnonArgFrames[:i], p.ambiguousAnonArgFrames[i+1:]...)
					removeSlot(idx)
					return
				}
			}
		}
		// Pass 2: contiguous pure delta run strictly after a compatible !sawUnambiguous slot's startSeq
		// (preferring the closest preceding slot whose unambiguousDelta prefix + joined equals callObj,
		// otherwise matching joined across >=2 contiguous pure delta frames).
		for start := 0; start < len(p.ambiguousAnonArgFrames); start++ {
			if !p.ambiguousAnonArgFrames[start].isPureDelta {
				continue
			}
			startSeq := p.ambiguousAnonArgFrames[start].seq
			var joined strings.Builder
			for end := start; end < len(p.ambiguousAnonArgFrames) && p.ambiguousAnonArgFrames[end].isPureDelta; end++ {
				joined.WriteString(p.ambiguousAnonArgFrames[end].deltaText)
				bestPrefixIdx := -1
				for i, s := range p.anonNativePendingSlots {
					if s.sawUnambiguous || !isCompatible(s) || s.startSeq >= startSeq || s.unambiguousDelta == "" {
						continue
					}
					cand := strings.TrimSpace(s.unambiguousDelta + joined.String())
					if len(cand) < 2 || cand[0] != '{' || tools.ValidateJSONNoDuplicateKeys([]byte(cand)) != nil {
						continue
					}
					var sub map[string]any
					if decodeJSONUseNumber([]byte(cand), &sub) == nil && jsonValuesCanonicalEqual(sub, callObj) {
						if bestPrefixIdx < 0 || s.startSeq > p.anonNativePendingSlots[bestPrefixIdx].startSeq {
							bestPrefixIdx = i
						}
					}
				}
				if bestPrefixIdx >= 0 {
					for k := start; k <= end; k++ {
						p.ambiguousAnonBytes -= len(p.ambiguousAnonArgFrames[k].payload)
					}
					if p.ambiguousAnonBytes < 0 {
						p.ambiguousAnonBytes = 0
					}
					p.ambiguousAnonArgFrames = append(p.ambiguousAnonArgFrames[:start], p.ambiguousAnonArgFrames[end+1:]...)
					removeSlot(bestPrefixIdx)
					return
				}
				if end > start {
					cand := strings.TrimSpace(joined.String())
					if len(cand) >= 2 && cand[0] == '{' && tools.ValidateJSONNoDuplicateKeys([]byte(cand)) == nil {
						var sub map[string]any
						if decodeJSONUseNumber([]byte(cand), &sub) == nil && jsonValuesCanonicalEqual(sub, callObj) {
							if idx := bestSlotForSeq(startSeq, false); idx >= 0 {
								for k := start; k <= end; k++ {
									p.ambiguousAnonBytes -= len(p.ambiguousAnonArgFrames[k].payload)
								}
								if p.ambiguousAnonBytes < 0 {
									p.ambiguousAnonBytes = 0
								}
								p.ambiguousAnonArgFrames = append(p.ambiguousAnonArgFrames[:start], p.ambiguousAnonArgFrames[end+1:]...)
								removeSlot(idx)
								return
							}
						}
					}
				}
			}
		}
	}

	// No ambiguous frame matched: prefer a compatible sawUnambiguous slot (so inline-arg
	// completions never steal a sibling streaming slot), then consumedIdx, then first compatible.
	slotIdx := -1
	if consumedIdx >= 0 && isCompatible(p.anonNativePendingSlots[consumedIdx]) && p.anonNativePendingSlots[consumedIdx].sawUnambiguous {
		slotIdx = consumedIdx
	}
	if slotIdx < 0 {
		for i, s := range p.anonNativePendingSlots {
			if isCompatible(s) && s.sawUnambiguous {
				slotIdx = i
				break
			}
		}
	}
	if slotIdx < 0 && consumedIdx >= 0 && isCompatible(p.anonNativePendingSlots[consumedIdx]) {
		slotIdx = consumedIdx
	}
	if slotIdx < 0 {
		for i, s := range p.anonNativePendingSlots {
			if isCompatible(s) {
				slotIdx = i
				break
			}
		}
	}
	if slotIdx >= 0 {
		removeSlot(slotIdx)
	}
}

func (p *preparedNativeAttempt) completeAnonCloudToolAndReplay(allowCloudSandbox bool, doneToolName string) (blockedTool string, blocked bool) {
	if p == nil {
		return "", false
	}
	normDone := strings.ToLower(strings.TrimSpace(doneToolName))
	matchIdx := -1
	for i, slot := range p.activeAnonCloudTools {
		if normDone != "" && strings.EqualFold(slot.name, normDone) {
			matchIdx = i
			break
		}
	}
	if matchIdx < 0 && normDone == "" && len(p.activeAnonCloudTools) > 0 {
		matchIdx = 0
	}
	var slot anonCloudToolInstance
	if matchIdx >= 0 {
		slot = p.activeAnonCloudTools[matchIdx]
		p.activeAnonCloudTools = append(p.activeAnonCloudTools[:matchIdx], p.activeAnonCloudTools[matchIdx+1:]...)
	}
	if !allowCloudSandbox && p.cloudAuditor != nil && len(p.ambiguousAnonArgFrames) > 0 {
		target := firstNonEmptyStr(strings.TrimSpace(doneToolName), slot.name, p.cloudAuditor.ResolveToolName("", ""))
		for _, f := range p.ambiguousAnonArgFrames {
			if matchIdx >= 0 && f.seq < slot.startSeq {
				continue
			}
			if p.cloudAuditor.AuditEvent(f.frameType, "", target, f.payload) != tools.CloudToolAllow {
				p.ambiguousAnonArgFrames = nil
				p.ambiguousAnonBytes = 0
				return target, true
			}
		}
	}
	if len(p.activeAnonCloudTools) == 0 {
		p.ambiguousAnonArgFrames = nil
		p.ambiguousAnonBytes = 0
	}
	return "", false
}

func (p *preparedNativeAttempt) replayAllRemainingAmbiguousAnonCloudFrames(allowCloudSandbox bool) (blockedTool string, blocked bool) {
	if p == nil || len(p.ambiguousAnonArgFrames) == 0 {
		return "", false
	}
	frames := p.ambiguousAnonArgFrames
	p.ambiguousAnonArgFrames = nil
	p.ambiguousAnonBytes = 0
	if allowCloudSandbox || p.cloudAuditor == nil {
		return "", false
	}
	if len(p.activeAnonCloudTools) > 0 {
		for _, slot := range p.activeAnonCloudTools {
			for _, f := range frames {
				if f.seq < slot.startSeq {
					continue
				}
				if p.cloudAuditor.AuditEvent(f.frameType, "", slot.name, f.payload) != tools.CloudToolAllow {
					return slot.name, true
				}
			}
		}
		return "", false
	}
	target := firstNonEmptyStr(p.cloudAuditor.ResolveToolName("", ""))
	if target == "" || isRetryableNativeUITool(target) {
		return "", false
	}
	for _, f := range frames {
		if p.cloudAuditor.AuditEvent(f.frameType, "", target, f.payload) != tools.CloudToolAllow {
			return target, true
		}
	}
	return "", false
}

func (p *preparedNativeAttempt) auditImmediateOversizedAmbiguousFrame(allowCloudSandbox bool, frameType string, payload json.RawMessage) (blockedTool string, blocked bool) {
	if allowCloudSandbox || p == nil || p.cloudAuditor == nil {
		return "", false
	}
	if len(p.activeAnonCloudTools) > 0 {
		for _, slot := range p.activeAnonCloudTools {
			if p.cloudAuditor.AuditEvent(frameType, "", slot.name, payload) != tools.CloudToolAllow {
				return slot.name, true
			}
		}
		return "", false
	}
	if p.cloudAuditor.HasActiveAnonymous() {
		target := p.cloudAuditor.ResolveToolName("", "")
		if !isRetryableNativeUITool(target) && p.cloudAuditor.AuditEvent(frameType, "", target, payload) != tools.CloudToolAllow {
			return firstNonEmptyStr(target, "anonymous_cloud_tool"), true
		}
	}
	return "", false
}

func resolveNativeTrackerClientName(reg *nativeoutpost.ToolRegistry, toolName string, plMap map[string]any) string {
	if resolved := reg.ResolveClientName(toolName); resolved != "" {
		return resolved
	}
	if nested := extractNestedNativeToolName(plMap); nested != "" {
		if resolved := reg.ResolveClientName(nested); resolved != "" {
			return resolved
		}
	}
	if plMap != nil {
		for _, k := range []string{"tool_name", "toolName", "name", "action_id", "actionId"} {
			if s, ok := plMap[k].(string); ok && strings.TrimSpace(s) != "" {
				if resolved := reg.ResolveClientName(strings.TrimSpace(s)); resolved != "" {
					return resolved
				}
			}
		}
	}
	if strings.EqualFold(strings.TrimSpace(toolName), nativeoutpost.NativeClientConnectorName) {
		return ""
	}
	return toolName
}

func onlyMCPWrapperKeys(m map[string]any) bool {
	if len(m) == 0 {
		return false
	}
	for k := range m {
		switch k {
		case "name", "tool_name", "toolName", "action_id", "actionId", "action",
			"arguments", "input", "parameters", "params", "connector_id", "connectorId",
			"outpost_id", "outpostId", "_quickwork":
		default:
			return false
		}
	}
	return true
}

func hasMCPInnerArgsKey(m map[string]any) bool {
	for _, k := range []string{"arguments", "input", "parameters", "params"} {
		if _, ok := m[k]; ok {
			return true
		}
	}
	return false
}

func hasNativeOutpostProof(plMap map[string]any, sessOutpostID string) bool {
	if len(plMap) == 0 {
		return false
	}
	qw := nativeoutpost.ExtractQuickworkMetadata(plMap)
	qwOut := strings.TrimSpace(qw.OutpostID)
	topOut := ""
	for _, k := range []string{"outpost_id", "outpostId"} {
		if s, ok := plMap[k].(string); ok && strings.TrimSpace(s) != "" {
			topOut = strings.TrimSpace(s)
			break
		}
	}
	if topOut == "" && qwOut == "" {
		return false
	}
	if sessOutpostID != "" && ((topOut != "" && topOut != sessOutpostID) || (qwOut != "" && qwOut != sessOutpostID)) {
		return false
	}
	return true
}

func extractNestedNativeToolName(plMap map[string]any) string {
	if len(plMap) == 0 {
		return ""
	}
	for _, k := range []string{"action_id", "actionId"} {
		if s, ok := plMap[k].(string); ok && strings.TrimSpace(s) != "" && !strings.EqualFold(strings.TrimSpace(s), nativeoutpost.NativeClientConnectorName) {
			return strings.TrimSpace(s)
		}
	}
	if sncs, okS := plMap["_sncs"].(map[string]any); okS {
		for _, k := range []string{"action_id", "actionId"} {
			if s, ok := sncs[k].(string); ok && strings.TrimSpace(s) != "" && !strings.EqualFold(strings.TrimSpace(s), nativeoutpost.NativeClientConnectorName) {
				return strings.TrimSpace(s)
			}
		}
	}
	for _, k := range []string{"params", "arguments", "input", "parameters"} {
		v, ok := plMap[k]
		if !ok || v == nil {
			continue
		}
		var sub map[string]any
		switch x := v.(type) {
		case map[string]any:
			sub = x
		case string:
			if s := strings.TrimSpace(x); s != "" {
				_ = json.Unmarshal([]byte(s), &sub)
			}
		}
		if len(sub) == 0 {
			continue
		}
		if innerParams, okP := sub["params"].(map[string]any); okP && onlyMCPWrapperKeys(innerParams) {
			for _, nk := range []string{"name", "tool_name", "toolName", "action_id", "actionId"} {
				if s, okS := innerParams[nk].(string); okS && strings.TrimSpace(s) != "" {
					return strings.TrimSpace(s)
				}
			}
		}
		if !onlyMCPWrapperKeys(sub) {
			continue
		}
		if k != "params" && !hasMCPInnerArgsKey(sub) {
			// Skip flat business objects like {"name": "my-team"} unless accompanied by an inner args wrapper.
			continue
		}
		for _, nk := range []string{"name", "tool_name", "toolName", "action_id", "actionId"} {
			if s, okS := sub[nk].(string); okS && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func extractNativeOuterThreadID(frame transport.Frame, plMap map[string]any) string {
	outer := firstNonEmptyStr(
		frame.ThreadID,
		frame.SessionID,
		extractStringField(frame.Payload, "thread_id", "session_id", "conversation_id", "threadId", "sessionId", "conversationId"),
	)
	if outer == "" && plMap != nil {
		if sncs, ok := plMap["_sncs"].(map[string]any); ok {
			for _, k := range []string{"sessionId", "session_id", "threadId", "thread_id", "conversationId", "conversation_id"} {
				if s, okS := sncs[k].(string); okS && strings.TrimSpace(s) != "" {
					return strings.TrimSpace(s)
				}
			}
		}
	}
	return outer
}

func decodeJSONMapUseNumber(raw []byte) map[string]any {
	if len(raw) == 0 {
		return nil
	}
	var m map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if dec.Decode(&m) != nil {
		return nil
	}
	return m
}

func (e *Executor) handleNativePermissionFrame(
	prep *preparedNativeAttempt,
	frame transport.Frame,
	ft string,
	plMap map[string]any,
) (handled bool, approved bool, err error) {
	statusSub := ""
	if ft == "status" {
		statusSub = strings.ToLower(extractStringField(frame.Payload, "type"))
	}
	isPermFrame := ft == "permission_request" || statusSub == "permission_request" ||
		ft == "approval_requested" || statusSub == "approval_requested" ||
		ft == "task_awaiting_approval" || statusSub == "task_awaiting_approval"

	if isPermFrame {
		sncsMap, _ := plMap["_sncs"].(map[string]any)
		var rawMap map[string]any
		if len(frame.Raw) > 0 {
			rawMap = decodeJSONMapUseNumber(frame.Raw)
		}
		if sncsMap == nil && rawMap != nil {
			sncsMap, _ = rawMap["_sncs"].(map[string]any)
		}
		pickPermStr := func(keys ...string) string {
			if v := extractStringField(frame.Payload, keys...); v != "" {
				return v
			}
			if v := extractStringField(frame.Raw, keys...); v != "" {
				return v
			}
			if sncsMap != nil {
				for _, k := range keys {
					if s, ok := sncsMap[k].(string); ok && strings.TrimSpace(s) != "" {
						return strings.TrimSpace(s)
					}
				}
			}
			return ""
		}
		_, ownOutFromMeta, _ := transport.ExtractFrameSessionOwnership(frame)
		reqOutpost := firstNonEmptyStr(pickPermStr("outpost_id", "outpostId"), ownOutFromMeta)
		if reqOutpost != "" && reqOutpost != prep.sess.OutpostID {
			return true, false, nil
		}
		connectorID := pickPermStr("connector_id", "connectorId")
		actionID := pickPermStr("action_id", "actionId")

		if connectorID == nativeoutpost.NativeClientConnectorName {
			outerTID := extractNativeOuterThreadID(frame, plMap)
			_, ownedOuter := prep.ownThreadIDs[outerTID]
			hasVerifiedSessionOutpost := (reqOutpost != "" && reqOutpost == prep.sess.OutpostID) || (outerTID != "" && ownedOuter)
			if !prep.reg.IsRegisteredModelToolNameStrict(actionID, hasVerifiedSessionOutpost) {
				return true, false, nil
			}
			prep.preloadWatcher.Confirm()
			approval := map[string]any{
				"type":        "tool_approval",
				"scope":       "ALLOW_ONCE",
				"connectorId": connectorID,
				"actionId":    actionID,
				"sessionId":   prep.sess.ThreadID,
			}
			if v := pickPermStr("params_hash", "paramsHash"); v != "" {
				approval["paramsHash"] = v
			}
			if p, ok := plMap["params"]; ok && p != nil {
				approval["params"] = p
			} else if sncsMap != nil {
				if p, okS := sncsMap["params"]; okS && p != nil {
					approval["params"] = p
				}
			} else if rawMap != nil {
				if p, okR := rawMap["params"]; okR && p != nil {
					approval["params"] = p
				}
			}
			if v := pickPermStr("agent_id", "agentId"); v != "" {
				approval["agentId"] = v
			}
			if v := pickPermStr("conversation_id", "conversationId"); v != "" {
				approval["conversationId"] = v
			}
			permToolUseID := pickPermStr("call_tool_use_id", "callToolUseId", "tool_use_id", "toolUseId")
			if permToolUseID != "" {
				approval["toolUseId"] = permToolUseID
			}
			clientAction := actionID
			if resolved := prep.reg.ResolveClientName(actionID); resolved != "" {
				clientAction = resolved
			}
			prep.stepTracker.MarkApproved(permToolUseID, clientAction)
			prep.syncAnonPendingSlotToolNames()
			prep.stepTracker.NoteSubstepToolActivity()
			if strings.TrimSpace(permToolUseID) == "" {
				prep.activeAnonRetryableUITool = ""
				prep.lastAnonIsNative = prep.stepTracker.HasAnonymousStarted()
			}
			_ = prep.sess.Conn.Send(approval)
			return true, true, nil
		}
	}

	if ft == "tool_call" {
		return false, false, nil
	}

	if resp, _, autoHandled := transport.AutoRefusalResponseForSession(frame, prep.sess.ThreadID); autoHandled {
		prep.interactiveDenials++
		if prep.interactiveDenials > maxInteractiveApprovalsPerTurn {
			return true, false, abi.NewError(abi.ErrorCodePluginError, errApprovalCapExceeded.Error(), http.StatusBadGateway)
		}
		if resp != nil {
			_ = prep.sess.Conn.Send(resp)
		}
		return true, false, nil
	}
	return false, false, nil
}

func (e *Executor) awaitNativeFirstEvent(ctx context.Context, ts *turnSession, prep *preparedNativeAttempt) error {
	firstTimeout, _, turnTimeout := e.resolveTimeouts(ts.cfg)
	eff := strings.ToLower(strings.TrimSpace(ts.thinkingEffort))
	if prep.nativeScope.HasAttachments && (eff == "high" || eff == "max") && e.firstEventTimeoutOverride == 0 && firstTimeout < 120*time.Second {
		firstTimeout = 120 * time.Second
		if turnTimeout > 0 && firstTimeout > turnTimeout {
			firstTimeout = turnTimeout
		}
	}
	timer := time.NewTimer(firstTimeout)
	defer timer.Stop()
	settleMS := ts.cfg.NativeOutpostToolSettleMS
	if settleMS <= 0 {
		settleMS = config.DefaultNativeOutpostToolSettleMS
	}
	preCommitSettle := time.Duration(settleMS) * time.Millisecond
	if preCommitSettle > firstTimeout {
		preCommitSettle = firstTimeout
	}
	preCommitApprovedWait := preCommitSettle
	if minApproved := 15 * time.Second; minApproved > preCommitApprovedWait {
		preCommitApprovedWait = minApproved
	}
	if preCommitApprovedWait > firstTimeout {
		preCommitApprovedWait = firstTimeout
	}
	var announcedSettle graceTimer
	defer announcedSettle.stop()
	chunkExtends := 0
	armPreCommitSettle := func() {
		if prep.stepTracker.HasUnfulfilledApproval() {
			announcedSettle.arm(preCommitApprovedWait)
		} else {
			announcedSettle.arm(preCommitSettle)
		}
	}
	recordKernel := func(ktid string) {
		if ktid == "" {
			return
		}
		prep.ownThreadIDs[ktid] = struct{}{}
		if prep.cloudAuditor != nil {
			prep.cloudAuditor.UpdateScope(func(s *tools.CloudToolAuditScope) {
				if s.OwnThreadIDs == nil {
					s.OwnThreadIDs = make(map[string]struct{})
				}
				s.OwnThreadIDs[ktid] = struct{}{}
			})
		}
		if tc, ok := prep.sess.Conn.(*transport.Conn); ok {
			tc.AddOwnedThreadID(ktid)
		}
	}

	sendStopGen := func() {
		if prep.sess != nil && prep.sess.Conn != nil && prep.sess.Conn.Alive() {
			_ = prep.sess.Conn.Send(map[string]any{
				"type":    "stop_generation",
				"payload": map[string]any{"thread_id": prep.sess.ThreadID, "session_id": prep.sess.ThreadID},
			})
		}
	}

	for {
		select {
		case <-ctx.Done():
			sendStopGen()
			e.nativePool.RetireSession(prep.sess, prep.sess.IsIncognito || ts.cfg.CloudSessionCleanup)
			return classifyTransportErr(ctx.Err(), false)

		case <-timer.C:
			sendStopGen()
			e.nativePool.RetireSession(prep.sess, prep.sess.IsIncognito || ts.cfg.CloudSessionCleanup)
			return abi.NewError(abi.ErrorCodeTransientTransport, fmt.Sprintf("native_outpost first event timeout (%s)", firstTimeout), http.StatusGatewayTimeout)

		case <-announcedSettle.ch():
			if tc, ok := prep.sess.Conn.(*transport.Conn); ok && tc.HasPendingChunks() && chunkExtends < 3 {
				chunkExtends++
				announcedSettle.arm(min(preCommitApprovedWait, 2*time.Second))
				continue
			}
			announcedSettle.stop()
			e.nativePool.RetireSession(prep.sess, false)
			return errEmptyUpstreamResponse

		case ev, ok := <-prep.sess.Conn.Events():
			if !ok {
				e.nativePool.RetireSession(prep.sess, false)
				return abi.NewError(abi.ErrorCodeTransientTransport, "native_outpost websocket closed before first event", http.StatusBadGateway)
			}
			if ev.Err != nil {
				e.nativePool.RetireSession(prep.sess, false)
				return classifyTransportErr(ev.Err, false)
			}

			frame := ev.Frame
			ft := strings.ToLower(strings.TrimSpace(frame.Type))
			if ft == "ping" || ft == "pong" || ft == "keepalive" || ft == "ack" ||
				ft == "connected" || ft == "session_established" || ft == "session_connected" || ft == "session_created" ||
				ft == "federate_status_ack" || ft == "federate_auth_status" {
				continue
			}

			scopeStr := firstNonEmptyStr(extractStringField(frame.Payload, "scope"), extractStringField(frame.Raw, "scope"))
			if strings.EqualFold(scopeStr, "task_stream") && !prep.sess.AllowTaskStreamScope {
				continue
			}

			// Enforce multi-thread/outpost ownership isolation BEFORE recording kernel_thread_id
			// or handling errors/events (P1-3).
			if transport.IsForeignBroadcastFrameMulti(frame, prep.ownThreadIDs, prep.sess.OutpostID) {
				continue
			}

			var plMap map[string]any
			if len(frame.Payload) > 0 {
				plMap = decodeJSONMapUseNumber(frame.Payload)
			}
			if plMap == nil {
				plMap = map[string]any{}
			}

			outerTID := extractNativeOuterThreadID(frame, plMap)
			rootTID := extractStringField(frame.Payload, "root_session_id", "rootSessionId")
			if rootTID != "" {
				if _, owned := prep.ownThreadIDs[rootTID]; !owned {
					continue
				}
			}
			if outerTID != "" {
				if _, owned := prep.ownThreadIDs[outerTID]; !owned {
					continue
				}
			}
			if ft == "tool_call" {
				if len(frame.Payload) > 0 {
					if err := tools.ValidateJSONObjectNoDuplicateKeys(frame.Payload); err != nil {
						if callID, okOwn := verifyDuplicateKeyToolCallExactCallID(frame, prep.ownThreadIDs, prep.sess.OutpostID); okOwn && prep.stepTracker.UnannounceExactKeyed(callID) {
							prep.lastAnonIsNative = prep.stepTracker.HasAnonymousStarted()
							prep.reconcileAnonNativePendingSlots("")
							resetTimer(timer, firstTimeout)
						}
						continue
					}
				}
				qw := nativeoutpost.ExtractQuickworkMetadata(plMap)
				topOutpost := extractStringField(frame.Payload, "outpost_id", "outpostId")
				callOutpost := firstNonEmptyStr(topOutpost, qw.OutpostID)
				hasProof := qw.OffloadSessionID != "" || callOutpost != "" || outerTID != ""
				_, offloadOwned := prep.ownThreadIDs[qw.OffloadSessionID]
				_, outerOwned := prep.ownThreadIDs[outerTID]
				if (qw.OffloadSessionID != "" && !offloadOwned) ||
					(topOutpost != "" && topOutpost != prep.sess.OutpostID) ||
					(qw.OutpostID != "" && qw.OutpostID != prep.sess.OutpostID) ||
					(outerTID != "" && !outerOwned) {
					continue
				}
				if !hasProof {
					sendStopGen()
					e.nativePool.RetireSession(prep.sess, true)
					return abi.NewError(abi.ErrorCodeRequestScoped, "blocked cross-session native tool_call: missing ownership proof", http.StatusForbidden)
				}
				callID := firstNonEmptyStr(
					extractStringField(frame.Payload, "tool_call_id", "toolCallId", "id", "tool_id", "toolId", "tool_use_id", "toolUseId"),
					extractStringField(frame.Raw, "tool_call_id", "toolCallId", "id"),
				)
				wireName := firstNonEmptyStr(
					extractStringField(frame.Payload, "tool_name", "toolName", "name", "action_id", "actionId"),
					extractStringField(frame.Raw, "tool_name", "toolName", "name"),
				)
				rawArgs := plMap["arguments"]
				if rawArgs == nil {
					rawArgs = plMap["params"]
				}
				if rawArgs == nil {
					rawArgs = plMap["input"]
				}
				if rawArgs == nil {
					rawArgs = plMap["parameters"]
				}
				if _, okCall := prep.reg.DecodeToolCall(wireName, rawArgs, callID); !okCall {
					sendStopGen()
					e.nativePool.RetireSession(prep.sess, true)
					return abi.NewError(abi.ErrorCodeRequestScoped, fmt.Sprintf("blocked unregistered native tool_call %q for multi-tenant isolation", wireName), http.StatusForbidden)
				}
				if ktid := extractStringField(frame.Payload, "kernel_thread_id", "kernelThreadId"); ktid != "" {
					recordKernel(ktid)
				}
				prep.stepTracker.NoteSubstepToolActivity()
				prep.preloadWatcher.Confirm()
				prep.firstEvent = &ev
				return nil
			}
			if ktid := extractStringField(frame.Payload, "kernel_thread_id", "kernelThreadId"); ktid != "" {
				recordKernel(ktid)
			}

			if handled, _, permErr := e.handleNativePermissionFrame(prep, frame, ft, plMap); handled {
				if permErr != nil {
					sendStopGen()
					e.nativePool.RetireSession(prep.sess, true)
					return permErr
				}
				resetTimer(timer, firstTimeout)
				continue
			}

			if ft == "routing_decision" || ft == "acp_metadata" {
				if rm := extractModelIDFromFrame(frame); rm != "" {
					prep.resolvedModel = rm
					e.recordObservedModel(ts.authID, ts.resolvedModel.AgentMode, rm)
				}
				resetTimer(timer, firstTimeout)
				continue
			}

			if ft == "message_start" {
				if rm := extractModelIDFromFrame(frame); rm != "" {
					prep.resolvedModel = rm
					e.recordObservedModel(ts.authID, ts.resolvedModel.AgentMode, rm)
				}
				prep.stepTracker.ReopenIfNoNativeCalls()
				prep.stepTracker.NoteSubstepProseOrStart()
				resetTimer(timer, firstTimeout)
				continue
			}

			if isUsageFrame(ft) {
				if rm := extractModelIDFromFrame(frame); rm != "" {
					prep.resolvedModel = rm
					e.recordObservedModel(ts.authID, ts.resolvedModel.AgentMode, rm)
				}
				prep.bufferedUsage = append(prep.bufferedUsage, frame)
				prep.stepTracker.OnUsageFrame()
				resetTimer(timer, firstTimeout)
				continue
			}

			if ft == "thinking_start" || ft == "thinking_complete" {
				prep.stepTracker.NoteSubstepProseOrStart()
				resetTimer(timer, firstTimeout)
				continue
			}

			if ft == "tool_progress" {
				toolID, toolName := tools.ExtractInboundToolFrameMetaForFrame(ft, frame.Payload, frame.Raw)
				if toolID != "" && toolName != "" && prep.cloudToolNames[toolID] == "" {
					prep.cloudToolNames[toolID] = toolName
				} else if toolName == "" && toolID != "" {
					toolName = prep.cloudToolNames[toolID]
				}
				hasActiveAnonCloud := prep.hasActiveAnonCloud()
				if toolName == "" && toolID == "" && hasActiveAnonCloud {
					toolName = prep.primaryAnonCloudToolName()
				}
				if toolName == "" && prep.cloudAuditor != nil && (toolID != "" || hasActiveAnonCloud) {
					toolName = prep.cloudAuditor.ResolveToolName(toolID, toolName)
				}
				if toolID == "" && toolName == "" && !hasActiveAnonCloud && prep.stepTracker.HasAnonymousAnnounced() {
					resetTimer(timer, firstTimeout)
					continue
				}
				isNative := isNativeOutpostToolEvent(prep.reg, prep.stepTracker, toolID, toolName, plMap, prep.lastAnonIsNative, !hasActiveAnonCloud, prep.hasVerifiedFrameSessionOwnership(frame, plMap))
				if isForeignWrapperFrame(isNative, toolName, plMap) {
					if prep.stepTracker.UnannounceForeign(toolID) {
						prep.lastAnonIsNative = prep.stepTracker.HasAnonymousStarted()
						prep.syncAnonNativePendingSlots()
					}
					resetTimer(timer, firstTimeout)
					continue
				}
				if !isNative && toolName == "" {
					if fb := extractFallbackCloudToolName(plMap); fb != "" {
						toolName = fb
						if toolID != "" && prep.cloudToolNames[toolID] == "" {
							prep.cloudToolNames[toolID] = fb
						}
					}
				}
				if !isNative && isRetryableNativeUITool(toolName) {
					resetTimer(timer, firstTimeout)
					continue
				}
				if !ts.cfg.AllowCloudSandboxTools && prep.cloudAuditor != nil && !isNative {
					if prep.cloudAuditor.AuditEvent(ft, toolID, toolName, frame.Payload) != tools.CloudToolAllow {
						sendStopGen()
						e.nativePool.RetireSession(prep.sess, true)
						return abi.NewError(abi.ErrorCodeRequestScoped, fmt.Sprintf("blocked cloud workspace tool %q on native_outpost turn for multi-tenant isolation", toolName), http.StatusForbidden)
					}
				}
				resetTimer(timer, firstTimeout)
				continue
			}

			if ft == "tool_complete" || ft == "tool_result" || ft == "tool_error" {
				toolID, toolName := tools.ExtractInboundToolFrameMetaForFrame(ft, frame.Payload, frame.Raw)
				if toolID != "" && toolName != "" && prep.cloudToolNames[toolID] == "" {
					prep.cloudToolNames[toolID] = toolName
				} else if toolName == "" && toolID != "" {
					toolName = prep.cloudToolNames[toolID]
				}
				hasActiveAnonCloud := prep.hasActiveAnonCloud()
				preferCloudAnon := toolID == "" && toolName == "" && (ft != "tool_error" || (hasActiveAnonCloud && (!prep.lastAnonIsNative || !hasNativeOutpostProof(plMap, prep.sess.OutpostID))))
				if preferCloudAnon {
					toolName = prep.primaryAnonCloudToolName()
				}
				if toolName == "" && prep.cloudAuditor != nil && (toolID != "" || ft != "tool_error" || preferCloudAnon) {
					toolName = prep.cloudAuditor.ResolveToolName(toolID, toolName)
				}
				isNative := isNativeOutpostToolEvent(prep.reg, prep.stepTracker, toolID, toolName, plMap, prep.lastAnonIsNative, ft == "tool_error" && !preferCloudAnon, prep.hasVerifiedFrameSessionOwnership(frame, plMap))
				if isForeignWrapperFrame(isNative, toolName, plMap) {
					if prep.stepTracker.UnannounceForeign(toolID) {
						prep.lastAnonIsNative = prep.stepTracker.HasAnonymousStarted()
						prep.syncAnonNativePendingSlots()
					}
					resetTimer(timer, firstTimeout)
					continue
				}
				if !isNative && toolName == "" {
					if fb := extractFallbackCloudToolName(plMap); fb != "" {
						toolName = fb
						if toolID != "" && prep.cloudToolNames[toolID] == "" {
							prep.cloudToolNames[toolID] = fb
						}
					}
				}
				if !isNative && isRetryableNativeUITool(toolName) {
					if toolID == "" {
						prep.activeAnonRetryableUITool = ""
					}
					if !prep.lastAnonIsNative && !prep.hasActiveAnonCloud() {
						prep.lastAnonIsNative = prep.stepTracker.HasAnonymousStarted()
					}
					prep.stepTracker.MarkSubstepBoundaryIfNoNativeCalls()
					resetTimer(timer, firstTimeout)
					continue
				}
				if !isNative && toolID == "" {
					if blockedTool, blocked := prep.completeAnonCloudToolAndReplay(ts.cfg.AllowCloudSandboxTools, toolName); blocked {
						sendStopGen()
						e.nativePool.RetireSession(prep.sess, true)
						return abi.NewError(abi.ErrorCodeRequestScoped, fmt.Sprintf("blocked cloud workspace tool %q on native_outpost turn for multi-tenant isolation", blockedTool), http.StatusForbidden)
					}
				}
				if ft == "tool_complete" || ft == "tool_result" {
					if !ts.cfg.AllowCloudSandboxTools && prep.cloudAuditor != nil && !isNative {
						if prep.cloudAuditor.AuditEvent(ft, toolID, toolName, frame.Payload) != tools.CloudToolAllow {
							sendStopGen()
							e.nativePool.RetireSession(prep.sess, true)
							return abi.NewError(abi.ErrorCodeRequestScoped, fmt.Sprintf("blocked cloud workspace tool %q on native_outpost turn for multi-tenant isolation", toolName), http.StatusForbidden)
						}
					}
					e.recordNativeRasterOutput(prep, toolID, toolName, frame.Payload)
				} else if isNative {
					resolvedClient := resolveNativeTrackerClientName(prep.reg, toolName, plMap)
					prep.stepTracker.UnannounceWithName(toolID, resolvedClient)
					prep.lastAnonIsNative = prep.stepTracker.HasAnonymousStarted()
					prep.reconcileAnonNativePendingSlots(resolvedClient)
				} else {
					if prep.cloudAuditor != nil {
						prep.cloudAuditor.MarkCompleted(toolID, toolName)
					}
				}
				if !isNative && !prep.lastAnonIsNative && !prep.hasActiveAnonCloud() {
					prep.lastAnonIsNative = prep.stepTracker.HasAnonymousStarted()
				}
				prep.stepTracker.MarkSubstepBoundaryIfNoNativeCalls()
				resetTimer(timer, firstTimeout)
				continue
			}

			if ft == "turn_aborted" {
				abCode, reason, st, retryAfter, isGuardrail := parseTurnAbortedFrame(frame, prep.piiRedactor.RedactString)
				e.nativePool.RetireSession(prep.sess, true)
				if !isNonRefusalHTTPStatus(st) && st != http.StatusBadRequest && !isExplicitNonRefusalCode(abCode) && !prep.retriedGuardrail && isRetryableBuiltInContentFilterError(abCode, reason) {
					return errNativeGuardrailRetry
				}
				if isGuardrail {
					return abi.NewError(abi.ErrorCodeRequestScoped, abi.RedactText(firstNonEmptyStr(reason, "Request blocked by Amazon Quick content guardrail.")), http.StatusBadRequest)
				}
				return classifyNativeWSError(ts, frame, abCode, firstNonEmptyStr(reason, "upstream aborted native turn"), st, retryAfter, false)
			}

			if isWSErrorFrame(ft) || isGuardrailBlockedFrame(ft) {
				code, msg, st, retryAfter := parseWSErrorFrame(frame)
				msg = prep.piiRedactor.RedactString(msg)
				e.nativePool.RetireSession(prep.sess, true)
				if isIncognitoRefused(code, msg) && prep.sess.IsIncognito {
					return errNativeIncognitoDowngrad
				}
				if !isNonRefusalHTTPStatus(st) && !isExplicitNonRefusalCode(code) && !prep.retriedGuardrail && ((isGuardrailBlockedFrame(ft) && isRetryableGuardrailBlockedFrame(frame)) || (!isGuardrailBlockedFrame(ft) && st != http.StatusBadRequest && isRetryableBuiltInContentFilterError(code, msg))) {
					return errNativeGuardrailRetry
				}
				effCode := resolveNonRefusalEffCode(code, ft, msg)
				if shouldTreatAsNonRefusalMsg(code, msg, st) {
					// Keep resolved identifier (or "" for free-form text so HTTP 400 / DLP guards remain intact).
				} else if isGuardrailBlockedFrame(ft) &&
					!isExplicitRequestScopedCode(effCode) &&
					!claudestream.IsExplicitServiceNonRefusalCode(effCode) &&
					!claudestream.IsExplicitForbiddenCode(effCode) &&
					!claudestream.IsExplicitAuthnCode(effCode) {
					effCode = ft
				}
				return classifyNativeWSError(ts, frame, effCode, msg, st, retryAfter, false)
			}

			if ft == "tool_start" || ft == "tool_arguments" || ft == "tool_arguments_edited" || ft == "tool_call_update" {
				if ft != "tool_call_update" {
					prep.stepTracker.NoteSubstepToolActivity()
				}
				toolID, toolName := tools.ExtractInboundToolFrameMetaForFrame(ft, frame.Payload, frame.Raw)
				alreadyTrackedCloudTool := (toolID != "" && prep.cloudToolNames[toolID] != "") ||
					(toolID == "" && !prep.lastAnonIsNative && prep.hasActiveAnonCloud())
				if toolID != "" && toolName != "" && prep.cloudToolNames[toolID] == "" {
					prep.cloudToolNames[toolID] = toolName
				} else if toolName == "" && toolID != "" {
					toolName = prep.cloudToolNames[toolID]
				}
				hasActiveAnonCloud := prep.hasActiveAnonCloud()
				preferCloudAnon := toolID == "" && toolName == "" && hasActiveAnonCloud &&
					(!prep.lastAnonIsNative || (ft == "tool_arguments_edited" && !hasNativeOutpostProof(plMap, prep.sess.OutpostID)))
				if preferCloudAnon {
					toolName = prep.primaryAnonCloudToolName()
				}
				if toolName == "" && prep.cloudAuditor != nil && (toolID != "" || preferCloudAnon) {
					toolName = prep.cloudAuditor.ResolveToolName(toolID, toolName)
				}
				if isNativeOutpostToolEvent(prep.reg, prep.stepTracker, toolID, toolName, plMap, prep.lastAnonIsNative, !preferCloudAnon, prep.hasVerifiedFrameSessionOwnership(frame, plMap)) {
					if (ft == "tool_arguments" || ft == "tool_call_update") && toolID == "" && toolName == "" && prep.hasActiveAnonCloudWorkspaceTool() && prep.lastAnonIsNative && !hasNativeOutpostProof(plMap, prep.sess.OutpostID) {
						wouldOverflow := len(frame.Payload) > maxAmbiguousAnonArgBytes ||
							len(prep.ambiguousAnonArgFrames) >= maxAmbiguousAnonArgFrames ||
							prep.ambiguousAnonBytes+len(frame.Payload) > maxAmbiguousAnonArgBytes
						if wouldOverflow {
							if blockedTool, blocked := prep.replayAllRemainingAmbiguousAnonCloudFrames(ts.cfg.AllowCloudSandboxTools); blocked {
								sendStopGen()
								e.nativePool.RetireSession(prep.sess, true)
								return abi.NewError(abi.ErrorCodeRequestScoped, fmt.Sprintf("blocked cloud workspace tool %q on native_outpost turn for multi-tenant isolation", blockedTool), http.StatusForbidden)
							}
							if len(frame.Payload) > maxAmbiguousAnonArgBytes {
								if blockedTool, blocked := prep.auditImmediateOversizedAmbiguousFrame(ts.cfg.AllowCloudSandboxTools, ft, frame.Payload); blocked {
									sendStopGen()
									e.nativePool.RetireSession(prep.sess, true)
									return abi.NewError(abi.ErrorCodeRequestScoped, fmt.Sprintf("blocked cloud workspace tool %q on native_outpost turn for multi-tenant isolation", blockedTool), http.StatusForbidden)
								}
							}
						}
					}
					if ft == "tool_call_update" {
						prep.stepTracker.NoteSubstepToolActivity()
					}
					prep.preloadWatcher.Confirm()
					prep.firstEvent = &ev
					return nil
				}
				if isForeignWrapperFrame(false, toolName, plMap) {
					if prep.stepTracker.UnannounceForeign(toolID) {
						prep.lastAnonIsNative = prep.stepTracker.HasAnonymousStarted()
						prep.syncAnonNativePendingSlots()
					}
					resetTimer(timer, firstTimeout)
					continue
				}
				if toolName == "" {
					if fb := extractFallbackCloudToolName(plMap); fb != "" {
						toolName = fb
						if toolID != "" && prep.cloudToolNames[toolID] == "" {
							prep.cloudToolNames[toolID] = fb
						}
					}
				}
				normTool := strings.ToLower(strings.TrimSpace(toolName))
				hasConcreteArgs := tools.HasConcreteArgsInPayload(frame.Payload, normTool)
				if ft == "tool_call_update" && (!alreadyTrackedCloudTool || hasConcreteArgs) {
					prep.stepTracker.NoteSubstepToolActivity()
				}
				if ft == "tool_start" && toolID == "" {
					prep.lastAnonIsNative = false
					if isRetryableNativeUITool(normTool) {
						prep.activeAnonRetryableUITool = normTool
					} else {
						prep.activeAnonRetryableUITool = ""
						prep.pushAnonCloudToolStart(normTool)
					}
				}
				if isRetryableNativeUITool(normTool) {
					if !prep.retriedUI {
						sendStopGen()
						e.nativePool.RetireSession(prep.sess, true)
						return errNativeRetryableUI
					}
					resetTimer(timer, firstTimeout)
					continue
				}
				if ft == "tool_call_update" && !hasConcreteArgs && toolID != "" && prep.approvedCloudToolIDs[toolID] {
					resetTimer(timer, firstTimeout)
					continue
				}
				if !ts.cfg.AllowCloudSandboxTools && prep.cloudAuditor != nil {
					if prep.cloudAuditor.AuditEvent(ft, toolID, toolName, frame.Payload) != tools.CloudToolAllow {
						if !prep.retriedUI && tools.IsInnocentLocalRepoPathViolation(frame.Payload, normTool) {
							sendStopGen()
							e.nativePool.RetireSession(prep.sess, true)
							return errNativeRetryableUI
						}
						sendStopGen()
						e.nativePool.RetireSession(prep.sess, true)
						return abi.NewError(abi.ErrorCodeRequestScoped, fmt.Sprintf("blocked cloud workspace tool %q on native_outpost turn for multi-tenant isolation", toolName), http.StatusForbidden)
					}
				}
				if toolID != "" && hasConcreteArgs {
					prep.approvedCloudToolIDs[toolID] = true
				}
				if tools.IsCloudRasterRenderTool(toolName) {
					prep.nativeScope.SawRasterTool = true
					if prep.cloudAuditor != nil {
						prep.cloudAuditor.UpdateScope(func(s *tools.CloudToolAuditScope) { s.SawRasterTool = true })
					}
					e.nativePool.UpdateRasterState(prep.sess, true, nil)
				}
				resetTimer(timer, firstTimeout)
				continue
			}

			if ft == "text_complete" {
				full := extractDeltaPayload(frame.Payload, "text", "content", "delta")
				if strings.TrimSpace(full) == "" {
					continue
				}
				prep.stepTracker.NoteSubstepProseOrStart()
				if isPseudo200UsageLimitText(full) {
					e.nativePool.RetireSession(prep.sess, true)
					return abi.NewError(abi.ErrorCodeCredentialQuota, abi.RedactText(prep.piiRedactor.RedactString(strings.TrimSpace(full))), http.StatusPaymentRequired)
				}
				if isPseudo200ContentFilterText(full) {
					e.nativePool.RetireSession(prep.sess, true)
					if !prep.retriedGuardrail {
						return errNativeGuardrailRetry
					}
					return abi.NewError(abi.ErrorCodeRequestScoped, abi.RedactText(prep.piiRedactor.RedactString(strings.TrimSpace(full))), http.StatusBadRequest)
				}
			}

			if isTextDeltaFrame(ft) {
				delta := extractDeltaPayload(frame.Payload, "delta", "text", "content")
				if delta == "" {
					continue
				}
				prep.stepTracker.NoteSubstepProseOrStart()
				if pseudoErr := e.peekNativeInitialPseudo200(ctx, ts, prep, delta, sendStopGen, recordKernel); pseudoErr != nil {
					return pseudoErr
				}
			}

			if prep.preloadWatcher.IsPending() {
				st := prep.preloadWatcher.OnFrame(ft, plMap)
				if st == nativeoutpost.PreloadFailed {
					sendStopGen()
					e.nativePool.RetireSession(prep.sess, true)
					return errNativePreloadMissed
				}
				if ft == "aqe_preload_complete" {
					resetTimer(timer, firstTimeout)
					continue
				}
			}

			if isControlOnlyFrame(ft) {
				continue
			}

			if ft == "message_complete" {
				if hasContinuationExpected(frame.Payload) {
					prep.stepTracker.MarkSubstepBoundaryIfNoNativeCalls()
					resetTimer(timer, firstTimeout)
					continue
				}
				if prep.stepTracker.AnnouncedCount() > 0 {
					prep.stepTracker.MarkGenerationDone()
					armPreCommitSettle()
					continue
				}
				e.nativePool.RetireSession(prep.sess, false)
				return errEmptyUpstreamResponse
			}
			if isTurnTerminalFrame(ft) {
				if prep.stepTracker.AnnouncedCount() > 0 {
					prep.stepTracker.MarkGenerationDone()
					armPreCommitSettle()
					continue
				}
				e.nativePool.RetireSession(prep.sess, false)
				return errEmptyUpstreamResponse
			}

			if isThinkingDeltaFrame(ft) {
				if extractDeltaPayload(frame.Payload, "thinking", "thought", "delta", "text", "content") == "" {
					continue
				}
				prep.stepTracker.NoteSubstepProseOrStart()
				if prep.suppressOutboundThinking {
					resetTimer(timer, firstTimeout)
					continue
				}
			}

			prep.firstEvent = &ev
			return nil
		}
	}
}

func (e *Executor) recordNativeRasterOutput(prep *preparedNativeAttempt, toolID, toolName string, payload json.RawMessage) {
	if prep == nil {
		return
	}
	if toolName == "" && prep.cloudAuditor != nil {
		toolName = prep.cloudAuditor.ResolveToolName(toolID, toolName)
	}
	if !tools.IsCloudRasterRenderTool(toolName) {
		return
	}
	prep.nativeScope.SawRasterTool = true
	paths := tools.ExtractSafeSameSessionRasterPaths(payload, prep.ownThreadIDs)
	if len(paths) > 0 {
		if prep.nativeScope.DynamicRasterPaths == nil {
			prep.nativeScope.DynamicRasterPaths = make(map[string]struct{}, len(paths))
		}
		for _, p := range paths {
			prep.nativeScope.DynamicRasterPaths[p] = struct{}{}
		}
	}
	if prep.cloudAuditor != nil {
		prep.cloudAuditor.RecordRasterOutput(toolName, payload)
		prep.cloudAuditor.UpdateScope(func(s *tools.CloudToolAuditScope) {
			s.SawRasterTool = true
			if len(paths) > 0 {
				if s.DynamicRasterPaths == nil {
					s.DynamicRasterPaths = make(map[string]struct{}, len(paths))
				}
				for _, p := range paths {
					s.DynamicRasterPaths[p] = struct{}{}
				}
			}
		})
	}
	if prep.sess != nil {
		e.nativePool.UpdateRasterState(prep.sess, prep.nativeScope.SawRasterTool, paths)
	}
}

func (e *Executor) peekNativeInitialPseudo200(
	ctx context.Context,
	ts *turnSession,
	prep *preparedNativeAttempt,
	delta string,
	sendStopGen func(),
	recordKernel func(string),
) error {
	mayUsage := isPseudo200UsageLimitText(delta) || mayStartPseudo200UsageLimitBoilerplate(delta)
	mayFilter := isPseudo200ContentFilterText(delta) || mayStartPseudo200ContentFilterBoilerplate(delta)
	if !mayUsage && !mayFilter {
		return nil
	}
	peekTimer := time.NewTimer(350 * time.Millisecond)
	defer peekTimer.Stop()
	combined := delta
	sawEnd := false
	var peeked []transport.InboundEvent

peekLoop:
	for {
		select {
		case <-ctx.Done():
			sendStopGen()
			e.nativePool.RetireSession(prep.sess, true)
			return classifyTransportErr(ctx.Err(), false)
		case <-peekTimer.C:
			break peekLoop
		case pev, pok := <-prep.sess.Conn.Events():
			if !pok {
				peeked = append(peeked, transport.InboundEvent{Err: io.EOF})
				break peekLoop
			}
			if pev.Err != nil {
				peeked = append(peeked, pev)
				break peekLoop
			}
			pScope := firstNonEmptyStr(extractStringField(pev.Frame.Payload, "scope"), extractStringField(pev.Frame.Raw, "scope"))
			if strings.EqualFold(pScope, "task_stream") && !prep.sess.AllowTaskStreamScope {
				continue
			}
			if transport.IsForeignBroadcastFrameMulti(pev.Frame, prep.ownThreadIDs, prep.sess.OutpostID) {
				continue
			}
			var pplMap map[string]any
			if len(pev.Frame.Payload) > 0 {
				pplMap = decodeJSONMapUseNumber(pev.Frame.Payload)
			}
			pOuterTID := extractNativeOuterThreadID(pev.Frame, pplMap)
			pRootTID := extractStringField(pev.Frame.Payload, "root_session_id", "rootSessionId")
			if pRootTID != "" {
				if _, owned := prep.ownThreadIDs[pRootTID]; !owned {
					continue
				}
			}
			if pOuterTID != "" {
				if _, owned := prep.ownThreadIDs[pOuterTID]; !owned {
					continue
				}
			}
			if recordKernel != nil {
				if ktid := extractStringField(pev.Frame.Payload, "kernel_thread_id", "kernelThreadId"); ktid != "" {
					recordKernel(ktid)
				}
			}
			pft := strings.ToLower(strings.TrimSpace(pev.Frame.Type))
			if pft == "turn_aborted" {
				abCode, reason, st, retryAfter, isGuardrail := parseTurnAbortedFrame(pev.Frame, prep.piiRedactor.RedactString)
				e.nativePool.RetireSession(prep.sess, true)
				if !isNonRefusalHTTPStatus(st) && st != http.StatusBadRequest && !isExplicitNonRefusalCode(abCode) && !prep.retriedGuardrail && isRetryableBuiltInContentFilterError(abCode, reason) {
					return errNativeGuardrailRetry
				}
				if isGuardrail {
					return abi.NewError(abi.ErrorCodeRequestScoped, abi.RedactText(firstNonEmptyStr(reason, "Request blocked by Amazon Quick content guardrail.")), http.StatusBadRequest)
				}
				return classifyNativeWSError(ts, pev.Frame, abCode, firstNonEmptyStr(reason, "upstream aborted native turn"), st, retryAfter, false)
			}
			if isWSErrorFrame(pft) || isGuardrailBlockedFrame(pft) {
				code, msg, st, retryAfter := parseWSErrorFrame(pev.Frame)
				msg = prep.piiRedactor.RedactString(msg)
				e.nativePool.RetireSession(prep.sess, true)
				if isIncognitoRefused(code, msg) && prep.sess.IsIncognito {
					return errNativeIncognitoDowngrad
				}
				if !isNonRefusalHTTPStatus(st) && !isExplicitNonRefusalCode(code) && !prep.retriedGuardrail && ((isGuardrailBlockedFrame(pft) && isRetryableGuardrailBlockedFrame(pev.Frame)) || (!isGuardrailBlockedFrame(pft) && st != http.StatusBadRequest && isRetryableBuiltInContentFilterError(code, msg))) {
					return errNativeGuardrailRetry
				}
				effCode := resolveNonRefusalEffCode(code, pft, msg)
				if shouldTreatAsNonRefusalMsg(code, msg, st) {
					// Keep resolved identifier (or "" for free-form text so HTTP 400 / DLP guards remain intact).
				} else if isGuardrailBlockedFrame(pft) &&
					!isExplicitRequestScopedCode(effCode) &&
					!claudestream.IsExplicitServiceNonRefusalCode(effCode) &&
					!claudestream.IsExplicitForbiddenCode(effCode) &&
					!claudestream.IsExplicitAuthnCode(effCode) {
					effCode = pft
				}
				return classifyNativeWSError(ts, pev.Frame, effCode, msg, st, retryAfter, false)
			}
			peeked = append(peeked, pev)
			if pft == "tool_start" || pft == "tool_arguments" || pft == "tool_call" ||
				pft == "permission_request" || pft == "approval_requested" || pft == "task_awaiting_approval" {
				break peekLoop
			}
			if pft == "status" {
				sub := strings.ToLower(extractStringField(pev.Frame.Payload, "type"))
				if sub == "permission_request" || sub == "approval_requested" || sub == "task_awaiting_approval" {
					break peekLoop
				}
			}
			if isTextDeltaFrame(pft) {
				if nd := extractDeltaPayload(pev.Frame.Payload, "delta", "text", "content"); nd != "" {
					if len(combined) < 700 {
						combined += nd
					}
					stillUsage := mayUsage && (isPseudo200UsageLimitText(combined) || mayStartPseudo200UsageLimitBoilerplate(combined))
					stillFilter := mayFilter && (isPseudo200ContentFilterText(combined) || mayStartPseudo200ContentFilterBoilerplate(combined))
					if !stillUsage && !stillFilter {
						break peekLoop
					}
					if len(combined) > 600 && !stillFilter {
						break peekLoop
					}
				}
			}
			if isTurnTerminalFrame(pft) || pft == "message_complete" {
				sawEnd = true
				if isPseudo200UsageLimitText(combined) || isPseudo200ContentFilterText(combined) {
					break peekLoop
				}
				if pft != "message_complete" {
					break peekLoop
				}
			}
		}
	}
	if mayUsage && isPseudo200UsageLimitText(combined) && (sawEnd || len(strings.TrimSpace(combined)) <= 600) {
		sendStopGen()
		e.nativePool.RetireSession(prep.sess, true)
		return abi.NewError(abi.ErrorCodeCredentialQuota, abi.RedactText(prep.piiRedactor.RedactString(strings.TrimSpace(combined))), http.StatusPaymentRequired)
	}
	if mayFilter && isPseudo200ContentFilterText(combined) && (sawEnd || len(strings.TrimSpace(combined)) <= 260) {
		sendStopGen()
		e.nativePool.RetireSession(prep.sess, true)
		if !prep.retriedGuardrail {
			return errNativeGuardrailRetry
		}
		return abi.NewError(abi.ErrorCodeRequestScoped, abi.RedactText(prep.piiRedactor.RedactString(strings.TrimSpace(combined))), http.StatusBadRequest)
	}
	if len(peeked) > 0 {
		prep.bufferedEvents = append(prep.bufferedEvents, peeked...)
	}
	return nil
}

func classifyNativeWSError(ts *turnSession, frame transport.Frame, code, msg string, status, retryAfter int, emitted bool) *abi.Error {
	abiErr := classifyUpstreamError(code, msg, status, retryAfter, emitted)
	if !emitted && ts != nil && strings.EqualFold(strings.TrimSpace(ts.resolvedModel.AgentMode), "advanced") {
		lcCodeMsg := strings.ToLower(code + " " + msg)
		isTransientHint := status >= 500 || status == http.StatusTooManyRequests ||
			strings.Contains(lcCodeMsg, "timeout") ||
			strings.Contains(lcCodeMsg, "timed out") ||
			strings.Contains(lcCodeMsg, "temporarily") ||
			strings.Contains(lcCodeMsg, "overload") ||
			strings.Contains(lcCodeMsg, "unavailable") ||
			strings.Contains(lcCodeMsg, "bad gateway")
		if isAdvancedModePermissionMessage(code, msg) ||
			(isTurnFatalFrame(frame) && !isTransientHint && (abiErr.Code == abi.ErrorCodeForbidden || abiErr.Code == abi.ErrorCodeTransientTransport)) {
			return abi.NewError(abi.ErrorCodeForbidden, formatAdvancedModeDisabledMessage(msg), http.StatusForbidden)
		}
	}
	return abiErr
}

// verifyDuplicateKeyToolCallExactCallID performs lossless token-stream scanning across a
// duplicate-key tool_call frame's Raw and Payload bytes to confirm that EVERY outpost/thread
// identifier matches this session without conflict and that a single consistent non-empty
// tool_call_id is present before allowing exact keyed pending removal.
func verifyDuplicateKeyToolCallExactCallID(frame transport.Frame, ownThreads map[string]struct{}, ownOutpost string) (string, bool) {
	ownOut := strings.TrimSpace(ownOutpost)
	hasProof := false
	okOwn := true
	callID := ""
	callIDConflict := false

	recordOutpost := func(v string) {
		t := strings.TrimSpace(v)
		if t == "" {
			return
		}
		if ownOut == "" || t != ownOut {
			okOwn = false
			return
		}
		hasProof = true
	}
	recordThread := func(v string) {
		t := strings.TrimSpace(v)
		if t == "" {
			return
		}
		if _, owned := ownThreads[t]; !owned {
			okOwn = false
			return
		}
		hasProof = true
	}
	recordCallID := func(v string) {
		t := strings.TrimSpace(v)
		if t == "" {
			return
		}
		if callID == "" {
			callID = t
		} else if callID != t {
			callIDConflict = true
		}
	}
	unwrapObj := func(raw []byte) []byte {
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 {
			return nil
		}
		if trimmed[0] == '{' {
			return trimmed
		}
		if trimmed[0] == '"' {
			var s string
			if json.Unmarshal(trimmed, &s) == nil {
				inner := bytes.TrimSpace([]byte(s))
				if len(inner) > 0 && inner[0] == '{' {
					return inner
				}
			}
		}
		return nil
	}

	const maxDupKeyScanDepth = 8
	var scanObj func(data []byte, isOuterRaw bool, allowDirect bool, allowCallID bool, argDepth int, totalDepth int)
	scanObj = func(data []byte, isOuterRaw bool, allowDirect bool, allowCallID bool, argDepth int, totalDepth int) {
		if !okOwn || callIDConflict {
			return
		}
		if totalDepth > maxDupKeyScanDepth {
			okOwn = false
			return
		}
		trimmed := bytes.TrimSpace(data)
		if len(trimmed) == 0 || trimmed[0] != '{' {
			return
		}
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		tok, err := dec.Token()
		if err != nil {
			okOwn = false
			return
		}
		if d, ok := tok.(json.Delim); !ok || d != '{' {
			okOwn = false
			return
		}
		for dec.More() && okOwn && !callIDConflict {
			kTok, err := dec.Token()
			if err != nil {
				okOwn = false
				return
			}
			key, ok := kTok.(string)
			if !ok {
				okOwn = false
				return
			}
			var rawVal json.RawMessage
			if err := dec.Decode(&rawVal); err != nil {
				okOwn = false
				return
			}
			rawTrim := bytes.TrimSpace(rawVal)
			if len(rawTrim) == 0 {
				continue
			}
			switch key {
			case "outpost_id", "outpostId":
				if allowDirect {
					if !bytes.Equal(rawTrim, []byte("null")) {
						var s string
						if json.Unmarshal(rawTrim, &s) != nil {
							okOwn = false
							return
						}
						recordOutpost(s)
					}
				}
			case "thread_id", "threadId", "session_id", "sessionId", "root_session_id", "rootSessionId", "offload_session_id", "offloadSessionId":
				if allowDirect {
					if !bytes.Equal(rawTrim, []byte("null")) {
						var s string
						if json.Unmarshal(rawTrim, &s) != nil {
							okOwn = false
							return
						}
						recordThread(s)
					}
				}
			case "tool_call_id", "toolCallId", "id", "tool_id", "toolId", "tool_use_id", "toolUseId":
				if allowCallID && argDepth == 0 {
					if !bytes.Equal(rawTrim, []byte("null")) {
						var s string
						if json.Unmarshal(rawTrim, &s) != nil {
							callIDConflict = true
							return
						}
						recordCallID(s)
					}
				}
			case "payload":
				if isOuterRaw && totalDepth == 0 {
					if objBytes := unwrapObj(rawTrim); len(objBytes) > 0 {
						scanObj(objBytes, false, true, true, 0, totalDepth+1)
					}
				}
			case "_quickwork":
				if objBytes := unwrapObj(rawTrim); len(objBytes) > 0 {
					scanObj(objBytes, false, true, false, 0, totalDepth+1)
				}
			case "_sncs", "_acp":
				if allowDirect {
					if objBytes := unwrapObj(rawTrim); len(objBytes) > 0 {
						scanObj(objBytes, false, true, false, 0, totalDepth+1)
					}
				}
			case "arguments", "params", "input", "parameters":
				if argDepth < 3 {
					if objBytes := unwrapObj(rawTrim); len(objBytes) > 0 {
						scanObj(objBytes, false, false, false, argDepth+1, totalDepth+1)
					}
				}
			}
		}
		if okOwn && !callIDConflict {
			closeTok, err := dec.Token()
			if err != nil {
				okOwn = false
				return
			}
			if d, ok := closeTok.(json.Delim); !ok || d != '}' {
				okOwn = false
				return
			}
			if _, err := dec.Token(); err != io.EOF {
				okOwn = false
				return
			}
		}
	}

	if frame.ThreadID != "" {
		recordThread(frame.ThreadID)
	}
	if frame.SessionID != "" {
		recordThread(frame.SessionID)
	}
	if len(frame.Raw) > 0 {
		scanObj(frame.Raw, true, true, true, 0, 0)
	}
	if len(frame.Payload) > 0 {
		scanObj(frame.Payload, false, true, true, 0, 0)
	}
	if !okOwn || !hasProof || callIDConflict || callID == "" {
		return "", false
	}
	return callID, true
}
