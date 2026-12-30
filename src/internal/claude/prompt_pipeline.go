package claude

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/attachment"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/eventstream"
	"github.com/cpa-awsquick/cpa-awsquick/internal/mdscan"
	"github.com/cpa-awsquick/cpa-awsquick/internal/promptdiet"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
)

// wireFrameBytes returns the actual outer WebSocket wire length for an inner JSON frame
// (accounting for AIDP EncodeRawInputEvent Base64 4/3x expansion or Gateway CBOR framing).
func wireFrameBytes(innerLen int, isGateway bool) int {
	if isGateway {
		return innerLen + 96
	}
	return eventstream.RawInputEventWireBytes(innerLen)
}

// unboundAttachmentFrameReserve is the per-reference byte reserve for the path/boundOutOfBand
// fields an unbound attachment gains once it is delivered to the thread.
const unboundAttachmentFrameReserve = 224

// compiledTurnPrompt is the immutable output of compileTurnPrompt for a single attempt.
type compiledTurnPrompt struct {
	Parts                 []string
	Attachments           []attachment.AttachmentRef
	CustomPrompt          string
	ToolsTier             string
	SystemTrimmed         bool
	SystemDietApplied     bool
	SystemDietBeforeBytes int
	SystemDietAfterBytes  int
}

// compileTurnPrompt runs the explicit ordered PromptPipeline:
//
//	SplitTurns & Reminders
//	  -> WhitelistDiet (or Single-Pass SanitizeCallerInstructions)
//	  -> ExtractWorkspaceEnvironmentSummary (shared tools prefix table)
//	  -> FrameCallerInstructionsForDefaultAgent
//	  -> attachment.PlanAndOffload (with BudgetToolCompactor)
//	  -> Pre-bind attachments when thread already exists
func (ts *turnSession) compileTurnPrompt(
	ctx context.Context,
	plan session.AcquirePlan,
) (compiledTurnPrompt, error) {
	turns := ts.parsed.Turns[plan.StartIndex:]
	var extraSystemParts []string
	type nonSysTurn struct {
		turnIdx int
		turn    NormalizedTurn
	}
	var nonSys []nonSysTurn
	for i, t := range turns {
		if t.Role == "system" {
			if s := strings.TrimSpace(replacePlaceholders(t.RenderedText, ts.markerMap)); s != "" {
				extraSystemParts = append(extraSystemParts, s)
			}
			continue
		}
		nonSys = append(nonSys, nonSysTurn{
			turnIdx: plan.StartIndex + i + 1,
			turn:    t,
		})
	}

	var history []string
	var finalTurn string
	var extractedReminders []string
	if len(nonSys) > 0 {
		for i := 0; i < len(nonSys)-1; i++ {
			text := replacePlaceholders(nonSys[i].turn.RenderedText, ts.markerMap)
			text = sanitizeOutboundTurnText(text)
			history = append(history, fmt.Sprintf("### Turn %d (%s)\n%s", nonSys[i].turnIdx, nonSys[i].turn.Role, text))
		}
		lastText := replacePlaceholders(nonSys[len(nonSys)-1].turn.RenderedText, ts.markerMap)
		if rems, remText := splitLargeSystemReminders(lastText); len(rems) > 0 {
			extractedReminders = append(extractedReminders, rems...)
			finalTurn = sanitizeOutboundTurnText(remText)
		} else {
			finalTurn = sanitizeOutboundTurnText(lastText)
		}
	} else if len(extraSystemParts) > 0 {
		finalTurn = sanitizeOutboundTurnText(extraSystemParts[len(extraSystemParts)-1])
		extraSystemParts = extraSystemParts[:len(extraSystemParts)-1]
	}

	var activeMedia []attachment.AttachmentRef
	for idx, m := range ts.parsed.Media {
		if plan.IsDelta && m.FromIndex < plan.StartIndex {
			continue
		}
		if ref, ok := ts.uploadedMedia[idx]; ok {
			activeMedia = append(activeMedia, ref)
		}
	}

	if ts.cloudHijackRetry && len(ts.parsed.Raw.Tools) > 0 {
		hasAttachments := len(activeMedia) > 0 || plan.HasThreadAttachments
		if rem := strings.TrimSpace(tools.BuildCloudHijackRetryReminderWithAttachments(tools.AliasDeclsForUpstream(ts.parsed.Raw.Tools, ts.upstreamAliases), hasAttachments)); rem != "" {
			if strings.TrimSpace(finalTurn) != "" {
				finalTurn = strings.TrimSpace(finalTurn) + "\n\n" + rem
			} else {
				finalTurn = rem
			}
		}
	} else if ts.cloudHijackRetry && !ts.hasActiveTools {
		const plainDirectNote = "Response preference: Please do not call run_python, shell, code execution, file, or workspace listing tools; answer directly in text."
		if strings.TrimSpace(finalTurn) != "" {
			finalTurn = strings.TrimSpace(finalTurn) + "\n\n" + plainDirectNote
		} else {
			finalTurn = plainDirectNote
		}
	}

	activeToolsXML := ts.fullToolsXML
	if plan.IsDelta && plan.ToolsUnchanged && !plan.NeedsToolSpecRefresh && strings.TrimSpace(ts.deltaToolsXML) != "" {
		activeToolsXML = ts.deltaToolsXML
	}

	needSystemInjection := !plan.IsDelta || plan.SystemChanged
	rawStaticSystem := ""
	if needSystemInjection {
		rawStaticSystem = strings.TrimSpace(ts.parsed.SystemPrompt)
	}

	var out compiledTurnPrompt
	var inlineSystem string
	var staticSystemExtras []string

	// Extract compact workspace environment summary (OS / Shell / CWD) BEFORE strip diet clears
	// foreign IDE manuals so even `system_prompt_diet = "strip"` preserves local OS/Shell/CWD
	// (preventing Linux commands on Windows PowerShell).
	rawEnvBlocks := make([]string, 0, 1+len(extraSystemParts)+len(extractedReminders))
	rawEnvBlocks = append(rawEnvBlocks, rawStaticSystem)
	rawEnvBlocks = append(rawEnvBlocks, extraSystemParts...)
	rawEnvBlocks = append(rawEnvBlocks, extractedReminders...)
	rawEnvSummary := promptdiet.ExtractWorkspaceEnvironmentSummary(rawEnvBlocks...)

	// Stage 2: Apply SystemPromptDiet ("strip" | "whitelist" | "off").
	// - "strip": omits client system prompt prose on tool turns, preserving compact OS/Shell/CWD
	//   metadata (when present), tool interface, and structured output constraints.
	// - "whitelist": extracts workspace env, user rules, ToolSearch index, and custom skills.
	// - "off": preserves caller instructions verbatim (with high-risk header & boilerplate sanitization).
	dietMode := strings.ToLower(strings.TrimSpace(ts.cfg.SystemPromptDiet))
	if dietMode == "strip" && ts.hasActiveTools && (rawStaticSystem != "" || len(extraSystemParts) > 0) {
		combinedRaw := joinNonEmptyPromptParts(append([]string{rawStaticSystem}, extraSystemParts...)...)
		compiled := promptdiet.CompileSystemPrompt(combinedRaw, promptdiet.CompileOptions{
			Mode:                "strip",
			HasActiveTools:      true,
			WorkspaceEnvSummary: rawEnvSummary,
		})
		out.SystemDietApplied = true
		out.SystemDietBeforeBytes = len(combinedRaw)
		inlineSystem = compiled.Text
		out.SystemDietAfterBytes = len(inlineSystem)
	} else if dietMode == "whitelist" && ts.hasActiveTools && (rawStaticSystem != "" || len(extraSystemParts) > 0) {
		combinedRaw := joinNonEmptyPromptParts(append([]string{rawStaticSystem}, extraSystemParts...)...)
		compiled := promptdiet.CompileSystemPrompt(combinedRaw, promptdiet.CompileOptions{
			Mode:           "whitelist",
			HasActiveTools: true,
		})
		if compiled.SystemDietApplied {
			out.SystemDietApplied = true
			out.SystemDietBeforeBytes = len(combinedRaw)
			out.SystemDietAfterBytes = len(compiled.Text)
			inlineSystem = compiled.Text
		}
	}
	// On tool turns, third-party client personas and model-ID disclosures are stripped even in
	// the lossless "off" diet: they conflict with Quick's own identity and trigger persona/protocol
	// soft refusals (aws-quick2api f8f1118). Plain chat stays byte-identical except high-risk
	// client billing headers / compaction handoff boilerplate.
	sanitizeSystemText := func(text string) string {
		return promptdiet.CompileSystemPrompt(text, promptdiet.CompileOptions{
			Mode:           "off",
			HasActiveTools: ts.hasActiveTools,
		}).Text
	}
	if !out.SystemDietApplied {
		if rawStaticSystem != "" {
			inlineSystem = sanitizeSystemText(rawStaticSystem)
		}
		for _, ep := range extraSystemParts {
			if s := sanitizeSystemText(ep); s != "" {
				staticSystemExtras = append(staticSystemExtras, s)
			}
		}
	}

	var dynamicTurnReminders []string
	for _, rem := range extractedReminders {
		scrubbed := promptdiet.SanitizeSystemReminderContent(rem)
		if scrubbed == "" {
			continue
		}
		if s := sanitizeSystemText(scrubbed); s != "" {
			dynamicTurnReminders = append(dynamicTurnReminders, s)
		}
	}

	backgroundBlocks := make([]string, 0, len(staticSystemExtras)+len(dynamicTurnReminders))
	backgroundBlocks = append(backgroundBlocks, staticSystemExtras...)
	backgroundBlocks = append(backgroundBlocks, dynamicTurnReminders...)

	// Stage 2b: Anthropic output_config.format structured JSON soft-bridge (preserved even in strip/delta modes).
	if structConstraint := BuildStructuredOutputConstraint(ts.parsed.Raw.OutputConfig); structConstraint != "" {
		if plan.IsDelta {
			if strings.TrimSpace(finalTurn) != "" {
				finalTurn = strings.TrimSpace(finalTurn) + "\n\n" + structConstraint
			} else {
				finalTurn = structConstraint
			}
		} else {
			inlineSystem = joinNonEmptyPromptParts(structConstraint, inlineSystem)
		}
	}

	// Stage 3: Extract compact workspace summary via shared promptdiet table + apply default-agent framing.
	envSummary := promptdiet.ExtractWorkspaceEnvironmentSummary(append([]string{inlineSystem}, backgroundBlocks...)...)
	if envSummary == "" && rawEnvSummary != "" {
		envSummary = rawEnvSummary
	}
	if strings.TrimSpace(ts.effectiveChatAgentID) == "" {
		if inlineSystem != "" {
			inlineSystem = promptdiet.FrameCallerInstructionsForDefaultAgent(inlineSystem)
		} else if len(backgroundBlocks) > 0 {
			backgroundBlocks[0] = promptdiet.FrameCallerInstructionsForDefaultAgent(backgroundBlocks[0])
		}
	}

	// Stage 4: Frame budget planning & offloading.
	const customPromptBudget = 44000
	const safeInlineFrameTarget = 38000
	bearer := firstNonEmptyStr(ts.cred.PreferredAIDPToken(), ts.cred.AccessToken)
	allowOffload := !ts.cred.IsGateway()

	safeInlineBytes := 0
	effectiveMaxFrame := ts.cfg.MaxFrameBytes
	if effectiveMaxFrame <= 0 {
		effectiveMaxFrame = config.DefaultMaxFrameBytes
	}
	preferAttachmentFreeDirectChat := ts.cfg.DirectChatForTools &&
		ts.hasActiveTools &&
		len(activeMedia) == 0 &&
		!plan.HasThreadAttachments &&
		!ts.effectiveWebSearchEnabled() &&
		!ts.parsed.HasNativeWebFetch
	if allowOffload && effectiveMaxFrame >= 42000 && !preferAttachmentFreeDirectChat {
		safeInlineBytes = safeInlineFrameTarget
	}

	compactor := tools.NewBudgetToolCompactor(ts.effectiveTools, ts.renderToolChoice())
	runPlan := func(pinnedCtx, sysInline string, bgBlocks []string, toolsInline, customPrompt string) (attachment.PlanResult, error) {
		estimator := func(text string, refs []attachment.AttachmentRef) int {
			// Measure the exact frame that will be sent: edit branches carry extra
			// original_message_id/root_session_id fields on top of the user_message envelope.
			var frame map[string]any
			if plan.IsEditBranch && strings.TrimSpace(plan.EditOriginalMessageID) != "" {
				frame, _ = ts.buildEditMessageEnvelope(plan, text, refs, customPrompt)
			} else {
				frame = ts.buildUserMessageEnvelope(plan, text, refs, customPrompt)
			}
			raw, _ := json.Marshal(frame)
			// Unbound refs gain path/boundOutOfBand fields once delivered to the thread, both for
			// new threads (bound at send time) and existing threads (bound right after planning).
			reserve := 0
			if allowOffload {
				for _, r := range refs {
					if strings.TrimSpace(r.Path) == "" {
						reserve += unboundAttachmentFrameReserve
					}
				}
			}
			return wireFrameBytes(len(raw)+reserve, ts.cred.IsGateway())
		}
		chunkEstimator := func(text string, _ []attachment.AttachmentRef) int {
			frame := ts.buildIntermediateChunkEnvelope(plan, text)
			raw, _ := json.Marshal(frame)
			return wireFrameBytes(len(raw), ts.cred.IsGateway())
		}
		return attachment.PlanAndOffload(
			ctx,
			ts.cfg,
			ts.exec.uploader,
			ts.cred.EffectiveTenantURL(ts.cfg),
			bearer,
			ts.proxyURL,
			attachment.PlanInput{
				AllowOffload:           allowOffload,
				PinnedContext:          pinnedCtx,
				SystemPrompt:           sysInline,
				BackgroundBlocks:       bgBlocks,
				HistoryBlocks:          history,
				FinalUserTurn:          finalTurn,
				ToolInterfaceXML:       toolsInline,
				Compactor:              compactor,
				UploadTag:              fmt.Sprintf("%s_s%d", plan.ThreadID, plan.StartIndex),
				InlineAttachments:      activeMedia,
				MaxFrameBytes:          ts.cfg.MaxFrameBytes,
				SafeInlineFrameBytes:   safeInlineBytes,
				PreferInlineDirectChat: preferAttachmentFreeDirectChat,
				ForceContextOffload:    ts.forceContextOffload,
				OverflowFallback:       ts.cfg.OverflowFallback,
				ChunkEstimator:         chunkEstimator,
			},
			estimator,
		)
	}

	wantCustomPrompt := strings.EqualFold(ts.effectiveSysMode, "custom_prompt")
	var (
		res attachment.PlanResult
		err error
	)
	if wantCustomPrompt {
		maxInnerCap := effectiveMaxFrame - 96
		if !ts.cred.IsGateway() {
			maxInnerCap = eventstream.MaxInnerJSONBytesForWire(effectiveMaxFrame)
		}
		customBudget := customPromptBudget
		if maxInnerCap > 16384 && maxInnerCap-8192 < customBudget {
			customBudget = maxInnerCap - 8192
		} else if maxInnerCap > 0 && maxInnerCap <= 16384 {
			customBudget = maxInnerCap / 2
		}
		combinedSystem := joinNonEmptyPromptParts(append([]string{inlineSystem}, backgroundBlocks...)...)
		ranPlan := false
		if needSystemInjection || strings.TrimSpace(combinedSystem) != "" || strings.TrimSpace(activeToolsXML) != "" {
			packed := buildPackedCustomPrompt(combinedSystem, ts.effectiveTools, ts.renderToolChoice(), activeToolsXML, customBudget)
			if packed != "" {
				out.CustomPrompt = packed
				res, err = runPlan("", "", nil, "", packed)
				ranPlan = true
			}
		} else {
			res, err = runPlan("", "", nil, "", "")
			ranPlan = true
		}
		if !ranPlan {
			out.CustomPrompt = ""
			res, err = runPlan(envSummary, inlineSystem, backgroundBlocks, activeToolsXML, "")
		} else if err != nil && out.CustomPrompt != "" {
			abiErr := AsABIOrNil(err)
			if abiErr == nil || abiErr.Code == abi.ErrorCodeRequestScoped {
				out.CustomPrompt = ""
				if inlineRes, inlineErr := runPlan(envSummary, inlineSystem, backgroundBlocks, activeToolsXML, ""); inlineErr == nil {
					res, err = inlineRes, nil
				}
			}
		}
	} else {
		res, err = runPlan(envSummary, inlineSystem, backgroundBlocks, activeToolsXML, "")
	}
	if err != nil {
		return compiledTurnPrompt{}, err
	}

	if allowOffload && ts.exec.uploader != nil && len(res.Attachments) > 0 && plan.AlreadyCreated {
		res.Attachments, err = ts.deliverAttachmentsToThread(ctx, bearer, plan.ThreadID, res.Attachments)
		if err != nil {
			return compiledTurnPrompt{}, err
		}
	}

	out.Parts = res.Parts
	out.Attachments = res.Attachments
	out.ToolsTier = res.ToolsTier
	out.SystemTrimmed = res.SystemTrimmed
	return out, nil
}

func sanitizeOutboundTurnText(text string) string {
	if text == "" {
		return text
	}
	out := promptdiet.StripHighRiskClientHeaders(text)
	out = promptdiet.NormalizeCompactionBoilerplate(out)
	out = promptdiet.SanitizeInlineSystemReminders(out)
	return out
}

func joinNonEmptyPromptParts(parts ...string) string {
	var clean []string
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			clean = append(clean, s)
		}
	}
	return strings.Join(clean, "\n\n")
}

// buildPackedCustomPrompt packs <caller_instructions> and the richest tool interface candidate
// that preserves at least minSysRoom bytes for instructions within maxBytes.
func buildPackedCustomPrompt(
	inlineSystem string,
	decls []tools.ToolDecl,
	choice *tools.ToolChoiceSpec,
	activeToolsXML string,
	maxBytes int,
) string {
	if maxBytes <= 512 {
		return ""
	}
	sysTrimmed := strings.TrimSpace(inlineSystem)

	var toolCands []string
	addCand := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		for _, ex := range toolCands {
			if ex == s {
				return
			}
		}
		toolCands = append(toolCands, s)
	}
	addCand(activeToolsXML)
	if len(decls) > 0 {
		compactor := tools.NewBudgetToolCompactor(decls, choice)
		addCand(compactor.Tier2())
		addCand(compactor.Hybrid())
		addCand(compactor.Tier3())
		addCand(compactor.UltraCompact())
		if toolCap := maxBytes - 2048; toolCap >= 1024 {
			if bounded := compactor.Bounded(toolCap); bounded != "" {
				addCand(bounded)
			}
		}
	}

	const openTag = "<caller_instructions>\n"
	const closeTag = "\n</caller_instructions>"
	const truncNotice = "\n...[middle truncated to fit custom_prompt]...\n"
	sysWireLen := jsonEncodedStringLen(sysTrimmed)
	minSysRoom := 16000
	if sysWireLen < minSysRoom {
		minSysRoom = sysWireLen
	}
	wrapperWireOverhead := jsonEncodedStringLen(openTag) + jsonEncodedStringLen(closeTag) + 8

	assembleWithTools := func(sysBody, toolXML string) string {
		var sysBlock string
		if strings.TrimSpace(sysBody) != "" {
			sysBlock = openTag + strings.TrimSpace(sysBody) + closeTag
		}
		return joinNonEmptyPromptParts(sysBlock, toolXML)
	}

	chosenTools := ""
	if len(toolCands) > 0 {
		for _, tc := range toolCands {
			fixedLen := jsonEncodedStringLen(assembleWithTools("", tc))
			if fixedLen > maxBytes {
				continue
			}
			availSys := maxBytes - fixedLen - wrapperWireOverhead
			if sysTrimmed == "" || availSys >= minSysRoom {
				chosenTools = tc
				break
			}
		}
		if chosenTools == "" {
			for i := len(toolCands) - 1; i >= 0; i-- {
				if jsonEncodedStringLen(assembleWithTools("", toolCands[i])) <= maxBytes-1024 {
					chosenTools = toolCands[i]
					break
				}
			}
		}
	}

	if sysTrimmed == "" {
		out := assembleWithTools("", chosenTools)
		if jsonEncodedStringLen(out) <= maxBytes {
			return out
		}
		return trimToJSONWireBudgetUTF8(out, maxBytes)
	}

	fixedLen := jsonEncodedStringLen(assembleWithTools("", chosenTools))
	availSys := maxBytes - fixedLen - wrapperWireOverhead
	if availSys <= 128 {
		return assembleWithTools("", chosenTools)
	}
	packedSys := middleTrimPromptUTF8(sysTrimmed, availSys, truncNotice)
	packed := assembleWithTools(packedSys, chosenTools)
	for jsonEncodedStringLen(packed) > maxBytes && availSys > 128 {
		excess := jsonEncodedStringLen(packed) - maxBytes
		step := excess
		if step < 64 {
			step = 64
		}
		availSys -= step
		if availSys < 0 {
			availSys = 0
		}
		packedSys = middleTrimPromptUTF8(sysTrimmed, availSys, truncNotice)
		packed = assembleWithTools(packedSys, chosenTools)
	}
	if jsonEncodedStringLen(packed) > maxBytes {
		return assembleWithTools("", chosenTools)
	}
	return packed
}

// jsonEncodedStringLen returns the exact byte length of s once serialized as a JSON string
// value by Go's standard encoding/json.Marshal (see tools.JSONEncodedLen).
func jsonEncodedStringLen(s string) int {
	return tools.JSONEncodedLen(s)
}

func trimToJSONWireBudgetUTF8(s string, maxWireBytes int) string {
	if maxWireBytes <= 2 {
		return ""
	}
	if jsonEncodedStringLen(s) <= maxWireBytes {
		return s
	}
	lo, hi := 0, len(s)
	best := ""
	for lo <= hi {
		mid := (lo + hi) / 2
		cand := cutUTF8Prompt(s, mid)
		if jsonEncodedStringLen(cand) <= maxWireBytes {
			best = cand
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	return best
}

func middleTrimPromptUTF8(s string, maxBytes int, notice string) string {
	if len(s) <= maxBytes {
		return s
	}
	if maxBytes <= len(notice)+16 {
		return cutUTF8Prompt(s, maxBytes)
	}
	avail := maxBytes - len(notice)
	headCap := (avail * 30) / 100
	tailCap := avail - headCap
	head := cutUTF8Prompt(s, headCap)
	tailStart := len(s) - tailCap
	if tailStart < len(head) {
		return s
	}
	for tailStart < len(s) && !utf8.RuneStart(s[tailStart]) {
		tailStart++
	}
	if tailStart >= len(s) {
		return head + cutUTF8Prompt(s[len(head):], tailCap)
	}
	return head + notice + s[tailStart:]
}

func cutUTF8Prompt(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// splitLargeSystemReminders separates large (>= 1 KiB individual, inside >= 4 KiB user messages)
// <system-reminder>...</system-reminder> wrappers out of user messages when non-empty user text
// remains outside those tags, skipping tags inside Markdown fenced code blocks.
func splitLargeSystemReminders(text string) ([]string, string) {
	if len(text) < 4096 || !strings.Contains(text, "<system-reminder>") {
		return nil, text
	}
	const openTag = "<system-reminder>"
	const closeTag = "</system-reminder>"
	const minExtractReminderBytes = 1024

	type byteRange struct{ start, end int }
	var fences []byteRange
	var ft mdscan.FenceTracker
	wasInside := false
	fenceStart := 0
	lineStart := 0
	for i := 0; i <= len(text); i++ {
		if i == len(text) || text[i] == '\n' {
			isCode := ft.FeedLine(text[lineStart:i])
			nowInside := ft.Inside()
			if !wasInside && nowInside {
				fenceStart = lineStart
			} else if wasInside && !nowInside {
				endOff := lineStart
				if isCode {
					endOff = i
				}
				if endOff > fenceStart {
					fences = append(fences, byteRange{start: fenceStart, end: endOff})
				}
			} else if !wasInside && !nowInside && isCode {
				// Standalone 4-space indented code line.
				fences = append(fences, byteRange{start: lineStart, end: i})
			}
			wasInside = nowInside
			lineStart = i + 1
		}
	}
	if wasInside {
		fences = append(fences, byteRange{start: fenceStart, end: len(text)})
	}
	insideFence := func(offset int) bool {
		for _, r := range fences {
			if offset >= r.start && offset < r.end {
				return true
			}
		}
		return false
	}

	var reminders []string
	var outBuf strings.Builder
	outBuf.Grow(len(text))
	pos := 0
	for pos < len(text) {
		relOpen := strings.Index(text[pos:], openTag)
		if relOpen < 0 {
			outBuf.WriteString(text[pos:])
			break
		}
		absOpen := pos + relOpen
		if insideFence(absOpen) {
			outBuf.WriteString(text[pos : absOpen+len(openTag)])
			pos = absOpen + len(openTag)
			continue
		}
		searchClose := absOpen + len(openTag)
		absClose := -1
		for searchClose < len(text) {
			relClose := strings.Index(text[searchClose:], closeTag)
			if relClose < 0 {
				return nil, text
			}
			cand := searchClose + relClose
			if insideFence(cand) {
				searchClose = cand + len(closeTag)
				continue
			}
			absClose = cand
			break
		}
		if absClose < 0 {
			return nil, text
		}
		absEnd := absClose + len(closeTag)
		block := strings.TrimSpace(text[absOpen:absEnd])
		if len(block) < minExtractReminderBytes {
			outBuf.WriteString(text[pos:absEnd])
			pos = absEnd
			continue
		}
		outBuf.WriteString(text[pos:absOpen])
		reminders = append(reminders, block)
		pos = absEnd
	}
	remainder := strings.TrimSpace(outBuf.String())
	if len(reminders) == 0 || remainder == "" {
		return nil, text
	}
	return reminders, remainder
}

func replacePlaceholders(s string, replacements map[string]string) string {
	if len(replacements) == 0 || s == "" {
		return s
	}
	out := s
	for k, v := range replacements {
		out = strings.ReplaceAll(out, k, v)
	}
	return out
}

func deriveThreadTitle(parsed ParsedRequest) string {
	for _, t := range parsed.Turns {
		if t.Role == "user" {
			line := strings.Join(strings.Fields(t.RenderedText), " ")
			if line != "" {
				runes := []rune(line)
				if len(runes) > 64 {
					return string(runes[:64])
				}
				return line
			}
		}
	}
	return "Amazon Quick"
}
