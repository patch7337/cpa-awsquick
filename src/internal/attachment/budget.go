package attachment

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/safego"
)

// ToolCompactor encapsulates progressive inline tool-schema compaction tiers.
type ToolCompactor interface {
	Tier2() string
	Hybrid() string
	Dynamic(maxToolBytes int) string
	Tier3() string
	UltraCompact() string
	Bounded(maxToolBytes int) string
}

type PlanInput struct {
	AllowOffload           bool   // enabled for AIDP connections, false for Gateway/no-upload transports
	PinnedContext          string // compact inline context (e.g. # Environment head summary) preserved inline when bulky context is offloaded
	SystemPrompt           string
	BackgroundBlocks       []string // bulky workspace context (<system-reminder>, # Environment, secondary system blocks)
	HistoryBlocks          []string
	FinalUserTurn          string
	ToolInterfaceXML       string
	Compactor              ToolCompactor
	UploadTag              string
	InlineAttachments      []AttachmentRef
	MaxFrameBytes          int
	SafeInlineFrameBytes   int                // soft inline ceiling before proactively offloading bulky context when AllowOffload is true (0 = only on MaxFrameBytes overflow)
	PreferInlineDirectChat bool               // try inline tool compaction before offloading context_part so attachment-free tool turns keep direct_chat=true
	ForceContextOffload    bool               // force offloading bulky system/background/history context to attachment (e.g. after guardrail retry)
	OverflowFallback       string             // "trim" | "chunk" | "error"
	BaseOverheadBytes      int                // estimated JSON frame overhead excluding text & attachments
	ChunkEstimator         FrameSizeEstimator // optional estimator for non-final intermediate chunks (defaults to estimate)
}

type PlanResult struct {
	Parts         []string
	Attachments   []AttachmentRef
	Offloaded     bool
	Trimmed       bool
	Chunked       bool
	ToolsTier     string // "none" | "full" | "tier2" | "tier2_hybrid" | "tier3" | "ultra_compact"
	SystemTrimmed bool
}

// FrameSizeEstimator returns exact serialized JSON bytes for a candidate text + attachments list.
type FrameSizeEstimator func(text string, refs []AttachmentRef) int

const (
	budgetLargeSystemOffloadThreshold = 8192
	budgetForceSystemOffloadThreshold = 1024
	budgetOffloadChunkBytes           = 1024 * 1024 // 1 MiB concurrent text chunks
	budgetOffloadConcurrency          = 4
)

type budgetPlanState struct {
	ctx         context.Context
	cfg         config.Config
	uploader    *Uploader
	tenantURL   string
	bearerToken string
	proxyURL    string
	in          PlanInput
	estimate    FrameSizeEstimator
	wireScaleN  int // inner bytes per wireScaleD wire bytes (e.g. 1024/1365 for AIDP base64)
	wireScaleD  int

	maxBytes   int
	fallback   string
	canOffload bool
	fileSuffix string

	refs                []AttachmentRef
	sysPrompt           string
	keptBackground      []string
	keptHistory         []string
	finalTurn           string
	activeTools         string
	toolsTier           string
	offloaded           bool
	contextUploadFailed bool
}

func newBudgetPlanState(
	ctx context.Context,
	cfg config.Config,
	uploader *Uploader,
	tenantURL, bearerToken, proxyURL string,
	in PlanInput,
	estimate FrameSizeEstimator,
) *budgetPlanState {
	maxBytes := in.MaxFrameBytes
	if maxBytes <= 0 {
		maxBytes = cfg.MaxFrameBytes
	}
	if maxBytes <= 0 {
		maxBytes = config.DefaultMaxFrameBytes
	}
	fallback := strings.ToLower(strings.TrimSpace(in.OverflowFallback))
	if fallback == "" {
		fallback = cfg.OverflowFallback
	}
	if fallback == "" {
		fallback = config.DefaultOverflowFallback
	}
	if estimate == nil {
		estimate = defaultFrameEstimator(in.BaseOverheadBytes)
	}
	scaleN, scaleD := probeWireToInnerRatio(estimate)

	toolsTier := "none"
	if strings.TrimSpace(in.ToolInterfaceXML) != "" {
		toolsTier = "full"
	}

	return &budgetPlanState{
		ctx:            ctx,
		cfg:            cfg,
		uploader:       uploader,
		tenantURL:      tenantURL,
		bearerToken:    bearerToken,
		proxyURL:       proxyURL,
		in:             in,
		estimate:       estimate,
		wireScaleN:     scaleN,
		wireScaleD:     scaleD,
		maxBytes:       maxBytes,
		fallback:       fallback,
		canOffload:     in.AllowOffload && uploader != nil,
		fileSuffix:     sanitizeUploadTag(in.UploadTag),
		refs:           append([]AttachmentRef(nil), in.InlineAttachments...),
		sysPrompt:      strings.TrimSpace(in.SystemPrompt),
		keptBackground: filterNonEmptyStrings(in.BackgroundBlocks),
		keptHistory:    filterNonEmptyStrings(in.HistoryBlocks),
		finalTurn:      in.FinalUserTurn,
		activeTools:    in.ToolInterfaceXML,
		toolsTier:      toolsTier,
	}
}

func probeWireToInnerRatio(estimate FrameSizeEstimator) (num, den int) {
	const probeLen = 1024
	if estimate == nil {
		return 1, 1
	}
	base := estimate("", nil)
	delta := estimate(strings.Repeat("a", probeLen), nil) - base
	if delta > probeLen {
		return probeLen, delta
	}
	return 1, 1
}

func (p *budgetPlanState) wireToInner(wireAvail int) int {
	if wireAvail <= 0 {
		return 0
	}
	if p.wireScaleD > p.wireScaleN && p.wireScaleN > 0 {
		return (wireAvail * p.wireScaleN) / p.wireScaleD
	}
	return wireAvail
}

func (p *budgetPlanState) assembleWithTools(toolsXML string) string {
	return assemblePrompt(joinSystemAndBackground(p.sysPrompt, p.keptBackground), p.keptHistory, p.finalTurn, toolsXML)
}

func (p *budgetPlanState) assemble() string {
	return p.assembleWithTools(p.activeTools)
}

func (p *budgetPlanState) fits() bool {
	return p.estimate(p.assemble(), p.refs) <= p.maxBytes
}

func (p *budgetPlanState) hasBulkyContext() bool {
	return len(p.keptHistory) > 0 ||
		len(p.keptBackground) > 0 ||
		len(p.sysPrompt) >= budgetLargeSystemOffloadThreshold ||
		(p.in.ForceContextOffload && len(p.sysPrompt) >= budgetForceSystemOffloadThreshold)
}

func (p *budgetPlanState) singlePartResult() PlanResult {
	return PlanResult{
		Parts:       []string{p.assemble()},
		Attachments: p.refs,
		Offloaded:   p.offloaded,
		ToolsTier:   p.toolsTier,
	}
}

func (p *budgetPlanState) workInput() PlanInput {
	workIn := p.in
	workIn.SystemPrompt = joinSystemAndBackground(p.sysPrompt, p.keptBackground)
	workIn.FinalUserTurn = p.finalTurn
	workIn.ToolInterfaceXML = p.activeTools
	return workIn
}

// Stage 0: Fast path — keep small/medium turns purely inline with zero upload latency.
func (p *budgetPlanState) tryFastInline() (PlanResult, bool) {
	if p.in.ForceContextOffload {
		return PlanResult{}, false
	}
	proactiveLimit := p.maxBytes
	if p.canOffload && p.in.SafeInlineFrameBytes > 0 && p.in.SafeInlineFrameBytes < p.maxBytes && p.hasBulkyContext() {
		proactiveLimit = p.in.SafeInlineFrameBytes
	}
	if p.estimate(p.assemble(), p.refs) <= proactiveLimit {
		return p.singlePartResult(), true
	}
	return PlanResult{}, false
}

// Stage 0b: Prefer attachment-free direct_chat on tool turns by probing inline tool compaction
// before offloading context_part_1.txt.
func (p *budgetPlanState) tryDirectChatCompaction() (PlanResult, bool) {
	if !p.in.PreferInlineDirectChat || p.in.ForceContextOffload || strings.TrimSpace(p.activeTools) == "" || p.in.Compactor == nil {
		return PlanResult{}, false
	}
	tryCand := func(tierName, rawCand string) (PlanResult, bool) {
		cand := strings.TrimSpace(rawCand)
		if cand == "" || len(cand) >= len(p.activeTools) {
			return PlanResult{}, false
		}
		full := p.assembleWithTools(cand)
		if p.estimate(full, p.refs) <= p.maxBytes {
			return PlanResult{
				Parts:       []string{full},
				Attachments: p.refs,
				Offloaded:   false,
				ToolsTier:   tierName,
			}, true
		}
		return PlanResult{}, false
	}

	if res, ok := tryCand("tier2", p.in.Compactor.Tier2()); ok {
		return res, true
	}
	if res, ok := tryCand("tier2_hybrid", p.in.Compactor.Hybrid()); ok {
		return res, true
	}

	contextBytes := len(p.sysPrompt) + len(p.finalTurn)
	for _, b := range p.keptBackground {
		contextBytes += len(b)
	}
	for _, h := range p.keptHistory {
		contextBytes += len(h)
	}
	if contextBytes > 22000 {
		return PlanResult{}, false
	}

	// Dynamic PR #21 schema budget: scale description limits smoothly to remaining single-frame
	// budget (converted from outer wire bytes to inner JSON bytes) before falling to Tier 3.
	nonToolsBytes := p.estimate(p.assembleWithTools(""), p.refs)
	if dynBudget := p.wireToInner(p.maxBytes - nonToolsBytes - 512); dynBudget >= 4096 {
		if res, ok := tryCand("tier2_dynamic", p.in.Compactor.Dynamic(dynBudget)); ok {
			return res, true
		}
	}

	if res, ok := tryCand("tier3", p.in.Compactor.Tier3()); ok {
		return res, true
	}
	if res, ok := tryCand("ultra_compact", p.in.Compactor.UltraCompact()); ok {
		return res, true
	}
	if !p.canOffload || (!p.hasBulkyContext() && len(p.finalTurn) < 24576) {
		nonToolsBytes := p.estimate(p.assembleWithTools(""), p.refs)
		if toolBudget := p.wireToInner(p.maxBytes - nonToolsBytes - 512); toolBudget >= 2048 {
			if res, ok := tryCand("ultra_compact_bounded", p.in.Compactor.Bounded(toolBudget)); ok {
				return res, true
			}
			if tighter := toolBudget * 80 / 100; tighter >= 1024 {
				if res, ok := tryCand("ultra_compact_bounded", p.in.Compactor.Bounded(tighter)); ok {
					return res, true
				}
			}
		}
	}
	return PlanResult{}, false
}

func (p *budgetPlanState) offloadContext(includeSys bool) error {
	bundle, includesWorkspace := buildContextUploadBundle(p.sysPrompt, p.keptBackground, p.keptHistory, includeSys)
	if strings.TrimSpace(bundle) == "" {
		return nil
	}
	uploaded, chunkLens, err := uploadTextChunksConcurrent(
		p.ctx, p.cfg, p.uploader, p.tenantURL, p.bearerToken, p.proxyURL,
		"context_part", p.fileSuffix, bundle, budgetOffloadChunkBytes, budgetOffloadConcurrency,
	)
	if err != nil {
		p.contextUploadFailed = true
		return err
	}
	stubs := make([]string, len(uploaded))
	for i, ref := range uploaded {
		p.refs = append(p.refs, ref)
		if includesWorkspace {
			stubs[i] = fmt.Sprintf("Workspace instructions, environment context, and session history are attached in %s (%d bytes, attachment_id=%s). You may read or search this attached file directly (for example via file_read or ripgrep) when details are needed; do NOT use cloud run_python or shell tools to inspect it. Follow the attached instructions and respond directly to the request below.", ref.Filename, chunkLens[i], ref.AttachmentID)
		} else {
			stubs[i] = fmt.Sprintf("Earlier conversation context is attached in %s (%d bytes, attachment_id=%s). You may read or search this attached file directly (for example via file_read or ripgrep) when details from earlier turns are needed; do NOT use cloud run_python or shell tools.", ref.Filename, chunkLens[i], ref.AttachmentID)
		}
	}
	if pinned := strings.TrimSpace(p.in.PinnedContext); pinned != "" && includesWorkspace {
		p.keptHistory = append([]string{pinned}, stubs...)
	} else {
		p.keptHistory = stubs
	}
	p.keptBackground = nil
	if includeSys {
		p.sysPrompt = ""
	}
	p.offloaded = true
	return nil
}

func isDLPOrPolicyBlockError(err error) bool {
	if err == nil {
		return false
	}
	abiErr := abi.AsError(err)
	if abiErr == nil || abiErr.Code != abi.ErrorCodeRequestScoped {
		return false
	}
	msg := strings.ToLower(abiErr.Message)
	return strings.Contains(msg, "blocked by dlp policy") ||
		strings.Contains(msg, "dlp completed with non-allow") ||
		strings.Contains(msg, "dlp rejected") ||
		strings.Contains(msg, "blocked unsafe attachment s3 put url")
}

func shouldPropagateUploadError(ctx context.Context, err error, fallback string) bool {
	if isAuthFailure(err) || fallback == "error" || isDLPOrPolicyBlockError(err) {
		return true
	}
	if ctx != nil && ctx.Err() != nil {
		return true
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	return false
}

// Stage 1: Out-of-band context offload (unified context_part_1.txt, keeping FinalUserTurn
// and <caller_tool_interface> inline in a single turn).
func (p *budgetPlanState) tryProactiveContextOffload() (PlanResult, bool, error) {
	if p.canOffload && p.hasBulkyContext() {
		includeSys := p.in.ForceContextOffload || len(p.sysPrompt) >= budgetLargeSystemOffloadThreshold
		if err := p.offloadContext(includeSys); err != nil {
			if shouldPropagateUploadError(p.ctx, err, p.fallback) {
				return PlanResult{}, false, err
			}
			// Non-fatal transient upload failure (e.g. 5xx): fall back gracefully.
			if len(p.keptHistory) > 0 {
				p.keptHistory = compressHistoryBlocks(p.keptHistory, 1600)
			}
		}
	}
	if p.fits() {
		return p.singlePartResult(), true, nil
	}
	return PlanResult{}, false, nil
}

// Stage 1b: Try lossless-schema inline tool description compaction (Tier 2 / Hybrid / Dynamic)
// BEFORE gutting a large (>=24 KiB) current-turn user prompt into a 2 KiB stub.
// Restores original activeTools/toolsTier if none of the lightweight tiers fit so a subsequent
// large-final-turn offload can still transmit full lossless tool descriptions.
func (p *budgetPlanState) tryLightweightToolCompaction() (PlanResult, bool) {
	if p.in.Compactor == nil || strings.TrimSpace(p.activeTools) == "" {
		return PlanResult{}, false
	}
	origTools, origTier := p.activeTools, p.toolsTier
	if p.applyToolTier("tier2", p.in.Compactor.Tier2(), false) && p.fits() {
		return p.singlePartResult(), true
	}
	if p.applyToolTier("tier2_hybrid", p.in.Compactor.Hybrid(), false) && p.fits() {
		return p.singlePartResult(), true
	}
	nonToolsBytes := p.estimate(p.assembleWithTools(""), p.refs)
	if dynBudget := p.wireToInner(p.maxBytes - nonToolsBytes - 512); dynBudget >= 4096 {
		if p.applyToolTier("tier2_dynamic", p.in.Compactor.Dynamic(dynBudget), false) && p.fits() {
			return p.singlePartResult(), true
		}
	}
	p.activeTools = origTools
	p.toolsTier = origTier
	return PlanResult{}, false
}

// Stage 2: Offload truly massive final user turns (>= 24 KiB) while preserving an inline excerpt.
func (p *budgetPlanState) tryLargeFinalTurnOffload() (PlanResult, bool, error) {
	if !p.canOffload || len(p.finalTurn) < 24576 {
		return PlanResult{}, false, nil
	}
	uploaded, _, err := uploadTextChunksConcurrent(
		p.ctx, p.cfg, p.uploader, p.tenantURL, p.bearerToken, p.proxyURL,
		"user_prompt", p.fileSuffix, p.finalTurn, budgetOffloadChunkBytes, budgetOffloadConcurrency,
	)
	if err != nil {
		if shouldPropagateUploadError(p.ctx, err, p.fallback) {
			return PlanResult{}, false, err
		}
		return PlanResult{}, false, nil
	}
	if len(uploaded) == 0 {
		return PlanResult{}, false, nil
	}
	p.refs = append(p.refs, uploaded...)
	p.offloaded = true
	p.finalTurn = formatOffloadExcerpt(p.finalTurn, 2048, "user turn instructions", uploaded)
	if p.fits() {
		return p.singlePartResult(), true, nil
	}
	return PlanResult{}, false, nil
}

func (p *budgetPlanState) applyToolTier(tierName, rawCand string, allowEmptyCurrent bool) bool {
	cand := strings.TrimSpace(rawCand)
	if cand == "" {
		return false
	}
	if !allowEmptyCurrent && len(cand) >= len(p.activeTools) {
		return false
	}
	if allowEmptyCurrent && p.activeTools != "" && len(cand) >= len(p.activeTools) {
		return false
	}
	p.activeTools = cand
	p.toolsTier = tierName
	return true
}

// Stage 3-5: Monotonic inline tool compaction (Tier 2 -> Tier 2 Hybrid -> medium system offload
// -> chunk-before-Tier3 -> Tier 3 -> UltraCompact -> Bounded UltraCompact).
func (p *budgetPlanState) tryProgressiveToolCompaction() (PlanResult, bool, error) {
	// 3a. Tier 2 (keeps core descriptions + full JSON schemas/types/required).
	if p.in.Compactor != nil && p.applyToolTier("tier2", p.in.Compactor.Tier2(), false) && p.fits() {
		return p.singlePartResult(), true, nil
	}

	// 3b. Tier 2 Hybrid (core Tier 2 + compact MCP signatures).
	if p.in.Compactor != nil && p.applyToolTier("tier2_hybrid", p.in.Compactor.Hybrid(), false) && p.fits() {
		return p.singlePartResult(), true, nil
	}

	// 3b2. Dynamic schema budget (PR #21): scale descriptions to remaining single-frame room
	// (converted from outer wire bytes to inner JSON bytes) before dropping all descriptions in Tier 3.
	if p.in.Compactor != nil && strings.TrimSpace(p.activeTools) != "" {
		nonToolsBytes := p.estimate(p.assembleWithTools(""), p.refs)
		dynBudget := p.wireToInner(p.maxBytes - nonToolsBytes - 512)
		if dynBudget >= 4096 && p.applyToolTier("tier2_dynamic", p.in.Compactor.Dynamic(dynBudget), false) && p.fits() {
			return p.singlePartResult(), true, nil
		}
	}

	// 3c. Medium SystemPrompt (2 KiB .. 8 KiB) offload before degrading tools to Tier 3 or chunking.
	if p.canOffload && !p.offloaded && !p.contextUploadFailed && len(p.sysPrompt) >= 2048 {
		if err := p.offloadContext(true); err != nil {
			if shouldPropagateUploadError(p.ctx, err, p.fallback) {
				return PlanResult{}, false, err
			}
		} else if p.fits() {
			return p.singlePartResult(), true, nil
		}
	}

	// 3d. Under OverflowFallback="chunk" without offload (e.g. Gateway), try chunking before Tier 3.
	if !p.offloaded && p.fallback == "chunk" {
		if parts, cErr := chunkPromptToBudget(p.workInput(), p.keptHistory, p.refs, p.maxBytes, p.estimate); cErr == nil {
			return PlanResult{
				Parts:       parts,
				Attachments: p.refs,
				Offloaded:   p.offloaded,
				Chunked:     len(parts) > 1,
				ToolsTier:   p.toolsTier,
			}, true, nil
		}
	}

	// 4. Tier 3 inline tool compaction.
	if p.in.Compactor != nil && p.applyToolTier("tier3", p.in.Compactor.Tier3(), false) && p.fits() {
		return p.singlePartResult(), true, nil
	}

	// 5. UltraCompact inline signatures (never offload tools to attachments).
	if p.in.Compactor != nil {
		p.applyToolTier("ultra_compact", p.in.Compactor.UltraCompact(), true)
	}

	// 5b. Extreme MCP toolsets (300-700+ tools): hard-cap ultra-compact signatures to frame budget.
	if !p.fits() && p.in.Compactor != nil && strings.TrimSpace(p.activeTools) != "" {
		nonToolsBytes := p.estimate(p.assembleWithTools(""), p.refs)
		toolBudget := p.wireToInner(p.maxBytes - nonToolsBytes - 512)
		if toolBudget < 2048 && p.maxBytes > 6144 {
			toolBudget = p.wireToInner(p.maxBytes / 2)
		}
		if toolBudget >= 1024 && p.applyToolTier("ultra_compact_bounded", p.in.Compactor.Bounded(toolBudget), false) {
			if !p.fits() && toolBudget > 2048 {
				tighter := toolBudget * 80 / 100
				p.applyToolTier("ultra_compact_bounded", p.in.Compactor.Bounded(tighter), false)
			}
		}
	}

	if p.fits() {
		return p.singlePartResult(), true, nil
	}
	return PlanResult{}, false, nil
}

// Stage 6: Still exceeds maxBytes -> apply configured OverflowFallback ("error" | "chunk" | "trim").
func (p *budgetPlanState) applyOverflowFallback() (PlanResult, error) {
	workIn := p.workInput()
	switch p.fallback {
	case "error":
		return PlanResult{}, abi.NewError(
			abi.ErrorCodeRequestScoped,
			fmt.Sprintf("prompt size (%d bytes) exceeds max_frame_bytes (%d) after attachment offloading", p.estimate(p.assemble(), p.refs), p.maxBytes),
			http.StatusBadRequest,
		)

	case "chunk":
		parts, err := chunkPromptToBudget(workIn, p.keptHistory, p.refs, p.maxBytes, p.estimate)
		if err != nil {
			return PlanResult{}, err
		}
		return PlanResult{
			Parts:       parts,
			Attachments: p.refs,
			Offloaded:   p.offloaded,
			Chunked:     len(parts) > 1,
			ToolsTier:   p.toolsTier,
		}, nil

	default: // "trim"
		trimmedText, sysTrimmed, err := trimPromptToBudget(workIn, p.keptHistory, p.refs, p.maxBytes, p.estimate)
		if err != nil {
			return PlanResult{}, err
		}
		return PlanResult{
			Parts:         []string{trimmedText},
			Attachments:   p.refs,
			Offloaded:     p.offloaded,
			Trimmed:       true,
			ToolsTier:     p.toolsTier,
			SystemTrimmed: sysTrimmed,
		}, nil
	}
}

// PlanAndOffload fits the rendered prompt into max_frame_bytes (< 64KB) while keeping
// high-volume workspace context out of guardrail-sensitive multi-part inline turns:
//  0. Fast path: sends everything inline in one frame when under the safe inline target.
//     0b. Direct-chat probe: compacts dense tools inline before offloading when PreferInlineDirectChat is set.
//  1. Attachment-first: offloads bulky workspace/history/system context in ONE context_part_N.txt attachment.
//  2. Large final turn: offloads >= 24 KiB user turns while keeping a 2 KiB inline excerpt.
//     3-5. Progressive tool compaction: Tier 2 -> Tier 2 Hybrid -> Tier 3 -> UltraCompact -> Bounded (never offloaded).
//  6. OverflowFallback: applies "error", "chunk", or "trim" if still over budget.
func PlanAndOffload(
	ctx context.Context,
	cfg config.Config,
	uploader *Uploader,
	tenantURL, bearerToken, proxyURL string,
	in PlanInput,
	estimate FrameSizeEstimator,
) (PlanResult, error) {
	p := newBudgetPlanState(ctx, cfg, uploader, tenantURL, bearerToken, proxyURL, in, estimate)

	if res, ok := p.tryFastInline(); ok {
		return res, nil
	}
	if res, ok := p.tryDirectChatCompaction(); ok {
		return res, nil
	}
	if res, ok, err := p.tryProactiveContextOffload(); err != nil || ok {
		return res, err
	}
	if res, ok := p.tryLightweightToolCompaction(); ok {
		return res, nil
	}
	if res, ok, err := p.tryLargeFinalTurnOffload(); err != nil || ok {
		return res, err
	}
	if res, ok, err := p.tryProgressiveToolCompaction(); err != nil || ok {
		return res, err
	}
	return p.applyOverflowFallback()
}

func filterNonEmptyStrings(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, s := range items {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func joinSystemAndBackground(sysPrompt string, bg []string) string {
	var parts []string
	if s := strings.TrimSpace(sysPrompt); s != "" {
		parts = append(parts, s)
	}
	for _, b := range bg {
		if s := strings.TrimSpace(b); s != "" {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, "\n\n")
}

func buildContextUploadBundle(sysPrompt string, bg []string, hist []string, includeSys bool) (string, bool) {
	var sections []string
	includesWorkspace := false
	if includeSys {
		if s := strings.TrimSpace(sysPrompt); s != "" {
			sections = append(sections, "### Session Instructions\n"+s)
			includesWorkspace = true
		}
	}
	for _, b := range bg {
		if s := strings.TrimSpace(b); s != "" {
			sections = append(sections, s)
			includesWorkspace = true
		}
	}
	if len(hist) > 0 {
		if includesWorkspace {
			sections = append(sections, "### Earlier Conversation History\n"+strings.Join(hist, "\n\n"))
		} else {
			sections = append(sections, strings.Join(hist, "\n\n"))
		}
	}
	return strings.Join(sections, "\n\n"), includesWorkspace
}

func uploadTextChunksConcurrent(
	ctx context.Context,
	cfg config.Config,
	uploader *Uploader,
	tenantURL, bearerToken, proxyURL string,
	baseName string,
	tagSuffix string,
	content string,
	chunkLimit int,
	concurrency int,
) ([]AttachmentRef, []int, error) {
	chunks := splitUTF8ByBytes(content, chunkLimit)
	if len(chunks) == 0 {
		return nil, nil, nil
	}
	if concurrency < 1 {
		concurrency = 1
	}
	refs := make([]AttachmentRef, len(chunks))
	lens := make([]int, len(chunks))
	errs := make([]error, len(chunks))

	uploadCtx, cancelUploads := context.WithCancel(ctx)
	defer cancelUploads()

	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for i, chunk := range chunks {
		lens[i] = len(chunk)
		name := fmt.Sprintf("%s_%d%s.txt", baseName, i+1, tagSuffix)
		if len(chunks) == 1 && baseName != "context_part" {
			name = fmt.Sprintf("%s%s.txt", baseName, tagSuffix)
		}
		wg.Add(1)
		go func(idx int, fname, data string) {
			defer wg.Done()
			defer safego.Recover("attachment.upload", func(err error) {
				errs[idx] = err
				cancelUploads()
			})
			select {
			case sem <- struct{}{}:
			case <-uploadCtx.Done():
				errs[idx] = uploadCtx.Err()
				return
			}
			defer func() { <-sem }()
			if uploadCtx.Err() != nil {
				errs[idx] = uploadCtx.Err()
				return
			}
			ref, err := uploader.Upload(uploadCtx, cfg, tenantURL, bearerToken, proxyURL, fname, "text/plain", []byte(data))
			if err != nil {
				errs[idx] = err
				cancelUploads()
				return
			}
			refs[idx] = ref
		}(i, name, chunk)
	}
	wg.Wait()
	// Prioritize auth failures first, then non-cancellation root-cause errors, so a 401
	// on chunk N is never masked by context.Canceled on chunk 0.
	var firstNonCancel error
	var firstAny error
	for _, err := range errs {
		if err == nil {
			continue
		}
		if isAuthFailure(err) {
			return nil, nil, err
		}
		if firstAny == nil {
			firstAny = err
		}
		if firstNonCancel == nil && !errors.Is(err, context.Canceled) {
			firstNonCancel = err
		}
	}
	if firstNonCancel != nil {
		return nil, nil, firstNonCancel
	}
	if firstAny != nil {
		return nil, nil, firstAny
	}
	return refs, lens, nil
}

func isAuthFailure(err error) bool {
	var abiErr *abi.Error
	if errors.As(err, &abiErr) {
		return abiErr.Code == abi.ErrorCodeUnauthorized || abiErr.Code == abi.ErrorCodeForbidden
	}
	return false
}

func sanitizeUploadTag(tag string) string {
	trimmed := strings.TrimSpace(tag)
	if trimmed == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range trimmed {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
		if b.Len() >= 20 {
			break
		}
	}
	if b.Len() == 0 {
		return ""
	}
	return "_" + b.String()
}

func compressHistoryBlocks(blocks []string, perBlockBytes int) []string {
	if len(blocks) == 0 {
		return nil
	}
	out := make([]string, 0, len(blocks))
	for _, b := range blocks {
		trimmed := strings.TrimSpace(b)
		if trimmed == "" {
			continue
		}
		out = append(out, historyExcerpt(trimmed, perBlockBytes))
	}
	return out
}

func historyExcerpt(s string, maxBytes int) string {
	if len(s) <= maxBytes || maxBytes <= 32 {
		return cutUTF8(s, maxBytes)
	}
	head := cutUTF8(s, maxBytes/2)
	tailLimit := maxBytes - len(head) - 12
	if tailLimit < 16 {
		return truncateUTF8(s, maxBytes, "\n...[excerpt]")
	}
	start := len(s) - tailLimit
	for start < len(s) && !utf8.RuneStart(s[start]) {
		start++
	}
	return head + "\n...[middle omitted]...\n" + s[start:]
}

func formatOffloadExcerpt(full string, excerptBytes int, label string, refs []AttachmentRef) string {
	var parts []string
	for _, r := range refs {
		parts = append(parts, fmt.Sprintf("%s (attachment_id=%s, %d bytes)", r.Filename, r.AttachmentID, r.SizeBytes))
	}
	notice := fmt.Sprintf("The full %s is attached in %s. Refer to the attached file(s) for complete details.", label, strings.Join(parts, "; "))
	trimmed := strings.TrimSpace(full)
	if len(trimmed) <= excerptBytes {
		return trimmed + "\n\n" + notice
	}
	return historyExcerpt(trimmed, excerptBytes) + "\n\n" + notice
}

func assemblePrompt(systemPrompt string, history []string, finalTurn string, toolsXML string) string {
	var sections []string
	if s := strings.TrimSpace(systemPrompt); s != "" {
		sections = append(sections, "<caller_instructions>\n"+s+"\n</caller_instructions>")
	}
	for _, h := range history {
		if strings.TrimSpace(h) != "" {
			sections = append(sections, h)
		}
	}
	if f := strings.TrimSpace(finalTurn); f != "" {
		sections = append(sections, f)
	}
	if t := strings.TrimSpace(toolsXML); t != "" {
		sections = append(sections, t)
	}
	return strings.Join(sections, "\n\n")
}

func trimPromptToBudget(
	in PlanInput,
	history []string,
	refs []AttachmentRef,
	maxBytes int,
	estimate FrameSizeEstimator,
) (string, bool, error) {
	var preservedMeta []string
	var trimmableHist []string
	pinnedTrimmed := strings.TrimSpace(in.PinnedContext)
	for _, h := range history {
		th := strings.TrimSpace(h)
		if th == "" {
			continue
		}
		if (pinnedTrimmed != "" && th == pinnedTrimmed) || strings.Contains(th, "attachment_id=") {
			preservedMeta = append(preservedMeta, th)
		} else {
			trimmableHist = append(trimmableHist, h)
		}
	}
	joinPreserved := func(extra ...string) []string {
		out := make([]string, 0, len(preservedMeta)+len(extra))
		out = append(out, preservedMeta...)
		out = append(out, extra...)
		return out
	}

	workHist := joinPreserved(trimmableHist...)
	if len(trimmableHist) > 0 {
		stageA := compressTagBodiesInSlice(trimmableHist, "caller_tool_result", 320)
		trial := assemblePrompt(in.SystemPrompt, joinPreserved(stageA...), in.FinalUserTurn, in.ToolInterfaceXML)
		if estimate(trial, refs) <= maxBytes {
			return trial, false, nil
		}

		if len(stageA) > 2 {
			tailStart := len(stageA) - 2
			for cut := 1; cut <= tailStart; cut++ {
				dropped := append([]string{"[Earlier conversation turns trimmed to fit frame limit]"}, stageA[cut:]...)
				trial = assemblePrompt(in.SystemPrompt, joinPreserved(dropped...), in.FinalUserTurn, in.ToolInterfaceXML)
				if estimate(trial, refs) <= maxBytes {
					return trial, false, nil
				}
			}
		}

		excerpts := compressHistoryBlocks(stageA, 384)
		trial = assemblePrompt(in.SystemPrompt, joinPreserved(excerpts...), in.FinalUserTurn, in.ToolInterfaceXML)
		if estimate(trial, refs) <= maxBytes {
			return trial, false, nil
		}
		trial = assemblePrompt(in.SystemPrompt, joinPreserved("[Earlier conversation trimmed to fit frame limit]"), in.FinalUserTurn, in.ToolInterfaceXML)
		if estimate(trial, refs) <= maxBytes {
			return trial, false, nil
		}
		workHist = preservedMeta
	}
	if len(workHist) > 0 && estimate(assemblePrompt("", workHist, "", in.ToolInterfaceXML), refs) > maxBytes {
		workHist = nil
	}

	emptyWithTools := assemblePrompt("", nil, "", in.ToolInterfaceXML)
	if estimate(emptyWithTools, refs) > maxBytes && in.Compactor != nil {
		if uc := strings.TrimSpace(in.Compactor.UltraCompact()); uc != "" && len(uc) < len(in.ToolInterfaceXML) {
			in.ToolInterfaceXML = uc
			emptyWithTools = assemblePrompt("", nil, "", in.ToolInterfaceXML)
		}
		if estimate(emptyWithTools, refs) > maxBytes {
			overhead := estimate(assemblePrompt("", nil, "", ""), refs)
			wireAvail := maxBytes - overhead - 256
			scaleN, scaleD := probeWireToInnerRatio(estimate)
			avail := wireAvail
			if scaleD > scaleN && scaleN > 0 {
				avail = (wireAvail * scaleN) / scaleD
			}
			if avail > 0 {
				if bd := strings.TrimSpace(in.Compactor.Bounded(avail)); bd != "" && len(bd) < len(in.ToolInterfaceXML) {
					in.ToolInterfaceXML = bd
					emptyWithTools = assemblePrompt("", nil, "", in.ToolInterfaceXML)
				}
			}
		}
	}
	if estimate(emptyWithTools, refs) > maxBytes {
		return "", false, abi.NewError(
			abi.ErrorCodeRequestScoped,
			fmt.Sprintf("tool declarations and frame overhead exceed max_frame_bytes (%d)", maxBytes),
			http.StatusBadRequest,
		)
	}

	notice := "\n...[middle truncated to fit max_frame_bytes]...\n"
	sys := strings.TrimSpace(in.SystemPrompt)
	fin := strings.TrimSpace(in.FinalUserTurn)

	bodyBudget := maxBytes
	lo, hi := 0, bodyBudget
	best := assemblePrompt("", nil, "", in.ToolInterfaceXML)
	bestSysTrimmed := len(sys) > 0

	for lo <= hi {
		mid := (lo + hi) / 2
		finCap := (mid * 7) / 10
		sysCap := mid - finCap
		if len(fin) <= finCap {
			sysCap = mid - len(fin)
		} else if len(sys) <= sysCap {
			finCap = mid - len(sys)
		}

		sysPart := middleTrimUTF8(sys, sysCap, notice)
		finPart := middleTrimUTF8(fin, finCap, notice)
		cand := assemblePrompt(sysPart, workHist, finPart, in.ToolInterfaceXML)
		if estimate(cand, refs) <= maxBytes {
			best = cand
			bestSysTrimmed = len(sysPart) < len(sys)
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}

	if estimate(best, refs) > maxBytes {
		return "", false, abi.NewError(abi.ErrorCodeRequestScoped, "unable to trim prompt into max_frame_bytes", http.StatusBadRequest)
	}
	return best, bestSysTrimmed, nil
}

func chunkPromptToBudget(
	in PlanInput,
	history []string,
	refs []AttachmentRef,
	maxBytes int,
	estimate FrameSizeEstimator,
) ([]string, error) {
	// Use Markdown section headings instead of `<caller_instructions>` XML wrapper when
	// splitting across chunks so a split mid-system-prompt never creates dangling unclosed XML tags.
	var bodySections []string
	if s := strings.TrimSpace(in.SystemPrompt); s != "" {
		bodySections = append(bodySections, "### Caller Instructions\n"+s)
	}
	for _, h := range history {
		if strings.TrimSpace(h) != "" {
			bodySections = append(bodySections, h)
		}
	}
	if f := strings.TrimSpace(in.FinalUserTurn); f != "" {
		bodySections = append(bodySections, f)
	}
	bodyText := strings.Join(bodySections, "\n\n")
	if strings.TrimSpace(in.ToolInterfaceXML) != "" && estimate(assemblePrompt("", nil, "[Context Part 99/99 — Final part, proceed with full instructions]\n\n", in.ToolInterfaceXML), refs) > maxBytes {
		return nil, abi.NewError(
			abi.ErrorCodeRequestScoped,
			fmt.Sprintf("tool interface XML + overhead alone exceed max_frame_bytes (%d)", maxBytes),
			http.StatusBadRequest,
		)
	}

	nonFinalEst := in.ChunkEstimator
	if nonFinalEst == nil {
		nonFinalEst = estimate
	}
	nonFinalProbe := "[Context Part 999/999 — Reply only OK and wait for the final part]\n\n"
	finalProbe := "[Context Part 999/999 — Final part, proceed with full instructions]\n\n"
	nonFinalBase := nonFinalEst(nonFinalProbe, nil)
	finalBase := estimate(assemblePrompt("", nil, finalProbe, in.ToolInterfaceXML), refs)
	if maxBytes-nonFinalBase < 512 || maxBytes-finalBase < 512 {
		return nil, abi.NewError(abi.ErrorCodeRequestScoped, "insufficient frame budget for chunking", http.StatusBadRequest)
	}

	maxPrefixThatFits := func(rem string, fitFn func(candidate string) bool) int {
		if fitFn(rem) {
			return len(rem)
		}
		lo, hi := 1, len(rem)
		best := 0
		for lo <= hi {
			mid := (lo + hi) / 2
			cut := len(cutUTF8(rem, mid))
			if cut == 0 {
				_, w := utf8.DecodeRuneInString(rem)
				cut = w
			}
			if fitFn(rem[:cut]) {
				best = cut
				lo = mid + 1
			} else {
				hi = mid - 1
			}
		}
		if best == 0 {
			return 0
		}
		if best < len(rem) {
			floor := best - best/10
			if floor < 1 {
				floor = 1
			}
			if nl := strings.LastIndexByte(rem[floor:best], '\n'); nl >= 0 {
				cand := floor + nl + 1
				if cand > 0 && fitFn(rem[:cand]) {
					best = cand
				}
			}
		}
		return best
	}

	var slices []string
	rem := bodyText
	for len(rem) > 0 {
		finalCand := assemblePrompt("", nil, finalProbe+rem, in.ToolInterfaceXML)
		if estimate(finalCand, refs) <= maxBytes {
			slices = append(slices, rem)
			rem = ""
			break
		}
		take := maxPrefixThatFits(rem, func(cand string) bool {
			return nonFinalEst(nonFinalProbe+cand, nil) <= maxBytes
		})
		if take <= 0 {
			return nil, abi.NewError(abi.ErrorCodeRequestScoped, "chunked prompt part exceeded max_frame_bytes", http.StatusBadRequest)
		}
		if take == len(rem) {
			tailKeep := len(in.FinalUserTurn)
			if tailKeep < 128 || tailKeep >= len(rem) {
				tailKeep = len(rem) / 4
				if tailKeep < 128 {
					tailKeep = 128
				}
			}
			if tailKeep >= len(rem) {
				tailKeep = len(rem) / 2
			}
			cutAt := len(cutUTF8(rem, len(rem)-tailKeep))
			if cutAt <= 0 {
				cutAt = len(cutUTF8(rem, len(rem)/2))
				if cutAt <= 0 {
					_, w := utf8.DecodeRuneInString(rem)
					cutAt = w
				}
			}
			take = cutAt
		}
		slices = append(slices, rem[:take])
		rem = rem[take:]
	}
	const maxPromptChunks = 16
	if len(slices) > maxPromptChunks {
		return nil, abi.NewError(
			abi.ErrorCodeRequestScoped,
			fmt.Sprintf("prompt requires %d chunks which exceeds max_prompt_chunks (%d)", len(slices), maxPromptChunks),
			http.StatusBadRequest,
		)
	}
	if len(slices) == 0 {
		slices = []string{""}
	}

	total := len(slices)
	parts := make([]string, 0, total)
	for i, s := range slices {
		var p string
		if i < total-1 {
			p = fmt.Sprintf("[Context Part %d/%d — Reply only OK and wait for the final part]\n\n%s", i+1, total, s)
			if nonFinalEst(p, nil) > maxBytes {
				return nil, abi.NewError(abi.ErrorCodeRequestScoped, "chunked prompt part exceeded max_frame_bytes", http.StatusBadRequest)
			}
		} else {
			prefix := ""
			if total > 1 {
				prefix = fmt.Sprintf("[Context Part %d/%d — Final part, proceed with full instructions]\n\n", i+1, total)
			}
			p = assemblePrompt("", nil, prefix+s, in.ToolInterfaceXML)
			if estimate(p, refs) > maxBytes {
				return nil, abi.NewError(abi.ErrorCodeRequestScoped, "chunked prompt part exceeded max_frame_bytes", http.StatusBadRequest)
			}
		}
		parts = append(parts, p)
	}
	return parts, nil
}

func truncateUTF8(s string, maxBytes int, suffix string) string {
	if len(s) <= maxBytes {
		return s
	}
	if maxBytes <= len(suffix)+8 {
		return cutUTF8(s, maxBytes)
	}
	return cutUTF8(s, maxBytes-len(suffix)) + suffix
}

// middleTrimUTF8 preserves both head (~25%) and tail (~75%) when s exceeds maxBytes.
func middleTrimUTF8(s string, maxBytes int, notice string) string {
	if len(s) <= maxBytes {
		return s
	}
	if maxBytes <= len(notice)+16 {
		return cutUTF8(s, maxBytes)
	}
	avail := maxBytes - len(notice)
	headCap := (avail * 25) / 100
	tailCap := avail - headCap
	head := cutUTF8(s, headCap)
	tailStart := len(s) - tailCap
	if tailStart < len(head) {
		return s
	}
	for tailStart < len(s) && !utf8.RuneStart(s[tailStart]) {
		tailStart++
	}
	if tailStart >= len(s) {
		return head + cutUTF8(s[len(head):], tailCap)
	}
	return head + notice + s[tailStart:]
}

func compressTagBodiesInSlice(blocks []string, tagName string, maxInnerBytes int) []string {
	if len(blocks) == 0 {
		return nil
	}
	out := make([]string, len(blocks))
	openPrefix := "<" + tagName
	closeTag := "</" + tagName + ">"
	for i, blk := range blocks {
		out[i] = compressTagBodies(blk, openPrefix, closeTag, maxInnerBytes)
	}
	return out
}

func compressTagBodies(s, openPrefix, closeTag string, maxInnerBytes int) string {
	if maxInnerBytes <= 0 || !strings.Contains(s, openPrefix) {
		return s
	}
	var b strings.Builder
	pos := 0
	for pos < len(s) {
		idx := strings.Index(s[pos:], openPrefix)
		if idx < 0 {
			b.WriteString(s[pos:])
			break
		}
		absOpen := pos + idx
		gt := strings.IndexByte(s[absOpen:], '>')
		if gt < 0 {
			b.WriteString(s[pos:])
			break
		}
		bodyStart := absOpen + gt + 1
		endRel := strings.Index(s[bodyStart:], closeTag)
		if endRel < 0 {
			b.WriteString(s[pos:])
			break
		}
		bodyEnd := bodyStart + endRel
		b.WriteString(s[pos:bodyStart])
		inner := s[bodyStart:bodyEnd]
		if len(inner) > maxInnerBytes {
			b.WriteString(historyExcerpt(inner, maxInnerBytes))
		} else {
			b.WriteString(inner)
		}
		b.WriteString(closeTag)
		pos = bodyEnd + len(closeTag)
	}
	return b.String()
}

func cutUTF8(s string, maxBytes int) string {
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

func splitUTF8ByBytes(s string, maxChunkBytes int) []string {
	if maxChunkBytes <= 0 || len(s) <= maxChunkBytes {
		return []string{s}
	}
	var out []string
	rem := s
	for len(rem) > 0 {
		if len(rem) <= maxChunkBytes {
			out = append(out, rem)
			break
		}
		piece := cutUTF8(rem, maxChunkBytes)
		if piece == "" {
			_, w := utf8.DecodeRuneInString(rem)
			piece = rem[:w]
		}
		out = append(out, piece)
		rem = rem[len(piece):]
	}
	return out
}

func defaultFrameEstimator(baseOverhead int) FrameSizeEstimator {
	if baseOverhead <= 0 {
		baseOverhead = 512
	}
	return func(text string, refs []AttachmentRef) int {
		tb, _ := json.Marshal(text)
		rb, _ := json.Marshal(refs)
		return baseOverhead + len(tb) + len(rb)
	}
}
