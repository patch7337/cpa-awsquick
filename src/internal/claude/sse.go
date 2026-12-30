package claude

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
)

type sseBlockKind int

const (
	blockNone sseBlockKind = iota
	blockThinking
	blockText
)

type RecordedBlock struct {
	Type      string          `json:"type"`
	Thinking  string          `json:"thinking,omitempty"`
	Signature string          `json:"signature,omitempty"`
	Text      string          `json:"text,omitempty"`
	ID        string          `json:"id,omitempty"`
	Name      string          `json:"name,omitempty"`
	Input     json.RawMessage `json:"input,omitempty"`
}

func (b RecordedBlock) MarshalJSON() ([]byte, error) {
	if b.Type == "text" {
		return tools.MarshalJSONNoEscapeHTML(struct {
			Type string `json:"type"`
			Text string `json:"text"`
		}{
			Type: b.Type,
			Text: b.Text,
		})
	}
	type rawBlock RecordedBlock
	return tools.MarshalJSONNoEscapeHTML(rawBlock(b))
}

// SSEWriter formats Anthropic /v1/messages SSE events and also records structured
// blocks so Execute (non-stream) and ExecuteStream share one faithful output path.
type SSEWriter struct {
	streamID   string
	bridge     abi.HostBridge
	emitLive   bool
	msgID      string
	model      string
	inTokens   int
	outTokens  int
	cacheRead  int
	cacheWrite int

	started             bool
	closed              bool
	anyLiveEmitted      atomic.Bool
	emitMu              sync.Mutex
	lastEmitNano        atomic.Int64
	nextIndex           int
	openKind            sseBlockKind
	openBlockIdx        int
	toolCallCount       int
	finalStopReason     string
	finalStopSeq        string
	usageMeasurements   []abi.UsageMeasurement
	blocks              []RecordedBlock
	activeThinkBuf      strings.Builder
	activeTextBuf       strings.Builder
	routedBannerEmitted bool
	routedBannerLine    string
	routedBannerModel   string
	routedBannerExact   bool
}

func NewSSEWriter(streamID string, bridge abi.HostBridge, emitLive bool, model string, estInputTokens int) *SSEWriter {
	w := &SSEWriter{
		streamID: streamID,
		bridge:   bridge,
		emitLive: emitLive && streamID != "" && bridge != nil,
		msgID:    newMessageID(),
		model:    model,
		inTokens: estInputTokens,
		openKind: blockNone,
	}
	w.lastEmitNano.Store(time.Now().UnixNano())
	return w
}

func (w *SSEWriter) SetUsageMeasurements(m []abi.UsageMeasurement) {
	if w == nil {
		return
	}
	w.emitMu.Lock()
	if len(m) == 0 {
		w.usageMeasurements = nil
	} else {
		w.usageMeasurements = append([]abi.UsageMeasurement(nil), m...)
	}
	w.emitMu.Unlock()
}

func (w *SSEWriter) hasTextOrToolBlock() bool {
	for _, b := range w.blocks {
		if b.Type == "text" || b.Type == "tool_use" {
			return true
		}
	}
	return false
}

func (w *SSEWriter) HasEmitted() bool { return w.emitLive && w.anyLiveEmitted.Load() }

func (w *SSEWriter) HasRoutedBanner() bool { return w != nil && w.routedBannerEmitted }

func (w *SSEWriter) RoutedBannerLine() string {
	if w == nil {
		return ""
	}
	return w.routedBannerLine
}

func (w *SSEWriter) RoutedBannerModel() string {
	if w == nil {
		return ""
	}
	return w.routedBannerModel
}

func (w *SSEWriter) RoutedBannerExact() bool { return w != nil && w.routedBannerExact }

func (w *SSEWriter) MarkRoutedBanner(line, model string, exact bool) {
	if w == nil {
		return
	}
	w.routedBannerEmitted = true
	w.routedBannerLine = line
	w.routedBannerModel = strings.TrimSpace(model)
	w.routedBannerExact = exact
}

func (w *SSEWriter) ReplaceBufferedRoutedBanner(oldLine, newLine, model string) bool {
	if w == nil || w.emitLive || oldLine == "" || newLine == "" || oldLine == newLine {
		return false
	}
	if w.openKind == blockThinking {
		cur := w.activeThinkBuf.String()
		if strings.HasPrefix(cur, oldLine) {
			w.activeThinkBuf.Reset()
			w.activeThinkBuf.WriteString(newLine + cur[len(oldLine):])
			w.routedBannerLine = newLine
			w.routedBannerModel = strings.TrimSpace(model)
			w.routedBannerExact = true
			return true
		}
	}
	for i := range w.blocks {
		if w.blocks[i].Type == "thinking" && strings.HasPrefix(w.blocks[i].Thinking, oldLine) {
			w.blocks[i].Thinking = newLine + w.blocks[i].Thinking[len(oldLine):]
			w.blocks[i].Signature = syntheticThinkingSignature(w.blocks[i].Thinking)
			w.routedBannerLine = newLine
			w.routedBannerModel = strings.TrimSpace(model)
			w.routedBannerExact = true
			return true
		}
	}
	return false
}

func (w *SSEWriter) IsThinkingOpen() bool { return w != nil && w.openKind == blockThinking }

// HasCommittedTextOrTool reports whether any visible text or tool_use block has already
// been started or recorded. When false (e.g., only thinking blocks streamed while text was
// buffered for tool parsing), a transparent mid-stream cold retry can safely reuse this writer.
func (w *SSEWriter) HasCommittedTextOrTool() bool {
	if w == nil {
		return false
	}
	if w.toolCallCount > 0 || w.openKind == blockText {
		return true
	}
	for _, blk := range w.blocks {
		if blk.Type == "text" || blk.Type == "tool_use" {
			return true
		}
	}
	return false
}

// PrepareForMidStreamRetry cleanly closes an active thinking block (emitting its signature
// and content_block_stop) and resets accumulated turn usage before a transparent mid-stream
// retry reuses the same SSE stream.
func (w *SSEWriter) PrepareForMidStreamRetry() error {
	if w == nil || w.closed {
		return nil
	}
	w.outTokens = 0
	w.cacheRead = 0
	w.cacheWrite = 0
	w.usageMeasurements = nil
	if w.openKind == blockThinking {
		return w.closeActiveBlock()
	}
	return nil
}

func (w *SSEWriter) LastEmitTime() time.Time {
	ns := w.lastEmitNano.Load()
	if ns <= 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

func (w *SSEWriter) HasVisibleOutput() bool {
	if w.HasVisibleTextOrTool() {
		return true
	}
	if hasVisibleRunes(w.activeThinkBuf.String()) {
		return true
	}
	for _, blk := range w.blocks {
		if blk.Type == "thinking" && hasVisibleRunes(blk.Thinking) {
			return true
		}
	}
	return false
}

// HasVisibleTextOrTool reports whether any non-thinking visible output (text or tool_use)
// has been recorded, used to reject thinking-only empty upstream completions.
func (w *SSEWriter) HasVisibleTextOrTool() bool {
	if w == nil {
		return false
	}
	if w.toolCallCount > 0 {
		return true
	}
	if hasVisibleRunes(w.activeTextBuf.String()) {
		return true
	}
	for _, blk := range w.blocks {
		switch blk.Type {
		case "tool_use":
			return true
		case "text":
			if hasVisibleRunes(blk.Text) {
				return true
			}
		}
	}
	return false
}

// ResetForUncommittedRetry resets usage, routed-banner tracking, and (for non-streaming
// responses) all accumulated block/buffer state when an uncommitted SSEWriter is reused
// across a transparent retry attempt.
func (w *SSEWriter) ResetForUncommittedRetry(estIn int) {
	if w == nil || w.HasEmitted() {
		return
	}
	w.SetEstimatedInputTokens(estIn)
	w.outTokens = 0
	w.cacheRead = 0
	w.cacheWrite = 0
	w.usageMeasurements = nil
	w.routedBannerEmitted = false
	w.routedBannerLine = ""
	w.routedBannerModel = ""
	w.routedBannerExact = false
	if !w.emitLive {
		w.started = false
		w.openKind = blockNone
		w.openBlockIdx = 0
		w.nextIndex = 0
		w.blocks = nil
		w.activeTextBuf.Reset()
		w.activeThinkBuf.Reset()
		w.toolCallCount = 0
		w.finalStopReason = ""
		w.finalStopSeq = ""
	}
}

func (w *SSEWriter) EnsureStarted() error {
	if w.started {
		return nil
	}
	w.started = true
	usage := map[string]any{
		"input_tokens":  w.inTokens,
		"output_tokens": 0,
	}
	if w.cacheRead > 0 {
		usage["cache_read_input_tokens"] = w.cacheRead
	}
	if w.cacheWrite > 0 {
		usage["cache_creation_input_tokens"] = w.cacheWrite
	}
	evt := map[string]any{
		"type": "message_start",
		"message": map[string]any{
			"id":            w.msgID,
			"type":          "message",
			"role":          "assistant",
			"model":         w.model,
			"content":       []any{},
			"stop_reason":   nil,
			"stop_sequence": nil,
			"usage":         usage,
		},
	}
	return w.emit("message_start", evt)
}

func (w *SSEWriter) EmitThinking(delta string) error {
	if delta == "" {
		return nil
	}
	if err := w.EnsureStarted(); err != nil {
		return err
	}
	if w.openKind != blockThinking {
		if err := w.closeActiveBlock(); err != nil {
			return err
		}
		idx := w.nextIndex
		w.nextIndex++
		w.openKind = blockThinking
		w.openBlockIdx = idx
		w.activeThinkBuf.Reset()
		if err := w.emit("content_block_start", map[string]any{
			"type":  "content_block_start",
			"index": idx,
			"content_block": map[string]any{
				"type":     "thinking",
				"thinking": "",
			},
		}); err != nil {
			return err
		}
	}
	w.activeThinkBuf.WriteString(delta)
	return w.emit("content_block_delta", map[string]any{
		"type":  "content_block_delta",
		"index": w.openBlockIdx,
		"delta": map[string]any{
			"type":     "thinking_delta",
			"thinking": delta,
		},
	})
}

func (w *SSEWriter) EmitText(delta string) error {
	if delta == "" {
		return nil
	}
	if err := w.EnsureStarted(); err != nil {
		return err
	}
	if w.openKind != blockText {
		if err := w.closeActiveBlock(); err != nil {
			return err
		}
		idx := w.nextIndex
		w.nextIndex++
		w.openKind = blockText
		w.openBlockIdx = idx
		w.activeTextBuf.Reset()
		if err := w.emit("content_block_start", map[string]any{
			"type":  "content_block_start",
			"index": idx,
			"content_block": map[string]any{
				"type": "text",
				"text": "",
			},
		}); err != nil {
			return err
		}
	}
	w.activeTextBuf.WriteString(delta)
	return w.emit("content_block_delta", map[string]any{
		"type":  "content_block_delta",
		"index": w.openBlockIdx,
		"delta": map[string]any{
			"type": "text_delta",
			"text": delta,
		},
	})
}

func (w *SSEWriter) EmitToolUse(call tools.ParsedToolCall) error {
	if err := w.EnsureStarted(); err != nil {
		return err
	}
	if err := w.closeActiveBlock(); err != nil {
		return err
	}
	idx := w.nextIndex
	w.nextIndex++
	w.toolCallCount++

	id := strings.TrimSpace(call.ID)
	if id == "" {
		id = tools.NewToolCallID()
	}
	inputJSON := call.InputJSON
	if len(inputJSON) == 0 || !json.Valid(inputJSON) {
		inputJSON = json.RawMessage(`{}`)
	}

	if err := w.emit("content_block_start", map[string]any{
		"type":  "content_block_start",
		"index": idx,
		"content_block": map[string]any{
			"type":  "tool_use",
			"id":    id,
			"name":  call.Name,
			"input": map[string]any{},
		},
	}); err != nil {
		return err
	}
	if err := w.emit("content_block_delta", map[string]any{
		"type":  "content_block_delta",
		"index": idx,
		"delta": map[string]any{
			"type":         "input_json_delta",
			"partial_json": string(inputJSON),
		},
	}); err != nil {
		return err
	}
	if err := w.emit("content_block_stop", map[string]any{
		"type":  "content_block_stop",
		"index": idx,
	}); err != nil {
		return err
	}

	w.blocks = append(w.blocks, RecordedBlock{
		Type:  "tool_use",
		ID:    id,
		Name:  call.Name,
		Input: inputJSON,
	})
	return nil
}

// UpdateUsageSnapshot atomically replaces input/cache snapshot counters when any input/cache
// field is non-zero (preventing stale cache_write carry-over across multi-substep turns)
// while accumulating output token increments.
func (w *SSEWriter) UpdateUsageSnapshot(inTokens, outTokens, cacheRead, cacheWrite int) {
	if inTokens > 0 || cacheRead > 0 || cacheWrite > 0 {
		w.inTokens = inTokens
		w.cacheRead = cacheRead
		w.cacheWrite = cacheWrite
	}
	if outTokens > 0 {
		w.outTokens += outTokens
	}
}

func (w *SSEWriter) SetEstimatedInputTokens(est int) {
	if est > 0 && w != nil {
		w.inTokens = est
	}
}

func (w *SSEWriter) Finalize() error {
	return w.FinalizeWithStopSequence("", "")
}

func (w *SSEWriter) FinalizeWithReason(stopReasonOverride string) error {
	return w.FinalizeWithStopSequence(stopReasonOverride, "")
}

func (w *SSEWriter) FinalizeWithStopSequence(stopReasonOverride, stopSequence string) error {
	if err := w.FinalizePayloadWithStopSequence(stopReasonOverride, stopSequence); err != nil {
		return err
	}
	return w.CloseStream()
}

// FinalizePayloadWithStopSequence closes any open block and emits message_delta + message_stop
// without closing the host stream yet, allowing the caller to return pooled sockets and record
// turn metadata before signaling EOF to downstream clients.
func (w *SSEWriter) FinalizePayloadWithStopSequence(stopReasonOverride, stopSequence string) error {
	if w.closed {
		return nil
	}
	if err := w.EnsureStarted(); err != nil {
		return err
	}
	if err := w.closeActiveBlock(); err != nil {
		return err
	}

	stopReason := strings.TrimSpace(stopReasonOverride)
	if stopReason == "" {
		if stopSequence != "" {
			stopReason = "stop_sequence"
		} else {
			stopReason = "end_turn"
			if w.toolCallCount > 0 {
				stopReason = "tool_use"
			}
		}
	}
	if stopReason == "stop_sequence" && !w.hasTextOrToolBlock() {
		idx := w.nextIndex
		if err := w.emit("content_block_start", map[string]any{
			"type":  "content_block_start",
			"index": idx,
			"content_block": map[string]any{
				"type": "text",
				"text": "",
			},
		}); err != nil {
			return err
		}
		if err := w.emit("content_block_stop", map[string]any{
			"type":  "content_block_stop",
			"index": idx,
		}); err != nil {
			return err
		}
		w.nextIndex = idx + 1
		w.blocks = append(w.blocks, RecordedBlock{Type: "text", Text: ""})
	}
	w.finalStopReason = stopReason
	w.finalStopSeq = stopSequence
	outTok := w.outTokens
	if outTok <= 0 {
		outTok = w.estimateRecordedOutputTokens()
		w.outTokens = outTok
	}

	usage := map[string]any{
		"input_tokens":  w.inTokens,
		"output_tokens": outTok,
	}
	if w.cacheRead > 0 {
		usage["cache_read_input_tokens"] = w.cacheRead
	}
	if w.cacheWrite > 0 {
		usage["cache_creation_input_tokens"] = w.cacheWrite
	}

	var stopSeqVal any = nil
	if stopReason == "stop_sequence" && stopSequence != "" {
		stopSeqVal = stopSequence
	}

	if err := w.emit("message_delta", map[string]any{
		"type": "message_delta",
		"delta": map[string]any{
			"stop_reason":   stopReason,
			"stop_sequence": stopSeqVal,
		},
		"usage": usage,
	}); err != nil {
		return err
	}
	if err := w.emit("message_stop", map[string]any{
		"type": "message_stop",
	}); err != nil {
		return err
	}
	return nil
}

// CloseStream marks the writer closed and signals EOF on the host stream bridge (idempotent).
func (w *SSEWriter) CloseStream() error {
	w.emitMu.Lock()
	defer w.emitMu.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true
	if w.emitLive {
		if uc, ok := w.bridge.(abi.StreamUsageCloser); ok && len(w.usageMeasurements) > 0 {
			return uc.StreamCloseWithUsage(w.streamID, nil, w.usageMeasurements)
		}
		return w.bridge.StreamClose(w.streamID, nil)
	}
	return nil
}

func (w *SSEWriter) CloseWithError(detail *abi.Error) {
	w.emitMu.Lock()
	if w.closed {
		w.emitMu.Unlock()
		return
	}
	shouldEmitSSE := w.emitLive
	w.emitMu.Unlock()

	if shouldEmitSSE {
		_ = w.closeActiveBlock()
		errType := mapABIErrorToAnthropicType(detail)
		errMsg := "upstream stream terminated before completion"
		if detail != nil && strings.TrimSpace(detail.Message) != "" {
			errMsg = abi.RedactText(strings.TrimSpace(detail.Message))
		}
		_ = w.emit("error", map[string]any{
			"type": "error",
			"error": map[string]any{
				"type":    errType,
				"message": errMsg,
			},
		})
	}

	w.emitMu.Lock()
	defer w.emitMu.Unlock()
	if w.closed {
		return
	}
	w.closed = true
	if w.emitLive {
		if uc, ok := w.bridge.(abi.StreamUsageCloser); ok && len(w.usageMeasurements) > 0 {
			_ = uc.StreamCloseWithUsage(w.streamID, detail, w.usageMeasurements)
			return
		}
		_ = w.bridge.StreamClose(w.streamID, detail)
	}
}

func mapABIErrorToAnthropicType(detail *abi.Error) string {
	if detail == nil {
		return "api_error"
	}
	switch detail.Code {
	case abi.ErrorCodeUnauthorized:
		return "authentication_error"
	case abi.ErrorCodeForbidden:
		return "permission_error"
	case abi.ErrorCodeTransientRateLimit:
		return "rate_limit_error"
	case abi.ErrorCodeCredentialQuota:
		return "overloaded_error"
	case abi.ErrorCodeRequestScoped:
		return "invalid_request_error"
	default:
		return "api_error"
	}
}

func (w *SSEWriter) BuildNonStreamJSON() ([]byte, error) {
	stopReason := strings.TrimSpace(w.finalStopReason)
	if stopReason == "" {
		stopReason = "end_turn"
		if w.toolCallCount > 0 {
			stopReason = "tool_use"
		}
	}
	outTok := w.outTokens
	if outTok <= 0 {
		outTok = w.estimateRecordedOutputTokens()
	}
	usage := map[string]any{
		"input_tokens":  w.inTokens,
		"output_tokens": outTok,
	}
	if w.cacheRead > 0 {
		usage["cache_read_input_tokens"] = w.cacheRead
	}
	if w.cacheWrite > 0 {
		usage["cache_creation_input_tokens"] = w.cacheWrite
	}
	var content any = w.blocks
	if len(w.blocks) == 0 || (len(w.blocks) == 1 && w.blocks[0].Type == "text" && w.blocks[0].Text == "") {
		// Explicitly serialize `"text": ""` (RecordedBlock.Text uses omitempty for tool_use/thinking blocks).
		content = []map[string]any{{"type": "text", "text": ""}}
	}
	var stopSeqVal any = nil
	if stopReason == "stop_sequence" && w.finalStopSeq != "" {
		stopSeqVal = w.finalStopSeq
	}
	return tools.MarshalJSONNoEscapeHTML(map[string]any{
		"id":            w.msgID,
		"type":          "message",
		"role":          "assistant",
		"model":         w.model,
		"content":       content,
		"stop_reason":   stopReason,
		"stop_sequence": stopSeqVal,
		"usage":         usage,
	})
}

func (w *SSEWriter) CanonicalAssistantText() string {
	var parts []string
	for _, blk := range w.blocks {
		switch blk.Type {
		case "text":
			if norm := strings.TrimSpace(blk.Text); norm != "" {
				parts = append(parts, "text:"+norm)
			}
		case "tool_use":
			parts = append(parts, fmt.Sprintf("tool_use:%s:%s:%s", blk.ID, blk.Name, canonicalizeJSONForDigest(blk.Input)))
		}
	}
	return "assistant:" + strings.Join(parts, "|")
}

// CanonicalAssistantTextWithThinkingAsText returns the canonical representation that
// results if a client downgrades historical thinking blocks into plain text blocks.
// Returns "" when identical to CanonicalAssistantText().
func (w *SSEWriter) CanonicalAssistantTextWithThinkingAsText() string {
	hasThinking := false
	var parts []string
	for _, blk := range w.blocks {
		switch blk.Type {
		case "thinking":
			if norm := strings.TrimSpace(blk.Thinking); norm != "" {
				hasThinking = true
				parts = append(parts, "text:"+norm)
			}
		case "text":
			if norm := strings.TrimSpace(blk.Text); norm != "" {
				parts = append(parts, "text:"+norm)
			}
		case "tool_use":
			parts = append(parts, fmt.Sprintf("tool_use:%s:%s:%s", blk.ID, blk.Name, canonicalizeJSONForDigest(blk.Input)))
		}
	}
	if !hasThinking {
		return ""
	}
	alt := "assistant:" + strings.Join(parts, "|")
	if alt == w.CanonicalAssistantText() {
		return ""
	}
	return alt
}

// CanonicalAssistantVariants returns the primary canonical assistant string followed by
// any equivalent client-rewritten representations (e.g., thinking downgraded to text,
// or adjacent text blocks merged by an OpenAI/Gemini translator).
func (w *SSEWriter) CanonicalAssistantVariants() []string {
	primary := w.CanonicalAssistantText()
	out := []string{primary}
	add := func(v string) {
		if v == "" {
			return
		}
		for _, ex := range out {
			if ex == v {
				return
			}
		}
		out = append(out, v)
	}
	add(w.CanonicalAssistantTextWithThinkingAsText())
	// Also record merged-adjacent-text variant (some OpenAI-compatible SDKs concatenate
	// multiple consecutive text blocks into one message string on Turn N+1 replay).
	for _, includeThinking := range []bool{false, true} {
		var parts []string
		var pendingText []string
		flushText := func() {
			if len(pendingText) > 0 {
				parts = append(parts, "text:"+strings.Join(pendingText, "\n"))
				pendingText = nil
			}
		}
		for _, blk := range w.blocks {
			switch blk.Type {
			case "thinking":
				if includeThinking {
					if norm := strings.TrimSpace(blk.Thinking); norm != "" {
						pendingText = append(pendingText, norm)
					}
				}
			case "text":
				if norm := strings.TrimSpace(blk.Text); norm != "" {
					pendingText = append(pendingText, norm)
				}
			case "tool_use":
				flushText()
				parts = append(parts, fmt.Sprintf("tool_use:%s:%s:%s", blk.ID, blk.Name, canonicalizeJSONForDigest(blk.Input)))
			}
		}
		flushText()
		if len(parts) > 0 {
			add("assistant:" + strings.Join(parts, "|"))
		}
	}
	return out
}

func syntheticThinkingSignature(thinking string) string {
	sum := sha256.Sum256([]byte("cpa-awsquick-thinking-v1\x00" + thinking))
	raw := append([]byte("awsquick-sig-v1:"), sum[:]...)
	return base64.StdEncoding.EncodeToString(raw)
}

func (w *SSEWriter) closeActiveBlock() error {
	kind := w.openKind
	idx := w.openBlockIdx
	w.openKind = blockNone
	switch kind {
	case blockThinking:
		thinkText := w.activeThinkBuf.String()
		w.activeThinkBuf.Reset()
		sig := syntheticThinkingSignature(thinkText)
		w.blocks = append(w.blocks, RecordedBlock{
			Type:      "thinking",
			Thinking:  thinkText,
			Signature: sig,
		})
		if err := w.emit("content_block_delta", map[string]any{
			"type":  "content_block_delta",
			"index": idx,
			"delta": map[string]any{
				"type":      "signature_delta",
				"signature": sig,
			},
		}); err != nil {
			return err
		}
		if err := w.emit("content_block_stop", map[string]any{
			"type":  "content_block_stop",
			"index": idx,
		}); err != nil {
			return err
		}
	case blockText:
		txt := w.activeTextBuf.String()
		w.activeTextBuf.Reset()
		w.blocks = append(w.blocks, RecordedBlock{
			Type: "text",
			Text: txt,
		})
		if err := w.emit("content_block_stop", map[string]any{
			"type":  "content_block_stop",
			"index": idx,
		}); err != nil {
			return err
		}
	}
	return nil
}

func (w *SSEWriter) EmitPing() error {
	return w.emit("ping", map[string]any{"type": "ping"})
}

func (w *SSEWriter) emit(eventName string, payload any) error {
	if !w.emitLive {
		return nil
	}
	raw, err := tools.MarshalJSONNoEscapeHTML(payload)
	if err != nil {
		return err
	}
	w.emitMu.Lock()
	defer w.emitMu.Unlock()
	if !w.emitLive || w.closed {
		return nil
	}
	// CPA skips deframeExecutorSSEChunks when translating Claude -> OpenAI/Responses/Gemini,
	// checking bytes.HasPrefix(chunk, "data:") on each StreamEmit payload. Emitting the event
	// line and data line in separate StreamEmit calls preserves valid SSE framing for Anthropic
	// passthrough clients while allowing cross-protocol translators to parse every payload.
	if err := w.bridge.StreamEmit(w.streamID, []byte("event: "+eventName+"\n"), nil); err != nil {
		return wrapClientStreamErr(err)
	}
	if err := w.bridge.StreamEmit(w.streamID, []byte("data: "+string(raw)+"\n\n"), nil); err != nil {
		return wrapClientStreamErr(err)
	}
	w.anyLiveEmitted.Store(true)
	w.lastEmitNano.Store(time.Now().UnixNano())
	return nil
}

func hasVisibleRunes(s string) bool {
	for _, r := range s {
		if !unicode.IsSpace(r) && !unicode.Is(unicode.Cf, r) {
			return true
		}
	}
	return false
}

func (w *SSEWriter) estimateRecordedOutputTokens() int {
	total := 0
	for _, blk := range w.blocks {
		total += estimateStringTokens(blk.Thinking)
		total += estimateStringTokens(blk.Text)
		total += estimateStringTokens(blk.Name) + estimateStringTokens(string(blk.Input))
	}
	if total < 1 {
		return 1
	}
	return total
}

func newMessageID() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "msg_fallback0001"
	}
	return "msg_" + hex.EncodeToString(b[:])
}
