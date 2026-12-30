package nativeoutpost

import (
	"encoding/json"

	"github.com/cpa-awsquick/cpa-awsquick/internal/attachment"
	"github.com/cpa-awsquick/cpa-awsquick/internal/eventstream"
)

const (
	// MaxToolResultFrameBytes is AWS Quick's 1 MiB WebSocket frame ceiling for `tool_result`.
	MaxToolResultFrameBytes    = 1 << 20
	toolResultOverheadMargin   = 4096
	toolResultTruncationSuffix = "\n...[truncated to fit 1 MiB frame limit]"
)

// FitToolResultFrameForWire constructs a native `tool_result` outbound frame guaranteed to fit
// within maxWireBytes AFTER outer transport framing (AIDP rawInputEvent Base64 4/3x expansion
// or Gateway CBOR EventStream envelope).
func FitToolResultFrameForWire(
	toolCallID string,
	text string,
	isError bool,
	attachments []attachment.AttachmentRef,
	maxWireBytes int,
	isCBOR bool,
) map[string]any {
	if maxWireBytes <= 0 {
		maxWireBytes = MaxToolResultFrameBytes
	}
	innerBudget := maxWireBytes - 1024
	if !isCBOR {
		innerBudget = eventstream.MaxInnerJSONBytesForWire(maxWireBytes)
	}
	if innerBudget < 0 {
		innerBudget = 0
	}
	return FitToolResultFrame(toolCallID, text, isError, attachments, innerBudget)
}

// FitToolResultFrame constructs a native `tool_result` outbound frame guaranteed to serialize
// within maxBytes (default 1 MiB) by truncating content on valid UTF-8 boundaries when needed.
func FitToolResultFrame(
	toolCallID string,
	text string,
	isError bool,
	attachments []attachment.AttachmentRef,
	maxBytes int,
) map[string]any {
	if maxBytes <= 0 {
		maxBytes = MaxToolResultFrameBytes
	}
	build := func(val string) map[string]any {
		res := map[string]any{
			"content": []map[string]any{{"type": "text", "text": val}},
			"isError": isError,
		}
		if len(attachments) > 0 {
			res["attachments"] = attachments
		}
		return map[string]any{
			"type": "tool_result",
			"payload": map[string]any{
				"tool_call_id": toolCallID,
				"result":       res,
				"error":        nil,
			},
		}
	}

	frame := build(text)
	raw, _ := json.Marshal(frame)
	if len(raw) <= maxBytes {
		return frame
	}

	emptyRaw, _ := json.Marshal(build(""))
	budget := maxBytes - len(emptyRaw) - len(toolResultTruncationSuffix) - toolResultOverheadMargin
	if budget < 0 {
		budget = 0
	}
	trimmed, _ := sliceUTF8ByBytes(text, budget)
	cand := build(trimmed + toolResultTruncationSuffix)
	for {
		cRaw, _ := json.Marshal(cand)
		if len(cRaw) <= maxBytes || len(trimmed) == 0 {
			return cand
		}
		nextLen := (len(trimmed) * 8) / 10
		if nextLen >= len(trimmed) {
			nextLen = len(trimmed) - 1
		}
		trimmed, _ = sliceUTF8ByBytes(trimmed, nextLen)
		cand = build(trimmed + toolResultTruncationSuffix)
	}
}
