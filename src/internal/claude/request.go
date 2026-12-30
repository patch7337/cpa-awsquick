package claude

import (
	"encoding/json"

	"github.com/cpa-awsquick/cpa-awsquick/internal/claudeir"
)

const (
	maxInlineMediaBytes      = claudeir.MaxInlineMediaBytes
	maxTotalInlineMediaBytes = claudeir.MaxTotalInlineMediaBytes
	maxImageDimension        = claudeir.MaxImageDimension
	maxImagePixels           = claudeir.MaxImagePixels
	maxNestedContentDepth    = claudeir.MaxNestedContentDepth
)

type RawMessagesRequest = claudeir.RawMessagesRequest
type RawMessage = claudeir.RawMessage
type RawContentBlock = claudeir.RawContentBlock
type RawMediaSource = claudeir.RawMediaSource
type MediaItem = claudeir.MediaItem
type NormalizedTurn = claudeir.NormalizedTurn
type ParsedRequest = claudeir.ParsedRequest

func ParseClaudeRequest(rawBytes []byte) (ParsedRequest, error) {
	return claudeir.ParseClaudeRequest(rawBytes)
}

func extractMediaBlock(b RawContentBlock, msgIdx int, mediaSeq *int, totalMediaBytes *int) (*MediaItem, string, string, error) {
	return claudeir.ExtractMediaBlock(b, msgIdx, mediaSeq, totalMediaBytes, true)
}

func validateImageHeaderSafety(data []byte) error {
	return claudeir.ValidateImageHeaderSafety(data)
}

func extensionForMIME(mime, kind string) string {
	return claudeir.ExtensionForMIME(mime, kind)
}

func defaultAnthropicClientBuiltinTool(rawType string) (string, json.RawMessage, bool) {
	return claudeir.DefaultAnthropicClientBuiltinTool(rawType)
}

func canonicalizeJSONForDigest(raw json.RawMessage) string {
	return claudeir.CanonicalizeJSONForDigest(raw)
}
