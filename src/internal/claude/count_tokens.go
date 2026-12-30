package claude

import (
	"context"
	"encoding/json"
	"net/http"
	"unicode"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
)

// CountTokens provides a local zero-network Claude /v1/messages/count_tokens
// estimation across system prompt, turns, tool schemas, and attached media.
func CountTokens(_ context.Context, req abi.ExecutorRequest) (abi.ExecutorResponse, error) {
	rawPayload := req.Payload
	if len(rawPayload) == 0 {
		rawPayload = req.OriginalRequest
	}
	parsed, err := ParseClaudeRequest(rawPayload)
	if err != nil {
		return abi.ExecutorResponse{}, err
	}

	total := 8 // base message framing overhead
	total += estimateStringTokens(parsed.SystemPrompt)
	for _, t := range parsed.Turns {
		total += 4 + estimateStringTokens(t.RenderedText)
	}
	if len(parsed.Raw.Tools) > 0 {
		tb, _ := json.Marshal(parsed.Raw.Tools)
		total += 16 + estimateStringTokens(string(tb))
	}
	for _, m := range parsed.Media {
		if m.MediaType == "application/pdf" {
			total += 1800
		} else {
			total += 1500
		}
	}
	if total < 1 {
		total = 1
	}

	out, _ := json.Marshal(map[string]int{"input_tokens": total})
	return abi.ExecutorResponse{
		Payload: out,
		Headers: http.Header{"Content-Type": {"application/json"}},
	}, nil
}

func estimateStringTokens(s string) int {
	if s == "" {
		return 0
	}
	asciiChars := 0
	nonASCIIRunes := 0
	for _, r := range s {
		if r <= unicode.MaxASCII {
			asciiChars++
		} else {
			nonASCIIRunes++
		}
	}
	tokens := (asciiChars+3)/4 + (nonASCIIRunes*3+1)/2
	if tokens < 1 {
		return 1
	}
	return tokens
}
