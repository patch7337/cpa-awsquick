package claudeir

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestV0919ServerToolResultMediaMarkerAndWrappedBase64(t *testing.T) {
	pngBytes := []byte{
		0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
		0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
		0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
		0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
		0x89, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e,
		0x44, 0xae, 0x42, 0x60, 0x82,
	}
	rawB64 := base64.StdEncoding.EncodeToString(pngBytes)
	wrappedB64 := rawB64[:12] + "\r\n  " + rawB64[12:28] + "\t" + rawB64[28:]

	// [Auditor 2 #4 P2] Server tool result containing both text and image MUST retain {{ATTACHMENT_MARKER_1}}.
	payload := map[string]any{
		"model": "claude-sonnet-4-6",
		"messages": []map[string]any{
			{
				"role": "user",
				"content": []map[string]any{
					{
						"type":        "mcp_tool_result",
						"tool_use_id": "srv_1",
						"content": []map[string]any{
							{"type": "text", "text": "screenshot ready"},
							{"type": "image", "source": map[string]any{
								"type":       "base64",
								"media_type": "image/png",
								"data":       wrappedB64,
							}},
						},
					},
				},
			},
		},
	}
	raw, _ := json.Marshal(payload)
	req, err := ParseClaudeRequest(raw)
	if err != nil {
		t.Fatalf("P2: ParseClaudeRequest failed on wrapped base64 current-turn media: %v", err)
	}
	if len(req.Turns) != 1 || len(req.Media) != 1 {
		t.Fatalf("P2: expected 1 media item on server tool result, got turns=%+v media=%+v", req.Turns, req.Media)
	}
	if !strings.Contains(req.Turns[0].RenderedText, "{{ATTACHMENT_MARKER_1}}") {
		t.Fatalf("P2: attachment marker dropped from server tool result text: %q", req.Turns[0].RenderedText)
	}
	if !strings.Contains(req.Turns[0].RenderedText, "screenshot ready") {
		t.Fatalf("P2: text dropped from server tool result: %q", req.Turns[0].RenderedText)
	}
}
