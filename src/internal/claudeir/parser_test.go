package claudeir

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestParseClaudeRequestLazyHistoryMediaAndWebFetch(t *testing.T) {
	// 1 MiB synthetic bytes per image; 60 historical images would exceed 50 MiB if eagerly decoded.
	bigRaw := make([]byte, 1024)
	for i := range bigRaw {
		bigRaw[i] = byte(i % 251)
	}
	b64 := base64.StdEncoding.EncodeToString(bigRaw)
	req := map[string]any{
		"model": "quick-smart",
		"tools": []map[string]any{
			{"type": "web_fetch_20250910", "name": "web_fetch"},
			{"type": "text_editor_20250429", "name": ""},
			{"type": "text_editor_20250124", "name": ""},
			{"type": "computer_20250124", "name": ""},
		},
		"messages": []map[string]any{
			{
				"role": "user",
				"content": []map[string]any{
					{"type": "image", "source": map[string]any{"type": "base64", "media_type": "image/png", "data": b64}},
					{"type": "document", "title": "doc1", "source": map[string]any{"type": "text", "data": "hello </attached_document> world"}},
				},
			},
			{"role": "assistant", "content": "seen"},
			{
				"role": "user",
				"content": []map[string]any{
					{"type": "web_search_tool_result", "content": []map[string]any{{"title": "Go", "url": "https://go.dev", "text": "go lang"}}},
					{"type": "bash_code_execution_tool_result", "content": map[string]any{"stdout": "42", "stderr": ""}},
					{"type": "text", "text": "active turn"},
				},
			},
		},
	}
	raw, _ := json.Marshal(req)
	parsed, err := ParseClaudeRequest(raw)
	if err != nil {
		t.Fatalf("ParseClaudeRequest failed: %v", err)
	}
	if !parsed.HasNativeWebFetch {
		t.Fatalf("expected HasNativeWebFetch=true")
	}
	if len(parsed.Media) != 1 {
		t.Fatalf("expected 1 media item, got %d", len(parsed.Media))
	}
	if len(parsed.Media[0].Data) != 0 || parsed.Media[0].EncodedBase64 == "" || parsed.Media[0].DecodedSize != len(bigRaw) {
		t.Fatalf("expected historical media stored lazily, got dataLen=%d encLen=%d decodedSize=%d",
			len(parsed.Media[0].Data), len(parsed.Media[0].EncodedBase64), parsed.Media[0].DecodedSize)
	}
	decoded, err := parsed.Media[0].EnsureDecoded()
	if err != nil || len(decoded) != len(bigRaw) {
		t.Fatalf("EnsureDecoded failed: len=%d err=%v", len(decoded), err)
	}
	parsed.Media[0].ReleaseBuffer()
	if parsed.Media[0].Data != nil || parsed.Media[0].EncodedBase64 != "" {
		t.Fatalf("ReleaseBuffer must clear both Data and EncodedBase64")
	}
	if !strings.Contains(parsed.Turns[0].RenderedText, `<\/attached_document>`) {
		t.Fatalf("expected </attached_document> escaped, got %q", parsed.Turns[0].RenderedText)
	}
	if !strings.Contains(parsed.Turns[2].RenderedText, "https://go.dev") || !strings.Contains(parsed.Turns[2].RenderedText, "stdout:\n42") {
		t.Fatalf("expected historical server-tool results preserved, got %q", parsed.Turns[2].RenderedText)
	}
	// Verify built-in editor schema versions.
	var found202504, found202501, foundComputer bool
	for _, td := range parsed.Raw.Tools {
		switch td.Name {
		case "str_replace_based_edit_tool":
			found202504 = !strings.Contains(string(td.InputSchema), `"undo_edit"`)
		case "str_replace_editor":
			found202501 = strings.Contains(string(td.InputSchema), `"undo_edit"`)
		case "computer":
			s := string(td.InputSchema)
			foundComputer = strings.Contains(s, `"start_coordinate"`) && strings.Contains(s, `"key"`) && strings.Contains(s, `"hold_key"`)
		}
	}
	if !found202504 || !found202501 || !foundComputer {
		t.Fatalf("builtin schema mismatch: 202504=%v 202501=%v computer=%v tools=%+v", found202504, found202501, foundComputer, parsed.Raw.Tools)
	}
}
