package claude

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestV091EditAnchorAndRecordedBlockEmptyText(t *testing.T) {
	// Cold-start merged multi-turn replay in a single part must NOT be eligible as edit anchor.
	if editAnchorEligibleForTurn([]string{"single-part"}, false, 2) {
		t.Fatal("expected multi-turn single-part cold start NOT eligible as edit_message anchor")
	}
	if !editAnchorEligibleForTurn([]string{"single-part"}, false, 1) {
		t.Fatal("expected single-turn single-part non-gateway eligible as edit_message anchor")
	}
	if editAnchorEligibleForTurn([]string{"single-part"}, true, 1) {
		t.Fatal("expected gateway turn NOT eligible as edit_message anchor")
	}

	// RecordedBlock with Type=="text" and empty Text must still marshal `"text":""`.
	raw, err := json.Marshal(RecordedBlock{Type: "text", Text: ""})
	if err != nil {
		t.Fatalf("marshal RecordedBlock: %v", err)
	}
	if !strings.Contains(string(raw), `"text":""`) {
		t.Fatalf("expected RecordedBlock to emit empty text field, got %s", raw)
	}

	// SSEWriter zero-offset stop_sequence after thinking must emit an empty text block.
	w := NewSSEWriter("", nil, false, "claude-sonnet-4", 10)
	if err := w.EmitThinking("let me think"); err != nil {
		t.Fatalf("EmitThinking: %v", err)
	}
	if err := w.FinalizePayloadWithStopSequence("stop_sequence", "STOP"); err != nil {
		t.Fatalf("FinalizePayloadWithStopSequence: %v", err)
	}
	resp, err := w.BuildNonStreamJSON()
	if err != nil {
		t.Fatalf("BuildNonStreamJSON: %v", err)
	}
	var parsed struct {
		Content    []map[string]any `json:"content"`
		StopReason string           `json:"stop_reason"`
	}
	if err := json.Unmarshal(resp, &parsed); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if parsed.StopReason != "stop_sequence" {
		t.Fatalf("stop_reason = %q, want stop_sequence", parsed.StopReason)
	}
	hasEmptyText := false
	for _, blk := range parsed.Content {
		if blk["type"] == "text" {
			if txt, ok := blk["text"].(string); ok && txt == "" {
				hasEmptyText = true
			}
		}
	}
	if !hasEmptyText {
		t.Fatalf("expected empty text block after thinking on zero-offset stop_sequence, got %s", resp)
	}
}
