package claudestream

import (
	"encoding/json"
	"testing"
)

func TestUsageAccumulatorDedupAndStopReasons(t *testing.T) {
	acc := NewUsageAccumulator()
	s1 := acc.Absorb(json.RawMessage(`{"step_id":"s1","resolved_model_id":"claude-opus-4-6","input_tokens":100,"output_tokens":20,"cache_read_input_tokens":50,"cost_usd":0.015}`), "", "")
	if s1.SkippedDuplicateStep || s1.InputTokens != 100 || s1.OutputTokens != 20 || s1.CacheReadTokens != 50 || s1.CostUSD != 0.015 {
		t.Fatalf("unexpected s1: %+v", s1)
	}
	sDup := acc.Absorb(json.RawMessage(`{"step_id":"s1","input_tokens":100,"output_tokens":20,"cache_read_input_tokens":50,"cost_usd":0.015}`), "", "")
	if !sDup.SkippedDuplicateStep {
		t.Fatalf("expected duplicate step skipped, got %+v", sDup)
	}
	s2 := acc.Absorb(json.RawMessage(`{"substepId":"s2","prompt_tokens":120,"completion_tokens":35,"cacheWriteInputTokens":40,"totalCostUsd":0.025}`), "", "")
	if s2.SkippedDuplicateStep || s2.InputTokens != 120 || s2.OutputTokens != 35 || s2.CacheWriteTokens != 40 {
		t.Fatalf("unexpected s2: %+v", s2)
	}
	if acc.OutputTokens != 55 || acc.InputTokens != 120 || acc.CacheRead != 50 || acc.CacheWrite != 40 {
		t.Fatalf("unexpected accumulated usage: %+v", acc)
	}
	// totalCostUsd is a cumulative snapshot (max(0.025, 0.015) = 0.025), never double-added onto step cost_usd.
	if acc.TotalCostUSD < 0.0249 || acc.TotalCostUSD > 0.0251 {
		t.Fatalf("unexpected cumulative TotalCostUSD: %v, want 0.025", acc.TotalCostUSD)
	}
	// Per-step cost_usd accumulates across distinct steps, while anonymous duplicates dedup.
	s3 := acc.Absorb(json.RawMessage(`{"step_id":"s3","output_tokens":10,"cost_usd":0.020}`), "", "")
	if s3.SkippedDuplicateStep || acc.TotalCostUSD < 0.0349 || acc.TotalCostUSD > 0.0351 {
		t.Fatalf("expected additive step cost 0.015+0.020=0.035, got %v (s3=%+v)", acc.TotalCostUSD, s3)
	}
	a1 := acc.Absorb(json.RawMessage(`{"input_tokens":50,"output_tokens":7}`), "", "")
	a2 := acc.Absorb(json.RawMessage(`{"input_tokens":50,"output_tokens":7}`), "", "")
	if a1.SkippedDuplicateStep || !a2.SkippedDuplicateStep {
		t.Fatalf("expected anonymous duplicate usage frame skipped: a1=%+v a2=%+v", a1, a2)
	}
	if meas := acc.UsageMeasurements(); len(meas) != 1 || meas[0].Name != "cost_usd" || meas[0].Value == nil || *meas[0].Value < 0.0349 {
		t.Fatalf("unexpected UsageMeasurements: %+v", meas)
	}
	if got := ExtractUpstreamStopReason(map[string]any{"stop_reason": "pause_turn"}); got != "pause_turn" {
		t.Fatalf("expected pause_turn, got %q", got)
	}

	if got := ExtractUpstreamStopReason(map[string]any{"stop_reason": "model_context_window_exceeded"}); got != "max_tokens" {
		t.Fatalf("expected max_tokens, got %q", got)
	}
	if got := ExtractUpstreamStopReason(map[string]any{"finishReason": "length"}); got != "max_tokens" {
		t.Fatalf("expected max_tokens for length, got %q", got)
	}
	if got := ExtractUpstreamStopReason(map[string]any{"reason": "guardrail_intervened"}); got != "refusal" {
		t.Fatalf("expected refusal, got %q", got)
	}
	if !IsGuardrailRefusal("content_filter_triggered") {
		t.Fatalf("expected IsGuardrailRefusal=true")
	}
}
