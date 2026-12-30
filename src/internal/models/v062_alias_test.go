package models

import (
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func TestV062CaseInsensitiveAliasFallbackIsDeterministic(t *testing.T) {
	cfg := config.Default()
	// Two keys differ only by case; neither matches the request exactly.
	cfg.ModelAliases = map[string]string{
		"Opus-X": "quick-fast",
		"OPUS-X": "quick-smart",
		"opus-y": "quick-balanced",
	}
	first := Resolve("opus-x", cfg)
	for i := 0; i < 64; i++ {
		if got := Resolve("opus-x", cfg); got != first {
			t.Fatalf("alias fallback must be deterministic: got %+v then %+v", first, got)
		}
	}
	// Sorted key order: "OPUS-X" < "Opus-X".
	if first.CanonicalID != ModelSmart {
		t.Fatalf("expected the lexicographically first case-insensitive match (quick-smart), got %+v", first)
	}
	if exact := Resolve("Opus-X", cfg); exact.CanonicalID != "quick-fast" {
		t.Fatalf("an exact key match must win over the case-insensitive fallback, got %+v", exact)
	}
}
