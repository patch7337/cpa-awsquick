package models

import (
	"context"
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func TestModelCatalogAndResolution(t *testing.T) {
	cfg := config.Default()
	cfg.ModelAliases = map[string]string{
		"claude-sonnet-4-6": "quick-smart",
		"quick-adv":         "advanced",
	}
	store := config.NewStore(cfg)
	p := NewProvider(store)

	reg, err := p.RegisterModels(context.Background(), abi.ModelRegistrationRequest{})
	if err != nil {
		t.Fatalf("RegisterModels error: %v", err)
	}
	if reg.Provider != "awsquick" || len(reg.Models) != 6 {
		t.Fatalf("unexpected catalog: provider=%s len=%d", reg.Provider, len(reg.Models))
	}
	for _, m := range reg.Models {
		if m.OwnedBy != "awsquick" || m.Thinking == nil || len(m.Thinking.Levels) != 5 {
			t.Fatalf("unexpected model metadata: %+v", m)
		}
	}

	if r := Resolve("quick-auto", cfg); !r.AutoRouting || r.AgentMode != "auto" {
		t.Fatalf("quick-auto mismatch: %+v", r)
	}
	if r := Resolve("claude-sonnet-4-6", cfg); r.AgentMode != "smart" || r.CanonicalID != "quick-smart" {
		t.Fatalf("alias mismatch: %+v", r)
	}
	if r := Resolve("quick-adv", cfg); r.AgentMode != "advanced" || r.AutoRouting {
		t.Fatalf("advanced alias mismatch: %+v", r)
	}
	if r := Resolve("quick-advanced", cfg); r.AgentMode != "advanced" || r.CanonicalID != "quick-advanced" || r.AutoRouting {
		t.Fatalf("quick-advanced direct resolve mismatch: %+v", r)
	}
	if r := Resolve("awsquick/quick-advanced", cfg); r.AgentMode != "advanced" || r.CanonicalID != "quick-advanced" {
		t.Fatalf("prefixed quick-advanced resolve mismatch: %+v", r)
	}
	if r := Resolve("awsquick/quick-fast", cfg); r.AgentMode != "fast" {
		t.Fatalf("prefixed model mismatch: %+v", r)
	}
	// Heuristic fallback for unmapped external Claude model names (aliases above still take priority).
	if r := Resolve("claude-haiku-4-5", cfg); r.AgentMode != "fast" || r.CanonicalID != ModelFast {
		t.Fatalf("haiku heuristic mismatch: %+v", r)
	}
	if r := Resolve("claude-sonnet-5-5", cfg); r.AgentMode != "balanced" || r.CanonicalID != ModelBalanced {
		t.Fatalf("sonnet heuristic mismatch: %+v", r)
	}
	if r := Resolve("claude-fable-5-2", cfg); r.AgentMode != "balanced" || r.CanonicalID != ModelBalanced {
		t.Fatalf("fable heuristic mismatch: %+v", r)
	}
	if r := Resolve("claude-opus-4-6", cfg); r.AgentMode != "smart" || r.CanonicalID != ModelSmart {
		t.Fatalf("opus heuristic mismatch: %+v", r)
	}
}
