package tools

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestV061DynamicToolBudgetCompaction(t *testing.T) {
	decls := make([]ToolDecl, 0, 45)
	for i := 0; i < 45; i++ {
		decls = append(decls, ToolDecl{
			Name:        fmt.Sprintf("workspace_tool_%02d", i),
			Description: fmt.Sprintf("Performs workspace operation %02d with detailed documentation explaining flags, retries, and edge cases. %s", i, strings.Repeat("extra details ", 12)),
			InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string","description":"Absolute or relative target file path within the workspace repository."},"mode":{"type":"string","description":"Execution mode controlling read-only dry-run versus write apply."}},"required":["path"]}`),
		})
	}

	t2 := BuildCallerToolInterfaceTier2(decls, nil)
	t3 := BuildCallerToolInterfaceTier3(decls, nil)
	if len(t2) <= len(t3) {
		t.Fatalf("expected tier2 (%d) > tier3 (%d)", len(t2), len(t3))
	}

	// Dynamic budget between Tier 3 and Tier 2 shrinks below Tier 2 while preserving concise descriptions!
	target := (len(t2) + len(t3)) / 2
	dyn := BuildCallerToolInterfaceDynamic(decls, nil, target)
	if len(dyn) >= len(t2) {
		t.Fatalf("expected dynamic (%d) smaller than tier2 (%d)", len(dyn), len(t2))
	}
	if !strings.Contains(dyn, "Performs workspace operation 00") {
		t.Fatalf("expected dynamic compaction to preserve concise tool descriptions, got:\n%s", dyn[:min(400, len(dyn))])
	}
}
