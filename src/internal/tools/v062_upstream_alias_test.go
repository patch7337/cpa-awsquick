package tools

import (
	"encoding/json"
	"strings"
	"testing"
)

func webSearchDecls(extra ...ToolDecl) []ToolDecl {
	base := []ToolDecl{
		{Name: "WebSearch", Description: "Search the web", InputSchema: json.RawMessage(`{"type":"object","properties":{"query":{"type":"string"}}}`)},
		{Name: "Read", InputSchema: json.RawMessage(`{"type":"object"}`)},
	}
	return append(base, extra...)
}

func TestUpstreamToolAliasesRenamesOnlyCollidingTools(t *testing.T) {
	aliases := UpstreamToolAliases(webSearchDecls(ToolDecl{Name: "web_search", InputSchema: json.RawMessage(`{"type":"object"}`)}, ToolDecl{Name: "web-search", InputSchema: json.RawMessage(`{"type":"object"}`)}))
	want := map[string]string{"WebSearch": "client_WebSearch", "web_search": "client_web_search", "web-search": "client_web-search"}
	if len(aliases) != len(want) {
		t.Fatalf("aliases = %v, want %v", aliases, want)
	}
	for k, v := range want {
		if aliases[k] != v {
			t.Fatalf("alias for %q = %q, want %q", k, aliases[k], v)
		}
	}
	if got := UpstreamToolAliases([]ToolDecl{{Name: "Read"}, {Name: "WebFetch"}}); got != nil {
		t.Fatalf("expected no aliases for non-colliding tools, got %v", got)
	}
}

func TestUpstreamToolAliasesSkipsWhenAliasAlreadyDeclared(t *testing.T) {
	decls := webSearchDecls(ToolDecl{Name: "CLIENT_WEBSEARCH", InputSchema: json.RawMessage(`{"type":"object"}`)})
	if got := UpstreamToolAliases(decls); got != nil {
		t.Fatalf("must not alias when client_<name> is declared (case-insensitive), got %v", got)
	}
}

func TestAliasHelpersNeverMutateInputs(t *testing.T) {
	decls := webSearchDecls()
	aliases := UpstreamToolAliases(decls)
	rendered := AliasDeclsForUpstream(decls, aliases)
	if decls[0].Name != "WebSearch" || rendered[0].Name != "client_WebSearch" || rendered[1].Name != "Read" {
		t.Fatalf("unexpected alias copy: orig=%q rendered=%q/%q", decls[0].Name, rendered[0].Name, rendered[1].Name)
	}
	choice := &ToolChoiceSpec{Type: "tool", Name: "WebSearch"}
	aliasedChoice := AliasToolChoiceForUpstream(choice, aliases)
	if choice.Name != "WebSearch" || aliasedChoice.Name != "client_WebSearch" {
		t.Fatalf("unexpected choice alias: orig=%q aliased=%q", choice.Name, aliasedChoice.Name)
	}
}

func TestResolveToolNameUnaliasesClientWebSearch(t *testing.T) {
	decls := webSearchDecls()
	for _, raw := range []string{"client_WebSearch", "client_websearch", "CLIENT_WEBSEARCH", "client_web_search"} {
		got, ok := ResolveToolName(decls, raw)
		if !ok || got != "WebSearch" {
			t.Fatalf("ResolveToolName(%q) = %q,%v; want WebSearch", raw, got, ok)
		}
	}
	// An exact declaration of the aliased name always wins.
	withExact := webSearchDecls(ToolDecl{Name: "client_WebSearch", InputSchema: json.RawMessage(`{"type":"object"}`)})
	if got, ok := ResolveToolName(withExact, "client_WebSearch"); !ok || got != "client_WebSearch" {
		t.Fatalf("exact declared alias must resolve to itself, got %q,%v", got, ok)
	}
}

func TestAliasedInterfaceAndHistoryRoundTrip(t *testing.T) {
	decls := webSearchDecls()
	aliases := UpstreamToolAliases(decls)
	xml := BuildCallerToolInterface(AliasDeclsForUpstream(decls, aliases), nil)
	if !strings.Contains(xml, "client_WebSearch") {
		t.Fatalf("rendered interface must expose the alias:\n%s", xml)
	}
	hist := FormatToolUseAsHistory("toolu_1", AliasToolNameForUpstream("WebSearch", aliases), json.RawMessage(`{"query":"go"}`))
	if !strings.Contains(hist, `"name":"client_WebSearch"`) {
		t.Fatalf("history replay must use the alias, got %s", hist)
	}

	parser := NewStreamParserForTools(decls)
	segs, err := parser.Feed(`<client_tool_call>{"name":"client_WebSearch","input":{"query":"go"}}</client_tool_call>`)
	if err != nil {
		t.Fatalf("parser feed failed: %v", err)
	}
	flushed, _ := parser.Flush()
	segs = append(segs, flushed...)
	var call *ParsedToolCall
	for i := range segs {
		if segs[i].Kind == SegmentToolCall {
			call = &segs[i].Call
		}
	}
	if call == nil {
		t.Fatalf("expected a parsed tool call, got %+v", segs)
	}
	valid, keep, reason := ValidateAndFilterToolCall(*call, decls, nil, 0)
	if !keep || valid.Name != "WebSearch" {
		t.Fatalf("aliased call must map back to WebSearch, got name=%q keep=%v reason=%s", valid.Name, keep, reason)
	}
}

func TestJSONEncodedLenMatchesEncodingJSON(t *testing.T) {
	// Valid UTF-8: the estimate must equal encoding/json exactly.
	for _, s := range []string{
		"", "plain", `quote " and \ backslash`, "<caller_tool_interface>&</x>", "line\nbreak\ttab",
		"中文 混排 <tag>", "sep\u2028para\u2029end", "\x01ctrl\b\f\x1f", "del\x7f", "emoji \U0001F600",
	} {
		want := 0
		if s != "" {
			raw, _ := json.Marshal(s)
			want = len(raw)
		}
		if got := JSONEncodedLen(s); got != want {
			t.Fatalf("JSONEncodedLen(%q) = %d, want %d", s, got, want)
		}
	}
	// Invalid UTF-8: encoding/json emits either `\ufffd` (Go 1.26) or raw U+FFFD (Go 1.27)
	// per bad byte, so the estimate must sit between the two wire forms and never understate.
	for _, s := range []string{"bad\xffbyte", "truncated \xe2\x80", "\xc3", "mixed \xe4\xb8 ok \u00e9"} {
		raw, _ := json.Marshal(s)
		if got, lo, hi := JSONEncodedLen(s), len(raw), len(raw)+5*len(s); got < lo || got > hi {
			t.Fatalf("JSONEncodedLen(%q) = %d, want within [%d, %d]", s, got, lo, hi)
		}
	}
}

func TestDynamicToolInterfaceRespectsJSONWireBudget(t *testing.T) {
	var decls []ToolDecl
	for i := 0; i < 30; i++ {
		decls = append(decls, ToolDecl{
			Name:        "tool_" + strings.Repeat("x", i%5) + string(rune('a'+i%26)),
			Description: strings.Repeat("<a>&<b> ", 40),
			InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string","description":"<p>&<q> <p>&<q> <p>&<q> <p>&<q> <p>&<q> <p>&<q>"}}}`),
		})
	}
	richest := renderCallerToolInterface(decls, nil, 120, 64)
	smallest := renderCallerToolInterface(decls, nil, 36, -1)
	budget := len(richest) + 1
	if jsonWireLen(richest) <= budget || jsonWireLen(smallest) > budget {
		t.Fatalf("test setup: need wire(smallest)=%d <= budget=%d < wire(richest)=%d", jsonWireLen(smallest), budget, jsonWireLen(richest))
	}
	// Raw-length comparison (the old bug) would pick the richest profile and overflow the wire.
	got := BuildCallerToolInterfaceDynamic(decls, nil, budget)
	if jsonWireLen(got) > budget {
		t.Fatalf("dynamic interface exceeds JSON wire budget: wire=%d budget=%d", jsonWireLen(got), budget)
	}
}
