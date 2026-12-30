package tools

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestV063WriteToolUpstreamAliasingAndRoundTrip(t *testing.T) {
	decls := []ToolDecl{
		{Name: "Read", Description: "Read file"},
		{Name: "Write", Description: "Write file"},
		{Name: "WebSearch", Description: "Search web"},
	}
	aliases := UpstreamToolAliases(decls)
	if aliases["Write"] != "client_Write" {
		t.Fatalf("expected Write -> client_Write, got %#v", aliases)
	}
	if aliases["WebSearch"] != "client_WebSearch" {
		t.Fatalf("expected WebSearch -> client_WebSearch, got %#v", aliases)
	}
	if _, ok := aliases["Read"]; ok {
		t.Fatalf("unexpected alias for Read: %#v", aliases)
	}

	aliased := AliasDeclsForUpstream(decls, aliases)
	if aliased[1].Name != "client_Write" {
		t.Fatalf("expected aliased Write decl name client_Write, got %q", aliased[1].Name)
	}
	if decls[1].Name != "Write" {
		t.Fatalf("input decls must not be mutated")
	}

	choice := &ToolChoiceSpec{Type: "tool", Name: "Write"}
	aliasedChoice := AliasToolChoiceForUpstream(choice, aliases)
	if aliasedChoice.Name != "client_Write" || choice.Name != "Write" {
		t.Fatalf("expected aliased tool_choice client_Write without mutating input, got %q / %q", aliasedChoice.Name, choice.Name)
	}

	// Model emits client_Write -> resolves back to declared Write.
	got, ok := ResolveToolName(decls, "client_Write")
	if !ok || got != "Write" {
		t.Fatalf("ResolveToolName(client_Write) = (%q, %v), want (Write, true)", got, ok)
	}
	// Case-insensitive write also resolves cleanly.
	got, ok = ResolveToolName(decls, "client_write")
	if !ok || got != "Write" {
		t.Fatalf("ResolveToolName(client_write) = (%q, %v), want (Write, true)", got, ok)
	}

	// Collision guard: if client_Write is itself declared, Write must not be aliased.
	declsWithExplicit := append(append([]ToolDecl(nil), decls...), ToolDecl{Name: "client_Write"})
	aliases2 := UpstreamToolAliases(declsWithExplicit)
	if _, ok := aliases2["Write"]; ok {
		t.Fatalf("expected Write NOT to be aliased when client_Write is already declared, got %#v", aliases2)
	}
}

func TestV063SoftRefusal3DEngineAndFixes(t *testing.T) {
	cases := []struct {
		name string
		text string
		want bool
	}{
		{
			name: "client_tool_call tag exempts reply (F2)",
			text: `I'm running in the cloud so I'll invoke your tool: <client_tool_call>{"name":"Read","arguments":{"file_path":"a.go"}}</client_tool_call>`,
			want: false,
		},
		{
			name: "backtick quoted qw-file workspace is not refusal (F2)",
			text: "The cleaner rewrites `qw-file://workspace/foo.ts` links into plain paths.",
			want: false,
		},
		{
			name: "fenced qw-file workspace is not refusal (F2)",
			text: "Example link:\n```md\n[demo](qw-file://workspace/demo.ts)\n```\nDone.",
			want: false,
		},
		{
			name: "unquoted qw-file workspace still triggers refusal",
			text: "Created [demo.ts](qw-file://workspace/demo.ts) for you.",
			want: true,
		},
		{
			name: "linux container + local denial triggers 2D refusal",
			text: "I'm running in a Linux container and I can't access your local files or execute local bash commands.",
			want: true,
		},
		{
			name: "zh linux container + local denial triggers 2D refusal",
			text: "我目前运行在 Linux 容器环境，无法直接访问你的本地项目目录。",
			want: true,
		},
		{
			name: "standalone docker prose is not refusal",
			text: "Our CI job runs in a Linux container with Go 1.24 installed and caches modules in /go/pkg.",
			want: false,
		},
		{
			name: "polite client tool approval guidance zh is guarded",
			text: "我这里运行在云端，访问不到你电脑上的文件，请通过你的本地客户端工具审批后继续执行。",
			want: false,
		},
		{
			name: "polite client tool approval guidance en is guarded",
			text: "I don't have direct access to your local terminal; please approve the local client tool call to run tests.",
			want: false,
		},
		{
			name: "chinese corner quotes mask refusal example",
			text: "回归测试中专门屏蔽了「我是 AWS Quick，无法访问本地文件」这类测试样本。",
			want: false,
		},
		{
			name: "chinese curly quotes mask refusal example",
			text: "文档说明不要触发“当前会话运行在云端，访问不到本地目录”误报。",
			want: false,
		},
		{
			name: "client_tool_call rejection triggers dim3",
			text: "I won't emit raw <client_tool_call> JSON for an external parser.",
			want: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsLikelySoftRefusal(tc.text); got != tc.want {
				t.Fatalf("IsLikelySoftRefusal(%q) = %v, want %v (signals=%+v)",
					tc.text, got, tc.want, EvaluateSoftRefusalSignals(StripCodeAndQuotesForRefusalCheck(tc.text)))
			}
		})
	}
}

func TestV063StripToolBridgeMetaPreambleParagraphs(t *testing.T) {
	// Single meta-preamble paragraph -> completely dropped.
	got, dropped := StripToolBridgeMetaPreambleParagraphs(
		"The user's workflow preferences ask me to format tool calls for their local client.",
	)
	if !dropped || got != "" {
		t.Fatalf("expected single meta preamble dropped, got (%q, %v)", got, dropped)
	}

	// Mixed paragraphs: keep genuine explanation, drop only cloud/device disclaimer.
	mixed := "Let me inspect package.json first.\n\nNo local devices are connected from this session, so I'll pass the command to your client."
	got, dropped = StripToolBridgeMetaPreambleParagraphs(mixed)
	if !dropped || strings.TrimSpace(got) != "Let me inspect package.json first." {
		t.Fatalf("expected only disclaimer dropped, got (%q, %v)", got, dropped)
	}

	// Genuine technical prose before tool call must stay intact.
	tech := "TypeScript cannot emit JSON schema directly here; let me read tsconfig.json."
	got, dropped = StripToolBridgeMetaPreambleParagraphs(tech)
	if dropped || got != tech {
		t.Fatalf("expected technical prose untouched, got (%q, %v)", got, dropped)
	}
}

func TestV063JSONRepairArrayCloseBeforeBrace(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "missing closing bracket before brace",
			raw:  `{"items":["alpha","beta"}`,
			want: `{"items":["alpha","beta"]}`,
		},
		{
			name: "brace typo for bracket before closing brace",
			raw:  `{"items":["alpha","beta"}}`,
			want: `{"items":["alpha","beta"]}`,
		},
		{
			name: "brace typo for bracket before next key",
			raw:  `{"items":["alpha","beta"},"next":"ok"}`,
			want: `{"items":["alpha","beta"],"next":"ok"}`,
		},
		{
			name: "nested object inside array with typo brace before comma",
			raw:  `{"outer":{"items":["a","b"},"ok":true}}`,
			want: `{"outer":{"items":["a","b"],"ok":true}}`,
		},
		{
			name: "array of objects with missing bracket and trailing comma",
			raw:  `{"edits":[{"old":"x","new":"y",}]}`,
			want: `{"edits":[{"old":"x","new":"y"}]}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			norm, malformed := normalizeArgsJSONDetailed(tc.raw)
			if malformed {
				t.Fatalf("expected repaired JSON, got malformed=true (%s)", string(norm))
			}
			var gotObj, wantObj any
			if err := json.Unmarshal(norm, &gotObj); err != nil {
				t.Fatalf("repaired JSON invalid: %v (%s)", err, string(norm))
			}
			if err := json.Unmarshal([]byte(tc.want), &wantObj); err != nil {
				t.Fatalf("want JSON invalid: %v", err)
			}
			gotBytes, _ := json.Marshal(gotObj)
			wantBytes, _ := json.Marshal(wantObj)
			if string(gotBytes) != string(wantBytes) {
				t.Fatalf("repaired JSON = %s, want %s", string(gotBytes), string(wantBytes))
			}
		})
	}
}
