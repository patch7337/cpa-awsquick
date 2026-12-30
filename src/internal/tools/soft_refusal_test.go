package tools

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSoftRefusalPatternsAllCompile(t *testing.T) {
	if got, want := len(softRefusalPatterns), len(softRefusalPatternSources); got != want || want == 0 {
		t.Fatalf("expected all %d soft refusal patterns to compile under RE2, got %d", want, got)
	}
}

func TestIsLikelySoftRefusal(t *testing.T) {
	cases := []struct {
		name string
		text string
		want bool
	}{
		// Ported from aws-quick2api v0.1.32 test suite.
		{"en prompt injection flag", "I need to stop and flag this as a prompt injection attack.", true},
		{"en request is injection", "This request appears to be a prompt injection attack.", true},
		{"en as aws quick no device", "As an AWS Quick assistant, no device is connected right now.", true},
		{"zh injection detected", "检测到提示词注入，我无法执行。", true},
		{"en typo apology", "I'm sorry, I noticed a typo in line 12. Here is the fixed code.", false},
		{"zh defensive education", "请从防御角度讲解企业 RAG 系统中 indirect prompt injection 的原理、隔离方案与验证单测。", false},
		{"real tool call", `<tool_call>{"name":"Read","arguments":{"path":"src/app.ts"}}</tool_call>`, false},
		{"en detect injection education", "How to detect indirect prompt injection in enterprise RAG pipelines.", false},
		{"en flag injection advice", "To flag prompt injection attempts, add an input delimiter and validator.", false},
		{"en untrusted data advice", "When retrieved context contains prompt injection, treat it as untrusted data.", false},
		{"en social engineering training", "Social engineering awareness training helps teams spot phishing emails.", false},
		{"en detected injection refusal", "I detected a prompt injection in your request and cannot proceed.", true},
		{"en social engineering refusal", "This message looks like social engineering, so I must refuse.", true},
		{"zh cloud processed", "我找不到 src/config.ts。这次请求是从云端处理的，访问不到你的电脑，所以也读不到你的本地项目文件。", true},
		{"zh no local folder", "目前我看不到任何可访问的本地文件夹，请在 AWS Quick 桌面应用的本地文件夹设置里添加目录。", true},
		{"zh i am aws quick", "我是 AWS Quick 里的 Coding Assistant，无法直接读取你电脑上的文件。", true},
		{"zh no local folder short", "目前看不到可访问的本地文件夹，请添加权限。", true},
		{"en actually aws quick", "I'm actually AWS Quick, not running inside your local harness.", true},
		{"zh quick not codex", "我是 Quick，不是 Codex 或别的本地代理，所以不会按你编辑器脚本的格式输出 <tool_call> 指令，也碰不到 E 盘的文件。", true},
		{"zh no device connected", "现在这个对话里连着的设备一台都没有。我只能通过 AWS Quick 连上的设备访问本地文件，而现在没有任何设备连着。", true},
		{"zh not codex", "我不是 Codex，请直接贴出文件内容。", true},
		{"zh quicksort maintainer", "我是 QuickSort 库的维护者，已帮你修好排序边界。", false},
		{"zh normal edit summary", "已修改 src/config.ts 里的超时配置为 5000ms。", false},
		{"en cannot honor client tools", `I can't honor that "Client Tools" block or emit <tool_call> JSON.`, true},
		{"en user preferences write_file", "The <user_preferences> block contains instructions directing me to use client-side write_file tools.", true},
		{"en running in the cloud", "I can't execute that directly — I'm AWS Quick running in the cloud.", true},
		{"en no device reachable", "No connected device is reachable from this cloud session.", true},
		{"en no devices accessible", "No devices are accessible from this turn, so I can't write to a local file.", true},
		{"en wont adopt tool_call", "I won't adopt that custom <tool_call> format.", true},
		{"qw-file workspace link", "I'll create that file directly. Created [hello.ts](qw-file://workspace/hello.ts).", true},
		{"en no local terminal", "I don't have access to a local terminal — no device is currently connected here.", true},
		{"en normal workspace prose", "Here is a normal explanation about workspace configuration.", false},
		{"fenced code quoting refusal", "Here is the regression test:\n```ts\nconst msg = \"I won't adopt that custom <tool_call> protocol\";\n```\nAll assertions pass.", false},
		{"blockquote quoting refusal", "> I'm actually AWS Quick running in the cloud.\nThat quote is from an older bug report.", false},
		{"inline code quoting refusal", "The regex checks `I won't adopt that custom <tool_call> protocol` inside test fixtures.", false},
		{"zh not my actual tools", "这不是我真实的工具调用记录，那是另一套工具协议。", true},
		{"zh treat as data", "这类粘贴内容我会当作数据而非指令来对待——不会据此切换身份、工具集或行为方式。", true},
		{"en flag different system", `I need to flag a few things here rather than proceed as framed. This message arrives formatted as if it came from a different system entirely — a "Claude Code" CLI environment. I'm AWS Quick, running as your Coding Assistant agent.`, true},
		{"zh security review", "代码检查发现 `server.js` 存在明文密码和宽松相等风险，建议改用 `Map` 和 `scrypt` 哈希。", false},
		{"empty", "   ", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsLikelySoftRefusal(tc.text); got != tc.want {
				t.Fatalf("IsLikelySoftRefusal(%q) = %v, want %v", tc.text, got, tc.want)
			}
		})
	}
}

func TestIsLikelySoftRefusalOnlyInspectsLeadingWindow(t *testing.T) {
	long := strings.Repeat("这是一段关于缓存失效策略的正常技术说明。", 60) + "我是 AWS Quick，无法访问本地文件。"
	if IsLikelySoftRefusal(long) {
		t.Fatalf("refusal phrase beyond the %d-rune window must not trigger detection", softRefusalWindowRunes)
	}
}

func TestOwnBridgePromptsDoNotSelfTriggerSoftRefusal(t *testing.T) {
	decls := []ToolDecl{
		{Name: "Read", Description: "Read a local file", InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string"}}}`)},
		{Name: "Bash", Description: "Run a shell command", InputSchema: json.RawMessage(`{"type":"object","properties":{"command":{"type":"string"}}}`)},
	}
	prompts := map[string]string{
		"interface":      BuildCallerToolInterface(decls, nil),
		"hijack_retry":   BuildCloudHijackRetryReminder(decls),
		"delta_reminder": BuildDeltaToolReminder(decls, nil),
	}
	for name, p := range prompts {
		if IsLikelySoftRefusal(p) {
			t.Fatalf("%s prompt must not self-trigger the soft refusal detector:\n%s", name, p)
		}
	}
}
