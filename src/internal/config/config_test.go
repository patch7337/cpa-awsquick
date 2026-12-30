package config

import (
	"strings"
	"testing"
)

func TestParseYAMLDefaultsAndFullSchema(t *testing.T) {
	def, err := ParseYAML(nil)
	if err != nil {
		t.Fatalf("empty YAML error: %v", err)
	}
	if def.ClientVersion != "1.2.4759" || !def.SessionReuse || def.Incognito || def.UseStoredOutpostID ||
		def.OverflowFallback != "chunk" || def.DefaultThinkingEffort != "medium" ||
		def.MaxFrameBytes != DefaultMaxFrameBytes || def.PingIntervalSeconds != 45 ||
		def.FirstEventTimeoutSeconds != DefaultFirstEventTimeoutSeconds ||
		def.StreamIdleTimeoutSeconds != DefaultStreamIdleTimeoutSeconds ||
		def.TurnTimeoutSeconds != DefaultTurnTimeoutSeconds ||
		def.UserTimezone != "UTC" || def.UserLocale != "en-US" ||
		def.OAuthMode != DefaultOAuthMode || def.OAuthProvider != DefaultOAuthProvider ||
		def.BuildStage != DefaultBuildStage || def.IDCRegion != DefaultSocialIDCRegion ||
		def.ChatAgentName != DefaultChatAgentName || !def.AutoProvisionAgent ||
		def.SystemPromptMode != "auto" ||
		def.EffectiveSystemPromptMode() != "inline" || !def.StripQuickArtifacts ||
		def.TLSFingerprint != "standard" {
		t.Fatalf("unexpected defaults: %+v", def)
	}
	withAgent := def.Clone()
	withAgent.ChatAgentID = "arn:aws:quicksight:us-east-1:123456789012:agent/test-id"
	if withAgent.EffectiveSystemPromptMode() != "inline" {
		t.Fatalf("expected auto + chat_agent_id to resolve to inline in v0.5.0, got %q", withAgent.EffectiveSystemPromptMode())
	}
	if def.EffectiveSystemPromptModeForAgent("arn:aws:quicksight:us-east-1:123456789012:agent/per-acct") != "inline" {
		t.Fatalf("expected auto + per-account agent to resolve to inline in v0.5.0")
	}
	explicitCustom := withAgent.Clone()
	explicitCustom.SystemPromptMode = "custom_prompt"
	if explicitCustom.EffectiveSystemPromptMode() != "custom_prompt" {
		t.Fatalf("expected explicit system_prompt_mode=custom_prompt to resolve to custom_prompt, got %q", explicitCustom.EffectiveSystemPromptMode())
	}
	if disabled, err := ParseYAML([]byte("chat_agent_name: \"\"\nauto_provision_agent: false\n")); err != nil {
		t.Fatalf("explicit disable YAML err: %v", err)
	} else if disabled.ChatAgentName != "" || disabled.AutoProvisionAgent {
		t.Fatalf("expected explicit empty chat_agent_name and false auto_provision_agent to be preserved, got %+v", disabled)
	}

	raw := []byte(`
enabled: true
priority: 10
oauth_provider: GATEWAY
build_stage: BETA
region: us-west-2
ws_host: https://ws.example.invalid/
ws_path: ws/custom
tenant_url: https://tenant.example.invalid/
issuer_url: https://identitycenter.amazonaws.com/ssoins-test/
idc_region: us-west-2
oauth_mode: DIRECT_OIDC
outpost_id_override: out-123
use_stored_outpost_id: true
client_version: "1.2.4759"
chat_agent_id: agent-custom
chat_agent_name: "Custom Plain"
auto_provision_agent: false
system_prompt_mode: CUSTOM_PROMPT
strip_quick_artifacts: false
early_sse_headers_seconds: 15
session_reuse: false
incognito: true
overflow_fallback: chunk
default_thinking_effort: high
web_search_enabled: true
max_frame_bytes: 50000
ping_interval_seconds: 30
first_event_timeout_seconds: 45
stream_idle_timeout_seconds: 90
turn_timeout_seconds: 240
tls_fingerprint: CHROME
proxy_url: socks5://127.0.0.1:1080
user_timezone: Asia/Shanghai
user_locale: zh-CN
model_aliases:
  claude-sonnet-4-6: quick-smart
`)
	cfg, err := ParseYAML(raw)
	if err != nil {
		t.Fatalf("full YAML error: %v", err)
	}
	if cfg.WSHost != "ws.example.invalid" || cfg.WSPath != "/ws/custom" ||
		cfg.TenantURL != "https://tenant.example.invalid" ||
		cfg.IssuerURL != "https://identitycenter.amazonaws.com/ssoins-test" || cfg.IDCRegion != "us-west-2" ||
		cfg.OAuthMode != "direct_oidc" || cfg.OAuthProvider != "gateway" ||
		cfg.BuildStage != "beta" || cfg.Region != "us-west-2" ||
		!cfg.UseStoredOutpostID ||
		cfg.ChatAgentName != "Custom Plain" || cfg.AutoProvisionAgent ||
		cfg.SystemPromptMode != "custom_prompt" || cfg.StripQuickArtifacts ||
		cfg.SessionReuse || !cfg.Incognito || cfg.OverflowFallback != "chunk" ||
		cfg.DefaultThinkingEffort != "high" || !cfg.WebSearchEnabled ||
		cfg.MaxFrameBytes != 50000 || cfg.PingIntervalSeconds != 30 ||
		cfg.FirstEventTimeoutSeconds != 45 || cfg.StreamIdleTimeoutSeconds != 90 || cfg.TurnTimeoutSeconds != 240 ||
		cfg.TLSFingerprint != "chrome" ||
		cfg.ModelAliases["claude-sonnet-4-6"] != "quick-smart" {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}
	if !strings.Contains(cfg.DesktopUserAgent(), "quickwork/1.2.4759 Chrome/150.0.7871.250 Electron/43.8.7") {
		t.Fatalf("unexpected UA: %s", cfg.DesktopUserAgent())
	}
	if got := EnterpriseDiscoveryURL("prod", "eu-west-1"); !strings.Contains(got, "https://eu-west-1.quicksight.aws.amazon.com/") {
		t.Fatalf("unexpected regional enterprise discovery URL: %s", got)
	}
	if got := SocialScopeForStage("beta"); got != "quicksight_test:read_write" {
		t.Fatalf("unexpected beta scope: %s", got)
	}
}

func TestParseYAMLValidationErrors(t *testing.T) {
	cases := []string{
		"overflow_fallback: bad\n",
		"oauth_mode: invalid_mode\n",
		"oauth_provider: unknown\n",
		"build_stage: staging\n",
		"system_prompt_mode: invalid_mode\n",
		"default_thinking_effort: ultra\n",
		"max_frame_bytes: 70000\n",
		"max_frame_bytes: 512\n",
		"ping_interval_seconds: 1\n",
		"ping_interval_seconds: 90\n",
		"first_event_timeout_seconds: 2\n",
		"first_event_timeout_seconds: 500\n",
		"stream_idle_timeout_seconds: 5\n",
		"stream_idle_timeout_seconds: 900\n",
		"turn_timeout_seconds: 5\n",
		"turn_timeout_seconds: 1200\n",
		"tls_fingerprint: bad\n",
		"proxy_url: ftp://127.0.0.1:21\n",
	}
	for _, y := range cases {
		if _, err := ParseYAML([]byte(y)); err == nil {
			t.Fatalf("expected error for %q", y)
		}
	}
}

func TestV053SystemPromptDietAndDirectChatConfig(t *testing.T) {
	def := Default()
	if def.SystemPromptDiet != "off" || !def.DirectChatForTools {
		t.Fatalf("unexpected v0.5.3 defaults: diet=%q direct_chat=%v", def.SystemPromptDiet, def.DirectChatForTools)
	}
	cfg, err := ParseYAML([]byte("system_prompt_diet: whitelist\ndirect_chat_for_tools: false\n"))
	if err != nil {
		t.Fatalf("ParseYAML failed: %v", err)
	}
	if cfg.SystemPromptDiet != "whitelist" || cfg.DirectChatForTools {
		t.Fatalf("unexpected parsed v0.5.3 config: diet=%q direct_chat=%v", cfg.SystemPromptDiet, cfg.DirectChatForTools)
	}
	if _, err := ParseYAML([]byte("system_prompt_diet: bogus\n")); err == nil {
		t.Fatalf("expected validation error for invalid system_prompt_diet")
	}
}

func TestShowRoutedModelInThinkingConfig(t *testing.T) {
	def := Default()
	if def.ShowRoutedModelInThinking {
		t.Fatalf("expected show_routed_model_in_thinking default false")
	}
	cfg, err := ParseYAML([]byte("show_routed_model_in_thinking: true\n"))
	if err != nil {
		t.Fatalf("ParseYAML failed: %v", err)
	}
	if !cfg.ShowRoutedModelInThinking {
		t.Fatalf("expected show_routed_model_in_thinking=true after YAML parse")
	}
	found := false
	for _, f := range ConfigFields() {
		if f.Name == "show_routed_model_in_thinking" {
			found = true
			if f.Type != "boolean" || f.Default != false {
				t.Fatalf("unexpected ConfigField schema: %+v", f)
			}
		}
	}
	if !found {
		t.Fatalf("show_routed_model_in_thinking missing from ConfigFields()")
	}
}
