package config

import (
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"gopkg.in/yaml.v3"
)

const (
	DefaultClientVersion               = "1.2.4759"
	DefaultOverflowFallback            = "chunk"
	DefaultThinkingEffort              = "medium"
	DefaultMaxFrameBytes               = 59600
	DefaultPingIntervalSeconds         = 45
	DefaultUserTimezone                = "UTC"
	DefaultUserLocale                  = "en-US"
	DefaultSurfaceType                 = "QUICK_WORK_DESKTOP_WINDOWS"
	DefaultChannel                     = "prod"
	DefaultChromiumVersion             = "150.0.7871.250"
	DefaultElectronVersion             = "43.8.7"
	DefaultSocialDiscoveryBaseURL      = "https://quick.aws.com/sn"
	DefaultSocialDataPlaneBaseURL      = "https://cell001.dp.appintegrations.us-east-1.prod.plato.ai.aws.dev"
	DefaultSocialIssuerURL             = "https://identitycenter.amazonaws.com/ssoins-7223ca6dfc2dab5a"
	DefaultSocialIDCRegion             = "us-east-1"
	DefaultOAuthMode                   = "auto"
	DefaultOAuthProvider               = "social"
	OAuthProviderSocial                = "social"
	OAuthProviderEnterprise            = "enterprise"
	OAuthProviderGateway               = "gateway"
	OAuthProviderSocialGateway         = "social_gateway"
	DefaultSocialScope                 = "quicksight:read_write"
	DefaultBuildStage                  = "prod"
	DefaultChatAgentName               = "API Coding Bridge"
	DefaultAutoProvisionAgent          = true
	DefaultSystemPromptMode            = "auto"
	DefaultSystemPromptDiet            = "off"
	DefaultDirectChatForTools          = true
	DefaultShowRoutedModelInThinking   = false
	DefaultStreamHijackHoldMS          = 400
	DefaultCloudSessionCleanup         = false
	DefaultTaskLaneEnabled             = false
	DefaultTaskLaneStateful            = true
	DefaultTaskLaneAutoCleanup         = false
	DefaultTaskLaneAnchorName          = "cpa-opus-anchor"
	DefaultTaskLaneIdleTTLSeconds      = 1800
	DefaultTaskLaneToolSpecEvery       = 6
	DefaultToolBridgeMode              = "xml"
	ToolBridgeModeXML                  = "xml"
	ToolBridgeModeNativeOutpost        = "native_outpost"
	DefaultAllowCloudSandboxTools      = false
	DefaultRedactUpstreamAccountPII    = true
	DefaultNativeOutpostIdleTTLSeconds = 900
	DefaultNativeOutpostToolSettleMS   = 5000
	MaxStreamHijackHoldMS              = 2000
	DefaultTLSFingerprint              = "standard"
	DefaultSchedulerMode               = "full"
	MaxPingIntervalSeconds             = 60

	DefaultAIDPWSPath    = "/streaming/quickwork-chat-bidirectional-stream"
	DefaultGatewayWSPath = "/ws/service/SpaceNeedleConversationService/operation/ChatBidirectionalStream"

	DefaultFirstEventTimeoutSeconds = 60
	DefaultStreamIdleTimeoutSeconds = 120
	DefaultTurnTimeoutSeconds       = 600
)

var socialDiscoveryByStage = map[string]string{
	"prod":  "https://quick.aws.com/sn",
	"beta":  "https://devtest.quicksuite.aws.dev/sn",
	"integ": "https://devtest.quicksuite.aws.dev/sn",
	"dev":   "https://devtest.quicksuite.aws.dev/sn",
}

var socialDataPlaneByStage = map[string]string{
	"prod":  "https://cell001.dp.appintegrations.us-east-1.prod.plato.ai.aws.dev",
	"beta":  "https://cell001.dp.appintegrations.us-west-2.beta.plato.ai.aws.dev",
	"integ": "https://cell001.dp.appintegrations.us-west-2.beta.plato.ai.aws.dev",
	"dev":   "https://cell001.dp.appintegrations.us-west-2.beta.plato.ai.aws.dev",
}

var enterpriseDiscoveryByStage = map[string]string{
	"prod":  "https://quicksight.aws.amazon.com/sn/start/app-integrations/quickwork-enterprise-login",
	"beta":  "https://spaceneedle-alpha.amazon.com/sn/start/app-integrations/quickwork-enterprise-login",
	"integ": "https://spaceneedle-beta.amazon.com/sn/start/app-integrations/quickwork-enterprise-login",
	"dev":   "https://spaceneedle-alpha.amazon.com/sn/start/app-integrations/quickwork-enterprise-login",
}

// NormalizeOAuthProvider returns a canonical Quick provider mode ("social", "enterprise", "gateway", or "social_gateway").
func NormalizeOAuthProvider(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "social", "enterprise", "gateway", "social_gateway":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return DefaultOAuthProvider
	}
}

// IsValidOAuthProvider reports whether raw is a supported Quick provider mode.
func IsValidOAuthProvider(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "social", "enterprise", "gateway", "social_gateway":
		return true
	default:
		return false
	}
}

// NormalizeBuildStage returns a canonical stage ("prod", "beta", "integ", or "dev").
func NormalizeBuildStage(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "prod", "beta", "integ", "dev":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return DefaultBuildStage
	}
}

// SocialDiscoveryURL returns the Social discovery base URL for the given stage.
func SocialDiscoveryURL(stage string) string {
	if u := socialDiscoveryByStage[NormalizeBuildStage(stage)]; u != "" {
		return u
	}
	return DefaultSocialDiscoveryBaseURL
}

// SocialDataPlaneURL returns the Social DataPlane REST/WS base URL for the given stage.
func SocialDataPlaneURL(stage string) string {
	if u := socialDataPlaneByStage[NormalizeBuildStage(stage)]; u != "" {
		return u
	}
	return DefaultSocialDataPlaneBaseURL
}

// SocialScopeForStage returns the IDC OAuth scope string for Social / Social-Gateway logins.
func SocialScopeForStage(stage string) string {
	if NormalizeBuildStage(stage) == "prod" {
		return "quicksight:read_write"
	}
	return "quicksight_test:read_write"
}

// IsValidAWSRegion reports whether s matches standard AWS region syntax (e.g. us-east-1, eu-central-1, eusc-de-east-1).
func IsValidAWSRegion(s string) bool {
	reg := strings.TrimSpace(s)
	if len(reg) < 9 || len(reg) > 32 {
		return false
	}
	parts := strings.Split(reg, "-")
	if len(parts) < 3 {
		return false
	}
	if len(parts[0]) < 2 || len(parts[0]) > 4 {
		return false
	}
	for i := 0; i < len(parts[0]); i++ {
		if parts[0][i] < 'a' || parts[0][i] > 'z' {
			return false
		}
	}
	last := parts[len(parts)-1]
	if len(last) == 0 {
		return false
	}
	for i := 0; i < len(last); i++ {
		if last[i] < '0' || last[i] > '9' {
			return false
		}
	}
	for _, mid := range parts[1 : len(parts)-1] {
		if len(mid) == 0 {
			return false
		}
		for i := 0; i < len(mid); i++ {
			if mid[i] < 'a' || mid[i] > 'z' {
				return false
			}
		}
	}
	return true
}

// EnterpriseDiscoveryURL returns the Enterprise/Gateway discovery base URL for the given stage and optional region.
func EnterpriseDiscoveryURL(stage, region string) string {
	base := enterpriseDiscoveryByStage[NormalizeBuildStage(stage)]
	if base == "" {
		base = enterpriseDiscoveryByStage[DefaultBuildStage]
	}
	reg := strings.ToLower(strings.TrimSpace(region))
	if reg != "" && reg != "dynamic" && reg != "us-east-1" && IsValidAWSRegion(reg) {
		if u, err := url.Parse(base); err == nil && u.Host != "" {
			u.Host = reg + "." + u.Host
			return u.String()
		}
	}
	return base
}

type Config struct {
	Enabled                     bool              `yaml:"enabled"`
	Priority                    int               `yaml:"priority"`
	WSHost                      string            `yaml:"ws_host"`
	WSPath                      string            `yaml:"ws_path"`
	TenantURL                   string            `yaml:"tenant_url"`
	IssuerURL                   string            `yaml:"issuer_url"`
	IDCRegion                   string            `yaml:"idc_region"`
	OAuthMode                   string            `yaml:"oauth_mode"`
	OAuthProvider               string            `yaml:"oauth_provider"`
	BuildStage                  string            `yaml:"build_stage"`
	Region                      string            `yaml:"region"`
	OutpostIDOverride           string            `yaml:"outpost_id_override"`
	OutpostRegistrationURL      string            `yaml:"outpost_registration_url"`
	UseStoredOutpostID          bool              `yaml:"use_stored_outpost_id"`
	ClientVersion               string            `yaml:"client_version"`
	ChatAgentID                 string            `yaml:"chat_agent_id"`
	ChatAgentName               string            `yaml:"chat_agent_name"`
	AutoProvisionAgent          bool              `yaml:"auto_provision_agent"`
	SystemPromptMode            string            `yaml:"system_prompt_mode"`
	SystemPromptDiet            string            `yaml:"system_prompt_diet"`
	DirectChatForTools          bool              `yaml:"direct_chat_for_tools"`
	ShowRoutedModelInThinking   bool              `yaml:"show_routed_model_in_thinking"`
	StreamHijackHoldMS          int               `yaml:"stream_hijack_hold_ms"`
	CloudSessionCleanup         bool              `yaml:"cloud_session_cleanup"`
	TaskLaneEnabled             bool              `yaml:"task_lane_enabled"`
	TaskLaneStateful            bool              `yaml:"task_lane_stateful"`
	TaskLaneAutoCleanup         bool              `yaml:"task_lane_auto_cleanup"`
	TaskLaneAnchorName          string            `yaml:"task_lane_anchor_name"`
	TaskLaneAnchorPrompt        string            `yaml:"task_lane_anchor_prompt"`
	TaskLaneIdleTTLSeconds      int               `yaml:"task_lane_idle_ttl_seconds"`
	TaskLaneToolSpecEvery       int               `yaml:"task_lane_tool_spec_every"`
	ToolBridgeMode              string            `yaml:"tool_bridge_mode"`
	AllowCloudSandboxTools      bool              `yaml:"allow_cloud_sandbox_tools"`
	RedactUpstreamAccountPII    bool              `yaml:"redact_upstream_account_pii"`
	NativeOutpostIdleTTLSeconds int               `yaml:"native_outpost_idle_ttl_seconds"`
	NativeOutpostToolSettleMS   int               `yaml:"native_outpost_tool_settle_ms"`
	StripQuickArtifacts         bool              `yaml:"strip_quick_artifacts"`
	SessionReuse                bool              `yaml:"session_reuse"`
	Incognito                   bool              `yaml:"incognito"`
	OverflowFallback            string            `yaml:"overflow_fallback"`
	ModelAliases                map[string]string `yaml:"model_aliases"`
	DefaultThinkingEffort       string            `yaml:"default_thinking_effort"`
	WebSearchEnabled            bool              `yaml:"web_search_enabled"`
	MaxFrameBytes               int               `yaml:"max_frame_bytes"`
	PingIntervalSeconds         int               `yaml:"ping_interval_seconds"`
	FirstEventTimeoutSeconds    int               `yaml:"first_event_timeout_seconds"`
	StreamIdleTimeoutSeconds    int               `yaml:"stream_idle_timeout_seconds"`
	TurnTimeoutSeconds          int               `yaml:"turn_timeout_seconds"`
	ProxyURL                    string            `yaml:"proxy_url"`
	UserTimezone                string            `yaml:"user_timezone"`
	UserLocale                  string            `yaml:"user_locale"`
	OAuthDiscoveryBaseURL       string            `yaml:"oauth_discovery_base_url"`
	OAuthOIDCBaseURL            string            `yaml:"oauth_oidc_base_url"`
	OAuthCallbackPort           int               `yaml:"oauth_callback_port"`
	AllowInsecureLocalTLS       bool              `yaml:"allow_insecure_local_tls"`
	TLSFingerprint              string            `yaml:"tls_fingerprint"`
	SchedulerMode               string            `yaml:"scheduler_mode"`
}

func Default() Config {
	return Config{
		Enabled:                     true,
		ClientVersion:               DefaultClientVersion,
		ChatAgentName:               DefaultChatAgentName,
		AutoProvisionAgent:          DefaultAutoProvisionAgent,
		SystemPromptMode:            DefaultSystemPromptMode,
		SystemPromptDiet:            DefaultSystemPromptDiet,
		DirectChatForTools:          DefaultDirectChatForTools,
		ShowRoutedModelInThinking:   DefaultShowRoutedModelInThinking,
		StreamHijackHoldMS:          DefaultStreamHijackHoldMS,
		CloudSessionCleanup:         DefaultCloudSessionCleanup,
		TaskLaneEnabled:             DefaultTaskLaneEnabled,
		TaskLaneStateful:            DefaultTaskLaneStateful,
		TaskLaneAutoCleanup:         DefaultTaskLaneAutoCleanup,
		TaskLaneAnchorName:          DefaultTaskLaneAnchorName,
		TaskLaneIdleTTLSeconds:      DefaultTaskLaneIdleTTLSeconds,
		TaskLaneToolSpecEvery:       DefaultTaskLaneToolSpecEvery,
		ToolBridgeMode:              DefaultToolBridgeMode,
		AllowCloudSandboxTools:      DefaultAllowCloudSandboxTools,
		RedactUpstreamAccountPII:    DefaultRedactUpstreamAccountPII,
		NativeOutpostIdleTTLSeconds: DefaultNativeOutpostIdleTTLSeconds,
		NativeOutpostToolSettleMS:   DefaultNativeOutpostToolSettleMS,
		StripQuickArtifacts:         true,
		SessionReuse:                true,
		Incognito:                   false,
		UseStoredOutpostID:          false,
		OverflowFallback:            DefaultOverflowFallback,
		ModelAliases:                map[string]string{},
		DefaultThinkingEffort:       DefaultThinkingEffort,
		WebSearchEnabled:            false,
		MaxFrameBytes:               DefaultMaxFrameBytes,
		PingIntervalSeconds:         DefaultPingIntervalSeconds,
		FirstEventTimeoutSeconds:    DefaultFirstEventTimeoutSeconds,
		StreamIdleTimeoutSeconds:    DefaultStreamIdleTimeoutSeconds,
		TurnTimeoutSeconds:          DefaultTurnTimeoutSeconds,
		UserTimezone:                DefaultUserTimezone,
		UserLocale:                  DefaultUserLocale,
		IDCRegion:                   DefaultSocialIDCRegion,
		OAuthMode:                   DefaultOAuthMode,
		OAuthProvider:               DefaultOAuthProvider,
		BuildStage:                  DefaultBuildStage,
		TLSFingerprint:              DefaultTLSFingerprint,
		SchedulerMode:               DefaultSchedulerMode,
	}
}

// ParseYAML decodes plugins.configs.cpa-awsquick YAML bytes, fills spec defaults,
// and validates enum/range constraints.
func ParseYAML(raw []byte) (Config, error) {
	cfg := Default()
	if len(strings.TrimSpace(string(raw))) > 0 {
		if err := yaml.Unmarshal(raw, &cfg); err != nil {
			return Config{}, fmt.Errorf("parse cpa-awsquick config yaml: %w", err)
		}
	}
	return NormalizeAndValidate(cfg)
}

func NormalizeAndValidate(cfg Config) (Config, error) {
	cfg.WSHost = strings.TrimSpace(cfg.WSHost)
	if cfg.WSHost != "" {
		if err := validateWSHost(cfg.WSHost, cfg.AllowInsecureLocalTLS); err != nil {
			return Config{}, err
		}
		if HasInsecureWSOverride(cfg.WSHost, cfg.AllowInsecureLocalTLS) {
			cfg.WSHost = "ws://" + NormalizeHost(cfg.WSHost)
		} else {
			cfg.WSHost = NormalizeHost(cfg.WSHost)
		}
	}
	cfg.WSPath = strings.TrimSpace(cfg.WSPath)
	if cfg.WSPath != "" {
		if err := validateWSPath(cfg.WSPath); err != nil {
			return Config{}, err
		}
		if !strings.HasPrefix(cfg.WSPath, "/") {
			cfg.WSPath = "/" + cfg.WSPath
		}
	}
	cfg.TenantURL = strings.TrimRight(strings.TrimSpace(cfg.TenantURL), "/")
	cfg.IssuerURL = strings.TrimRight(strings.TrimSpace(cfg.IssuerURL), "/")
	cfg.IDCRegion = strings.TrimSpace(cfg.IDCRegion)
	if cfg.IDCRegion == "" {
		cfg.IDCRegion = DefaultSocialIDCRegion
	} else if !IsValidAWSRegion(cfg.IDCRegion) {
		return Config{}, fmt.Errorf("invalid idc_region %q", cfg.IDCRegion)
	}
	cfg.Region = strings.TrimSpace(cfg.Region)
	if cfg.Region != "" && !strings.EqualFold(cfg.Region, "dynamic") && !IsValidAWSRegion(cfg.Region) {
		return Config{}, fmt.Errorf("invalid region %q", cfg.Region)
	}
	if cfg.OAuthCallbackPort < 0 || cfg.OAuthCallbackPort > 65535 {
		return Config{}, fmt.Errorf("invalid oauth_callback_port %d: must be within [0, 65535]", cfg.OAuthCallbackPort)
	}

	cfg.OAuthMode = strings.ToLower(strings.TrimSpace(cfg.OAuthMode))
	if cfg.OAuthMode == "" {
		cfg.OAuthMode = DefaultOAuthMode
	}
	switch cfg.OAuthMode {
	case "auto", "direct_oidc", "discovery":
	default:
		return Config{}, fmt.Errorf("invalid oauth_mode %q: must be auto, direct_oidc, or discovery", cfg.OAuthMode)
	}

	cfg.OAuthProvider = strings.ToLower(strings.TrimSpace(cfg.OAuthProvider))
	if cfg.OAuthProvider == "" {
		cfg.OAuthProvider = DefaultOAuthProvider
	}
	if !IsValidOAuthProvider(cfg.OAuthProvider) {
		return Config{}, fmt.Errorf("invalid oauth_provider %q: must be social, enterprise, gateway, or social_gateway", cfg.OAuthProvider)
	}

	cfg.BuildStage = strings.ToLower(strings.TrimSpace(cfg.BuildStage))
	if cfg.BuildStage == "" {
		cfg.BuildStage = DefaultBuildStage
	}
	switch cfg.BuildStage {
	case "prod", "beta", "integ", "dev":
	default:
		return Config{}, fmt.Errorf("invalid build_stage %q: must be prod, beta, integ, or dev", cfg.BuildStage)
	}

	cfg.OutpostIDOverride = strings.TrimSpace(cfg.OutpostIDOverride)
	cfg.OutpostRegistrationURL = strings.TrimSpace(cfg.OutpostRegistrationURL)
	cfg.ClientVersion = strings.TrimSpace(cfg.ClientVersion)
	if cfg.ClientVersion == "" {
		cfg.ClientVersion = DefaultClientVersion
	}
	cfg.ChatAgentID = strings.TrimSpace(cfg.ChatAgentID)
	cfg.ChatAgentName = strings.TrimSpace(cfg.ChatAgentName)
	cfg.SystemPromptMode = strings.ToLower(strings.TrimSpace(cfg.SystemPromptMode))
	if cfg.SystemPromptMode == "" {
		cfg.SystemPromptMode = DefaultSystemPromptMode
	}
	switch cfg.SystemPromptMode {
	case "auto", "inline", "custom_prompt":
	default:
		return Config{}, fmt.Errorf("invalid system_prompt_mode %q: must be auto, inline, or custom_prompt", cfg.SystemPromptMode)
	}
	cfg.SystemPromptDiet = strings.ToLower(strings.TrimSpace(cfg.SystemPromptDiet))
	if cfg.SystemPromptDiet == "" {
		cfg.SystemPromptDiet = DefaultSystemPromptDiet
	}
	switch cfg.SystemPromptDiet {
	case "off", "whitelist", "strip":
	default:
		return Config{}, fmt.Errorf("invalid system_prompt_diet %q: must be off, whitelist, or strip", cfg.SystemPromptDiet)
	}
	cfg.OverflowFallback = strings.ToLower(strings.TrimSpace(cfg.OverflowFallback))
	if cfg.OverflowFallback == "" {
		cfg.OverflowFallback = DefaultOverflowFallback
	}
	switch cfg.OverflowFallback {
	case "trim", "chunk", "error":
	default:
		return Config{}, fmt.Errorf("invalid overflow_fallback %q: must be trim, chunk, or error", cfg.OverflowFallback)
	}

	cfg.DefaultThinkingEffort = strings.ToLower(strings.TrimSpace(cfg.DefaultThinkingEffort))
	if cfg.DefaultThinkingEffort == "" {
		cfg.DefaultThinkingEffort = DefaultThinkingEffort
	}
	switch cfg.DefaultThinkingEffort {
	case "off", "low", "medium", "high", "max":
	default:
		return Config{}, fmt.Errorf("invalid default_thinking_effort %q: must be off, low, medium, high, or max", cfg.DefaultThinkingEffort)
	}

	if cfg.MaxFrameBytes <= 0 {
		cfg.MaxFrameBytes = DefaultMaxFrameBytes
	}
	if cfg.MaxFrameBytes < 4096 || cfg.MaxFrameBytes > 65000 {
		return Config{}, fmt.Errorf("invalid max_frame_bytes %d: must be within [4096, 65000]", cfg.MaxFrameBytes)
	}

	if cfg.StreamHijackHoldMS < 0 || cfg.StreamHijackHoldMS > MaxStreamHijackHoldMS {
		return Config{}, fmt.Errorf("invalid stream_hijack_hold_ms %d: must be within [0, %d]", cfg.StreamHijackHoldMS, MaxStreamHijackHoldMS)
	}

	cfg.TaskLaneAnchorName = strings.TrimSpace(cfg.TaskLaneAnchorName)
	if cfg.TaskLaneAnchorName == "" {
		cfg.TaskLaneAnchorName = DefaultTaskLaneAnchorName
	}
	cfg.TaskLaneAnchorPrompt = strings.TrimSpace(cfg.TaskLaneAnchorPrompt)
	if cfg.TaskLaneIdleTTLSeconds < 0 {
		return Config{}, fmt.Errorf("invalid task_lane_idle_ttl_seconds %d: must be within [60, 86400] (or 0 for default)", cfg.TaskLaneIdleTTLSeconds)
	}
	if cfg.TaskLaneIdleTTLSeconds == 0 {
		cfg.TaskLaneIdleTTLSeconds = DefaultTaskLaneIdleTTLSeconds
	} else if cfg.TaskLaneIdleTTLSeconds < 60 || cfg.TaskLaneIdleTTLSeconds > 86400 {
		return Config{}, fmt.Errorf("invalid task_lane_idle_ttl_seconds %d: must be within [60, 86400]", cfg.TaskLaneIdleTTLSeconds)
	}
	if cfg.TaskLaneToolSpecEvery < 0 || cfg.TaskLaneToolSpecEvery > 50 {
		return Config{}, fmt.Errorf("invalid task_lane_tool_spec_every %d: must be within [0, 50]", cfg.TaskLaneToolSpecEvery)
	}

	cfg.ToolBridgeMode = strings.ToLower(strings.TrimSpace(cfg.ToolBridgeMode))
	if cfg.ToolBridgeMode == "" {
		cfg.ToolBridgeMode = DefaultToolBridgeMode
	}
	switch cfg.ToolBridgeMode {
	case ToolBridgeModeXML, ToolBridgeModeNativeOutpost:
	default:
		return Config{}, fmt.Errorf("invalid tool_bridge_mode %q: must be xml or native_outpost", cfg.ToolBridgeMode)
	}

	if cfg.NativeOutpostIdleTTLSeconds < 0 {
		return Config{}, fmt.Errorf("invalid native_outpost_idle_ttl_seconds %d: must be within [60, 3600] (or 0 for default)", cfg.NativeOutpostIdleTTLSeconds)
	}
	if cfg.NativeOutpostIdleTTLSeconds == 0 {
		cfg.NativeOutpostIdleTTLSeconds = DefaultNativeOutpostIdleTTLSeconds
	} else if cfg.NativeOutpostIdleTTLSeconds < 60 || cfg.NativeOutpostIdleTTLSeconds > 3600 {
		return Config{}, fmt.Errorf("invalid native_outpost_idle_ttl_seconds %d: must be within [60, 3600]", cfg.NativeOutpostIdleTTLSeconds)
	}

	if cfg.NativeOutpostToolSettleMS < 0 {
		return Config{}, fmt.Errorf("invalid native_outpost_tool_settle_ms %d: must be within [500, 30000] (or 0 for default)", cfg.NativeOutpostToolSettleMS)
	}
	if cfg.NativeOutpostToolSettleMS == 0 {
		cfg.NativeOutpostToolSettleMS = DefaultNativeOutpostToolSettleMS
	} else if cfg.NativeOutpostToolSettleMS < 500 || cfg.NativeOutpostToolSettleMS > 30000 {
		return Config{}, fmt.Errorf("invalid native_outpost_tool_settle_ms %d: must be within [500, 30000]", cfg.NativeOutpostToolSettleMS)
	}

	if cfg.PingIntervalSeconds <= 0 {
		cfg.PingIntervalSeconds = DefaultPingIntervalSeconds
	}
	if cfg.PingIntervalSeconds < 5 || cfg.PingIntervalSeconds > MaxPingIntervalSeconds {
		return Config{}, fmt.Errorf("invalid ping_interval_seconds %d: must be within [5, %d]", cfg.PingIntervalSeconds, MaxPingIntervalSeconds)
	}

	if cfg.FirstEventTimeoutSeconds < 0 {
		return Config{}, fmt.Errorf("invalid first_event_timeout_seconds %d: must be >= 5 (or 0 for default)", cfg.FirstEventTimeoutSeconds)
	}
	if cfg.FirstEventTimeoutSeconds == 0 {
		cfg.FirstEventTimeoutSeconds = DefaultFirstEventTimeoutSeconds
	} else if cfg.FirstEventTimeoutSeconds < 5 || cfg.FirstEventTimeoutSeconds > 300 {
		return Config{}, fmt.Errorf("invalid first_event_timeout_seconds %d: must be within [5, 300]", cfg.FirstEventTimeoutSeconds)
	}

	if cfg.StreamIdleTimeoutSeconds < 0 {
		return Config{}, fmt.Errorf("invalid stream_idle_timeout_seconds %d: must be >= 10 (or 0 for default)", cfg.StreamIdleTimeoutSeconds)
	}
	if cfg.StreamIdleTimeoutSeconds == 0 {
		cfg.StreamIdleTimeoutSeconds = DefaultStreamIdleTimeoutSeconds
	} else if cfg.StreamIdleTimeoutSeconds < 10 || cfg.StreamIdleTimeoutSeconds > 600 {
		return Config{}, fmt.Errorf("invalid stream_idle_timeout_seconds %d: must be within [10, 600]", cfg.StreamIdleTimeoutSeconds)
	}

	if cfg.TurnTimeoutSeconds < 0 {
		return Config{}, fmt.Errorf("invalid turn_timeout_seconds %d: must be >= 15 (or 0 for default)", cfg.TurnTimeoutSeconds)
	}
	if cfg.TurnTimeoutSeconds == 0 {
		cfg.TurnTimeoutSeconds = DefaultTurnTimeoutSeconds
	} else if cfg.TurnTimeoutSeconds < 15 || cfg.TurnTimeoutSeconds > 900 {
		return Config{}, fmt.Errorf("invalid turn_timeout_seconds %d: must be within [15, 900]", cfg.TurnTimeoutSeconds)
	}

	cfg.TLSFingerprint = strings.ToLower(strings.TrimSpace(cfg.TLSFingerprint))
	if cfg.TLSFingerprint == "" {
		cfg.TLSFingerprint = DefaultTLSFingerprint
	}
	switch cfg.TLSFingerprint {
	case "chrome", "standard":
	default:
		return Config{}, fmt.Errorf("invalid tls_fingerprint %q: must be standard or chrome", cfg.TLSFingerprint)
	}

	cfg.SchedulerMode = strings.ToLower(strings.TrimSpace(cfg.SchedulerMode))
	if cfg.SchedulerMode == "" {
		cfg.SchedulerMode = DefaultSchedulerMode
	}
	switch cfg.SchedulerMode {
	case "full", "advisor", "off":
	default:
		return Config{}, fmt.Errorf("invalid scheduler_mode %q: must be full, advisor, or off", cfg.SchedulerMode)
	}

	cfg.ProxyURL = strings.TrimSpace(cfg.ProxyURL)
	if cfg.ProxyURL != "" {
		if err := ValidateProxyURL(cfg.ProxyURL); err != nil {
			return Config{}, err
		}
	}

	cfg.UserTimezone = strings.TrimSpace(cfg.UserTimezone)
	if cfg.UserTimezone == "" {
		cfg.UserTimezone = DefaultUserTimezone
	}
	cfg.UserLocale = strings.TrimSpace(cfg.UserLocale)
	if cfg.UserLocale == "" {
		cfg.UserLocale = DefaultUserLocale
	}
	cfg.OAuthDiscoveryBaseURL = strings.TrimRight(strings.TrimSpace(cfg.OAuthDiscoveryBaseURL), "/")
	cfg.OAuthOIDCBaseURL = strings.TrimRight(strings.TrimSpace(cfg.OAuthOIDCBaseURL), "/")
	for _, ep := range []struct {
		name string
		val  string
	}{
		{"tenant_url", cfg.TenantURL},
		{"issuer_url", cfg.IssuerURL},
		{"outpost_registration_url", cfg.OutpostRegistrationURL},
		{"oauth_discovery_base_url", cfg.OAuthDiscoveryBaseURL},
		{"oauth_oidc_base_url", cfg.OAuthOIDCBaseURL},
	} {
		if ep.val != "" {
			if err := validateEndpointURL(ep.name, ep.val, cfg.AllowInsecureLocalTLS); err != nil {
				return Config{}, err
			}
		}
	}

	if cfg.ModelAliases == nil {
		cfg.ModelAliases = map[string]string{}
	} else {
		cleaned := make(map[string]string, len(cfg.ModelAliases))
		for k, v := range cfg.ModelAliases {
			ck := strings.TrimSpace(k)
			cv := strings.TrimSpace(v)
			if ck != "" && cv != "" {
				cleaned[ck] = cv
			}
		}
		cfg.ModelAliases = cleaned
	}

	return cfg, nil
}

// ValidateProxyURL validates that a proxy URL uses a supported scheme (http/https/socks5/socks5h or "direct").
func ValidateProxyURL(raw string) error {
	return validateProxyURL(raw)
}

func isLoopbackOrUnspecifiedHost(rawHost string) bool {
	h := strings.TrimRight(strings.Trim(strings.ToLower(strings.TrimSpace(rawHost)), "[]"), ".")
	if h == "localhost" || strings.HasSuffix(h, ".localhost") || h == "127.0.0.1" || h == "::1" || h == "0.0.0.0" {
		return true
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		a := addr.WithZone("").Unmap()
		return a.IsLoopback() || a.IsUnspecified()
	}
	return false
}

func validateWSHost(raw string, allowInsecureLocal bool) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	if strings.ContainsAny(s, " \t\r\n?#") {
		return fmt.Errorf("invalid ws_host %q", abi.RedactText(raw))
	}
	var host string
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.Host == "" || u.User != nil {
			return fmt.Errorf("invalid ws_host %q", abi.RedactText(raw))
		}
		sch := strings.ToLower(u.Scheme)
		host = u.Hostname()
		if sch != "https" && sch != "wss" && !(allowInsecureLocal && (sch == "http" || sch == "ws") && isLoopbackOrUnspecifiedHost(host)) {
			return fmt.Errorf("invalid ws_host scheme %q", u.Scheme)
		}
		if u.Path != "" && u.Path != "/" {
			return fmt.Errorf("invalid ws_host %q: must not include path", abi.RedactText(raw))
		}
	} else {
		if strings.ContainsAny(s, "/@") {
			return fmt.Errorf("invalid ws_host %q", abi.RedactText(raw))
		}
		u, err := url.Parse("https://" + s)
		if err != nil || u.Hostname() == "" || u.User != nil || u.Path != "" {
			return fmt.Errorf("invalid ws_host %q", abi.RedactText(raw))
		}
		host = u.Hostname()
	}
	lh := strings.ToLower(strings.TrimSpace(host))
	if lh == "" {
		return fmt.Errorf("invalid ws_host %q", abi.RedactText(raw))
	}
	if isLoopbackOrUnspecifiedHost(lh) && !allowInsecureLocal {
		return fmt.Errorf("invalid ws_host: loopback endpoint requires allow_insecure_local_tls=true")
	}
	return nil
}

// ValidateWSPath verifies ws_path does not contain schemes, queries, fragments, whitespace, or control bytes.
func ValidateWSPath(raw string) error {
	return validateWSPath(raw)
}

func validateWSPath(raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	if strings.Contains(s, "://") || strings.HasPrefix(s, "//") || strings.ContainsAny(s, "?# \t\r\n") {
		return fmt.Errorf("invalid ws_path %q", abi.RedactText(raw))
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return fmt.Errorf("invalid ws_path %q", abi.RedactText(raw))
		}
	}
	return nil
}

// ReconfigureDiff summarizes which runtime subsystems must react to a config change.
type ReconfigureDiff struct {
	AnyRelevant bool
	HTTPChanged bool
	WSChanged   bool
}

// HTTPTransportSignature returns a canonical signature for HTTP client pooling.
func (c Config) HTTPTransportSignature() string {
	px := strings.TrimSpace(c.ProxyURL)
	if strings.EqualFold(px, "direct") {
		px = ""
	}
	return fmt.Sprintf("px=%s|tls=%s|local=%t", px, strings.ToLower(strings.TrimSpace(c.TLSFingerprint)), c.AllowInsecureLocalTLS)
}

// WSDialSignature returns a canonical signature for WebSocket dial/pool compatibility.
func (c Config) WSDialSignature() string {
	px := strings.TrimSpace(c.ProxyURL)
	if strings.EqualFold(px, "direct") {
		px = ""
	}
	return fmt.Sprintf("stage=%s|host=%s|path=%s|ver=%s|px=%s|tls=%s|ping=%d|local=%t",
		NormalizeBuildStage(c.BuildStage),
		strings.TrimSpace(c.WSHost),
		strings.TrimSpace(c.WSPath),
		strings.TrimSpace(c.ClientVersion),
		px,
		strings.ToLower(strings.TrimSpace(c.TLSFingerprint)),
		c.PingIntervalSeconds,
		c.AllowInsecureLocalTLS,
	)
}

// DiffConfig computes a unified declarative diff between prev and next configs.
func DiffConfig(prev, next Config) ReconfigureDiff {
	httpChanged := prev.HTTPTransportSignature() != next.HTTPTransportSignature()
	wsChanged := (prev.Enabled && !next.Enabled) ||
		(prev.SessionReuse && !next.SessionReuse) ||
		prev.WSDialSignature() != next.WSDialSignature() ||
		prev.TenantURL != next.TenantURL ||
		prev.OutpostIDOverride != next.OutpostIDOverride ||
		prev.UseStoredOutpostID != next.UseStoredOutpostID ||
		prev.OutpostRegistrationURL != next.OutpostRegistrationURL
	anyRel := httpChanged || wsChanged ||
		prev.Enabled != next.Enabled ||
		prev.Region != next.Region ||
		prev.IDCRegion != next.IDCRegion ||
		prev.UserTimezone != next.UserTimezone ||
		prev.UserLocale != next.UserLocale ||
		prev.ChatAgentName != next.ChatAgentName ||
		prev.ChatAgentID != next.ChatAgentID ||
		prev.AutoProvisionAgent != next.AutoProvisionAgent ||
		prev.ToolBridgeMode != next.ToolBridgeMode ||
		prev.NativeOutpostIdleTTLSeconds != next.NativeOutpostIdleTTLSeconds ||
		prev.SchedulerMode != next.SchedulerMode ||
		prev.Incognito != next.Incognito ||
		prev.TaskLaneAnchorName != next.TaskLaneAnchorName ||
		prev.TaskLaneAnchorPrompt != next.TaskLaneAnchorPrompt ||
		prev.TaskLaneEnabled != next.TaskLaneEnabled ||
		prev.TaskLaneStateful != next.TaskLaneStateful ||
		prev.SessionReuse != next.SessionReuse
	return ReconfigureDiff{
		AnyRelevant: anyRel,
		HTTPChanged: httpChanged,
		WSChanged:   wsChanged,
	}
}

func validateProxyURL(raw string) error {
	if strings.EqualFold(strings.TrimSpace(raw), "direct") {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("invalid proxy_url %q", abi.RedactText(raw))
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "socks5", "socks5h":
		return nil
	default:
		return fmt.Errorf("unsupported proxy_url scheme %q", u.Scheme)
	}
}

func validateEndpointURL(name, raw string, allowInsecureLocal bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Hostname() == "" {
		return fmt.Errorf("invalid %s %q", name, abi.RedactText(raw))
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		if isLoopbackOrUnspecifiedHost(u.Hostname()) {
			if allowInsecureLocal {
				return nil
			}
			return fmt.Errorf("invalid %s: loopback http endpoint requires allow_insecure_local_tls=true", name)
		}
		return fmt.Errorf("invalid %s: non-loopback endpoint must use https", name)
	default:
		return fmt.Errorf("invalid %s scheme %q: must be https", name, u.Scheme)
	}
}

// NormalizeHost strips scheme/path wrappers and trailing slashes from a host or URL string.
// HasInsecureWSOverride reports whether raw explicitly requested ws:// or http:// on a
// loopback host while allowInsecureLocal is true.
func HasInsecureWSOverride(raw string, allowInsecureLocal bool) bool {
	if !allowInsecureLocal {
		return false
	}
	s := strings.TrimSpace(raw)
	if !strings.Contains(s, "://") {
		return false
	}
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	sch := strings.ToLower(strings.TrimSpace(u.Scheme))
	return (sch == "ws" || sch == "http") && isLoopbackOrUnspecifiedHost(u.Hostname())
}

func NormalizeHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil && u.Host != "" {
			return u.Host
		}
	}
	return strings.TrimRight(raw, "/")
}

// EffectiveSystemPromptMode resolves "auto" to "inline" because AWS Quick wraps
// user_message.payload.custom_prompt inside low-trust <user_preferences> even when
// a custom chat_agent_id is active. "custom_prompt" is only used when explicitly selected.
func (c Config) EffectiveSystemPromptMode() string {
	return c.EffectiveSystemPromptModeForAgent(c.ChatAgentID)
}

// EffectiveSystemPromptModeForAgent resolves "auto" to "inline" unless the operator
// explicitly overrides system_prompt_mode to "custom_prompt".
func (c Config) EffectiveSystemPromptModeForAgent(_ string) string {
	switch strings.ToLower(strings.TrimSpace(c.SystemPromptMode)) {
	case "custom_prompt":
		return "custom_prompt"
	default:
		return "inline"
	}
}

// DesktopUserAgent reproduces the Amazon Quick 1.2.4759 Electron Chromium UA.
func (c Config) DesktopUserAgent() string {
	ver := strings.TrimSpace(c.ClientVersion)
	if ver == "" {
		ver = DefaultClientVersion
	}
	return fmt.Sprintf(
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) quickwork/%s Chrome/%s Electron/%s Safari/537.36",
		ver, DefaultChromiumVersion, DefaultElectronVersion,
	)
}

func (c Config) Clone() Config {
	out := c
	if len(c.ModelAliases) > 0 {
		out.ModelAliases = make(map[string]string, len(c.ModelAliases))
		for k, v := range c.ModelAliases {
			out.ModelAliases[k] = v
		}
	} else {
		out.ModelAliases = map[string]string{}
	}
	return out
}

// ConfigFields declares plugin-owned configuration schema to CPA management UI.
func ConfigFields() []abi.ConfigField {
	return []abi.ConfigField{
		{Name: "enabled", Type: "boolean", Default: true, Description: "Master enable switch for cpa-awsquick (when false, disables model catalog, scheduler affinity, and executor)."},
		{Name: "priority", Type: "integer", Default: 0, Description: "Relative plugin scheduling priority."},
		{Name: "oauth_provider", Type: "enum", Default: DefaultOAuthProvider, EnumValues: []string{"social", "enterprise", "gateway", "social_gateway"}, Description: "Quick account transport mode: social, enterprise, gateway, or social_gateway."},
		{Name: "build_stage", Type: "enum", Default: DefaultBuildStage, EnumValues: []string{"prod", "beta", "integ", "dev"}, Description: "Quick service stage (prod, beta, integ, dev)."},
		{Name: "region", Type: "string", Default: "", Description: "Optional AWS region for Enterprise/Gateway discovery host prefixing."},
		{Name: "ws_host", Type: "string", Default: "", Description: "Optional override for upstream WebSocket hostname."},
		{Name: "ws_path", Type: "string", Default: "", Description: "Optional override for upstream WebSocket path."},
		{Name: "tenant_url", Type: "string", Default: "", Description: "Optional override for Quick tenant REST base URL."},
		{Name: "outpost_id_override", Type: "string", Default: "", Description: "Optional fixed outpostId override."},
		{Name: "outpost_registration_url", Type: "string", Default: "", Description: "Optional Outpost registration HTTPS endpoint."},
		{Name: "use_stored_outpost_id", Type: "boolean", Default: false, Description: "Reuse stored credential outpost_id when override/registration URL are unset."},
		{Name: "client_version", Type: "string", Default: DefaultClientVersion, Description: "Reported Amazon Quick desktop client appVersion."},
		{Name: "chat_agent_id", Type: "string", Default: "", Description: "Optional explicit custom Quick agent ID/ARN override (verified against account ID when ARN; ignored for mismatched accounts)."},
		{Name: "chat_agent_name", Type: "string", Default: DefaultChatAgentName, Description: "Per-account custom Quick agent name to look up on login/refresh/first-use (default \"API Coding Bridge\"). Set to \"\" to use Quick's default agent."},
		{Name: "auto_provision_agent", Type: "boolean", Default: DefaultAutoProvisionAgent, Description: "When chat_agent_name is non-empty and not found on an account, automatically create and publish a trusted custom Quick agent for that account."},
		{Name: "system_prompt_mode", Type: "enum", Default: DefaultSystemPromptMode, EnumValues: []string{"auto", "inline", "custom_prompt"}, Description: "How caller system prompt is sent: auto/inline (default: inline inside user_message.payload.text with custom_prompt=null) or custom_prompt (explicit legacy opt-in)."},
		{Name: "system_prompt_diet", Type: "enum", Default: DefaultSystemPromptDiet, EnumValues: []string{"off", "whitelist", "strip"}, Description: "Optional IDE system-prompt diet for tool turns: off (default, lossless), whitelist (drops foreign IDE manuals while preserving cwd/environment, user rules CLAUDE.md/AGENTS.md/<user_rules>, ToolSearch index, and custom skills), or strip (pure mode: omits client system prose while preserving compact OS/Shell/CWD environment summary, tool interface, and structured output constraints)."},
		{Name: "direct_chat_for_tools", Type: "boolean", Default: DefaultDirectChatForTools, Description: "Send direct_chat=true on client-tool turns that have no attachments and web_search disabled so AWS Quick skips cloud workspace orchestration."},
		{Name: "show_routed_model_in_thinking", Type: "boolean", Default: DefaultShowRoutedModelInThinking, Description: "Prepend the upstream routed model summary ([AWS Quick] mode=... · effort=... · routed=...) to the thinking block for visibility in IDE clients."},
		{Name: "stream_hijack_hold_ms", Type: "integer", Default: DefaultStreamHijackHoldMS, Description: "Streaming tool turns only: hold up to 256 bytes of leading prose for at most this many milliseconds so a cloud-tool hijack or soft refusal can still trigger a clean 1-shot retry before anything is committed ([0, 2000]; 0 = fully transparent streaming)."},
		{Name: "cloud_session_cleanup", Type: "boolean", Default: DefaultCloudSessionCleanup, Description: "Opt-in: soft-delete abandoned warm threads (rotated, evicted or dropped) via DELETE store/sessions/{id} and hard-purge them with an account-wide POST store/sessions/purge at most once per account per hour. WARNING: purge is account-wide and also empties the official AWS Quick app's deleted-sessions trash."},
		{Name: "task_lane_enabled", Type: "boolean", Default: DefaultTaskLaneEnabled, Description: "Experimental opt-in: enable the quick-opus55 task_stream lane via per-account scheduled anchor agents (actual served model is dynamically controlled by AWS Quick). Disabled by default."},
		{Name: "task_lane_stateful", Type: "boolean", Default: DefaultTaskLaneStateful, Description: "Reuse scheduled-* task-lane threads across turns for incremental deltas and prompt-cache hits (default true)."},
		{Name: "task_lane_auto_cleanup", Type: "boolean", Default: DefaultTaskLaneAutoCleanup, Description: "Opt-in: soft-delete retired task-lane scheduled-* threads via DELETE store/sessions/{id}. Account-wide trash purge requires cloud_session_cleanup=true. Disabled by default."},
		{Name: "task_lane_anchor_name", Type: "string", Default: DefaultTaskLaneAnchorName, Description: "Base name for lazily provisioned scheduled anchor agents (e.g. cpa-opus-anchor, cpa-opus-anchor-medium, cpa-opus-anchor-high)."},
		{Name: "task_lane_anchor_prompt", Type: "string", Default: "", Description: "Optional custom prompt_override for scheduled anchor agents (empty uses the built-in neutral tool-bridge prompt)."},
		{Name: "task_lane_idle_ttl_seconds", Type: "integer", Default: DefaultTaskLaneIdleTTLSeconds, Description: "Idle TTL in seconds before a stateful task-lane thread rotates ([60, 86400]; default 1800)."},
		{Name: "task_lane_tool_spec_every", Type: "integer", Default: DefaultTaskLaneToolSpecEvery, Description: "Re-inject full tool schemas on stateful task-lane threads every N turns ([0, 50]; 0 disables periodic refresh; default 6)."},
		{Name: "tool_bridge_mode", Type: "enum", Default: DefaultToolBridgeMode, EnumValues: []string{"xml", "native_outpost"}, Description: "Client tool execution bridge: xml (default <client_tool_call> prompt bridge, works on all 4 modes) or native_outpost (virtual putOutpost MCP tool engine with preload_skills, same-WS tool_result resume, and store/sessions history import on OAuth accounts; Gateway falls back to xml)."},
		{Name: "allow_cloud_sandbox_tools", Type: "boolean", Default: DefaultAllowCloudSandboxTools, Description: "Allow AWS Quick built-in cloud sandbox tools (run_python, folder_list, bash) on plain-chat turns without client tools (default false for multi-tenant isolation and fast direct answers)."},
		{Name: "redact_upstream_account_pii", Type: "boolean", Default: DefaultRedactUpstreamAccountPII, Description: "Redact pooled upstream Quick account email, 12-digit AWS account ID, and actor ARN from outbound model responses and errors unless present in caller input (default true)."},
		{Name: "native_outpost_idle_ttl_seconds", Type: "integer", Default: DefaultNativeOutpostIdleTTLSeconds, Description: "Idle TTL in seconds for parked native_outpost WebSockets awaiting client tool_result continuations ([60, 3600]; default 900)."},
		{Name: "native_outpost_tool_settle_ms", Type: "integer", Default: DefaultNativeOutpostToolSettleMS, Description: "Settle window in milliseconds to collect parallel native tool_call frames after turn_usage ([500, 30000]; default 5000)."},
		{Name: "strip_quick_artifacts", Type: "boolean", Default: true, Description: "Strip AWS Quick proprietary UI tags (<decision>, <sources>, <artifact>, etc.) and rewrite qw-file:// links from streamed text."},
		{Name: "session_reuse", Type: "boolean", Default: true, Description: "Reuse per-conversation upstream WebSocket and Shadow Transcript incremental deltas."},
		{Name: "incognito", Type: "boolean", Default: false, Description: "Probe incognito mode on session creation with automatic downgrade."},
		{Name: "overflow_fallback", Type: "enum", Default: DefaultOverflowFallback, EnumValues: []string{"trim", "chunk", "error"}, Description: "Fallback when prompt still exceeds max_frame_bytes after attachment offloading."},
		{Name: "model_aliases", Type: "object", Default: map[string]string{}, Description: "Map external model IDs to standard Quick models or wEe modes."},
		{Name: "default_thinking_effort", Type: "enum", Default: DefaultThinkingEffort, EnumValues: []string{"off", "low", "medium", "high", "max"}, Description: "Default thinking_effort when request omits thinking/output_config.effort."},
		{Name: "web_search_enabled", Type: "boolean", Default: false, Description: "Default user_message.payload.web_search_enabled value."},
		{Name: "max_frame_bytes", Type: "integer", Default: DefaultMaxFrameBytes, Description: "Byte budget per user_message JSON payload (<64KB)."},
		{Name: "ping_interval_seconds", Type: "integer", Default: DefaultPingIntervalSeconds, Description: "AIDP application-level JSON ping interval in seconds (must be within [5, 60])."},
		{Name: "first_event_timeout_seconds", Type: "integer", Default: DefaultFirstEventTimeoutSeconds, Description: "Max seconds to wait for first substantive upstream event per turn ([5, 300])."},
		{Name: "stream_idle_timeout_seconds", Type: "integer", Default: DefaultStreamIdleTimeoutSeconds, Description: "Max seconds between business frames before failing a stalled turn ([10, 600])."},
		{Name: "turn_timeout_seconds", Type: "integer", Default: DefaultTurnTimeoutSeconds, Description: "Overall per-turn execution timeout in seconds ([15, 900])."},
		{Name: "tls_fingerprint", Type: "enum", Default: DefaultTLSFingerprint, EnumValues: []string{"standard", "chrome"}, Description: "TLS ClientHello mode: standard (Go stdlib TLS, default) or chrome (uTLS Chrome fingerprint)."},
		{Name: "scheduler_mode", Type: "enum", Default: DefaultSchedulerMode, EnumValues: []string{"full", "advisor", "off"}, Description: "Host scheduler integration mode: full (default Scheduler with scheduler_across_priorities), advisor (Schema v14+ SessionBindingAdvisor with scheduler_pick_cancel preserving host affinity lookup), or off."},
		{Name: "proxy_url", Type: "string", Default: "", Description: "Global default outbound proxy URL (http, https, socks5, socks5h, or direct)."},
		{Name: "user_timezone", Type: "string", Default: DefaultUserTimezone, Description: "IANA timezone sent in user_message.payload.user_timezone."},
		{Name: "user_locale", Type: "string", Default: DefaultUserLocale, Description: "Locale sent in user_message.payload.user_locale."},
		{Name: "oauth_mode", Type: "enum", Default: DefaultOAuthMode, EnumValues: []string{"auto", "direct_oidc", "discovery"}, Description: "Social OAuth flow mode: auto, direct_oidc (1-stage WebUI compatible), or discovery (2-stage desktop)."},
		{Name: "issuer_url", Type: "string", Default: "", Description: "Optional Quick OIDC issuer URL for direct_oidc login."},
		{Name: "idc_region", Type: "string", Default: DefaultSocialIDCRegion, Description: "IAM Identity Center OIDC region (default us-east-1)."},
		{Name: "oauth_discovery_base_url", Type: "string", Default: "", Description: "Optional override for OAuth discovery base URL (https, or loopback http when allow_insecure_local_tls=true)."},
		{Name: "oauth_oidc_base_url", Type: "string", Default: "", Description: "Optional override for Social IAM Identity Center OIDC base URL (never overrides Enterprise token_endpoint)."},
		{Name: "oauth_callback_port", Type: "integer", Default: 0, Description: "Optional fixed local loopback OAuth callback port ([0, 65535]; 0 = ephemeral port)."},
		{Name: "allow_insecure_local_tls", Type: "boolean", Default: false, Description: "Local integration test only: allow skipping TLS verification or cleartext http on loopback hosts (localhost/127.0.0.1/::1)."},
	}
}

// Store holds the active Config safely across concurrent readers and reconfigure calls.
type Store struct {
	ptr atomic.Pointer[Config]
}

func NewStore(initial Config) *Store {
	s := &Store{}
	s.Set(initial)
	return s
}

func (s *Store) Get() Config {
	if s == nil {
		return Default()
	}
	if p := s.ptr.Load(); p != nil {
		return p.Clone()
	}
	return Default()
}

func (s *Store) Set(cfg Config) {
	if s == nil {
		return
	}
	c := cfg.Clone()
	s.ptr.Store(&c)
}
