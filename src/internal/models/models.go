package models

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

const (
	ProviderID = "awsquick"

	ModelSmart    = "quick-smart"
	ModelFast     = "quick-fast"
	ModelBalanced = "quick-balanced"
	ModelAuto     = "quick-auto"
	ModelOpus55   = "quick-opus55"

	LaneCloud = "cloud"
	LaneTask  = "task"
)

type Spec struct {
	ID          string
	DisplayName string
	Description string
	AgentMode   string
	AutoRouting bool
	Lane        string
}

var StandardSpecs = []Spec{
	{
		ID:          ModelSmart,
		DisplayName: "Quick Smart",
		Description: "Amazon Quick smart reasoning mode (dynamically routed by AWS Quick based on account tier and upstream policy — verify actual model via X-Quick-Resolved-Model).",
		AgentMode:   "smart",
		AutoRouting: false,
		Lane:        LaneCloud,
	},
	{
		ID:          ModelFast,
		DisplayName: "Quick Fast",
		Description: "Amazon Quick low-latency fast mode (dynamically routed by AWS Quick; historically Haiku-class).",
		AgentMode:   "fast",
		AutoRouting: false,
		Lane:        LaneCloud,
	},
	{
		ID:          ModelBalanced,
		DisplayName: "Quick Balanced",
		Description: "Amazon Quick balanced coding & reasoning mode (recommended default; dynamically routed by AWS Quick, historically Sonnet-class).",
		AgentMode:   "balanced",
		AutoRouting: false,
		Lane:        LaneCloud,
	},
	{
		ID:          ModelAuto,
		DisplayName: "Quick Auto",
		Description: "Amazon Quick automatic routing mode.",
		AgentMode:   "auto",
		AutoRouting: true,
		Lane:        LaneCloud,
	},
}

// Opus55Spec is exposed in the model catalog only when config.TaskLaneEnabled is true.
var Opus55Spec = Spec{
	ID:          ModelOpus55,
	DisplayName: "Quick Task Lane (Scheduled / quick-opus55)",
	Description: "Experimental opt-in scheduled task_stream lane (legacy ID quick-opus55; requires task_lane_enabled=true). Actual served model is dynamically controlled by AWS Quick; verify via X-Quick-Resolved-Model.",
	AgentMode:   "smart",
	AutoRouting: false,
	Lane:        LaneTask,
}

// ValidWEeModes lists all upstream agent_mode values accepted by Amazon Quick 1.2.4759.
var ValidWEeModes = map[string]bool{
	"smart":    true,
	"fast":     true,
	"balanced": true,
	"auto":     true,
	"advanced": true,
}

type Resolved struct {
	RequestedID string
	CanonicalID string
	AgentMode   string
	AutoRouting bool
	Lane        string
	EffortHint  string
}

func (r Resolved) IsTaskLane() bool {
	return r.Lane == LaneTask
}

func makeModelInfo(id, displayName, description string, userDefined bool) abi.ModelInfo {
	return abi.ModelInfo{
		ID:                         id,
		Object:                     "model",
		Created:                    1764115200,
		OwnedBy:                    ProviderID,
		Type:                       "claude",
		DisplayName:                displayName,
		Name:                       id,
		Version:                    "1.2.4759",
		Description:                description,
		InputTokenLimit:            1000000,
		OutputTokenLimit:           64000,
		SupportedGenerationMethods: []string{"chat", "messages"},
		ContextLength:              1000000,
		MaxCompletionTokens:        64000,
		SupportedParameters:        []string{"thinking", "output_config", "tools", "tool_choice", "system", "max_tokens", "stop_sequences", "stream"},
		SupportedInputModalities:   []string{"text", "image", "file"},
		SupportedOutputModalities:  []string{"text"},
		Thinking: &abi.ThinkingSupport{
			Min:            1024,
			Max:            32768,
			ZeroAllowed:    true,
			DynamicAllowed: true,
			DisableType:    "disabled",
			Levels:         []string{"off", "low", "medium", "high", "max"},
		},
		UserDefined: userDefined,
	}
}

func Catalog(cfg config.Config) []abi.ModelInfo {
	if !cfg.Enabled {
		return nil
	}
	extra := 0
	if cfg.TaskLaneEnabled {
		extra = 1
	}
	out := make([]abi.ModelInfo, 0, len(StandardSpecs)+extra+len(cfg.ModelAliases))
	seen := make(map[string]struct{}, len(StandardSpecs)+extra+len(cfg.ModelAliases))
	for _, spec := range StandardSpecs {
		seen[spec.ID] = struct{}{}
		out = append(out, makeModelInfo(spec.ID, spec.DisplayName, spec.Description, false))
	}
	if cfg.TaskLaneEnabled {
		seen[Opus55Spec.ID] = struct{}{}
		out = append(out, makeModelInfo(Opus55Spec.ID, Opus55Spec.DisplayName, Opus55Spec.Description, false))
	}
	if len(cfg.ModelAliases) > 0 {
		keys := make([]string, 0, len(cfg.ModelAliases))
		for k := range cfg.ModelAliases {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, alias := range keys {
			target := cfg.ModelAliases[alias]
			if _, exists := seen[alias]; exists {
				continue
			}
			seen[alias] = struct{}{}
			out = append(out, makeModelInfo(alias, alias+" -> "+target, "Configured model alias for "+target, true))
		}
	}
	return out
}

func lookupModelAlias(name string, aliases map[string]string) (string, bool) {
	if len(aliases) == 0 || name == "" {
		return "", false
	}
	if target, ok := aliases[name]; ok && strings.TrimSpace(target) != "" {
		return strings.TrimSpace(target), true
	}
	keys := make([]string, 0, len(aliases))
	for k := range aliases {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if v := aliases[k]; strings.EqualFold(k, name) && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v), true
		}
	}
	return "", false
}

func Resolve(requested string, cfg config.Config) Resolved {
	trimmed := strings.TrimSpace(requested)
	if trimmed == "" {
		return Resolved{RequestedID: ModelSmart, CanonicalID: ModelSmart, AgentMode: "smart", AutoRouting: false, Lane: LaneCloud}
	}
	lookup := trimmed
	if target, ok := lookupModelAlias(lookup, cfg.ModelAliases); ok {
		lookup = target
	} else {
		// Also match aliases when CPA force_model_prefix prepends `awsquick/`.
		if len(lookup) > len(ProviderID)+1 && strings.EqualFold(lookup[:len(ProviderID)+1], ProviderID+"/") {
			stripped := strings.TrimSpace(lookup[len(ProviderID)+1:])
			if target, ok := lookupModelAlias(stripped, cfg.ModelAliases); ok {
				lookup = target
			}
		}
	}
	normalized := strings.ToLower(strings.TrimSpace(lookup))
	normalized = strings.TrimPrefix(normalized, ProviderID+"/")

	effortHint := ""
	// Support optional bracket effort overrides e.g. `quick-balanced[effort=high]` or `my-alias[effort=high]`
	if lb := strings.IndexByte(normalized, '['); lb > 0 && strings.HasSuffix(normalized, "]") {
		params := normalized[lb+1 : len(normalized)-1]
		normalized = strings.TrimSpace(normalized[:lb])
		for _, part := range strings.Split(params, ",") {
			kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
			if len(kv) == 2 {
				k := strings.ToLower(strings.TrimSpace(kv[0]))
				if k == "effort" || k == "thinking_effort" {
					if e := parseModelEffortSuffix(kv[1]); e != "" {
						effortHint = e
					}
				}
			}
		}
		if target, ok := lookupModelAlias(normalized, cfg.ModelAliases); ok {
			normalized = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(target)), ProviderID+"/")
		}
	}
	// Support `-think` / `-thinking` / `-off` / `-low` / `-medium` / `-high` / `-max` / `-xhigh`
	// suffix aliases on quick-*, opus55-*, bare wEe modes, and configured model_aliases so
	// effort-suffixed IDs never fall through to default quick-smart (or bypass Task Lane gating).
	if base, sufEffort, ok := splitQuickModelEffortSuffix(normalized, cfg.ModelAliases); ok {
		normalized = base
		if effortHint == "" {
			effortHint = sufEffort
		}
	}
	// Always strip any `[effort=...]` or trailing effort suffix left behind by an expanded
	// model_alias target (e.g. `my-sonnet[effort=high]` -> `quick-balanced[effort=medium]`),
	// preserving the caller's explicit effortHint and enforcing Task Lane gating.
	if lb := strings.IndexByte(normalized, '['); lb > 0 && strings.HasSuffix(normalized, "]") {
		params := normalized[lb+1 : len(normalized)-1]
		normalized = strings.TrimSpace(normalized[:lb])
		if effortHint == "" {
			for _, part := range strings.Split(params, ",") {
				kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
				if len(kv) == 2 {
					k := strings.ToLower(strings.TrimSpace(kv[0]))
					if k == "effort" || k == "thinking_effort" {
						if e := parseModelEffortSuffix(kv[1]); e != "" {
							effortHint = e
						}
					}
				}
			}
		}
	}
	if base2, sufEffort2, ok2 := splitQuickModelEffortSuffix(normalized, nil); ok2 {
		normalized = base2
		if effortHint == "" {
			effortHint = sufEffort2
		}
	}

	if normalized == ModelOpus55 || normalized == "opus55" || normalized == "opus-5-5" {
		return Resolved{
			RequestedID: trimmed,
			CanonicalID: ModelOpus55,
			AgentMode:   Opus55Spec.AgentMode,
			AutoRouting: false,
			Lane:        LaneTask,
			EffortHint:  effortHint,
		}
	}

	for _, spec := range StandardSpecs {
		if normalized == spec.ID || normalized == spec.AgentMode {
			return Resolved{
				RequestedID: trimmed,
				CanonicalID: spec.ID,
				AgentMode:   spec.AgentMode,
				AutoRouting: spec.AutoRouting,
				Lane:        LaneCloud,
				EffortHint:  effortHint,
			}
		}
	}
	modeCandidate := strings.TrimPrefix(normalized, "quick-")
	if ValidWEeModes[modeCandidate] {
		return Resolved{
			RequestedID: trimmed,
			CanonicalID: "quick-" + modeCandidate,
			AgentMode:   modeCandidate,
			AutoRouting: modeCandidate == "auto",
			Lane:        LaneCloud,
			EffortHint:  effortHint,
		}
	}
	// Heuristic fallback for unmapped external Claude model names routed to this provider
	// (explicit model_aliases above always take priority).
	switch {
	case strings.Contains(normalized, "haiku"):
		return Resolved{
			RequestedID: trimmed,
			CanonicalID: ModelFast,
			AgentMode:   "fast",
			AutoRouting: false,
			Lane:        LaneCloud,
			EffortHint:  effortHint,
		}
	case strings.Contains(normalized, "sonnet") || strings.Contains(normalized, "fable"):
		return Resolved{
			RequestedID: trimmed,
			CanonicalID: ModelBalanced,
			AgentMode:   "balanced",
			AutoRouting: false,
			Lane:        LaneCloud,
			EffortHint:  effortHint,
		}
	default:
		return Resolved{
			RequestedID: trimmed,
			CanonicalID: ModelSmart,
			AgentMode:   "smart",
			AutoRouting: false,
			Lane:        LaneCloud,
			EffortHint:  effortHint,
		}
	}
}

func splitQuickModelEffortSuffix(normalized string, aliases map[string]string) (base string, effort string, ok bool) {
	type suffixRule struct {
		suffix string
		effort string
	}
	rules := []suffixRule{
		{"-thinking", "high"},
		{"-think", "high"},
		{"-xhigh", "max"},
		{"-max", "max"},
		{"-high", "high"},
		{"-medium", "medium"},
		{"-low", "low"},
		{"-off", "off"},
	}
	for _, r := range rules {
		if !strings.HasSuffix(normalized, r.suffix) {
			continue
		}
		cand := strings.TrimSuffix(normalized, r.suffix)
		if cand == "" {
			continue
		}
		if target, okAlias := lookupModelAlias(cand, aliases); okAlias {
			resolvedTarget := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(target)), ProviderID+"/")
			return resolvedTarget, r.effort, true
		}
		if cand == ModelOpus55 || cand == "opus55" || cand == "opus-5-5" {
			return ModelOpus55, r.effort, true
		}
		for _, spec := range StandardSpecs {
			if cand == spec.ID || cand == spec.AgentMode {
				eff := r.effort
				if (r.suffix == "-think" || r.suffix == "-thinking") && (cand == ModelBalanced || cand == "balanced") {
					eff = "medium"
				}
				return spec.ID, eff, true
			}
		}
		if strings.HasPrefix(cand, "quick-") {
			modeCand := strings.TrimPrefix(cand, "quick-")
			if ValidWEeModes[modeCand] {
				return cand, r.effort, true
			}
		}
		if ValidWEeModes[cand] {
			return "quick-" + cand, r.effort, true
		}
	}
	return normalized, "", false
}

func parseModelEffortSuffix(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "off", "none", "disabled":
		return "off"
	case "low", "minimal":
		return "low"
	case "medium", "mid":
		return "medium"
	case "high":
		return "high"
	case "max", "xhigh":
		return "max"
	default:
		return ""
	}
}

type Provider struct {
	cfg     *config.Store
	authMgr *auth.Manager
}

func NewProvider(cfg *config.Store) *Provider {
	return &Provider{cfg: cfg}
}

func NewProviderWithAuth(cfg *config.Store, authMgr *auth.Manager) *Provider {
	return &Provider{cfg: cfg, authMgr: authMgr}
}

func (p *Provider) RegisterModels(context.Context, abi.ModelRegistrationRequest) (abi.ModelRegistrationResponse, error) {
	return abi.ModelRegistrationResponse{
		Provider: ProviderID,
		Models:   Catalog(p.cfg.Get()),
	}, nil
}

func (p *Provider) StaticModels(_ context.Context, req abi.StaticModelRequest) (abi.ModelResponse, error) {
	if p.authMgr != nil {
		p.authMgr.RecordHostProxy(req.Host.ProxyURL)
		p.authMgr.RecordHostAuthDir(req.Host.AuthDir)
	}
	return abi.ModelResponse{
		Provider: ProviderID,
		Models:   Catalog(p.cfg.Get()),
	}, nil
}

func (p *Provider) ModelsForAuth(_ context.Context, req abi.AuthModelRequest) (abi.ModelResponse, error) {
	prov := strings.ToLower(strings.TrimSpace(req.AuthProvider))
	if prov == "" {
		prov = ProviderID
	}
	cfg := p.cfg.Get()
	if !cfg.Enabled {
		return abi.ModelResponse{
			Provider: prov,
		}, nil
	}
	if p.authMgr != nil {
		p.authMgr.RecordHostProxy(req.Host.ProxyURL)
		p.authMgr.RecordHostAuthDir(req.Host.AuthDir)
	}
	modelsList := Catalog(cfg)
	resp := abi.ModelResponse{
		Provider: prov,
		Models:   modelsList,
	}
	if len(req.StorageJSON) > 0 {
		if diskCred, ok, err := auth.ParseRawCredential(req.StorageJSON, req.AuthID, cfg); err == nil && ok {
			if diskCred.IsGateway() {
				// Gateway transport currently supports text-only input (no presigned binary attachment upload).
				for i := range resp.Models {
					resp.Models[i].SupportedInputModalities = []string{"text"}
				}
			}
			// Compensating persistence path (Schema v10 ModelResponse.AuthUpdate):
			// if in-memory tokenCache holds rotated OIDC tokens or newly provisioned chat_agent_id/identity
			// newer than disk StorageJSON, return a surgical AuthUpdate preserving host Attributes/Metadata,
			// disk-edited non-token fields, and unknown StorageJSON keys without baking global cfg defaults.
			if p.authMgr != nil && strings.TrimSpace(req.AuthID) != "" {
				now := time.Now().UTC()
				origDiskProxy := strings.TrimSpace(diskCred.ProxyURL)
				proxyState := auth.ResolveAccountProxyState(req.Attributes, req.Metadata, nil, diskCred.ProxyURL)
				accountProxy := proxyState.StorageValue()
				diskCred.ProxyURL = accountProxy
				p.authMgr.SyncCachedProxyForCredential(req.AuthID, &diskCred, accountProxy)
				var toPersist *auth.Credential
				tokensUpdated := false
				if newer, okNewer := p.authMgr.PreferNewerCached(req.AuthID, diskCred, now); okNewer {
					newer.ProxyURL = accountProxy
					auth.ReconcileChatAgentFromAuthoritative(&newer, diskCred)
					if diskCred.OutpostID != "" {
						newer.OutpostID = diskCred.OutpostID
					} else if strings.TrimSpace(cfg.OutpostRegistrationURL) == "" {
						newer.OutpostID = ""
					}
					if diskCred.Email != "" && newer.Email == "" {
						newer.Email = diskCred.Email
					}
					if diskCred.ActorARN != "" && newer.ActorARN == "" {
						newer.ActorARN = diskCred.ActorARN
					}
					if diskCred.AWSAccountID != "" && newer.AWSAccountID == "" {
						newer.AWSAccountID = diskCred.AWSAccountID
					}
					toPersist = &newer
					tokensUpdated = true
				} else if latest, has := p.authMgr.GetLatestCached(req.AuthID); has && auth.SameAccountLineage(latest, diskCred) {
					merged := diskCred
					merged.ProxyURL = accountProxy
					changed := accountProxy != origDiskProxy
					diskEffID, _, _ := merged.EffectiveChatAgentID(cfg)
					latestEffID, _, _ := latest.EffectiveChatAgentID(cfg)
					if diskEffID == "" && latestEffID != "" && auth.CanInheritCachedChatAgent(merged.ChatAgentName, latest, merged.EffectiveAWSAccountID()) {
						merged.ChatAgentID = latest.ChatAgentID
						merged.ChatAgentName = latest.ChatAgentName
						changed = true
					}
					if merged.Email == "" && latest.Email != "" {
						merged.Email = latest.Email
						changed = true
					}
					if merged.ActorARN == "" && latest.ActorARN != "" {
						merged.ActorARN = latest.ActorARN
						changed = true
					}
					if merged.AWSAccountID == "" && latest.AWSAccountID != "" {
						merged.AWSAccountID = latest.AWSAccountID
						changed = true
					}
					if changed {
						toPersist = &merged
					}
				} else if accountProxy != origDiskProxy {
					merged := diskCred
					merged.ProxyURL = accountProxy
					toPersist = &merged
				}
				if toPersist != nil && p.authMgr.CanPersistCredentialSnapshot(req.AuthID, *toPersist) {
					if ad, errAD := auth.PatchAuthData(req.AuthID, req.StorageJSON, req.Attributes, req.Metadata, *toPersist, tokensUpdated); errAD == nil {
						resp.AuthUpdate = ad
					}
				}
			}
		}
	}
	return resp, nil
}
