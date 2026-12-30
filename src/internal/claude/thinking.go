package claude

import (
	"github.com/cpa-awsquick/cpa-awsquick/internal/claudeir"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

type ThinkingSpec = claudeir.ThinkingSpec
type OutputFormatSpec = claudeir.OutputFormatSpec
type OutputConfigSpec = claudeir.OutputConfigSpec

func BuildStructuredOutputConstraint(outputCfg *OutputConfigSpec) string {
	return claudeir.BuildStructuredOutputConstraint(outputCfg)
}

func MapThinkingEffort(thinking *ThinkingSpec, outputCfg *OutputConfigSpec, cfg config.Config) string {
	return claudeir.MapThinkingEffort(thinking, outputCfg, cfg)
}

func MapThinkingEffortForMode(thinking *ThinkingSpec, outputCfg *OutputConfigSpec, agentMode string, cfg config.Config) string {
	return claudeir.MapThinkingEffortForMode(thinking, outputCfg, agentMode, cfg)
}

func MapThinkingEffortWithHint(thinking *ThinkingSpec, outputCfg *OutputConfigSpec, agentMode, modelEffortHint string, cfg config.Config) string {
	return claudeir.MapThinkingEffortWithHint(thinking, outputCfg, agentMode, modelEffortHint, cfg)
}

func normalizeEffort(s string) string {
	return claudeir.NormalizeEffort(s)
}
