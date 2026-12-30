package claude

import (
	"fmt"
	"strings"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/claudestream"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tools"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
)

func (a *turnAttempt) captureMetadata(frame transport.Frame) {
	if len(frame.Payload) == 0 && len(frame.Raw) == 0 {
		return
	}
	ft := strings.ToLower(strings.TrimSpace(frame.Type))
	switch ft {
	case "routing_decision", "acp_metadata", "message_start":
		if m := extractModelIDFromFrame(frame); m != "" {
			prev := a.metrics.ResolvedModel
			a.metrics.ResolvedModel = m
			if a.ts != nil && a.ts.exec != nil {
				a.ts.exec.recordObservedModel(a.ts.authID, a.ts.resolvedModel.AgentMode, m)
				if ft == "routing_decision" && m != prev {
					a.ts.exec.logInfo(fmt.Sprintf("routing_decision resolved_model=%s mode=%s thread=%s elapsed_ms=%d", m, a.ts.resolvedModel.AgentMode, a.plan.ThreadID, time.Since(a.metrics.StartTime).Milliseconds()), map[string]any{
						"resolved_model": m,
						"agent_mode":     a.ts.resolvedModel.AgentMode,
						"thread_id":      a.plan.ThreadID,
					})
				}
			}
			a.maybeUpdateRoutedBanner(m)
		}
	}
}

func extractModelIDFromFrame(frame transport.Frame) string {
	merged := make(map[string]any)
	mergeJSONObject(merged, frame.Raw, "payload")
	mergeJSONObject(merged, frame.Payload, "")
	return extractModelIDFromMap(merged, 0)
}

func extractModelIDFromMap(m map[string]any, depth int) string {
	if m == nil || depth > 2 {
		return ""
	}
	for _, k := range []string{
		"resolved_model_id",
		"resolvedModelId",
		"served_model_id",
		"servedModelId",
		"model_id",
		"modelId",
		"model",
	} {
		if s, ok := m[k].(string); ok {
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				return trimmed
			}
		}
	}
	for _, nested := range []string{"routing", "decision", "metadata", "data", "payload"} {
		if sub, ok := m[nested].(map[string]any); ok {
			if found := extractModelIDFromMap(sub, depth+1); found != "" {
				return found
			}
		}
	}
	return ""
}

func (a *turnAttempt) processUsageFrame(ev transport.InboundEvent) {
	if a.usageAcc == nil {
		a.usageAcc = claudestream.NewUsageAccumulator()
	}
	snap := a.usageAcc.Absorb(ev.Frame.Payload, ev.Frame.MessageID, extractModelIDFromFrame(ev.Frame))
	if snap.ResolvedModel != "" {
		a.metrics.ResolvedModel = snap.ResolvedModel
		if a.ts != nil && a.ts.exec != nil {
			a.ts.exec.recordObservedModel(a.ts.authID, a.ts.resolvedModel.AgentMode, snap.ResolvedModel)
		}
		a.maybeUpdateRoutedBanner(snap.ResolvedModel)
	}
	a.sawTurnUsage = true
	a.metrics.InputTokens = a.usageAcc.InputTokens
	a.metrics.OutputTokens = a.usageAcc.OutputTokens
	a.metrics.CacheRead = a.usageAcc.CacheRead
	a.metrics.CacheWrite = a.usageAcc.CacheWrite
	a.metrics.CostUSD = a.usageAcc.TotalCostUSD
	if snap.SkippedDuplicateStep {
		return
	}
	if a.sse != nil {
		a.sse.UpdateUsageSnapshot(snap.InputTokens, snap.OutputTokens, snap.CacheReadTokens, snap.CacheWriteTokens)
	}
}

func (a *turnAttempt) suppressOutboundThinking() bool {
	if a == nil || a.ts == nil || a.ts.parsed.Raw.Thinking == nil {
		return false
	}
	t := strings.ToLower(strings.TrimSpace(a.ts.parsed.Raw.Thinking.Type))
	d := strings.ToLower(strings.TrimSpace(a.ts.parsed.Raw.Thinking.Display))
	return t == "disabled" || d == "omitted"
}

func (a *turnAttempt) thinkingBannerAllowed() bool {
	if a == nil || a.ts == nil || !a.ts.cfg.ShowRoutedModelInThinking {
		return false
	}
	if a.suppressOutboundThinking() {
		return false
	}
	return true
}

func (a *turnAttempt) currentRoutedBannerInfo() (model string, exact bool) {
	if rm := strings.TrimSpace(a.metrics.ResolvedModel); rm != "" {
		return rm, true
	}
	if a.ts != nil && a.ts.exec != nil {
		if obs := strings.TrimSpace(a.ts.exec.getObservedModel(a.ts.authID, a.ts.resolvedModel.AgentMode)); obs != "" {
			return obs, false
		}
	}
	return "", false
}

func formatRoutedModelBanner(agentMode, thinkingEffort, routedModel string, exact bool) string {
	parts := make([]string, 0, 3)
	if m := strings.TrimSpace(agentMode); m != "" {
		parts = append(parts, "mode="+m)
	}
	if e := strings.TrimSpace(thinkingEffort); e != "" {
		parts = append(parts, "effort="+e)
	}
	if rm := strings.TrimSpace(routedModel); rm != "" {
		if exact {
			parts = append(parts, "routed="+rm)
		} else {
			parts = append(parts, "routed≈"+rm)
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return "[AWS Quick] " + strings.Join(parts, " · ")
}

func (a *turnAttempt) emitThinkingBannerIfNeeded(followedByThinking bool) error {
	if !a.thinkingBannerAllowed() || a.sse == nil || a.sse.HasRoutedBanner() {
		return nil
	}
	if !followedByThinking && strings.EqualFold(strings.TrimSpace(a.ts.thinkingEffort), "off") {
		return nil
	}
	model, exact := a.currentRoutedBannerInfo()
	banner := formatRoutedModelBanner(a.ts.resolvedModel.AgentMode, a.ts.thinkingEffort, model, exact)
	if banner == "" {
		return nil
	}
	a.sse.MarkRoutedBanner(banner, model, exact)
	if followedByThinking {
		return a.sse.EmitThinking(banner + "\n\n")
	}
	return a.sse.EmitThinking(banner)
}

func (a *turnAttempt) maybeUpdateRoutedBanner(confirmedModel string) {
	confirmed := strings.TrimSpace(confirmedModel)
	if confirmed == "" || !a.thinkingBannerAllowed() || a.sse == nil || !a.sse.HasRoutedBanner() {
		return
	}
	if a.sse.RoutedBannerExact() && a.sse.RoutedBannerModel() == confirmed {
		return
	}
	newBanner := formatRoutedModelBanner(a.ts.resolvedModel.AgentMode, a.ts.thinkingEffort, confirmed, true)
	if a.sse.ReplaceBufferedRoutedBanner(a.sse.RoutedBannerLine(), newBanner, confirmed) {
		return
	}
	if a.sse.HasCommittedTextOrTool() || !a.sse.IsThinkingOpen() {
		return
	}
	prev := a.sse.RoutedBannerModel()
	a.sse.MarkRoutedBanner(newBanner, confirmed, true)
	if prev == confirmed {
		return
	}
	note := "\n[AWS Quick] routed=" + confirmed
	if prev != "" {
		note = "\n[AWS Quick] actual routed=" + confirmed
	}
	_ = a.sse.EmitThinking(note)
}

func (a *turnAttempt) emitThinking(delta string) error {
	if delta == "" || a.suppressOutboundThinking() {
		return nil
	}
	if err := a.emitThinkingBannerIfNeeded(true); err != nil {
		return err
	}
	return a.sse.EmitThinking(delta)
}

func (a *turnAttempt) emitText(delta string) error {
	if delta == "" {
		return nil
	}
	if err := a.emitThinkingBannerIfNeeded(false); err != nil {
		return err
	}
	return a.sse.EmitText(delta)
}

func (a *turnAttempt) emitToolUse(call tools.ParsedToolCall) error {
	if err := a.emitThinkingBannerIfNeeded(false); err != nil {
		return err
	}
	return a.sse.EmitToolUse(call)
}

func (a *turnAttempt) hasCommittedTextOrTool() bool {
	return a != nil && a.sse != nil && a.sse.HasCommittedTextOrTool()
}
