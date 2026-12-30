package claude

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickapi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tasklane"
)

func (e *Executor) ensureTaskLaneAnchor(
	ctx context.Context,
	cfg config.Config,
	authID string,
	cred *auth.Credential,
	proxyURL string,
	outpostID string,
	anchorEffort string,
) (tasklane.EnsuredAnchor, error) {
	if e == nil || e.anchorMgr == nil {
		return tasklane.EnsuredAnchor{}, abi.NewError(abi.ErrorCodePluginError, "task lane anchor manager unavailable", http.StatusInternalServerError)
	}
	target := quickapi.Target{
		TenantURL:    cred.EffectiveTenantURL(cfg),
		BearerToken:  firstNonEmptyStr(cred.PreferredAIDPToken(), cred.AccessToken),
		ProxyURL:     proxyURL,
		IsGateway:    cred.IsGateway(),
		AWSAccountID: cred.EffectiveAWSAccountID(),
		OutpostID:    outpostID,
	}
	ensured, err := e.anchorMgr.EnsureAnchor(ctx, cfg, authID, target, anchorEffort)
	if err != nil && cred.RefreshToken != "" && e.authMgr != nil && isTaskLaneAuthErr(err) {
		if refreshed, rErr := e.authMgr.RefreshCredentialAfter401(ctx, authID, *cred, proxyURL); rErr == nil {
			*cred = refreshed
			target.TenantURL = cred.EffectiveTenantURL(cfg)
			target.BearerToken = firstNonEmptyStr(cred.PreferredAIDPToken(), cred.AccessToken)
			ensured, err = e.anchorMgr.EnsureAnchor(ctx, cfg, authID, target, anchorEffort)
		}
	}
	return ensured, err
}

func isTaskLaneAuthErr(err error) bool {
	if err == nil {
		return false
	}
	if ae := abi.AsError(err); ae != nil && (ae.Code == abi.ErrorCodeUnauthorized || ae.HTTPStatus == http.StatusUnauthorized) {
		return true
	}
	lc := strings.ToLower(err.Error())
	return strings.Contains(lc, "401") ||
		strings.Contains(lc, "unauthorized") ||
		strings.Contains(lc, "unauthenticated") ||
		strings.Contains(lc, "token expired") ||
		strings.Contains(lc, "invalid_token")
}

func isImplicitAdaptiveOmittedThinking(parsed ParsedRequest) bool {
	if parsed.Raw.Thinking == nil {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(parsed.Raw.Thinking.Type), "adaptive") {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(parsed.Raw.Thinking.Display), "omitted") {
		return false
	}
	return parsed.Raw.OutputConfig == nil || normalizeEffort(parsed.Raw.OutputConfig.Effort) == ""
}

func (ts *turnSession) sessionReuseEnabled() bool {
	if ts == nil {
		return false
	}
	if ts.isTaskLane {
		return ts.cfg.TaskLaneStateful
	}
	return ts.cfg.SessionReuse
}

func (ts *turnSession) sessionIncognitoEnabled() bool {
	if ts == nil || ts.isTaskLane {
		return false
	}
	return ts.cfg.Incognito
}

func (ts *turnSession) threadIDGen() func() string {
	if ts == nil || !ts.isTaskLane || strings.TrimSpace(ts.taskAnchorID) == "" {
		return nil
	}
	anchorID := strings.TrimSpace(ts.taskAnchorID)
	return func() string {
		return tasklane.BuildThreadID(anchorID)
	}
}

func (ts *turnSession) prepareSessionPlan() session.AcquirePlan {
	opts := session.PrepareOptions{
		SessionReuse:      ts.sessionReuseEnabled(),
		ConfigIncognito:   ts.sessionIncognitoEnabled(),
		ToolsHash:         ts.toolsHash,
		SystemHash:        ts.systemHash,
		ThreadIDGen:       ts.threadIDGen(),
		DisableEditBranch: ts.isTaskLane,
	}
	if ts.isTaskLane {
		if ts.cfg.TaskLaneIdleTTLSeconds > 0 {
			opts.IdleTTL = time.Duration(ts.cfg.TaskLaneIdleTTLSeconds) * time.Second
		}
		opts.ToolSpecEvery = ts.cfg.TaskLaneToolSpecEvery
		opts.MaxTurnsPerThread = 200
	}
	return ts.exec.sessionMgr.PrepareTurnWithOptions(ts.sessKey, ts.parsed.CanonicalSlice(), opts)
}

func (ts *turnSession) resetSessionPlan() session.AcquirePlan {
	return ts.exec.sessionMgr.ResetForNewSessionWithGen(
		ts.sessKey,
		ts.sessionReuseEnabled(),
		ts.sessionIncognitoEnabled(),
		ts.threadIDGen(),
	)
}

func (ts *turnSession) recoverMissingTaskAnchor(ctx context.Context) session.AcquirePlan {
	if ts.exec.anchorMgr != nil {
		ts.exec.anchorMgr.ForgetAccount(ts.authID)
	}
	ensured, err := ts.exec.ensureTaskLaneAnchor(ctx, ts.cfg, ts.authID, &ts.cred, ts.proxyURL, ts.effectiveOutpostID(), ts.taskAnchorEffort)
	if err == nil && strings.TrimSpace(ensured.AgentID) != "" {
		ts.taskAnchorID = ensured.AgentID
		// Keep ts.sessKey unchanged (`task:<effort>:<scopedSessConvKey>`) so the already-held
		// AcquireTurnLock remains valid and Turn N+1 matches this exact session key.
		ts.exec.logInfo("re-provisioned missing task_lane anchor", map[string]any{
			"auth_id":   ts.authID,
			"anchor_id": ensured.AgentID,
			"effort":    ts.taskAnchorEffort,
		})
		return ts.resetSessionPlan()
	}
	// Graceful degradation: fall back to standard cloud smart lane for this single turn without
	// mutating unlocked standard-lane sessionMgr state (keep held task sessKey and drop after turn).
	errMsg := "anchor recovery failed"
	if err != nil {
		errMsg = abi.RedactText(err.Error())
	}
	ts.exec.logWarn("task_lane anchor recovery failed; falling back to standard smart cloud lane err="+errMsg, map[string]any{
		"auth_id": ts.authID,
	})
	ts.isTaskLane = false
	ts.taskAnchorID = ""
	ts.syncEffectiveAgentFromCred()
	plan := ts.resetSessionPlan()
	plan.ShouldDeleteAfterTurn = true
	return plan
}
