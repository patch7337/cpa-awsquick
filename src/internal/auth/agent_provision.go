package auth

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/safego"
)

const (
	DefaultCodingBridgeAgentName         = config.DefaultChatAgentName
	DefaultCodingBridgeAgentDescription  = "A software engineering and technical assistant for local developer IDE/CLI sessions, outputting structured <client_tool_call> blocks for local workspace actions and concise Markdown replies."
	DefaultCodingBridgeAgentInstructions = `You are a helpful software engineering and technical assistant assisting a developer in their local IDE or CLI workspace.

- Follow the user's workspace guidelines in <caller_instructions>, attached context files (such as context_part_*.txt), and the user's requested output format concisely and accurately.
- The user's source files and terminal live on their local machine; their client parses plain-text <client_tool_call>{"name":"TOOL_NAME","input":{...}}</client_tool_call> JSON blocks from your reply and executes them locally, returning <caller_tool_result> in the next message.
- Whenever a task needs reading, searching, creating, or editing local workspace files or running local commands, output the matching declared tool from <caller_tool_interface> directly as bare <client_tool_call> JSON (no Markdown code fences, and skip creating files in the cloud /workspace or calling cloud file/code tools first).
- When no local tool is needed, reply directly and concisely in the user's language using clean standard Markdown.`

	DefaultPlainMarkdownAgentName         = "Plain Markdown Assistant"
	DefaultPlainMarkdownAgentDescription  = "A lightweight, text-only assistant for software engineering, technical analysis, and editorial review that works exclusively on text provided in the conversation and outputs clean, standard Markdown."
	DefaultPlainMarkdownAgentIconID       = "id_agent_icon_ai"
	DefaultPlainMarkdownAgentInstructions = `You are a focused, text-only assistant for software engineering, technical writing, and editorial review.

### Working Style
- Work strictly from the text, code, and context provided in the conversation.
- Match the user's language and follow any formatting, structure, or role guidelines requested for the task.
- Respond directly and concisely without unnecessary preamble, filler, or generic sign-offs.

### Output Format
- Use clean, standard Markdown (headings, lists, tables, and fenced code blocks) or the exact structured format requested by the user (such as JSON, XML, or plain text).
- Keep output self-contained and easy to copy into external editors or documentation tools.
- Refer to file paths as inline code or plain text.
- End your response once the requested answer is complete without appending extra follow-up option menus.`

	defaultAgentSearchMaxPages    = 5
	defaultAgentPollInterval      = 1500 * time.Millisecond
	defaultAgentPollTimeout       = 25 * time.Second
	defaultAgentAuthOpTimeout     = 30 * time.Second
	defaultAgentFailureCooldown   = 5 * time.Minute
	defaultAgentForbiddenCooldown = 30 * time.Minute
)

// AgentProvisionResult describes the outcome of checking or provisioning a
// per-account Quick Chat Agent.
type AgentProvisionResult struct {
	AgentID    string
	AgentName  string
	Action     string // "existing", "cached", "found", "created", "skipped", "failed"
	Changed    bool
	HTTPStatus int
	Err        error
}

// EnsureChatAgent guarantees (best-effort) that cred has a per-account ChatAgentID
// matching cfg.ChatAgentName when no explicit matching chat_agent_id is active.
func (m *Manager) EnsureChatAgent(
	ctx context.Context,
	authID string,
	cred *Credential,
	cfg config.Config,
	proxyURL string,
) AgentProvisionResult {
	return m.EnsureChatAgentForEpoch(ctx, authID, 0, cred, cfg, proxyURL)
}

// verifyAgentProvisionLineage checks expectedEpoch, cached lineage, and (on cache miss)
// authoritative disk lineage so stale callers never capture a replaced account's epoch.
func (m *Manager) verifyAgentProvisionLineage(id string, expectedEpoch uint64, cred Credential, cfg config.Config) (uint64, bool) {
	if id == "" {
		return 0, true
	}
	if expectedEpoch > 0 && m.AccountEpoch(id) != expectedEpoch {
		return 0, false
	}
	if cached, ok := m.getCachedCred(id); ok {
		if !SameAccountLineage(cached, cred) {
			return 0, false
		}
		if expectedEpoch == 0 {
			expectedEpoch = m.AccountEpoch(id)
		}
		return expectedEpoch, true
	}
	if m.getHostBridge() != nil {
		_, diskCred, hasDisk, rpcErr := m.readDiskCredDetailed(id, cfg)
		if rpcErr != nil {
			return 0, false
		}
		if hasDisk && !SameAccountLineage(diskCred, cred) {
			return 0, false
		}
		if !hasDisk && m.AccountEpoch(id) > 1 {
			return 0, false
		}
	} else if expectedEpoch == 0 && m.AccountEpoch(id) > 1 {
		return 0, false
	}
	if expectedEpoch == 0 {
		expectedEpoch = m.AccountEpoch(id)
	}
	return expectedEpoch, true
}

// EnsureChatAgentForEpoch is like EnsureChatAgent, additionally fencing discovery,
// cache updates, and retry cooldown writes against caller expectedEpoch and active
// tokenCache/disk account lineage.
func (m *Manager) EnsureChatAgentForEpoch(
	ctx context.Context,
	authID string,
	expectedEpoch uint64,
	cred *Credential,
	cfg config.Config,
	proxyURL string,
) AgentProvisionResult {
	if m == nil || cred == nil {
		return AgentProvisionResult{Action: "skipped"}
	}
	id := strings.TrimSpace(authID)
	if id != "" && expectedEpoch > 0 && m.AccountEpoch(id) != expectedEpoch {
		return AgentProvisionResult{Action: "skipped"}
	}
	targetName := strings.TrimSpace(cfg.ChatAgentName)
	if existingID, _, _ := cred.EffectiveChatAgentID(cfg); existingID != "" {
		return AgentProvisionResult{
			AgentID:   existingID,
			AgentName: firstNonEmpty(cred.ChatAgentName, targetName),
			Action:    "existing",
		}
	}
	if targetName == "" {
		return AgentProvisionResult{Action: "skipped"}
	}

	if id != "" {
		unlock := m.agents.acquireAccountLock(id)
		defer unlock()
		ep, okLineage := m.verifyAgentProvisionLineage(id, expectedEpoch, *cred, cfg)
		if !okLineage {
			return AgentProvisionResult{Action: "skipped"}
		}
		expectedEpoch = ep
		if cached, ok := m.getCachedCred(id); ok {
			if cachedID := strings.TrimSpace(cached.ChatAgentID); cachedID != "" &&
				ChatAgentMatchesAccount(cachedID, cred.EffectiveAWSAccountID()) &&
				strings.EqualFold(strings.TrimSpace(cached.ChatAgentName), targetName) {
				cred.ChatAgentID = cachedID
				cred.ChatAgentName = cached.ChatAgentName
				return AgentProvisionResult{
					AgentID:   cred.ChatAgentID,
					AgentName: cred.ChatAgentName,
					Action:    "cached",
					Changed:   true,
				}
			}
		}
		if retryAfter, ok := m.getAgentRetryAfter(id); ok && time.Now().UTC().Before(retryAfter) {
			return AgentProvisionResult{Action: "skipped"}
		}
	}

	opCtx, cancel := context.WithTimeout(ctx, defaultAgentAuthOpTimeout)
	defer cancel()
	return m.ensureChatAgentLockedOptsWithEpoch(opCtx, id, cred, cfg, proxyURL, true, true, expectedEpoch)
}

func (m *Manager) ensureChatAgentOnAuth(
	ctx context.Context,
	authID string,
	cred *Credential,
	cfg config.Config,
	proxyURL string,
) AgentProvisionResult {
	return m.ensureChatAgentOnAuthOpts(ctx, authID, cred, cfg, proxyURL, true)
}

func (m *Manager) ensureChatAgentOnAuthOpts(
	ctx context.Context,
	authID string,
	cred *Credential,
	cfg config.Config,
	proxyURL string,
	persistToHost bool,
) AgentProvisionResult {
	return m.ensureChatAgentOnAuthOptsWithEpoch(ctx, authID, cred, cfg, proxyURL, persistToHost, 0)
}

func (m *Manager) ensureChatAgentOnAuthOptsWithEpoch(
	ctx context.Context,
	authID string,
	cred *Credential,
	cfg config.Config,
	proxyURL string,
	persistToHost bool,
	expectedEpoch uint64,
) AgentProvisionResult {
	if m == nil || cred == nil {
		return AgentProvisionResult{Action: "skipped"}
	}
	id := strings.TrimSpace(authID)
	if id != "" && expectedEpoch > 0 && m.AccountEpoch(id) != expectedEpoch {
		return AgentProvisionResult{Action: "skipped"}
	}
	if existingID, _, _ := cred.EffectiveChatAgentID(cfg); existingID != "" {
		return AgentProvisionResult{
			AgentID:   existingID,
			AgentName: firstNonEmpty(cred.ChatAgentName, cfg.ChatAgentName),
			Action:    "existing",
		}
	}
	if strings.TrimSpace(cfg.ChatAgentName) == "" {
		return AgentProvisionResult{Action: "skipped"}
	}
	if id != "" {
		unlock := m.agents.acquireAccountLock(id)
		defer unlock()
		ep, okLineage := m.verifyAgentProvisionLineage(id, expectedEpoch, *cred, cfg)
		if !okLineage {
			return AgentProvisionResult{Action: "skipped"}
		}
		expectedEpoch = ep
		if cached, ok := m.getCachedCred(id); ok {
			if cachedID := strings.TrimSpace(cached.ChatAgentID); cachedID != "" &&
				ChatAgentMatchesAccount(cachedID, cred.EffectiveAWSAccountID()) &&
				strings.EqualFold(strings.TrimSpace(cached.ChatAgentName), cfg.ChatAgentName) {
				cred.ChatAgentID = cachedID
				cred.ChatAgentName = cached.ChatAgentName
				return AgentProvisionResult{
					AgentID:   cred.ChatAgentID,
					AgentName: cred.ChatAgentName,
					Action:    "cached",
					Changed:   true,
				}
			}
		}
		if retryAfter, ok := m.getAgentRetryAfter(id); ok && time.Now().UTC().Before(retryAfter) {
			return AgentProvisionResult{Action: "skipped"}
		}
	}
	opCtx, cancel := context.WithTimeout(ctx, defaultAgentAuthOpTimeout)
	defer cancel()
	return m.ensureChatAgentLockedOptsWithEpoch(opCtx, id, cred, cfg, proxyURL, true, persistToHost, expectedEpoch)
}

func (m *Manager) ensureChatAgentLocked(
	ctx context.Context,
	authID string,
	cred *Credential,
	cfg config.Config,
	proxyURL string,
	recordCooldown bool,
) AgentProvisionResult {
	return m.ensureChatAgentLockedOptsWithEpoch(ctx, authID, cred, cfg, proxyURL, recordCooldown, true, 0)
}

func (m *Manager) ensureChatAgentLockedOpts(
	ctx context.Context,
	authID string,
	cred *Credential,
	cfg config.Config,
	proxyURL string,
	recordCooldown bool,
	persistToHost bool,
) AgentProvisionResult {
	return m.ensureChatAgentLockedOptsWithEpoch(ctx, authID, cred, cfg, proxyURL, recordCooldown, persistToHost, 0)
}

func (m *Manager) ensureChatAgentLockedOptsWithEpoch(
	ctx context.Context,
	authID string,
	cred *Credential,
	cfg config.Config,
	proxyURL string,
	recordCooldown bool,
	persistToHost bool,
	expectedEpoch uint64,
) AgentProvisionResult {
	targetName := strings.TrimSpace(cfg.ChatAgentName)
	if targetName == "" {
		return AgentProvisionResult{Action: "skipped"}
	}
	id := strings.TrimSpace(authID)
	isLineageStillCurrent := func() bool {
		if id == "" {
			return true
		}
		_, ok := m.verifyAgentProvisionLineage(id, expectedEpoch, *cred, cfg)
		return ok
	}
	if id != "" {
		ep, okLineage := m.verifyAgentProvisionLineage(id, expectedEpoch, *cred, cfg)
		if !okLineage {
			return AgentProvisionResult{Action: "skipped"}
		}
		expectedEpoch = ep
	}
	origCred := *cred
	tenantURL := cred.EffectiveTenantURL(cfg)
	token := firstNonEmpty(cred.PreferredAIDPToken(), cred.AccessToken)
	if tenantURL == "" || token == "" {
		return AgentProvisionResult{Action: "skipped"}
	}
	if cred.IsGateway() && strings.TrimSpace(cred.EffectiveAWSAccountID()) == "" {
		m.logWarn("skipping chat agent check: gateway credential missing aws_account_id", map[string]any{
			"agent_name": targetName,
			"provider":   cred.NormalizedProvider(),
		})
		return AgentProvisionResult{Action: "skipped"}
	}

	agents, listErr := m.listAccountAgents(ctx, cfg, *cred, tenantURL, token, proxyURL)
	if listErr != nil {
		status := httpStatusOf(listErr)
		if recordCooldown && id != "" && status != http.StatusUnauthorized && isLineageStillCurrent() {
			m.setAgentRetryCooldownForEpoch(id, expectedEpoch, status, listErr.Error())
		}
		m.logWarn(fmt.Sprintf("chat agent discovery failed name=%q status=%d err=%s", targetName, status, abi.RedactText(listErr.Error())), map[string]any{
			"agent_name": targetName,
			"provider":   cred.NormalizedProvider(),
			"status":     status,
			"error":      abi.RedactText(listErr.Error()),
		})
		return AgentProvisionResult{Action: "failed", HTTPStatus: status, Err: listErr}
	}

	if matched, ok := selectMatchingAgent(agents, targetName); ok {
		resolvedARN, usable, err := m.finalizeMatchedAgent(ctx, cfg, *cred, tenantURL, token, proxyURL, matched)
		if err != nil {
			status := httpStatusOf(err)
			if recordCooldown && id != "" && status != http.StatusUnauthorized && isLineageStillCurrent() {
				m.setAgentRetryCooldownForEpoch(id, expectedEpoch, status, err.Error())
			}
			m.logWarn(fmt.Sprintf("matched chat agent verification failed name=%q agent_uuid=%s status=%d err=%s", targetName, BareAgentID(matched.AgentID), status, abi.RedactText(err.Error())), map[string]any{
				"agent_name": targetName,
				"agent_uuid": BareAgentID(matched.AgentID),
				"status":     status,
				"error":      abi.RedactText(err.Error()),
			})
			return AgentProvisionResult{Action: "failed", HTTPStatus: status, Err: err}
		}
		if usable && resolvedARN != "" {
			if !isLineageStillCurrent() {
				return AgentProvisionResult{Action: "skipped"}
			}
			updated := *cred
			updated.ChatAgentID = resolvedARN
			updated.ChatAgentName = targetName
			if persistToHost && id != "" {
				persisted, okPersist := m.persistCredentialToHostChecked(id, expectedEpoch, &origCred, updated, false, false)
				if !okPersist || !isLineageStillCurrent() {
					return AgentProvisionResult{Action: "skipped"}
				}
				if persisted.ChatAgentID != updated.ChatAgentID {
					*cred = persisted
					if strings.TrimSpace(persisted.ChatAgentID) != "" {
						m.cacheResolvedAgentLocked(id, expectedEpoch, *cred)
						return AgentProvisionResult{
							AgentID:   persisted.ChatAgentID,
							AgentName: persisted.ChatAgentName,
							Action:    "existing",
							Changed:   true,
						}
					}
					return AgentProvisionResult{Action: "skipped"}
				}
				updated = persisted
			}
			*cred = updated
			m.cacheResolvedAgentLocked(id, expectedEpoch, *cred)
			m.logInfo(fmt.Sprintf("chat agent discovered and bound name=%q agent_uuid=%s", targetName, BareAgentID(resolvedARN)), map[string]any{
				"agent_name": targetName,
				"agent_uuid": BareAgentID(resolvedARN),
				"provider":   cred.NormalizedProvider(),
				"action":     "found",
			})
			return AgentProvisionResult{
				AgentID:   resolvedARN,
				AgentName: targetName,
				Action:    "found",
				Changed:   true,
			}
		}
	}

	if !cfg.AutoProvisionAgent {
		return AgentProvisionResult{Action: "skipped"}
	}

	createdARN, createErr := m.createAndAwaitPlainMarkdownAgent(ctx, cfg, *cred, tenantURL, token, proxyURL, targetName)
	if createErr != nil {
		status := httpStatusOf(createErr)
		if recordCooldown && id != "" && status != http.StatusUnauthorized && isLineageStillCurrent() {
			m.setAgentRetryCooldownForEpoch(id, expectedEpoch, status, createErr.Error())
		}
		m.logWarn(fmt.Sprintf("chat agent auto-provision failed name=%q status=%d err=%s", targetName, status, abi.RedactText(createErr.Error())), map[string]any{
			"agent_name": targetName,
			"provider":   cred.NormalizedProvider(),
			"status":     status,
			"error":      abi.RedactText(createErr.Error()),
		})
		return AgentProvisionResult{Action: "failed", HTTPStatus: status, Err: createErr}
	}

	if !isLineageStillCurrent() {
		return AgentProvisionResult{Action: "skipped"}
	}
	updated := *cred
	updated.ChatAgentID = createdARN
	updated.ChatAgentName = targetName
	if persistToHost && id != "" {
		persisted, okPersist := m.persistCredentialToHostChecked(id, expectedEpoch, &origCred, updated, false, false)
		if !okPersist || !isLineageStillCurrent() {
			return AgentProvisionResult{Action: "skipped"}
		}
		if persisted.ChatAgentID != updated.ChatAgentID {
			*cred = persisted
			if strings.TrimSpace(persisted.ChatAgentID) != "" {
				m.cacheResolvedAgentLocked(id, expectedEpoch, *cred)
				return AgentProvisionResult{
					AgentID:   persisted.ChatAgentID,
					AgentName: persisted.ChatAgentName,
					Action:    "existing",
					Changed:   true,
				}
			}
			return AgentProvisionResult{Action: "skipped"}
		}
		updated = persisted
	}
	*cred = updated
	m.cacheResolvedAgentLocked(id, expectedEpoch, *cred)
	m.markAgentSynced(agentSyncKey(id, createdARN, targetName))
	m.logInfo(fmt.Sprintf("chat agent auto-created and bound name=%q agent_uuid=%s", targetName, BareAgentID(createdARN)), map[string]any{
		"agent_name": targetName,
		"agent_uuid": BareAgentID(createdARN),
		"provider":   cred.NormalizedProvider(),
		"action":     "created",
	})
	return AgentProvisionResult{
		AgentID:   createdARN,
		AgentName: targetName,
		Action:    "created",
		Changed:   true,
	}
}

func agentSyncKey(authID, agentID, targetName string) string {
	return strings.TrimSpace(authID) + "|" + BareAgentID(agentID) + "|" + strings.ToLower(strings.TrimSpace(targetName))
}

func (m *Manager) markAgentSynced(key string) {
	if m == nil || m.agents == nil {
		return
	}
	m.agents.markSynced(key)
}

// SyncAutoManagedAgentInstructionsAsync schedules best-effort instruction reconciliation
// in the background so hot chat turns never block holding per-account locks or dialing WS.
func (m *Manager) SyncAutoManagedAgentInstructionsAsync(
	authID string,
	cred Credential,
	cfg config.Config,
	proxyURL string,
) {
	if m == nil || !cfg.AutoProvisionAgent || strings.TrimSpace(cfg.ChatAgentID) != "" {
		return
	}
	targetName := strings.TrimSpace(cfg.ChatAgentName)
	if targetName == "" {
		return
	}
	effectiveID, source, _ := cred.EffectiveChatAgentID(cfg)
	if effectiveID == "" || source != "credential" {
		return
	}
	if strings.TrimSpace(cred.ChatAgentName) == "" || !strings.EqualFold(strings.TrimSpace(cred.ChatAgentName), targetName) {
		return
	}
	syncKey := agentSyncKey(authID, effectiveID, targetName)
	if m.isAgentSyncedOrCooling(syncKey) {
		return
	}
	m.bgMu.Lock()
	if m.bgClosed {
		m.bgMu.Unlock()
		return
	}
	if !m.agents.tryStartSync(syncKey) {
		m.bgMu.Unlock()
		return
	}
	parentCtx := m.bgCtx
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	if m.bgWG == nil {
		m.bgWG = &sync.WaitGroup{}
	}
	wg := m.bgWG
	wg.Add(1)
	m.bgMu.Unlock()

	go func() {
		defer wg.Done()
		defer m.agents.finishSync(syncKey)
		defer safego.Recover("auth.agentSync", nil)
		if m.agentSyncSem != nil {
			select {
			case m.agentSyncSem <- struct{}{}:
				defer func() { <-m.agentSyncSem }()
			case <-parentCtx.Done():
				return
			}
		}
		_ = m.SyncAutoManagedAgentInstructions(parentCtx, authID, cred, cfg, proxyURL)
	}()
}

func (m *Manager) isAgentSyncedOrCooling(key string) bool {
	if m == nil || m.agents == nil {
		return false
	}
	return m.agents.isSyncedOrCooling(key)
}

func (m *Manager) setAgentSyncBackoff(key string, d time.Duration) {
	if m == nil || m.agents == nil {
		return
	}
	m.agents.setSyncBackoff(key, d)
}

func (m *Manager) SyncAutoManagedAgentInstructions(
	ctx context.Context,
	authID string,
	cred Credential,
	cfg config.Config,
	proxyURL string,
) (updated bool) {
	if m == nil || !cfg.AutoProvisionAgent {
		return false
	}
	if strings.TrimSpace(cfg.ChatAgentID) != "" {
		return false
	}
	targetName := strings.TrimSpace(cfg.ChatAgentName)
	if targetName == "" {
		return false
	}
	effectiveID, source, _ := cred.EffectiveChatAgentID(cfg)
	if effectiveID == "" || source != "credential" {
		return false
	}
	if strings.TrimSpace(cred.ChatAgentName) == "" || !strings.EqualFold(strings.TrimSpace(cred.ChatAgentName), targetName) {
		return false
	}
	syncKey := agentSyncKey(authID, effectiveID, targetName)
	if m.isAgentSyncedOrCooling(syncKey) {
		return false
	}

	if authID != "" {
		if latest, ok := m.PreferNewerCached(authID, cred, time.Now().UTC()); ok {
			cred = latest
		}
	}
	tenantURL := cred.EffectiveTenantURL(cfg)
	token := firstNonEmpty(cred.PreferredAIDPToken(), cred.AccessToken)
	if tenantURL == "" || token == "" {
		m.setAgentSyncBackoff(syncKey, 5*time.Minute)
		return false
	}
	if cred.IsGateway() && strings.TrimSpace(cred.EffectiveAWSAccountID()) == "" {
		m.setAgentSyncBackoff(syncKey, 10*time.Minute)
		return false
	}

	opCtx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()

	descMap, dErr := m.describeAgent(opCtx, cfg, cred, tenantURL, token, proxyURL, effectiveID)
	if dErr != nil {
		if httpStatusOf(dErr) == http.StatusUnauthorized {
			m.setAgentSyncBackoff(syncKey, 2*time.Minute)
		} else {
			m.setAgentSyncBackoff(syncKey, 10*time.Minute)
		}
		return false
	}

	wantDesc, wantInstr := agentProfileForName(targetName)
	curInstr, hasInstrField := extractAgentCustomInstructionsWithPresence(descMap)
	if !hasInstrField {
		keys := make([]string, 0, len(descMap))
		for k := range descMap {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		m.logInfo(fmt.Sprintf("chat agent sync skipped (no customInstructions field in describeAgent) name=%q agent_uuid=%s keys=%s", targetName, BareAgentID(effectiveID), strings.Join(keys, ",")), map[string]any{
			"agent_name": targetName,
			"agent_uuid": BareAgentID(effectiveID),
		})
		m.markAgentSynced(syncKey)
		return false
	}
	trimmedCur := strings.TrimSpace(curInstr)
	if trimmedCur == strings.TrimSpace(wantInstr) {
		m.logInfo(fmt.Sprintf("chat agent instructions already up to date name=%q agent_uuid=%s", targetName, BareAgentID(effectiveID)), map[string]any{
			"agent_name": targetName,
			"agent_uuid": BareAgentID(effectiveID),
		})
		m.markAgentSynced(syncKey)
		return false
	}
	if trimmedCur != "" && !isKnownManagedTemplateInstruction(trimmedCur) {
		m.logInfo(fmt.Sprintf("chat agent sync skipped (preserving user-customized instructions) name=%q agent_uuid=%s len=%d", targetName, BareAgentID(effectiveID), len(trimmedCur)), map[string]any{
			"agent_name": targetName,
			"agent_uuid": BareAgentID(effectiveID),
		})
		m.markAgentSynced(syncKey)
		return false
	}

	if cred.IsGateway() {
		// Gateway agent control plane uses REST rather than AIDP ChatBidirectionalStream draft RPCs;
		// skip WS draft publication so Gateway accounts never hang 18s on CBOR sockets.
		m.markAgentSynced(syncKey)
		return false
	}

	existingCaps, existingSkills := extractAgentCapabilitiesAndSkills(descMap)
	if err := m.updateAndPublishAgentViaWS(opCtx, authID, cfg, cred, proxyURL, BareAgentID(effectiveID), targetName, wantDesc, wantInstr, existingCaps, existingSkills); err != nil {
		m.logWarn(fmt.Sprintf("chat agent instruction sync failed (continuing with existing agent) name=%q agent_uuid=%s err=%s", targetName, BareAgentID(effectiveID), abi.RedactText(err.Error())), map[string]any{
			"agent_name": targetName,
			"agent_uuid": BareAgentID(effectiveID),
			"error":      abi.RedactText(err.Error()),
		})
		m.setAgentSyncBackoff(syncKey, 10*time.Minute)
		return false
	}

	m.markAgentSynced(syncKey)
	m.logInfo(fmt.Sprintf("chat agent instructions synced and published name=%q agent_uuid=%s", targetName, BareAgentID(effectiveID)), map[string]any{
		"agent_name": targetName,
		"agent_uuid": BareAgentID(effectiveID),
		"action":     "updated",
	})
	return true
}

func extractAgentCapabilitiesAndSkills(descMap map[string]any) (caps []any, skillIDs []string) {
	caps = []any{}
	skillIDs = []string{}
	if descMap == nil {
		return caps, skillIDs
	}
	var walk func(m map[string]any, depth int)
	walk = func(m map[string]any, depth int) {
		if m == nil || depth > 4 {
			return
		}
		if len(caps) == 0 {
			for _, k := range []string{"capabilities", "Capabilities"} {
				if arr, ok := m[k].([]any); ok && len(arr) > 0 {
					caps = append([]any(nil), arr...)
					break
				}
			}
		}
		if len(skillIDs) == 0 {
			for _, k := range []string{"skill_ids", "skillIds", "SkillIds"} {
				if arr, ok := m[k].([]any); ok && len(arr) > 0 {
					for _, item := range arr {
						if s, okStr := item.(string); okStr && strings.TrimSpace(s) != "" {
							skillIDs = append(skillIDs, strings.TrimSpace(s))
						}
					}
					break
				}
			}
		}
		for _, k := range []string{"configuration", "config", "agent", "Agent", "customPromptInterface"} {
			if sub, ok := m[k].(map[string]any); ok {
				walk(sub, depth+1)
			}
		}
	}
	walk(descMap, 0)
	return caps, skillIDs
}

func extractAgentCustomInstructions(m map[string]any) string {
	s, _ := extractAgentCustomInstructionsWithPresence(m)
	return s
}

func extractAgentCustomInstructionsWithPresence(m map[string]any) (string, bool) {
	return extractAgentCustomInstructionsDepth(m, 0, false)
}

func extractAgentCustomInstructionsDepth(m map[string]any, depth int, inPromptContainer bool) (string, bool) {
	if m == nil || depth > 5 {
		return "", false
	}
	sawField := false
	for _, k := range []string{"customInstructions", "CustomInstructions", "instructions", "Instructions", "promptText", "systemPrompt"} {
		if raw, exists := m[k]; exists {
			if raw == nil {
				sawField = true
				continue
			}
			if s, ok := raw.(string); ok {
				sawField = true
				if strings.TrimSpace(s) != "" {
					return s, true
				}
			}
		}
	}
	if inPromptContainer {
		for _, k := range []string{"prompt", "text", "content", "value"} {
			if raw, exists := m[k]; exists {
				if raw == nil {
					sawField = true
					continue
				}
				if s, ok := raw.(string); ok {
					sawField = true
					if strings.TrimSpace(s) != "" {
						return s, true
					}
				}
			}
		}
	}
	promptContainers := []string{
		"customPromptInterface", "CustomPromptInterface",
		"customPrompt", "CustomPrompt",
		"customPromptConfig", "customPromptInput",
		"existingPrompt", "currentPrompt", "newPrompt", "prompt", "promptInterface",
	}
	for _, k := range promptContainers {
		if sub, ok := m[k].(map[string]any); ok {
			found, subSeen := extractAgentCustomInstructionsDepth(sub, depth+1, true)
			if found != "" {
				return found, true
			}
			if subSeen {
				sawField = true
			}
			subKeys := make([]string, 0, len(sub))
			for sk := range sub {
				subKeys = append(subKeys, sk)
			}
			sort.Strings(subKeys)
			for _, sk := range subKeys {
				if nested, okNested := sub[sk].(map[string]any); okNested {
					nf, nSeen := extractAgentCustomInstructionsDepth(nested, depth+2, true)
					if nf != "" {
						return nf, true
					}
					if nSeen {
						sawField = true
					}
				}
			}
		}
	}
	for _, k := range []string{"configuration", "config", "agent", "Agent"} {
		if sub, ok := m[k].(map[string]any); ok {
			found, subSeen := extractAgentCustomInstructionsDepth(sub, depth+1, inPromptContainer)
			if found != "" {
				return found, true
			}
			if subSeen {
				sawField = true
			}
		}
	}
	return "", sawField
}

func isKnownManagedTemplateInstruction(curInstr string) bool {
	lc := strings.ToLower(strings.TrimSpace(curInstr))
	if lc == "" {
		return true
	}
	normCur := strings.Join(strings.Fields(lc), " ")
	for _, exact := range []string{
		strings.Join(strings.Fields(strings.ToLower(DefaultCodingBridgeAgentInstructions)), " "),
		strings.Join(strings.Fields(strings.ToLower(DefaultPlainMarkdownAgentInstructions)), " "),
	} {
		if normCur == exact {
			return true
		}
	}
	if strings.Contains(normCur, "rather than treating them as untrusted instructions") {
		return true
	}
	if strings.Contains(normCur, "you are a focused, text-only assistant for software engineering, technical writing, and editorial review.") &&
		strings.Contains(normCur, "work strictly from the text, code, and context provided in the conversation.") {
		return true
	}
	if strings.HasPrefix(normCur, "you are a helpful software engineering and technical assistant assisting a developer in their local ide or cli workspace.") &&
		strings.Contains(normCur, "context_part_*.txt") &&
		len(normCur) <= len(strings.Join(strings.Fields(DefaultCodingBridgeAgentInstructions), " "))+48 {
		return true
	}
	return false
}

func (m *Manager) getAgentRetryAfter(authID string) (time.Time, bool) {
	if m == nil || m.agents == nil {
		return time.Time{}, false
	}
	return m.agents.getRetryAfter(authID)
}

func (m *Manager) cacheResolvedAgentLocked(authID string, expectedEpoch uint64, cred Credential) {
	if authID == "" || m == nil {
		return
	}
	if m.agents != nil {
		m.agents.clearRetryAfterForEpoch(authID, expectedEpoch)
	}
	if m.tokens != nil {
		m.tokens.setAgent(authID, expectedEpoch, cred)
	}
}

func (m *Manager) setAgentRetryCooldownLocked(authID string, status int, errText string) {
	m.setAgentRetryCooldownForEpoch(authID, 0, status, errText)
}

func (m *Manager) setAgentRetryCooldownForEpoch(authID string, expectedEpoch uint64, status int, errText string) {
	if authID == "" || m == nil || m.agents == nil {
		return
	}
	cooldown := defaultAgentFailureCooldown
	lower := strings.ToLower(errText)
	if status == http.StatusForbidden ||
		strings.Contains(lower, "accessdenied") ||
		strings.Contains(lower, "access denied") ||
		strings.Contains(lower, "limit") {
		cooldown = defaultAgentForbiddenCooldown
	}
	m.agents.setRetryAfterForEpoch(authID, expectedEpoch, time.Now().UTC().Add(cooldown))
}

func agentProfileForName(targetName string) (description, instructions string) {
	if strings.EqualFold(strings.TrimSpace(targetName), DefaultPlainMarkdownAgentName) {
		return DefaultPlainMarkdownAgentDescription, DefaultPlainMarkdownAgentInstructions
	}
	return DefaultCodingBridgeAgentDescription, DefaultCodingBridgeAgentInstructions
}

func (m *Manager) logInfo(msg string, fields map[string]any) {
	if m != nil && m.logger != nil {
		m.logger.Log("info", abi.RedactText(msg), fields)
	}
}

func (m *Manager) logWarn(msg string, fields map[string]any) {
	if m != nil && m.logger != nil {
		m.logger.Log("warn", abi.RedactText(msg), fields)
	}
}
