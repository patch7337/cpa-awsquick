package tasklane

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickapi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/safego"
)

const (
	// AnchorPrefix prefixes all AWS Quick task_stream thread IDs (`scheduled-<anchorID>--<16hex>`).
	AnchorPrefix = "scheduled-"

	// AnchorIntervalMinutes is the 23h interval used for anchor agents to minimize background runs.
	AnchorIntervalMinutes = 1380

	// DefaultAnchorPrompt is the neutral tool-bridge prompt_override installed on scheduled anchors.
	DefaultAnchorPrompt = "You are a helpful, precise assistant. Follow the user's requested output format concisely and accurately, including structured <client_tool_call> JSON blocks when requested by the caller's parser. If triggered on a schedule with no user request, reply with OK."

	maxAnchorCacheEntries = 1024
)

// NormalizeThinkingEffort maps requested thinking effort onto the 3 empirically verified
// scheduled-anchor tiers:
//   - "off" / unset / implicit adaptive+omitted -> "off" (base anchor)
//   - "low" / "medium" -> "medium" (`<base>-medium`)
//   - "high" / "max" -> "high" (`<base>-high`; caps "max" to avoid >390s silent hangs)
func NormalizeThinkingEffort(raw string, implicitAdaptiveOmitted bool) string {
	if implicitAdaptiveOmitted {
		return "off"
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "low", "medium":
		return "medium"
	case "high", "max":
		return "high"
	default:
		return "off"
	}
}

// FormatAnchorName builds the per-effort scheduled anchor name (`<base>`, `<base>-medium`, `<base>-high`).
func FormatAnchorName(baseName, effort string) string {
	base := strings.TrimSpace(baseName)
	if base == "" {
		base = config.DefaultTaskLaneAnchorName
	}
	norm := NormalizeThinkingEffort(effort, false)
	if norm == "off" {
		return base
	}
	return base + "-" + norm
}

// IsGatewayAnchorName reports whether name matches a plugin-managed or legacy gateway scheduled anchor.
func IsGatewayAnchorName(name, baseName string) bool {
	n := strings.TrimSpace(name)
	if n == "" {
		return false
	}
	base := strings.TrimSpace(baseName)
	if base == "" {
		base = config.DefaultTaskLaneAnchorName
	}
	if n == base || n == "opus-proxy-slot0" || n == "q2a-opus-anchor" {
		return true
	}
	for _, prefix := range []string{base + "-", "q2a-opus-anchor-"} {
		if strings.HasPrefix(n, prefix) {
			rest := n[len(prefix):]
			if rest == "medium" || rest == "high" {
				return true
			}
		}
	}
	return false
}

// BuildThreadID constructs a fresh AWS Quick task_stream thread ID (`scheduled-<anchorID>--<16hex>`).
func BuildThreadID(anchorAgentID string) string {
	var buf [8]byte
	_, _ = rand.Read(buf[:])
	return AnchorPrefix + strings.TrimSpace(anchorAgentID) + "--" + hex.EncodeToString(buf[:])
}

// IsTaskLaneThreadID reports whether threadID belongs to the scheduled task_stream lane.
func IsTaskLaneThreadID(threadID string) bool {
	t := strings.TrimSpace(threadID)
	return strings.HasPrefix(t, AnchorPrefix) && strings.Contains(t, "--")
}

// IsAnchorMissingError detects AWS Quick's upstream error when a scheduled anchor was deleted or hidden.
func IsAnchorMissingError(msg string) bool {
	lc := strings.ToLower(strings.TrimSpace(msg))
	return strings.Contains(lc, "no longer exists") ||
		strings.Contains(lc, "scheduled task not found") ||
		strings.Contains(lc, "anchor not found")
}

// AnchorRecord represents a scheduled agent entry returned by `get_agent_configs`.
type AnchorRecord struct {
	ID                string
	Name              string
	Type              string
	Model             string
	Visible           bool
	Enabled           bool
	UseMemory         *bool
	ThinkingEffort    string
	PromptOverride    string
	ToolPolicyDefault string
	SkillMode         string
}

// EnsuredAnchor is the resolved scheduled anchor ready for task_stream routing.
type EnsuredAnchor struct {
	AgentID        string
	Name           string
	ThinkingEffort string
	Created        bool
	Repaired       bool
}

type rpcFunc func(
	ctx context.Context,
	cfg config.Config,
	target quickapi.Target,
	innerPath string,
	method string,
	extraQuery map[string]string,
	body map[string]any,
) ([]byte, int, map[string]any, int, error)

type inflightCall struct {
	done             chan struct{}
	res              EnsuredAnchor
	err              error
	startGlobalEpoch uint64
	startAcctEpoch   uint64
}

type cacheKey struct {
	authID       string
	awsAccountID string
	tenantURL    string
	effort       string
	baseName     string
	promptHash   string
	timezone     string
	locale       string
}

// AnchorManager lazily provisions, repairs, and caches per-account scheduled anchor agents
// over the existing OAuth `qbs-event` (`api/ws-rpc`) HTTP bridge with single-flight deduplication.
type AnchorManager struct {
	rpc     rpcFunc
	lifeCtx context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup

	mu          sync.Mutex
	stopped     bool
	stopDone    chan struct{}
	globalEpoch uint64
	acctEpoch   map[string]uint64
	cache       map[cacheKey]EnsuredAnchor
	order       []cacheKey
	inflight    map[cacheKey]*inflightCall
}

// NewAnchorManager constructs an AnchorManager backed by quickapi.InvokeAgentRPC.
func NewAnchorManager() *AnchorManager {
	ctx, cancel := context.WithCancel(context.Background())
	return &AnchorManager{
		rpc:       quickapi.InvokeAgentRPC,
		lifeCtx:   ctx,
		cancel:    cancel,
		acctEpoch: make(map[string]uint64),
		cache:     make(map[cacheKey]EnsuredAnchor),
		inflight:  make(map[cacheKey]*inflightCall),
	}
}

// Shutdown cancels any in-flight anchor provisioning goroutines and waits up to ctx deadline.
func (m *AnchorManager) Shutdown(ctx context.Context) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.stopped = true
	if m.stopDone == nil {
		ch := make(chan struct{})
		m.stopDone = ch
		go func() {
			m.wg.Wait()
			close(ch)
		}()
	}
	done := m.stopDone
	m.mu.Unlock()
	if m.cancel != nil {
		m.cancel()
	}
	if ctx == nil {
		<-done
		return
	}
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// ForgetAccount evicts all cached and in-flight anchor tiers for authID and bumps only that
// account's epoch (or globalEpoch on ClearAll) so healthy peer accounts keep caching cleanly.
func (m *AnchorManager) ForgetAccount(authID string) {
	if m == nil {
		return
	}
	target := strings.TrimSpace(authID)
	m.mu.Lock()
	defer m.mu.Unlock()
	// ForgetAccount evicts all cached anchor tiers for authID and bumps only that account's
	// epoch (or globalEpoch on ClearAll). Keep in-flight single-flight entries intact so
	// concurrent callers do not race to create duplicate same-name scheduled anchors; once
	// the in-flight call finishes, the bumped epoch prevents it from polluting the cache.
	if target == "" {
		m.globalEpoch++
		m.cache = make(map[cacheKey]EnsuredAnchor)
		m.order = nil
		return
	}
	if m.acctEpoch == nil {
		m.acctEpoch = make(map[string]uint64)
	}
	m.acctEpoch[target]++
	keptOrder := m.order[:0]
	for _, k := range m.order {
		if k.authID == target {
			delete(m.cache, k)
			continue
		}
		keptOrder = append(keptOrder, k)
	}
	m.order = keptOrder
	if len(m.acctEpoch) > maxAnchorCacheEntries*2 {
		referenced := make(map[string]struct{}, len(m.cache)+len(m.inflight))
		for k := range m.cache {
			referenced[k.authID] = struct{}{}
		}
		for k := range m.inflight {
			referenced[k.authID] = struct{}{}
		}
		for k := range m.acctEpoch {
			if _, ok := referenced[k]; !ok {
				delete(m.acctEpoch, k)
			}
		}
		m.globalEpoch++
	}
}

// ClearAll clears every cached scheduled anchor across all accounts.
func (m *AnchorManager) ClearAll() {
	m.ForgetAccount("")
}

// EnsureAnchor returns a usable, hardened scheduled anchor for (authID, target, effort),
// creating or repairing it via `api/ws-rpc` when necessary.
func (m *AnchorManager) EnsureAnchor(
	ctx context.Context,
	cfg config.Config,
	authID string,
	target quickapi.Target,
	thinkingEffort string,
) (EnsuredAnchor, error) {
	if m == nil {
		return EnsuredAnchor{}, errors.New("anchor manager unavailable")
	}
	if target.IsGateway {
		return EnsuredAnchor{}, errors.New("task_lane scheduled anchors require OAuth AIDP transport (unsupported on Gateway)")
	}
	wantedEffort := NormalizeThinkingEffort(thinkingEffort, false)
	baseName := strings.TrimSpace(cfg.TaskLaneAnchorName)
	if baseName == "" {
		baseName = config.DefaultTaskLaneAnchorName
	}
	tz := strings.TrimSpace(cfg.UserTimezone)
	if tz == "" {
		tz = config.DefaultUserTimezone
	}
	loc := strings.TrimSpace(cfg.UserLocale)
	if loc == "" {
		loc = config.DefaultUserLocale
	}
	key := cacheKey{
		authID:       strings.TrimSpace(authID),
		awsAccountID: strings.TrimSpace(target.AWSAccountID),
		tenantURL:    strings.TrimRight(strings.TrimSpace(target.TenantURL), "/"),
		effort:       wantedEffort,
		baseName:     baseName,
		promptHash:   strings.TrimSpace(cfg.TaskLaneAnchorPrompt),
		timezone:     tz,
		locale:       loc,
	}

	if err := ctx.Err(); err != nil {
		return EnsuredAnchor{}, err
	}
	m.mu.Lock()
	if m.stopped {
		m.mu.Unlock()
		return EnsuredAnchor{}, errors.New("anchor manager is stopped")
	}
	if hit, ok := m.cache[key]; ok {
		m.mu.Unlock()
		return hit, nil
	}
	curGlobalEpoch := m.globalEpoch
	curAcctEpoch := m.acctEpoch[key.authID]
	if call, ok := m.inflight[key]; ok && call.startGlobalEpoch == curGlobalEpoch && call.startAcctEpoch == curAcctEpoch {
		m.mu.Unlock()
		select {
		case <-call.done:
			return call.res, call.err
		case <-ctx.Done():
			return EnsuredAnchor{}, ctx.Err()
		}
	}
	call := &inflightCall{
		done:             make(chan struct{}),
		startGlobalEpoch: curGlobalEpoch,
		startAcctEpoch:   curAcctEpoch,
	}
	m.inflight[key] = call
	startGlobalEpoch := curGlobalEpoch
	startAcctEpoch := curAcctEpoch
	m.wg.Add(1)
	m.mu.Unlock()

	// Decouple single-flight leader execution from the first caller's ctx cancellation so
	// an aborted request never poisons concurrent healthy waiters sharing the same key.
	// Guard with safego.Go + finishOnce so a panic neither crashes the c-shared host
	// nor permanently wedges m.inflight[key].
	var finishOnce sync.Once
	finishCall := func(res EnsuredAnchor, cacheable bool, err error) {
		finishOnce.Do(func() {
			m.mu.Lock()
			if m.inflight[key] == call {
				delete(m.inflight, key)
			}
			if err == nil && cacheable && m.globalEpoch == startGlobalEpoch && m.acctEpoch[key.authID] == startAcctEpoch {
				m.putCacheLocked(key, res)
			}
			call.res = res
			call.err = err
			close(call.done)
			m.mu.Unlock()
		})
	}
	baseCtx := m.lifeCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	safego.Go("tasklane.ensureAnchor", func() {
		defer m.wg.Done()
		leaderCtx, cancelLeader := context.WithTimeout(baseCtx, 30*time.Second)
		defer cancelLeader()
		res, cacheable, err := m.ensureUncached(leaderCtx, cfg, target, baseName, wantedEffort)
		finishCall(res, cacheable, err)
	}, func(recErr error) {
		finishCall(EnsuredAnchor{}, false, recErr)
	})

	select {
	case <-call.done:
		return call.res, call.err
	case <-ctx.Done():
		return EnsuredAnchor{}, ctx.Err()
	}
}

func (m *AnchorManager) putCacheLocked(key cacheKey, val EnsuredAnchor) {
	if _, exists := m.cache[key]; exists {
		m.cache[key] = val
		return
	}
	for len(m.order) >= maxAnchorCacheEntries {
		evict := m.order[0]
		m.order = m.order[1:]
		delete(m.cache, evict)
	}
	m.cache[key] = val
	m.order = append(m.order, key)
}

func (m *AnchorManager) ensureUncached(
	ctx context.Context,
	cfg config.Config,
	target quickapi.Target,
	baseName string,
	wantedEffort string,
) (EnsuredAnchor, bool, error) {
	targetPrompt := strings.TrimSpace(cfg.TaskLaneAnchorPrompt)
	if targetPrompt == "" {
		targetPrompt = DefaultAnchorPrompt
	}
	wantedName := FormatAnchorName(baseName, wantedEffort)

	agents, err := m.listScheduledAgents(ctx, cfg, target)
	if err != nil {
		return EnsuredAnchor{}, false, err
	}

	var chosen *AnchorRecord
	var legacy *AnchorRecord
	for i := range agents {
		a := &agents[i]
		if !strings.EqualFold(strings.TrimSpace(a.Type), "scheduled") {
			continue
		}
		name := strings.TrimSpace(a.Name)
		if name == wantedName {
			chosen = a
			break
		}
		if wantedEffort == "off" && name == "opus-proxy-slot0" && legacy == nil {
			legacy = a
		}
	}
	if chosen == nil {
		chosen = legacy
	}

	if chosen != nil {
		promptMatches := strings.TrimSpace(chosen.PromptOverride) == targetPrompt
		memoryDisabled := chosen.UseMemory != nil && !*chosen.UseMemory
		toolPolicyHardened := chosen.ToolPolicyDefault == "" || strings.EqualFold(chosen.ToolPolicyDefault, "deny")
		skillModeHardened := chosen.SkillMode == "" || strings.EqualFold(chosen.SkillMode, "none")
		effortMatches := (wantedEffort == "off" && strings.TrimSpace(chosen.ThinkingEffort) == "") ||
			strings.EqualFold(strings.TrimSpace(chosen.ThinkingEffort), wantedEffort)

		if chosen.Visible && chosen.Enabled && promptMatches && memoryDisabled && toolPolicyHardened && skillModeHardened && effortMatches {
			name := strings.TrimSpace(chosen.Name)
			if name == "" {
				name = wantedName
			}
			return EnsuredAnchor{
				AgentID:        chosen.ID,
				Name:           name,
				ThinkingEffort: wantedEffort,
			}, true, nil
		}

		repaired, repErr := m.updateAnchorAgent(ctx, cfg, target, chosen.ID, map[string]any{
			"visible":         true,
			"enabled":         true,
			"use_memory":      false,
			"thinking_effort": wantedEffort,
			"tool_policy":     map[string]any{"rules": []any{}, "default": "deny"},
			"skill_mode":      "none",
			"prompt_override": targetPrompt,
		})
		if repErr == nil && repaired {
			name := strings.TrimSpace(chosen.Name)
			if name == "" {
				name = wantedName
			}
			return EnsuredAnchor{
				AgentID:        chosen.ID,
				Name:           name,
				ThinkingEffort: wantedEffort,
				Repaired:       true,
			}, true, nil
		}
		if chosen.Visible && chosen.Enabled && memoryDisabled && toolPolicyHardened && skillModeHardened && effortMatches {
			// Prompt upgrade failed best-effort, but anchor is hardened and usable for this turn.
			// Return cacheable=false so the next turn retries prompt synchronization.
			name := strings.TrimSpace(chosen.Name)
			if name == "" {
				name = wantedName
			}
			return EnsuredAnchor{
				AgentID:        chosen.ID,
				Name:           name,
				ThinkingEffort: wantedEffort,
			}, false, nil
		}
		if repErr != nil {
			return EnsuredAnchor{}, false, repErr
		}
		return EnsuredAnchor{}, false, fmt.Errorf("scheduled anchor %s could not be repaired to hardened visible/enabled state", chosen.ID)
	}

	tz := strings.TrimSpace(cfg.UserTimezone)
	if tz == "" {
		tz = config.DefaultUserTimezone
	}
	loc := strings.TrimSpace(cfg.UserLocale)
	if loc == "" {
		loc = config.DefaultUserLocale
	}
	createdID, err := m.createAnchorAgent(ctx, cfg, target, wantedName, targetPrompt, wantedEffort, tz, loc)
	if err != nil {
		return EnsuredAnchor{}, false, err
	}
	if createdID == "" {
		return EnsuredAnchor{}, false, errors.New("create_agent returned no agent id for scheduled anchor")
	}
	return EnsuredAnchor{
		AgentID:        createdID,
		Name:           wantedName,
		ThinkingEffort: wantedEffort,
		Created:        true,
	}, true, nil
}

type rawWSRPCFrame struct {
	Type    string         `json:"type"`
	Payload map[string]any `json:"payload"`
}

func (m *AnchorManager) callWSRPC(
	ctx context.Context,
	cfg config.Config,
	target quickapi.Target,
	frame map[string]any,
) ([]rawWSRPCFrame, error) {
	fn := m.rpc
	if fn == nil {
		fn = quickapi.InvokeAgentRPC
	}
	raw, httpStatus, apiBody, innerStatus, err := fn(ctx, cfg, target, "api/ws-rpc", http.MethodPost, nil, frame)
	if innerStatus >= 400 {
		return nil, quickapi.StatusToABIError(innerStatus, "api/ws-rpc inner", string(raw))
	}
	if httpStatus >= 400 {
		return nil, quickapi.StatusToABIError(httpStatus, "api/ws-rpc", string(raw))
	}
	if err != nil {
		return nil, err
	}
	if httpStatus < 200 || httpStatus >= 300 {
		return nil, statusToABIError(httpStatus, fmt.Sprintf("api/ws-rpc failed with http status %d", httpStatus))
	}
	return extractWSRPCFrames(apiBody), nil
}

func statusToABIError(status int, msg string) *abi.Error {
	switch status {
	case http.StatusUnauthorized:
		return abi.NewError(abi.ErrorCodeUnauthorized, msg, http.StatusUnauthorized)
	case http.StatusPaymentRequired:
		return abi.NewError(abi.ErrorCodeCredentialQuota, msg, http.StatusPaymentRequired)
	case http.StatusForbidden:
		return abi.NewError(abi.ErrorCodeForbidden, msg, http.StatusForbidden)
	case http.StatusTooManyRequests:
		return abi.NewError(abi.ErrorCodeTransientRateLimit, msg, http.StatusTooManyRequests)
	default:
		if status >= 500 {
			return abi.NewError(abi.ErrorCodeTransientTransport, msg, status)
		}
		return abi.NewError(abi.ErrorCodeRequestScoped, msg, status)
	}
}

func extractWSRPCFrames(apiBody map[string]any) []rawWSRPCFrame {
	var cur any = apiBody
	for i := 0; i < 4; i++ {
		if s, ok := cur.(string); ok {
			var parsed any
			if json.Unmarshal([]byte(strings.TrimSpace(s)), &parsed) != nil {
				return nil
			}
			cur = parsed
			continue
		}
		rec, ok := cur.(map[string]any)
		if !ok || rec == nil {
			return nil
		}
		if rawFrames, ok := rec["frames"].([]any); ok {
			out := make([]rawWSRPCFrame, 0, len(rawFrames))
			for _, item := range rawFrames {
				fm, ok := item.(map[string]any)
				if !ok {
					continue
				}
				f := rawWSRPCFrame{
					Type: strVal(fm["type"]),
				}
				if p, ok := fm["payload"].(map[string]any); ok {
					f.Payload = p
				}
				out = append(out, f)
			}
			return out
		}
		if body, exists := rec["body"]; exists {
			cur = body
			continue
		}
		return nil
	}
	return nil
}

func (m *AnchorManager) listScheduledAgents(
	ctx context.Context,
	cfg config.Config,
	target quickapi.Target,
) ([]AnchorRecord, error) {
	frames, err := m.callWSRPC(ctx, cfg, target, map[string]any{
		"type":    "get_agent_configs",
		"payload": map[string]any{},
	})
	if err != nil {
		return nil, err
	}
	var out []AnchorRecord
	sawConfigs := false
	for _, f := range frames {
		if strings.EqualFold(f.Type, "error") {
			msg := firstNonEmpty(strVal(f.Payload["message"]), strVal(f.Payload["error"]), "upstream ws-rpc error frame")
			return nil, fmt.Errorf("get_agent_configs failed: %s", msg)
		}
		if !strings.EqualFold(f.Type, "agent_configs") {
			continue
		}
		rawAgents, ok := f.Payload["agents"].([]any)
		if !ok {
			continue
		}
		sawConfigs = true
		for _, item := range rawAgents {
			rec, ok := item.(map[string]any)
			if !ok {
				continue
			}
			id := strVal(rec["id"])
			if id == "" {
				continue
			}
			var toolPolicyDefault string
			if tp, ok := rec["tool_policy"].(map[string]any); ok {
				toolPolicyDefault = strVal(tp["default"])
			}
			out = append(out, AnchorRecord{
				ID:                id,
				Name:              strVal(rec["name"]),
				Type:              strVal(rec["type"]),
				Model:             strVal(rec["model"]),
				Visible:           boolVal(rec["visible"]),
				Enabled:           boolVal(rec["enabled"]),
				UseMemory:         optBoolVal(rec["use_memory"]),
				ThinkingEffort:    strVal(rec["thinking_effort"]),
				PromptOverride:    strVal(rec["prompt_override"]),
				ToolPolicyDefault: toolPolicyDefault,
				SkillMode:         strVal(rec["skill_mode"]),
			})
		}
	}
	if !sawConfigs {
		return nil, errors.New("get_agent_configs returned no valid agent_configs frame")
	}
	return out, nil
}

func (m *AnchorManager) createAnchorAgent(
	ctx context.Context,
	cfg config.Config,
	target quickapi.Target,
	name, promptOverride, thinkingEffort, tz, locale string,
) (string, error) {
	frames, err := m.callWSRPC(ctx, cfg, target, map[string]any{
		"type": "create_agent",
		"payload": map[string]any{
			"type":            "scheduled",
			"name":            name,
			"enabled":         true,
			"model":           "smart",
			"thinking_effort": thinkingEffort,
			"prompt_override": promptOverride,
			"use_memory":      false,
			"schedule": map[string]any{
				"type":     "interval",
				"minutes":  AnchorIntervalMinutes,
				"timezone": tz,
				"locale":   locale,
			},
			"tool_policy":         map[string]any{"rules": []any{}, "default": "deny"},
			"skill_mode":          "none",
			"visible":             true,
			"ephemeral":           false,
			"pre_resolved_skills": []any{},
			"triggers":            []any{},
		},
	})
	if err != nil {
		return "", err
	}
	for _, f := range frames {
		if strings.EqualFold(f.Type, "error") {
			msg := firstNonEmpty(strVal(f.Payload["message"]), strVal(f.Payload["error"]), "create_agent failed")
			return "", fmt.Errorf("create_agent failed: %s", msg)
		}
		if !strings.EqualFold(f.Type, "agent_config_updated") {
			continue
		}
		if okVal := optBoolVal(f.Payload["success"]); okVal != nil && !*okVal {
			continue
		}
		if agent, ok := f.Payload["agent"].(map[string]any); ok {
			if id := strVal(agent["id"]); id != "" {
				return id, nil
			}
		}
	}
	return "", nil
}

func (m *AnchorManager) updateAnchorAgent(
	ctx context.Context,
	cfg config.Config,
	target quickapi.Target,
	agentID string,
	updates map[string]any,
) (bool, error) {
	frames, err := m.callWSRPC(ctx, cfg, target, map[string]any{
		"type": "update_agent_config",
		"payload": map[string]any{
			"agent_id": agentID,
			"updates":  updates,
		},
	})
	if err != nil {
		return false, err
	}
	for _, f := range frames {
		if strings.EqualFold(f.Type, "error") {
			msg := strVal(f.Payload["message"])
			if msg == "" {
				msg = strVal(f.Payload["error"])
			}
			if msg == "" {
				msg = "update_agent_config returned error frame"
			}
			return false, errors.New(msg)
		}
		if !strings.EqualFold(f.Type, "agent_config_updated") {
			continue
		}
		if boolVal(f.Payload["success"]) {
			return true, nil
		}
	}
	return false, nil
}

func strVal(v any) string {
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func boolVal(v any) bool {
	if b, ok := v.(bool); ok {
		return b
	}
	if s, ok := v.(string); ok {
		return strings.EqualFold(strings.TrimSpace(s), "true")
	}
	return false
}

func optBoolVal(v any) *bool {
	if b, ok := v.(bool); ok {
		return &b
	}
	if s, ok := v.(string); ok {
		switch strings.ToLower(strings.TrimSpace(s)) {
		case "true":
			t := true
			return &t
		case "false":
			f := false
			return &f
		}
	}
	return nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
