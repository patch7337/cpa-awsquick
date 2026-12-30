package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickapi"
	"github.com/google/uuid"
)

type quickAgentSummary struct {
	AgentID         string
	Name            string
	Lifecycle       string
	Status          string
	Role            string
	UpdatedAt       string
	IsSystemDefault bool
	IsDraft         bool
}

type agentHTTPError struct {
	Status  int
	Op      string
	Message string
}

func (e *agentHTTPError) Error() string {
	if e == nil {
		return ""
	}
	if e.Status > 0 {
		return fmt.Sprintf("%s HTTP %d: %s", e.Op, e.Status, e.Message)
	}
	return fmt.Sprintf("%s: %s", e.Op, e.Message)
}

var errAgentFailedState = errors.New("agent entered FAILED state")

func isAgentFailedErr(err error) bool {
	return errors.Is(err, errAgentFailedState)
}

func (m *Manager) listAccountAgents(
	ctx context.Context,
	cfg config.Config,
	cred Credential,
	tenantURL, token, proxyURL string,
) ([]quickAgentSummary, error) {
	agents, err := m.searchAgents(ctx, cfg, cred, tenantURL, token, proxyURL)
	if err == nil {
		return agents, nil
	}
	if httpStatusOf(err) == http.StatusUnauthorized {
		return nil, err
	}
	fallbackAgents, fbErr := m.fetchChatAgentsFallback(ctx, cfg, cred, tenantURL, token, proxyURL)
	if fbErr == nil {
		return fallbackAgents, nil
	}
	return nil, fmt.Errorf("searchAgents failed (%v); api/chat-agents fallback failed (%w)", err, fbErr)
}

func quickTargetForCred(cred Credential, cfg config.Config, tenantURL, token, proxyURL string) quickapi.Target {
	return quickapi.Target{
		TenantURL:    tenantURL,
		BearerToken:  token,
		ProxyURL:     proxyURL,
		IsGateway:    cred.IsGateway(),
		AWSAccountID: cred.EffectiveAWSAccountID(),
		OutpostID:    cred.EffectiveOutpostID(cfg),
	}
}

func (m *Manager) searchAgents(
	ctx context.Context,
	cfg config.Config,
	cred Credential,
	tenantURL, token, proxyURL string,
) ([]quickAgentSummary, error) {
	target := quickTargetForCred(cred, cfg, tenantURL, token, proxyURL)
	var all []quickAgentSummary
	var nextToken any
	for page := 0; page < defaultAgentSearchMaxPages; page++ {
		q := url.Values{}
		q.Set("maxResults", "100")
		if tokStr := nextTokenToString(nextToken); tokStr != "" {
			q.Set("nextToken", tokStr)
		}
		body := map[string]any{
			"filterParams": map[string]any{
				"roleFilter": map[string]any{"role": "QUICKSIGHT_VIEWER"},
			},
			"sortBy": []map[string]any{
				{"sortAttribute": "UPDATED_AT", "sortOrder": "DESC"},
			},
		}
		if !cred.IsGateway() {
			body["maxResults"] = 100
			if tokStr := nextTokenToString(nextToken); tokStr != "" {
				body["nextToken"] = nextToken
			}
		}
		respMap, err := callAgentControlPlane(ctx, cfg, target, "searchAgents", http.MethodPost, "search/agents", q, body)
		if err != nil {
			return nil, err
		}

		rawList := firstSlice(respMap, "agentSummaries", "AgentSummaries", "agents")
		for _, item := range rawList {
			if mItem, ok := item.(map[string]any); ok {
				if parsed, ok := parseAgentSummary(mItem, nil); ok {
					all = append(all, parsed)
				}
			}
		}

		nt, hasNext := extractNextToken(respMap)
		if !hasNext {
			break
		}
		nextToken = nt
	}
	return all, nil
}

func (m *Manager) fetchChatAgentsFallback(
	ctx context.Context,
	cfg config.Config,
	cred Credential,
	tenantURL, token, proxyURL string,
) ([]quickAgentSummary, error) {
	op := "api/chat-agents"
	if cred.IsGateway() {
		op = "gateway api/chat-agents"
	}
	target := quickTargetForCred(cred, cfg, tenantURL, token, proxyURL)
	rawBytes, status, apiBody, innerStatus, err := quickapi.InvokeAgentRPC(ctx, cfg, target, "api/chat-agents", http.MethodGet, nil, nil)
	if err != nil {
		errStatus := status
		if innerStatus >= 400 {
			errStatus = innerStatus
		}
		return nil, &agentHTTPError{Status: errStatus, Op: op, Message: err.Error()}
	}
	if status < 200 || status >= 300 {
		return nil, &agentHTTPError{Status: status, Op: op, Message: truncateErrBody(rawBytes)}
	}
	if innerStatus >= 400 {
		return nil, &agentHTTPError{Status: innerStatus, Op: op, Message: truncateErrBody(rawBytes)}
	}

	draftIDs := make(map[string]bool)
	for _, item := range firstSlice(apiBody, "draft_agent_ids", "draftAgentIds") {
		if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
			draftIDs[strings.TrimSpace(s)] = true
			draftIDs[BareAgentID(s)] = true
		}
	}

	var out []quickAgentSummary
	for _, item := range firstSlice(apiBody, "agents", "agentSummaries") {
		if mItem, ok := item.(map[string]any); ok {
			if parsed, ok := parseAgentSummary(mItem, draftIDs); ok {
				out = append(out, parsed)
			}
		}
	}
	return out, nil
}

func (m *Manager) describeAgent(
	ctx context.Context,
	cfg config.Config,
	cred Credential,
	tenantURL, token, proxyURL, agentID string,
) (map[string]any, error) {
	bareID := BareAgentID(agentID)
	if bareID == "" {
		return nil, &agentHTTPError{Op: "describeAgent", Message: "missing agentId"}
	}
	target := quickTargetForCred(cred, cfg, tenantURL, token, proxyURL)
	var body map[string]any
	if !cred.IsGateway() {
		body = map[string]any{
			"agentId":         bareID,
			"internalAgentId": nil,
		}
	}
	q := url.Values{}
	q.Set("includeFileUrls", "true")
	respMap, err := callAgentControlPlane(ctx, cfg, target, "describeAgent", http.MethodGet, "agents/"+url.PathEscape(bareID), q, body)
	if err != nil {
		return nil, err
	}
	if nested, ok := respMap["agent"].(map[string]any); ok {
		return nested, nil
	}
	if nested, ok := respMap["Agent"].(map[string]any); ok {
		return nested, nil
	}
	return respMap, nil
}

func (m *Manager) finalizeMatchedAgent(
	ctx context.Context,
	cfg config.Config,
	cred Credential,
	tenantURL, token, proxyURL string,
	matched quickAgentSummary,
) (arn string, usable bool, err error) {
	statusUpper := strings.ToUpper(strings.TrimSpace(matched.Status))
	if statusUpper == "FAILED" {
		return "", false, nil
	}

	_, _, _, hasFullARN := ExtractQuickSightAgentARNParts(matched.AgentID)
	needsPoll := statusUpper == "CREATING" || statusUpper == "UPDATING"
	needsDescribe := needsPoll || !hasFullARN || strings.TrimSpace(matched.Lifecycle) == ""

	if needsDescribe {
		if needsPoll {
			agentObj, waitErr := m.waitForAgentActive(ctx, cfg, cred, tenantURL, token, proxyURL, matched.AgentID, nil)
			if waitErr != nil {
				if isAgentFailedErr(waitErr) {
					return "", false, nil
				}
				return "", false, waitErr
			}
			resolved := extractAgentARNFromObj(agentObj, cred, matched.AgentID)
			return resolved, resolved != "", nil
		}
		if desc, dErr := m.describeAgent(ctx, cfg, cred, tenantURL, token, proxyURL, matched.AgentID); dErr == nil {
			lc := strings.ToUpper(firstString(desc, "agentLifecycle", "AgentLifecycle"))
			st := strings.ToUpper(firstString(desc, "agentStatus", "AgentStatus"))
			if st == "FAILED" || (lc != "" && lc != "PUBLISHED") {
				return "", false, nil
			}
			if st == "CREATING" || st == "UPDATING" {
				agentObj, waitErr := m.waitForAgentActive(ctx, cfg, cred, tenantURL, token, proxyURL, matched.AgentID, desc)
				if waitErr != nil {
					if isAgentFailedErr(waitErr) {
						return "", false, nil
					}
					return "", false, waitErr
				}
				resolved := extractAgentARNFromObj(agentObj, cred, matched.AgentID)
				return resolved, resolved != "", nil
			}
			resolved := extractAgentARNFromObj(desc, cred, matched.AgentID)
			return resolved, resolved != "", nil
		} else if httpStatusOf(dErr) == http.StatusUnauthorized {
			return "", false, dErr
		}
	}

	resolved := BuildQuickSightAgentARN(cred.EffectiveAgentRegion(), cred.EffectiveAWSAccountID(), matched.AgentID)
	return resolved, resolved != "", nil
}

func (m *Manager) createAndAwaitPlainMarkdownAgent(
	ctx context.Context,
	cfg config.Config,
	cred Credential,
	tenantURL, token, proxyURL, targetName string,
) (string, error) {
	newUUID := uuid.NewString()
	desc, instr := agentProfileForName(targetName)
	createBody := map[string]any{
		"agentId":                     newUUID,
		"agentLifecycle":              "PUBLISHED",
		"extendedCapabilitiesEnabled": true,
		"name":                        targetName,
		"description":                 desc,
		"iconId":                      DefaultPlainMarkdownAgentIconID,
		"starterPrompts":              []string{},
		"welcomeMessage":              "",
		"customPromptInput": map[string]any{
			"newPrompt": map[string]any{
				"customInstructions": instr,
			},
		},
		"capabilities": []map[string]any{
			{
				"id":      "WEB_SEARCH",
				"enabled": false,
			},
		},
	}

	target := quickTargetForCred(cred, cfg, tenantURL, token, proxyURL)
	respMap, err := callAgentControlPlane(ctx, cfg, target, "createAgent", http.MethodPost, "agents", nil, createBody)
	if err != nil {
		return "", err
	}

	initial := respMap
	if nested, ok := respMap["agent"].(map[string]any); ok {
		initial = nested
	} else if nested, ok := respMap["Agent"].(map[string]any); ok {
		initial = nested
	}

	agentObj, waitErr := m.waitForAgentActive(ctx, cfg, cred, tenantURL, token, proxyURL, newUUID, initial)
	if waitErr != nil {
		return "", waitErr
	}
	resolvedARN := extractAgentARNFromObj(agentObj, cred, newUUID)
	if resolvedARN == "" {
		return "", fmt.Errorf("createAgent succeeded but failed to resolve agent ARN")
	}
	return resolvedARN, nil
}

func (m *Manager) waitForAgentActive(
	ctx context.Context,
	cfg config.Config,
	cred Credential,
	tenantURL, token, proxyURL, agentID string,
	initial map[string]any,
) (map[string]any, error) {
	pollInterval := m.agentPollInterval
	if pollInterval <= 0 {
		pollInterval = defaultAgentPollInterval
	}
	pollTimeout := m.agentPollTimeout
	if pollTimeout <= 0 {
		pollTimeout = defaultAgentPollTimeout
	}

	deadline := time.Now().Add(pollTimeout)
	cur := initial
	if cur != nil {
		st := strings.ToUpper(firstString(cur, "agentStatus", "AgentStatus"))
		if st == "ACTIVE" && extractRawAgentARN(cur) != "" {
			return cur, nil
		}
		if st == "FAILED" {
			reason := firstString(cur, "errorMessage", "ErrorMessage")
			if reason == "" {
				reason = "agent creation failed"
			}
			return nil, fmt.Errorf("%w: %s", errAgentFailedState, reason)
		}
	}

	for {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		desc, err := m.describeAgent(ctx, cfg, cred, tenantURL, token, proxyURL, agentID)
		if err == nil {
			st := strings.ToUpper(firstString(desc, "agentStatus", "AgentStatus"))
			switch st {
			case "ACTIVE", "":
				return desc, nil
			case "FAILED":
				reason := firstString(desc, "errorMessage", "ErrorMessage")
				if reason == "" {
					reason = "agent creation failed"
				}
				return nil, fmt.Errorf("%w: %s", errAgentFailedState, reason)
			}
		} else {
			status := httpStatusOf(err)
			if status == http.StatusUnauthorized || status == http.StatusForbidden {
				return nil, err
			}
			if (status == http.StatusNotFound || status == http.StatusMethodNotAllowed) && initial != nil {
				if st := strings.ToUpper(firstString(initial, "agentStatus", "AgentStatus")); st != "CREATING" && st != "UPDATING" {
					return initial, nil
				}
			}
		}

		if time.Now().After(deadline) {
			return nil, fmt.Errorf("timed out waiting for agent %s to become ACTIVE", BareAgentID(agentID))
		}
		timer := time.NewTimer(pollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

func selectMatchingAgent(agents []quickAgentSummary, targetName string) (quickAgentSummary, bool) {
	want := strings.TrimSpace(targetName)
	if want == "" {
		return quickAgentSummary{}, false
	}
	bestScore := -1
	var best quickAgentSummary
	found := false

	for _, ag := range agents {
		if ag.IsSystemDefault || ag.IsDraft {
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(ag.Name), want) {
			continue
		}
		lc := strings.ToUpper(strings.TrimSpace(ag.Lifecycle))
		if lc != "" && lc != "PUBLISHED" {
			continue
		}
		st := strings.ToUpper(strings.TrimSpace(ag.Status))
		if st == "FAILED" || st == "DELETED" {
			continue
		}

		score := 0
		if st == "" || st == "ACTIVE" {
			score += 100
		}
		if strings.EqualFold(strings.TrimSpace(ag.Role), "OWNER") {
			score += 20
		}
		if _, _, _, isARN := ExtractQuickSightAgentARNParts(ag.AgentID); isARN {
			score += 10
		}
		if !found || score > bestScore {
			best = ag
			bestScore = score
			found = true
		}
	}
	return best, found
}

func parseAgentSummary(m map[string]any, draftIDs map[string]bool) (quickAgentSummary, bool) {
	id := firstString(m, "agentArn", "AgentArn", "agentId", "AgentId", "arn", "Arn", "externalAgentId", "ExternalAgentId")
	if id == "" {
		return quickAgentSummary{}, false
	}
	extID := firstString(m, "externalAgentId", "ExternalAgentId")
	isSys := strings.HasSuffix(strings.ToUpper(strings.TrimRight(id, "/")), "/SYSTEM") ||
		strings.EqualFold(id, "SYSTEM") ||
		strings.EqualFold(extID, "SYSTEM")
	if b, ok := m["isSystemDefault"].(bool); ok && b {
		isSys = true
	}

	updatedAt := anyToString(firstPresent(m, "updatedAt", "lastUpdatedAt", "UpdatedAt", "LastUpdatedAt"))
	isDraft := false
	if len(draftIDs) > 0 && (draftIDs[id] || draftIDs[BareAgentID(id)]) && updatedAt == "" {
		isDraft = true
	}

	return quickAgentSummary{
		AgentID:         id,
		Name:            firstString(m, "name", "Name"),
		Lifecycle:       firstString(m, "agentLifecycle", "AgentLifecycle"),
		Status:          firstString(m, "agentStatus", "AgentStatus"),
		Role:            firstString(m, "role", "Role"),
		UpdatedAt:       updatedAt,
		IsSystemDefault: isSys,
		IsDraft:         isDraft,
	}, true
}

func extractRawAgentARN(m map[string]any) string {
	for _, k := range []string{"agentArn", "AgentArn", "arn", "Arn", "agentId", "AgentId"} {
		if s := firstString(m, k); s != "" {
			if _, _, _, ok := ExtractQuickSightAgentARNParts(s); ok {
				return s
			}
		}
	}
	return ""
}

func extractAgentARNFromObj(m map[string]any, cred Credential, fallbackID string) string {
	if m != nil {
		if arn := extractRawAgentARN(m); arn != "" {
			return arn
		}
		if id := firstString(m, "agentId", "AgentId", "externalAgentId", "ExternalAgentId"); id != "" {
			return BuildQuickSightAgentARN(cred.EffectiveAgentRegion(), cred.EffectiveAWSAccountID(), id)
		}
	}
	return BuildQuickSightAgentARN(cred.EffectiveAgentRegion(), cred.EffectiveAWSAccountID(), fallbackID)
}

func callAgentControlPlane(
	ctx context.Context,
	cfg config.Config,
	target quickapi.Target,
	eventType string,
	gwMethod string,
	gwRelPath string,
	gwQuery url.Values,
	body map[string]any,
) (map[string]any, error) {
	out, status, raw, err := quickapi.CallControlPlane(ctx, cfg, target, eventType, gwMethod, gwRelPath, gwQuery, body)
	if err != nil {
		return nil, &agentHTTPError{Status: status, Op: eventType, Message: err.Error()}
	}
	if status < 200 || status >= 300 {
		return nil, &agentHTTPError{Status: status, Op: eventType, Message: truncateErrBody(raw)}
	}
	return out, nil
}

func firstSlice(m map[string]any, keys ...string) []any {
	for _, k := range keys {
		if s, ok := m[k].([]any); ok {
			return s
		}
	}
	return nil
}

func firstPresent(m map[string]any, keys ...string) any {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			return v
		}
	}
	return nil
}

func anyToString(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case float64:
		if x == float64(int64(x)) {
			return strconv.FormatInt(int64(x), 10)
		}
		return strconv.FormatFloat(x, 'f', -1, 64)
	case int64:
		return strconv.FormatInt(x, 10)
	case int:
		return strconv.Itoa(x)
	case json.Number:
		return x.String()
	}
	return ""
}

func extractNextToken(m map[string]any) (any, bool) {
	for _, k := range []string{"nextToken", "NextToken"} {
		v, ok := m[k]
		if !ok || v == nil {
			continue
		}
		if s := nextTokenToString(v); s != "" {
			return v, true
		}
	}
	return nil, false
}

func nextTokenToString(v any) string {
	return anyToString(v)
}

func httpStatusOf(err error) int {
	var he *agentHTTPError
	if errors.As(err, &he) {
		return he.Status
	}
	return 0
}
