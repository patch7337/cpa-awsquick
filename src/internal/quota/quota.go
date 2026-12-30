package quota

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickapi"
)

type Provider struct {
	cfgStore *config.Store
	authMgr  *auth.Manager
}

func NewProvider(cfgStore *config.Store, authMgr *auth.Manager) *Provider {
	return &Provider{
		cfgStore: cfgStore,
		authMgr:  authMgr,
	}
}

func (p *Provider) Identifier() string { return auth.ProviderID }

func (p *Provider) DescribeQuota(_ context.Context, _ abi.QuotaDescribeRequest) (abi.QuotaDescribeResponse, error) {
	return abi.QuotaDescribeResponse{
		SupportedProviders: []string{auth.ProviderID},
		DisplayName:        "Amazon Quick",
		SupportsReset:      false,
	}, nil
}

func (p *Provider) ResetQuota(_ context.Context, _ abi.QuotaResetRequest) (abi.QuotaResetResponse, error) {
	return abi.QuotaResetResponse{
		Success: false,
		Message: "AWS Quick does not support remote quota reset.",
	}, nil
}

func (p *Provider) FetchQuota(ctx context.Context, req abi.QuotaFetchRequest) (abi.QuotaFetchResponse, error) {
	cfg := p.cfgStore.Get()
	if !cfg.Enabled {
		return abi.QuotaFetchResponse{}, abi.NewError(abi.ErrorCodeNotImplemented, "cpa-awsquick plugin is disabled by configuration", http.StatusServiceUnavailable)
	}
	cred, ok, err := auth.ParseRawCredential(req.StorageJSON, req.AuthID, cfg)
	if err != nil || !ok {
		return abi.QuotaFetchResponse{}, abi.NewError(abi.ErrorCodeUnauthorized, "invalid awsquick storage_json for quota fetch", http.StatusUnauthorized)
	}
	proxyState := auth.ResolveAccountProxyState(req.Attributes, req.Metadata, nil, cred.ProxyURL)
	cred.ProxyURL = proxyState.StorageValue()
	if p.authMgr != nil {
		if latest, ok := p.authMgr.PreferNewerCached(req.AuthID, cred, time.Now().UTC()); ok {
			latest.ProxyURL = proxyState.StorageValue()
			cred = latest
		} else {
			p.authMgr.RememberCredential(req.AuthID, cred)
		}
	}

	proxyURL := proxyState.EffectiveProxy(cfg.ProxyURL, req.Host.ProxyURL)
	if p.authMgr != nil {
		p.authMgr.RecordHostProxy(req.Host.ProxyURL)
		p.authMgr.RecordHostAuthDir(req.Host.AuthDir)
		p.authMgr.SyncCachedProxyForCredential(req.AuthID, &cred, proxyState.StorageValue())
	}

	refreshedAfter401 := false
	var preRefreshErr error
	if p.authMgr != nil && cred.RefreshToken != "" && cred.NeedsRefresh(time.Now().UTC(), 30*time.Second) {
		if refreshed, rErr := p.authMgr.RefreshCredential(ctx, req.AuthID, cred, proxyURL, true); rErr == nil {
			cred = refreshed
		} else {
			preRefreshErr = rErr
			// Avoid hammering OIDC /token a second time in the same FetchQuota call when
			// proactive refresh already failed with an auth/permission/rate-limit error.
			if abiErr := abi.AsError(rErr); abiErr != nil &&
				(abiErr.HTTPStatus == http.StatusUnauthorized || abiErr.HTTPStatus == http.StatusForbidden || abiErr.HTTPStatus == http.StatusTooManyRequests) {
				refreshedAfter401 = true
			}
		}
	}
	for {
		if cred.IsGateway() && strings.TrimSpace(cred.EffectiveAWSAccountID()) == "" && p.authMgr != nil {
			// Best-effort identity backfill for imported social_gateway credentials lacking aws_account_id.
			if enriched, eErr := p.authMgr.EnsureUserIdentity(ctx, req.AuthID, cred, proxyURL); eErr == nil {
				cred = enriched
			} else if abiErr := abi.AsError(eErr); abiErr != nil && abiErr.HTTPStatus == http.StatusUnauthorized {
				if !refreshedAfter401 && cred.RefreshToken != "" {
					refreshedAfter401 = true
					if refreshed, rErr := p.authMgr.RefreshCredentialAfter401(ctx, req.AuthID, cred, proxyURL); rErr == nil {
						cred = refreshed
						if enriched2, eErr2 := p.authMgr.EnsureUserIdentity(ctx, req.AuthID, cred, proxyURL); eErr2 == nil {
							cred = enriched2
						} else if strings.TrimSpace(cred.EffectiveAWSAccountID()) == "" {
							if abiErr2 := abi.AsError(eErr2); abiErr2 != nil && abiErr2.HTTPStatus == http.StatusUnauthorized {
								return abi.QuotaFetchResponse{}, eErr2
							}
						}
					} else {
						return abi.QuotaFetchResponse{}, rErr
					}
				} else if strings.TrimSpace(cred.EffectiveAWSAccountID()) == "" {
					if preRefreshErr != nil {
						return abi.QuotaFetchResponse{}, preRefreshErr
					}
					return abi.QuotaFetchResponse{}, eErr
				}
			}
		}
		token := strings.TrimSpace(cred.PreferredAIDPToken())
		if token == "" {
			token = strings.TrimSpace(cred.AccessToken)
		}
		target := quickapi.Target{
			TenantURL:    cred.EffectiveTenantURL(cfg),
			BearerToken:  token,
			ProxyURL:     proxyURL,
			IsGateway:    cred.IsGateway(),
			AWSAccountID: cred.EffectiveAWSAccountID(),
			OutpostID:    cred.EffectiveOutpostID(cfg),
		}
		raw, status, apiBody, innerStatus, err := quickapi.InvokeAgentRPC(ctx, cfg, target, "profile/usage", http.MethodGet, nil, nil)
		if err != nil {
			if innerStatus == http.StatusUnauthorized {
				if !refreshedAfter401 && p.authMgr != nil && cred.RefreshToken != "" {
					refreshedAfter401 = true
					refreshed, rErr := p.authMgr.RefreshCredentialAfter401(ctx, req.AuthID, cred, proxyURL)
					if rErr != nil {
						return abi.QuotaFetchResponse{}, rErr
					}
					cred = refreshed
					continue
				}
				if preRefreshErr != nil {
					return abi.QuotaFetchResponse{}, preRefreshErr
				}
				return abi.QuotaFetchResponse{}, classifyHTTPQuotaError(innerStatus, raw)
			}
			if innerStatus >= 400 {
				return abi.QuotaFetchResponse{}, classifyHTTPQuotaError(innerStatus, raw)
			}
			if abi.AsError(err) != nil && strings.Contains(err.Error(), "requires tenant_url") {
				return abi.QuotaFetchResponse{}, err
			}
			if status >= 200 && status < 300 {
				return abi.QuotaFetchResponse{}, abi.NewError(abi.ErrorCodeTransientTransport, "decode profile/usage response: "+err.Error(), http.StatusBadGateway)
			}
			return abi.QuotaFetchResponse{}, err
		}
		if status == http.StatusUnauthorized {
			if !refreshedAfter401 && p.authMgr != nil && cred.RefreshToken != "" {
				refreshedAfter401 = true
				refreshed, rErr := p.authMgr.RefreshCredentialAfter401(ctx, req.AuthID, cred, proxyURL)
				if rErr != nil {
					return abi.QuotaFetchResponse{}, rErr
				}
				cred = refreshed
				continue
			}
			if preRefreshErr != nil {
				return abi.QuotaFetchResponse{}, preRefreshErr
			}
		}
		if status < 200 || status >= 300 {
			return abi.QuotaFetchResponse{}, classifyHTTPQuotaError(status, raw)
		}
		if innerStatus == http.StatusUnauthorized {
			if !refreshedAfter401 && p.authMgr != nil && cred.RefreshToken != "" {
				refreshedAfter401 = true
				refreshed, rErr := p.authMgr.RefreshCredentialAfter401(ctx, req.AuthID, cred, proxyURL)
				if rErr != nil {
					return abi.QuotaFetchResponse{}, rErr
				}
				cred = refreshed
				continue
			}
			if preRefreshErr != nil {
				return abi.QuotaFetchResponse{}, preRefreshErr
			}
		}
		if innerStatus >= 400 {
			return abi.QuotaFetchResponse{}, classifyHTTPQuotaError(innerStatus, raw)
		}

		return mapUsageBodyToQuota(apiBody), nil
	}
}

func mapUsageBodyToQuota(body map[string]any) abi.QuotaFetchResponse {
	resp := abi.QuotaFetchResponse{}
	if body == nil {
		return resp
	}
	extractSubscription := func(src map[string]any) {
		if resp.Subscription != nil || src == nil {
			return
		}
		if sub, ok := src["subscription"].(map[string]any); ok {
			subType := firstStr(sub, "subscription_type", "subscriptionType", "plan", "tier")
			if subType != "" {
				resp.Subscription = &abi.QuotaSubscription{
					Plan:     subType,
					TierName: subType,
					TierID:   firstStr(sub, "tier_id", "tierId", "subscription_id"),
				}
			}
		}
	}
	// Preserve top-level `subscription` metadata and unwrap up to 2 nested `data` / `usage`
	// envelopes (e.g. `{"subscription":..., "data":{"usage":{"session":...}}}`).
	extractSubscription(body)
	for depth := 0; depth < 2; depth++ {
		if _, hasSess := body["session"]; hasSess {
			break
		}
		if _, hasMon := body["monthly"]; hasMon {
			break
		}
		unwrapped := false
		for _, wrapKey := range []string{"data", "usage"} {
			if nested, ok := body[wrapKey].(map[string]any); ok && nested != nil {
				body = nested
				extractSubscription(body)
				unwrapped = true
				break
			}
		}
		if !unwrapped {
			break
		}
	}

	if s, ok := body["session"].(map[string]any); ok {
		used, limit, frac, hasBucket, reset := parseBucketMetrics(s)
		resp.Summary = append(resp.Summary,
			abi.QuotaMetric{Key: "session_used", Label: "Session Used", Value: used, Unit: "minutes", Format: "number"},
			abi.QuotaMetric{Key: "session_limit", Label: "Session Limit", Value: limit, Unit: "minutes", Format: "number"},
		)
		if hasBucket {
			resp.Groups = append(resp.Groups, abi.QuotaGroup{
				DisplayName: "Session Quota",
				Buckets: []abi.QuotaBucket{
					{
						Window:            "session",
						RemainingFraction: frac,
						ResetTime:         reset,
						Description:       "Active session usage minutes",
					},
				},
			})
		}
	}

	if m, ok := body["monthly"].(map[string]any); ok {
		used, limit, frac, hasBucket, reset := parseBucketMetrics(m)
		resp.Summary = append(resp.Summary,
			abi.QuotaMetric{Key: "monthly_used", Label: "Monthly Used", Value: used, Unit: "minutes", Format: "number"},
			abi.QuotaMetric{Key: "monthly_limit", Label: "Monthly Limit", Value: limit, Unit: "minutes", Format: "number"},
		)
		if hasBucket {
			resp.Groups = append(resp.Groups, abi.QuotaGroup{
				DisplayName: "Monthly Quota",
				Buckets: []abi.QuotaBucket{
					{
						Window:            "monthly",
						RemainingFraction: frac,
						ResetTime:         reset,
						Description:       "Included monthly active usage minutes",
					},
				},
			})
		}
	}

	om, okOM := body["overage_monthly"].(map[string]any)
	if !okOM {
		om, okOM = body["overageMonthly"].(map[string]any)
	}
	if okOM {
		used, limit, frac, hasBucket, reset := parseBucketMetrics(om)
		resp.Summary = append(resp.Summary,
			abi.QuotaMetric{Key: "overage_used", Label: "Overage Used", Value: used, Unit: "minutes", Format: "number"},
			abi.QuotaMetric{Key: "overage_limit", Label: "Overage Limit", Value: limit, Unit: "minutes", Format: "number"},
		)
		if hasBucket {
			resp.Groups = append(resp.Groups, abi.QuotaGroup{
				DisplayName: "Monthly Overage Quota",
				Buckets: []abi.QuotaBucket{
					{
						Window:            "overage_monthly",
						RemainingFraction: frac,
						ResetTime:         reset,
						Description:       "Monthly overage pool minutes",
					},
				},
			})
		}
	}

	return resp
}

func parseBucketMetrics(m map[string]any) (used, limit, remainingFraction float64, hasBucket bool, reset string) {
	used, hasUsed := floatFromMapOK(m, "used", "consumed", "used_minutes", "usedMinutes")
	limit, _ = floatFromMapOK(m, "limit", "total", "max", "limit_minutes", "limitMinutes")
	rem, hasRem := floatFromMapOK(m, "remaining", "remaining_minutes", "remainingMinutes", "available")
	remFrac, hasRemFrac := floatFromMapOK(m, "remaining_fraction", "remainingFraction")
	reset = parseResetTime(m, "resets_at", "reset_at", "resetAt", "resetTime", "next_reset_at")

	if !hasUsed && hasRem && limit > 0 {
		used = limit - rem
		if used < 0 {
			used = 0
		}
	}
	if hasRemFrac {
		remainingFraction = remFrac
	} else if limit > 0 {
		if !hasUsed && hasRem {
			remainingFraction = rem / limit
		} else {
			remainingFraction = (limit - used) / limit
		}
	}
	if math.IsNaN(remainingFraction) || math.IsInf(remainingFraction, 0) {
		remainingFraction = 0
	}
	if remainingFraction < 0 {
		remainingFraction = 0
	}
	if remainingFraction > 1 {
		remainingFraction = 1
	}
	return used, limit, remainingFraction, limit > 0 || hasRemFrac, reset
}

func formatUnixAuto(ts int64) string {
	// Heuristic: timestamps > 1e12 are Unix milliseconds (e.g., 1700000000000).
	if ts > 1_000_000_000_000 {
		return time.UnixMilli(ts).UTC().Format(time.RFC3339)
	}
	return time.Unix(ts, 0).UTC().Format(time.RFC3339)
}

func parseResetTime(m map[string]any, keys ...string) string {
	for _, k := range keys {
		v, ok := m[k]
		if !ok || v == nil {
			continue
		}
		switch t := v.(type) {
		case string:
			if strings.TrimSpace(t) != "" {
				return strings.TrimSpace(t)
			}
		case float64:
			if t > 0 {
				return formatUnixAuto(int64(t))
			}
		case int64:
			if t > 0 {
				return formatUnixAuto(t)
			}
		case json.Number:
			if n, err := t.Int64(); err == nil && n > 0 {
				return formatUnixAuto(n)
			}
		}
	}
	return ""
}

func classifyHTTPQuotaError(status int, raw []byte) *abi.Error {
	snippet := abi.RedactText(strings.TrimSpace(string(raw)))
	if len(snippet) > 256 {
		cut := 256
		for cut > 0 && (snippet[cut]&0xc0) == 0x80 {
			cut--
		}
		snippet = snippet[:cut] + "..."
	}
	msg := "quota fetch failed (" + http.StatusText(status) + "): " + snippet
	switch {
	case status == http.StatusUnauthorized:
		return abi.NewError(abi.ErrorCodeUnauthorized, msg, status)
	case status == http.StatusPaymentRequired:
		return abi.NewError(abi.ErrorCodeCredentialQuota, msg, status)
	case status == http.StatusForbidden:
		return abi.NewError(abi.ErrorCodeForbidden, msg, status)
	case status == http.StatusTooManyRequests:
		return abi.NewError(abi.ErrorCodeTransientRateLimit, msg, status)
	case status >= 500:
		return abi.NewError(abi.ErrorCodeTransientTransport, msg, status)
	default:
		return abi.NewError(abi.ErrorCodeRequestScoped, msg, status)
	}
}

func floatFromMap(m map[string]any, keys ...string) float64 {
	v, _ := floatFromMapOK(m, keys...)
	return v
}

func floatFromMapOK(m map[string]any, keys ...string) (float64, bool) {
	for _, k := range keys {
		raw, exists := m[k]
		if !exists || raw == nil {
			continue
		}
		switch v := raw.(type) {
		case float64:
			if !math.IsNaN(v) && !math.IsInf(v, 0) {
				return v, true
			}
		case int64:
			return float64(v), true
		case int:
			return float64(v), true
		case json.Number:
			if f, err := v.Float64(); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
				return f, true
			}
		case string:
			if f, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
				return f, true
			}
		}
	}
	return 0, false
}

func firstStr(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := m[k].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}
