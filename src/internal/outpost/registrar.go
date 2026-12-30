package outpost

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
	"github.com/google/uuid"
)

const (
	SourceOverride      = "override"
	SourceStored        = "stored"
	SourceRegistered    = "registered"
	SourceFallbackEmpty = "fallback_empty"
)

// Logger aliases abi.Logger for backward compatibility across packages.
type Logger = abi.Logger

// ResolveRequest carries stored per-account identity fields and bearer credentials
// needed when optional HTTPS Outpost registration is configured.
type ResolveRequest struct {
	ExistingOutpostID        string
	ExistingClientInstanceID string
	AccessToken              string
	IDToken                  string
	ActorARN                 string
	TenantURL                string
	ProxyURL                 string
}

// ResolveResult captures the effective outpost_id and stable client_instance_id.
type ResolveResult struct {
	OutpostID        string
	ClientInstanceID string
	Source           string
	Changed          bool
}

// Registrar resolves outpost_id and client_instance_id without hijacking live
// desktop outposts via listOutposts.
type Registrar struct {
	logger Logger
}

func NewRegistrar(logger Logger) *Registrar {
	return &Registrar{logger: logger}
}

// EnsureClientInstanceID returns a normalized existing UUID/ID or generates a new UUID v4.
func EnsureClientInstanceID(existing string) string {
	trimmed := strings.TrimSpace(existing)
	if trimmed != "" {
		return trimmed
	}
	return uuid.NewString()
}

// Resolve returns effective outpost_id and client_instance_id following the priority order:
// 1. config.outpost_id_override
// 2. config.outpost_registration_url (reusing stored outpost_id when present, else registering)
// 3. config.use_stored_outpost_id && existing stored outpost_id
// 4. silent empty string fallback (prevents hijacking an active desktop Outpost ID)
func (r *Registrar) Resolve(ctx context.Context, cfg config.Config, req ResolveRequest) ResolveResult {
	cid := EnsureClientInstanceID(req.ExistingClientInstanceID)
	cidChanged := cid != strings.TrimSpace(req.ExistingClientInstanceID)
	existing := strings.TrimSpace(req.ExistingOutpostID)

	if override := strings.TrimSpace(cfg.OutpostIDOverride); override != "" {
		return ResolveResult{
			OutpostID:        override,
			ClientInstanceID: cid,
			Source:           SourceOverride,
			Changed:          cidChanged || override != existing,
		}
	}

	regURL := strings.TrimSpace(cfg.OutpostRegistrationURL)
	if regURL != "" {
		if existing != "" {
			return ResolveResult{
				OutpostID:        existing,
				ClientInstanceID: cid,
				Source:           SourceStored,
				Changed:          cidChanged,
			}
		}
		registered, err := r.registerViaHTTPS(ctx, cfg, req, regURL, cid)
		if err != nil || strings.TrimSpace(registered) == "" {
			errMsg := "empty outpost_id in response"
			if err != nil {
				errMsg = err.Error()
			}
			r.warn("outpost HTTPS registration failed; falling back to empty outpost_id", map[string]any{
				"registration_url":   regURL,
				"client_instance_id": cid,
				"error":              errMsg,
			})
			return ResolveResult{
				OutpostID:        "",
				ClientInstanceID: cid,
				Source:           SourceFallbackEmpty,
				Changed:          cidChanged,
			}
		}
		return ResolveResult{
			OutpostID:        registered,
			ClientInstanceID: cid,
			Source:           SourceRegistered,
			Changed:          true,
		}
	}

	if cfg.UseStoredOutpostID && existing != "" {
		return ResolveResult{
			OutpostID:        existing,
			ClientInstanceID: cid,
			Source:           SourceStored,
			Changed:          cidChanged,
		}
	}

	return ResolveResult{
		OutpostID:        "",
		ClientInstanceID: cid,
		Source:           SourceFallbackEmpty,
		Changed:          cidChanged,
	}
}

func (r *Registrar) registerViaHTTPS(
	ctx context.Context,
	cfg config.Config,
	req ResolveRequest,
	regURL string,
	clientInstanceID string,
) (string, error) {
	payload := map[string]any{
		"clientInstanceId":   clientInstanceID,
		"client_instance_id": clientInstanceID,
		"surface":            config.DefaultSurfaceType,
		"surfaceType":        config.DefaultSurfaceType,
		"appVersion":         cfg.ClientVersion,
		"app_version":        cfg.ClientVersion,
	}
	if strings.TrimSpace(req.ActorARN) != "" {
		payload["actorArn"] = strings.TrimSpace(req.ActorARN)
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}

	token := strings.TrimSpace(req.AccessToken)
	if token == "" {
		token = strings.TrimSpace(req.IDToken)
	}
	headers := map[string]string{
		"Content-Type": "application/json",
		"Accept":       "application/json",
	}

	resp, err := transport.DoQuickREST(
		ctx,
		cfg,
		req.ProxyURL,
		http.MethodPost,
		regURL,
		token,
		headers,
		bodyBytes,
		15*time.Second,
		transport.TLSOptions{},
	)
	if err != nil {
		return "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", &RegistrationHTTPError{StatusCode: resp.StatusCode, Body: string(resp.Body)}
	}

	return extractOutpostID(resp.Body), nil
}

func extractOutpostID(body []byte) string {
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		return ""
	}
	for _, key := range []string{"outpostId", "outpost_id", "id"} {
		if s, ok := raw[key].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	if data, ok := raw["data"].(map[string]any); ok {
		for _, key := range []string{"outpostId", "outpost_id", "id"} {
			if s, ok := data[key].(string); ok && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func (r *Registrar) warn(msg string, fields map[string]any) {
	if r != nil && r.logger != nil {
		r.logger.Log("warn", msg, fields)
	}
}

type RegistrationHTTPError struct {
	StatusCode int
	Body       string
}

func (e *RegistrationHTTPError) Error() string {
	body := abi.RedactAndTruncateUTF8(e.Body, 256)
	return "outpost registration HTTP " + http.StatusText(e.StatusCode) + ": " + body
}
