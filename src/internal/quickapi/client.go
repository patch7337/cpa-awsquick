package quickapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
)

// StatusToABIError converts an HTTP or inner QBS/Gateway status code into a structured *abi.Error
// so callers consistently preserve 401/403/429 refresh and cooldown semantics.
func StatusToABIError(status int, prefix, detail string) *abi.Error {
	msg := strings.TrimSpace(detail)
	if prefix != "" {
		if msg != "" {
			msg = fmt.Sprintf("%s HTTP %d: %s", prefix, status, abi.RedactText(msg))
		} else {
			msg = fmt.Sprintf("%s HTTP %d", prefix, status)
		}
	} else {
		msg = abi.RedactText(msg)
	}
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
		if status >= 400 && status < 500 {
			return abi.NewError(abi.ErrorCodeRequestScoped, msg, status)
		}
		return abi.NewError(abi.ErrorCodeTransientTransport, msg, http.StatusBadGateway)
	}
}

// Target encapsulates the endpoint routing, auth token, and DataPlane vs Gateway mode
// for Amazon Quick REST / QBS-Event / Gateway RPC calls.
type Target struct {
	TenantURL        string
	BearerToken      string
	ProxyURL         string
	IsGateway        bool
	AWSAccountID     string
	OutpostID        string
	WorkingSessionID string
}

func (t Target) effectiveTenantURL() string {
	u := strings.TrimRight(strings.TrimSpace(t.TenantURL), "/")
	if u == "" && !t.IsGateway {
		return config.DefaultSocialDataPlaneBaseURL
	}
	return u
}

func effectiveAppVersion(cfg config.Config) string {
	if v := strings.TrimSpace(cfg.ClientVersion); v != "" {
		return v
	}
	return config.DefaultClientVersion
}

// InvokeAgentRPC executes an inner Quick agent API call transparently over either:
//   - Gateway RPC: POST {tenantURL}/accounts/{awsAccountID}/invocations/rpc?innerPath=...
//   - DataPlane QBS-Event: POST {tenantURL}/integration/quick-work/qbs-event (eventType="invokeAgent")
//
// When the outer HTTP status is non-2xx, apiBody is nil and httpStatus/raw are returned
// directly so callers can handle 401 token refresh or 404/405 feature fallbacks.
func InvokeAgentRPC(
	ctx context.Context,
	cfg config.Config,
	target Target,
	innerPath string,
	method string,
	extraQuery map[string]string,
	body map[string]any,
) (raw []byte, httpStatus int, apiBody map[string]any, innerStatus int, err error) {
	tenantURL := target.effectiveTenantURL()
	appVer := effectiveAppVersion(cfg)
	if strings.TrimSpace(method) == "" {
		method = http.MethodGet
	}
	if body == nil {
		body = map[string]any{}
	}

	if target.IsGateway {
		awsAccountID := strings.TrimSpace(target.AWSAccountID)
		if tenantURL == "" || awsAccountID == "" {
			return nil, 0, nil, 0, abi.NewError(abi.ErrorCodeRequestScoped, "gateway RPC requires tenant_url and aws_account_id", http.StatusBadRequest)
		}
		q := url.Values{}
		q.Set("innerPath", innerPath)
		q.Set("_method", method)
		q.Set("surfaceType", config.DefaultSurfaceType)
		q.Set("appVersion", appVer)
		if oid := strings.TrimSpace(target.OutpostID); oid != "" {
			q.Set("outpostId", oid)
		}
		for k, v := range extraQuery {
			if strings.TrimSpace(k) != "" {
				q.Set(k, v)
			}
		}
		bodyBytes, mErr := json.Marshal(body)
		if mErr != nil {
			return nil, 0, nil, 0, mErr
		}
		endpoint := tenantURL + "/accounts/" + url.PathEscape(awsAccountID) + "/invocations/rpc?" + q.Encode()
		resp, reqErr := transport.DoQuickREST(
			ctx,
			cfg,
			target.ProxyURL,
			http.MethodPost,
			endpoint,
			target.BearerToken,
			map[string]string{
				"Content-Type": "application/json",
				"Accept":       "application/json",
			},
			bodyBytes,
			20*time.Second,
			transport.TLSOptions{},
		)
		if reqErr != nil {
			return nil, 0, nil, 0, abi.NewError(abi.ErrorCodeTransientTransport, fmt.Sprintf("gateway %s request failed: %s", innerPath, reqErr.Error()), http.StatusBadGateway)
		}
		raw, httpStatus = resp.Body, resp.StatusCode
	} else {
		queryParams := map[string]any{
			"_method":     method,
			"surfaceType": config.DefaultSurfaceType,
			"appVersion":  appVer,
		}
		if oid := strings.TrimSpace(target.OutpostID); oid != "" {
			queryParams["outpostId"] = oid
		}
		for k, v := range extraQuery {
			if strings.TrimSpace(k) != "" {
				queryParams[k] = v
			}
		}
		invokeBody := map[string]any{
			"path":        innerPath,
			"queryParams": queryParams,
			"body":        body,
		}
		if oid := strings.TrimSpace(target.OutpostID); oid != "" {
			invokeBody["outpostId"] = oid
		}
		if wsid := strings.TrimSpace(target.WorkingSessionID); wsid != "" {
			invokeBody["workingSessionId"] = wsid
		}
		payload := map[string]any{
			"eventType": "invokeAgent",
			"eventBody": map[string]any{
				"invokeAgent": invokeBody,
			},
		}
		raw, httpStatus, err = CallQBSEvent(ctx, cfg, tenantURL, target.BearerToken, target.ProxyURL, payload)
		if err != nil {
			return nil, 0, nil, 0, err
		}
	}

	if httpStatus < 200 || httpStatus >= 300 {
		return raw, httpStatus, nil, 0, nil
	}
	apiBody, innerStatus, err = UnwrapRPCResponse(target.IsGateway, raw)
	if err != nil {
		return raw, httpStatus, apiBody, innerStatus, err
	}
	return raw, httpStatus, apiBody, innerStatus, nil
}

// CallControlPlane executes a Quick control-plane operation (such as searchAgents,
// describeAgent, or createAgent) transparently across Gateway REST (/v1/accounts/{id}/...)
// and DataPlane QBS user-events (eventType).
func CallControlPlane(
	ctx context.Context,
	cfg config.Config,
	target Target,
	eventType string,
	gwMethod string,
	gwRelativePath string,
	gwQuery url.Values,
	body map[string]any,
) (respMap map[string]any, httpStatus int, raw []byte, err error) {
	tenantURL := target.effectiveTenantURL()
	if target.IsGateway {
		awsAccountID := strings.TrimSpace(target.AWSAccountID)
		if tenantURL == "" || awsAccountID == "" {
			return nil, 0, nil, abi.NewError(abi.ErrorCodeRequestScoped, "gateway control-plane call requires tenant_url and aws_account_id", http.StatusBadRequest)
		}
		endpoint := tenantURL + "/v1/accounts/" + url.PathEscape(awsAccountID) + "/" + strings.TrimLeft(gwRelativePath, "/")
		if len(gwQuery) > 0 {
			endpoint += "?" + gwQuery.Encode()
		}
		return CallGatewayJSON(ctx, cfg, target.ProxyURL, gwMethod, endpoint, target.BearerToken, body)
	}

	payload := map[string]any{
		"eventType": eventType,
		"eventBody": map[string]any{
			eventType: body,
		},
	}
	raw, httpStatus, err = CallQBSEvent(ctx, cfg, tenantURL, target.BearerToken, target.ProxyURL, payload)
	if err != nil {
		return nil, 0, nil, err
	}
	if httpStatus < 200 || httpStatus >= 300 {
		return nil, httpStatus, raw, nil
	}
	respMap, err = UnwrapQBSUserEventResponse(raw, eventType)
	if err != nil {
		// Outer HTTP 200 can wrap a QBS auth/permission error (e.g. ExpiredTokenException);
		// infer the true HTTP status so agent discovery triggers 401 refresh cleanly.
		var top map[string]any
		_ = json.Unmarshal(raw, &top)
		inferred := inferQBSErrorStatus(top, err.Error())
		if inferred == http.StatusBadGateway {
			if er, ok := top["eventResponse"].(map[string]any); ok {
				inferred = inferQBSErrorStatus(er, err.Error())
				if inferred == http.StatusBadGateway {
					respKey := eventType + "Response"
					for k, v := range er {
						if strings.EqualFold(k, respKey) && v != nil {
							if subObj, okObj := AsJSONObject(v); okObj {
								inferred = inferQBSErrorStatus(subObj, err.Error())
							}
							break
						}
					}
				}
			}
		}
		return nil, inferred, raw, err
	}
	return respMap, httpStatus, raw, nil
}

// UnwrapRPCResponse decodes either a DataPlane QBS invokeAgent envelope or a Gateway RPC
// response (supporting direct JSON, api_response / apiResponse wrappers, base64 body, and statusCode).
func UnwrapRPCResponse(isGateway bool, raw []byte) (map[string]any, int, error) {
	if !isGateway {
		return UnwrapQBSEventResponse(raw)
	}
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		return nil, 0, err
	}
	// Detect top-level Gateway/Lambda exception envelopes wrapped inside HTTP 200 JSON
	// BEFORE unwrapping api_response / statusCode / body sub-envelopes.
	if errMsg := extractQBSExceptionMessage(root); errMsg != "" {
		return root, inferQBSErrorStatus(root, errMsg), fmt.Errorf("gateway rpc error: %s", abi.RedactText(errMsg))
	}
	if _, hasER := root["eventResponse"]; hasER {
		return UnwrapQBSEventResponse(raw)
	}
	if apiResp, ok := AsJSONObject(root["api_response"]); ok {
		return UnwrapAPIResponseMap(apiResp, 200)
	}
	if apiResp, ok := AsJSONObject(root["apiResponse"]); ok {
		return UnwrapAPIResponseMap(apiResp, 200)
	}
	if _, hasStatus := root["statusCode"]; hasStatus {
		return UnwrapAPIResponseMap(root, 200)
	}
	if _, hasStatusSnake := root["status_code"]; hasStatusSnake {
		return UnwrapAPIResponseMap(root, 200)
	}
	if _, hasBody := root["body"]; hasBody {
		return UnwrapAPIResponseMap(root, 200)
	}
	return root, 200, nil
}
