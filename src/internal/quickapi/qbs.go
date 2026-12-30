package quickapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
)

const QBSEventPath = "/integration/quick-work/qbs-event"

// CallQBSEvent invokes POST {tenantURL}/integration/quick-work/qbs-event using Quick desktop REST headers.
func CallQBSEvent(
	ctx context.Context,
	cfg config.Config,
	tenantURL, bearerToken, proxyURL string,
	payload map[string]any,
) ([]byte, int, error) {
	if strings.TrimSpace(tenantURL) == "" {
		tenantURL = config.DefaultSocialDataPlaneBaseURL
	}
	endpoint := strings.TrimRight(tenantURL, "/") + QBSEventPath
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, 0, err
	}
	headers := map[string]string{
		"Content-Type": "application/json",
		"Accept":       "application/json",
	}
	resp, err := transport.DoQuickREST(
		ctx,
		cfg,
		proxyURL,
		http.MethodPost,
		endpoint,
		bearerToken,
		headers,
		bodyBytes,
		20*time.Second,
		transport.TLSOptions{},
	)
	if err != nil {
		return nil, 0, abi.NewError(abi.ErrorCodeTransientTransport, "qbs-event request failed: "+err.Error(), http.StatusBadGateway)
	}
	return resp.Body, resp.StatusCode, nil
}

// CallGatewayJSON invokes an authenticated JSON REST request against a Quick Gateway endpoint.
func CallGatewayJSON(
	ctx context.Context,
	cfg config.Config,
	proxyURL, method, endpoint, bearerToken string,
	body map[string]any,
) (map[string]any, int, []byte, error) {
	var bodyBytes []byte
	headers := map[string]string{"Accept": "application/json"}
	if body != nil {
		var err error
		bodyBytes, err = json.Marshal(body)
		if err != nil {
			return nil, 0, nil, err
		}
		headers["Content-Type"] = "application/json"
	}
	resp, err := transport.DoQuickREST(
		ctx,
		cfg,
		proxyURL,
		method,
		endpoint,
		bearerToken,
		headers,
		bodyBytes,
		20*time.Second,
		transport.TLSOptions{},
	)
	if err != nil {
		return nil, 0, nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, resp.StatusCode, resp.Body, nil
	}
	if len(strings.TrimSpace(string(resp.Body))) == 0 {
		return map[string]any{}, resp.StatusCode, resp.Body, nil
	}
	var out map[string]any
	if err := json.Unmarshal(resp.Body, &out); err != nil {
		return nil, resp.StatusCode, resp.Body, fmt.Errorf("invalid json: %w", err)
	}
	if errMsg := extractQBSExceptionMessage(out); errMsg != "" {
		return out, inferQBSErrorStatus(out, errMsg), resp.Body, fmt.Errorf("gateway control-plane error: %s", abi.RedactText(errMsg))
	}
	return out, resp.StatusCode, resp.Body, nil
}

// UnwrapQBSUserEventResponse extracts eventResponse.<eventType>Response from a QBS user-event response.
func UnwrapQBSUserEventResponse(raw []byte, eventType string) (map[string]any, error) {
	var top map[string]any
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil, fmt.Errorf("invalid envelope json: %w", err)
	}
	if errMsg := extractQBSExceptionMessage(top); errMsg != "" {
		return nil, fmt.Errorf("%s", abi.RedactText(errMsg))
	}
	if er, ok := top["eventResponse"].(map[string]any); ok {
		if errMsg := extractQBSExceptionMessage(er); errMsg != "" {
			return nil, fmt.Errorf("%s", abi.RedactText(errMsg))
		}
		respKey := eventType + "Response"
		if val, exists := er[respKey]; exists && val != nil {
			if obj, okObj := AsJSONObject(val); okObj {
				if errMsg := extractQBSExceptionMessage(obj); errMsg != "" {
					return nil, fmt.Errorf("%s", abi.RedactText(errMsg))
				}
				return obj, nil
			}
		}
		for k, v := range er {
			if strings.EqualFold(k, respKey) && v != nil {
				if obj, okObj := AsJSONObject(v); okObj {
					if errMsg := extractQBSExceptionMessage(obj); errMsg != "" {
						return nil, fmt.Errorf("%s", abi.RedactText(errMsg))
					}
					return obj, nil
				}
			}
		}
		return nil, fmt.Errorf("qbs-event response missing %s", respKey)
	}
	return top, nil
}

// UnwrapQBSEventResponse extracts eventResponse.invokeAgentResponse (object OR JSON string),
// api_response envelopes (`type=="api_response"` or `api_response` wrapper), and stringified/base64 body.
func UnwrapQBSEventResponse(raw []byte) (map[string]any, int, error) {
	var top map[string]any
	if err := json.Unmarshal(raw, &top); err != nil {
		return nil, 0, err
	}

	if errMsg := extractQBSExceptionMessage(top); errMsg != "" {
		errStatus := inferQBSErrorStatus(top, errMsg)
		return top, errStatus, fmt.Errorf("qbs-event error: %s", abi.RedactText(errMsg))
	}

	node := top
	if er, ok := node["eventResponse"].(map[string]any); ok {
		node = er
		if errMsg := extractQBSExceptionMessage(node); errMsg != "" {
			errStatus := inferQBSErrorStatus(node, errMsg)
			return node, errStatus, fmt.Errorf("qbs-event error: %s", abi.RedactText(errMsg))
		}
	}
	if iar, ok := AsJSONObject(node["invokeAgentResponse"]); ok {
		node = iar
		if errMsg := extractQBSExceptionMessage(node); errMsg != "" {
			errStatus := inferQBSErrorStatus(node, errMsg)
			return node, errStatus, fmt.Errorf("qbs-event error: %s", abi.RedactText(errMsg))
		}
	}
	innerStatus := extractHTTPStatusField(node, 200)

	if strings.EqualFold(findStringField(node, "type"), "api_response") {
		return UnwrapAPIResponseMap(node, innerStatus)
	}
	if apiResp, ok := AsJSONObject(node["api_response"]); ok {
		return UnwrapAPIResponseMap(apiResp, innerStatus)
	}
	if apiResp, ok := AsJSONObject(node["apiResponse"]); ok {
		return UnwrapAPIResponseMap(apiResp, innerStatus)
	}
	if _, hasBody := node["body"]; hasBody {
		return UnwrapAPIResponseMap(node, innerStatus)
	}
	return node, innerStatus, nil
}

// UnwrapAPIResponseMap unwraps an inner API response envelope (including optional base64 body_encoding
// and JSON-stringified body) and returns (bodyMap, innerStatusCode, nil).
func UnwrapAPIResponseMap(m map[string]any, fallbackStatus int) (map[string]any, int, error) {
	innerStatus := extractHTTPStatusField(m, fallbackStatus)
	if errMsg := extractQBSExceptionMessage(m); errMsg != "" {
		st := innerStatus
		if st < 400 {
			st = inferQBSErrorStatus(m, errMsg)
		}
		return m, st, fmt.Errorf("qbs api_response error: %s", abi.RedactText(errMsg))
	}
	bodyVal := m["body"]
	if enc := strings.ToLower(findStringField(m, "body_encoding", "bodyEncoding")); enc == "base64" {
		if rawStr, ok := bodyVal.(string); ok {
			decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rawStr))
			if err != nil {
				decoded, err = base64.RawStdEncoding.DecodeString(strings.TrimSpace(rawStr))
			}
			if err == nil {
				bodyVal = string(decoded)
				m["body"] = bodyVal
			}
		}
	}
	if bodyMap, ok := AsJSONObject(bodyVal); ok {
		if errMsg := extractQBSExceptionMessage(bodyMap); errMsg != "" {
			st := innerStatus
			if st < 400 {
				st = inferQBSErrorStatus(bodyMap, errMsg)
			}
			return bodyMap, st, fmt.Errorf("qbs api_response error: %s", abi.RedactText(errMsg))
		}
		return bodyMap, innerStatus, nil
	}
	return m, innerStatus, nil
}

func extractHTTPStatusField(m map[string]any, fallback int) int {
	for _, k := range []string{"statusCode", "status_code", "status"} {
		if v := intFromAny(m[k], 0); v >= 100 && v <= 599 {
			return v
		}
	}
	return fallback
}

// AsJSONObject coerces a map[string]any or a JSON object string into map[string]any.
func AsJSONObject(v any) (map[string]any, bool) {
	switch x := v.(type) {
	case map[string]any:
		return x, true
	case string:
		trimmed := strings.TrimSpace(x)
		if strings.HasPrefix(trimmed, "{") {
			var out map[string]any
			if json.Unmarshal([]byte(trimmed), &out) == nil {
				return out, true
			}
		}
	}
	return nil, false
}

func isAgentResourcePayload(m map[string]any) bool {
	if m == nil {
		return false
	}
	return findStringField(m, "agentStatus", "AgentStatus") != "" &&
		findStringField(m, "agentId", "AgentId", "agentArn", "AgentArn") != ""
}

func extractQBSExceptionMessage(m map[string]any) string {
	if isAgentResourcePayload(m) {
		return ""
	}
	if errMsg := findStringField(m, "errorMessage", "ErrorMessage"); errMsg != "" {
		return errMsg
	}
	if errType := findStringField(m, "__type", "errorType", "ErrorType", "errorCode", "ErrorCode"); errType != "" {
		msg := findStringField(m, "message", "Message")
		return strings.TrimSpace(errType + " " + msg)
	}
	return ""
}

func inferQBSErrorStatus(m map[string]any, errMsg string) int {
	if status := extractHTTPStatusField(m, 0); status >= 400 {
		return status
	}
	combined := strings.ToLower(strings.TrimSpace(errMsg + " " + findStringField(m, "errorCode", "ErrorCode", "code", "errorType", "ErrorType", "__type", "type", "message", "Message")))
	if strings.Contains(combined, "unauthorized") ||
		strings.Contains(combined, "unauthenticated") ||
		strings.Contains(combined, "token expired") ||
		strings.Contains(combined, "expired token") ||
		strings.Contains(combined, "expiredtoken") ||
		strings.Contains(combined, "expired_token") ||
		strings.Contains(combined, "jwt expired") ||
		strings.Contains(combined, "invalid_token") ||
		strings.Contains(combined, "invalid token") {
		return http.StatusUnauthorized
	}
	if strings.Contains(combined, "accessdenied") || strings.Contains(combined, "access denied") || strings.Contains(combined, "forbidden") {
		return http.StatusForbidden
	}
	if strings.Contains(combined, "throttl") || strings.Contains(combined, "too many requests") || strings.Contains(combined, "rate_limit") {
		return http.StatusTooManyRequests
	}
	return http.StatusBadGateway
}

func findStringField(m map[string]any, keys ...string) string {
	if m == nil {
		return ""
	}
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, okStr := v.(string); okStr && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func intFromAny(v any, def int) int {
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case float64:
		return int(x)
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(x)); err == nil {
			return n
		}
	}
	return def
}
