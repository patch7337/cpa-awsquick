package abi

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	ErrorCodeCredentialQuota     = "credential_quota"
	ErrorCodeTransientRateLimit  = "transient_rate_limit"
	ErrorCodeRequestScoped       = "request_scoped"
	ErrorCodeForceCooldown       = "force_cooldown"
	ErrorCodeStreamTruncated     = "stream_truncated"
	ErrorCodeConnectionLifecycle = "connection_lifecycle"
	ErrorCodeTransientTransport  = "transient_transport"
	ErrorCodeModelNotFound       = "model_not_found"
	ErrorCodeNotImplemented      = "not_implemented"

	ErrorCodeInvalidMethod = "invalid_method"
	ErrorCodeUnknownMethod = "unknown_method"
	ErrorCodePluginError   = "plugin_error"
	ErrorCodeUnauthorized  = "unauthorized"
	ErrorCodeForbidden     = "forbidden"
)

type Envelope struct {
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *Error          `json:"error,omitempty"`
}

// Error carries a structured plugin failure across RPC envelopes and stream
// error_detail callbacks.
type Error struct {
	Code              string `json:"code"`
	Message           string `json:"message"`
	Retryable         bool   `json:"retryable,omitempty"`
	HTTPStatus        int    `json:"http_status,omitempty"`
	RetryAfterSeconds int    `json:"retry_after_seconds,omitempty"`
	CredentialScoped  bool   `json:"credential_scoped,omitempty"`
}

func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	return e.Message
}

// NewError creates a structured plugin error.
func NewError(code, message string, httpStatus int) *Error {
	return &Error{
		Code:       strings.TrimSpace(code),
		Message:    RedactText(strings.TrimSpace(message)),
		HTTPStatus: httpStatus,
	}
}

// AsError extracts a structured *Error from err, falling back to plugin_error.
func AsError(err error) *Error {
	if err == nil {
		return nil
	}
	var abiErr *Error
	if errors.As(err, &abiErr) && abiErr != nil {
		copyErr := *abiErr
		copyErr.Message = RedactText(copyErr.Message)
		return &copyErr
	}
	return NewError(ErrorCodePluginError, err.Error(), 0)
}

func MarshalOK(v any) ([]byte, error) {
	if v == nil {
		return json.Marshal(Envelope{OK: true, Result: json.RawMessage(`{}`)})
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return json.Marshal(Envelope{OK: true, Result: raw})
}

func MarshalError(e *Error) []byte {
	if e == nil {
		e = NewError(ErrorCodePluginError, "unknown plugin error", 500)
	}
	safe := *e
	safe.Message = RedactText(safe.Message)
	raw, err := json.Marshal(Envelope{OK: false, Error: &safe})
	if err != nil {
		return []byte(`{"ok":false,"error":{"code":"plugin_error","message":"marshal error"}}`)
	}
	return raw
}

var (
	bearerPattern   = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9\-._~+/]+=*`)
	jwtPattern      = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}`)
	arnPattern      = regexp.MustCompile(`(?i)\barn:aws[a-z-]*:[a-z0-9-]+:[a-z0-9-]*:\d{12}:[^\s"'` + "`" + `,)\]]+`)
	urlCredPattern  = regexp.MustCompile(`(?i)\b((?:https?|wss?|socks5h?)://)([^@/\s]+)@`)
	tokenParamRegex = regexp.MustCompile(`(?i)((?:^|[?&\s])(?:token|id_token|idToken|access_token|accessToken|refresh_token|refreshToken|client_secret|clientSecret|code|password)=)[^&\s"']+`)
	secretJSONRegex = regexp.MustCompile(`(?i)("(?:id_token|idToken|access_token|accessToken|refresh_token|refreshToken|client_secret|clientSecret|authorization|proxy_authorization|proxy-authorization|cookie|password)"\s*:\s*")([^"]+)(")`)
)

// RedactText strips JWTs, AWS ARNs, Bearer/Basic headers, URL-embedded credentials, and sensitive
// token query/form/JSON values before strings leave the plugin boundary in logs or errors.
func RedactText(s string) string {
	if s == "" {
		return ""
	}
	s = bearerPattern.ReplaceAllString(s, "$1 [REDACTED]")
	s = jwtPattern.ReplaceAllString(s, "[REDACTED_JWT]")
	s = arnPattern.ReplaceAllString(s, "[REDACTED_ARN]")
	s = urlCredPattern.ReplaceAllString(s, "${1}[REDACTED]@")
	s = tokenParamRegex.ReplaceAllString(s, "${1}[REDACTED]")
	s = secretJSONRegex.ReplaceAllString(s, "${1}[REDACTED]${3}")
	return s
}

// TruncateUTF8 truncates s to at most maxBytes on a valid UTF-8 rune boundary.
func TruncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || s == "" {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

// RedactAndTruncateUTF8 redacts sensitive material FIRST so secrets spanning the truncation
// boundary can never survive half-truncated, then trims whitespace and truncates on a UTF-8
// rune boundary.
func RedactAndTruncateUTF8(raw string, maxBytes int) string {
	cleaned := strings.TrimSpace(RedactText(raw))
	return TruncateUTF8(cleaned, maxBytes)
}

func isSecretFieldKey(k string) bool {
	lk := strings.ToLower(strings.TrimSpace(k))
	switch lk {
	case "id_token", "idtoken",
		"access_token", "accesstoken",
		"refresh_token", "refreshtoken",
		"client_secret", "clientsecret",
		"api_key", "apikey", "x-api-key", "x_api_key",
		"code_verifier", "codeverifier",
		"session_token", "sessiontoken",
		"authorization", "proxy_authorization", "proxy-authorization",
		"token", "cookie", "set-cookie", "password", "secret":
		return true
	}
	return false
}

func sanitizeValue(v any, depth int) any {
	if depth > 6 {
		return v
	}
	switch x := v.(type) {
	case string:
		return RedactText(x)
	case error:
		if x == nil {
			return nil
		}
		return RedactText(x.Error())
	case []byte:
		return RedactText(string(x))
	case []string:
		out := make([]string, len(x))
		for i, item := range x {
			out[i] = RedactText(item)
		}
		return out
	case http.Header:
		out := make(http.Header, len(x))
		for k, vals := range x {
			if isSecretFieldKey(k) {
				out[k] = []string{"[REDACTED]"}
			} else {
				cp := make([]string, len(vals))
				for i, v := range vals {
					cp[i] = RedactText(v)
				}
				out[k] = cp
			}
		}
		return out
	case url.Values:
		out := make(url.Values, len(x))
		for k, vals := range x {
			if isSecretFieldKey(k) {
				out[k] = []string{"[REDACTED]"}
			} else {
				cp := make([]string, len(vals))
				for i, v := range vals {
					cp[i] = RedactText(v)
				}
				out[k] = cp
			}
		}
		return out
	case map[string][]string:
		out := make(map[string][]string, len(x))
		for k, vals := range x {
			if isSecretFieldKey(k) {
				out[k] = []string{"[REDACTED]"}
			} else {
				cp := make([]string, len(vals))
				for i, v := range vals {
					cp[i] = RedactText(v)
				}
				out[k] = cp
			}
		}
		return out
	case map[string]string:
		out := make(map[string]string, len(x))
		for k, val := range x {
			if isSecretFieldKey(k) {
				out[k] = "[REDACTED]"
			} else {
				out[k] = RedactText(val)
			}
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			if isSecretFieldKey(k) {
				out[k] = "[REDACTED]"
			} else {
				out[k] = sanitizeValue(val, depth+1)
			}
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = sanitizeValue(item, depth+1)
		}
		return out
	default:
		return v
	}
}

// SanitizeFields returns a recursively redacted copy of log fields.
func SanitizeFields(fields map[string]any) map[string]any {
	if len(fields) == 0 {
		return nil
	}
	out := make(map[string]any, len(fields))
	for k, v := range fields {
		if isSecretFieldKey(k) {
			out[k] = "[REDACTED]"
			continue
		}
		out[k] = sanitizeValue(v, 0)
	}
	return out
}
