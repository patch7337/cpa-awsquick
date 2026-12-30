package nativeoutpost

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

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickapi"
)

const (
	historyImportBatchSize     = 100
	historyImportMaxBatchBytes = 512 * 1024 // 512 KiB JSON ceiling per events/batch request
)

// OutpostRecord represents a normalized entry returned by AWS Quick's `listOutposts` RPC.
type OutpostRecord struct {
	OutpostID    string
	Name         string
	Status       string
	LastSeenAt   time.Time
	CreatedAt    time.Time
	Capabilities []any
	OutpostType  string
	Raw          map[string]any
}

// ListOutpostsResult holds one page of outposts from `listOutposts`.
type ListOutpostsResult struct {
	Outposts  []OutpostRecord
	NextToken string
}

// PutOutpostParams defines the virtual DESKTOP outpost payload registered via `putOutpost`.
type PutOutpostParams struct {
	OutpostID    string
	Name         string
	Capabilities []any
	Status       string // defaults to "ONLINE"
}

// ImportHistoryParams defines the parameters for `POST store/sessions` + batched event import.
type ImportHistoryParams struct {
	ThreadID         string
	OutpostID        string
	WorkingSessionID string
	Events           []map[string]any
	Title            string
	Incognito        bool
}

// API abstracts AWS Quick's Outpost Registry and `store/sessions` HTTP control-plane calls
// so unit tests can inject deterministic stubs without opening network sockets.
type API interface {
	PutOutpost(ctx context.Context, cfg config.Config, target quickapi.Target, params PutOutpostParams) error
	UnregisterOutpost(ctx context.Context, cfg config.Config, target quickapi.Target, outpostID string) error
	ListOutposts(ctx context.Context, cfg config.Config, target quickapi.Target, nextToken string, maxResults int) (ListOutpostsResult, error)
	ImportSessionHistory(ctx context.Context, cfg config.Config, target quickapi.Target, params ImportHistoryParams) (imported int, batches int, err error)
}

// DefaultAPI implements API over `quickapi.CallQBSEvent` and `quickapi.InvokeAgentRPC`.
type DefaultAPI struct{}

// NewDefaultAPI returns the production QBS-Event backed Outpost API client.
func NewDefaultAPI() API {
	return DefaultAPI{}
}

func (DefaultAPI) PutOutpost(ctx context.Context, cfg config.Config, target quickapi.Target, params PutOutpostParams) error {
	if target.IsGateway {
		return abi.NewError(abi.ErrorCodeRequestScoped, "native_outpost putOutpost requires OAuth AIDP transport", http.StatusBadRequest)
	}
	oid := strings.TrimSpace(params.OutpostID)
	if oid == "" {
		return errors.New("putOutpost requires a non-empty outpostId")
	}
	status := strings.TrimSpace(params.Status)
	if status == "" {
		status = "ONLINE"
	}
	caps := params.Capabilities
	if caps == nil {
		caps = []any{}
	}
	payload := map[string]any{
		"eventType": "putOutpost",
		"eventBody": map[string]any{
			"putOutpost": map[string]any{
				"outpostId":    oid,
				"name":         strings.TrimSpace(params.Name),
				"outpostType":  "DESKTOP",
				"capabilities": caps,
				"status":       status,
			},
		},
	}
	raw, httpStatus, err := quickapi.CallQBSEvent(ctx, cfg, target.TenantURL, target.BearerToken, target.ProxyURL, payload)
	if err != nil {
		return err
	}
	if httpStatus < 200 || httpStatus >= 300 {
		return classifyOutpostHTTPError("putOutpost", httpStatus, raw)
	}
	if _, unwrapErr := quickapi.UnwrapQBSUserEventResponse(raw, "putOutpost"); unwrapErr != nil {
		// Some accounts return an empty `{}` envelope on success; tolerate missing key unless errorMessage is set.
		if !strings.Contains(unwrapErr.Error(), "missing putOutpostResponse") {
			return abi.NewError(abi.ErrorCodeTransientTransport, "putOutpost error: "+unwrapErr.Error(), http.StatusBadGateway)
		}
	}
	return nil
}

func (DefaultAPI) UnregisterOutpost(ctx context.Context, cfg config.Config, target quickapi.Target, outpostID string) error {
	if target.IsGateway {
		return nil
	}
	oid := strings.TrimSpace(outpostID)
	if oid == "" {
		return nil
	}
	payload := map[string]any{
		"eventType": "unregisterOutpost",
		"eventBody": map[string]any{
			"unregisterOutpost": map[string]any{
				"outpostId": oid,
			},
		},
	}
	raw, httpStatus, err := quickapi.CallQBSEvent(ctx, cfg, target.TenantURL, target.BearerToken, target.ProxyURL, payload)
	if err != nil {
		return err
	}
	if httpStatus == http.StatusNotFound {
		return nil
	}
	if httpStatus < 200 || httpStatus >= 300 {
		lc := strings.ToLower(string(raw))
		if strings.Contains(lc, "resourcenotfound") || strings.Contains(lc, "not found") {
			return nil
		}
		return classifyOutpostHTTPError("unregisterOutpost", httpStatus, raw)
	}
	if _, unwrapErr := quickapi.UnwrapQBSUserEventResponse(raw, "unregisterOutpost"); unwrapErr != nil {
		lc := strings.ToLower(unwrapErr.Error())
		if strings.Contains(lc, "missing unregisteroutpostresponse") || strings.Contains(lc, "resourcenotfound") || strings.Contains(lc, "not found") {
			return nil
		}
		return abi.NewError(abi.ErrorCodeTransientTransport, "unregisterOutpost error: "+unwrapErr.Error(), http.StatusBadGateway)
	}
	return nil
}

func (DefaultAPI) ListOutposts(ctx context.Context, cfg config.Config, target quickapi.Target, nextToken string, maxResults int) (ListOutpostsResult, error) {
	if target.IsGateway {
		return ListOutpostsResult{}, nil
	}
	if maxResults <= 0 {
		maxResults = 50
	}
	body := map[string]any{
		"maxResults": maxResults,
	}
	if tok := strings.TrimSpace(nextToken); tok != "" {
		body["nextToken"] = tok
	}
	payload := map[string]any{
		"eventType": "listOutposts",
		"eventBody": map[string]any{
			"listOutposts": body,
		},
	}
	raw, httpStatus, err := quickapi.CallQBSEvent(ctx, cfg, target.TenantURL, target.BearerToken, target.ProxyURL, payload)
	if err != nil {
		return ListOutpostsResult{}, err
	}
	if httpStatus < 200 || httpStatus >= 300 {
		return ListOutpostsResult{}, classifyOutpostHTTPError("listOutposts", httpStatus, raw)
	}
	respMap, unwrapErr := quickapi.UnwrapQBSUserEventResponse(raw, "listOutposts")
	if unwrapErr != nil {
		if strings.Contains(unwrapErr.Error(), "missing listOutpostsResponse") {
			return ListOutpostsResult{}, nil
		}
		return ListOutpostsResult{}, abi.NewError(abi.ErrorCodeTransientTransport, "listOutposts error: "+unwrapErr.Error(), http.StatusBadGateway)
	}
	return parseListOutpostsResponse(respMap), nil
}

func (DefaultAPI) ImportSessionHistory(ctx context.Context, cfg config.Config, target quickapi.Target, params ImportHistoryParams) (int, int, error) {
	if target.IsGateway {
		return 0, 0, abi.NewError(abi.ErrorCodeRequestScoped, "store/sessions history import requires OAuth AIDP transport", http.StatusBadRequest)
	}
	tid := strings.TrimSpace(params.ThreadID)
	if tid == "" {
		return 0, 0, errors.New("import session history requires non-empty threadId")
	}
	title := strings.TrimSpace(params.Title)
	if title == "" {
		title = "New conversation"
	}
	callTarget := target
	callTarget.OutpostID = strings.TrimSpace(params.OutpostID)
	callTarget.WorkingSessionID = strings.TrimSpace(params.WorkingSessionID)

	raw, httpStatus, _, innerStatus, err := quickapi.InvokeAgentRPC(
		ctx, cfg, callTarget, "store/sessions", http.MethodPost, nil,
		map[string]any{
			"session_id":   tid,
			"title":        title,
			"session_type": "main",
			"incognito":    params.Incognito,
		},
	)
	if err != nil {
		if innerStatus >= 400 {
			return 0, 0, classifyOutpostHTTPError("store/sessions inner", innerStatus, raw)
		}
		return 0, 0, err
	}
	if httpStatus < 200 || httpStatus >= 300 {
		return 0, 0, classifyOutpostHTTPError("store/sessions", httpStatus, raw)
	}
	if innerStatus >= 400 {
		return 0, 0, classifyOutpostHTTPError("store/sessions inner", innerStatus, raw)
	}

	batches := 0
	batchPath := "store/sessions/" + url.PathEscape(tid) + "/events/batch"
	cleanupOrphan := func() {
		delCtx, delCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer delCancel()
		_, _, _, _, _ = quickapi.InvokeAgentRPC(delCtx, cfg, callTarget, "store/sessions/"+url.PathEscape(tid), http.MethodDelete, nil, nil)
	}
	for offset := 0; offset < len(params.Events); {
		end := offset
		batchBytes := 0
		for end < len(params.Events) && end-offset < historyImportBatchSize {
			rawEv, _ := json.Marshal(params.Events[end])
			evLen := len(rawEv) + 1
			if end > offset && batchBytes+evLen > historyImportMaxBatchBytes {
				break
			}
			batchBytes += evLen
			end++
		}
		if end == offset {
			end = offset + 1
		}
		batch := params.Events[offset:end]
		offset = end
		bRaw, bHTTP, _, bInner, bErr := quickapi.InvokeAgentRPC(
			ctx, cfg, callTarget, batchPath, http.MethodPost, nil,
			map[string]any{
				"events":          batch,
				"update_metadata": true,
			},
		)
		if bErr != nil {
			cleanupOrphan()
			if bInner >= 400 {
				return 0, batches, classifyOutpostHTTPError("store/sessions/events/batch inner", bInner, bRaw)
			}
			return 0, batches, bErr
		}
		if bHTTP < 200 || bHTTP >= 300 {
			cleanupOrphan()
			return 0, batches, classifyOutpostHTTPError("store/sessions/events/batch", bHTTP, bRaw)
		}
		if bInner >= 400 {
			cleanupOrphan()
			return 0, batches, classifyOutpostHTTPError("store/sessions/events/batch inner", bInner, bRaw)
		}
		batches++
	}
	return len(params.Events), batches, nil
}

func parseListOutpostsResponse(rec map[string]any) ListOutpostsResult {
	var res ListOutpostsResult
	if rec == nil {
		return res
	}
	var rawList []any
	if arr, ok := rec["outposts"].([]any); ok {
		rawList = arr
	} else if arr, ok := rec["items"].([]any); ok {
		rawList = arr
	}
	for _, item := range rawList {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if parsed, ok := parseOutpostRecord(m); ok {
			res.Outposts = append(res.Outposts, parsed)
		}
	}
	res.NextToken = firstStr(rec, "nextToken", "next_token")
	return res
}

func parseOutpostRecord(m map[string]any) (OutpostRecord, bool) {
	oid := firstStr(m, "outpostId", "outpost_id", "id")
	if oid == "" {
		return OutpostRecord{}, false
	}
	name := firstStr(m, "name", "outpostName", "outpost_name")
	status := strings.ToUpper(firstStr(m, "status", "connectionStatus", "connection_status"))
	outpostType := firstStr(m, "outpostType", "outpost_type")

	var lastSeen time.Time
	for _, k := range []string{"lastSeenAt", "last_seen_at", "lastHeartbeatAt", "last_heartbeat_at", "updatedAt", "updated_at"} {
		if ts := parseTimestamp(m[k]); !ts.IsZero() {
			lastSeen = ts
			break
		}
	}
	var createdAt time.Time
	for _, k := range []string{"createdAt", "created_at"} {
		if ts := parseTimestamp(m[k]); !ts.IsZero() {
			createdAt = ts
			break
		}
	}

	var caps []any
	if arr, ok := m["capabilities"].([]any); ok {
		caps = arr
	} else if arr, ok := m["connectors"].([]any); ok {
		caps = arr
	} else if s, ok := m["capabilities"].(string); ok && strings.TrimSpace(s) != "" {
		var parsed []any
		if json.Unmarshal([]byte(s), &parsed) == nil {
			caps = parsed
		}
	}

	return OutpostRecord{
		OutpostID:    oid,
		Name:         name,
		Status:       status,
		LastSeenAt:   lastSeen,
		CreatedAt:    createdAt,
		Capabilities: caps,
		OutpostType:  outpostType,
		Raw:          m,
	}, true
}

func parseTimestamp(v any) time.Time {
	switch x := v.(type) {
	case float64:
		if x <= 0 {
			return time.Time{}
		}
		if x < 1e12 {
			return time.Unix(int64(x), 0).UTC()
		}
		return time.UnixMilli(int64(x)).UTC()
	case int64:
		if x <= 0 {
			return time.Time{}
		}
		if x < 1e12 {
			return time.Unix(x, 0).UTC()
		}
		return time.UnixMilli(x).UTC()
	case int:
		return parseTimestamp(int64(x))
	case string:
		trimmed := strings.TrimSpace(x)
		if trimmed == "" {
			return time.Time{}
		}
		if n, err := strconv.ParseFloat(trimmed, 64); err == nil && n > 0 {
			return parseTimestamp(n)
		}
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05.999999", "2006-01-02T15:04:05"} {
			if t, err := time.Parse(layout, trimmed); err == nil {
				return t.UTC()
			}
		}
	}
	return time.Time{}
}

func classifyOutpostHTTPError(op string, status int, raw []byte) *abi.Error {
	snippet := abi.RedactAndTruncateUTF8(string(raw), 220)
	msg := fmt.Sprintf("qbs-event %s failed (%d)", op, status)
	if snippet != "" {
		msg += ": " + snippet
	}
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

func firstStr(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := m[k].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}
