package abi

import (
	"encoding/json"
	"net/http"
	"net/url"
	"time"
)

const (
	ABIVersion       uint32 = 1
	SchemaVersion    uint32 = 10
	MinSchemaVersion uint32 = 10
	MaxSchemaVersion uint32 = 16

	MethodPluginRegister    = "plugin.register"
	MethodPluginQuiesce     = "plugin.quiesce"
	MethodPluginReconfigure = "plugin.reconfigure"
	MethodPluginShutdown    = "plugin.shutdown"

	MethodModelRegister = "model.register"
	MethodModelStatic   = "model.static"
	MethodModelForAuth  = "model.for_auth"

	MethodAuthIdentifier = "auth.identifier"
	MethodAuthParse      = "auth.parse"
	MethodAuthLoginStart = "auth.login.start"
	MethodAuthLoginPoll  = "auth.login.poll"
	MethodAuthRefresh    = "auth.refresh"

	MethodSchedulerPick                = "scheduler.pick"
	MethodSchedulerPickCancel          = "scheduler.pick.cancel"
	MethodSessionBindingOutcome        = "session_binding.outcome"
	MethodSessionBindingRestoreLookup  = "session_binding.restore.lookup"
	MethodSessionBindingRestoreEvent   = "session_binding.restore.event"
	MethodSessionBindingRestoreRelease = "session_binding.restore.release"
	MethodExecutorIdentifier           = "executor.identifier"
	MethodExecutorExecute              = "executor.execute"
	MethodExecutorExecuteStream        = "executor.execute_stream"
	MethodExecutorCountTokens          = "executor.count_tokens"
	MethodExecutorHTTPRequest          = "executor.http_request"

	MethodQuotaIdentifier = "quota.identifier"
	MethodQuotaDescribe   = "quota.describe"
	MethodQuotaFetch      = "quota.fetch"
	MethodQuotaReset      = "quota.reset"

	MethodHostStreamEmit  = "host.stream.emit"
	MethodHostStreamClose = "host.stream.close"
	MethodHostLog         = "host.log"
	MethodHostAuthList    = "host.auth.list"
	MethodHostAuthGet     = "host.auth.get"
	MethodHostAuthSave    = "host.auth.save"
	MethodHostContextDone = "host.context.done"
	MethodHostContextWait = "host.context.wait"
)

// NegotiateSchemaVersion clamps the requested host schema version into [MinSchemaVersion, MaxSchemaVersion].
// A zero host schema version defaults to SchemaVersion (10) for backward compatibility.
func NegotiateSchemaVersion(hostSchema uint32) uint32 {
	if hostSchema == 0 {
		return SchemaVersion
	}
	if hostSchema < MinSchemaVersion {
		return MinSchemaVersion
	}
	if hostSchema > MaxSchemaVersion {
		return MaxSchemaVersion
	}
	return hostSchema
}

type LifecycleRequest struct {
	ConfigYAML         []byte `json:"config_yaml"`
	SchemaVersion      uint32 `json:"schema_version"`
	MultiAuthProviders bool   `json:"multi_auth_providers,omitempty"`
}

type Registration struct {
	SchemaVersion uint32       `json:"schema_version"`
	Metadata      Metadata     `json:"metadata"`
	Capabilities  Capabilities `json:"capabilities"`
}

type ConfigField struct {
	Name        string
	Type        string
	Default     any
	EnumValues  []string
	Description string
}

type Metadata struct {
	Name             string
	Version          string
	Author           string
	GitHubRepository string
	Logo             string
	ConfigFields     []ConfigField
}

type Capabilities struct {
	ModelRegistrar                bool     `json:"model_registrar"`
	ModelProvider                 bool     `json:"model_provider"`
	AuthProvider                  bool     `json:"auth_provider"`
	Scheduler                     bool     `json:"scheduler"`
	SchedulerAcrossPriorities     bool     `json:"scheduler_across_priorities,omitempty"`
	SchedulerPickCancel           bool     `json:"scheduler_pick_cancel,omitempty"`
	SessionBindingAdvisor         bool     `json:"session_binding_advisor,omitempty"`
	SessionBindingOutcomeObserver bool     `json:"session_binding_outcome_observer,omitempty"`
	SessionBindingRestorer        bool     `json:"session_binding_restorer,omitempty"`
	Executor                      bool     `json:"executor"`
	ExecutorModelScope            string   `json:"executor_model_scope"`
	ExecutorInputFormats          []string `json:"executor_input_formats,omitempty"`
	ExecutorOutputFormats         []string `json:"executor_output_formats,omitempty"`
	QuotaProvider                 bool     `json:"quota_provider"`
}

type AuthProviderEntry struct {
	Identifier string `json:"identifier"`
	Name       string `json:"name,omitempty"`
	Logo       string `json:"logo,omitempty"`
}

type IdentifierResponse struct {
	Identifier          string              `json:"identifier"`
	Identifiers         []string            `json:"identifiers,omitempty"`
	CredentialProviders []string            `json:"credential_providers,omitempty"`
	Entries             []AuthProviderEntry `json:"entries,omitempty"`
}

type ThinkingSupport struct {
	Min            int
	Max            int
	ZeroAllowed    bool
	DynamicAllowed bool
	DisableType    string
	Levels         []string
}

type ModelInfo struct {
	ID                         string
	Object                     string
	Created                    int64
	OwnedBy                    string
	Type                       string
	DisplayName                string
	Name                       string
	Version                    string
	Description                string
	InputTokenLimit            int64
	OutputTokenLimit           int64
	SupportedGenerationMethods []string
	ContextLength              int64
	MaxCompletionTokens        int64
	SupportedParameters        []string
	SupportedInputModalities   []string
	SupportedOutputModalities  []string
	Thinking                   *ThinkingSupport
	UserDefined                bool
}

type ModelAlias struct {
	Name  string
	Alias string
}

type HostConfigSummary struct {
	AuthDir          string
	ProxyURL         string
	ForceModelPrefix bool
	OAuthModelAlias  map[string][]ModelAlias
	ExcludedModels   map[string][]string
}

type ModelRegistrationRequest struct {
	Plugin              Metadata
	MultiProviderModels bool `json:"multi_provider_models,omitempty"`
}

type ModelRegistrationResponse struct {
	Provider string
	Models   []ModelInfo
}

type StaticModelRequest struct {
	Plugin              Metadata
	Host                HostConfigSummary
	MultiProviderModels bool `json:"multi_provider_models,omitempty"`
}

type AuthModelRequest struct {
	Plugin         Metadata
	AuthID         string
	AuthProvider   string
	StorageJSON    []byte
	Metadata       map[string]any
	Attributes     map[string]string
	Host           HostConfigSummary
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

type ModelResponse struct {
	Provider   string
	Models     []ModelInfo
	AuthUpdate AuthData
}

type AuthData struct {
	Provider         string
	ID               string
	FileName         string
	Label            string
	Prefix           string
	ProxyURL         string
	Disabled         bool
	StorageJSON      []byte
	Metadata         map[string]any
	Attributes       map[string]string
	NextRefreshAfter time.Time
}

type AuthParseRequest struct {
	Provider string
	Path     string
	FileName string
	RawJSON  []byte
	Host     HostConfigSummary
}

type AuthParseResponse struct {
	Handled bool
	Auth    AuthData
	Auths   []AuthData
}

type AuthLoginStartRequest struct {
	Provider       string
	BaseURL        string
	Host           HostConfigSummary
	Metadata       map[string]any
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

type AuthLoginStartResponse struct {
	Provider  string
	URL       string
	State     string
	ExpiresAt time.Time
	Metadata  map[string]any
}

type AuthLoginPollRequest struct {
	Provider       string
	State          string
	Host           HostConfigSummary
	Metadata       map[string]any
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

const (
	AuthLoginStatusPending = "pending"
	AuthLoginStatusSuccess = "success"
	AuthLoginStatusError   = "error"
)

type AuthLoginPollResponse struct {
	Status  string
	Message string
	Auth    AuthData
	Auths   []AuthData
}

type AuthRefreshRequest struct {
	AuthID         string
	AuthProvider   string
	StorageJSON    []byte
	Metadata       map[string]any
	Attributes     map[string]string
	Host           HostConfigSummary
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

type AuthRefreshResponse struct {
	Auth             AuthData
	NextRefreshAfter time.Time
}

type SchedulerAuthCandidate struct {
	ID         string
	Provider   string
	Priority   int
	Status     string
	Attributes map[string]string
	Metadata   map[string]any
}

type SchedulerOptions struct {
	Headers  map[string][]string
	Metadata map[string]any
}

type SchedulerPickRequest struct {
	Plugin         Metadata
	Provider       string
	Providers      []string
	Model          string
	Stream         bool
	Options        SchedulerOptions
	Candidates     []SchedulerAuthCandidate
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

type SchedulerPickResponse struct {
	AuthID            string
	DelegateBuiltin   string
	Handled           bool
	Reject            bool
	RejectReason      string
	RejectCode        string
	ExcludeCandidates []string `json:"exclude_candidates,omitempty"`
}

type SchedulerPickCancelRequest struct {
	HostCallbackID string `json:"host_callback_id,omitempty"`
	SelectionID    string `json:"selection_id,omitempty"`
	Reason         string `json:"reason,omitempty"`
}

type SessionBindingOutcomeEvent struct {
	Plugin      Metadata `json:"plugin,omitempty"`
	Provider    string   `json:"provider"`
	Result      string   `json:"result"`
	SelectionID string   `json:"selection_id,omitempty"`
}

type ExecutorRequest struct {
	AuthID          string
	AuthProvider    string
	Model           string
	Format          string
	Stream          bool
	Alt             string
	Headers         http.Header
	Query           url.Values
	OriginalRequest []byte
	SourceFormat    string
	Payload         []byte
	Metadata        map[string]any
	StorageJSON     []byte
	AuthMetadata    map[string]any
	AuthAttributes  map[string]string
	StreamID        string `json:"stream_id,omitempty"`
	HostCallbackID  string `json:"host_callback_id,omitempty"`
}

type SessionBindingRestoreLookupRequest struct {
	Plugin           Metadata                 `json:"plugin,omitempty"`
	BindingKey       string                   `json:"binding_key"`
	SessionKey       string                   `json:"session_key,omitempty"`
	AliasSessionKeys []string                 `json:"alias_session_keys,omitempty"`
	Provider         string                   `json:"provider"`
	Model            string                   `json:"model,omitempty"`
	AffinityTTL      time.Duration            `json:"affinity_ttl"`
	HostStartedAt    time.Time                `json:"host_started_at,omitempty"`
	Now              time.Time                `json:"now,omitempty"`
	Candidates       []SchedulerAuthCandidate `json:"candidates,omitempty"`
}

type SessionBindingRestoreLookupResponse struct {
	AuthID       string    `json:"auth_id,omitempty"`
	Handled      bool      `json:"handled,omitempty"`
	LastActiveAt time.Time `json:"last_active_at,omitempty"`
	ExpiresAt    time.Time `json:"expires_at,omitempty"`
	CrossAccount bool      `json:"cross_account,omitempty"`
}

type SessionBindingRestoreEvent struct {
	Plugin           Metadata      `json:"plugin,omitempty"`
	Kind             string        `json:"kind"`
	BindingKey       string        `json:"binding_key"`
	SessionKey       string        `json:"session_key"`
	AliasSessionKeys []string      `json:"alias_session_keys,omitempty"`
	Provider         string        `json:"provider"`
	Model            string        `json:"model,omitempty"`
	AuthID           string        `json:"auth_id"`
	AffinityTTL      time.Duration `json:"affinity_ttl,omitempty"`
	ObservedAt       time.Time     `json:"observed_at,omitempty"`
	ExpiresAt        time.Time     `json:"expires_at,omitempty"`
	HostStartedAt    time.Time     `json:"host_started_at,omitempty"`
	CrossAccount     bool          `json:"cross_account,omitempty"`
	Committed        bool          `json:"committed"`
	Sequence         uint64        `json:"sequence,omitempty"`
}

type SessionBindingRestoreReleaseEvent struct {
	Plugin        Metadata  `json:"plugin,omitempty"`
	SessionKeys   []string  `json:"session_keys,omitempty"`
	BindingKeys   []string  `json:"binding_keys,omitempty"`
	AuthID        string    `json:"auth_id,omitempty"`
	ExcludeModels []string  `json:"exclude_models,omitempty"`
	ReleasedAt    time.Time `json:"released_at,omitempty"`
	Sequence      uint64    `json:"sequence,omitempty"`
}

type UsageAttribution struct {
	AuthIndex string `json:"auth_index,omitempty"`
	AuthType  string `json:"auth_type,omitempty"`
	Source    string `json:"source,omitempty"`
}

type UsageMeasurement struct {
	Name  string   `json:"name"`
	Value *float64 `json:"value"`
	Unit  string   `json:"unit,omitempty"`
}

type ExecutorResponse struct {
	Payload           []byte
	Headers           http.Header
	Metadata          map[string]any
	Attribution       *UsageAttribution  `json:"attribution,omitempty"`
	UsageMeasurements []UsageMeasurement `json:"usage_measurements,omitempty"`
}

type ExecutorStreamChunk struct {
	Payload []byte
	Err     *Error
}

type ExecutorStreamResponse struct {
	Headers           http.Header           `json:"headers,omitempty"`
	Chunks            []ExecutorStreamChunk `json:"chunks,omitempty"`
	Attribution       *UsageAttribution     `json:"attribution,omitempty"`
	UsageMeasurements []UsageMeasurement    `json:"usage_measurements,omitempty"`
}

type ExecutorHTTPRequest struct {
	AuthID         string
	AuthProvider   string
	Method         string
	URL            string
	Headers        http.Header
	Body           []byte
	StorageJSON    []byte
	Metadata       map[string]any
	Attributes     map[string]string
	HostCallbackID string `json:"host_callback_id,omitempty"`
}

type ExecutorHTTPResponse struct {
	StatusCode int
	Headers    http.Header
	Body       []byte
}

type QuotaDescribeRequest struct {
	Plugin Metadata `json:"plugin,omitempty"`
}

type QuotaDescribeResponse struct {
	SupportedProviders []string `json:"supported_providers,omitempty"`
	DisplayName        string   `json:"display_name,omitempty"`
	SupportsReset      bool     `json:"supports_reset,omitempty"`
}

type QuotaFetchRequest struct {
	AuthIndex      string            `json:"auth_index"`
	AuthID         string            `json:"auth_id"`
	Provider       string            `json:"provider"`
	StorageJSON    []byte            `json:"storage_json,omitempty"`
	Metadata       map[string]any    `json:"metadata,omitempty"`
	Attributes     map[string]string `json:"attributes,omitempty"`
	Host           HostConfigSummary `json:"host,omitempty"`
	HostCallbackID string            `json:"host_callback_id,omitempty"`
}

type QuotaSubscription struct {
	Plan     string `json:"plan,omitempty"`
	TierName string `json:"tierName,omitempty"`
	TierID   string `json:"tierId,omitempty"`
}

type QuotaMetric struct {
	Key      string  `json:"key"`
	Label    string  `json:"label"`
	Value    float64 `json:"value"`
	Unit     string  `json:"unit,omitempty"`
	Format   string  `json:"format,omitempty"`
	Currency string  `json:"currency,omitempty"`
}

type QuotaBucket struct {
	Window            string  `json:"window,omitempty"`
	RemainingFraction float64 `json:"remainingFraction"`
	ResetTime         string  `json:"resetTime,omitempty"`
	Description       string  `json:"description,omitempty"`
}

type QuotaGroup struct {
	DisplayName string        `json:"displayName,omitempty"`
	Buckets     []QuotaBucket `json:"buckets,omitempty"`
}

type QuotaFetchResponse struct {
	Subscription       *QuotaSubscription `json:"subscription,omitempty"`
	Summary            []QuotaMetric      `json:"summary,omitempty"`
	ServerTimeOffsetMs int64              `json:"serverTimeOffsetMs,omitempty"`
	Groups             []QuotaGroup       `json:"groups,omitempty"`
}

type QuotaResetRequest struct {
	AuthIndex      string            `json:"auth_index"`
	AuthID         string            `json:"auth_id"`
	Provider       string            `json:"provider"`
	StorageJSON    []byte            `json:"storage_json,omitempty"`
	Metadata       map[string]any    `json:"metadata,omitempty"`
	Attributes     map[string]string `json:"attributes,omitempty"`
	Host           HostConfigSummary `json:"host,omitempty"`
	HostCallbackID string            `json:"host_callback_id,omitempty"`
}

type QuotaResetResponse struct {
	Success bool   `json:"success"`
	Message string `json:"message,omitempty"`
}

type HostStreamEmitRequest struct {
	StreamID          string             `json:"stream_id"`
	Payload           []byte             `json:"payload,omitempty"`
	Error             string             `json:"error,omitempty"`
	ErrorDetail       *Error             `json:"error_detail,omitempty"`
	UsageMeasurements []UsageMeasurement `json:"usage_measurements,omitempty"`
}

type HostStreamCloseRequest struct {
	StreamID          string             `json:"stream_id"`
	Error             string             `json:"error,omitempty"`
	ErrorDetail       *Error             `json:"error_detail,omitempty"`
	UsageMeasurements []UsageMeasurement `json:"usage_measurements,omitempty"`
}

type HostLogRequest struct {
	HostCallbackID string         `json:"host_callback_id,omitempty"`
	Level          string         `json:"level,omitempty"`
	Message        string         `json:"message,omitempty"`
	Fields         map[string]any `json:"fields,omitempty"`
}

type HostAuthFileEntry struct {
	ID          string `json:"id,omitempty"`
	AuthIndex   string `json:"auth_index,omitempty"`
	Name        string `json:"name"`
	Provider    string `json:"provider,omitempty"`
	Disabled    bool   `json:"disabled,omitempty"`
	RuntimeOnly bool   `json:"runtime_only,omitempty"`
	Path        string `json:"path,omitempty"`
}

type HostAuthListResponse struct {
	Files []HostAuthFileEntry `json:"files"`
}

type HostAuthGetRequest struct {
	AuthIndex string `json:"auth_index"`
}

type HostAuthGetResponse struct {
	AuthIndex string          `json:"auth_index"`
	Name      string          `json:"name,omitempty"`
	Path      string          `json:"path,omitempty"`
	JSON      json.RawMessage `json:"json"`
}

type HostAuthSaveRequest struct {
	Name string          `json:"name"`
	JSON json.RawMessage `json:"json"`
}

type HostAuthSaveResponse struct {
	Name string `json:"name"`
	Path string `json:"path"`
}

type HostContextDoneRequest struct {
	HostCallbackID string `json:"host_callback_id"`
}

type HostContextDoneResponse struct {
	Done   bool   `json:"done"`
	Reason string `json:"reason,omitempty"`
	Error  string `json:"error,omitempty"`
}

type HostContextWaitRequest struct {
	HostCallbackID string `json:"host_callback_id"`
	TimeoutMS      int64  `json:"timeout_ms,omitempty"`
}

type HostContextWaitResponse struct {
	Done     bool   `json:"done"`
	TimedOut bool   `json:"timed_out,omitempty"`
	Reason   string `json:"reason,omitempty"`
	Error    string `json:"error,omitempty"`
}

// Logger emits structured diagnostics (satisfied by HostBridge).
type Logger interface {
	Log(level, message string, fields map[string]any)
}

// StreamUsageCloser is optionally implemented by HostBridge implementations that
// report terminal UsageMeasurements on host.stream.close (CPA v8.1.37+).
type StreamUsageCloser interface {
	StreamCloseWithUsage(streamID string, detail *Error, measurements []UsageMeasurement) error
}

// HostBridge abstracts callbacks from the plugin back into CLIProxyAPI.
type HostBridge interface {
	Logger
	StreamEmit(streamID string, payload []byte, detail *Error) error
	StreamClose(streamID string, detail *Error) error
	AuthList() ([]HostAuthFileEntry, error)
	AuthGet(authIndex string) (HostAuthGetResponse, error)
	AuthSave(name string, rawJSON []byte) error
	ContextDone(hostCallbackID string) (HostContextDoneResponse, error)
	ContextWait(hostCallbackID string, timeoutMS int64) (HostContextWaitResponse, error)
}

type nopHostBridge struct{}

func (nopHostBridge) StreamEmit(string, []byte, *Error) error     { return nil }
func (nopHostBridge) StreamClose(string, *Error) error            { return nil }
func (nopHostBridge) Log(string, string, map[string]any)          {}
func (nopHostBridge) AuthList() ([]HostAuthFileEntry, error)      { return nil, nil }
func (nopHostBridge) AuthGet(string) (HostAuthGetResponse, error) { return HostAuthGetResponse{}, nil }
func (nopHostBridge) AuthSave(string, []byte) error               { return nil }
func (nopHostBridge) ContextDone(string) (HostContextDoneResponse, error) {
	return HostContextDoneResponse{}, nil
}
func (nopHostBridge) ContextWait(string, int64) (HostContextWaitResponse, error) {
	return HostContextWaitResponse{}, NewError(ErrorCodeNotImplemented, "host.context.wait unsupported", 501)
}

// NopHostBridge returns a no-op HostBridge safe for standalone tests.
func NopHostBridge() HostBridge { return nopHostBridge{} }

// EmptyJSONRaw avoids unused import warnings when callers pass raw messages.
var _ = json.RawMessage{}
