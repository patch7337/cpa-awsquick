package abi

import (
	"context"
	"encoding/json"
	"fmt"
	"runtime/debug"
	"strings"
)

type LifecycleHandler interface {
	Register(ctx context.Context, req LifecycleRequest, isReconfigure bool) (Registration, error)
	Quiesce(ctx context.Context) error
	Shutdown(ctx context.Context)
}

type ModelHandler interface {
	RegisterModels(ctx context.Context, req ModelRegistrationRequest) (ModelRegistrationResponse, error)
	StaticModels(ctx context.Context, req StaticModelRequest) (ModelResponse, error)
	ModelsForAuth(ctx context.Context, req AuthModelRequest) (ModelResponse, error)
}

type AuthHandler interface {
	Identifier() string
	Identifiers() []string
	CredentialProviders() []string
	ParseAuth(ctx context.Context, req AuthParseRequest) (AuthParseResponse, error)
	StartLogin(ctx context.Context, req AuthLoginStartRequest) (AuthLoginStartResponse, error)
	PollLogin(ctx context.Context, req AuthLoginPollRequest) (AuthLoginPollResponse, error)
	RefreshAuth(ctx context.Context, req AuthRefreshRequest) (AuthRefreshResponse, error)
}

type SchedulerHandler interface {
	Pick(ctx context.Context, req SchedulerPickRequest) (SchedulerPickResponse, error)
}

type SessionBindingRestorer interface {
	LookupSessionBindingRestore(ctx context.Context, req SessionBindingRestoreLookupRequest) (SessionBindingRestoreLookupResponse, error)
	ObserveSessionBindingRestore(ctx context.Context, ev SessionBindingRestoreEvent) error
	ReleaseSessionBindingRestore(ctx context.Context, ev SessionBindingRestoreReleaseEvent) error
}

type ExecutorHandler interface {
	Identifier() string
	Execute(ctx context.Context, req ExecutorRequest) (ExecutorResponse, error)
	ExecuteStream(ctx context.Context, req ExecutorRequest, bridge HostBridge) (ExecutorStreamResponse, error)
	CountTokens(ctx context.Context, req ExecutorRequest) (ExecutorResponse, error)
}

type QuotaHandler interface {
	Identifier() string
	DescribeQuota(ctx context.Context, req QuotaDescribeRequest) (QuotaDescribeResponse, error)
	FetchQuota(ctx context.Context, req QuotaFetchRequest) (QuotaFetchResponse, error)
	ResetQuota(ctx context.Context, req QuotaResetRequest) (QuotaResetResponse, error)
}

type Handlers struct {
	Lifecycle LifecycleHandler
	Models    ModelHandler
	Auth      AuthHandler
	Scheduler SchedulerHandler
	Executor  ExecutorHandler
	Quota     QuotaHandler
}

type Dispatcher struct {
	h      Handlers
	bridge HostBridge
}

func NewDispatcher(h Handlers, bridge HostBridge) *Dispatcher {
	if bridge == nil {
		bridge = NopHostBridge()
	}
	return &Dispatcher{h: h, bridge: bridge}
}

// Call routes a single plugin RPC method to the matching handler.
// Non-zero exit code is reserved only for protocol errors or unhandled panics;
// structured plugin errors return JSON error envelopes with rc=0 or rc=1 safely.
func (d *Dispatcher) Call(ctx context.Context, method string, rawReq []byte) (out []byte, rc int) {
	defer func() {
		if r := recover(); r != nil {
			msg := RedactText(fmt.Sprintf("plugin panic in %s: %v", method, r))
			if d != nil && d.bridge != nil {
				d.bridge.Log("error", msg, map[string]any{
					"method": method,
					"stack":  RedactText(string(debug.Stack())),
				})
			}
			err := NewError(ErrorCodePluginError, msg, 500)
			out = MarshalError(err)
			rc = 1
		}
	}()
	if ctx == nil {
		ctx = context.Background()
	}
	method = strings.TrimSpace(method)
	if method == "" {
		return MarshalError(NewError(ErrorCodeInvalidMethod, "method is required", 400)), 1
	}

	res, err := d.dispatch(ctx, method, rawReq)
	if err != nil {
		return MarshalError(AsError(err)), 0
	}
	encoded, errMarshal := MarshalOK(res)
	if errMarshal != nil {
		return MarshalError(NewError(ErrorCodePluginError, errMarshal.Error(), 500)), 1
	}
	return encoded, 0
}

func (d *Dispatcher) Shutdown(ctx context.Context) {
	if d != nil && d.h.Lifecycle != nil {
		d.h.Lifecycle.Shutdown(ctx)
	}
}

func (d *Dispatcher) dispatch(ctx context.Context, method string, rawReq []byte) (any, error) {
	switch method {
	case MethodPluginRegister, MethodPluginReconfigure:
		if d.h.Lifecycle == nil {
			return nil, NewError(ErrorCodeNotImplemented, "lifecycle handler unavailable", 501)
		}
		var req LifecycleRequest
		if len(rawReq) > 0 {
			if err := json.Unmarshal(rawReq, &req); err != nil {
				return nil, NewError(ErrorCodeRequestScoped, "decode lifecycle request: "+err.Error(), 400)
			}
		}
		return d.h.Lifecycle.Register(ctx, req, method == MethodPluginReconfigure)

	case MethodPluginQuiesce:
		if d.h.Lifecycle != nil {
			if err := d.h.Lifecycle.Quiesce(ctx); err != nil {
				return nil, err
			}
		}
		return struct{}{}, nil

	case MethodPluginShutdown:
		if d.h.Lifecycle != nil {
			d.h.Lifecycle.Shutdown(ctx)
		}
		return struct{}{}, nil

	case MethodModelRegister:
		if d.h.Models == nil {
			return nil, NewError(ErrorCodeNotImplemented, "model handler unavailable", 501)
		}
		var req ModelRegistrationRequest
		if len(rawReq) > 0 {
			if err := json.Unmarshal(rawReq, &req); err != nil {
				return nil, NewError(ErrorCodeRequestScoped, "decode model.register: "+err.Error(), 400)
			}
		}
		return d.h.Models.RegisterModels(ctx, req)

	case MethodModelStatic:
		if d.h.Models == nil {
			return nil, NewError(ErrorCodeNotImplemented, "model handler unavailable", 501)
		}
		var req StaticModelRequest
		if len(rawReq) > 0 {
			if err := json.Unmarshal(rawReq, &req); err != nil {
				return nil, NewError(ErrorCodeRequestScoped, "decode model.static: "+err.Error(), 400)
			}
		}
		return d.h.Models.StaticModels(ctx, req)

	case MethodModelForAuth:
		if d.h.Models == nil {
			return nil, NewError(ErrorCodeNotImplemented, "model handler unavailable", 501)
		}
		var req AuthModelRequest
		if len(rawReq) > 0 {
			if err := json.Unmarshal(rawReq, &req); err != nil {
				return nil, NewError(ErrorCodeRequestScoped, "decode model.for_auth: "+err.Error(), 400)
			}
		}
		return d.h.Models.ModelsForAuth(ctx, req)

	case MethodAuthIdentifier:
		if d.h.Auth == nil {
			return nil, NewError(ErrorCodeNotImplemented, "auth handler unavailable", 501)
		}
		resp := IdentifierResponse{
			Identifier:          d.h.Auth.Identifier(),
			Identifiers:         d.h.Auth.Identifiers(),
			CredentialProviders: d.h.Auth.CredentialProviders(),
		}
		if ep, ok := d.h.Auth.(interface{ AuthEntries() []AuthProviderEntry }); ok {
			resp.Entries = ep.AuthEntries()
		}
		return resp, nil

	case MethodAuthParse:
		if d.h.Auth == nil {
			return nil, NewError(ErrorCodeNotImplemented, "auth handler unavailable", 501)
		}
		var req AuthParseRequest
		if err := json.Unmarshal(rawReq, &req); err != nil {
			return nil, NewError(ErrorCodeRequestScoped, "decode auth.parse: "+err.Error(), 400)
		}
		return d.h.Auth.ParseAuth(ctx, req)

	case MethodAuthLoginStart:
		if d.h.Auth == nil {
			return nil, NewError(ErrorCodeNotImplemented, "auth handler unavailable", 501)
		}
		var req AuthLoginStartRequest
		if err := json.Unmarshal(rawReq, &req); err != nil {
			return nil, NewError(ErrorCodeRequestScoped, "decode auth.login.start: "+err.Error(), 400)
		}
		return d.h.Auth.StartLogin(ctx, req)

	case MethodAuthLoginPoll:
		if d.h.Auth == nil {
			return nil, NewError(ErrorCodeNotImplemented, "auth handler unavailable", 501)
		}
		var req AuthLoginPollRequest
		if err := json.Unmarshal(rawReq, &req); err != nil {
			return nil, NewError(ErrorCodeRequestScoped, "decode auth.login.poll: "+err.Error(), 400)
		}
		return d.h.Auth.PollLogin(ctx, req)

	case MethodAuthRefresh:
		if d.h.Auth == nil {
			return nil, NewError(ErrorCodeNotImplemented, "auth handler unavailable", 501)
		}
		var req AuthRefreshRequest
		if err := json.Unmarshal(rawReq, &req); err != nil {
			return nil, NewError(ErrorCodeRequestScoped, "decode auth.refresh: "+err.Error(), 400)
		}
		return d.h.Auth.RefreshAuth(ctx, req)

	case MethodSchedulerPick:
		if d.h.Scheduler == nil {
			return nil, NewError(ErrorCodeNotImplemented, "scheduler handler unavailable", 501)
		}
		var req SchedulerPickRequest
		if err := json.Unmarshal(rawReq, &req); err != nil {
			return nil, NewError(ErrorCodeRequestScoped, "decode scheduler.pick: "+err.Error(), 400)
		}
		return d.h.Scheduler.Pick(ctx, req)

	case MethodSchedulerPickCancel:
		return struct{}{}, nil

	case MethodSessionBindingOutcome:
		var ev SessionBindingOutcomeEvent
		if len(rawReq) > 0 {
			if err := json.Unmarshal(rawReq, &ev); err != nil {
				return nil, NewError(ErrorCodeRequestScoped, "decode session_binding.outcome: "+err.Error(), 400)
			}
		}
		if obs, ok := d.h.Scheduler.(interface {
			ObserveBindingOutcome(context.Context, SessionBindingOutcomeEvent) error
		}); ok && obs != nil {
			if err := obs.ObserveBindingOutcome(ctx, ev); err != nil {
				return nil, err
			}
		}
		return struct{}{}, nil

	case MethodSessionBindingRestoreLookup:
		var req SessionBindingRestoreLookupRequest
		if len(rawReq) > 0 {
			if err := json.Unmarshal(rawReq, &req); err != nil {
				return nil, NewError(ErrorCodeRequestScoped, "decode session_binding.restore.lookup: "+err.Error(), 400)
			}
		}
		if restorer, ok := d.h.Scheduler.(interface {
			LookupSessionBindingRestore(context.Context, SessionBindingRestoreLookupRequest) (SessionBindingRestoreLookupResponse, error)
		}); ok && restorer != nil {
			return restorer.LookupSessionBindingRestore(ctx, req)
		}
		return SessionBindingRestoreLookupResponse{Handled: false}, nil

	case MethodSessionBindingRestoreEvent:
		var ev SessionBindingRestoreEvent
		if len(rawReq) > 0 {
			if err := json.Unmarshal(rawReq, &ev); err != nil {
				return nil, NewError(ErrorCodeRequestScoped, "decode session_binding.restore.event: "+err.Error(), 400)
			}
		}
		if restorer, ok := d.h.Scheduler.(interface {
			ObserveSessionBindingRestore(context.Context, SessionBindingRestoreEvent) error
		}); ok && restorer != nil {
			if err := restorer.ObserveSessionBindingRestore(ctx, ev); err != nil {
				return nil, err
			}
		}
		return struct{}{}, nil

	case MethodSessionBindingRestoreRelease:
		var ev SessionBindingRestoreReleaseEvent
		if len(rawReq) > 0 {
			if err := json.Unmarshal(rawReq, &ev); err != nil {
				return nil, NewError(ErrorCodeRequestScoped, "decode session_binding.restore.release: "+err.Error(), 400)
			}
		}
		if restorer, ok := d.h.Scheduler.(interface {
			ReleaseSessionBindingRestore(context.Context, SessionBindingRestoreReleaseEvent) error
		}); ok && restorer != nil {
			if err := restorer.ReleaseSessionBindingRestore(ctx, ev); err != nil {
				return nil, err
			}
		}
		return struct{}{}, nil

	case MethodExecutorIdentifier:
		if d.h.Executor == nil {
			return nil, NewError(ErrorCodeNotImplemented, "executor handler unavailable", 501)
		}
		return IdentifierResponse{Identifier: d.h.Executor.Identifier()}, nil

	case MethodExecutorExecute:
		if d.h.Executor == nil {
			return nil, NewError(ErrorCodeNotImplemented, "executor handler unavailable", 501)
		}
		var req ExecutorRequest
		if err := json.Unmarshal(rawReq, &req); err != nil {
			return nil, NewError(ErrorCodeRequestScoped, "decode executor.execute: "+err.Error(), 400)
		}
		return d.h.Executor.Execute(ctx, req)

	case MethodExecutorExecuteStream:
		if d.h.Executor == nil {
			return nil, NewError(ErrorCodeNotImplemented, "executor handler unavailable", 501)
		}
		var req ExecutorRequest
		if err := json.Unmarshal(rawReq, &req); err != nil {
			return nil, NewError(ErrorCodeRequestScoped, "decode executor.execute_stream: "+err.Error(), 400)
		}
		return d.h.Executor.ExecuteStream(ctx, req, d.bridge)

	case MethodExecutorCountTokens:
		if d.h.Executor == nil {
			return nil, NewError(ErrorCodeNotImplemented, "executor handler unavailable", 501)
		}
		var req ExecutorRequest
		if err := json.Unmarshal(rawReq, &req); err != nil {
			return nil, NewError(ErrorCodeRequestScoped, "decode executor.count_tokens: "+err.Error(), 400)
		}
		return d.h.Executor.CountTokens(ctx, req)

	case MethodExecutorHTTPRequest:
		return nil, NewError(ErrorCodeNotImplemented, "executor.http_request is not supported by cpa-awsquick", 501)

	case MethodQuotaIdentifier:
		if d.h.Quota == nil {
			return nil, NewError(ErrorCodeNotImplemented, "quota handler unavailable", 501)
		}
		return IdentifierResponse{Identifier: d.h.Quota.Identifier()}, nil

	case MethodQuotaDescribe:
		if d.h.Quota == nil {
			return nil, NewError(ErrorCodeNotImplemented, "quota handler unavailable", 501)
		}
		var req QuotaDescribeRequest
		if len(rawReq) > 0 {
			if err := json.Unmarshal(rawReq, &req); err != nil {
				return nil, NewError(ErrorCodeRequestScoped, "decode quota.describe: "+err.Error(), 400)
			}
		}
		return d.h.Quota.DescribeQuota(ctx, req)

	case MethodQuotaFetch:
		if d.h.Quota == nil {
			return nil, NewError(ErrorCodeNotImplemented, "quota handler unavailable", 501)
		}
		var req QuotaFetchRequest
		if err := json.Unmarshal(rawReq, &req); err != nil {
			return nil, NewError(ErrorCodeRequestScoped, "decode quota.fetch: "+err.Error(), 400)
		}
		return d.h.Quota.FetchQuota(ctx, req)

	case MethodQuotaReset:
		if d.h.Quota == nil {
			return nil, NewError(ErrorCodeNotImplemented, "quota handler unavailable", 501)
		}
		var req QuotaResetRequest
		if err := json.Unmarshal(rawReq, &req); err != nil {
			return nil, NewError(ErrorCodeRequestScoped, "decode quota.reset: "+err.Error(), 400)
		}
		return d.h.Quota.ResetQuota(ctx, req)

	default:
		return nil, NewError(ErrorCodeUnknownMethod, "unknown method: "+method, 404)
	}
}
