package abi

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

type stubLifecycle struct {
	shutdownCalled bool
}

func (s *stubLifecycle) Register(_ context.Context, req LifecycleRequest, isReconfigure bool) (Registration, error) {
	return Registration{
		SchemaVersion: SchemaVersion,
		Metadata: Metadata{
			Name:    "cpa-awsquick",
			Version: "0.1.0",
		},
		Capabilities: Capabilities{
			Executor:              true,
			ExecutorModelScope:    "oauth",
			ExecutorInputFormats:  []string{"claude"},
			ExecutorOutputFormats: []string{"claude"},
		},
	}, nil
}
func (s *stubLifecycle) Quiesce(context.Context) error { return nil }
func (s *stubLifecycle) Shutdown(context.Context)      { s.shutdownCalled = true }

type panicScheduler struct{}

func (panicScheduler) Pick(context.Context, SchedulerPickRequest) (SchedulerPickResponse, error) {
	panic("boom secret Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3OCJ9.sig12345")
}

func TestDispatcherEnvelopeAndRedaction(t *testing.T) {
	lc := &stubLifecycle{}
	d := NewDispatcher(Handlers{
		Lifecycle: lc,
		Scheduler: panicScheduler{},
	}, nil)

	out, rc := d.Call(context.Background(), MethodPluginRegister, []byte(`{"schema_version":10}`))
	if rc != 0 {
		t.Fatalf("rc=%d out=%s", rc, out)
	}
	var env Envelope
	if err := json.Unmarshal(out, &env); err != nil || !env.OK {
		t.Fatalf("unexpected envelope: err=%v out=%s", err, out)
	}

	outPanic, rcPanic := d.Call(context.Background(), MethodSchedulerPick, []byte(`{"Provider":"awsquick"}`))
	if rcPanic != 1 {
		t.Fatalf("expected rc=1 on panic, got %d", rcPanic)
	}
	if strings.Contains(string(outPanic), "eyJhbGciOi") {
		t.Fatalf("JWT leaked in panic error: %s", outPanic)
	}

	outUnknown, rcUnknown := d.Call(context.Background(), "no.such.method", nil)
	if rcUnknown != 0 {
		t.Fatalf("unknown method should return envelope with rc=0, got %d", rcUnknown)
	}
	var errEnv Envelope
	_ = json.Unmarshal(outUnknown, &errEnv)
	if errEnv.OK || errEnv.Error == nil || errEnv.Error.Code != ErrorCodeUnknownMethod {
		t.Fatalf("unexpected unknown error envelope: %s", outUnknown)
	}

	outEmpty, rcEmpty := d.Call(context.Background(), "", nil)
	if rcEmpty != 1 || !strings.Contains(string(outEmpty), ErrorCodeInvalidMethod) {
		t.Fatalf("expected invalid_method rc=1, got rc=%d %s", rcEmpty, outEmpty)
	}

	_, _ = d.Call(context.Background(), MethodPluginShutdown, nil)
	if !lc.shutdownCalled {
		t.Fatal("shutdown handler was not invoked")
	}
}

func TestRedactTextAndSanitizeFields(t *testing.T) {
	raw := `GET https://example.invalid/ws?token=abc.def.ghi&other=1 Authorization: Bearer mySecretTokenValue {"refresh_token":"rt_123"}`
	redacted := RedactText(raw)
	for _, secret := range []string{"abc.def.ghi", "mySecretTokenValue", "rt_123"} {
		if strings.Contains(redacted, secret) {
			t.Fatalf("secret %q survived redaction: %s", secret, redacted)
		}
	}
	fields := SanitizeFields(map[string]any{
		"id_token": "secret",
		"msg":      "Bearer tok123",
		"count":    3,
	})
	if fields["id_token"] != "[REDACTED]" {
		t.Fatalf("id_token not redacted: %#v", fields)
	}
	if strings.Contains(fields["msg"].(string), "tok123") {
		t.Fatalf("msg not redacted: %#v", fields)
	}
}

func TestPhaseBExtendedRedactionAndNestedFields(t *testing.T) {
	raw := `refresh_token=rt_first&proxy=http://alice:superpass123@proxy.internal:8080 Basic dXNlcjpwYXNz {"accessToken":"atk_999","refreshToken":"rtk_888","idToken":"idk_777","clientSecret":"sec_666"}`
	redacted := RedactText(raw)
	for _, secret := range []string{"rt_first", "superpass123", "dXNlcjpwYXNz", "atk_999", "rtk_888", "idk_777", "sec_666"} {
		if strings.Contains(redacted, secret) {
			t.Fatalf("secret %q leaked through RedactText: %s", secret, redacted)
		}
	}
	nested := SanitizeFields(map[string]any{
		"clientSecret": "top_sec",
		"inner": map[string]any{
			"accessToken": "nested_atk",
			"proxy":       "socks5://u:pSecret@1.2.3.4:1080",
		},
		"arr": []any{"Bearer arr_tok_1"},
	})
	if nested["clientSecret"] != "[REDACTED]" {
		t.Fatalf("expected camelCase clientSecret redacted: %#v", nested)
	}
	innerMap := nested["inner"].(map[string]any)
	if innerMap["accessToken"] != "[REDACTED]" || strings.Contains(innerMap["proxy"].(string), "pSecret") {
		t.Fatalf("nested map not redacted: %#v", innerMap)
	}
	arr := nested["arr"].([]any)
	if strings.Contains(arr[0].(string), "arr_tok_1") {
		t.Fatalf("slice element not redacted: %#v", arr)
	}

	// v0.5.7: Single-credential proxy URLs (http://:pass@, http://apikey@) and []string / error fields are redacted.
	singleCred := RedactText("proxy=http://:onlypass@proxy.local:8080 alt=http://apikey123@proxy.local:8080 token=tok_space_1")
	for _, secret := range []string{"onlypass", "apikey123", "tok_space_1"} {
		if strings.Contains(singleCred, secret) {
			t.Fatalf("secret %q leaked through RedactText: %s", secret, singleCred)
		}
	}
	typedFields := SanitizeFields(map[string]any{
		"err":   NewError(ErrorCodeUnauthorized, "Bearer err_secret_99", 401),
		"lines": []string{"http://:slicepass@host:80"},
	})
	if strings.Contains(typedFields["err"].(string), "err_secret_99") {
		t.Fatalf("error field not redacted: %#v", typedFields["err"])
	}
	if strings.Contains(typedFields["lines"].([]string)[0], "slicepass") {
		t.Fatalf("[]string field not redacted: %#v", typedFields["lines"])
	}
}

func TestNegotiateSchemaVersion(t *testing.T) {
	if got := NegotiateSchemaVersion(0); got != 10 {
		t.Fatalf("0 -> %d, want 10", got)
	}
	if got := NegotiateSchemaVersion(10); got != 10 {
		t.Fatalf("10 -> %d, want 10", got)
	}
	if got := NegotiateSchemaVersion(14); got != 14 {
		t.Fatalf("14 -> %d, want 14", got)
	}
	if got := NegotiateSchemaVersion(16); got != 16 {
		t.Fatalf("16 -> %d, want 16", got)
	}
	if got := NegotiateSchemaVersion(99); got != 16 {
		t.Fatalf("99 -> %d, want 16", got)
	}
}
