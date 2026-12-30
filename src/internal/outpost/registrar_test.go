package outpost

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/google/uuid"
)

type spyLogger struct {
	mu      sync.Mutex
	entries []logEntry
}

type logEntry struct {
	Level   string
	Message string
	Fields  map[string]any
}

func (s *spyLogger) Log(level, message string, fields map[string]any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.entries = append(s.entries, logEntry{Level: level, Message: message, Fields: fields})
}

func TestResolvePriorityAndNoHijackDefault(t *testing.T) {
	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true

	// 1. Override wins even when existing and URL exist.
	cfgOverride := cfg
	cfgOverride.OutpostIDOverride = "outpost-override-123"
	cfgOverride.OutpostRegistrationURL = "https://127.0.0.1:1/unused"
	reg := NewRegistrar(nil)
	res := reg.Resolve(context.Background(), cfgOverride, ResolveRequest{
		ExistingOutpostID:        "outpost-old",
		ExistingClientInstanceID: "11111111-1111-4111-8111-111111111111",
	})
	if res.OutpostID != "outpost-override-123" || res.Source != SourceOverride {
		t.Fatalf("expected override result, got %+v", res)
	}
	if res.ClientInstanceID != "11111111-1111-4111-8111-111111111111" {
		t.Fatalf("client instance id mutated: %q", res.ClientInstanceID)
	}

	// 2. Stored outpost_id is NOT used by default when use_stored_outpost_id=false.
	logger := &spyLogger{}
	regWithLog := NewRegistrar(logger)
	resDefaultStored := regWithLog.Resolve(context.Background(), cfg, ResolveRequest{
		ExistingOutpostID: "outpost-stored-456",
	})
	if resDefaultStored.OutpostID != "" || resDefaultStored.Source != SourceFallbackEmpty {
		t.Fatalf("expected empty outpost when use_stored_outpost_id=false, got %+v", resDefaultStored)
	}
	if len(logger.entries) != 0 {
		t.Fatalf("expected zero warn spam on clean empty fallback, got %+v", logger.entries)
	}
	if _, err := uuid.Parse(resDefaultStored.ClientInstanceID); err != nil {
		t.Fatalf("expected generated UUID v4 client_instance_id, got %q (%v)", resDefaultStored.ClientInstanceID, err)
	}

	// 3. Stored outpost_id IS used when use_stored_outpost_id=true.
	cfgUseStored := cfg
	cfgUseStored.UseStoredOutpostID = true
	resStored := reg.Resolve(context.Background(), cfgUseStored, ResolveRequest{
		ExistingOutpostID: "outpost-stored-456",
	})
	if resStored.OutpostID != "outpost-stored-456" || resStored.Source != SourceStored {
		t.Fatalf("expected stored result with use_stored_outpost_id=true, got %+v", resStored)
	}
}

func TestResolveHTTPSRegistrationAndNoListOutpostsCall(t *testing.T) {
	var gotAuth, gotTrace, gotCID string
	var qbsCalls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/integration/quick-work/qbs-event" {
			qbsCalls.Add(1)
			http.Error(w, "should not call listOutposts", http.StatusInternalServerError)
			return
		}
		gotAuth = r.Header.Get("Authorization")
		gotTrace = r.Header.Get("x-amzn-qs-internal-trace-id")
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		gotCID, _ = body["clientInstanceId"].(string)
		if r.URL.Path == "/fail" {
			http.Error(w, "denied", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"outpostId":"outpost-registered-999"}}`))
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true

	// Ensure default Resolve never calls qbs-event listOutposts even when TenantURL & token are present.
	regNoHijack := NewRegistrar(nil)
	resNoHijack := regNoHijack.Resolve(context.Background(), cfg, ResolveRequest{
		ExistingClientInstanceID: "cid-fixed-uuid",
		AccessToken:              "tok-abc",
		TenantURL:                srv.URL,
	})
	if resNoHijack.OutpostID != "" || qbsCalls.Load() != 0 {
		t.Fatalf("expected no listOutposts call and empty outpost, got res=%+v qbsCalls=%d", resNoHijack, qbsCalls.Load())
	}

	cfg.OutpostRegistrationURL = srv.URL + "/register"
	logger := &spyLogger{}
	reg := NewRegistrar(logger)
	res := reg.Resolve(context.Background(), cfg, ResolveRequest{
		ExistingClientInstanceID: "cid-fixed-uuid",
		AccessToken:              "tok-abc",
		ActorARN:                 "arn:aws:quicksight:us-east-1:123:user/u1",
	})
	if res.OutpostID != "outpost-registered-999" || res.Source != SourceRegistered || !res.Changed {
		t.Fatalf("unexpected registered result: %+v", res)
	}
	if gotAuth != "Bearer tok-abc" {
		t.Fatalf("expected bearer auth, got %q", gotAuth)
	}
	if strings.TrimSpace(gotTrace) == "" || gotCID != "cid-fixed-uuid" {
		t.Fatalf("unexpected headers/body trace=%q cid=%q", gotTrace, gotCID)
	}

	// Registration URL + ExistingOutpostID reuses stored outpost without re-registering.
	resStoredWithURL := reg.Resolve(context.Background(), cfg, ResolveRequest{
		ExistingOutpostID:        "outpost-already-reg",
		ExistingClientInstanceID: "cid-fixed-uuid",
	})
	if resStoredWithURL.OutpostID != "outpost-already-reg" || resStoredWithURL.Source != SourceStored {
		t.Fatalf("expected stored outpost when registration URL is set and outpost exists, got %+v", resStoredWithURL)
	}

	// Non-2xx falls back cleanly with warn log.
	cfgFail := cfg
	cfgFail.OutpostRegistrationURL = srv.URL + "/fail"
	resFail := reg.Resolve(context.Background(), cfgFail, ResolveRequest{
		ExistingClientInstanceID: "cid-fixed-uuid",
		AccessToken:              "tok-abc",
	})
	if resFail.OutpostID != "" || resFail.Source != SourceFallbackEmpty {
		t.Fatalf("expected fallback empty on 403, got %+v", resFail)
	}
	if len(logger.entries) == 0 || logger.entries[len(logger.entries)-1].Level != "warn" {
		t.Fatalf("expected warn log on failed registration, got %+v", logger.entries)
	}
}
