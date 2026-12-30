package transport

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func TestV080DedicatedOutpostChunkOriginAndIdleDrain(t *testing.T) {
	// Chunk 0 carrying no thread_id and no foreign outpost_id on a dedicated outpost socket
	// must be classified as owned rather than dropped as foreign.
	a := NewChunkAssembler()
	raw0 := `{"chunk_id":"c1","chunk_index":0,"total_chunks":2,"data":"{\"type\":\"text_delta\",\"payload\":{"}`
	raw1 := `{"chunk_id":"c1","chunk_index":1,"total_chunks":2,"data":"\"delta\":\"ok\"}}"}`
	f0 := Frame{Type: "_chunked_frame", Payload: json.RawMessage(raw0)}
	f1 := Frame{Type: "_chunked_frame", Payload: json.RawMessage(raw1)}
	originFn := func(outer Frame, chunk0Data string) (bool, bool) {
		return ClassifyChunkOrigin(outer, chunk0Data, map[string]struct{}{"t-own": {}}, "out-own", true)
	}
	_, handled, completed, err, verified := a.FeedWithOriginCheckDetailed(f0, originFn)
	if err != nil || !handled || completed || !verified {
		t.Fatalf("expected chunk 0 handled/owned pending chunk 1, got handled=%v completed=%v err=%v verified=%v", handled, completed, err, verified)
	}
	assembled, handled, completed, err, verified := a.FeedWithOriginCheckDetailed(f1, originFn)
	if err != nil || !handled || !completed || !verified || assembled.Type != "text_delta" {
		t.Fatalf("expected chunk 1 assembled text_delta and owned, got type=%q handled=%v completed=%v err=%v verified=%v", assembled.Type, handled, completed, err, verified)
	}

	// Verify SetIdle(true) drains stale non-fatal events immediately.
	c := &Conn{
		events: make(chan InboundEvent, 4),
		doneCh: make(chan struct{}),
		stopCh: make(chan struct{}),
	}
	c.events <- InboundEvent{Frame: Frame{Type: "status"}}
	c.events <- InboundEvent{Frame: Frame{Type: "ping"}}
	c.SetIdle(true)
	if got := len(c.events); got != 0 {
		t.Fatalf("expected SetIdle(true) to drain stale queued events, got %d", got)
	}

	// Proxy SSRF check must fail closed when local DNS fails (no proxy-side DNS rebinding TOCTOU).
	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = false
	_, err = FetchSafeExternalURL(context.Background(), cfg, "http://127.0.0.1:8888", "https://nonexistent.invalid.localtest/img.png", "image/png", 1024, 0)
	if err == nil || !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked when proxied hostname cannot be locally verified, got %v", err)
	}
}
