package transport

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/eventstream"
	utls "github.com/refraction-networking/utls"
)

func TestV078DoQuickRESTUnifiedSSRFAndRedirectProtection(t *testing.T) {
	cfg := config.Default()

	// RFC1918 private, 6to4 IMDS, single-label intranet, and .internal must all be blocked.
	for _, ep := range []string{
		"https://10.0.0.1/api",
		"https://172.16.0.5/api",
		"https://192.168.1.10/api",
		"https://[2002:a9fe:a9fe::]/latest/meta-data/",
		"https://kubernetes/api",
		"https://service.internal/api",
		"http://127.0.0.1:8080/api",
	} {
		_, err := DoQuickREST(context.Background(), cfg, "", http.MethodGet, ep, "tok", nil, nil, time.Second, TLSOptions{})
		if err == nil {
			t.Fatalf("expected DoQuickREST to block %q", ep)
		}
	}

	// Cross-host / private redirect must be rejected by CheckRedirect.
	localCfg := config.Default()
	localCfg.AllowInsecureLocalTLS = true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://10.0.0.1/secret", http.StatusFound)
	}))
	defer srv.Close()
	_, err := DoQuickREST(context.Background(), localCfg, "", http.MethodGet, srv.URL+"/start", "secret-bearer", nil, nil, 2*time.Second, TLSOptions{})
	if err == nil || !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected redirect to private IP blocked with ErrSSRFBlocked, got %v", err)
	}
}

func TestV078UTLSChromeForceHTTP11StripsALPSExtensions(t *testing.T) {
	spec, err := utls.UTLSIdToSpec(utls.HelloChrome_Auto)
	if err != nil {
		t.Fatalf("UTLSIdToSpec: %v", err)
	}
	forceHTTP11ALPN(&spec)

	foundHTTP11 := false
	for _, ext := range spec.Extensions {
		switch e := ext.(type) {
		case *utls.ApplicationSettingsExtension, *utls.ApplicationSettingsExtensionNew:
			t.Fatalf("ALPS extension %T must be stripped when forcing http/1.1 ALPN", e)
		case *utls.ALPNExtension:
			if len(e.AlpnProtocols) == 1 && e.AlpnProtocols[0] == "http/1.1" {
				foundHTTP11 = true
			} else {
				t.Fatalf("unexpected ALPN protocols: %+v", e.AlpnProtocols)
			}
		}
	}
	if !foundHTTP11 {
		t.Fatalf("expected ALPNExtension with [http/1.1]")
	}
}

func TestV078BroadcastMultiThreadACPAndChunkOriginIsolation(t *testing.T) {
	// 1. IsForeignBroadcastFrameMulti accepts owned kernel_thread_id while rejecting sibling threads.
	ownSet := map[string]struct{}{"th-root": {}, "th-kernel-1": {}}
	kernelFrame := Frame{Type: "text_delta", ThreadID: "th-kernel-1", Payload: json.RawMessage(`{"thread_id":"th-kernel-1","delta":"ok"}`)}
	if IsForeignBroadcastFrameMulti(kernelFrame, ownSet, "out-1") {
		t.Fatalf("expected owned kernel_thread_id accepted by IsForeignBroadcastFrameMulti")
	}
	siblingFrame := Frame{Type: "text_delta", ThreadID: "th-sibling", Payload: json.RawMessage(`{"thread_id":"th-sibling","delta":"nope"}`)}
	if !IsForeignBroadcastFrameMulti(siblingFrame, ownSet, "out-1") {
		t.Fatalf("expected sibling thread rejected by IsForeignBroadcastFrameMulti")
	}

	// 2. Internal _acp.acp_session_id alone must NOT cause XML turn frames to be dropped as foreign.
	acpFrame := Frame{
		Type:    "status",
		Payload: json.RawMessage(`{"type":"acp_permission_request","_acp":{"acp_session_id":"internal-acp-999","request_id":"req-1"}}`),
	}
	if IsForeignBroadcastFrame(acpFrame, "th-root", "") {
		t.Fatalf("internal _acp.acp_session_id without chat thread_id must not be dropped as foreign")
	}
	refusal, _, handled := AutoRefusalResponseForSession(acpFrame, "th-root")
	if !handled || refusal == nil {
		t.Fatalf("expected ACP permission auto-refusal")
	}
	pl, _ := refusal["payload"].(map[string]any)
	if pl["thread_id"] != "th-root" {
		t.Fatalf("expected fallbackSessionID populated into acp_permission_decision thread_id, got %+v", pl)
	}

	// 3. Empty LastThreadID socket ignores sibling session_error in isFatalIdleFrameForConn,
	//    and unattributed sibling _chunked_frame fragment does not fail HasPendingChunks().
	c := &Conn{
		events:    make(chan InboundEvent, 8),
		assembler: NewChunkAssembler(),
		stopCh:    make(chan struct{}),
		doneCh:    make(chan struct{}),
	}
	if c.isFatalIdleFrameForConn(Frame{
		Type:     "session_error",
		ThreadID: "th-sibling-err",
		Payload:  json.RawMessage(`{"thread_id":"th-sibling-err","turn_fatal":true,"message":"boom"}`),
	}) {
		t.Fatalf("socket with empty LastThreadID must ignore sibling session_error")
	}
	c.SetLastThreadID("th-mine")
	c.handleDecodedFrame(Frame{
		Type:    "_chunked_frame",
		Payload: json.RawMessage(`{"chunk_id":"sib-unattr","chunk_index":0,"total_chunks":2,"data":"{\"type\":\"tool_call\",\"thread_id\":\"th-sib\""}`),
	})
	if c.HasPendingChunks() {
		t.Fatalf("unattributed _chunked_frame fragment must not falsely trigger HasPendingChunks()")
	}
	c.handleDecodedFrame(Frame{
		Type:     "_chunked_frame",
		ThreadID: "th-mine",
		Payload:  json.RawMessage(`{"chunk_id":"own-1","chunk_index":0,"total_chunks":2,"thread_id":"th-mine","data":"{\"type\":\"text_delta\""}`),
	})
	if !c.HasPendingChunks() {
		t.Fatalf("origin-verified incomplete _chunked_frame must report HasPendingChunks()==true")
	}

	// 4. EventStream StreamDecoder shrinks large backing array after consuming a large frame.
	var dec eventstream.StreamDecoder
	bigPayload := []byte(strings.Repeat("x", 128*1024))
	wire := eventstream.EncodeMessage(map[string]string{":message-type": "event"}, bigPayload)
	// Append 4 trailing partial bytes so consume takes the non-empty slice path.
	msgs, err := dec.Feed(append(wire, 0x00, 0x00, 0x00, 0x10))
	if err != nil || len(msgs) != 1 {
		t.Fatalf("expected 1 decoded message, got %d err=%v", len(msgs), err)
	}
	if dec.PendingBytes() != 4 {
		t.Fatalf("expected 4 pending bytes, got %d", dec.PendingBytes())
	}
}
