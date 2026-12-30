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
)

func TestV079ChunkedFrameOriginAndDedicatedKernelThreadID(t *testing.T) {
	// 1. Real active turn with NO outer thread_id on streaming text_delta _chunked_frame
	//    must mark originVerified=true so dropped trailing chunks trigger HasPendingChunks().
	c := &Conn{
		events:    make(chan InboundEvent, 8),
		assembler: NewChunkAssembler(),
		stopCh:    make(chan struct{}),
		doneCh:    make(chan struct{}),
	}
	c.SetLastThreadID("th-active")
	c.handleDecodedFrame(Frame{
		Type:    "_chunked_frame",
		Payload: json.RawMessage(`{"chunk_id":"own-text-1","chunk_index":0,"total_chunks":2,"data":` + mustJSONString(`{"type":"text_delta","payload":{"delta":"`+strings.Repeat("a", 128)) + `}`),
	})
	if !c.HasPendingChunks() {
		t.Fatalf("expected active-turn streaming _chunked_frame without outer thread_id to report HasPendingChunks()==true")
	}

	// 2. Sibling _chunked_frame whose chunk 0 carries foreign thread_id must be dropped
	//    immediately even if an earlier out-of-order chunk 1 arrived first.
	c.assembler.Reset()
	c.handleDecodedFrame(Frame{
		Type:    "_chunked_frame",
		Payload: json.RawMessage(`{"chunk_id":"sib-ooo","chunk_index":1,"total_chunks":2,"data":"rest\"}}"}`),
	})
	c.handleDecodedFrame(Frame{
		Type:    "_chunked_frame",
		Payload: json.RawMessage(`{"chunk_id":"sib-ooo","chunk_index":0,"total_chunks":2,"data":"{\"type\":\"tool_call\",\"thread_id\":\"th-sibling\",\"payload\":\""}`),
	})
	if c.HasPendingChunks() {
		t.Fatalf("sibling out-of-order _chunked_frame must be evicted and report HasPendingChunks()==false")
	}

	// 3. Dedicated native_outpost Conn must accept & reassemble >64KiB tool_call carrying a
	//    previously unseen kernel_thread_id when outpost_id matches.
	snap := AuthSnapshot{OutpostID: "out-native-1"}
	nc := &Conn{
		snap:             snap,
		events:           make(chan InboundEvent, 8),
		assembler:        NewChunkAssembler(),
		stopCh:           make(chan struct{}),
		doneCh:           make(chan struct{}),
		dedicatedOutpost: true,
	}
	nc.SetLastThreadID("th-root")
	bigInner := `{"type":"tool_call","thread_id":"th-kernel-new","kernel_thread_id":"th-kernel-new","payload":{"outpostId":"out-native-1","thread_id":"th-kernel-new","name":"Write","content":"` + strings.Repeat("Z", 70*1024) + `"}}`
	mid := len(bigInner) / 2
	nc.handleDecodedFrame(Frame{
		Type:    "_chunked_frame",
		Payload: json.RawMessage(`{"chunk_id":"kt-big","chunk_index":0,"total_chunks":2,"data":` + mustJSONString(bigInner[:mid]) + `}`),
	})
	nc.handleDecodedFrame(Frame{
		Type:    "_chunked_frame",
		Payload: json.RawMessage(`{"chunk_id":"kt-big","chunk_index":1,"total_chunks":2,"data":` + mustJSONString(bigInner[mid:]) + `}`),
	})
	select {
	case ev := <-nc.Events():
		if ev.Frame.Type != "tool_call" {
			t.Fatalf("expected reassembled tool_call, got %+v", ev.Frame)
		}
		owned := nc.OwnedThreadIDs()
		if _, ok := owned["th-kernel-new"]; !ok {
			t.Fatalf("expected kernel_thread_id auto-registered on dedicated outpost conn, got %+v", owned)
		}
	default:
		t.Fatalf("expected reassembled >64KiB kernel_thread_id tool_call delivered on dedicated outpost conn")
	}

	// 4. Nested business key `arguments.thread_id` (sorted alphabetically before frame `thread_id`)
	//    must NOT falsely classify a genuine chunked tool_call as foreign.
	c.assembler.Reset()
	verified, foreign := ClassifyChunkOrigin(
		Frame{Type: "_chunked_frame"},
		`{"arguments":{"thread_id":"db-row-99","outpost_id":"db-op-7"},"thread_id":"th-active","type":"tool_call"}`,
		map[string]struct{}{"th-active": {}},
		"",
		false,
	)
	if !verified || foreign {
		t.Fatalf("nested arguments.thread_id/outpost_id must not trigger foreign eviction, got verified=%t foreign=%t", verified, foreign)
	}
}

func mustJSONString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestV079PinnedHTTPClientDisablesRedirectsAndProxyBlocksLoopbackBypass(t *testing.T) {
	// 1. NewSafePinnedHTTPClientWithOptions must return 307 directly instead of following redirect.
	hitTarget := false
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitTarget = true
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/steal", http.StatusTemporaryRedirect)
	}))
	defer redir.Close()

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	client, cleanup, err := NewSafePinnedHTTPClientWithOptions(context.Background(), cfg, "", redir.URL+"/token", 2*time.Second, SafeClientOptions{
		RequireHTTPS: true,
	})
	if err != nil {
		t.Fatalf("NewSafePinnedHTTPClientWithOptions: %v", err)
	}
	defer cleanup()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, redir.URL+"/token", strings.NewReader("refresh_token=secret"))
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("client.Do: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusTemporaryRedirect || hitTarget {
		t.Fatalf("expected 307 redirect blocked without contacting target, status=%d hitTarget=%t", resp.StatusCode, hitTarget)
	}

	// 2. DialTCPWithProxy must reject loopback bypass when proxy is configured and AllowLocalhost==false.
	_, dErr := DialTCPWithProxy(context.Background(), "127.0.0.1:18080", "http://proxy.example:8080", time.Second, TLSOptions{AllowLocalhost: false})
	if !errors.Is(dErr, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked on loopback bypass with proxy configured, got %v", dErr)
	}

	// 3. transport.Dial must reject private/loopback WS hosts when AllowInsecureLocalTLS==false.
	prodCfg := config.Default()
	prodCfg.AllowInsecureLocalTLS = false
	for _, host := range []string{"127.0.0.1", "169.254.169.254", "10.0.0.1", "localhost"} {
		_, wsErr := Dial(context.Background(), AuthSnapshot{WSHost: host, Provider: config.OAuthProviderSocial, IDToken: "tok"}, prodCfg, time.Second, nil)
		if !errors.Is(wsErr, ErrSSRFBlocked) {
			t.Fatalf("expected ErrSSRFBlocked dialing WS host %q, got %v", host, wsErr)
		}
	}
}
