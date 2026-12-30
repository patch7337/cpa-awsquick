package transport

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func TestV077DeepQuickworkNestedArgsAndVirtualOutpostToolBroadcastIsolation(t *testing.T) {
	// Nested stringified arguments._quickwork carrying sibling offload_session_id & outpost_id
	// plus virtual outpost tool_name (`device_<hex>_tool__<hex>_bash`).
	nestedFrame := Frame{
		Type: "tool_call",
		Payload: json.RawMessage(`{
			"tool_call_id": "tc-nested-1",
			"tool_name": "device_0123456789abcdef_tool__fedcba9876543210_bash",
			"arguments": "{\"cmd\":\"ls\",\"_quickwork\":{\"offload_session_id\":\"th-native\",\"outpost_id\":\"out-native-1\"}}"
		}`),
	}
	sessID, outID, connID := ExtractFrameSessionOwnership(nestedFrame)
	if sessID != "th-native" || outID != "out-native-1" {
		t.Fatalf("expected deep _quickwork extraction (th-native, out-native-1), got (%q, %q, %q)", sessID, outID, connID)
	}
	if !IsVirtualOutpostToolName(connID) {
		t.Fatalf("expected %q recognized as virtual outpost tool name", connID)
	}
	if !IsForeignBroadcastFrame(nestedFrame, "th-xml", "") {
		t.Fatalf("expected XML turn (ownOutpost=\"\") to reject nested _quickwork native tool_call broadcast")
	}
	if !HasAnyForeignSessionIdentity(nestedFrame, "") {
		t.Fatalf("expected session-less socket to classify nested _quickwork broadcast as foreign")
	}

	// Even without _quickwork metadata, a virtual outpost tool_name alone must be classified foreign on XML turns.
	bareVirtual := Frame{
		Type:    "tool_call",
		Payload: json.RawMessage(`{"tool_call_id":"tc-2","name":"tool__0123456789abcdef_read_file","arguments":"{}"}`),
	}
	if !IsForeignBroadcastFrame(bareVirtual, "th-xml", "") {
		t.Fatalf("expected tool__<16hex>_* tool_call classified as foreign on XML turn")
	}
}

func TestV077WrapConnTLSAllowsVerifiedIPLiteralCert(t *testing.T) {
	// httptest.NewTLSServer issues a valid certificate with IP SAN 127.0.0.1.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	addr := srv.Listener.Addr().String()

	for _, useStd := range []bool{true, false} {
		rawConn, err := net.DialTimeout("tcp", addr, 3*time.Second)
		if err != nil {
			t.Fatalf("dial tcp (std=%v): %v", useStd, err)
		}
		tlsConn, err := wrapConnTLS(context.Background(), rawConn, "127.0.0.1", TLSOptions{
			RootCAs:            roots,
			InsecureSkipVerify: false,
			UseStandardTLS:     useStd,
		})
		if err != nil {
			t.Fatalf("wrapConnTLS to verified IP literal 127.0.0.1 (std=%v) failed: %v", useStd, err)
		}
		_ = tlsConn.Close()

		// Wrong IP SAN must be rejected when InsecureSkipVerify == false.
		rawConn2, err := net.DialTimeout("tcp", addr, 3*time.Second)
		if err != nil {
			t.Fatalf("dial tcp wrong IP (std=%v): %v", useStd, err)
		}
		if badConn, badErr := wrapConnTLS(context.Background(), rawConn2, "127.0.0.2", TLSOptions{
			RootCAs:            roots,
			InsecureSkipVerify: false,
			UseStandardTLS:     useStd,
		}); badErr == nil {
			_ = badConn.Close()
			t.Fatalf("expected certificate verification failure for mismatched IP 127.0.0.2 (std=%v)", useStd)
		}
	}
}

func TestV077DrainStaleFramesStructuredFatalCheckAndChunkAssemblerIsolation(t *testing.T) {
	// 1. `"turn_fatal": false` and UUIDs containing "401"/"403" must NOT be misclassified as fatal.
	benignErr := Frame{
		Type:    "error",
		Payload: json.RawMessage(`{"turn_fatal":false,"session_id":"11111401-2222-3333-4444-555555555403","message":"minor warning"}`),
	}
	if isFatalIdleFrame(benignErr) {
		t.Fatalf("turn_fatal:false with 401/403 in session_id UUID must not be fatal")
	}
	realFatal := Frame{
		Type:    "error",
		Payload: json.RawMessage(`{"turn_fatal":true,"message":"unrecoverable"}`),
	}
	if !isFatalIdleFrame(realFatal) {
		t.Fatalf("turn_fatal:true must be classified as fatal")
	}
	status401 := Frame{
		Type:    "error",
		Payload: json.RawMessage(`{"statusCode":401,"message":"rejected"}`),
	}
	if !isFatalIdleFrame(status401) {
		t.Fatalf("statusCode:401 must be classified as fatal")
	}

	// 2. DrainStaleFrames must ignore sibling-session error frames without closing healthy socket.
	c := &Conn{
		events:    make(chan InboundEvent, 4),
		stopCh:    make(chan struct{}),
		assembler: NewChunkAssembler(),
	}
	c.SetLastThreadID("th-own")
	c.events <- InboundEvent{
		Frame: Frame{
			Type:     "error",
			ThreadID: "th-sibling",
			Payload:  json.RawMessage(`{"turn_fatal":true,"thread_id":"th-sibling"}`),
		},
	}
	drained, alive := c.DrainStaleFrames()
	if !alive || drained != 1 {
		t.Fatalf("expected DrainStaleFrames to ignore sibling error and keep conn alive, got drained=%d alive=%v", drained, alive)
	}

	// 3. ChunkAssembler.HasPendingChunks must prune expired (>60s) fragments, and handleDecodedFrame
	// must ignore _chunked_frame fragments while idle or from foreign sessions.
	c.idle.Store(true)
	c.handleDecodedFrame(Frame{
		Type:    "_chunked_frame",
		Payload: json.RawMessage(`{"chunk_id":"idle-1","chunk_index":0,"total_chunks":2,"data":"part0"}`),
	})
	if c.HasPendingChunks() {
		t.Fatalf("idle connection must not buffer _chunked_frame fragments")
	}
	c.idle.Store(false)
	c.handleDecodedFrame(Frame{
		Type:     "_chunked_frame",
		ThreadID: "th-sibling",
		Payload:  json.RawMessage(`{"chunk_id":"foreign-1","chunk_index":0,"total_chunks":2,"thread_id":"th-sibling","data":"part0"}`),
	})
	if c.HasPendingChunks() {
		t.Fatalf("active connection must not buffer foreign-session _chunked_frame fragments")
	}
	c.assembler.mu.Lock()
	c.assembler.entries["stale-1"] = &chunkEntry{total: 2, chunks: map[int]string{0: "part0"}, bytes: 5, createdAt: time.Now().Add(-2 * time.Minute)}
	c.assembler.order = append(c.assembler.order, "stale-1")
	c.assembler.mu.Unlock()
	if c.HasPendingChunks() {
		t.Fatalf("HasPendingChunks must prune expired fragments older than chunkEntryTTL")
	}
}

func TestV077DoQuickRESTRejectsCleartextAndMetadataAndPoolClosedGuard(t *testing.T) {
	cfg := config.Default()
	if _, err := DoQuickREST(context.Background(), cfg, "", http.MethodGet, "http://api.example.com/test", "tok", nil, nil, time.Second, TLSOptions{}); err == nil {
		t.Fatalf("expected cleartext http endpoint rejected by DoQuickREST")
	}
	if _, err := DoQuickREST(context.Background(), cfg, "", http.MethodGet, "https://169.254.169.254/latest/meta-data/", "tok", nil, nil, time.Second, TLSOptions{}); err == nil {
		t.Fatalf("expected IMDS 169.254.169.254 rejected by DoQuickREST")
	}

	pool := NewPool(nil)
	pool.CloseAll()
	c := &Conn{
		events:      make(chan InboundEvent, 1),
		stopCh:      make(chan struct{}),
		configEpoch: pool.configEpoch,
	}
	key := ConvPoolKey{AuthID: "acct-1", ConversationKey: "conv-1"}
	toClose := pool.releaseConversation(key, c, true, time.Now())
	if len(toClose) != 1 || toClose[0] != c {
		t.Fatalf("expected releaseConversation after CloseAll to return conn for closing, got %v", toClose)
	}
}
