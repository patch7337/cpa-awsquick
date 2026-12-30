package transport

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/eventstream"
	"github.com/gorilla/websocket"
)

func encodeB64(b []byte) string {
	return base64.StdEncoding.EncodeToString(b)
}

func makeAIDPWireFrame(t *testing.T, inner any) []byte {
	t.Helper()
	b, err := json.Marshal(inner)
	if err != nil {
		t.Fatalf("marshal inner frame: %v", err)
	}
	env, _ := json.Marshal(map[string]string{"payload": encodeB64(b)})
	return eventstream.EncodeMessage(map[string]string{
		":message-type": "event",
		":event-type":   "rawOutputEvent",
		":content-type": "application/json",
	}, env)
}

func makeGatewayWireFrame(t *testing.T, inner any) []byte {
	t.Helper()
	b, err := json.Marshal(inner)
	if err != nil {
		t.Fatalf("marshal inner frame: %v", err)
	}
	cborBody, err := eventstream.EncodeCBOR(map[string]any{"payload": b})
	if err != nil {
		t.Fatalf("encode CBOR: %v", err)
	}
	return eventstream.EncodeMessage(map[string]string{
		":message-type": "event",
		":event-type":   "rawOutputEvent",
		":content-type": eventstream.ContentTypeCBOR,
	}, cborBody)
}

func TestBuildWSConnectionAllFourModes(t *testing.T) {
	cfg := config.Default()

	// 1. Social AIDP
	uSocial, hSocial, cborSocial, err := BuildWSConnection(AuthSnapshot{
		Provider:  "social",
		WSHost:    "dp.example.dev",
		IDToken:   "tok+1/2=",
		OutpostID: "out-1",
	}, cfg, "wsess-1")
	if err != nil || cborSocial {
		t.Fatalf("social BuildWSConnection err=%v cbor=%v", err, cborSocial)
	}
	if !strings.Contains(uSocial, "/streaming/quickwork-chat-bidirectional-stream") || !strings.Contains(uSocial, "token=tok%2B1%2F2%3D") {
		t.Fatalf("unexpected social URL: %s", uSocial)
	}
	if hSocial.Get("Authorization") != "" || hSocial.Get("Origin") != "file://" {
		t.Fatalf("unexpected social headers: %+v", hSocial)
	}

	// 2. Enterprise AIDP
	uEnt, hEnt, cborEnt, err := BuildWSConnection(AuthSnapshot{
		Provider: "enterprise",
		WSHost:   "ent.example.dev",
		IDToken:  "jwt-ent",
	}, cfg, "wsess-2")
	if err != nil || cborEnt {
		t.Fatalf("enterprise BuildWSConnection err=%v cbor=%v", err, cborEnt)
	}
	if !strings.Contains(uEnt, "/streaming/quickwork-chat-bidirectional-stream") || strings.Contains(uEnt, "token=") {
		t.Fatalf("enterprise URL must omit token query param: %s", uEnt)
	}
	if hEnt.Get("Authorization") != "Bearer jwt-ent" || hEnt.Get("X-Agent-Service-Type") != "UNIFIED_QUICK" || hEnt.Get("X-Working-Session-Id") != "wsess-2" {
		t.Fatalf("unexpected enterprise headers: %+v", hEnt)
	}
	if hEnt.Get("X-Outpost-Id") != "" {
		t.Fatalf("expected X-Outpost-Id omitted when OutpostID empty, got %q", hEnt.Get("X-Outpost-Id"))
	}

	// 3. Gateway CBOR
	uGW, hGW, cborGW, err := BuildWSConnection(AuthSnapshot{
		Provider:  "gateway",
		WSHost:    "gw.example.dev",
		IDToken:   "jwt-gw",
		OutpostID: "out-gw",
	}, cfg, "wsess-3")
	if err != nil || !cborGW {
		t.Fatalf("gateway BuildWSConnection err=%v cbor=%v", err, cborGW)
	}
	if uGW != "wss://gw.example.dev/ws/service/SpaceNeedleConversationService/operation/ChatBidirectionalStream" {
		t.Fatalf("unexpected gateway URL: %s", uGW)
	}
	if hGW.Get("Authorization") != "Bearer jwt-gw" || hGW.Get("X-Outpost-Id") != "out-gw" {
		t.Fatalf("unexpected gateway headers: %+v", hGW)
	}

	// 4. Social Gateway CBOR
	uSGW, _, cborSGW, err := BuildWSConnection(AuthSnapshot{
		Provider: "social_gateway",
		WSHost:   "sgw.example.dev",
		IDToken:  "jwt-sgw",
	}, cfg, "wsess-4")
	if err != nil || !cborSGW || !strings.HasSuffix(uSGW, config.DefaultGatewayWSPath) {
		t.Fatalf("unexpected social_gateway: url=%s cbor=%v err=%v", uSGW, cborSGW, err)
	}
}

func TestSessionConnectAndCreateShapes(t *testing.T) {
	cfg := config.Default()

	// AIDP without OutpostID omits desktop RPC capability flags.
	cNoOut := BuildSessionConnectFrame(AuthSnapshot{Provider: "social", ActorARN: "arn:u"}, cfg)
	plNoOut := cNoOut["payload"].(map[string]any)
	if v, ok := plNoOut["outpostId"]; ok && v != "" {
		t.Fatalf("expected omitted or empty outpostId, got %v", v)
	}
	for _, k := range []string{"acp_first_text", "user_notification", "subtask_progress", "self_registering_connectors"} {
		if _, exists := plNoOut[k]; exists {
			t.Fatalf("did not expect desktop capability flag %q when OutpostID is empty", k)
		}
	}

	// AIDP with explicit OutpostID preserves desktop flags.
	cWithOut := BuildSessionConnectFrame(AuthSnapshot{Provider: "social", OutpostID: "out-1"}, cfg)
	if cWithOut["payload"].(map[string]any)["acp_first_text"] != 1 {
		t.Fatalf("expected acp_first_text=1 when OutpostID is set")
	}

	// Gateway session_connect uses top-level session_id with no payload wrapper.
	cGW := BuildSessionConnectFrame(AuthSnapshot{Provider: "gateway", OutpostID: "out-gw"}, cfg)
	if cGW["type"] != "session_connect" || cGW["session_id"] != "out-gw" {
		t.Fatalf("unexpected gateway session_connect: %+v", cGW)
	}
	if _, hasPayload := cGW["payload"]; hasPayload {
		t.Fatalf("gateway session_connect must not wrap in payload")
	}

	// session_create uses session_id (not thread_id).
	sc := BuildSessionCreateFrame("thread-123", "Hello world")
	scPl := sc["payload"].(map[string]any)
	if scPl["session_id"] != "thread-123" || scPl["title"] != "Hello world" {
		t.Fatalf("unexpected session_create payload: %+v", scPl)
	}
}

func TestGatewayCBORHandshakeAndRoundTrip(t *testing.T) {
	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true

	var gotPath, gotAuth string
	var gotConnectTop map[string]any
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()

		sd := eventstream.StreamDecoder{Tolerant: true}
		for {
			_, data, err := conn.ReadMessage()
			if err != nil {
				return
			}
			msgs, err := sd.Feed(data)
			if err != nil {
				return
			}
			for _, msg := range msgs {
				if msg.HeaderString(":event-type") != "rawInputEvent" {
					continue
				}
				cborVal, err := eventstream.DecodeCBOR(msg.Payload)
				if err != nil {
					continue
				}
				cborMap, ok := cborVal.(map[string]any)
				if !ok {
					continue
				}
				inner, _ := cborMap["payload"].([]byte)
				if len(inner) == 0 {
					continue
				}
				var raw map[string]any
				_ = json.Unmarshal(inner, &raw)
				switch raw["type"] {
				case "session_connect":
					gotConnectTop = raw
				case "federate_status":
					_ = conn.WriteMessage(websocket.BinaryMessage, makeGatewayWireFrame(t, map[string]any{
						"type":    "session_established",
						"payload": map[string]any{},
					}))
				case "user_message":
					_ = conn.WriteMessage(websocket.BinaryMessage, makeGatewayWireFrame(t, map[string]any{
						"type":    "text_delta",
						"payload": map[string]any{"text": "cbor-ok"},
					}))
				}
			}
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	pool := NewPool(nil)
	defer pool.CloseAll()

	conn, err := pool.DialEphemeral(context.Background(), AuthSnapshot{
		AuthID:   "gw-acct",
		Provider: "gateway",
		WSHost:   u.Host,
		IDToken:  "jwt-secret",
	}, cfg)
	if err != nil {
		t.Fatalf("Gateway DialEphemeral failed: %v", err)
	}
	defer conn.Close()

	if !conn.IsCBOR() || gotPath != config.DefaultGatewayWSPath || gotAuth != "Bearer jwt-secret" || gotConnectTop["session_id"] != "" {
		t.Fatalf("unexpected gateway dial metadata: cbor=%v path=%q auth=%q connect=%+v", conn.IsCBOR(), gotPath, gotAuth, gotConnectTop)
	}

	if err := conn.Send(map[string]any{"type": "user_message", "payload": map[string]any{"text": "hi"}}); err != nil {
		t.Fatalf("Gateway Send failed: %v", err)
	}
	select {
	case ev := <-conn.Events():
		if ev.Err != nil || ev.Frame.Type != "text_delta" || !strings.Contains(string(ev.Frame.Payload), "cbor-ok") {
			t.Fatalf("unexpected gateway inbound event: %+v", ev)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for gateway CBOR text_delta")
	}
}

func TestChunkAssemblerReassemblyOutOfOrder(t *testing.T) {
	asm := NewChunkAssembler()
	full := `{"type":"text_delta","payload":{"text":"hello-chunked-world"}}`
	p1 := full[:20]
	p2 := full[20:40]
	p3 := full[40:]

	for _, tc := range []struct {
		idx  int
		data string
		want bool
	}{
		{idx: 2, data: p3, want: false},
		{idx: 0, data: p1, want: false},
		{idx: 1, data: p2, want: true},
	} {
		pl, _ := json.Marshal(map[string]any{
			"chunk_id":     "c-1",
			"chunk_index":  tc.idx,
			"total_chunks": 3,
			"data":         tc.data,
		})
		f, handled, completed, err := asm.Feed(Frame{Type: "_chunked_frame", Payload: pl})
		if err != nil || !handled || completed != tc.want {
			t.Fatalf("chunk idx=%d unexpected result: handled=%v completed=%v err=%v", tc.idx, handled, completed, err)
		}
		if completed && (f.Type != "text_delta" || !strings.Contains(string(f.Payload), "hello-chunked-world")) {
			t.Fatalf("unexpected assembled frame: %+v", f)
		}
	}
}

func TestAutoRefusalResponsesAllFamilies(t *testing.T) {
	// 1. tool_call
	r1, _, ok := AutoRefusalResponse(Frame{Type: "tool_call", Payload: json.RawMessage(`{"tool_call_id":"tc-1","name":"bash"}`)})
	if !ok || r1["type"] != "tool_result" || r1["payload"].(map[string]any)["error"] != "capability_denied" {
		t.Fatalf("unexpected tool_call refusal: %v %+v", ok, r1)
	}

	// 2. credential_request
	r2, _, ok := AutoRefusalResponse(Frame{Type: "credential_request", Payload: json.RawMessage(`{"request_id":"cred-1"}`)})
	if !ok || r2["type"] != "credential_response" || r2["payload"].(map[string]any)["available"] != false {
		t.Fatalf("unexpected credential_request refusal: %v %+v", ok, r2)
	}

	// 3a. approval_requested (_sncs)
	r3a, _, ok := AutoRefusalResponse(Frame{
		Type:    "approval_requested",
		Payload: json.RawMessage(`{"_sncs":{"connectorId":"c1","actionId":"a1","sessionId":"s1"}}`),
	})
	if !ok || r3a["type"] != "permission_denied" || r3a["connectorId"] != "c1" || r3a["actionId"] != "a1" || r3a["sessionId"] != "s1" {
		t.Fatalf("unexpected _sncs refusal: %v %+v", ok, r3a)
	}

	// 3b. task_awaiting_approval (_acp)
	r3b, _, ok := AutoRefusalResponse(Frame{
		Type:    "task_awaiting_approval",
		Payload: json.RawMessage(`{"_acp":{"thread_id":"t1","acp_session_id":"as1","request_id":"r1","options":[{"id":"allow_once","kind":"allow_once"},{"id":"deny_custom","kind":"reject_once"}]}}`),
	})
	if !ok || r3b["type"] != "acp_permission_decision" || r3b["payload"].(map[string]any)["option_id"] != "deny_custom" {
		t.Fatalf("unexpected _acp refusal: %v %+v", ok, r3b)
	}

	// 3c. plain approval_requested
	r3c, _, ok := AutoRefusalResponse(Frame{
		Type:    "approval_requested",
		Payload: json.RawMessage(`{"approval_id":"ap-1","session_id":"s2"}`),
	})
	if !ok || r3c["type"] != "approval_decision" || r3c["payload"].(map[string]any)["decision"] != "denied" {
		t.Fatalf("unexpected plain approval refusal: %v %+v", ok, r3c)
	}

	// 4. acp_permission_request
	r4, _, ok := AutoRefusalResponse(Frame{
		Type:    "acp_permission_request",
		Payload: json.RawMessage(`{"thread_id":"t2","acp_session_id":"as2","request_id":"req-2"}`),
	})
	if !ok || r4["type"] != "acp_permission_decision" || r4["payload"].(map[string]any)["option_id"] != "reject_once" {
		t.Fatalf("unexpected acp_permission_request refusal: %v %+v", ok, r4)
	}

	// 5. auto_install_request
	r5, _, ok := AutoRefusalResponse(Frame{
		Type:    "auto_install_request",
		Payload: json.RawMessage(`{"session_id":"s3","connectors":["slack"],"signature":"sig-1"}`),
	})
	if !ok || r5["type"] != "auto_install_decision" || r5["payload"].(map[string]any)["approved"] != false || r5["payload"].(map[string]any)["signature"] != "sig-1" {
		t.Fatalf("unexpected auto_install_request refusal: %v %+v", ok, r5)
	}
}

func TestIsolatedConnsSameAccountAndNoDropWithoutThreadID(t *testing.T) {
	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true

	var dialCount atomic.Int32
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		myID := dialCount.Add(1)

		for {
			_, data, err := conn.ReadMessage()
			if err != nil {
				return
			}
			if len(data) == 0 || data[0] != '{' {
				t.Errorf("expected raw UTF-8 JSON rawInputEvent on AIDP wire, got byte0=0x%02x", data[0])
				return
			}
			inner, ok, decErr := eventstream.DecodeEnvelopePayload(data)
			if decErr != nil || !ok {
				continue
			}
			var f Frame
			_ = json.Unmarshal(inner, &f)
			switch f.Type {
			case "federate_status":
				_ = conn.WriteMessage(websocket.BinaryMessage, makeAIDPWireFrame(t, map[string]any{
					"type":    "session_established",
					"payload": map[string]any{},
				}))
				_ = conn.WriteMessage(websocket.BinaryMessage, makeAIDPWireFrame(t, map[string]any{
					"type":    "connected",
					"payload": map[string]any{},
				}))
			case "user_message":
				// Emit a delta WITHOUT any thread_id or session_id to verify isolated delivery!
				_ = conn.WriteMessage(websocket.BinaryMessage, makeAIDPWireFrame(t, map[string]any{
					"type":    "text_delta",
					"payload": map[string]any{"text": fmt.Sprintf("reply-from-%d", myID)},
				}))
			}
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	pool := NewPool(nil)
	defer pool.CloseAll()

	snap := AuthSnapshot{
		AuthID:   "shared-acct",
		Provider: "social",
		WSHost:   u.Host,
		IDToken:  "tok",
	}

	// Checkout two connections concurrently for the SAME AuthID (even same convKey!).
	c1, r1, err := pool.CheckoutConversation(context.Background(), "conv-same", snap, cfg)
	if err != nil || r1 {
		t.Fatalf("checkout 1 failed: err=%v reused=%v", err, r1)
	}
	c2, r2, err := pool.CheckoutConversation(context.Background(), "conv-same", snap, cfg)
	if err != nil || r2 {
		t.Fatalf("checkout 2 while c1 inUse must dial separate Conn: err=%v reused=%v", err, r2)
	}
	if c1 == c2 {
		t.Fatal("parallel requests received identical Conn instead of isolated connections")
	}

	var wg sync.WaitGroup
	got := make([]string, 2)
	for i, c := range []*Conn{c1, c2} {
		wg.Add(1)
		go func(idx int, conn *Conn) {
			defer wg.Done()
			_ = conn.Send(map[string]any{"type": "user_message", "payload": map[string]any{"text": "hi"}})
			select {
			case ev := <-conn.Events():
				var pl map[string]string
				_ = json.Unmarshal(ev.Frame.Payload, &pl)
				got[idx] = pl["text"]
			case <-time.After(3 * time.Second):
			}
		}(i, c)
	}
	wg.Wait()

	if got[0] == "" || got[1] == "" || got[0] == got[1] {
		t.Fatalf("expected distinct no-thread_id replies on isolated connections, got %v", got)
	}

	// Test SweepIdle does NOT evict an inUse connection, and DOES evict after ReturnConversation.
	pool.SetIdleTTL(20 * time.Millisecond)
	time.Sleep(35 * time.Millisecond)
	if swept := pool.SweepIdle(time.Now()); swept != 0 {
		t.Fatalf("SweepIdle must not close inUse conn, swept=%d", swept)
	}
	if !c1.Alive() {
		t.Fatal("checked-out c1 died after SweepIdle")
	}

	// Return c1 healthy -> reusable before TTL, swept after TTL.
	pool.ReturnConversation("conv-same", c1, true)
	pool.ReturnConversation("conv-same", c2, true) // extra concurrent conn closed cleanly

	c3, r3, err := pool.CheckoutConversation(context.Background(), "conv-same", snap, cfg)
	if err != nil || !r3 || c3 != c1 {
		t.Fatalf("expected c1 reused after return: err=%v reused=%v same=%v", err, r3, c3 == c1)
	}
	pool.ReturnConversation("conv-same", c3, true)

	time.Sleep(35 * time.Millisecond)
	if swept := pool.SweepIdle(time.Now()); swept != 1 {
		t.Fatalf("expected 1 returned idle conn swept, got %d", swept)
	}
}

func makeAIDPExceptionFrame(code, msg string) []byte {
	body, _ := json.Marshal(map[string]string{"message": msg})
	return eventstream.EncodeMessage(map[string]string{
		":message-type":   "exception",
		":exception-type": code,
		":content-type":   "application/json",
	}, body)
}

func TestPoolPerAccountCapAndLimitExceededRecovery(t *testing.T) {
	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true

	var (
		mu              sync.Mutex
		activeByAccount = map[string]int{}
		maxActiveCap    = 5
		limitErrors     atomic.Int32
	)

	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		acct := r.URL.Query().Get("token")
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()

		mu.Lock()
		cur := activeByAccount[acct] + 1
		if cur > maxActiveCap {
			mu.Unlock()
			limitErrors.Add(1)
			_ = conn.WriteMessage(websocket.BinaryMessage, makeAIDPExceptionFrame(
				"LimitExceededException",
				fmt.Sprintf("Too many active connections. Maximum allowed: %d", maxActiveCap),
			))
			return
		}
		activeByAccount[acct] = cur
		mu.Unlock()

		defer func() {
			mu.Lock()
			activeByAccount[acct]--
			mu.Unlock()
		}()

		for {
			_, data, err := conn.ReadMessage()
			if err != nil {
				return
			}
			inner, ok, decErr := eventstream.DecodeEnvelopePayload(data)
			if decErr != nil || !ok {
				continue
			}
			var f Frame
			_ = json.Unmarshal(inner, &f)
			if f.Type == "federate_status" {
				_ = conn.WriteMessage(websocket.BinaryMessage, makeAIDPWireFrame(t, map[string]any{
					"type":    "session_established",
					"payload": map[string]any{},
				}))
				_ = conn.WriteMessage(websocket.BinaryMessage, makeAIDPWireFrame(t, map[string]any{
					"type":    "connected",
					"payload": map[string]any{},
				}))
			}
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	pool := NewPool(nil)
	pool.SetConnLimitRetryGrace(40 * time.Millisecond)
	defer pool.CloseAll()

	snapA := AuthSnapshot{AuthID: "acct-A", Provider: "social", WSHost: u.Host, IDToken: "tok-A"}
	snapB := AuthSnapshot{AuthID: "acct-B", Provider: "social", WSHost: u.Host, IDToken: "tok-B"}

	// 1. Primary Shared WS serial borrow reuses 1 single warm WS across 6 sequential conversations
	// on the same account (conv-0 dials once; conv-1..5 reuse it with zero LimitExceededException).
	var firstShared *Conn
	for i := 0; i < 6; i++ {
		c, reused, err := pool.CheckoutConversation(context.Background(), fmt.Sprintf("conv-%d", i), snapA, cfg)
		wantReused := i > 0
		if err != nil || reused != wantReused {
			t.Fatalf("seq conv-%d failed: err=%v reused=%v wantReused=%v", i, err, reused, wantReused)
		}
		if i == 0 {
			firstShared = c
		} else if c != firstShared {
			t.Fatalf("expected conv-%d to reuse Primary Shared WS %p, got %p", i, firstShared, c)
		}
		pool.ReturnConversation(fmt.Sprintf("conv-%d", i), c, true)
		time.Sleep(5 * time.Millisecond)
	}
	if limitErrors.Load() != 0 {
		t.Fatalf("expected 0 LimitExceededException across 6 sequential conversations, got %d", limitErrors.Load())
	}

	// Verify another account (acct-B) stays completely isolated and unaffected.
	cb, cbReused, err := pool.CheckoutConversation(context.Background(), "conv-b", snapB, cfg)
	if err != nil || cbReused || cb == firstShared {
		t.Fatalf("acct-B checkout failed or leaked across accounts: err=%v reused=%v", err, cbReused)
	}
	pool.ReturnConversation("conv-b", cb, true)

	// 2. Reactive LimitExceededException recovery: hold 1 active + 4 concurrent burst conns,
	// return the 4 burst conns to idle (total = 5, hitting server maxActiveCap=5), then request
	// a new concurrent dial with a different OutpostID (forcing a fresh dial instead of borrow)
	// so LimitExceededException triggers idle eviction + retry without killing activeConn!
	pool2 := NewPool(nil)
	pool2.SetMaxConnsPerAccount(10)
	pool2.SetMaxIdlePerAccount(5)
	pool2.SetConnLimitRetryGrace(60 * time.Millisecond)
	defer pool2.CloseAll()

	snapC := AuthSnapshot{AuthID: "acct-C", Provider: "social", WSHost: u.Host, IDToken: "tok-C"}
	activeConn, _, err := pool2.CheckoutConversation(context.Background(), "active-conv", snapC, cfg)
	if err != nil {
		t.Fatalf("active checkout failed: %v", err)
	}
	burstConns := make([]*Conn, 4)
	for i := 0; i < 4; i++ {
		c, _, err := pool2.CheckoutConversation(context.Background(), fmt.Sprintf("idle-%d", i), snapC, cfg)
		if err != nil {
			t.Fatalf("idle-%d checkout failed: %v", i, err)
		}
		burstConns[i] = c
	}
	for i, c := range burstConns {
		pool2.ReturnConversation(fmt.Sprintf("idle-%d", i), c, true)
	}

	snapCFresh := snapC
	snapCFresh.OutpostID = "outpost-fresh"
	recovered, reused, err := pool2.CheckoutConversation(context.Background(), "new-conv", snapCFresh, cfg)
	if err != nil || reused {
		t.Fatalf("expected reactive LimitExceededException recovery to succeed, err=%v reused=%v", err, reused)
	}
	if !activeConn.Alive() {
		t.Fatal("reactive eviction must never close an active in-use connection")
	}
	if limitErrors.Load() == 0 {
		t.Fatal("expected at least 1 simulated LimitExceededException before recovery")
	}
	pool2.ReturnConversation("new-conv", recovered, true)
	pool2.ReturnConversation("active-conv", activeConn, true)
}

func TestPhaseAAndBConnSafetyProxyTimeoutLocalhostAndChunkOrder(t *testing.T) {
	// 1. IsLocalhostURL must reject spoofed hostnames and query-string tricks.
	for _, bad := range []string{
		"https://localhost.attacker.com/api",
		"https://127.0.0.1.nip.io/api",
		"https://evil.com/?r=http://localhost:8080",
	} {
		if IsLocalhostURL(bad) {
			t.Fatalf("IsLocalhostURL falsely matched %q", bad)
		}
	}
	for _, good := range []string{"https://127.0.0.1:8443/ws", "http://localhost:8080", "https://[::1]:443/a"} {
		if !IsLocalhostURL(good) {
			t.Fatalf("IsLocalhostURL failed to match %q", good)
		}
	}

	// 2. ChunkAssembler must remove completed chunk IDs from order slice (zero unbounded leak).
	asm := NewChunkAssembler()
	for i := 0; i < 40; i++ {
		id := fmt.Sprintf("chk-%d", i)
		_, handled, completed, err := asm.Feed(Frame{
			Type:    "_chunked_frame",
			Payload: json.RawMessage(fmt.Sprintf(`{"chunk_id":%q,"chunk_index":0,"total_chunks":1,"data":"{\"type\":\"ping\"}"}`, id)),
		})
		if !handled || !completed || err != nil {
			t.Fatalf("chunk %d failed: handled=%v completed=%v err=%v", i, handled, completed, err)
		}
	}
	if len(asm.order) != 0 || len(asm.entries) != 0 {
		t.Fatalf("expected empty order/entries after completed chunks, got order=%d entries=%d", len(asm.order), len(asm.entries))
	}

	// 3. HTTP proxy CONNECT that stalls on response must respect ctx timeout cleanly (no hang).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock proxy: %v", err)
	}
	defer ln.Close()
	go func() {
		conn, errAcc := ln.Accept()
		if errAcc != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 512)
		_, _ = conn.Read(buf)
		time.Sleep(2 * time.Second)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = DialTCPWithProxy(ctx, "example.com:443", "http://"+ln.Addr().String(), 5*time.Second, TLSOptions{})
	if err == nil {
		t.Fatal("expected timeout error from stalled HTTP proxy CONNECT")
	}
	if time.Since(start) > time.Second {
		t.Fatalf("DialTCPWithProxy hung past ctx deadline: elapsed=%s err=%v", time.Since(start), err)
	}

	// 4. Idle Conn receiving >300 background frames + concurrent closeWithErr must NEVER panic or deadlock.
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	wsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, uErr := upgrader.Upgrade(w, r, nil)
		if uErr != nil {
			return
		}
		defer ws.Close()
		_, _, _ = ws.ReadMessage()
		_, _, _ = ws.ReadMessage()
		_ = ws.WriteMessage(websocket.TextMessage, []byte(`{"type":"connected"}`))
		for i := 0; i < 320; i++ {
			if wErr := ws.WriteMessage(websocket.TextMessage, []byte(`{"type":"marketplace_refresh_tick"}`)); wErr != nil {
				return
			}
		}
		time.Sleep(300 * time.Millisecond)
	}))
	defer wsSrv.Close()
	u, _ := url.Parse(wsSrv.URL)
	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	conn, err := Dial(context.Background(), AuthSnapshot{Provider: "social", WSHost: u.Host, IDToken: "tok"}, cfg, 5*time.Second, nil)
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	conn.SetIdle(true)
	time.Sleep(120 * time.Millisecond)
	conn.closeWithErr(errors.New("simulated liveness timeout"))
	select {
	case <-conn.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("Conn readLoop deadlocked instead of exiting cleanly")
	}
}

func TestValidateAndOrderResolvedIPsPrefersIPv4AndBlocksMixedSSRF(t *testing.T) {
	v6 := net.ParseIP("2606:4700:4700::1111")
	v4 := net.ParseIP("1.1.1.1")
	ordered, err := validateAndOrderResolvedIPs([]net.IPAddr{{IP: v6}, {IP: v4}})
	if err != nil {
		t.Fatalf("expected dual-stack public IPs to succeed, got %v", err)
	}
	if len(ordered) != 2 || !ordered[0].Is4() || ordered[0].String() != "1.1.1.1" || ordered[1].String() != "2606:4700:4700::1111" {
		t.Fatalf("expected IPv4 ordered ahead of IPv6, got %+v", ordered)
	}

	// Mixed public + cloud metadata IP must fail closed with ErrSSRFBlocked.
	_, err = validateAndOrderResolvedIPs([]net.IPAddr{
		{IP: net.ParseIP("1.1.1.1")},
		{IP: net.ParseIP("169.254.169.254")},
	})
	if !errors.Is(err, ErrSSRFBlocked) {
		t.Fatalf("expected ErrSSRFBlocked on mixed public+metadata IPs, got %v", err)
	}

	// Syntactic SSRF check must reject metadata, localhost, non-canonical numeric IPv4, single-label hosts.
	for _, host := range []string{"localhost", "169.254.169.254", "0x7f000001", "intranet", "svc.internal", "100.100.100.200"} {
		if !isSyntacticallyDisallowedHost(host) {
			t.Fatalf("expected %q to be syntactically disallowed", host)
		}
	}
	if isSyntacticallyDisallowedHost("example.com") {
		t.Fatal("expected public FQDN example.com to pass syntactic check")
	}
}
