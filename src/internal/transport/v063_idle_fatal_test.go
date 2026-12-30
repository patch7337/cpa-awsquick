package transport

import (
	"encoding/json"
	"testing"
)

func TestV063IdleWSFatalErrorFrameClosesConn(t *testing.T) {
	c := &Conn{
		events: make(chan InboundEvent, 4),
		stopCh: make(chan struct{}),
		doneCh: make(chan struct{}),
	}
	c.idle.Store(true)

	// Non-fatal informational frame while idle must NOT close the socket.
	c.pushEvent(InboundEvent{
		Frame: Frame{
			Type:    "pong",
			Payload: json.RawMessage(`{}`),
		},
	})
	if !c.Alive() {
		t.Fatalf("non-fatal idle frame must not close socket")
	}

	// Fatal auth_error frame while idle MUST close the socket immediately.
	c.pushEvent(InboundEvent{
		Frame: Frame{
			Type:    "auth_error",
			Payload: json.RawMessage(`{"code":"token_expired","message":"token expired"}`),
		},
	})
	if c.Alive() {
		t.Fatalf("expected idle socket to close immediately on auth_error frame")
	}
}

func TestV063IsFatalIdleErrorFrame(t *testing.T) {
	cases := []struct {
		name  string
		frame Frame
		want  bool
	}{
		{"auth_error", Frame{Type: "auth_error"}, true},
		{"token_refresh_error", Frame{Type: "token_refresh_error"}, true},
		{"session_error 401", Frame{Type: "session_error", Payload: json.RawMessage(`{"status":401,"message":"unauthorized"}`)}, true},
		{"error turn_fatal", Frame{Type: "error", Payload: json.RawMessage(`{"turn_fatal":true}`)}, true},
		{"error generic benign", Frame{Type: "error", Payload: json.RawMessage(`{"message":"ignored late notice"}`)}, false},
		{"pong", Frame{Type: "pong"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isFatalIdleFrame(tc.frame); got != tc.want {
				t.Fatalf("isFatalIdleFrame(%+v) = %v, want %v", tc.frame, got, tc.want)
			}
		})
	}
}
