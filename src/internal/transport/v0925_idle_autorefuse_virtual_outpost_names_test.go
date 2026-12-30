package transport

import (
	"encoding/json"
	"testing"
)

func TestV0925IdleAutoRefuseVirtualOutpostToolNames(t *testing.T) {
	c := &Conn{
		stopCh: make(chan struct{}),
		snap:   AuthSnapshot{OutpostID: "op-1"},
	}
	c.SetLastThreadID("th-1")

	for _, connID := range []string{
		"mcp__client_tools",
		"mcp__client_tools__tool__0123456789abcdef_read",
		"device_0123456789abcdef_tool__0123456789abcdef_read",
		"tool__0123456789abcdef_read",
		"t_01234567_deadbeef_tool__0123456789abcdef_read",
	} {
		pl, _ := json.Marshal(map[string]any{
			"session_id":   "th-1",
			"outpost_id":   "op-1",
			"connector_id": connID,
		})
		f := Frame{Type: "permission_request", Payload: pl}
		if c.shouldAutoRefuseWhileIdle(f) {
			t.Fatalf("P2-2 shouldAutoRefuseWhileIdle must return false for virtual outpost tool %q", connID)
		}
	}
}
