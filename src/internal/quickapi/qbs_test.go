package quickapi

import (
	"encoding/base64"
	"encoding/json"
	"testing"
)

func TestUnwrapQBSEventResponseShapes(t *testing.T) {
	// 1. Base64-encoded api_response inside stringified invokeAgentResponse.
	innerJSON := `{"status":"OK","count":7}`
	b64 := base64.StdEncoding.EncodeToString([]byte(innerJSON))
	invokeStr, _ := json.Marshal(map[string]any{
		"type":          "api_response",
		"statusCode":    200,
		"body_encoding": "base64",
		"body":          b64,
	})
	raw, _ := json.Marshal(map[string]any{
		"eventResponse": map[string]any{
			"invokeAgentResponse": string(invokeStr),
		},
	})
	body, status, err := UnwrapQBSEventResponse(raw)
	if err != nil || status != 200 || body["status"] != "OK" {
		t.Fatalf("unexpected unwrap result: status=%d body=%+v err=%v", status, body, err)
	}

	// 2. Inner 401 statusCode propagated accurately.
	raw401 := []byte(`{"eventResponse":{"invokeAgentResponse":{"api_response":{"status_code":401,"body":"{\"error\":\"expired\"}"}}}}`)
	body401, status401, err := UnwrapQBSEventResponse(raw401)
	if err != nil || status401 != 401 || body401["error"] != "expired" {
		t.Fatalf("expected inner 401 unwrapped, got status=%d body=%+v err=%v", status401, body401, err)
	}
}
