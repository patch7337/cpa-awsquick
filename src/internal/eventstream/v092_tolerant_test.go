package eventstream

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"testing"
)

func TestV092TolerantRejectsCorruptInnerAndHeaderlessCBOR(t *testing.T) {
	// 1. Corrupt inner base64/JSON inside valid outer JSON envelope must be dropped on bad CRC.
	envBad, _ := json.Marshal(map[string]string{"payload": base64.StdEncoding.EncodeToString([]byte(`{not-json`))})
	frameBad := EncodeMessage(map[string]string{
		":message-type": "event",
		":event-type":   "rawOutputEvent",
		":content-type": "application/json",
	}, envBad)
	frameBad[len(frameBad)-1] ^= 0xff

	dec := &StreamDecoder{Tolerant: true}
	msgs, err := dec.Feed(frameBad)
	if err != nil {
		t.Fatalf("tolerant Feed err: %v", err)
	}
	if len(msgs) != 0 {
		t.Fatalf("expected bad-CRC frame with corrupt inner JSON dropped, got %d", len(msgs))
	}

	// 2. Valid inner JSON inside headerless Gateway CBOR-like payload still recovered when valid;
	// random non-CBOR bytes rejected.
	if isTolerantPayloadRecoverable(map[string]Header{}, []byte{0x01}) {
		t.Fatal("expected random 1-byte headerless integer rejected in tolerant bad-CRC mode")
	}

	// 3. HeaderBytes :content-type handled via HeaderString.
	inner := []byte(`{"type":"text_delta","payload":{"delta":"ok"}}`)
	envOK, _ := json.Marshal(map[string]string{"payload": base64.StdEncoding.EncodeToString(inner)})
	hdrs := map[string]Header{
		":message-type": {Type: HeaderBytes, Bytes: []byte("event")},
		":event-type":   {Type: HeaderBytes, Bytes: []byte("rawOutputEvent")},
		":content-type": {Type: HeaderBytes, Bytes: []byte("application/json")},
	}
	if !isTolerantPayloadRecoverable(hdrs, envOK) {
		t.Fatal("expected HeaderBytes-typed valid AIDP envelope accepted")
	}

	// 4. Corrupt 4 KiB prefix ahead of a valid frame resyncs cleanly without leaving stale buffer bytes.
	validEnv, _ := json.Marshal(map[string]string{"payload": base64.StdEncoding.EncodeToString(inner)})
	validFrame := EncodeMessage(map[string]string{
		":message-type": "event",
		":event-type":   "rawOutputEvent",
		":content-type": "application/json",
	}, validEnv)
	decCap := &StreamDecoder{Tolerant: true}
	stream := append(bytes.Repeat([]byte{0xff}, 4096), validFrame...)
	msgsCap, err := decCap.Feed(stream)
	if err != nil || len(msgsCap) != 1 || decCap.PendingBytes() != 0 {
		t.Fatalf("expected resync recovery after 4 KiB corrupt prefix, err=%v msgs=%d pending=%d", err, len(msgsCap), decCap.PendingBytes())
	}
}
