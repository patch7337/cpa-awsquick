package eventstream

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
)

func TestEncodeAndDecodeFragmentedAndCoalesced(t *testing.T) {
	inner1 := []byte(`{"type":"text_delta","payload":{"delta":"hello"}}`)
	inner2 := []byte(`{"type":"message_complete","payload":{}}`)

	wrap := func(inner []byte) []byte {
		b64 := base64.StdEncoding.EncodeToString(inner)
		env, _ := json.Marshal(map[string]string{"payload": b64})
		return EncodeMessage(map[string]string{
			":message-type": "event",
			":event-type":   "rawOutputEvent",
			":content-type": "application/json",
		}, env)
	}

	combined := append(wrap(inner1), wrap(inner2)...)

	// Feed 3 bytes at a time across arbitrary boundaries.
	dec := &StreamDecoder{}
	var extracted [][]byte
	for i := 0; i < len(combined); i += 3 {
		end := i + 3
		if end > len(combined) {
			end = len(combined)
		}
		msgs, err := dec.Feed(combined[i:end])
		if err != nil {
			t.Fatalf("Feed error at [%d:%d]: %v", i, end, err)
		}
		for _, m := range msgs {
			got, ok, errEx := ExtractAIDPPayload(m)
			if errEx != nil || !ok {
				t.Fatalf("ExtractAIDPPayload ok=%v err=%v", ok, errEx)
			}
			extracted = append(extracted, got)
		}
	}
	if dec.PendingBytes() != 0 {
		t.Fatalf("expected 0 pending bytes, got %d", dec.PendingBytes())
	}
	if len(extracted) != 2 || !bytes.Equal(extracted[0], inner1) || !bytes.Equal(extracted[1], inner2) {
		t.Fatalf("unexpected decoded payloads: %q", extracted)
	}
}

func TestCRCValidationAndErrorFrames(t *testing.T) {
	errFrame := EncodeMessage(map[string]string{
		":message-type":   "exception",
		":exception-type": "AccessDeniedException",
		":error-message":  "forbidden",
	}, nil)

	dec := &StreamDecoder{}
	msgs, err := dec.Feed(errFrame)
	if err != nil {
		t.Fatalf("unexpected feed error: %v", err)
	}
	if len(msgs) != 1 {
		t.Fatalf("expected 1 message, got %d", len(msgs))
	}
	_, ok, errEx := ExtractAIDPPayload(msgs[0])
	if !ok {
		t.Fatal("expected error frame to be handled")
	}
	var upErr *UpstreamError
	if !errors.As(errEx, &upErr) || upErr.Code != "AccessDeniedException" || upErr.Message != "forbidden" {
		t.Fatalf("unexpected upstream error: %v", errEx)
	}

	// Corrupt last byte (message CRC).
	corrupt := append([]byte(nil), errFrame...)
	corrupt[len(corrupt)-1] ^= 0xff
	if _, err := (&StreamDecoder{}).Feed(corrupt); err == nil {
		t.Fatal("expected CRC error on corrupted message CRC")
	}

	// Corrupt byte 0 (prelude CRC).
	corruptPrelude := append([]byte(nil), errFrame...)
	corruptPrelude[0] ^= 0x01
	if _, err := (&StreamDecoder{}).Feed(corruptPrelude); err == nil {
		t.Fatal("expected CRC error on corrupted prelude CRC")
	}
}

func TestTolerantCRCAndCorruptByteResync(t *testing.T) {
	inner := []byte(`{"type":"text_delta","payload":{"delta":"recovered"}}`)
	b64 := base64.StdEncoding.EncodeToString(inner)
	env, _ := json.Marshal(map[string]string{"payload": b64})
	validFrame := EncodeMessage(map[string]string{
		":message-type": "event",
		":event-type":   "rawOutputEvent",
		":content-type": "application/json",
	}, env)

	// 1. In tolerant mode, message CRC mismatch emits a warning and still delivers the payload.
	badCRCFrame := append([]byte(nil), validFrame...)
	badCRCFrame[len(badCRCFrame)-1] ^= 0xff
	var warnings int
	dec := &StreamDecoder{
		Tolerant:  true,
		OnWarning: func(string) { warnings++ },
	}
	msgs, err := dec.Feed(badCRCFrame)
	if err != nil || len(msgs) != 1 || warnings == 0 {
		t.Fatalf("expected tolerant delivery with warning, got err=%v len=%d warnings=%d", err, len(msgs), warnings)
	}
	got, ok, exErr := ExtractAIDPPayload(msgs[0])
	if !ok || exErr != nil || !bytes.Equal(got, inner) {
		t.Fatalf("expected valid inner payload, got %q ok=%v err=%v", got, ok, exErr)
	}

	// 2. Leading garbage bytes before a valid EventStream frame are resynced in tolerant mode.
	garbageAndValid := append([]byte{0xde, 0xad, 0xbe, 0xef, 0x01}, validFrame...)
	dec2 := &StreamDecoder{Tolerant: true}
	msgs2, err2 := dec2.Feed(garbageAndValid)
	if err2 != nil || len(msgs2) != 1 {
		t.Fatalf("expected resync recovery past garbage bytes, got err=%v len=%d", err2, len(msgs2))
	}
	got2, ok2, _ := ExtractAIDPPayload(msgs2[0])
	if !ok2 || !bytes.Equal(got2, inner) {
		t.Fatalf("unexpected resynced payload: %q", got2)
	}
}

func TestEncodeRawInputEvent(t *testing.T) {
	raw, err := EncodeRawInputEvent([]byte(`{"type":"ping","payload":{"timestamp":123}}`))
	if err != nil {
		t.Fatalf("EncodeRawInputEvent error: %v", err)
	}
	var parsed struct {
		EventType string `json:"eventType"`
		Payload   struct {
			Payload string `json:"payload"`
		} `json:"payload"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal error: %v", err)
	}
	if parsed.EventType != "rawInputEvent" {
		t.Fatalf("eventType=%q", parsed.EventType)
	}
	dec, err := base64.StdEncoding.DecodeString(parsed.Payload.Payload)
	if err != nil || string(dec) != `{"type":"ping","payload":{"timestamp":123}}` {
		t.Fatalf("decoded=%q err=%v", dec, err)
	}
}
