package eventstream

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"testing"
)

func TestV091TolerantDropsCorruptedPayloadAndResyncs(t *testing.T) {
	// 1. Frame with corrupted JSON payload bytes and bad message CRC must be dropped in Tolerant mode,
	//    and the decoder must resync cleanly to the following valid EventStream frame.
	badPayload := []byte(`{"payload": CORRUPTED`)
	corruptFrame := EncodeMessage(map[string]string{
		":message-type": "event",
		":event-type":   "rawOutputEvent",
		":content-type": "application/json",
	}, badPayload)
	// Flip message CRC as well so msgCRCBad is true.
	corruptFrame[len(corruptFrame)-1] ^= 0xff

	goodInner := []byte(`{"type":"text_delta","payload":{"delta":"after-corrupt"}}`)
	goodEnv, _ := json.Marshal(map[string]string{"payload": base64.StdEncoding.EncodeToString(goodInner)})
	goodFrame := EncodeMessage(map[string]string{
		":message-type": "event",
		":event-type":   "rawOutputEvent",
		":content-type": "application/json",
	}, goodEnv)

	var warnings int
	dec := &StreamDecoder{
		Tolerant:  true,
		OnWarning: func(string) { warnings++ },
	}
	msgs, err := dec.Feed(append(corruptFrame, goodFrame...))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if warnings == 0 {
		t.Fatal("expected warning on corrupted frame")
	}
	if len(msgs) != 1 {
		t.Fatalf("expected only 1 valid recovered message, got %d", len(msgs))
	}
	got, ok, exErr := ExtractAIDPPayload(msgs[0])
	if !ok || exErr != nil || !bytes.Equal(got, goodInner) {
		t.Fatalf("unexpected recovered payload: got=%q ok=%v err=%v", got, ok, exErr)
	}
}
