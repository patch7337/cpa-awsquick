package eventstream

import (
	"bytes"
	"errors"
	"reflect"
	"testing"
)

func TestCBORRoundTrip(t *testing.T) {
	input := map[string]any{
		"str":     "hello",
		"bytes":   []byte(`{"type":"ping"}`),
		"pos":     int64(42),
		"neg":     int64(-100),
		"big":     int64(100000),
		"flag":    true,
		"nothing": nil,
		"flt":     3.5,
		"arr":     []any{int64(1), "two", false},
	}

	raw, err := EncodeCBOR(input)
	if err != nil {
		t.Fatalf("EncodeCBOR failed: %v", err)
	}
	dec, err := DecodeCBOR(raw)
	if err != nil {
		t.Fatalf("DecodeCBOR failed: %v", err)
	}
	if !reflect.DeepEqual(dec, input) {
		t.Fatalf("CBOR round-trip mismatch:\ngot:  %#v\nwant: %#v", dec, input)
	}
}

func TestCBORIndefiniteAndTag(t *testing.T) {
	// Indefinite map { "payload": indefinite bytes("{\"type\":\"pong\"}") }
	var buf bytes.Buffer
	buf.WriteByte(0xbf) // indefinite map
	buf.WriteByte(0x67) // text len 7
	buf.WriteString("payload")
	buf.WriteByte(0x5f) // indefinite byte string
	buf.WriteByte(0x47)
	buf.WriteString(`{"type"`)
	buf.WriteByte(0x48)
	buf.WriteString(`:"pong"}`)
	buf.WriteByte(0xff) // end byte string
	buf.WriteByte(0xff) // end map

	dec, err := DecodeCBOR(buf.Bytes())
	if err != nil {
		t.Fatalf("DecodeCBOR indefinite failed: %v", err)
	}
	inner, ok := extractInnerFromCBORValue(dec)
	if !ok || string(inner) != `{"type":"pong"}` {
		t.Fatalf("unexpected extracted inner JSON: ok=%v inner=%q", ok, string(inner))
	}
}

func TestGatewayRawInputAndOutputCBOR(t *testing.T) {
	inner := []byte(`{"type":"session_connect","session_id":"s1"}`)
	frame, err := EncodeGatewayRawInputEvent(inner)
	if err != nil {
		t.Fatalf("EncodeGatewayRawInputEvent failed: %v", err)
	}

	sd := StreamDecoder{Tolerant: true}
	msgs, err := sd.Feed(frame)
	if err != nil || len(msgs) != 1 {
		t.Fatalf("Feed failed: len=%d err=%v", len(msgs), err)
	}
	msg := msgs[0]
	if msg.HeaderString(":content-type") != ContentTypeCBOR || msg.HeaderString(":event-type") != "rawInputEvent" {
		t.Fatalf("unexpected headers: %+v", msg.Headers)
	}

	// Simulate rawOutputEvent returning CBOR payload bytes.
	outCBOR, _ := EncodeCBOR(map[string]any{"payload": []byte(`{"type":"session_established"}`)})
	outFrame := EncodeMessage(map[string]string{
		":message-type": "event",
		":event-type":   "rawOutputEvent",
		":content-type": ContentTypeCBOR,
	}, outCBOR)
	outMsgs, err := sd.Feed(outFrame)
	if err != nil || len(outMsgs) != 1 {
		t.Fatalf("Feed outFrame failed: err=%v", err)
	}
	got, handled, err := ExtractGatewayPayload(outMsgs[0])
	if err != nil || !handled || string(got) != `{"type":"session_established"}` {
		t.Fatalf("ExtractGatewayPayload failed: handled=%v err=%v got=%q", handled, err, string(got))
	}

	// Error EventStream frame (CBOR body)
	errCBOR, _ := EncodeCBOR(map[string]any{"message": "gateway unauthorized"})
	errFrame := EncodeMessage(map[string]string{
		":message-type":   "exception",
		":exception-type": "AccessDeniedException",
		":content-type":   ContentTypeCBOR,
	}, errCBOR)
	errMsgs, err := sd.Feed(errFrame)
	if err != nil || len(errMsgs) != 1 {
		t.Fatalf("Feed errFrame failed: err=%v", err)
	}
	_, handled, err = ExtractGatewayPayload(errMsgs[0])
	var upErr *UpstreamError
	if !handled || !errors.As(err, &upErr) || upErr.Code != "AccessDeniedException" || upErr.Message != "gateway unauthorized" {
		t.Fatalf("unexpected error extraction: handled=%v err=%v", handled, err)
	}
}

func TestPhaseBCBORNegativeSubnormalFloat16AndStrayBreak(t *testing.T) {
	// 0xf9 = float16, 0x8001 = negative smallest subnormal (-2^-24).
	val, err := DecodeCBOR([]byte{0xf9, 0x80, 0x01})
	if err != nil {
		t.Fatalf("DecodeCBOR negative subnormal float16 err: %v", err)
	}
	f, ok := val.(float64)
	if !ok || f >= 0 {
		t.Fatalf("expected negative float64 for 0x8001, got %T %v", val, val)
	}

	// Stray 0xff break byte at top level must not leak internal errCBORBreak sentinel.
	_, err = DecodeCBOR([]byte{0xff})
	if err == nil || errors.Is(err, errCBORBreak) {
		t.Fatalf("expected clean error (not raw errCBORBreak) on stray 0xff, got %v", err)
	}
}
