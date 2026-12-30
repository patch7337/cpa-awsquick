package eventstream

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"sort"
	"strings"
	"unicode/utf8"
)

const MaxMessageLen = 64 << 20

const (
	HeaderBoolTrue  byte = 0
	HeaderBoolFalse byte = 1
	HeaderByte      byte = 2
	HeaderShort     byte = 3
	HeaderInt       byte = 4
	HeaderLong      byte = 5
	HeaderBytes     byte = 6
	HeaderString    byte = 7
	HeaderTimestamp byte = 8
	HeaderUUID      byte = 9
)

type Header struct {
	Type  byte
	Bool  bool
	Int8  int8
	Int16 int16
	Int32 int32
	Int64 int64
	Bytes []byte
	Str   string
	UUID  [16]byte
	Time  int64
}

type Message struct {
	Headers map[string]Header
	Payload []byte
}

func (m Message) HeaderString(key string) string {
	h, ok := m.Headers[key]
	if !ok {
		return ""
	}
	switch h.Type {
	case HeaderString:
		return h.Str
	case HeaderBytes:
		return string(h.Bytes)
	default:
		return ""
	}
}

// UpstreamError represents a :message-type == "error" or "exception" EventStream frame.
type UpstreamError struct {
	Code    string
	Message string
}

func (e *UpstreamError) Error() string {
	if e.Code != "" && e.Message != "" {
		return fmt.Sprintf("[%s] %s", e.Code, e.Message)
	}
	if e.Code != "" {
		return "[" + e.Code + "]"
	}
	if e.Message != "" {
		return e.Message
	}
	return "upstream eventstream error"
}

// RawInputEventWireBytes returns the exact serialized byte length of EncodeRawInputEvent
// for an inner JSON payload of innerJSONLen bytes (base64 4/3x expansion + JSON envelope).
func RawInputEventWireBytes(innerJSONLen int) int {
	if innerJSONLen < 0 {
		innerJSONLen = 0
	}
	b64Len := ((innerJSONLen + 2) / 3) * 4
	// `{"eventType":"rawInputEvent","payload":{"payload":"` (51) + `"}}` (3) = 54 bytes.
	return b64Len + 54
}

// MaxInnerJSONBytesForWire returns the maximum inner JSON byte length whose AIDP
// rawInputEvent JSON+base64 wire frame fits within maxWireBytes.
func MaxInnerJSONBytesForWire(maxWireBytes int) int {
	avail := maxWireBytes - 54
	if avail <= 0 {
		return 0
	}
	return (avail / 4) * 3
}

// EncodeRawInputEvent wraps an inner JSON frame into the AIDP rawInputEvent envelope.
func EncodeRawInputEvent(innerJSON []byte) ([]byte, error) {
	b64 := base64.StdEncoding.EncodeToString(innerJSON)
	return json.Marshal(struct {
		EventType string `json:"eventType"`
		Payload   struct {
			Payload string `json:"payload"`
		} `json:"payload"`
	}{
		EventType: "rawInputEvent",
		Payload: struct {
			Payload string `json:"payload"`
		}{Payload: b64},
	})
}

// EncodeMessage encodes a binary AWS EventStream message with Prelude and Message CRC32.
func EncodeMessage(headers map[string]string, payload []byte) []byte {
	keys := make([]string, 0, len(headers))
	for k := range headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var hb []byte
	for _, name := range keys {
		val := headers[name]
		nb := []byte(name)
		vb := []byte(val)
		if len(nb) > 255 {
			nb = nb[:255]
		}
		if len(vb) > 65535 {
			vb = vb[:65535]
		}
		hb = append(hb, byte(len(nb)))
		hb = append(hb, nb...)
		hb = append(hb, HeaderString)
		hb = append(hb, byte(len(vb)>>8), byte(len(vb)))
		hb = append(hb, vb...)
	}

	total := 12 + len(hb) + len(payload) + 4
	msg := make([]byte, total)
	binary.BigEndian.PutUint32(msg[0:4], uint32(total))
	binary.BigEndian.PutUint32(msg[4:8], uint32(len(hb)))
	binary.BigEndian.PutUint32(msg[8:12], crc32.ChecksumIEEE(msg[0:8]))
	copy(msg[12:], hb)
	copy(msg[12+len(hb):], payload)
	binary.BigEndian.PutUint32(msg[total-4:], crc32.ChecksumIEEE(msg[:total-4]))
	return msg
}

// StreamDecoder maintains residual bytes across fragmented WebSocket frames
// and decodes complete AWS EventStream messages. By default CRCs are strictly
// validated; set Tolerant=true to log warnings and resync past corrupt bytes
// without tearing down multiplexed WebSocket connections.
type StreamDecoder struct {
	buf       []byte
	Tolerant  bool
	OnWarning func(string)
}

func (d *StreamDecoder) warn(format string, args ...any) {
	if d != nil && d.OnWarning != nil {
		d.OnWarning(fmt.Sprintf(format, args...))
	}
}

func (d *StreamDecoder) Feed(chunk []byte) ([]Message, error) {
	if len(chunk) > 0 {
		d.buf = append(d.buf, chunk...)
	}
	var out []Message
	pos := 0
	warnedResync := false
	maxFrameLen := MaxMessageLen
	if d.Tolerant && maxFrameLen > 32<<20 {
		maxFrameLen = 32 << 20
	}
	if d.Tolerant && len(d.buf) > 2*maxFrameLen {
		drop := len(d.buf) - maxFrameLen
		d.warn("eventstream tolerant buffer exceeded %d bytes; dropping oldest %d bytes", 2*maxFrameLen, drop)
		d.consume(drop)
	}
	for len(d.buf)-pos >= 12 {
		totalLen := int(binary.BigEndian.Uint32(d.buf[pos : pos+4]))
		headersLen := int(binary.BigEndian.Uint32(d.buf[pos+4 : pos+8]))
		preludeCRC := binary.BigEndian.Uint32(d.buf[pos+8 : pos+12])
		wantPreludeCRC := crc32.ChecksumIEEE(d.buf[pos : pos+8])
		preludeBad := preludeCRC != wantPreludeCRC || totalLen < 16 || totalLen > maxFrameLen || headersLen < 0 || headersLen > totalLen-16
		if preludeBad {
			if d.Tolerant {
				if !warnedResync {
					warnedResync = true
					d.warn("eventstream prelude/length invalid (total=%d headers=%d crc=0x%08x want=0x%08x); resyncing", totalLen, headersLen, preludeCRC, wantPreludeCRC)
				}
				pos++
				continue
			}
			d.consume(pos + 12)
			if preludeCRC != wantPreludeCRC {
				return out, fmt.Errorf("eventstream prelude crc mismatch: got 0x%08x want 0x%08x", preludeCRC, wantPreludeCRC)
			}
			if totalLen < 16 || totalLen > MaxMessageLen {
				return out, fmt.Errorf("invalid eventstream message length %d", totalLen)
			}
			return out, fmt.Errorf("invalid eventstream headers length %d (total %d)", headersLen, totalLen)
		}
		if len(d.buf)-pos < totalLen {
			break
		}

		frame := d.buf[pos : pos+totalLen]
		msgCRC := binary.BigEndian.Uint32(frame[totalLen-4 : totalLen])
		wantMsgCRC := crc32.ChecksumIEEE(frame[:totalLen-4])
		msgCRCBad := msgCRC != wantMsgCRC
		if msgCRCBad && !d.Tolerant {
			d.consume(pos + totalLen)
			return out, fmt.Errorf("eventstream message crc mismatch: got 0x%08x want 0x%08x", msgCRC, wantMsgCRC)
		}
		headers, err := decodeHeaders(frame[12 : 12+headersLen])
		if err != nil {
			if d.Tolerant {
				if !warnedResync {
					warnedResync = true
					d.warn("eventstream header decode failed (%v); resyncing", err)
				}
				pos++
				continue
			}
			d.consume(pos + totalLen)
			return out, err
		}
		rawPayload := frame[12+headersLen : totalLen-4]
		if msgCRCBad {
			if !isTolerantPayloadRecoverable(headers, rawPayload) {
				if !warnedResync {
					warnedResync = true
					d.warn("eventstream message crc mismatch: got 0x%08x want 0x%08x (dropping corrupt frame to resync)", msgCRC, wantMsgCRC)
				}
				pos++
				continue
			}
			d.warn("eventstream message crc mismatch: got 0x%08x want 0x%08x (delivering structurally valid frame in tolerant mode)", msgCRC, wantMsgCRC)
		}
		warnedResync = false
		payload := append([]byte(nil), rawPayload...)
		out = append(out, Message{Headers: headers, Payload: payload})
		pos += totalLen
	}
	d.consume(pos)
	return out, nil
}

func isTolerantPayloadRecoverable(headers map[string]Header, rawPayload []byte) bool {
	if len(rawPayload) == 0 {
		return true
	}
	msg := Message{Headers: headers, Payload: rawPayload}
	ct := strings.ToLower(strings.TrimSpace(msg.HeaderString(":content-type")))
	msgType := strings.ToLower(strings.TrimSpace(msg.HeaderString(":message-type")))
	trimmed := bytes.TrimLeft(rawPayload, " \t\r\n")
	if msgType == "error" || msgType == "exception" {
		if strings.Contains(ct, "cbor") {
			_, err := DecodeCBOR(rawPayload)
			return err == nil
		}
		if utf8.Valid(rawPayload) {
			return true
		}
		_, err := DecodeCBOR(rawPayload)
		return err == nil
	}
	isCBOR := strings.Contains(ct, "cbor") || (ct == "" && (len(trimmed) == 0 || (trimmed[0] != '{' && trimmed[0] != '[')))
	if isCBOR {
		inner, handled, err := ExtractGatewayPayload(msg)
		return err == nil && handled && len(inner) > 0 && json.Valid(inner)
	}
	if !json.Valid(trimmed) {
		return false
	}
	inner, handled, err := ExtractAIDPPayload(msg)
	return err == nil && handled && (len(inner) == 0 || json.Valid(inner))
}

func (d *StreamDecoder) PendingBytes() int {
	return len(d.buf)
}

func (d *StreamDecoder) Reset() {
	d.buf = nil
}

func (d *StreamDecoder) consume(n int) {
	if n <= 0 {
		return
	}
	if n >= len(d.buf) {
		d.buf = nil
		return
	}
	rest := len(d.buf) - n
	if cap(d.buf) > 64*1024 && rest <= 8*1024 {
		shrunk := make([]byte, rest)
		copy(shrunk, d.buf[n:])
		d.buf = shrunk
		return
	}
	copy(d.buf[:rest], d.buf[n:])
	d.buf = d.buf[:rest]
}

func decodeHeaders(b []byte) (map[string]Header, error) {
	out := make(map[string]Header)
	i := 0
	for i < len(b) {
		nameLen := int(b[i])
		i++
		if i+nameLen > len(b) {
			return nil, fmt.Errorf("truncated eventstream header name")
		}
		name := string(b[i : i+nameLen])
		i += nameLen
		if i >= len(b) {
			return nil, fmt.Errorf("truncated eventstream header type for %q", name)
		}
		typ := b[i]
		i++
		var h Header
		h.Type = typ
		switch typ {
		case HeaderBoolTrue:
			h.Bool = true
		case HeaderBoolFalse:
			h.Bool = false
		case HeaderByte:
			if i+1 > len(b) {
				return nil, fmt.Errorf("truncated byte header %q", name)
			}
			h.Int8 = int8(b[i])
			i++
		case HeaderShort:
			if i+2 > len(b) {
				return nil, fmt.Errorf("truncated short header %q", name)
			}
			h.Int16 = int16(binary.BigEndian.Uint16(b[i : i+2]))
			i += 2
		case HeaderInt:
			if i+4 > len(b) {
				return nil, fmt.Errorf("truncated int header %q", name)
			}
			h.Int32 = int32(binary.BigEndian.Uint32(b[i : i+4]))
			i += 4
		case HeaderLong:
			if i+8 > len(b) {
				return nil, fmt.Errorf("truncated long header %q", name)
			}
			h.Int64 = int64(binary.BigEndian.Uint64(b[i : i+8]))
			i += 8
		case HeaderBytes:
			if i+2 > len(b) {
				return nil, fmt.Errorf("truncated bytes header length %q", name)
			}
			n := int(binary.BigEndian.Uint16(b[i : i+2]))
			i += 2
			if i+n > len(b) {
				return nil, fmt.Errorf("truncated bytes header value %q", name)
			}
			h.Bytes = append([]byte(nil), b[i:i+n]...)
			i += n
		case HeaderString:
			if i+2 > len(b) {
				return nil, fmt.Errorf("truncated string header length %q", name)
			}
			n := int(binary.BigEndian.Uint16(b[i : i+2]))
			i += 2
			if i+n > len(b) {
				return nil, fmt.Errorf("truncated string header value %q", name)
			}
			h.Str = string(b[i : i+n])
			i += n
		case HeaderTimestamp:
			if i+8 > len(b) {
				return nil, fmt.Errorf("truncated timestamp header %q", name)
			}
			h.Time = int64(binary.BigEndian.Uint64(b[i : i+8]))
			i += 8
		case HeaderUUID:
			if i+16 > len(b) {
				return nil, fmt.Errorf("truncated uuid header %q", name)
			}
			copy(h.UUID[:], b[i:i+16])
			i += 16
		default:
			return nil, fmt.Errorf("unsupported eventstream header type %d for %q", typ, name)
		}
		out[name] = h
	}
	return out, nil
}

// ExtractAIDPPayload parses one EventStream Message according to AIDP rawOutputEvent rules.
// Returns (innerJSON, handled, err).
func ExtractAIDPPayload(msg Message) ([]byte, bool, error) {
	msgType := msg.HeaderString(":message-type")
	if msgType == "error" || msgType == "exception" {
		code := msg.HeaderString(":error-code")
		if code == "" {
			code = msg.HeaderString(":exception-type")
		}
		if code == "" {
			code = msgType
		}
		errMsg := msg.HeaderString(":error-message")
		if errMsg == "" && len(msg.Payload) > 0 {
			var body struct {
				Message      string `json:"message"`
				UpperMessage string `json:"Message"`
				Error        string `json:"error"`
			}
			if json.Unmarshal(msg.Payload, &body) == nil {
				switch {
				case strings.TrimSpace(body.Message) != "":
					errMsg = body.Message
				case strings.TrimSpace(body.UpperMessage) != "":
					errMsg = body.UpperMessage
				case strings.TrimSpace(body.Error) != "":
					errMsg = body.Error
				}
			}
			if errMsg == "" {
				errMsg = strings.TrimSpace(string(msg.Payload))
			}
		}
		return nil, true, &UpstreamError{Code: code, Message: errMsg}
	}

	if msgType != "" && msgType != "event" {
		return nil, false, nil
	}
	eventType := msg.HeaderString(":event-type")
	if eventType != "" && eventType != "rawOutputEvent" {
		return nil, false, nil
	}
	if len(msg.Payload) == 0 {
		return nil, false, nil
	}

	return DecodeEnvelopePayload(msg.Payload)
}

// DecodeEnvelopePayload extracts inner JSON bytes from an AIDP JSON envelope or direct frame.
func DecodeEnvelopePayload(raw []byte) ([]byte, bool, error) {
	var outer struct {
		EventType string          `json:"eventType"`
		Type      string          `json:"type"`
		Payload   json.RawMessage `json:"payload"`
	}
	if err := json.Unmarshal(raw, &outer); err != nil {
		return nil, false, fmt.Errorf("decode AIDP outer JSON: %w", err)
	}
	if outer.Type != "" && outer.EventType == "" {
		return append([]byte(nil), raw...), true, nil
	}
	var b64 string
	if err := json.Unmarshal(outer.Payload, &b64); err == nil && b64 != "" {
		inner, errDec := base64.StdEncoding.DecodeString(b64)
		if errDec != nil {
			return nil, false, fmt.Errorf("decode AIDP base64 payload: %w", errDec)
		}
		return inner, true, nil
	}
	var nested struct {
		Payload string `json:"payload"`
	}
	if err := json.Unmarshal(outer.Payload, &nested); err == nil && nested.Payload != "" {
		inner, errDec := base64.StdEncoding.DecodeString(nested.Payload)
		if errDec != nil {
			return nil, false, fmt.Errorf("decode nested AIDP base64 payload: %w", errDec)
		}
		return inner, true, nil
	}
	return nil, false, nil
}
