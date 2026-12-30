package eventstream

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"sort"
	"strings"
)

const (
	ContentTypeCBOR = "application/cbor"
	maxCBORDepth    = 64
)

var errCBORBreak = errors.New("cbor break stop code")

// EncodeGatewayRawInputEvent wraps inner JSON bytes into a Gateway CBOR EventStream frame:
// Headers: :message-type=event, :event-type=rawInputEvent, :content-type=application/cbor
// Body:    CBOR map { "payload": <bytes(innerJSON)> }
func EncodeGatewayRawInputEvent(innerJSON []byte) ([]byte, error) {
	cborBody, err := EncodeCBOR(map[string]any{
		"payload": innerJSON,
	})
	if err != nil {
		return nil, fmt.Errorf("encode gateway CBOR payload: %w", err)
	}
	return EncodeMessage(map[string]string{
		":message-type": "event",
		":event-type":   "rawInputEvent",
		":content-type": ContentTypeCBOR,
	}, cborBody), nil
}

// ExtractGatewayPayload extracts inner JSON bytes from an inbound Gateway WS EventStream frame
// (supporting application/cbor as well as application/json fallback).
func ExtractGatewayPayload(msg Message) ([]byte, bool, error) {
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
			errMsg = extractErrorMessage(msg.Payload, msg.HeaderString(":content-type"))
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

	ct := strings.ToLower(strings.TrimSpace(msg.HeaderString(":content-type")))
	if ct == "" || strings.Contains(ct, "cbor") {
		if val, err := DecodeCBOR(msg.Payload); err == nil {
			if inner, ok := extractInnerFromCBORValue(val); ok {
				return inner, true, nil
			}
			// Valid CBOR control/empty payload frame (e.g. {}, {"payload":""}): ignore cleanly
			// instead of falling through to JSON decoding raw binary CBOR bytes (even when
			// `:content-type` is omitted on Gateway CBOR control frames).
			if strings.Contains(ct, "cbor") || (msg.Payload[0] != '{' && msg.Payload[0] != '[') {
				return nil, false, nil
			}
		} else if strings.Contains(ct, "cbor") {
			return nil, false, fmt.Errorf("decode gateway CBOR payload: %w", err)
		}
	}

	return DecodeEnvelopePayload(msg.Payload)
}

func extractErrorMessage(payload []byte, contentType string) string {
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if strings.Contains(ct, "cbor") || (len(payload) > 0 && payload[0] != '{' && payload[0] != '[') {
		if val, err := DecodeCBOR(payload); err == nil {
			if m, ok := val.(map[string]any); ok {
				for _, k := range []string{"message", "Message", "error", "errorMessage"} {
					if s, okStr := m[k].(string); okStr && strings.TrimSpace(s) != "" {
						return strings.TrimSpace(s)
					}
				}
				if encoded, errJSON := json.Marshal(m); errJSON == nil {
					return string(encoded)
				}
			}
		}
	}
	var body struct {
		Message      string `json:"message"`
		UpperMessage string `json:"Message"`
		Error        string `json:"error"`
	}
	if json.Unmarshal(payload, &body) == nil {
		for _, s := range []string{body.Message, body.UpperMessage, body.Error} {
			if strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return strings.TrimSpace(string(payload))
}

func extractInnerFromCBORValue(val any) ([]byte, bool) {
	m, ok := val.(map[string]any)
	if !ok {
		return nil, false
	}
	if raw, exists := m["payload"]; exists {
		if inner, okBytes := decodePayloadField(raw); okBytes {
			return inner, true
		}
	}
	if nested, okNested := m["rawOutputEvent"].(map[string]any); okNested {
		if inner, okBytes := extractInnerFromCBORValue(nested); okBytes {
			return inner, true
		}
	}
	if typ, _ := m["type"].(string); typ != "" {
		encoded, err := json.Marshal(sanitizeCBORForJSON(m))
		if err == nil {
			return encoded, true
		}
	}
	return nil, false
}

func sanitizeCBORForJSON(v any) any {
	switch x := v.(type) {
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return nil
		}
		return x
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			out[k] = sanitizeCBORForJSON(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = sanitizeCBORForJSON(val)
		}
		return out
	default:
		return v
	}
}

func decodePayloadField(v any) ([]byte, bool) {
	switch x := v.(type) {
	case []byte:
		if len(x) == 0 {
			return nil, false
		}
		return append([]byte(nil), x...), true
	case string:
		trimmed := strings.TrimSpace(x)
		if trimmed == "" {
			return nil, false
		}
		if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
			return []byte(trimmed), true
		}
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.RawURLEncoding} {
			if decoded, err := enc.DecodeString(trimmed); err == nil && len(decoded) > 0 {
				return decoded, true
			}
		}
		return []byte(x), true
	case map[string]any:
		return extractInnerFromCBORValue(x)
	default:
		return nil, false
	}
}

// EncodeCBOR encodes basic Go values into RFC 8949 definite-length CBOR bytes.
func EncodeCBOR(v any) ([]byte, error) {
	var buf bytes.Buffer
	if err := writeCBORValue(&buf, v, 0); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeCBORValue(buf *bytes.Buffer, v any, depth int) error {
	if depth > maxCBORDepth {
		return errors.New("cbor encode max depth exceeded")
	}
	switch x := v.(type) {
	case nil:
		buf.WriteByte(0xf6)
	case bool:
		if x {
			buf.WriteByte(0xf5)
		} else {
			buf.WriteByte(0xf4)
		}
	case int:
		return writeCBORInt64(buf, int64(x))
	case int64:
		return writeCBORInt64(buf, x)
	case uint:
		writeCBORTypeLen(buf, 0, uint64(x))
	case uint64:
		writeCBORTypeLen(buf, 0, x)
	case float64:
		var tmp [9]byte
		tmp[0] = 0xfb
		binary.BigEndian.PutUint64(tmp[1:], math.Float64bits(x))
		buf.Write(tmp[:])
	case []byte:
		writeCBORTypeLen(buf, 2, uint64(len(x)))
		buf.Write(x)
	case string:
		writeCBORTypeLen(buf, 3, uint64(len(x)))
		buf.WriteString(x)
	case []any:
		writeCBORTypeLen(buf, 4, uint64(len(x)))
		for _, elem := range x {
			if err := writeCBORValue(buf, elem, depth+1); err != nil {
				return err
			}
		}
	case []string:
		writeCBORTypeLen(buf, 4, uint64(len(x)))
		for _, elem := range x {
			writeCBORTypeLen(buf, 3, uint64(len(elem)))
			buf.WriteString(elem)
		}
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		writeCBORTypeLen(buf, 5, uint64(len(keys)))
		for _, k := range keys {
			writeCBORTypeLen(buf, 3, uint64(len(k)))
			buf.WriteString(k)
			if err := writeCBORValue(buf, x[k], depth+1); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("unsupported cbor encode type %T", v)
	}
	return nil
}

func writeCBORInt64(buf *bytes.Buffer, n int64) error {
	if n >= 0 {
		writeCBORTypeLen(buf, 0, uint64(n))
		return nil
	}
	// RFC 8949 major type 1 stores (-1 - n), avoiding overflow on MinInt64.
	mag := uint64(-(n + 1))
	writeCBORTypeLen(buf, 1, mag)
	return nil
}

func writeCBORTypeLen(buf *bytes.Buffer, major byte, val uint64) {
	mt := major << 5
	switch {
	case val <= 23:
		buf.WriteByte(mt | byte(val))
	case val <= math.MaxUint8:
		buf.WriteByte(mt | 24)
		buf.WriteByte(byte(val))
	case val <= math.MaxUint16:
		var tmp [3]byte
		tmp[0] = mt | 25
		binary.BigEndian.PutUint16(tmp[1:], uint16(val))
		buf.Write(tmp[:])
	case val <= math.MaxUint32:
		var tmp [5]byte
		tmp[0] = mt | 26
		binary.BigEndian.PutUint32(tmp[1:], uint32(val))
		buf.Write(tmp[:])
	default:
		var tmp [9]byte
		tmp[0] = mt | 27
		binary.BigEndian.PutUint64(tmp[1:], val)
		buf.Write(tmp[:])
	}
}

// DecodeCBOR decodes a single RFC 8949 CBOR data item into standard Go types
// (`map[string]any`, `[]any`, `[]byte`, `string`, `int64`/`uint64`, `float64`, `bool`, `nil`).
func DecodeCBOR(data []byte) (any, error) {
	d := &cborDecoder{data: data}
	val, err := d.decode(0)
	if err != nil {
		if errors.Is(err, errCBORBreak) {
			return nil, errors.New("unexpected cbor break byte outside indefinite item")
		}
		return nil, err
	}
	if d.pos != len(d.data) {
		return nil, errors.New("trailing bytes after cbor value")
	}
	return val, nil
}

const (
	maxCBORPreallocCap = 1024
	maxCBORTotalItems  = 65536
)

type cborDecoder struct {
	data  []byte
	pos   int
	items int
}

func (d *cborDecoder) decode(depth int) (any, error) {
	if depth > maxCBORDepth {
		return nil, errors.New("cbor decode max depth exceeded")
	}
	d.items++
	if d.items > maxCBORTotalItems {
		return nil, errors.New("cbor decode max item count exceeded")
	}
	if d.pos >= len(d.data) {
		return nil, errors.New("unexpected end of cbor input")
	}
	ib := d.data[d.pos]
	d.pos++
	major := ib >> 5
	add := ib & 0x1f

	if major == 7 {
		return d.decodeSimpleOrFloat(add)
	}

	if add == 31 {
		return d.decodeIndefinite(major, depth)
	}

	arg, err := d.readArg(add)
	if err != nil {
		return nil, err
	}

	switch major {
	case 0:
		if arg <= math.MaxInt64 {
			return int64(arg), nil
		}
		return arg, nil
	case 1:
		if arg <= math.MaxInt64 {
			return -1 - int64(arg), nil
		}
		return nil, errors.New("cbor negative integer out of int64 range")
	case 2:
		b, err := d.readBytes(arg)
		if err != nil {
			return nil, err
		}
		out := make([]byte, len(b))
		copy(out, b)
		return out, nil
	case 3:
		b, err := d.readBytes(arg)
		if err != nil {
			return nil, err
		}
		return string(b), nil
	case 4:
		if arg > uint64(len(d.data)-d.pos) {
			return nil, errors.New("cbor array length exceeds remaining bytes")
		}
		initCap := int(arg)
		if initCap > maxCBORPreallocCap {
			initCap = maxCBORPreallocCap
		}
		arr := make([]any, 0, initCap)
		for i := uint64(0); i < arg; i++ {
			elem, err := d.decode(depth + 1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, elem)
		}
		return arr, nil
	case 5:
		if arg > uint64(len(d.data)-d.pos)/2 {
			return nil, errors.New("cbor map length exceeds remaining bytes")
		}
		initCap := int(arg)
		if initCap > maxCBORPreallocCap {
			initCap = maxCBORPreallocCap
		}
		m := make(map[string]any, initCap)
		for i := uint64(0); i < arg; i++ {
			k, err := d.decode(depth + 1)
			if err != nil {
				return nil, err
			}
			v, err := d.decode(depth + 1)
			if err != nil {
				return nil, err
			}
			m[cborKeyString(k)] = v
		}
		return m, nil
	case 6:
		// RFC 8949 Tag 2 (positive bignum) / Tag 3 (negative bignum): decode to int64/decimal string
		// instead of dropping the tag and leaking raw base64 byte strings into JSON.
		inner, err := d.decode(depth + 1)
		if err != nil {
			return nil, err
		}
		if (arg == 2 || arg == 3) && inner != nil {
			if b, ok := inner.([]byte); ok {
				n := new(big.Int).SetBytes(b)
				if arg == 3 {
					n.Add(n, big.NewInt(1))
					n.Neg(n)
				}
				if n.IsInt64() {
					return n.Int64(), nil
				}
				return n.String(), nil
			}
		}
		return inner, nil
	default:
		return nil, fmt.Errorf("unsupported cbor major type %d", major)
	}
}

func (d *cborDecoder) decodeIndefinite(major byte, depth int) (any, error) {
	switch major {
	case 2:
		var out bytes.Buffer
		for {
			chunk, err := d.decode(depth + 1)
			if errors.Is(err, errCBORBreak) {
				return out.Bytes(), nil
			}
			if err != nil {
				return nil, err
			}
			b, ok := chunk.([]byte)
			if !ok {
				return nil, fmt.Errorf("indefinite byte string contains %T", chunk)
			}
			out.Write(b)
		}
	case 3:
		var out strings.Builder
		for {
			chunk, err := d.decode(depth + 1)
			if errors.Is(err, errCBORBreak) {
				return out.String(), nil
			}
			if err != nil {
				return nil, err
			}
			s, ok := chunk.(string)
			if !ok {
				return nil, fmt.Errorf("indefinite text string contains %T", chunk)
			}
			out.WriteString(s)
		}
	case 4:
		var arr []any
		for {
			elem, err := d.decode(depth + 1)
			if errors.Is(err, errCBORBreak) {
				return arr, nil
			}
			if err != nil {
				return nil, err
			}
			arr = append(arr, elem)
		}
	case 5:
		m := make(map[string]any)
		for {
			k, err := d.decode(depth + 1)
			if errors.Is(err, errCBORBreak) {
				return m, nil
			}
			if err != nil {
				return nil, err
			}
			v, err := d.decode(depth + 1)
			if err != nil {
				return nil, err
			}
			m[cborKeyString(k)] = v
		}
	default:
		return nil, fmt.Errorf("invalid indefinite length for cbor major type %d", major)
	}
}

func (d *cborDecoder) decodeSimpleOrFloat(add byte) (any, error) {
	switch add {
	case 20:
		return false, nil
	case 21:
		return true, nil
	case 22, 23:
		return nil, nil
	case 24:
		b, err := d.readBytes(1)
		if err != nil {
			return nil, err
		}
		return int64(b[0]), nil
	case 25:
		b, err := d.readBytes(2)
		if err != nil {
			return nil, err
		}
		return float64(decodeFloat16(binary.BigEndian.Uint16(b))), nil
	case 26:
		b, err := d.readBytes(4)
		if err != nil {
			return nil, err
		}
		return float64(math.Float32frombits(binary.BigEndian.Uint32(b))), nil
	case 27:
		b, err := d.readBytes(8)
		if err != nil {
			return nil, err
		}
		return math.Float64frombits(binary.BigEndian.Uint64(b)), nil
	case 31:
		return nil, errCBORBreak
	default:
		if add < 20 {
			return int64(add), nil
		}
		return nil, fmt.Errorf("unsupported cbor simple value %d", add)
	}
}

func (d *cborDecoder) readArg(add byte) (uint64, error) {
	switch {
	case add <= 23:
		return uint64(add), nil
	case add == 24:
		b, err := d.readBytes(1)
		if err != nil {
			return 0, err
		}
		return uint64(b[0]), nil
	case add == 25:
		b, err := d.readBytes(2)
		if err != nil {
			return 0, err
		}
		return uint64(binary.BigEndian.Uint16(b)), nil
	case add == 26:
		b, err := d.readBytes(4)
		if err != nil {
			return 0, err
		}
		return uint64(binary.BigEndian.Uint32(b)), nil
	case add == 27:
		b, err := d.readBytes(8)
		if err != nil {
			return 0, err
		}
		return binary.BigEndian.Uint64(b), nil
	default:
		return 0, fmt.Errorf("invalid cbor additional info %d", add)
	}
}

func (d *cborDecoder) readBytes(n uint64) ([]byte, error) {
	rem := uint64(len(d.data) - d.pos)
	if n > rem {
		return nil, errors.New("unexpected end of cbor payload")
	}
	start := d.pos
	d.pos += int(n)
	return d.data[start:d.pos], nil
}

func cborKeyString(k any) string {
	switch x := k.(type) {
	case string:
		return x
	case []byte:
		return string(x)
	default:
		return fmt.Sprint(x)
	}
}

func decodeFloat16(h uint16) float32 {
	sign := uint32((h>>15)&1) << 31
	exp := uint32((h >> 10) & 0x1f)
	frac := uint32(h & 0x3ff)
	switch exp {
	case 0:
		if frac == 0 {
			return math.Float32frombits(sign)
		}
		// Subnormal
		val := float32(math.Ldexp(float64(frac), -24))
		if sign != 0 {
			return -val
		}
		return val
	case 31:
		return math.Float32frombits(sign | 0x7f800000 | (frac << 13))
	default:
		return math.Float32frombits(sign | ((exp + 112) << 23) | (frac << 13))
	}
}
