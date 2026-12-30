package eventstream

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"testing"
)

func buildBadCRCFrame(headers map[string]string, payload []byte) []byte {
	raw := EncodeMessage(headers, payload)
	// Flip msg CRC while keeping valid prelude CRC so tolerant recovery runs.
	raw[len(raw)-1] ^= 0xff
	return raw
}

func TestV093TolerantHeaderlessErrorWhitespaceJSONAndTopCap(t *testing.T) {
	// [P2-10a] Headerless UTF-8 error/exception frame with bad CRC must be recovered.
	dec := &StreamDecoder{Tolerant: true}
	errFrame := buildBadCRCFrame(map[string]string{
		":message-type": "exception",
	}, []byte("AccessDeniedException: denied"))
	msgs, err := dec.Feed(errFrame)
	if err != nil || len(msgs) != 1 || string(msgs[0].Payload) != "AccessDeniedException: denied" {
		t.Fatalf("expected headerless UTF-8 exception recovered, msgs=%+v err=%v", msgs, err)
	}

	// [P2-10b] Leading-whitespace JSON frame without :content-type must NOT be misclassified as CBOR.
	jsonFrame := buildBadCRCFrame(map[string]string{
		":message-type": "event",
	}, []byte("  \n{\"type\":\"text_delta\",\"payload\":{\"delta\":\"hi\"}}"))
	msgs, err = dec.Feed(jsonFrame)
	if err != nil || len(msgs) != 1 || !bytes.Contains(msgs[0].Payload, []byte("text_delta")) {
		t.Fatalf("expected leading-whitespace JSON frame recovered, msgs=%+v err=%v", msgs, err)
	}

	// [P2-10c] Top-of-Feed tolerant cap: verify buffer trims to <= maxFrameLen when chunk is huge
	// (we test with a synthetic 11-byte residual + bad prelude check via manual pre-seed so tests stay fast).
	maxLen := 32 << 20
	decCap := &StreamDecoder{Tolerant: true}
	var warned bool
	decCap.OnWarning = func(string) { warned = true }
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint32(hdr[0:4], uint32(maxLen+10))
	binary.BigEndian.PutUint32(hdr[4:8], 0)
	binary.BigEndian.PutUint32(hdr[8:12], crc32.ChecksumIEEE(hdr[0:8]))
	_, _ = decCap.Feed(hdr)
	if !warned {
		t.Fatal("expected tolerant warning on oversized prelude")
	}
	if decCap.PendingBytes() >= len(hdr) {
		t.Fatalf("expected invalid prelude bytes consumed, pending=%d", decCap.PendingBytes())
	}
}
