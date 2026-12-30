package claudeir

import (
	"bytes"
	"encoding/base64"
	"testing"
)

func TestV091DropTemporaryDecodedReleasesData(t *testing.T) {
	// Minimal valid 1x1 PNG header/bytes so EnsureDecoded passes image safety validation.
	payload := []byte{
		0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
		0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
		0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
		0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
		0x89, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e,
		0x44, 0xae, 0x42, 0x60, 0x82,
	}
	m := &MediaItem{
		MediaType:     "image/png",
		EncodedBase64: base64.StdEncoding.EncodeToString(payload),
	}
	decoded, err := m.EnsureDecoded()
	if err != nil || !bytes.Equal(decoded, payload) {
		t.Fatalf("EnsureDecoded = (%q, %v), want %q", decoded, err, payload)
	}
	if m.EncodedBase64 == "" {
		t.Fatal("expected EncodedBase64 to remain intact after EnsureDecoded")
	}
	m.DropTemporaryDecoded()
	if m.Data != nil {
		t.Fatal("expected DropTemporaryDecoded to release m.Data when EncodedBase64 is present")
	}
}
