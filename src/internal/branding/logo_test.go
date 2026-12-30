package branding

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

func TestOfficialQuickLogoEmbeddedAndValidPNG(t *testing.T) {
	raw := LogoPNGBytes()
	pngMagic := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}
	if len(raw) < 100 || !bytes.HasPrefix(raw, pngMagic) {
		t.Fatalf("expected valid embedded PNG bytes, got len=%d", len(raw))
	}

	uri := LogoDataURI()
	const prefix = "data:image/png;base64,"
	if !strings.HasPrefix(uri, prefix) {
		t.Fatalf("expected data:image/png;base64, prefix, got %q", uri[:min(len(uri), 40)])
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(uri, prefix))
	if err != nil {
		t.Fatalf("LogoDataURI base64 decode failed: %v", err)
	}
	if !bytes.Equal(decoded, raw) {
		t.Fatalf("decoded LogoDataURI bytes mismatch embedded PNG")
	}
}
