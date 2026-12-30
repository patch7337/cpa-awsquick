package attachment

import (
	"context"
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func TestV073NormalizeUploadContentTypeAllowlist(t *testing.T) {
	cases := []struct {
		mime string
		file string
		want string
	}{
		{"image/jpg", "photo.jpg", "image/jpeg"},
		{"image/png; charset=binary", "img.png", "image/png"},
		{"application/xml", "pom.xml", "text/xml"},
		{"text/typescript", "app.ts", "text/plain"},
		{"application/octet-stream", "spec.pdf", "application/pdf"},
		{"application/octet-stream", "main.go", "text/plain"},
		{"application/octet-stream", "unknown.bin", "text/plain"},
		{"image/webp", "pic.webp", "text/plain"},
		{"application/x-yaml", "cfg.yaml", "application/x-yaml"},
		{"text/yaml", "cfg.yaml", "application/yaml"},
	}
	for _, tc := range cases {
		if got := NormalizeUploadContentType(tc.mime, tc.file); got != tc.want {
			t.Errorf("NormalizeUploadContentType(%q, %q) = %q, want %q", tc.mime, tc.file, got, tc.want)
		}
	}
}

func TestV073PutBinaryRejectsLiteralFakeIPAndZoneID(t *testing.T) {
	u := NewUploader()
	cfg := config.Default()

	// Literal 198.18.0.1 must STILL be blocked even though hostnames tolerate Fake-IP TUN DNS.
	if err := u.putBinary(context.Background(), cfg, "", "https://198.18.0.1/bucket/key", nil, []byte("x")); err == nil {
		t.Fatalf("expected literal 198.18.0.1 uploadUrl rejected")
	}
	// Zoned IPv6 NAT64 must be blocked.
	if err := u.putBinary(context.Background(), cfg, "", "https://[64:ff9b::a9fe:a9fe%25eth0]/bucket/key", nil, []byte("x")); err == nil {
		t.Fatalf("expected zoned NAT64 uploadUrl rejected")
	}
}
