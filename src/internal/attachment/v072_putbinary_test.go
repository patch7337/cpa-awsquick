package attachment

import (
	"context"
	"strings"
	"testing"

	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func TestV072PutBinarySSRFSchemeAndHeaderFilter(t *testing.T) {
	u := NewUploader()
	cfg := config.Default()

	// Plain HTTP non-localhost URL must be rejected.
	if err := u.putBinary(context.Background(), cfg, "", "http://s3.us-east-1.amazonaws.com/bucket/key", nil, []byte("x")); err == nil || !strings.Contains(strings.ToLower(err.Error()), "https") {
		t.Fatalf("expected plain http uploadUrl rejected, got %v", err)
	}
	// IMDS URL must be rejected even over https.
	if err := u.putBinary(context.Background(), cfg, "", "https://169.254.169.254/latest/api/token", nil, []byte("x")); err == nil {
		t.Fatalf("expected IMDS uploadUrl rejected")
	}
	// Header allowlist allows S3 signed headers and rejects IMDS/arbitrary headers.
	if !isAllowedPresignedS3Header("X-Amz-Server-Side-Encryption") || !isAllowedPresignedS3Header("Content-MD5") {
		t.Fatalf("expected standard S3 presigned headers allowed")
	}
	if isAllowedPresignedS3Header("X-aws-ec2-metadata-token-ttl-seconds") || isAllowedPresignedS3Header("Authorization") || isAllowedPresignedS3Header("Host") {
		t.Fatalf("expected non-S3 sensitive headers rejected")
	}
}
