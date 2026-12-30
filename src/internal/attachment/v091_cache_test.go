package attachment

import (
	"testing"
)

func TestV091RequestCacheAccountIsolationAndDataPlanePath(t *testing.T) {
	c := NewRequestCache()
	data := []byte("hello-image-bytes")
	ref := AttachmentRef{
		AttachmentID: "att-1",
		Filename:     "shot.png",
		ContentType:  "image/png",
		Path:         "attached_files/shot.png",
	}
	c.PutUnboundUpload("acct-a", "lin-1", "https://tenant.example", "shot.png", "image/png", data, ref)

	// Different account or lineage must NOT hit.
	if _, ok := c.TakeUnboundUpload("acct-b", "lin-1", "https://tenant.example", "shot.png", "image/png", data); ok {
		t.Fatal("expected cross-account upload cache miss")
	}
	if _, ok := c.TakeUnboundUpload("acct-a", "lin-2", "https://tenant.example", "shot.png", "image/png", data); ok {
		t.Fatal("expected cross-lineage upload cache miss")
	}

	// Matching account pops once and preserves DataPlaneServerPath.
	got, ok := c.TakeUnboundUpload("acct-a", "lin-1", "https://tenant.example", "shot.png", "image/png", data)
	if !ok {
		t.Fatal("expected matching account upload cache hit")
	}
	if got.DataPlaneServerPath != "attached_files/shot.png" || !got.BoundOutOfBand {
		t.Fatalf("expected DataPlaneServerPath preserved & BoundOutOfBand=true, got %+v", got)
	}

	// Second pop must miss (single-use unbound pool).
	if _, ok := c.TakeUnboundUpload("acct-a", "lin-1", "https://tenant.example", "shot.png", "image/png", data); ok {
		t.Fatal("expected second pop from RequestCache to miss")
	}
}
