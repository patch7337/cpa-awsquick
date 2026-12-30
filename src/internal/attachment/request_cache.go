package attachment

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"sync"

	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
)

// RequestCache memoizes external URL fetches and unbound attachment uploads within a single
// turn request. Uploads are strictly scoped by account identity + lineage + tenant URL and
// popped once (TakeUnboundUpload) so rotated threads or distinct duplicate slots never share
// an already-bound AttachmentID.
type RequestCache struct {
	mu      sync.Mutex
	fetched map[string]transport.SafeFetchedResource
	uploads map[string][]AttachmentRef
}

func NewRequestCache() *RequestCache {
	return &RequestCache{
		fetched: make(map[string]transport.SafeFetchedResource),
		uploads: make(map[string][]AttachmentRef),
	}
}

func fetchCacheKey(rawURL, expectedMediaType string) string {
	return strings.TrimSpace(rawURL) + "\x00" + strings.ToLower(strings.TrimSpace(expectedMediaType))
}

func uploadCacheKey(authID, lineageKey, tenantURL, filename, contentType string, data []byte) string {
	sum := sha256.Sum256(data)
	return strings.TrimSpace(authID) + "\x00" +
		strings.TrimSpace(lineageKey) + "\x00" +
		strings.TrimRight(strings.ToLower(strings.TrimSpace(tenantURL)), "/") + "\x00" +
		hex.EncodeToString(sum[:]) + "\x00" +
		strings.ToLower(strings.TrimSpace(contentType)) + "\x00" +
		strings.TrimSpace(filename)
}

func (c *RequestCache) GetFetchedURL(rawURL, expectedMediaType string) (transport.SafeFetchedResource, bool) {
	if c == nil || strings.TrimSpace(rawURL) == "" {
		return transport.SafeFetchedResource{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.fetched[fetchCacheKey(rawURL, expectedMediaType)]
	return v, ok
}

func (c *RequestCache) PutFetchedURL(rawURL, expectedMediaType string, val transport.SafeFetchedResource) {
	if c == nil || strings.TrimSpace(rawURL) == "" || len(val.Data) == 0 {
		return
	}
	c.mu.Lock()
	c.fetched[fetchCacheKey(rawURL, expectedMediaType)] = val
	c.mu.Unlock()
}

// TakeUnboundUpload pops one unbound AttachmentRef matching the account-scoped key.
// Popping ensures a single AttachmentID is never reused across distinct thread bindings
// or duplicate attachment slots.
func (c *RequestCache) TakeUnboundUpload(authID, lineageKey, tenantURL, filename, contentType string, data []byte) (AttachmentRef, bool) {
	if c == nil || len(data) == 0 {
		return AttachmentRef{}, false
	}
	key := uploadCacheKey(authID, lineageKey, tenantURL, filename, contentType, data)
	c.mu.Lock()
	defer c.mu.Unlock()
	list := c.uploads[key]
	if len(list) == 0 {
		return AttachmentRef{}, false
	}
	ref := list[len(list)-1]
	list = list[:len(list)-1]
	if len(list) == 0 {
		delete(c.uploads, key)
	} else {
		c.uploads[key] = list
	}
	return ref, true
}

// PutUnboundUpload stores an unbound upload result (preserving DataPlaneServerPath when present).
func (c *RequestCache) PutUnboundUpload(authID, lineageKey, tenantURL, filename, contentType string, data []byte, ref AttachmentRef) {
	if c == nil || len(data) == 0 || strings.TrimSpace(ref.AttachmentID) == "" {
		return
	}
	stored := ref
	if stored.Path != "" && stored.DataPlaneServerPath == "" {
		stored.DataPlaneServerPath = stored.Path
	}
	stored.Path = stored.DataPlaneServerPath
	stored.BoundOutOfBand = stored.DataPlaneServerPath != ""
	key := uploadCacheKey(authID, lineageKey, tenantURL, filename, contentType, data)
	c.mu.Lock()
	c.uploads[key] = append(c.uploads[key], stored)
	c.mu.Unlock()
}
