package auth

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestV091PatchAuthDataRFC3339NanoAndSocialGatewayTenantIsolation(t *testing.T) {
	exp := time.Date(2026, 12, 25, 10, 20, 30, 123456789, time.UTC)
	lr := time.Date(2026, 12, 25, 9, 0, 0, 987654321, time.UTC)
	cred := Credential{
		AccessToken:  "tok-access-placeholder",
		RefreshToken: "tok-refresh-placeholder",
		ExpiresAt:    exp,
		LastRefresh:  lr,
		Provider:     "social_gateway",
		ProxyURL:     "http://127.0.0.1:8888",
	}
	ad, err := PatchAuthData("acct-1.json", []byte(`{"access_token":"old","proxy_url":"http://127.0.0.1:8888"}`), nil, nil, cred, true)
	if err != nil {
		t.Fatalf("PatchAuthData err: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(ad.StorageJSON, &m); err != nil {
		t.Fatalf("unmarshal StorageJSON: %v", err)
	}
	if m["expires_at"] != exp.Format(time.RFC3339Nano) {
		t.Fatalf("expires_at = %v, want %s", m["expires_at"], exp.Format(time.RFC3339Nano))
	}
	if m["last_refresh"] != lr.Format(time.RFC3339Nano) {
		t.Fatalf("last_refresh = %v, want %s", m["last_refresh"], lr.Format(time.RFC3339Nano))
	}
	if m["proxy_url"] != "http://127.0.0.1:8888" {
		t.Fatalf("expected disk proxy_url preserved when set on cred, got %v", m["proxy_url"])
	}
	if _, leaked := m["tenant_url"]; leaked && strings.TrimSpace(m["tenant_url"].(string)) != "" {
		t.Fatalf("unexpected tenant_url baked into storage JSON: %v", m["tenant_url"])
	}
	// Empty ProxyURL clears stale proxy_url from StorageJSON.
	cred.ProxyURL = ""
	cleared, err := PatchAuthData("acct-1.json", ad.StorageJSON, nil, nil, cred, false)
	if err != nil {
		t.Fatalf("PatchAuthData clear err: %v", err)
	}
	var mCleared map[string]any
	if err := json.Unmarshal(cleared.StorageJSON, &mCleared); err != nil {
		t.Fatalf("unmarshal cleared StorageJSON: %v", err)
	}
	if _, exists := mCleared["proxy_url"]; exists {
		t.Fatalf("expected empty ProxyURL to clear stale proxy_url, got %v", mCleared["proxy_url"])
	}
}
