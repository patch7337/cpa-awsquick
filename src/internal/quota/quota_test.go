package quota

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func TestDescribeFetchAndErrors(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/integration/quick-work/qbs-event" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") == "Bearer expired" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"eventResponse": map[string]any{
				"invokeAgentResponse": map[string]any{
					"api_response": map[string]any{
						"statusCode": 200,
						"body": map[string]any{
							"subscription": map[string]any{
								"subscription_type": "PRO_SOCIAL",
							},
							"monthly": map[string]any{
								"used":     25.0,
								"limit":    100.0,
								"reset_at": "2026-12-01T00:00:00Z",
							},
							"overage_monthly": map[string]any{
								"used":  0.0,
								"limit": 50.0,
							},
						},
					},
				},
			},
		})
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	store := config.NewStore(cfg)
	prov := NewProvider(store, nil)

	desc, err := prov.DescribeQuota(context.Background(), abi.QuotaDescribeRequest{})
	if err != nil || desc.SupportsReset || desc.DisplayName != "Amazon Quick" || len(desc.SupportedProviders) != 1 || desc.SupportedProviders[0] != "awsquick" {
		t.Fatalf("unexpected DescribeQuota: %+v err=%v", desc, err)
	}

	storageOK, _ := json.Marshal(auth.Credential{
		Type:        "awsquick",
		Provider:    "social",
		TenantURL:   srv.URL,
		AccessToken: "valid-tok",
		ExpiresAt:   time.Now().Add(time.Hour),
	})
	res, err := prov.FetchQuota(context.Background(), abi.QuotaFetchRequest{
		AuthID:      "acct-1",
		Provider:    "awsquick",
		StorageJSON: storageOK,
	})
	if err != nil {
		t.Fatalf("FetchQuota err: %v", err)
	}
	if res.Subscription == nil || res.Subscription.Plan != "PRO_SOCIAL" {
		t.Fatalf("unexpected subscription: %+v", res.Subscription)
	}
	if len(res.Groups) != 2 || res.Groups[0].Buckets[0].RemainingFraction != 0.75 {
		t.Fatalf("unexpected groups/remaining fraction: %+v", res.Groups)
	}

	storage401, _ := json.Marshal(auth.Credential{
		Type:        "awsquick",
		Provider:    "social",
		TenantURL:   srv.URL,
		AccessToken: "expired",
		ExpiresAt:   time.Now().Add(time.Hour),
	})
	_, err401 := prov.FetchQuota(context.Background(), abi.QuotaFetchRequest{
		AuthID:      "acct-2",
		Provider:    "awsquick",
		StorageJSON: storage401,
	})
	var abiErr *abi.Error
	if !errors.As(err401, &abiErr) || abiErr.Code != abi.ErrorCodeUnauthorized {
		t.Fatalf("expected ErrorCodeUnauthorized on 401 without refresh, got %v", err401)
	}
}

func TestStringifiedInvokeAgentResponseWithUnixResetAndSession(t *testing.T) {
	innerBody := `{"session":{"used":5,"limit":100},"monthly":{"used":120,"limit":600,"resets_at":1796083200},"overage_monthly":null,"subscription":{"subscription_type":"QUICK_LITE_FREE_TRIAL"}}`
	invokeRespBytes, _ := json.Marshal(map[string]any{
		"type":   "api_response",
		"status": 200,
		"body":   innerBody,
	})

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"eventResponse": map[string]any{
				"invokeAgentResponse": string(invokeRespBytes),
			},
		})
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	prov := NewProvider(config.NewStore(cfg), nil)

	storage, _ := json.Marshal(auth.Credential{
		Type:        "awsquick",
		Provider:    "social",
		TenantURL:   srv.URL,
		AccessToken: "valid-tok",
		ExpiresAt:   time.Now().Add(time.Hour),
	})
	res, err := prov.FetchQuota(context.Background(), abi.QuotaFetchRequest{
		AuthID:      "acct-real-shape",
		Provider:    "awsquick",
		StorageJSON: storage,
	})
	if err != nil {
		t.Fatalf("FetchQuota real shape err: %v", err)
	}
	if res.Subscription == nil || res.Subscription.Plan != "QUICK_LITE_FREE_TRIAL" {
		t.Fatalf("unexpected subscription: %+v", res.Subscription)
	}
	if len(res.Groups) != 2 || res.Groups[0].Buckets[0].Window != "session" || res.Groups[1].Buckets[0].ResetTime == "" {
		t.Fatalf("unexpected real-shape quota groups: %+v", res.Groups)
	}
}

func TestGatewayRPCQuotaAndNoOutpostParamWhenEmpty(t *testing.T) {
	var gotPath, gotInnerPath, gotOutpost, gotAuth string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotInnerPath = r.URL.Query().Get("innerPath")
		gotOutpost = r.URL.Query().Get("outpostId")
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"subscription": map[string]any{"subscription_type": "ENTERPRISE_GATEWAY"},
			"monthly":      map[string]any{"used": 10.0, "limit": 200.0},
		})
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	prov := NewProvider(config.NewStore(cfg), nil)

	storage, _ := json.Marshal(auth.Credential{
		Type:         "awsquick",
		Provider:     "gateway",
		TenantURL:    srv.URL,
		AWSAccountID: "123456789012",
		IDToken:      "gw-jwt",
		ExpiresAt:    time.Now().Add(time.Hour),
	})
	res, err := prov.FetchQuota(context.Background(), abi.QuotaFetchRequest{
		AuthID:      "acct-gw",
		Provider:    "awsquick",
		StorageJSON: storage,
	})
	if err != nil {
		t.Fatalf("Gateway FetchQuota err: %v", err)
	}
	if gotPath != "/accounts/123456789012/invocations/rpc" || gotInnerPath != "profile/usage" || gotOutpost != "" || gotAuth != "Bearer gw-jwt" {
		t.Fatalf("unexpected Gateway quota HTTP request: path=%q inner=%q outpost=%q auth=%q", gotPath, gotInnerPath, gotOutpost, gotAuth)
	}
	if res.Subscription == nil || res.Subscription.Plan != "ENTERPRISE_GATEWAY" || len(res.Groups) != 1 || res.Groups[0].Buckets[0].RemainingFraction != 0.95 {
		t.Fatalf("unexpected Gateway quota result: %+v", res)
	}
}

func TestPhaseBQuotaInner401RefreshAndMillisReset(t *testing.T) {
	calls := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/oidc/token":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"accessToken":  "fresh-quota-tok",
				"refreshToken": "fresh-ref-tok",
				"expiresIn":    3600,
			})
		case "/integration/quick-work/qbs-event":
			calls++
			if r.Header.Get("Authorization") != "Bearer fresh-quota-tok" {
				// HTTP 200 wrapper carrying embedded statusCode 401.
				_ = json.NewEncoder(w).Encode(map[string]any{
					"eventResponse": map[string]any{
						"invokeAgentResponse": map[string]any{
							"api_response": map[string]any{
								"statusCode": 401,
								"body":       `{"error":"token expired"}`,
							},
						},
					},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"eventResponse": map[string]any{
					"invokeAgentResponse": map[string]any{
						"api_response": map[string]any{
							"statusCode": 200,
							"body": map[string]any{
								"subscription": map[string]any{"subscription_type": "PRO_SOCIAL"},
								"monthly": map[string]any{
									"used":      10.0,
									"limit":     100.0,
									"resets_at": float64(1760000000000), // Unix ms (2025-10-09)
								},
							},
						},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.OAuthOIDCBaseURL = srv.URL + "/oidc"
	cfg.AutoProvisionAgent = false
	cfg.ChatAgentName = ""
	store := config.NewStore(cfg)
	mgr := auth.NewManager(store, nil)
	defer mgr.Shutdown()
	prov := NewProvider(store, mgr)

	storage, _ := json.Marshal(auth.Credential{
		Type:         "awsquick",
		Provider:     "social",
		ClientID:     "cid-q",
		TenantURL:    srv.URL,
		OIDCEndpoint: srv.URL + "/oidc",
		AccessToken:  "stale-tok",
		RefreshToken: "ref-tok",
		ExpiresAt:    time.Now().Add(time.Hour),
	})
	res, err := prov.FetchQuota(context.Background(), abi.QuotaFetchRequest{
		AuthID:      "acct-inner-401",
		Provider:    "awsquick",
		StorageJSON: storage,
	})
	if err != nil {
		t.Fatalf("expected inner-401 refresh recovery to succeed, got %v", err)
	}
	if calls != 2 {
		t.Fatalf("expected 2 qbs-event calls (initial inner 401 + refreshed retry), got %d", calls)
	}
	if len(res.Groups) != 1 || res.Groups[0].Buckets[0].ResetTime != "2025-10-09T08:53:20Z" {
		t.Fatalf("expected millisecond reset timestamp decoded cleanly, got %+v", res.Groups)
	}

	// v0.5.7: limit == 0 (unlimited / omitted cap) must NOT emit a 0.0 RemainingFraction exhausted bucket.
	unlim := mapUsageBodyToQuota(map[string]any{
		"session": map[string]any{"used": 12.0, "limit": 0.0},
		"monthly": map[string]any{"used": 50.0, "limit": 0.0},
	})
	if len(unlim.Groups) != 0 {
		t.Fatalf("expected limit==0 buckets omitted instead of falsely reporting RemainingFraction=0, got %+v", unlim.Groups)
	}

	// v0.7.6: top-level `subscription` must survive unwrapping nested `usage` envelope.
	nested := mapUsageBodyToQuota(map[string]any{
		"subscription": map[string]any{"subscription_type": "PRO", "tier_id": "tier-pro"},
		"usage": map[string]any{
			"session": map[string]any{"used": 10.0, "limit": 100.0},
		},
	})
	if nested.Subscription == nil || nested.Subscription.Plan != "PRO" || nested.Subscription.TierID != "tier-pro" {
		t.Fatalf("expected top-level subscription preserved after unwrapping usage envelope, got %+v", nested.Subscription)
	}
	if len(nested.Groups) != 1 {
		t.Fatalf("expected unwrapped session quota bucket, got %+v", nested.Groups)
	}
}
