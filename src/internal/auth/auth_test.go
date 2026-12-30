package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

func makeFakeJWT(claims map[string]any) string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	b, _ := json.Marshal(claims)
	pl := base64.RawURLEncoding.EncodeToString(b)
	return hdr + "." + pl + ".sig"
}

func TestParseAuthValidAndForeign(t *testing.T) {
	cfg := config.Default()
	store := config.NewStore(cfg)
	p := NewProvider(store, nil, nil)

	jwt := makeFakeJWT(map[string]any{"email": "user@example.com", "exp": float64(time.Now().Add(time.Hour).Unix())})
	raw := fmt.Sprintf(`{"type":"awsquick","provider":"social","tenant_url":"https://tenant.example.aws.dev","access_token":"acc-1","refresh_token":"ref-1","id_token":%q,"idc_region":"us-east-1","client_id":"cid-1"}`, jwt)
	resp, err := p.ParseAuth(context.Background(), abi.AuthParseRequest{
		Provider: "awsquick",
		FileName: "awsquick-user.json",
		RawJSON:  []byte(raw),
	})
	if err != nil {
		t.Fatalf("ParseAuth error: %v", err)
	}
	if !resp.Handled {
		t.Fatalf("expected Handled=true")
	}
	if resp.Auth.Provider != "awsquick" || resp.Auth.Label != "user@example.com" {
		t.Fatalf("unexpected Auth: %+v", resp.Auth)
	}
	if _, leaked := resp.Auth.Metadata["access_token"]; leaked {
		t.Fatalf("Metadata must not contain raw tokens: %+v", resp.Auth.Metadata)
	}

	// Foreign credential returns Handled=false.
	foreign, err := p.ParseAuth(context.Background(), abi.AuthParseRequest{
		Provider: "awsquick",
		FileName: "codex-user.json",
		RawJSON:  []byte(`{"type":"codex","access_token":"xyz"}`),
	})
	if err != nil || foreign.Handled {
		t.Fatalf("expected foreign Handled=false, got %+v err=%v", foreign, err)
	}
}

func TestDiscoveryLoopbackOAuthAndRefreshSingleflight(t *testing.T) {
	var tokenCalls atomic.Int32
	idJWT := makeFakeJWT(map[string]any{"email": "quick@example.com", "exp": float64(time.Now().Add(time.Hour).Unix())})

	var tlsSrv *httptest.Server
	tlsSrv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/oidc/client/register":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"clientId":              "oidc-client-1",
				"clientSecret":          "oidc-secret-1",
				"clientSecretExpiresAt": time.Now().Add(24 * time.Hour).Unix(),
			})
		case "/oidc/token":
			n := tokenCalls.Add(1)
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			gt, _ := body["grantType"].(string)
			if gt == "refresh_token" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"accessToken":  fmt.Sprintf("acc-refreshed-%d", n),
					"refreshToken": fmt.Sprintf("ref-rotated-%d", n),
					"idToken":      idJWT,
					"expiresIn":    3600,
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"accessToken":  "acc-initial",
				"refreshToken": "ref-initial",
				"idToken":      idJWT,
				"expiresIn":    3600,
			})
		case "/integration/quick-work/user-info":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"actorArn":      "arn:aws:quicksight:us-east-1:111:user/u",
				"userAccountId": "ua-1",
				"identityId":    "id-1",
				"email":         "quick@example.com",
				"userRole":      "ADMIN",
			})
		case "/outpost/register":
			_ = json.NewEncoder(w).Encode(map[string]any{"outpostId": "outpost-test-1"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer tlsSrv.Close()

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.OAuthDiscoveryBaseURL = tlsSrv.URL + "/sn"
	cfg.OAuthOIDCBaseURL = tlsSrv.URL + "/oidc"
	cfg.TenantURL = tlsSrv.URL
	cfg.OutpostRegistrationURL = tlsSrv.URL + "/outpost/register"

	store := config.NewStore(cfg)
	mgr := NewManager(store, nil)
	defer mgr.Shutdown()
	p := NewProvider(store, mgr, nil)

	start, err := p.StartLogin(context.Background(), abi.AuthLoginStartRequest{Provider: "awsquick"})
	if err != nil {
		t.Fatalf("StartLogin failed: %v", err)
	}
	if !regexp.MustCompile(`^[A-Za-z0-9._-]+$`).MatchString(start.State) {
		t.Fatalf("state %q violates CPA ValidateOAuthState pattern", start.State)
	}
	u, err := url.Parse(start.URL)
	if err != nil {
		t.Fatalf("bad login URL %q: %v", start.URL, err)
	}
	qwSurface := u.Query().Get("qwSurface")
	// Format: desktop:<nonce>:<port>:<ver>
	var nonce string
	var port int
	var ver string
	if _, err := fmt.Sscanf(qwSurface, "desktop:%[^:]:%d:%s", &nonce, &port, &ver); err != nil {
		// Split cleanly instead of Sscanf since nonce/port are separated by :
		_ = err
	}
	parsedParts := regexp.MustCompile(`^desktop:([^:]+):([0-9]+):(.+)$`).FindStringSubmatch(qwSurface)
	if len(parsedParts) != 4 {
		t.Fatalf("unexpected qwSurface format: %q", qwSurface)
	}
	nonce = parsedParts[1]
	portStr := parsedParts[2]

	// Step 1: Simulate quick.aws.com/sn redirecting to local /callback with nonce, tenantUrl, idcRegion.
	httpNoRedirect := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	cbURL := fmt.Sprintf("http://127.0.0.1:%s/callback?nonce=%s&issuerUrl=%s&tenantUrl=%s&idcRegion=us-east-1",
		portStr, url.QueryEscape(nonce), url.QueryEscape("https://view.awsapps.com/start"), url.QueryEscape(tlsSrv.URL))
	resp1, err := httpNoRedirect.Get(cbURL)
	if err != nil {
		t.Fatalf("GET /callback failed: %v", err)
	}
	resp1.Body.Close()
	if resp1.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 from /callback, got %d", resp1.StatusCode)
	}
	loc, err := url.Parse(resp1.Header.Get("Location"))
	if err != nil {
		t.Fatalf("invalid redirect location: %v", err)
	}
	if loc.Query().Get("state") != start.State || loc.Query().Get("code_challenge_method") != "S256" {
		t.Fatalf("unexpected authorize params: %v", loc.RawQuery)
	}

	// Step 2: Simulate IDC redirecting back to http://127.0.0.1:<port>/?code=...&state=...
	resp2, err := httpNoRedirect.Get(fmt.Sprintf("http://127.0.0.1:%s/?code=auth-code-123&state=%s", portStr, url.QueryEscape(start.State)))
	if err != nil {
		t.Fatalf("GET / failed: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on code exchange callback, got %d", resp2.StatusCode)
	}

	poll, err := p.PollLogin(context.Background(), abi.AuthLoginPollRequest{
		Provider: "awsquick",
		State:    start.State,
	})
	if err != nil || poll.Status != abi.AuthLoginStatusSuccess {
		t.Fatalf("expected login success, got %+v err=%v", poll, err)
	}

	// Verify stored credential contains provider:"social", id_token, actor_arn, outpost_id.
	var stored Credential
	if err := json.Unmarshal(poll.Auth.StorageJSON, &stored); err != nil {
		t.Fatalf("unmarshal storage_json: %v", err)
	}
	if stored.Type != "awsquick" || stored.Provider != "social" || stored.OutpostID != "outpost-test-1" || stored.ActorARN == "" {
		t.Fatalf("unexpected stored credential: %+v", stored)
	}

	// Verify concurrent RefreshCredential with skipIfNewerInCache=true for the same AuthID calls /token once.
	beforeCalls := tokenCalls.Load()
	var wg sync.WaitGroup
	errs := make([]error, 5)
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, errs[idx] = mgr.RefreshCredential(context.Background(), poll.Auth.ID, stored, "", true)
		}(i)
	}
	wg.Wait()
	for i, e := range errs {
		if e != nil {
			t.Fatalf("refresh[%d] err: %v", i, e)
		}
	}
	if gotDelta := tokenCalls.Load() - beforeCalls; gotDelta != 1 {
		t.Fatalf("expected exactly 1 upstream /token refresh call under concurrency, got %d", gotDelta)
	}

	// Verify AuthRefresh with invalid refresh triggers abi.ErrorCodeUnauthorized on 401.
	badSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
	}))
	defer badSrv.Close()
	cfgBad := cfg
	cfgBad.OAuthOIDCBaseURL = badSrv.URL
	store.Set(cfgBad)
	_, err = p.RefreshAuth(context.Background(), abi.AuthRefreshRequest{
		AuthID:      "acct-bad",
		StorageJSON: poll.Auth.StorageJSON,
	})
	var abiErr *abi.Error
	if !errors.As(err, &abiErr) || abiErr.Code != abi.ErrorCodeUnauthorized {
		t.Fatalf("expected ErrorCodeUnauthorized on 400 invalid_grant, got %v", err)
	}
}

func TestNullIDTokenAndRealUserInfoShape(t *testing.T) {
	accJWT := makeFakeJWT(map[string]any{"sub": "ext-123", "exp": float64(time.Now().Add(time.Hour).Unix())})
	var qbsCalls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/oidc/token":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"accessToken":  accJWT,
				"refreshToken": "ref-real-1",
				"idToken":      nil,
				"expiresIn":    3600,
			})
		case "/integration/quick-work/user-info":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"userInfo": map[string]any{
					"userArn":      "arn:aws:quicksight:us-east-1:111122223333:user/default/real",
					"awsAccountId": "111122223333",
					"externalId":   "ext-123",
					"email":        "real@example.com",
					"displayName":  "realuser",
					"role":         "EXPLORER",
				},
			})
		case "/integration/quick-work/qbs-event":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["eventType"] == "listOutposts" {
				qbsCalls.Add(1)
				http.Error(w, "unexpected listOutposts call", http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"eventResponse": map[string]any{
					"searchAgentsResponse": map[string]any{"agentSummaries": []any{}},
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
	cfg.TenantURL = srv.URL
	store := config.NewStore(cfg)
	mgr := NewManager(store, nil)

	refreshed, err := mgr.RefreshCredential(context.Background(), "acct-real", Credential{
		Type:         "awsquick",
		Provider:     "social",
		ClientID:     "cid-1",
		TenantURL:    srv.URL,
		OIDCEndpoint: srv.URL + "/oidc",
		AccessToken:  "old-acc",
		IDToken:      "preserved-id-token",
		RefreshToken: "ref-0",
	}, "", false)
	if err != nil {
		t.Fatalf("RefreshCredential with idToken=null err: %v", err)
	}
	if qbsCalls.Load() != 0 {
		t.Fatalf("expected 0 listOutposts calls during auth refresh, got %d", qbsCalls.Load())
	}
	if refreshed.IDToken != "preserved-id-token" || refreshed.PreferredAIDPToken() != "preserved-id-token" {
		t.Fatalf("expected id_token preserved on null idToken refresh, got id=%q pref=%q", refreshed.IDToken, refreshed.PreferredAIDPToken())
	}
	if refreshed.AccessToken != accJWT || refreshed.OutpostID != "" || refreshed.UserAccountID != "111122223333" || refreshed.UserRole != "EXPLORER" {
		t.Fatalf("unexpected refreshed real-shape cred: %+v", refreshed)
	}
}

func TestDirectOIDCWebUIAndCPAFileCallback(t *testing.T) {
	var registerCalls, qbsCalls atomic.Int32
	var gotTokenClientID, gotTokenSecret, gotCodeVerifier string

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/oidc/client/register":
			registerCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"clientId":              "direct-cid-1",
				"clientSecret":          "direct-sec-1",
				"clientSecretExpiresAt": time.Now().Add(24 * time.Hour).Unix(),
			})
		case "/oidc/token":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			gotTokenClientID, _ = body["clientId"].(string)
			gotTokenSecret, _ = body["clientSecret"].(string)
			gotCodeVerifier, _ = body["codeVerifier"].(string)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"accessToken":  "direct-acc-1",
				"refreshToken": "direct-ref-1",
				"idToken":      nil,
				"expiresIn":    3600,
			})
		case "/integration/quick-work/user-info":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"userArn":      "arn:aws:quicksight:us-east-1:111122223333:user/default/webui",
				"awsAccountId": "111122223333",
				"externalId":   "ext-webui",
				"email":        "webui@example.com",
				"displayName":  "webui",
				"role":         "EXPLORER",
			})
		case "/integration/quick-work/qbs-event":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["eventType"] == "listOutposts" {
				qbsCalls.Add(1)
				http.Error(w, "unexpected listOutposts call", http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"eventResponse": map[string]any{
					"searchAgentsResponse": map[string]any{"agentSummaries": []any{}},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Case 1: Explicit oauth_mode = direct_oidc
	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.OAuthMode = "direct_oidc"
	cfg.OAuthOIDCBaseURL = srv.URL + "/oidc"
	cfg.TenantURL = srv.URL
	cfg.IssuerURL = "https://identitycenter.amazonaws.com/ssoins-test"

	store := config.NewStore(cfg)
	mgr := NewManager(store, nil)
	defer mgr.Shutdown()
	p := NewProvider(store, mgr, nil)

	authDir := t.TempDir()
	start, err := p.StartLogin(context.Background(), abi.AuthLoginStartRequest{
		Provider: "awsquick",
		Host:     abi.HostConfigSummary{AuthDir: authDir},
	})
	if err != nil {
		t.Fatalf("direct_oidc StartLogin failed: %v", err)
	}
	u, err := url.Parse(start.URL)
	if err != nil {
		t.Fatalf("parse login URL failed: %v", err)
	}
	if u.Path != "/oidc/authorize" || u.Query().Get("state") != start.State || u.Query().Get("client_id") != "direct-cid-1" {
		t.Fatalf("unexpected direct_oidc authorize URL: %s", start.URL)
	}
	if registerCalls.Load() != 1 {
		t.Fatalf("expected 1 register call after StartLogin, got %d", registerCalls.Load())
	}

	// Simulate CPA remote WebUI pasting redirect_url with ?code=...&state=... -> writes .oauth-awsquick-<state>.oauth
	cbPath := filepath.Join(authDir, fmt.Sprintf(".oauth-%s-%s.oauth", ProviderID, start.State))
	if err := os.WriteFile(cbPath, []byte(fmt.Sprintf(`{"code":"webui-code-1","state":%q}`, start.State)), 0o600); err != nil {
		t.Fatalf("write oauth callback file: %v", err)
	}
	pollResp, err := p.PollLogin(context.Background(), abi.AuthLoginPollRequest{
		Provider: "awsquick",
		State:    start.State,
		Host:     abi.HostConfigSummary{AuthDir: authDir},
	})
	if err != nil || pollResp.Status != abi.AuthLoginStatusSuccess {
		t.Fatalf("PollLogin failed: status=%s msg=%s err=%v", pollResp.Status, pollResp.Message, err)
	}
	if registerCalls.Load() != 1 {
		t.Fatalf("tryProcessCPAFileCallback must reuse registered client without re-registering; registerCalls=%d", registerCalls.Load())
	}
	if gotTokenClientID != "direct-cid-1" || gotTokenSecret != "direct-sec-1" || gotCodeVerifier == "" {
		t.Fatalf("unexpected token exchange params cid=%q sec=%q verifier=%q", gotTokenClientID, gotTokenSecret, gotCodeVerifier)
	}
	cred, ok, err := ParseRawCredential(pollResp.Auth.StorageJSON, pollResp.Auth.ID, cfg)
	if err != nil || !ok || cred.OutpostID != "" || cred.TenantURL != srv.URL || qbsCalls.Load() != 0 {
		t.Fatalf("unexpected parsed credential: ok=%v err=%v qbsCalls=%d cred=%+v", ok, err, qbsCalls.Load(), cred)
	}

	// Case 2: oauth_mode = auto with is_webui = true and tenant_url triggers direct OIDC automatically
	cfgAuto := config.Default()
	cfgAuto.AllowInsecureLocalTLS = true
	cfgAuto.OAuthMode = "auto"
	cfgAuto.OAuthOIDCBaseURL = srv.URL + "/oidc"
	cfgAuto.TenantURL = srv.URL
	storeAuto := config.NewStore(cfgAuto)
	mgrAuto := NewManager(storeAuto, nil)
	defer mgrAuto.Shutdown()
	pAuto := NewProvider(storeAuto, mgrAuto, nil)

	startAuto, err := pAuto.StartLogin(context.Background(), abi.AuthLoginStartRequest{
		Provider: "awsquick",
		Metadata: map[string]any{"is_webui": "true"},
	})
	if err != nil {
		t.Fatalf("auto+is_webui StartLogin failed: %v", err)
	}
	if !strings.Contains(startAuto.URL, "/oidc/authorize") {
		t.Fatalf("expected direct OIDC URL in auto+is_webui mode, got %s", startAuto.URL)
	}
}

func TestEnterpriseAndGatewayOAuthAndRefresh(t *testing.T) {
	idJWT := makeFakeJWT(map[string]any{
		"email":          "ent@corp.example.com",
		"aws_account_id": "123456789012",
		"exp":            float64(time.Now().Add(45 * time.Minute).Unix()),
	})
	var tokenGrantTypes []string
	var mu sync.Mutex
	var userInfoCalls atomic.Int32

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/oauth2/token":
			if !strings.Contains(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
				http.Error(w, "expected form encoding", http.StatusBadRequest)
				return
			}
			if err := r.ParseForm(); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			gt := r.Form.Get("grant_type")
			mu.Lock()
			tokenGrantTypes = append(tokenGrantTypes, gt)
			mu.Unlock()
			if gt == "authorization_code" {
				if r.Form.Get("client_id") != "ent-cid-1" || r.Form.Get("code") != "ent-code-1" || !strings.HasPrefix(r.Form.Get("redirect_uri"), "http://localhost:") || r.Form.Get("code_verifier") == "" {
					http.Error(w, "invalid code exchange params", http.StatusBadRequest)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token":  "ent-acc-1",
					"refresh_token": "ent-ref-1",
					"id_token":      idJWT,
					"expires_in":    3600,
				})
				return
			}
			if gt == "refresh_token" {
				if r.Form.Get("refresh_token") != "ent-ref-1" || r.Form.Get("client_id") != "ent-cid-1" {
					http.Error(w, "invalid refresh params", http.StatusBadRequest)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token": "ent-acc-2",
					"expires_in":   3600,
				})
				return
			}
			http.Error(w, "unsupported grant_type", http.StatusBadRequest)
		case "/integration/quick-work/user-info":
			userInfoCalls.Add(1)
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfg := config.Default()
	cfg.AllowInsecureLocalTLS = true
	cfg.OAuthProvider = "gateway"
	cfg.BuildStage = "beta"
	cfg.Region = "us-west-2"

	store := config.NewStore(cfg)
	mgr := NewManager(store, nil)
	defer mgr.Shutdown()
	p := NewProvider(store, mgr, nil)

	start, err := p.StartLogin(context.Background(), abi.AuthLoginStartRequest{Provider: "awsquick"})
	if err != nil {
		t.Fatalf("Gateway StartLogin failed: %v", err)
	}
	u, err := url.Parse(start.URL)
	if err != nil {
		t.Fatalf("parse gateway login URL: %v", err)
	}
	if u.Host != "us-west-2.spaceneedle-alpha.amazon.com" || u.Path != "/sn/start/app-integrations/quickwork-enterprise-login" {
		t.Fatalf("unexpected enterprise discovery URL: %s", start.URL)
	}
	parsedParts := regexp.MustCompile(`^desktop:([^:]+):([0-9]+):(.+)$`).FindStringSubmatch(u.Query().Get("qwSurface"))
	if len(parsedParts) != 4 {
		t.Fatalf("unexpected qwSurface: %q", u.Query().Get("qwSurface"))
	}
	nonce, portStr := parsedParts[1], parsedParts[2]

	httpNoRedirect := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	cbURL := fmt.Sprintf(
		"http://localhost:%s/callback?nonce=%s&authEndpoint=%s&tokenEndpoint=%s&clientId=ent-cid-1&clientSecret=ent-sec-1&tenantUrl=%s&awsAccountId=123456789012&region=us-west-2",
		portStr,
		url.QueryEscape(nonce),
		url.QueryEscape(srv.URL+"/oauth2/authorize"),
		url.QueryEscape(srv.URL+"/oauth2/token"),
		url.QueryEscape(srv.URL),
	)
	resp1, err := httpNoRedirect.Get(cbURL)
	if err != nil {
		t.Fatalf("GET /callback failed: %v", err)
	}
	resp1.Body.Close()
	if resp1.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 from /callback, got %d", resp1.StatusCode)
	}
	loc, err := url.Parse(resp1.Header.Get("Location"))
	if err != nil || loc.Query().Get("scope") != "openid profile email" || loc.Query().Get("access_type") != "offline" || !strings.HasPrefix(loc.Query().Get("redirect_uri"), "http://localhost:") {
		t.Fatalf("unexpected enterprise authorize redirect: %q err=%v", resp1.Header.Get("Location"), err)
	}

	resp2, err := httpNoRedirect.Get(fmt.Sprintf("http://localhost:%s/index.html?code=ent-code-1&state=%s", portStr, url.QueryEscape(start.State)))
	if err != nil {
		t.Fatalf("GET /index.html failed: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on enterprise code callback, got %d", resp2.StatusCode)
	}

	poll, err := p.PollLogin(context.Background(), abi.AuthLoginPollRequest{
		Provider: "awsquick",
		State:    start.State,
	})
	if err != nil || poll.Status != abi.AuthLoginStatusSuccess {
		t.Fatalf("expected gateway login success, got %+v err=%v", poll, err)
	}

	cred, ok, err := ParseRawCredential(poll.Auth.StorageJSON, poll.Auth.ID, cfg)
	if err != nil || !ok {
		t.Fatalf("parse gateway cred failed: ok=%v err=%v", ok, err)
	}
	if cred.Provider != "gateway" || !cred.IsGateway() || !cred.IsEnterpriseDiscovery() || cred.EffectiveWSPath(cfg) != config.DefaultGatewayWSPath || cred.EffectiveAWSAccountID() != "123456789012" {
		t.Fatalf("unexpected gateway credential: %+v", cred)
	}

	refreshed, err := mgr.RefreshCredential(context.Background(), poll.Auth.ID, cred, "", false)
	if err != nil {
		t.Fatalf("gateway RefreshCredential failed: %v", err)
	}
	if refreshed.AccessToken != "ent-acc-2" || refreshed.IDToken != idJWT || refreshed.RefreshToken != "ent-ref-1" {
		t.Fatalf("expected gateway refresh to preserve id_token & refresh_token, got %+v", refreshed)
	}
	if userInfoCalls.Load() != 0 {
		t.Fatalf("expected 0 /user-info calls for gateway provider, got %d", userInfoCalls.Load())
	}
	mu.Lock()
	gotGrants := append([]string(nil), tokenGrantTypes...)
	mu.Unlock()
	if len(gotGrants) != 2 || gotGrants[0] != "authorization_code" || gotGrants[1] != "refresh_token" {
		t.Fatalf("unexpected form grant types: %v", gotGrants)
	}
}

func TestPhaseAAndBOAuthCallbackSecurityAndPreferNewerCache(t *testing.T) {
	cfg := config.Default()
	store := config.NewStore(cfg)
	mgr := NewManager(store, nil)
	defer mgr.Shutdown()
	p := NewProvider(store, mgr, nil)

	start, err := p.StartLogin(context.Background(), abi.AuthLoginStartRequest{Provider: "awsquick"})
	if err != nil {
		t.Fatalf("StartLogin failed: %v", err)
	}
	u, _ := url.Parse(start.URL)
	parts := regexp.MustCompile(`^desktop:([^:]+):([0-9]+):(.+)$`).FindStringSubmatch(u.Query().Get("qwSurface"))
	if len(parts) != 4 {
		t.Fatalf("unexpected qwSurface: %q", u.Query().Get("qwSurface"))
	}
	nonce, portStr := parts[1], parts[2]
	noRedir := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	// 1. Missing nonce MUST be rejected (CSRF protection).
	r1, err := noRedir.Get(fmt.Sprintf("http://127.0.0.1:%s/callback?tenantUrl=https://cell001.dp.appintegrations.us-east-1.prod.plato.ai.aws.dev", portStr))
	if err != nil {
		t.Fatalf("GET missing nonce err: %v", err)
	}
	r1.Body.Close()
	if r1.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on missing nonce, got %d", r1.StatusCode)
	}

	// 2. Invalid idcRegion injection MUST be rejected.
	r2, err := noRedir.Get(fmt.Sprintf("http://127.0.0.1:%s/callback?nonce=%s&idcRegion=%s", portStr, url.QueryEscape(nonce), url.QueryEscape("evil.com#")))
	if err != nil {
		t.Fatalf("GET invalid region err: %v", err)
	}
	r2.Body.Close()
	if r2.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid idcRegion, got %d", r2.StatusCode)
	}

	// 3. Social session attacked with enterprise authEndpoint/tokenEndpoint + attacker tenantUrl MUST NOT redirect to attacker!
	r3, err := noRedir.Get(fmt.Sprintf("http://127.0.0.1:%s/callback?nonce=%s&authEndpoint=%s&tokenEndpoint=%s&clientId=x&tenantUrl=%s&idcRegion=us-east-1",
		portStr,
		url.QueryEscape(nonce),
		url.QueryEscape("https://evil.example/auth"),
		url.QueryEscape("https://evil.example/token"),
		url.QueryEscape("https://evil.example"),
	))
	if err != nil {
		t.Fatalf("GET hijack attempt err: %v", err)
	}
	r3.Body.Close()
	if r3.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting non-AWS tenantUrl and social->enterprise hijack, got %d loc=%q", r3.StatusCode, r3.Header.Get("Location"))
	}

	// 4. PreferNewerCached must NOT overwrite a newer on-disk credential.
	now := time.Now().UTC()
	olderCached := Credential{AccessToken: "old-cached", LastRefresh: now.Add(-10 * time.Minute), ExpiresAt: now.Add(30 * time.Minute)}
	newerDisk := Credential{AccessToken: "new-disk", LastRefresh: now.Add(-1 * time.Minute), ExpiresAt: now.Add(55 * time.Minute)}
	mgr.setCachedCred("acct-cache-order", olderCached)
	if chosen, usedCache := mgr.PreferNewerCached("acct-cache-order", newerDisk, now); usedCache || chosen.AccessToken != "new-disk" {
		t.Fatalf("expected newer on-disk credential preserved, got usedCache=%v token=%q", usedCache, chosen.AccessToken)
	}

	// 5. extractAgentCapabilitiesAndSkills preserves WEB_SEARCH:false instead of wiping to [].
	caps, skills := extractAgentCapabilitiesAndSkills(map[string]any{
		"configuration": map[string]any{
			"capabilities": []any{map[string]any{"id": "WEB_SEARCH", "enabled": false}},
			"skillIds":     []any{"sk-1"},
		},
	})
	if len(caps) != 1 || len(skills) != 1 || skills[0] != "sk-1" {
		t.Fatalf("expected capabilities and skillIds preserved, got caps=%+v skills=%+v", caps, skills)
	}
}

func TestV057CredentialIsolationRefreshRecencyAndQuiesceResume(t *testing.T) {
	cfg := config.Default()

	// 1. ParseRawCredential must NOT hijack foreign OAuth JSON without "type" (e.g. Kiro / Amazon Q).
	foreignJSON := []byte(`{"idc_region":"us-east-1","token_endpoint":"https://oidc.us-east-1.amazonaws.com/token","access_token":"foreign-atk","refresh_token":"foreign-rtk"}`)
	if _, ok, err := ParseRawCredential(foreignJSON, "kiro-user.json", cfg); err != nil || ok {
		t.Fatalf("expected foreign OAuth JSON rejected (ok=false), got ok=%v err=%v", ok, err)
	}
	// Minimal quickwork/aws-quick typed credentials still parse cleanly.
	quickAliasJSON := []byte(`{"type":"aws-quick","access_token":"q-atk"}`)
	if _, ok, err := ParseRawCredential(quickAliasJSON, "alias.json", cfg); err != nil || !ok {
		t.Fatalf("expected type=aws-quick credential accepted, got ok=%v err=%v", ok, err)
	}

	// 2. classifyRefreshResponse maps 400 slow_down -> 429 transient rate limit, and 403 -> Forbidden (not 401 lockout).
	if _, err := classifyRefreshResponse(http.StatusBadRequest, []byte(`{"error":"slow_down"}`), nil); err == nil || abi.AsError(err).Code != abi.ErrorCodeTransientRateLimit {
		t.Fatalf("expected 400 slow_down -> transient_rate_limit, got %v", err)
	}
	if _, err := classifyRefreshResponse(http.StatusForbidden, []byte(`{"message":"waf blocked"}`), nil); err == nil || abi.AsError(err).Code != abi.ErrorCodeForbidden {
		t.Fatalf("expected 403 -> forbidden (not 401), got %v", err)
	}

	// 3. RefreshCredential(skipIfNewerInCache=true) must NOT return an OLDER cached token on 401.
	var refreshCalls int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		refreshCalls++
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"accessToken":  "brand-new-atk",
			"refreshToken": "brand-new-rtk",
			"expiresIn":    3600,
		})
	}))
	defer srv.Close()
	cfgLocal := config.Default()
	cfgLocal.AllowInsecureLocalTLS = true
	mgr := NewManager(config.NewStore(cfgLocal), nil)
	defer mgr.Shutdown()

	now := time.Now().UTC()
	mgr.setCachedCred("acct-recency", Credential{
		AccessToken:  "old-revoked-atk",
		RefreshToken: "old-rtk",
		LastRefresh:  now.Add(-15 * time.Minute),
		ExpiresAt:    now.Add(45 * time.Minute),
	})
	newerCred := Credential{
		Type:         ProviderID,
		Provider:     "social",
		ClientID:     "cid-1",
		OIDCEndpoint: srv.URL,
		AccessToken:  "newer-rotated-atk",
		RefreshToken: "newer-rtk",
		LastRefresh:  now.Add(-2 * time.Minute),
		ExpiresAt:    now.Add(58 * time.Minute),
	}
	refreshed, err := mgr.RefreshCredential(context.Background(), "acct-recency", newerCred, "", true)
	if err != nil {
		t.Fatalf("RefreshCredential err: %v", err)
	}
	if refreshCalls != 1 || refreshed.AccessToken != "brand-new-atk" {
		t.Fatalf("expected real refresh instead of older cached token, calls=%d atk=%q", refreshCalls, refreshed.AccessToken)
	}

	// 4. Manager.Quiesce must NOT cancel bgCtx so Quiesce -> Resume continues working.
	if err := mgr.Quiesce(context.Background()); err != nil {
		t.Fatalf("Quiesce err: %v", err)
	}
	if mgr.bgCtx.Err() != nil {
		t.Fatalf("Manager.Quiesce permanently canceled bgCtx: %v", mgr.bgCtx.Err())
	}

	// 5. ToAuthData must NOT leak proxy password in Metadata and must distinguish Enterprise vs Social filenames.
	entCred := Credential{
		Type:        ProviderID,
		Provider:    "enterprise",
		Email:       "dev@example.com",
		ProxyURL:    "http://alice:s3cr3t@proxy.local:8080",
		AccessToken: "tok",
	}
	ad, err := entCred.ToAuthData("", "")
	if err != nil {
		t.Fatalf("ToAuthData err: %v", err)
	}
	if !strings.Contains(ad.ID, "enterprise") {
		t.Fatalf("expected enterprise provider in filename to prevent social collision, got %q", ad.ID)
	}
	if rawProxy, exists := ad.Metadata["proxy_url"]; exists && strings.Contains(fmt.Sprint(rawProxy), "s3cr3t") {
		t.Fatalf("ToAuthData leaked proxy password into Metadata: %v", rawProxy)
	}
}
