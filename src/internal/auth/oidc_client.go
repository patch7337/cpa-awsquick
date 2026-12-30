package auth

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
)

type oidcRegisterResponse struct {
	ClientID              string
	ClientSecret          string
	ClientSecretExpiresAt int64
}

func (m *Manager) registerOIDCClient(
	ctx context.Context,
	cfg config.Config,
	proxyURL, oidcBase, redirectURI, issuerURL, scope string,
) (oidcRegisterResponse, error) {
	if strings.TrimSpace(scope) == "" {
		scope = config.DefaultSocialScope
	}
	bodyMap := map[string]any{
		"clientName":   oidcClientName,
		"clientType":   "public",
		"scopes":       []string{scope},
		"grantTypes":   []string{"authorization_code", "refresh_token"},
		"redirectUris": []string{redirectURI},
	}
	if strings.TrimSpace(issuerURL) != "" {
		bodyMap["issuerUrl"] = strings.TrimSpace(issuerURL)
	}
	status, raw, err := m.doOIDCJSON(ctx, cfg, proxyURL, strings.TrimRight(oidcBase, "/")+"/client/register", bodyMap)
	if err != nil {
		return oidcRegisterResponse{}, err
	}
	if status < 200 || status >= 300 {
		return oidcRegisterResponse{}, fmt.Errorf("status %d: %s", status, truncateErrBody(raw))
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return oidcRegisterResponse{}, err
	}
	cid := firstString(obj, "clientId", "client_id")
	if cid == "" {
		return oidcRegisterResponse{}, fmt.Errorf("oidc client registration missing clientId")
	}
	return oidcRegisterResponse{
		ClientID:              cid,
		ClientSecret:          firstString(obj, "clientSecret", "client_secret"),
		ClientSecretExpiresAt: firstInt64(obj, "clientSecretExpiresAt", "client_secret_expires_at"),
	}, nil
}

type oidcTokenResponse struct {
	AccessToken  string
	RefreshToken string
	IDToken      string
	ExpiresIn    int64
}

func (m *Manager) exchangeCode(
	ctx context.Context,
	cfg config.Config,
	proxyURL, oidcBase, clientID, clientSecret, code, redirectURI, codeVerifier string,
) (oidcTokenResponse, error) {
	bodyMap := map[string]any{
		"clientId":     clientID,
		"clientSecret": clientSecret,
		"grantType":    "authorization_code",
		"code":         code,
		"redirectUri":  redirectURI,
		"codeVerifier": codeVerifier,
	}
	status, raw, err := m.doOIDCJSON(ctx, cfg, proxyURL, strings.TrimRight(oidcBase, "/")+"/token", bodyMap)
	if err != nil {
		return oidcTokenResponse{}, err
	}
	if status < 200 || status >= 300 {
		return oidcTokenResponse{}, fmt.Errorf("status %d: %s", status, truncateErrBody(raw))
	}
	return parseOIDCTokenResponse(raw)
}

func (m *Manager) exchangeCodeForm(
	ctx context.Context,
	cfg config.Config,
	proxyURL, tokenEndpoint, clientID, clientSecret, code, redirectURI, codeVerifier string,
) (oidcTokenResponse, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("client_id", clientID)
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)
	form.Set("code_verifier", codeVerifier)
	if strings.TrimSpace(clientSecret) != "" {
		form.Set("client_secret", clientSecret)
	}
	status, raw, err := m.doOIDCForm(ctx, cfg, proxyURL, tokenEndpoint, form)
	if err != nil {
		return oidcTokenResponse{}, err
	}
	if status < 200 || status >= 300 {
		return oidcTokenResponse{}, fmt.Errorf("status %d: %s", status, truncateErrBody(raw))
	}
	return parseOIDCTokenResponse(raw)
}

func (m *Manager) refreshOIDCToken(
	ctx context.Context,
	cfg config.Config,
	proxyURL, oidcBase, clientID, clientSecret, refreshToken string,
) (oidcTokenResponse, error) {
	bodyMap := map[string]any{
		"clientId":     clientID,
		"clientSecret": clientSecret,
		"grantType":    "refresh_token",
		"refreshToken": refreshToken,
	}
	status, raw, err := m.doOIDCJSON(ctx, cfg, proxyURL, strings.TrimRight(oidcBase, "/")+"/token", bodyMap)
	return classifyRefreshResponse(status, raw, err)
}

func (m *Manager) refreshFormToken(
	ctx context.Context,
	cfg config.Config,
	proxyURL, tokenEndpoint, clientID, clientSecret, refreshToken string,
) (oidcTokenResponse, error) {
	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("client_id", clientID)
	form.Set("refresh_token", refreshToken)
	if strings.TrimSpace(clientSecret) != "" {
		form.Set("client_secret", clientSecret)
	}
	status, raw, err := m.doOIDCForm(ctx, cfg, proxyURL, tokenEndpoint, form)
	return classifyRefreshResponse(status, raw, err)
}

func classifyRefreshResponse(status int, raw []byte, err error) (oidcTokenResponse, error) {
	if err != nil {
		return oidcTokenResponse{}, abi.NewError(abi.ErrorCodeTransientTransport, "oidc refresh transport error: "+err.Error(), http.StatusBadGateway)
	}
	if status == http.StatusTooManyRequests {
		return oidcTokenResponse{}, abi.NewError(abi.ErrorCodeTransientRateLimit, "oidc refresh rate limited: "+truncateErrBody(raw), status)
	}
	if status == http.StatusUnauthorized {
		return oidcTokenResponse{}, abi.NewError(abi.ErrorCodeUnauthorized, "oidc refresh rejected: "+truncateErrBody(raw), http.StatusUnauthorized)
	}
	if status == http.StatusBadRequest {
		lc := strings.ToLower(string(raw))
		if strings.Contains(lc, "slow_down") || strings.Contains(lc, "slowdown") || strings.Contains(lc, "throttl") || strings.Contains(lc, "rate_limit") {
			return oidcTokenResponse{}, abi.NewError(abi.ErrorCodeTransientRateLimit, "oidc refresh rate limited: "+truncateErrBody(raw), http.StatusTooManyRequests)
		}
		return oidcTokenResponse{}, abi.NewError(abi.ErrorCodeUnauthorized, "oidc refresh rejected: "+truncateErrBody(raw), http.StatusUnauthorized)
	}
	if status == http.StatusForbidden {
		return oidcTokenResponse{}, abi.NewError(abi.ErrorCodeForbidden, "oidc refresh forbidden: "+truncateErrBody(raw), http.StatusForbidden)
	}
	if status < 200 || status >= 300 {
		return oidcTokenResponse{}, abi.NewError(abi.ErrorCodeTransientTransport, fmt.Sprintf("oidc refresh status %d: %s", status, truncateErrBody(raw)), status)
	}
	return parseOIDCTokenResponse(raw)
}

func parseOIDCTokenResponse(raw []byte) (oidcTokenResponse, error) {
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return oidcTokenResponse{}, err
	}
	res := oidcTokenResponse{
		AccessToken:  firstString(obj, "accessToken", "access_token"),
		RefreshToken: firstString(obj, "refreshToken", "refresh_token"),
		IDToken:      firstString(obj, "idToken", "id_token"),
		ExpiresIn:    firstInt64(obj, "expiresIn", "expires_in"),
	}
	if res.AccessToken == "" && res.IDToken == "" {
		return oidcTokenResponse{}, fmt.Errorf("oidc token response missing access_token/id_token")
	}
	return res, nil
}

func (m *Manager) doOIDCJSON(
	ctx context.Context,
	cfg config.Config,
	proxyURL, endpoint string,
	payload map[string]any,
) (int, []byte, error) {
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return 0, nil, err
	}
	return m.doHTTPPost(ctx, cfg, proxyURL, endpoint, "application/json", bodyBytes)
}

func (m *Manager) doOIDCForm(
	ctx context.Context,
	cfg config.Config,
	proxyURL, endpoint string,
	form url.Values,
) (int, []byte, error) {
	// Never self-whitelist an arbitrary endpoint hostname into VerifiedProxyHostSuffixes:
	// proxy-mode requests must still pass DNS/IP validation (or match trusted AWS suffixes).
	return m.doHTTPPostWithSuffixes(ctx, cfg, proxyURL, endpoint, "application/x-www-form-urlencoded", []byte(form.Encode()), nil)
}

func (m *Manager) doHTTPPost(
	ctx context.Context,
	cfg config.Config,
	proxyURL, endpoint, contentType string,
	bodyBytes []byte,
) (int, []byte, error) {
	return m.doHTTPPostWithSuffixes(ctx, cfg, proxyURL, endpoint, contentType, bodyBytes, nil)
}

func (m *Manager) doHTTPPostWithSuffixes(
	ctx context.Context,
	cfg config.Config,
	proxyURL, endpoint, contentType string,
	bodyBytes []byte,
	extraVerifiedSuffixes []string,
) (int, []byte, error) {
	if strings.TrimSpace(proxyURL) == "" {
		proxyURL = cfg.ProxyURL
	}
	trimmedProxy := strings.TrimSpace(proxyURL)
	suffixes := append([]string(nil), trustedAWSOAuthDomainSuffixes...)
	if len(extraVerifiedSuffixes) > 0 {
		suffixes = append(suffixes, extraVerifiedSuffixes...)
	}
	client, cleanup, cErr := transport.NewSafePinnedHTTPClientWithOptions(ctx, cfg, trimmedProxy, endpoint, 20*time.Second, transport.SafeClientOptions{
		RequireHTTPS:              true,
		AllowFakeIP:               true,
		VerifiedProxyHostSuffixes: suffixes,
	})
	if cErr != nil {
		return 0, nil, cErr
	}
	defer cleanup()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", cfg.DesktopUserAgent())
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return resp.StatusCode, nil, fmt.Errorf("oidc token endpoint returned disallowed redirect HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, data, nil
}

func buildAuthorizeURL(oidcBase, clientID, redirectURI, state, codeChallenge, scope string) string {
	if strings.TrimSpace(scope) == "" {
		scope = config.DefaultSocialScope
	}
	v := url.Values{}
	v.Set("response_type", "code")
	v.Set("client_id", clientID)
	v.Set("redirect_uri", redirectURI)
	v.Set("scope", scope)
	v.Set("state", state)
	v.Set("code_challenge", codeChallenge)
	v.Set("code_challenge_method", "S256")
	return strings.TrimRight(oidcBase, "/") + "/authorize?" + v.Encode()
}

func buildEnterpriseAuthorizeURL(authEndpoint, clientID, redirectURI, state, codeChallenge, scope string) string {
	if strings.TrimSpace(scope) == "" {
		scope = enterpriseScope
	}
	u, err := url.Parse(strings.TrimSpace(authEndpoint))
	if err != nil {
		v := url.Values{}
		v.Set("response_type", "code")
		v.Set("client_id", clientID)
		v.Set("redirect_uri", redirectURI)
		v.Set("scope", scope)
		v.Set("state", state)
		v.Set("code_challenge", codeChallenge)
		v.Set("code_challenge_method", "S256")
		v.Set("access_type", "offline")
		v.Set("prompt", "consent")
		return authEndpoint + "?" + v.Encode()
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", clientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("scope", scope)
	q.Set("state", state)
	q.Set("code_challenge", codeChallenge)
	q.Set("code_challenge_method", "S256")
	q.Set("access_type", "offline")
	q.Set("prompt", "consent")
	u.RawQuery = q.Encode()
	return u.String()
}

func generatePKCE() (verifier, challenge string, err error) {
	b := make([]byte, 32)
	if _, err = rand.Read(b); err != nil {
		return "", "", err
	}
	verifier = base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return verifier, challenge, nil
}

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func truncateErrBody(raw []byte) string {
	return abi.RedactAndTruncateUTF8(string(raw), 256)
}
