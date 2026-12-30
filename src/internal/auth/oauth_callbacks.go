package auth

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
)

// trustedAWSOAuthDomainSuffixes covers AWS Quick / IAM Identity Center / Cognito domains
// permitted during pure-proxy OAuth validation when local DNS cannot resolve public AWS hosts.
var trustedAWSOAuthDomainSuffixes = []string{
	"aws.dev",
	"aws.com",
	"amazonaws.com",
	"amazonaws.com.cn",
	"amazon.com",
	"amazoncognito.com",
	"awsapps.com",
}

func matchesAnyDomainSuffix(host string, suffixes []string) bool {
	for _, suffix := range suffixes {
		s := strings.ToLower(strings.TrimPrefix(suffix, "."))
		if host == s || strings.HasSuffix(host, "."+s) {
			return true
		}
	}
	return false
}

func validateOAuthCallbackURL(raw string, allowInsecureLocal bool, allowedDomainSuffixes []string, extraAllowedURL string) error {
	return validateOAuthCallbackURLWithProxy(raw, allowInsecureLocal, allowedDomainSuffixes, extraAllowedURL, "")
}

func validateOAuthCallbackURLWithProxy(raw string, allowInsecureLocal bool, allowedDomainSuffixes []string, extraAllowedURL string, proxyURL string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid callback URL")
	}
	rawHost := u.Hostname()
	if strings.ContainsRune(rawHost, '%') {
		return fmt.Errorf("callback URL must not contain IPv6 zone ID")
	}
	host := strings.TrimRight(strings.Trim(strings.ToLower(strings.TrimSpace(rawHost)), "[]"), ".")
	if host == "" {
		return fmt.Errorf("missing callback URL host")
	}
	isLoopback := transport.IsLocalhostHost(host) && !strings.ContainsRune(rawHost, '%')
	if allowInsecureLocal && isLoopback {
		if u.Scheme != "https" && u.Scheme != "http" {
			return fmt.Errorf("unsupported callback URL scheme %q", u.Scheme)
		}
		return nil
	}
	if u.Scheme != "https" {
		return fmt.Errorf("callback URL must use https")
	}
	if isLoopback || transport.IsLocalhostHost(host) || transport.IsNonCanonicalNumericIPv4(host) || transport.HasNumericTLD(host) {
		return fmt.Errorf("callback URL must not target loopback or malformed numeric IP")
	}
	if transport.IsSyntacticallyDisallowedHost(host) {
		return fmt.Errorf("callback URL must not target local/intranet or disallowed host")
	}
	if addr, aErr := netip.ParseAddr(host); aErr == nil {
		if transport.IsDisallowedAddr(addr.WithZone("").Unmap()) {
			return fmt.Errorf("callback URL must not target private/local IP")
		}
	}
	if extraAllowedURL != "" {
		if eu, eErr := url.Parse(strings.TrimSpace(extraAllowedURL)); eErr == nil {
			eh := strings.TrimRight(strings.Trim(strings.ToLower(strings.TrimSpace(eu.Hostname())), "[]"), ".")
			if eh != "" && eh == host {
				return nil
			}
		}
	}
	matchedAllowedSuffix := false
	if len(allowedDomainSuffixes) > 0 {
		matchedAllowedSuffix = matchesAnyDomainSuffix(host, allowedDomainSuffixes)
		if !matchedAllowedSuffix {
			return fmt.Errorf("callback URL host %q is not in allowed domains", host)
		}
	}
	if _, aErr := netip.ParseAddr(host); aErr != nil {
		// DNS SSRF check runs even for allowed domain suffixes (blocking e.g. ec2-169-254-169-254.compute-1.amazonaws.com).
		resolveCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		ips, rErr := net.DefaultResolver.LookupIPAddr(resolveCtx, host)
		cancel()
		if rErr != nil || len(ips) == 0 {
			tp := strings.TrimSpace(proxyURL)
			if tp != "" && !strings.EqualFold(tp, "direct") && (matchedAllowedSuffix || matchesAnyDomainSuffix(host, trustedAWSOAuthDomainSuffixes)) {
				return nil
			}
			return fmt.Errorf("callback URL host %q could not be resolved safely", host)
		}
		for _, item := range ips {
			addr, ok := netip.AddrFromSlice(item.IP)
			if !ok {
				return fmt.Errorf("callback URL host %q resolves to invalid IP", host)
			}
			// Transparent TUN/Fake-IP proxies (e.g. Clash/Mihomo) return RFC 2544 198.18.0.0/15
			// even when per-account proxyURL is empty ("direct"); syntactic SSRF checks above
			// still block private/loopback/rebinding/internal hosts.
			if transport.IsDisallowedAddrAllowFakeIP(addr.WithZone("").Unmap()) {
				return fmt.Errorf("callback URL host %q resolves to disallowed private/local IP", host)
			}
		}
	}
	return nil
}

func (m *Manager) handleDiscoveryCallback(sess *loginSession, pkceChallenge string, w http.ResponseWriter, r *http.Request) {
	sess.mu.Lock()
	if sess.status != abi.AuthLoginStatusPending || time.Now().UTC().After(sess.expiresAt) || sess.discoveryDone || sess.discoveryInFlight {
		sess.mu.Unlock()
		http.Error(w, "oauth login session is no longer accepting discovery callbacks", http.StatusConflict)
		return
	}
	sess.discoveryInFlight = true
	expectedNonce := sess.nonce
	defaultRegion := sess.region
	oauthProvider := sess.oauthProvider
	buildStage := sess.buildStage
	cfg := sess.cfg
	proxyURL := sess.proxyURL
	redirectURI := sess.redirectURI
	state := sess.state
	sess.mu.Unlock()
	defer func() {
		sess.mu.Lock()
		sess.discoveryInFlight = false
		sess.mu.Unlock()
	}()

	q := r.URL.Query()
	nonce := strings.TrimSpace(q.Get("nonce"))
	if expectedNonce == "" || nonce == "" || subtle.ConstantTimeCompare([]byte(nonce), []byte(expectedNonce)) != 1 {
		http.Error(w, "oauth discovery nonce mismatch", http.StatusBadRequest)
		return
	}

	if errMsg := strings.TrimSpace(q.Get("error")); errMsg != "" {
		desc := strings.TrimSpace(q.Get("error_description"))
		full := errMsg
		if desc != "" {
			full += ": " + desc
		}
		m.failSession(sess, w, http.StatusBadRequest, full)
		return
	}

	issuerURL := strings.TrimSpace(firstNonEmpty(q.Get("issuerUrl"), q.Get("issuer_url"), q.Get("issuer")))
	tenantURL := strings.TrimSpace(firstNonEmpty(q.Get("tenantUrl"), q.Get("tenant_url")))
	idcRegion := strings.TrimSpace(firstNonEmpty(q.Get("idcRegion"), q.Get("idc_region"), q.Get("region"), defaultRegion, config.DefaultSocialIDCRegion))
	authEndpoint := strings.TrimSpace(firstNonEmpty(q.Get("authEndpoint"), q.Get("auth_endpoint")))
	tokenEndpoint := strings.TrimSpace(firstNonEmpty(q.Get("tokenEndpoint"), q.Get("token_endpoint")))
	clientID := strings.TrimSpace(firstNonEmpty(q.Get("clientId"), q.Get("client_id")))
	clientSecret := strings.TrimSpace(firstNonEmpty(q.Get("clientSecret"), q.Get("client_secret")))
	awsAccountID := strings.TrimSpace(firstNonEmpty(q.Get("awsAccountId"), q.Get("aws_account_id")))
	accountName := strings.TrimSpace(firstNonEmpty(q.Get("accountName"), q.Get("account_name")))
	wsPath := strings.TrimSpace(firstNonEmpty(q.Get("wsPath"), q.Get("ws_path")))
	scope := strings.TrimSpace(q.Get("scope"))

	if !config.IsValidAWSRegion(idcRegion) {
		http.Error(w, "invalid aws region in discovery callback", http.StatusBadRequest)
		return
	}
	if err := validateOAuthCallbackURLWithProxy(issuerURL, cfg.AllowInsecureLocalTLS, nil, cfg.IssuerURL, proxyURL); err != nil {
		http.Error(w, "invalid issuerUrl: "+err.Error(), http.StatusBadRequest)
		return
	}

	awsAllowedDomains := trustedAWSOAuthDomainSuffixes
	if isEnterpriseProvider(oauthProvider) {
		if authEndpoint == "" || tokenEndpoint == "" || clientID == "" {
			m.failSession(sess, w, http.StatusBadRequest, "enterprise discovery callback missing authEndpoint/tokenEndpoint/clientId")
			return
		}
		if err := validateOAuthCallbackURLWithProxy(authEndpoint, cfg.AllowInsecureLocalTLS, nil, "", proxyURL); err != nil {
			http.Error(w, "invalid authEndpoint: "+err.Error(), http.StatusBadRequest)
			return
		}
		if err := validateOAuthCallbackURLWithProxy(tokenEndpoint, cfg.AllowInsecureLocalTLS, nil, "", proxyURL); err != nil {
			http.Error(w, "invalid tokenEndpoint: "+err.Error(), http.StatusBadRequest)
			return
		}
		if err := validateOAuthCallbackURLWithProxy(tenantURL, cfg.AllowInsecureLocalTLS, awsAllowedDomains, cfg.TenantURL, proxyURL); err != nil {
			http.Error(w, "invalid tenantUrl: "+err.Error(), http.StatusBadRequest)
			return
		}
		sess.mu.Lock()
		if sess.status != abi.AuthLoginStatusPending || sess.discoveryDone {
			sess.mu.Unlock()
			http.Error(w, "oauth login session already transitioned", http.StatusConflict)
			return
		}
		sess.discoveryDone = true
		sess.clientID = clientID
		sess.clientSecret = clientSecret
		sess.authEndpoint = authEndpoint
		sess.tokenEndpoint = tokenEndpoint
		sess.idcRegion = idcRegion
		sess.region = idcRegion
		sess.issuerURL = issuerURL
		sess.tenantURL = strings.TrimRight(tenantURL, "/")
		sess.awsAccountID = awsAccountID
		sess.accountName = accountName
		sess.wsPath = wsPath
		sess.mu.Unlock()

		if scope == "" {
			scope = enterpriseScope
		}
		authURL := buildEnterpriseAuthorizeURL(authEndpoint, clientID, redirectURI, state, pkceChallenge, scope)
		http.Redirect(w, r, authURL, http.StatusFound)
		return
	}

	if oauthProvider == config.OAuthProviderSocialGateway {
		// Social Discovery returns the AIDP DataPlane host; never bake an AIDP JSON URL
		// into social_gateway credentials (fallback to cfg.TenantURL, cfg.WSHost, or empty).
		if tenantURL == "" || isSocialAIDPDataPlaneURL(tenantURL) {
			if cfgTenant := strings.TrimSpace(cfg.TenantURL); cfgTenant != "" {
				tenantURL = cfgTenant
			} else if cfgWS := strings.TrimSpace(cfg.WSHost); cfgWS != "" {
				if config.HasInsecureWSOverride(cfgWS, cfg.AllowInsecureLocalTLS) {
					tenantURL = "http://" + config.NormalizeHost(cfgWS)
				} else if h := config.NormalizeHost(cfgWS); h != "" {
					tenantURL = "https://" + h
				} else {
					tenantURL = ""
				}
			} else {
				tenantURL = ""
			}
		}
	} else if tenantURL == "" {
		tenantURL = config.SocialDataPlaneURL(buildStage)
	}
	if tenantURL != "" {
		if err := validateOAuthCallbackURLWithProxy(tenantURL, cfg.AllowInsecureLocalTLS, awsAllowedDomains, cfg.TenantURL, proxyURL); err != nil {
			http.Error(w, "invalid tenantUrl: "+err.Error(), http.StatusBadRequest)
			return
		}
	}
	oidcBase := strings.TrimRight(strings.TrimSpace(cfg.OAuthOIDCBaseURL), "/")
	if oidcBase == "" {
		oidcBase = fmt.Sprintf("https://oidc.%s.amazonaws.com", idcRegion)
	}
	socialScope := config.SocialScopeForStage(buildStage)

	regCtx, regCancel := context.WithTimeout(m.bgContext(), 25*time.Second)
	defer regCancel()
	regResp, err := m.registerOIDCClient(regCtx, cfg, proxyURL, oidcBase, redirectURI, issuerURL, socialScope)
	if err != nil {
		m.failSession(sess, w, http.StatusBadGateway, "oidc client registration failed: "+err.Error())
		return
	}

	sess.mu.Lock()
	if sess.status != abi.AuthLoginStatusPending || sess.discoveryDone {
		sess.mu.Unlock()
		http.Error(w, "oauth login session already transitioned", http.StatusConflict)
		return
	}
	sess.discoveryDone = true
	sess.clientID = regResp.ClientID
	sess.clientSecret = regResp.ClientSecret
	sess.clientSecretExpiresAt = regResp.ClientSecretExpiresAt
	sess.idcRegion = idcRegion
	sess.region = idcRegion
	sess.issuerURL = issuerURL
	sess.tenantURL = strings.TrimRight(tenantURL, "/")
	sess.oidcBase = oidcBase
	sess.awsAccountID = awsAccountID
	sess.accountName = accountName
	sess.wsPath = wsPath
	sess.mu.Unlock()

	authURL := buildAuthorizeURL(oidcBase, regResp.ClientID, redirectURI, state, pkceChallenge, socialScope)
	http.Redirect(w, r, authURL, http.StatusFound)
}

func isSocialAIDPDataPlaneURL(raw string) bool {
	lc := strings.ToLower(strings.TrimSpace(raw))
	return strings.Contains(lc, "api.awsquick.com") ||
		strings.Contains(lc, "plato.ai.aws.dev") ||
		strings.Contains(lc, ".dp.appintegrations.")
}

func (m *Manager) handleOIDCCallback(sess *loginSession, w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && r.URL.Path != "/index.html" {
		http.NotFound(w, r)
		return
	}
	q := r.URL.Query()
	code := strings.TrimSpace(q.Get("code"))
	state := strings.TrimSpace(q.Get("state"))
	if errMsg := strings.TrimSpace(q.Get("error")); errMsg != "" {
		if sess.state == "" || subtle.ConstantTimeCompare([]byte(state), []byte(sess.state)) != 1 {
			http.Error(w, "oauth state mismatch", http.StatusBadRequest)
			return
		}
		desc := strings.TrimSpace(q.Get("error_description"))
		full := errMsg
		if desc != "" {
			full += ": " + desc
		}
		m.failSession(sess, w, http.StatusBadRequest, full)
		return
	}
	if code == "" {
		http.Error(w, "Amazon Quick OAuth loopback callback listener active", http.StatusOK)
		return
	}
	if sess.state == "" || subtle.ConstantTimeCompare([]byte(state), []byte(sess.state)) != 1 {
		http.Error(w, "oauth state mismatch", http.StatusBadRequest)
		return
	}

	sess.mu.Lock()
	if sess.status != abi.AuthLoginStatusPending || time.Now().UTC().After(sess.expiresAt) || sess.completing {
		sess.mu.Unlock()
		http.Error(w, "oauth login session is no longer pending", http.StatusConflict)
		return
	}
	sess.completing = true
	completedOK := false
	defer func() {
		if !completedOK {
			sess.mu.Lock()
			sess.completing = false
			sess.mu.Unlock()
		}
	}()
	oauthProvider := sess.oauthProvider
	buildStage := sess.buildStage
	region := sess.region
	clientID := sess.clientID
	clientSecret := sess.clientSecret
	clientSecretExp := sess.clientSecretExpiresAt
	idcRegion := sess.idcRegion
	issuerURL := sess.issuerURL
	tenantURL := sess.tenantURL
	oidcBase := sess.oidcBase
	authEndpoint := sess.authEndpoint
	tokenEndpoint := sess.tokenEndpoint
	awsAccountID := sess.awsAccountID
	accountName := sess.accountName
	wsPath := sess.wsPath
	redirectURI := sess.redirectURI
	pkceVer := sess.pkceVer
	cfg := sess.cfg
	proxyURL := sess.proxyURL
	accountProxy := sess.accountProxy
	sess.mu.Unlock()

	useForm := isEnterpriseProvider(oauthProvider) || tokenEndpoint != ""
	var tok oidcTokenResponse
	var err error
	if useForm {
		if clientID == "" || tokenEndpoint == "" {
			m.failSession(sess, w, http.StatusBadRequest, "enterprise oauth session missing tokenEndpoint/clientId")
			return
		}
		tok, err = m.exchangeCodeForm(r.Context(), cfg, proxyURL, tokenEndpoint, clientID, clientSecret, code, redirectURI, pkceVer)
	} else {
		if clientID == "" || oidcBase == "" {
			m.failSession(sess, w, http.StatusBadRequest, "oidc session not initialized via /callback")
			return
		}
		tok, err = m.exchangeCode(r.Context(), cfg, proxyURL, oidcBase, clientID, clientSecret, code, redirectURI, pkceVer)
	}
	if err != nil {
		m.failSession(sess, w, http.StatusBadGateway, "oauth token exchange failed: "+err.Error())
		return
	}

	m.bgMu.Lock()
	parentBg := m.bgCtx
	m.bgMu.Unlock()
	if parentBg == nil {
		parentBg = context.Background()
	}
	bootstrapCtx, bootstrapCancel := context.WithTimeout(parentBg, 45*time.Second)
	defer bootstrapCancel()

	cred := m.buildCredentialFromLogin(
		bootstrapCtx,
		cfg,
		proxyURL,
		accountProxy,
		oauthProvider,
		buildStage,
		region,
		idcRegion,
		clientID,
		clientSecret,
		clientSecretExp,
		issuerURL,
		oidcBase,
		authEndpoint,
		tokenEndpoint,
		tenantURL,
		awsAccountID,
		accountName,
		wsPath,
		tok,
	)
	authData, err := cred.ToAuthData("", "")
	if err != nil {
		m.failSession(sess, w, http.StatusInternalServerError, err.Error())
		return
	}
	if authData.ID != "" {
		m.RememberCredential(authData.ID, cred)
	}

	sess.mu.Lock()
	sess.authData = authData
	sess.status = abi.AuthLoginStatusSuccess
	completedOK = true
	sess.mu.Unlock()

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("<!doctype html><html><body><h3>Amazon Quick authentication completed.</h3><p>You can close this window now.</p></body></html>"))
	// Release the ephemeral/fixed loopback port shortly after delivering the browser HTML while
	// keeping sess in memory for PollLogin to read.
	time.AfterFunc(200*time.Millisecond, func() {
		sess.closeServer()
	})
}

func (m *Manager) buildCredentialFromLogin(
	ctx context.Context,
	cfg config.Config,
	proxyURL string,
	accountProxy string,
	oauthProvider, buildStage, region, idcRegion string,
	clientID, clientSecret string,
	clientSecretExp int64,
	issuerURL, oidcBase, authEndpoint, tokenEndpoint, tenantURL string,
	awsAccountID, accountName, wsPath string,
	tok oidcTokenResponse,
) Credential {
	startNow := time.Now().UTC()
	expiresAt := computeTokenExpiry(startNow, tok.ExpiresIn, tok.IDToken, tok.AccessToken)
	cred := Credential{
		Type:                  ProviderID,
		Provider:              config.NormalizeOAuthProvider(oauthProvider),
		BuildStage:            config.NormalizeBuildStage(buildStage),
		Region:                region,
		ClientID:              clientID,
		ClientSecret:          clientSecret,
		ClientSecretExpiresAt: clientSecretExp,
		IDCRegion:             idcRegion,
		IssuerURL:             issuerURL,
		OIDCEndpoint:          oidcBase,
		AuthEndpoint:          authEndpoint,
		TokenEndpoint:         tokenEndpoint,
		TenantURL:             strings.TrimRight(tenantURL, "/"),
		WSHost:                config.NormalizeHost(tenantURL),
		WSPath:                wsPath,
		ProxyURL:              strings.TrimSpace(accountProxy),
		AWSAccountID:          awsAccountID,
		AccountName:           accountName,
		AccessToken:           tok.AccessToken,
		RefreshToken:          tok.RefreshToken,
		IDToken:               tok.IDToken,
		ExpiresAt:             expiresAt,
		CreatedAt:             startNow,
		LastRefresh:           startNow,
	}
	cred.Normalize(cfg)
	m.populateUserInfoAndOutpost(ctx, &cred, cfg, proxyURL)
	m.ensureChatAgentOnAuth(ctx, "", &cred, cfg, proxyURL)
	// Stamp final login completion time after enrichment so an in-place re-login is never
	// shadowed by an older cached refresh that finished while enrichment was running.
	doneNow := time.Now().UTC()
	cred.CreatedAt = doneNow
	cred.LastRefresh = doneNow
	return cred
}

func (m *Manager) tryProcessCPAFileCallback(ctx context.Context, sess *loginSession, authDir string) (abi.AuthLoginPollResponse, bool) {
	sess.mu.Lock()
	if sess.status != abi.AuthLoginStatusPending || sess.completing {
		sess.mu.Unlock()
		return abi.AuthLoginPollResponse{}, false
	}
	sess.mu.Unlock()

	path := filepath.Join(authDir, fmt.Sprintf(".oauth-%s-%s.oauth", ProviderID, sess.state))
	info, statErr := os.Stat(path)
	if statErr != nil {
		return abi.AuthLoginPollResponse{}, false
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return abi.AuthLoginPollResponse{}, false
	}

	var payload map[string]any
	if err := json.Unmarshal(raw, &payload); err != nil {
		// Tolerate brief non-atomic host writes (< 500ms old) instead of deleting a half-written file.
		if time.Since(info.ModTime()) < 500*time.Millisecond {
			return abi.AuthLoginPollResponse{}, false
		}
		_ = os.Remove(path)
		return abi.AuthLoginPollResponse{Status: abi.AuthLoginStatusError, Message: err.Error()}, true
	}
	if errMsg := firstString(payload, "error"); errMsg != "" {
		_ = os.Remove(path)
		return abi.AuthLoginPollResponse{Status: abi.AuthLoginStatusError, Message: errMsg}, true
	}
	code := firstString(payload, "code")
	if code == "" {
		_ = os.Remove(path)
		return abi.AuthLoginPollResponse{Status: abi.AuthLoginStatusError, Message: "callback file missing code"}, true
	}

	sess.mu.Lock()
	if sess.status != abi.AuthLoginStatusPending || sess.completing {
		sess.mu.Unlock()
		return abi.AuthLoginPollResponse{}, false
	}
	sess.completing = true
	completedOK := false
	defer func() {
		if !completedOK {
			sess.mu.Lock()
			sess.completing = false
			sess.mu.Unlock()
		}
	}()
	// Remove the single-use callback file only after exclusively claiming sess.completing.
	_ = os.Remove(path)
	oauthProvider := sess.oauthProvider
	buildStage := sess.buildStage
	region := sess.region
	clientID := sess.clientID
	clientSecret := sess.clientSecret
	clientSecretExp := sess.clientSecretExpiresAt
	idcRegion := sess.idcRegion
	issuerURL := sess.issuerURL
	tenantURL := sess.tenantURL
	oidcBase := sess.oidcBase
	authEndpoint := sess.authEndpoint
	tokenEndpoint := sess.tokenEndpoint
	awsAccountID := sess.awsAccountID
	accountName := sess.accountName
	wsPath := sess.wsPath
	redirectURI := sess.redirectURI
	pkceVer := sess.pkceVer
	cfg := sess.cfg
	proxyURL := sess.proxyURL
	accountProxy := sess.accountProxy
	sess.mu.Unlock()

	// Detach from short PollLogin request deadlines while still binding to m.bgContext() so
	// Quiesce/Shutdown cancels in-flight exchanges cleanly without leaking goroutines.
	exCtx, exCancel := context.WithTimeout(m.bgContext(), 45*time.Second)
	defer exCancel()
	ctx = exCtx

	recordFileErr := func(msg string) (abi.AuthLoginPollResponse, bool) {
		sess.mu.Lock()
		if sess.status == abi.AuthLoginStatusPending {
			sess.status = abi.AuthLoginStatusError
			sess.message = msg
		}
		sess.mu.Unlock()
		return abi.AuthLoginPollResponse{Status: abi.AuthLoginStatusError, Message: msg}, true
	}

	payloadIDCRegion := strings.TrimSpace(firstString(payload, "idc_region", "idcRegion"))
	if payloadIDCRegion != "" && !config.IsValidAWSRegion(payloadIDCRegion) {
		return recordFileErr("invalid aws region in callback file")
	}
	issuerURL = firstNonEmpty(firstString(payload, "issuer_url", "issuerUrl"), issuerURL, cfg.IssuerURL)
	tenantURL = firstNonEmpty(firstString(payload, "tenant_url", "tenantUrl"), tenantURL, cfg.TenantURL)
	fileTokenEndpoint := strings.TrimSpace(firstString(payload, "token_endpoint", "tokenEndpoint"))
	fileAuthEndpoint := strings.TrimSpace(firstString(payload, "auth_endpoint", "authEndpoint"))
	if isEnterpriseProvider(oauthProvider) {
		tokenEndpoint = firstNonEmpty(fileTokenEndpoint, tokenEndpoint)
		authEndpoint = firstNonEmpty(fileAuthEndpoint, authEndpoint)
	} else {
		if fileTokenEndpoint != "" && fileTokenEndpoint != strings.TrimSpace(tokenEndpoint) {
			return recordFileErr("invalid token_endpoint in callback file: unexpected token_endpoint for non-enterprise provider")
		}
		if fileAuthEndpoint != "" && fileAuthEndpoint != strings.TrimSpace(authEndpoint) {
			return recordFileErr("invalid auth_endpoint in callback file: unexpected auth_endpoint for non-enterprise provider")
		}
	}
	awsAccountID = firstNonEmpty(firstString(payload, "aws_account_id", "awsAccountId"), awsAccountID)
	accountName = firstNonEmpty(firstString(payload, "account_name", "accountName"), accountName)
	wsPath = firstNonEmpty(firstString(payload, "ws_path", "wsPath"), wsPath)
	redirectURI = firstNonEmpty(firstString(payload, "redirect_uri"), redirectURI)

	awsAllowedDomains := trustedAWSOAuthDomainSuffixes
	if err := validateOAuthCallbackURLWithProxy(issuerURL, cfg.AllowInsecureLocalTLS, nil, cfg.IssuerURL, proxyURL); err != nil {
		return recordFileErr("invalid issuer_url in callback file: " + err.Error())
	}
	if oauthProvider == config.OAuthProviderSocialGateway {
		// Social Discovery returns the AIDP DataPlane host; never bake an AIDP JSON URL
		// into social_gateway credentials (fallback to cfg.TenantURL, cfg.WSHost, or empty).
		if tenantURL == "" || isSocialAIDPDataPlaneURL(tenantURL) {
			if cfgTenant := strings.TrimSpace(cfg.TenantURL); cfgTenant != "" {
				tenantURL = cfgTenant
			} else if cfgWS := strings.TrimSpace(cfg.WSHost); cfgWS != "" {
				if config.HasInsecureWSOverride(cfgWS, cfg.AllowInsecureLocalTLS) {
					tenantURL = "http://" + config.NormalizeHost(cfgWS)
				} else if h := config.NormalizeHost(cfgWS); h != "" {
					tenantURL = "https://" + h
				} else {
					tenantURL = ""
				}
			} else {
				tenantURL = ""
			}
		}
	}
	if tenantURL != "" {
		if err := validateOAuthCallbackURLWithProxy(tenantURL, cfg.AllowInsecureLocalTLS, awsAllowedDomains, cfg.TenantURL, proxyURL); err != nil {
			return recordFileErr("invalid tenant_url in callback file: " + err.Error())
		}
	}
	var epDomains []string
	if !isEnterpriseProvider(oauthProvider) {
		epDomains = awsAllowedDomains
	}
	if err := validateOAuthCallbackURLWithProxy(tokenEndpoint, cfg.AllowInsecureLocalTLS, epDomains, "", proxyURL); err != nil {
		return recordFileErr("invalid token_endpoint in callback file: " + err.Error())
	}
	if err := validateOAuthCallbackURLWithProxy(authEndpoint, cfg.AllowInsecureLocalTLS, epDomains, "", proxyURL); err != nil {
		return recordFileErr("invalid auth_endpoint in callback file: " + err.Error())
	}
	if strings.TrimSpace(redirectURI) != "" && !transport.IsLocalhostURL(redirectURI) {
		if err := validateOAuthCallbackURL(redirectURI, cfg.AllowInsecureLocalTLS, nil, ""); err != nil {
			return recordFileErr("invalid redirect_uri in callback file: " + err.Error())
		}
	}

	useForm := isEnterpriseProvider(oauthProvider) || tokenEndpoint != ""
	if useForm {
		idcRegion = firstNonEmpty(payloadIDCRegion, idcRegion)
	} else {
		idcRegion = firstNonEmpty(payloadIDCRegion, idcRegion, cfg.IDCRegion, region, config.DefaultSocialIDCRegion)
		if !config.IsValidAWSRegion(idcRegion) {
			return recordFileErr("invalid aws region in callback file")
		}
	}
	var tok oidcTokenResponse
	if useForm {
		clientID = firstNonEmpty(firstString(payload, "client_id", "clientId"), clientID)
		clientSecret = firstNonEmpty(firstString(payload, "client_secret", "clientSecret"), clientSecret)
		if clientID == "" || tokenEndpoint == "" {
			return recordFileErr("enterprise callback file missing client_id/token_endpoint")
		}
		tok, err = m.exchangeCodeForm(ctx, cfg, proxyURL, tokenEndpoint, clientID, clientSecret, code, redirectURI, pkceVer)
	} else {
		if tenantURL == "" && oauthProvider != config.OAuthProviderSocialGateway {
			tenantURL = config.SocialDataPlaneURL(buildStage)
		}
		if oidcBase == "" {
			oidcBase = strings.TrimRight(strings.TrimSpace(cfg.OAuthOIDCBaseURL), "/")
			if oidcBase == "" {
				oidcBase = fmt.Sprintf("https://oidc.%s.amazonaws.com", idcRegion)
			}
		}
		if clientID == "" {
			regResp, regErr := m.registerOIDCClient(ctx, cfg, proxyURL, oidcBase, redirectURI, issuerURL, config.SocialScopeForStage(buildStage))
			if regErr != nil {
				return recordFileErr(regErr.Error())
			}
			clientID = regResp.ClientID
			clientSecret = regResp.ClientSecret
			clientSecretExp = regResp.ClientSecretExpiresAt
		}
		tok, err = m.exchangeCode(ctx, cfg, proxyURL, oidcBase, clientID, clientSecret, code, redirectURI, pkceVer)
	}
	if err != nil {
		return recordFileErr(err.Error())
	}

	cred := m.buildCredentialFromLogin(
		ctx,
		cfg,
		proxyURL,
		accountProxy,
		oauthProvider,
		buildStage,
		region,
		idcRegion,
		clientID,
		clientSecret,
		clientSecretExp,
		issuerURL,
		oidcBase,
		authEndpoint,
		tokenEndpoint,
		tenantURL,
		awsAccountID,
		accountName,
		wsPath,
		tok,
	)
	authData, err := cred.ToAuthData("", "")
	if err != nil {
		return recordFileErr(err.Error())
	}
	if authData.ID != "" {
		m.RememberCredential(authData.ID, cred)
	}
	sess.mu.Lock()
	sess.authData = authData
	sess.status = abi.AuthLoginStatusSuccess
	completedOK = true
	sess.mu.Unlock()
	return abi.AuthLoginPollResponse{Status: abi.AuthLoginStatusSuccess, Auth: authData}, true
}

func (m *Manager) failSession(sess *loginSession, w http.ResponseWriter, code int, msg string) {
	safeMsg := abi.RedactAndTruncateUTF8(msg, 240)
	if safeMsg == "" {
		safeMsg = http.StatusText(code)
	}
	shouldClose := false
	sess.mu.Lock()
	if sess.status == abi.AuthLoginStatusPending {
		sess.status = abi.AuthLoginStatusError
		sess.message = safeMsg
		sess.completing = false
		shouldClose = true
	}
	sess.mu.Unlock()
	http.Error(w, safeMsg, code)
	if shouldClose {
		time.AfterFunc(200*time.Millisecond, func() {
			sess.closeServer()
		})
	}
}
