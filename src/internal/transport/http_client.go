package transport

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/google/uuid"
)

type transportKey struct {
	proxyURL   string
	insecure   bool
	stdTLS     bool
	pinned     bool
	allowLocal bool
}

var quickVerifiedHostSuffixes = []string{
	"aws.com",
	"aws.dev",
	"amazonaws.com",
	"amazonaws.com.cn",
	"amazon.com",
}

const maxSharedHTTPTransports = 64

var (
	sharedHTTPMu         sync.Mutex
	sharedHTTPTransports = make(map[transportKey]*http.Transport)
	sharedHTTPOrder      []transportKey
)

func buildHTTPTransport(proxyURL string, timeout time.Duration, tlsOpts TLSOptions, pinned, allowLocal bool) *http.Transport {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	trimmedProxy := strings.TrimSpace(proxyURL)
	isDirect := trimmedProxy == "" || strings.EqualFold(trimmedProxy, "direct")
	var plainHTTPProxy *url.URL
	if !isDirect {
		if pu, err := url.Parse(trimmedProxy); err == nil && strings.EqualFold(pu.Scheme, "http") {
			plainHTTPProxy = pu
		}
	}
	baseDialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	dialPinnedDirect := func(ctx context.Context, network, addr string) (net.Conn, string, error) {
		host, port, splitErr := net.SplitHostPort(addr)
		if splitErr != nil {
			return nil, "", fmt.Errorf("invalid dial address %q: %w", addr, splitErr)
		}
		if allowLocal && IsLocalhostHost(host) && !strings.ContainsRune(host, '%') {
			conn, errDial := baseDialer.DialContext(ctx, network, addr)
			return conn, host, errDial
		}
		pinnedIPs, ipErr := resolveAndValidateRemoteIPsCore(ctx, host, true)
		if ipErr != nil {
			return nil, "", ipErr
		}
		var lastErr error
		for _, ip := range pinnedIPs {
			conn, dialErr := baseDialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if dialErr == nil {
				return conn, host, nil
			}
			lastErr = dialErr
		}
		return nil, "", lastErr
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if pinned && isDirect {
				conn, _, errDial := dialPinnedDirect(ctx, network, addr)
				return conn, errDial
			}
			if plainHTTPProxy != nil && !pinned {
				return baseDialer.DialContext(ctx, network, addr)
			}
			if pinned && !isDirect {
				targets, _, errPin := resolvePinnedProxyTargets(ctx, addr, trimmedProxy, quickVerifiedHostSuffixes)
				if errPin != nil {
					return nil, errPin
				}
				var lastErr error
				for _, targetAddr := range targets {
					conn, errDial := DialTCPWithProxy(ctx, targetAddr, trimmedProxy, timeout, tlsOpts)
					if errDial == nil {
						return conn, nil
					}
					lastErr = errDial
				}
				return nil, lastErr
			}
			return DialTCPWithProxy(ctx, addr, trimmedProxy, timeout, tlsOpts)
		},
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if pinned && isDirect {
				rawConn, host, errDial := dialPinnedDirect(ctx, network, addr)
				if errDial != nil {
					return nil, errDial
				}
				return wrapConnTLS(ctx, rawConn, host, tlsOpts)
			}
			if pinned && !isDirect {
				targets, sniHost, errPin := resolvePinnedProxyTargets(ctx, addr, trimmedProxy, quickVerifiedHostSuffixes)
				if errPin != nil {
					return nil, errPin
				}
				var lastErr error
				for _, targetAddr := range targets {
					rawConn, errDial := DialTCPWithProxy(ctx, targetAddr, trimmedProxy, timeout, tlsOpts)
					if errDial != nil {
						lastErr = errDial
						continue
					}
					tlsConn, errTLS := wrapConnTLS(ctx, rawConn, sniHost, tlsOpts)
					if errTLS == nil {
						return tlsConn, nil
					}
					lastErr = errTLS
				}
				return nil, lastErr
			}
			return DialUTLS(ctx, network, addr, trimmedProxy, timeout, tlsOpts)
		},
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	if plainHTTPProxy != nil && !pinned {
		// Use standard HTTP proxy forwarding only for non-pinned plain http:// requests;
		// pinned transports route both http:// and https:// through DialContext/DialTLSContext
		// so resolvePinnedProxyTargets enforces SSRF checks and IP pinning uniformly.
		tr.Proxy = func(req *http.Request) (*url.URL, error) {
			if req != nil && req.URL != nil && strings.EqualFold(req.URL.Scheme, "http") {
				return plainHTTPProxy, nil
			}
			return nil, nil
		}
	}
	return tr
}

func getSharedHTTPTransportWithOptions(proxyURL string, tlsOpts TLSOptions, pinned, allowLocal bool) *http.Transport {
	if tlsOpts.RootCAs != nil {
		return buildHTTPTransport(proxyURL, 30*time.Second, tlsOpts, pinned, allowLocal)
	}
	normProxy := strings.TrimSpace(proxyURL)
	if strings.EqualFold(normProxy, "direct") {
		normProxy = ""
	}
	key := transportKey{
		proxyURL:   normProxy,
		insecure:   tlsOpts.InsecureSkipVerify,
		stdTLS:     tlsOpts.UseStandardTLS,
		pinned:     pinned,
		allowLocal: allowLocal,
	}
	sharedHTTPMu.Lock()
	if cached, ok := sharedHTTPTransports[key]; ok {
		sharedHTTPMu.Unlock()
		return cached
	}
	var evicted *http.Transport
	if len(sharedHTTPTransports) >= maxSharedHTTPTransports && len(sharedHTTPOrder) > 0 {
		oldest := sharedHTTPOrder[0]
		sharedHTTPOrder = sharedHTTPOrder[1:]
		evicted = sharedHTTPTransports[oldest]
		delete(sharedHTTPTransports, oldest)
	}
	tr := buildHTTPTransport(key.proxyURL, 30*time.Second, tlsOpts, pinned, allowLocal)
	sharedHTTPTransports[key] = tr
	sharedHTTPOrder = append(sharedHTTPOrder, key)
	sharedHTTPMu.Unlock()
	if evicted != nil {
		evicted.CloseIdleConnections()
	}
	return tr
}

func getSharedHTTPTransport(proxyURL string, tlsOpts TLSOptions) *http.Transport {
	return getSharedHTTPTransportWithOptions(proxyURL, tlsOpts, false, false)
}

// CloseIdleHTTPConnections closes idle keep-alive sockets across all shared HTTP transports.
func CloseIdleHTTPConnections() {
	sharedHTTPMu.Lock()
	transports := make([]*http.Transport, 0, len(sharedHTTPTransports))
	for _, tr := range sharedHTTPTransports {
		if tr != nil {
			transports = append(transports, tr)
		}
	}
	sharedHTTPMu.Unlock()
	for _, tr := range transports {
		tr.CloseIdleConnections()
	}
}

// NewHTTPClient creates an http.Client using Chrome uTLS for HTTPS and proxy support,
// reusing cached http.Transports per (proxyURL, insecure) tuple to avoid socket leaks.
func NewHTTPClient(proxyURL string, timeout time.Duration, tlsOpts TLSOptions) *http.Client {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &http.Client{
		Transport: getSharedHTTPTransport(proxyURL, tlsOpts),
		Timeout:   timeout,
	}
}

type RESTResponse struct {
	StatusCode int
	Headers    http.Header
	Body       []byte
}

// DoQuickREST executes an HTTPS request to Quick REST endpoints (such as tenant_url)
// with the mandatory Authorization, x-amzn-qs-internal-trace-id, Origin, and Desktop UA headers.
func DoQuickREST(
	ctx context.Context,
	cfg config.Config,
	proxyURL string,
	method string,
	endpoint string,
	bearerToken string,
	extraHeaders map[string]string,
	body []byte,
	timeout time.Duration,
	tlsOpts TLSOptions,
) (RESTResponse, error) {
	if strings.TrimSpace(proxyURL) == "" {
		proxyURL = cfg.ProxyURL
	}
	initialAllowLocal := cfg.AllowInsecureLocalTLS && isLocalhostEndpoint(endpoint)
	effectiveProxy := strings.TrimSpace(proxyURL)
	if initialAllowLocal {
		effectiveProxy = ""
	}
	if err := validateQuickRESTEndpoint(ctx, endpoint, effectiveProxy, cfg.AllowInsecureLocalTLS); err != nil {
		return RESTResponse{}, err
	}
	if initialAllowLocal {
		tlsOpts.InsecureSkipVerify = true
		tlsOpts.AllowLocalhost = true
	}
	if !strings.EqualFold(cfg.TLSFingerprint, "chrome") {
		tlsOpts.UseStandardTLS = true
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	initialURL, _ := url.Parse(strings.TrimSpace(endpoint))
	client := &http.Client{
		Transport: getSharedHTTPTransportWithOptions(effectiveProxy, tlsOpts, true, initialAllowLocal),
		Timeout:   timeout,
		CheckRedirect: func(nextReq *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("too many quick REST redirects")
			}
			if nextReq.URL == nil || nextReq.URL.Hostname() == "" {
				return fmt.Errorf("invalid quick REST redirect URL")
			}
			nextAllowLocal := cfg.AllowInsecureLocalTLS && IsLocalhostHost(nextReq.URL.Hostname()) && !strings.ContainsRune(nextReq.URL.Hostname(), '%')
			if initialAllowLocal != nextAllowLocal {
				return fmt.Errorf("%w (cross-boundary redirect)", ErrSSRFBlocked)
			}
			if err := validateQuickRESTEndpoint(nextReq.Context(), nextReq.URL.String(), effectiveProxy, cfg.AllowInsecureLocalTLS); err != nil {
				return err
			}
			// Never allow cross-host redirects on Quick REST API calls (prevents SSRF pivoting
			// and POST 307/308 body replay across origins).
			if initialURL != nil && !strings.EqualFold(nextReq.URL.Host, initialURL.Host) {
				nextReq.Header.Del("Authorization")
				return fmt.Errorf("%w (cross-origin quick REST redirect)", ErrSSRFBlocked)
			}
			return nil
		},
	}
	resp, sendFailed, err := doQuickRESTOnce(ctx, client, cfg, method, endpoint, bearerToken, extraHeaders, body)
	// One transport-level retry for a pooled keep-alive socket the server already closed. Only
	// failures of client.Do qualify: once response headers arrived the server has processed the
	// request, so a later body-read error is never replayed.
	if err != nil && sendFailed && staleConnRetryEnabled(ctx) && ctx.Err() == nil && IsStaleConnError(err) {
		resp, _, err = doQuickRESTOnce(ctx, client, cfg, method, endpoint, bearerToken, extraHeaders, body)
	}
	return resp, err
}

// doQuickRESTOnce performs one request. sendFailed reports that the error came from client.Do
// (no response headers were received), which is the only case eligible for a stale-conn retry.
func doQuickRESTOnce(
	ctx context.Context,
	client *http.Client,
	cfg config.Config,
	method string,
	endpoint string,
	bearerToken string,
	extraHeaders map[string]string,
	body []byte,
) (resp RESTResponse, sendFailed bool, err error) {
	var bodyReader io.Reader
	if len(body) > 0 {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bodyReader)
	if err != nil {
		return RESTResponse{}, false, err
	}
	req.Header.Set("User-Agent", cfg.DesktopUserAgent())
	req.Header.Set("Origin", "https://quick.aws.com")
	req.Header.Set("x-amzn-qs-internal-trace-id", uuid.NewString())
	if strings.TrimSpace(bearerToken) != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(bearerToken))
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	httpResp, err := client.Do(req)
	if err != nil {
		return RESTResponse{}, true, err
	}
	defer httpResp.Body.Close()
	const maxQuickRESTBodyBytes = 8 << 20
	data, errRead := io.ReadAll(io.LimitReader(httpResp.Body, maxQuickRESTBodyBytes+1))
	if errRead != nil {
		return RESTResponse{}, false, errRead
	}
	if len(data) > maxQuickRESTBodyBytes {
		return RESTResponse{}, false, fmt.Errorf("quick REST response exceeds %d byte limit", maxQuickRESTBodyBytes)
	}
	return RESTResponse{
		StatusCode: httpResp.StatusCode,
		Headers:    httpResp.Header.Clone(),
		Body:       data,
	}, false, nil
}

// IsLocalhostURL reports whether rawURL's parsed host is strictly a loopback address
// (localhost, *.localhost, 127.0.0.0/8, or ::1). Never uses substring matching so hosts
// like localhost.attacker.com or evil.com/?r=http://localhost return false.
func IsLocalhostURL(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return false
	}
	return IsLocalhostHost(u.Hostname())
}

func isLocalhostEndpoint(rawURL string) bool {
	return IsLocalhostURL(rawURL)
}

// validateQuickRESTEndpoint unifies Quick REST endpoint security with safe_fetch.go:
// enforces HTTPS (except loopback when allowInsecureLocal=true) and blocks RFC1918 private,
// loopback, link-local, CGNAT, NAT64, 6to4, non-canonical IPv4, single-label, and metadata hosts.
func validateQuickRESTEndpoint(ctx context.Context, rawURL, proxyURL string, allowInsecureLocal bool) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Hostname() == "" {
		return fmt.Errorf("invalid quick REST endpoint URL")
	}
	host := u.Hostname()
	isLocal := IsLocalhostHost(host) && !strings.ContainsRune(host, '%')
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	switch scheme {
	case "https":
		// Allowed unless targeting forbidden private/metadata/loopback host.
	case "http":
		if !(allowInsecureLocal && isLocal) {
			return fmt.Errorf("quick REST endpoint must use https")
		}
	default:
		return fmt.Errorf("unsupported quick REST endpoint scheme %q", u.Scheme)
	}
	if allowInsecureLocal && isLocal {
		return nil
	}
	if isSyntacticallyDisallowedHost(host) {
		return ErrSSRFBlocked
	}
	trimmedProxy := strings.TrimSpace(proxyURL)
	if trimmedProxy != "" && !strings.EqualFold(trimmedProxy, "direct") {
		isVerified := hostMatchesSuffix(host, quickVerifiedHostSuffixes)
		if isDisallowedRemoteHostWithOptions(ctx, host, proxyHostIsLocal(trimmedProxy) || isVerified, isVerified) {
			return ErrSSRFBlocked
		}
	}
	return nil
}
