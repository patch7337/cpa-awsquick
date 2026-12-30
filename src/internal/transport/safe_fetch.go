package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
)

// ErrSSRFBlocked signals that a remote media or webhook URL resolved to a loopback,
// private, link-local, CGNAT, or cloud metadata host/IP.
var ErrSSRFBlocked = errors.New("blocked private or local media URL host")

var (
	prefixZeroNet        = netip.MustParsePrefix("0.0.0.0/8")
	prefixCGNAT          = netip.MustParsePrefix("100.64.0.0/10") // Tailscale / K8s CNI / Alibaba Cloud metadata 100.100.100.200
	prefixBenchmark      = netip.MustParsePrefix("198.18.0.0/15")
	prefixTestNet1       = netip.MustParsePrefix("192.0.2.0/24")
	prefixTestNet2       = netip.MustParsePrefix("198.51.100.0/24")
	prefixTestNet3       = netip.MustParsePrefix("203.0.113.0/24")
	prefixIPv4Future     = netip.MustParsePrefix("240.0.0.0/4")
	prefixIPv6Discard    = netip.MustParsePrefix("100::/64")
	prefixNAT64WellKnown = netip.MustParsePrefix("64:ff9b::/96")   // RFC 6052 NAT64 (e.g. 64:ff9b::a9fe:a9fe -> AWS IMDS)
	prefixNAT64Local     = netip.MustParsePrefix("64:ff9b:1::/48") // RFC 8215 Local-use NAT64
	prefix6to4           = netip.MustParsePrefix("2002::/16")      // RFC 3056 6to4
	prefixIETFProtocol   = netip.MustParsePrefix("2001::/23")      // Teredo / benchmarking / IETF protocol assignments
	prefixIPv6Doc        = netip.MustParsePrefix("2001:db8::/32")  // RFC 3849 documentation
	prefixIPv4Compat     = netip.MustParsePrefix("::/96")          // Deprecated IPv4-compatible IPv6
)

// SafeFetchedResource holds bytes and metadata returned by FetchSafeExternalURL.
type SafeFetchedResource struct {
	Data        []byte
	MediaType   string
	URLBasename string
}

// FetchSafeExternalURL downloads an external HTTP(S) resource up to maxBytes within timeout,
// enforcing SSRF host/IP validation on initial and redirect hops and pinning resolved IPs
// inside DialContext when connecting directly (preventing DNS-rebinding TOCTOU attacks).
func FetchSafeExternalURL(
	ctx context.Context,
	cfg config.Config,
	proxyURL string,
	rawURL string,
	hintMIME string,
	maxBytes int64,
	timeout time.Duration,
) (SafeFetchedResource, error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return SafeFetchedResource{}, fmt.Errorf("invalid media URL")
	}
	allowLocalForHost := func(host string) bool {
		return cfg.AllowInsecureLocalTLS && IsLocalhostHost(host) && !strings.ContainsRune(host, '%')
	}
	initialAllowLocal := allowLocalForHost(u.Hostname())
	trimmedProxy := strings.TrimSpace(proxyURL)
	isDirect := initialAllowLocal || trimmedProxy == "" || strings.EqualFold(trimmedProxy, "direct")
	if !initialAllowLocal {
		if isSyntacticallyDisallowedHost(u.Hostname()) {
			return SafeFetchedResource{}, ErrSSRFBlocked
		}
	}
	tlsOpts := TLSOptions{
		UseStandardTLS: !strings.EqualFold(cfg.TLSFingerprint, "chrome"),
	}
	if initialAllowLocal {
		tlsOpts.InsecureSkipVerify = true
		tlsOpts.AllowLocalhost = true
	}
	dlCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var client *http.Client
	if isDirect {
		baseDialer := &net.Dialer{Timeout: timeout, KeepAlive: 15 * time.Second}
		dialPinned := func(dctx context.Context, network, addr string) (net.Conn, string, error) {
			host, port, splitErr := net.SplitHostPort(addr)
			if splitErr != nil {
				return nil, "", fmt.Errorf("invalid dial address %q: %w", addr, splitErr)
			}
			if allowLocalForHost(host) {
				conn, errDial := baseDialer.DialContext(dctx, network, addr)
				return conn, host, errDial
			}
			pinnedIPs, ipErr := ResolveAndValidateRemoteIPs(dctx, host)
			if ipErr != nil {
				return nil, "", ipErr
			}
			var lastErr error
			for _, ip := range pinnedIPs {
				conn, dialErr := baseDialer.DialContext(dctx, network, net.JoinHostPort(ip.String(), port))
				if dialErr == nil {
					return conn, host, nil
				}
				lastErr = dialErr
			}
			return nil, "", lastErr
		}
		tr := &http.Transport{
			DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
				conn, _, errDial := dialPinned(dctx, network, addr)
				return conn, errDial
			},
			DialTLSContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
				rawConn, host, errDial := dialPinned(dctx, network, addr)
				if errDial != nil {
					return nil, errDial
				}
				return wrapConnTLS(dctx, rawConn, host, tlsOpts)
			},
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: tlsOpts.InsecureSkipVerify,
			},
			ForceAttemptHTTP2:     false,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: timeout,
			DisableKeepAlives:     true,
		}
		defer tr.CloseIdleConnections()
		client = &http.Client{
			Transport: tr,
			Timeout:   timeout,
		}
	} else {
		// Pin the target host's resolved public IP BEFORE dialing through the proxy to eliminate
		// two-stage DNS-rebinding (TOCTOU) against proxy-side private networks (P2-7).
		initPort := u.Port()
		if initPort == "" {
			if strings.EqualFold(u.Scheme, "http") {
				initPort = "80"
			} else {
				initPort = "443"
			}
		}
		tr, initPinErr := newPinnedProxyHTTPTransportWithPort(dlCtx, u.Hostname(), initPort, trimmedProxy, timeout, true, tlsOpts)
		if initPinErr != nil {
			return SafeFetchedResource{}, ErrSSRFBlocked
		}
		defer tr.CloseIdleConnections()
		client = &http.Client{
			Transport: tr,
			Timeout:   timeout,
		}
	}

	client.CheckRedirect = func(nextReq *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return fmt.Errorf("too many media URL redirects")
		}
		if nextReq.URL == nil || (nextReq.URL.Scheme != "http" && nextReq.URL.Scheme != "https") || nextReq.URL.Hostname() == "" {
			return fmt.Errorf("invalid media redirect URL")
		}
		// Never allow redirects across the localhost/remote trust boundary in either direction.
		nextAllowLocal := allowLocalForHost(nextReq.URL.Hostname())
		if initialAllowLocal != nextAllowLocal {
			return fmt.Errorf("%w (cross-boundary redirect)", ErrSSRFBlocked)
		}
		if !nextAllowLocal {
			if isDirect {
				if isSyntacticallyDisallowedHost(nextReq.URL.Hostname()) {
					return fmt.Errorf("%w (redirect)", ErrSSRFBlocked)
				}
			} else if isSyntacticallyDisallowedHost(nextReq.URL.Hostname()) || isDisallowedRemoteHostWithOptions(nextReq.Context(), nextReq.URL.Hostname(), true, false) {
				return fmt.Errorf("%w (redirect)", ErrSSRFBlocked)
			}
		}
		return nil
	}

	req, err := http.NewRequestWithContext(dlCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return SafeFetchedResource{}, err
	}
	req.Header.Set("User-Agent", cfg.DesktopUserAgent())
	resp, err := client.Do(req)
	if err != nil {
		return SafeFetchedResource{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return SafeFetchedResource{}, fmt.Errorf("media URL returned HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return SafeFetchedResource{}, err
	}
	if int64(len(data)) > maxBytes {
		return SafeFetchedResource{}, fmt.Errorf("media URL exceeds %d byte limit", maxBytes)
	}
	if len(data) == 0 {
		return SafeFetchedResource{}, fmt.Errorf("empty media URL response")
	}

	mt := strings.TrimSpace(hintMIME)
	if hdrCT := strings.TrimSpace(resp.Header.Get("Content-Type")); hdrCT != "" {
		if mediaType, _, pErr := mime.ParseMediaType(hdrCT); pErr == nil && mediaType != "" {
			mt = mediaType
		}
	}
	if mt == "" {
		mt = http.DetectContentType(data)
	}

	urlBase := ""
	if base := strings.TrimSpace(path.Base(u.Path)); base != "" && base != "/" && base != "." {
		urlBase = base
	}
	return SafeFetchedResource{
		Data:        data,
		MediaType:   mt,
		URLBasename: urlBase,
	}, nil
}

// SafeClientOptions controls SSRF pinning behavior for NewSafePinnedHTTPClientWithOptions.
type SafeClientOptions struct {
	RequireHTTPS bool
	// AllowFakeIP tolerates RFC 2544 (198.18.0.0/15) synthetic Fake-IP TUN DNS responses
	// (e.g. Clash/Mihomo) when resolving multi-label hostnames (literal IPs remain blocked).
	AllowFakeIP bool
	// VerifiedProxyHostSuffixes lists trusted domain suffixes (e.g. "amazonaws.com") that may
	// defer DNS resolution to an explicitly configured proxy when local DNS cannot reach the Internet.
	VerifiedProxyHostSuffixes []string
}

func hostMatchesSuffix(rawHost string, suffixes []string) bool {
	if len(suffixes) == 0 || strings.ContainsRune(rawHost, '%') {
		return false
	}
	h := normalizeHostForSSRF(rawHost)
	if h == "" {
		return false
	}
	for _, s := range suffixes {
		suf := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(s), "."))
		if suf != "" && (h == suf || strings.HasSuffix(h, "."+suf)) {
			return true
		}
	}
	return false
}

// NewSafePinnedHTTPClient returns an HTTP client bound to dial-time IP pinning (direct mode)
// or strict SSRF validation (proxy mode) for untrusted external URLs such as presigned uploads.
func NewSafePinnedHTTPClient(
	ctx context.Context,
	cfg config.Config,
	proxyURL string,
	rawURL string,
	timeout time.Duration,
	requireHTTPS bool,
) (*http.Client, func(), error) {
	return NewSafePinnedHTTPClientWithOptions(ctx, cfg, proxyURL, rawURL, timeout, SafeClientOptions{
		RequireHTTPS: requireHTTPS,
	})
}

// NewSafePinnedHTTPClientWithOptions extends NewSafePinnedHTTPClient with optional Fake-IP
// hostname tolerance and proxy-only DNS support for verified host suffixes.
func NewSafePinnedHTTPClientWithOptions(
	ctx context.Context,
	cfg config.Config,
	proxyURL string,
	rawURL string,
	timeout time.Duration,
	opts SafeClientOptions,
) (*http.Client, func(), error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return nil, nil, fmt.Errorf("invalid target URL")
	}
	allowLocal := cfg.AllowInsecureLocalTLS && IsLocalhostHost(u.Hostname()) && !strings.ContainsRune(u.Hostname(), '%')
	scheme := strings.ToLower(u.Scheme)
	if opts.RequireHTTPS {
		if scheme != "https" && !(allowLocal && scheme == "http") {
			return nil, nil, fmt.Errorf("target URL must use https")
		}
	} else if scheme != "http" && scheme != "https" {
		return nil, nil, fmt.Errorf("unsupported URL scheme %q", u.Scheme)
	}

	trimmedProxy := strings.TrimSpace(proxyURL)
	isDirect := allowLocal || trimmedProxy == "" || strings.EqualFold(trimmedProxy, "direct")
	if !allowLocal {
		if isSyntacticallyDisallowedHost(u.Hostname()) {
			return nil, nil, ErrSSRFBlocked
		}
		if !isDirect {
			isVerifiedProxyHost := hostMatchesSuffix(u.Hostname(), opts.VerifiedProxyHostSuffixes)
			effectiveProxyAllowFakeIP := opts.AllowFakeIP && (proxyHostIsLocal(trimmedProxy) || isVerifiedProxyHost)
			if isDisallowedRemoteHostWithOptions(ctx, u.Hostname(), effectiveProxyAllowFakeIP, isVerifiedProxyHost) {
				return nil, nil, ErrSSRFBlocked
			}
		}
	}

	tlsOpts := TLSOptions{
		UseStandardTLS:     !strings.EqualFold(cfg.TLSFingerprint, "chrome"),
		InsecureSkipVerify: allowLocal,
		AllowLocalhost:     allowLocal,
	}
	if isDirect {
		baseDialer := &net.Dialer{Timeout: timeout, KeepAlive: 15 * time.Second}
		dialPinned := func(dctx context.Context, network, addr string) (net.Conn, string, error) {
			host, port, splitErr := net.SplitHostPort(addr)
			if splitErr != nil {
				return nil, "", fmt.Errorf("invalid dial address %q: %w", addr, splitErr)
			}
			if cfg.AllowInsecureLocalTLS && IsLocalhostHost(host) && !strings.ContainsRune(host, '%') {
				conn, errDial := baseDialer.DialContext(dctx, network, addr)
				return conn, host, errDial
			}
			pinnedIPs, ipErr := resolveAndValidateRemoteIPsCore(dctx, host, opts.AllowFakeIP)
			if ipErr != nil {
				return nil, "", ipErr
			}
			var lastErr error
			for _, ip := range pinnedIPs {
				conn, dialErr := baseDialer.DialContext(dctx, network, net.JoinHostPort(ip.String(), port))
				if dialErr == nil {
					return conn, host, nil
				}
				lastErr = dialErr
			}
			return nil, "", lastErr
		}
		tr := &http.Transport{
			DialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
				conn, _, errDial := dialPinned(dctx, network, addr)
				return conn, errDial
			},
			DialTLSContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
				rawConn, host, errDial := dialPinned(dctx, network, addr)
				if errDial != nil {
					return nil, errDial
				}
				return wrapConnTLS(dctx, rawConn, host, tlsOpts)
			},
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: tlsOpts.InsecureSkipVerify,
			},
			ForceAttemptHTTP2:     false,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: timeout,
			DisableKeepAlives:     true,
		}
		return &http.Client{
			Transport:     tr,
			Timeout:       timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}, tr.CloseIdleConnections, nil
	}
	if hostMatchesSuffix(u.Hostname(), opts.VerifiedProxyHostSuffixes) {
		return &http.Client{
			Transport:     getSharedHTTPTransport(trimmedProxy, tlsOpts),
			Timeout:       timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}, func() {}, nil
	}
	initPort := u.Port()
	if initPort == "" {
		if strings.EqualFold(u.Scheme, "http") {
			initPort = "80"
		} else {
			initPort = "443"
		}
	}
	tr, pinErr := newPinnedProxyHTTPTransportWithPort(ctx, u.Hostname(), initPort, trimmedProxy, timeout, opts.AllowFakeIP, tlsOpts)
	if pinErr != nil {
		return nil, nil, ErrSSRFBlocked
	}
	return &http.Client{
		Transport:     tr,
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, tr.CloseIdleConnections, nil
}

func proxyHostIsLocal(trimmedProxy string) bool {
	if trimmedProxy == "" || strings.EqualFold(trimmedProxy, "direct") {
		return false
	}
	pu, err := url.Parse(trimmedProxy)
	if err != nil || pu.Hostname() == "" {
		return false
	}
	return IsLocalhostHost(pu.Hostname())
}

// newPinnedProxyHTTPTransport pins DNS resolution and IP validation on proxy-routed dials
// (tolerating pure RFC 2544 198.18.0.0/15 Fake-IP TUN ranges only when allowFakeIP is true
// AND the configured proxy itself is local/loopback).
// resolvePinnedProxyTargets resolves and SSRF-validates proxy target addresses.
// Verified AWS Quick suffixes bypass local DNS (preserving pure-proxy operation),
// while unverified hosts gate 198.18.0.0/15 Fake-IP strictly on proxyHostIsLocal
// and pin resolved public IPs to block proxy-side DNS rebinding.
func resolvePinnedProxyTargets(ctx context.Context, addr, trimmedProxy string, verifiedSuffixes []string) (targets []string, sniHost string, err error) {
	host, port, splitErr := net.SplitHostPort(addr)
	if splitErr != nil || strings.TrimSpace(host) == "" {
		return nil, "", ErrSSRFBlocked
	}
	if port == "" {
		port = "443"
	}
	if isSyntacticallyDisallowedHost(host) {
		return nil, "", ErrSSRFBlocked
	}
	if hostMatchesSuffix(host, verifiedSuffixes) {
		// Still block local split-horizon RFC1918/loopback/IMDS resolutions while tolerating
		// local OS TUN Fake-IP (198.18.0.0/15) because verified hosts tunnel by hostname + TLS.
		if isDisallowedRemoteHostWithOptions(ctx, host, true, true) {
			return nil, "", ErrSSRFBlocked
		}
		return []string{net.JoinHostPort(host, port)}, host, nil
	}
	effectiveAllowFakeIP := proxyHostIsLocal(trimmedProxy)
	ips, ipErr := resolveAndValidateRemoteIPsCore(ctx, host, effectiveAllowFakeIP)
	if ipErr != nil || len(ips) == 0 {
		return nil, "", ErrSSRFBlocked
	}
	if effectiveAllowFakeIP {
		allFake := true
		for _, ip := range ips {
			if !prefixBenchmark.Contains(ip.Unmap()) {
				allFake = false
				break
			}
		}
		if allFake {
			return []string{net.JoinHostPort(host, port)}, host, nil
		}
	}
	targets = make([]string, 0, len(ips))
	for _, ip := range ips {
		if effectiveAllowFakeIP && prefixBenchmark.Contains(ip.Unmap()) {
			continue
		}
		targets = append(targets, net.JoinHostPort(ip.String(), port))
	}
	if len(targets) == 0 {
		return nil, "", ErrSSRFBlocked
	}
	return targets, host, nil
}

func newPinnedProxyHTTPTransport(
	initCtx context.Context,
	initHost string,
	trimmedProxy string,
	timeout time.Duration,
	allowFakeIP bool,
	tlsOpts TLSOptions,
) (*http.Transport, error) {
	return newPinnedProxyHTTPTransportWithPort(initCtx, initHost, "443", trimmedProxy, timeout, allowFakeIP, tlsOpts)
}

func newPinnedProxyHTTPTransportWithPort(
	initCtx context.Context,
	initHost string,
	initPort string,
	trimmedProxy string,
	timeout time.Duration,
	allowFakeIP bool,
	tlsOpts TLSOptions,
) (*http.Transport, error) {
	effectiveAllowFakeIP := allowFakeIP && proxyHostIsLocal(trimmedProxy)
	if initPort == "" {
		initPort = "443"
	}
	resolvePinnedAddrs := func(dctx context.Context, addr string) ([]string, string, error) {
		host, port, splitErr := net.SplitHostPort(addr)
		if splitErr != nil || strings.TrimSpace(host) == "" {
			return nil, "", ErrSSRFBlocked
		}
		ips, ipErr := resolveAndValidateRemoteIPsCore(dctx, host, effectiveAllowFakeIP)
		if ipErr != nil || len(ips) == 0 {
			return nil, "", ErrSSRFBlocked
		}
		if effectiveAllowFakeIP {
			allFake := true
			for _, ip := range ips {
				if !prefixBenchmark.Contains(ip.Unmap()) {
					allFake = false
					break
				}
			}
			if allFake {
				return []string{net.JoinHostPort(host, port)}, host, nil
			}
		}
		targets := make([]string, 0, len(ips))
		for _, ip := range ips {
			if effectiveAllowFakeIP && prefixBenchmark.Contains(ip.Unmap()) {
				continue
			}
			targets = append(targets, net.JoinHostPort(ip.String(), port))
		}
		if len(targets) == 0 {
			return nil, "", ErrSSRFBlocked
		}
		return targets, host, nil
	}
	initAddr := net.JoinHostPort(initHost, initPort)
	initTargets, initSNI, initPinErr := resolvePinnedAddrs(initCtx, initAddr)
	if initPinErr != nil {
		return nil, initPinErr
	}
	var initOnce sync.Once
	takeInitTargets := func(addr string) ([]string, string, bool) {
		if !strings.EqualFold(addr, initAddr) {
			return nil, "", false
		}
		used := false
		initOnce.Do(func() {
			used = true
		})
		if !used {
			return nil, "", false
		}
		return initTargets, initSNI, true
	}
	dialProxyTargets := func(dctx context.Context, addr string) (net.Conn, string, error) {
		targets, sniHost, cached := takeInitTargets(addr)
		if !cached {
			var errPin error
			targets, sniHost, errPin = resolvePinnedAddrs(dctx, addr)
			if errPin != nil {
				return nil, "", errPin
			}
		}
		var lastErr error
		for _, targetAddr := range targets {
			rawConn, errDial := DialTCPWithProxy(dctx, targetAddr, trimmedProxy, timeout, tlsOpts)
			if errDial == nil {
				return rawConn, sniHost, nil
			}
			lastErr = errDial
		}
		return nil, "", lastErr
	}
	return &http.Transport{
		DialContext: func(dctx context.Context, _, addr string) (net.Conn, error) {
			rawConn, _, errDial := dialProxyTargets(dctx, addr)
			return rawConn, errDial
		},
		DialTLSContext: func(dctx context.Context, _, addr string) (net.Conn, error) {
			rawConn, sniHost, errDial := dialProxyTargets(dctx, addr)
			if errDial != nil {
				return nil, errDial
			}
			return wrapConnTLS(dctx, rawConn, sniHost, tlsOpts)
		},
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: tlsOpts.InsecureSkipVerify,
		},
		ForceAttemptHTTP2:     false,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: timeout,
		DisableKeepAlives:     true,
	}, nil
}

// ResolveAndValidateRemoteIP resolves rawHost via DNS and verifies every returned IP is a
// routable public unicast address, returning the highest-priority validated IP for dial-time pinning.
func ResolveAndValidateRemoteIP(ctx context.Context, rawHost string) (netip.Addr, error) {
	ips, err := ResolveAndValidateRemoteIPs(ctx, rawHost)
	if err != nil {
		return netip.Addr{}, err
	}
	return ips[0], nil
}

// ResolveAndValidateRemoteIPs resolves rawHost via DNS, verifies EVERY returned IP is a
// routable public unicast address, and orders IPv4 addresses ahead of IPv6 so IPv4-only
// hosts do not fail when dual-stack CDNs return AAAA records before A records.
func ResolveAndValidateRemoteIPs(ctx context.Context, rawHost string) ([]netip.Addr, error) {
	return resolveAndValidateRemoteIPsCore(ctx, rawHost, false)
}

func resolveAndValidateRemoteIPsCore(ctx context.Context, rawHost string, allowFakeIPForHostname bool) ([]netip.Addr, error) {
	if strings.ContainsRune(rawHost, '%') {
		return nil, ErrSSRFBlocked
	}
	lh := normalizeHostForSSRF(rawHost)
	if isSyntacticallyDisallowedHost(lh) {
		return nil, ErrSSRFBlocked
	}
	if addr, err := netip.ParseAddr(lh); err == nil {
		// Literal IPs never receive Fake-IP exemptions.
		addr = addr.WithZone("").Unmap()
		if IsDisallowedAddr(addr) {
			return nil, ErrSSRFBlocked
		}
		return []netip.Addr{addr}, nil
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, lh)
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("resolve remote media host %q: %w", lh, err)
	}
	return validateAndOrderResolvedIPsWithOptions(ips, allowFakeIPForHostname)
}

func validateAndOrderResolvedIPs(ips []net.IPAddr) ([]netip.Addr, error) {
	return validateAndOrderResolvedIPsWithOptions(ips, false)
}

func validateAndOrderResolvedIPsWithOptions(ips []net.IPAddr, allowFakeIP bool) ([]netip.Addr, error) {
	var v4, v6 []netip.Addr
	for _, item := range ips {
		addr, ok := netip.AddrFromSlice(item.IP)
		if !ok {
			return nil, ErrSSRFBlocked
		}
		addr = addr.WithZone("").Unmap()
		if isDisallowedAddrCore(addr, allowFakeIP) {
			return nil, ErrSSRFBlocked
		}
		if addr.Is4() {
			v4 = append(v4, addr)
		} else {
			v6 = append(v6, addr)
		}
	}
	out := make([]netip.Addr, 0, len(v4)+len(v6))
	out = append(out, v4...)
	out = append(out, v6...)
	if len(out) == 0 {
		return nil, ErrSSRFBlocked
	}
	return out, nil
}

func isAWSInstanceIDLabel(label string) bool {
	if !strings.HasPrefix(label, "i-") {
		return false
	}
	hexPart := label[2:]
	if len(hexPart) < 8 || len(hexPart) > 17 {
		return false
	}
	for i := 0; i < len(hexPart); i++ {
		ch := hexPart[i]
		if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')) {
			return false
		}
	}
	return true
}

func isDisallowedDashedEC2Addr(dashed string) bool {
	if dashed == "" {
		return false
	}
	parts := strings.Split(dashed, "-")
	if len(parts) == 4 {
		if addr, err := netip.ParseAddr(strings.Join(parts, ".")); err == nil {
			return IsDisallowedAddr(addr.Unmap())
		}
	}
	colonAddr := strings.ReplaceAll(dashed, "-", ":")
	if addr, err := netip.ParseAddr(colonAddr); err == nil {
		return IsDisallowedAddr(addr.Unmap())
	}
	if len(parts) >= 5 {
		tail := parts[len(parts)-4:]
		allNonEmpty := true
		for _, p := range tail {
			if p == "" {
				allNonEmpty = false
				break
			}
		}
		if allNonEmpty {
			v4Tail := strings.Join(tail, ".")
			if v4, err4 := netip.ParseAddr(v4Tail); err4 == nil && v4.Is4() {
				head := parts[:len(parts)-4]
				mixed := strings.Join(head, ":") + ":" + v4Tail
				if addr, err := netip.ParseAddr(mixed); err == nil {
					return IsDisallowedAddr(addr.Unmap())
				}
			}
		}
	}
	return false
}

func isSyntacticallyDisallowedEC2Host(lh string) bool {
	if strings.HasSuffix(lh, ".compute.internal") || strings.HasSuffix(lh, ".ec2.internal") {
		return true
	}
	var prefix string
	switch {
	case strings.HasSuffix(lh, ".amazonaws.com.cn"):
		prefix = strings.TrimSuffix(lh, ".amazonaws.com.cn")
	case strings.HasSuffix(lh, ".amazonaws.com"):
		prefix = strings.TrimSuffix(lh, ".amazonaws.com")
	default:
		return false
	}
	if prefix == "" {
		return false
	}
	isComputeDomain := strings.Contains(lh, ".compute.amazonaws.com") ||
		strings.Contains(lh, ".compute-1.amazonaws.com") ||
		strings.HasPrefix(lh, "compute.amazonaws.com") ||
		strings.HasPrefix(lh, "compute-1.amazonaws.com")
	for _, lbl := range strings.Split(prefix, ".") {
		if lbl == "" {
			continue
		}
		// Block AWS VPC resource-based naming (RBN) private instance DNS (including subdomain-nested).
		if isComputeDomain && isAWSInstanceIDLabel(lbl) {
			return true
		}
		var dashed string
		switch {
		case strings.HasPrefix(lbl, "ec2-"):
			dashed = lbl[4:]
		case strings.HasPrefix(lbl, "ip-"):
			dashed = lbl[3:]
		default:
			continue
		}
		if isDisallowedDashedEC2Addr(dashed) {
			return true
		}
	}
	return false
}

// IsSyntacticallyDisallowedHost rejects loopback, link-local, private literals, non-canonical
// numeric IPv4 aliases, EC2 internal names, and known DNS-rebinding wildcard domains.
func IsSyntacticallyDisallowedHost(host string) bool {
	return isSyntacticallyDisallowedHost(host)
}

func hasDomainOrSubdomain(lh, domain string) bool {
	return lh == domain || strings.HasSuffix(lh, "."+domain)
}

func isSyntacticallyDisallowedHost(host string) bool {
	if strings.ContainsRune(host, '%') {
		return true
	}
	lh := normalizeHostForSSRF(host)
	if lh == "" || IsLocalhostHost(lh) || IsNonCanonicalNumericIPv4(lh) {
		return true
	}
	if hasDomainOrSubdomain(lh, "local") || hasDomainOrSubdomain(lh, "internal") ||
		hasDomainOrSubdomain(lh, "home.arpa") || hasDomainOrSubdomain(lh, "localdomain") ||
		hasDomainOrSubdomain(lh, "nip.io") || hasDomainOrSubdomain(lh, "sslip.io") ||
		hasDomainOrSubdomain(lh, "xip.io") || hasDomainOrSubdomain(lh, "lvh.me") ||
		hasDomainOrSubdomain(lh, "localtest.me") || hasDomainOrSubdomain(lh, "traefik.me") ||
		lh == "metadata.google.internal" || lh == "metadata" || lh == "instance-data" ||
		isSyntacticallyDisallowedEC2Host(lh) {
		return true
	}
	if addr, err := netip.ParseAddr(lh); err == nil {
		return IsDisallowedAddr(addr.WithZone("").Unmap())
	}
	return !strings.Contains(lh, ".") || HasNumericTLD(lh)
}

// IsDisallowedRemoteHost reports whether host resolves to or syntactically targets a
// loopback, private, CGNAT, single-label intranet, or metadata endpoint.
// Fails closed on DNS resolution failures so proxy-side internal DNS cannot be abused for SSRF.
func IsDisallowedRemoteHost(ctx context.Context, host, _ string) bool {
	return isDisallowedRemoteHostWithOptions(ctx, host, false, false)
}

func isDisallowedRemoteHostWithOptions(ctx context.Context, host string, allowFakeIP bool, allowDNSFailureForVerifiedProxyHost bool) bool {
	if isSyntacticallyDisallowedHost(host) {
		return true
	}
	lh := normalizeHostForSSRF(host)
	if _, err := netip.ParseAddr(lh); err == nil {
		// Literal IPs already validated inside isSyntacticallyDisallowedHost.
		return false
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, lh)
	if err != nil || len(ips) == 0 {
		return !allowDNSFailureForVerifiedProxyHost
	}
	for _, item := range ips {
		addr, ok := netip.AddrFromSlice(item.IP)
		if !ok || isDisallowedAddrCore(addr.WithZone("").Unmap(), allowFakeIP) {
			return true
		}
	}
	return false
}

// IsLocalhostHost reports whether host is localhost, *.localhost, or any IPv4/IPv6 loopback address (127.0.0.0/8, ::1).
// Hosts containing IPv6 zone IDs ('%') are explicitly rejected.
func IsLocalhostHost(host string) bool {
	if strings.ContainsRune(host, '%') {
		return false
	}
	h := normalizeHostForSSRF(host)
	if h == "localhost" || strings.HasSuffix(h, ".localhost") || h == "127.0.0.1" || h == "::1" {
		return true
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.WithZone("").Unmap().IsLoopback()
	}
	return false
}

// IsDisallowedAddr reports whether addr is private, loopback, link-local, CGNAT, NAT64/6to4,
// reserved, or unspecified.
func IsDisallowedAddr(addr netip.Addr) bool {
	return isDisallowedAddrCore(addr, false)
}

// IsDisallowedAddrAllowFakeIP matches IsDisallowedAddr while tolerating RFC 2544 (198.18.0.0/15)
// synthetic fake-IP TUN proxy ranges (e.g. Clash/Mihomo) for OAuth IdP hostname checks.
func IsDisallowedAddrAllowFakeIP(addr netip.Addr) bool {
	return isDisallowedAddrCore(addr, true)
}

func isDisallowedAddrCore(addr netip.Addr, allowBenchmarkFakeIP bool) bool {
	// Strip any IPv6 zone ID before prefix checks: netip.Prefix.Contains always returns false for zoned addrs.
	addr = addr.WithZone("").Unmap()
	if !addr.IsValid() || addr.IsLoopback() || addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() || addr.IsUnspecified() || addr.IsInterfaceLocalMulticast() {
		return true
	}
	if addr.Is4() {
		if !allowBenchmarkFakeIP && prefixBenchmark.Contains(addr) {
			return true
		}
		return prefixZeroNet.Contains(addr) ||
			prefixCGNAT.Contains(addr) ||
			prefixTestNet1.Contains(addr) ||
			prefixTestNet2.Contains(addr) ||
			prefixTestNet3.Contains(addr) ||
			prefixIPv4Future.Contains(addr)
	}
	return prefixIPv6Discard.Contains(addr) ||
		prefixNAT64WellKnown.Contains(addr) ||
		prefixNAT64Local.Contains(addr) ||
		prefix6to4.Contains(addr) ||
		prefixIETFProtocol.Contains(addr) ||
		prefixIPv6Doc.Contains(addr) ||
		prefixIPv4Compat.Contains(addr)
}

func normalizeHostForSSRF(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	h = strings.Trim(h, "[]")
	if zone := strings.IndexByte(h, '%'); zone >= 0 {
		h = h[:zone]
	}
	return strings.TrimRight(h, ".")
}

// IsNonCanonicalNumericIPv4 detects decimal, octal, hex, or shorthand (1-4 part) inet_aton
// IPv4 aliases such as `127.1`, `169.254.43518`, `0251.0376.0251.0376`, or `0xa9.0xfe.0xa9.0xfe`.
func IsNonCanonicalNumericIPv4(host string) bool {
	return isNonCanonicalNumericIPv4(host)
}

// HasNumericTLD reports whether host's trailing DNS label begins with an ASCII digit (RFC 1123
// forbids numeric-initial TLDs; catches malformed/non-canonical IPv4 literals).
func HasNumericTLD(host string) bool {
	h := normalizeHostForSSRF(host)
	idx := strings.LastIndexByte(h, '.')
	if idx < 0 || idx+1 >= len(h) {
		return false
	}
	c := h[idx+1]
	return c >= '0' && c <= '9'
}

func isNonCanonicalNumericIPv4(host string) bool {
	host = normalizeHostForSSRF(host)
	if host == "" || strings.Contains(host, ":") {
		return false
	}
	if net.ParseIP(host) != nil {
		return false
	}
	parts := strings.Split(host, ".")
	if len(parts) < 1 || len(parts) > 4 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
		if _, err := strconv.ParseUint(p, 0, 32); err != nil {
			return false
		}
	}
	return true
}
