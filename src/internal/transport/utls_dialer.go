package transport

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
	xproxy "golang.org/x/net/proxy"
)

type TLSOptions struct {
	RootCAs            *x509.CertPool
	InsecureSkipVerify bool
	UseStandardTLS     bool
	AllowLocalhost     bool
}

type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

// DialTCPWithProxy opens a raw TCP connection to targetAddr directly or through
// an http, https, socks5, or socks5h proxy URL.
func DialTCPWithProxy(ctx context.Context, targetAddr, proxyURL string, timeout time.Duration, tlsOpts TLSOptions) (net.Conn, error) {
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	baseDialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	proxyURL = strings.TrimSpace(proxyURL)
	if targetHost, _, splitErr := net.SplitHostPort(targetAddr); splitErr == nil && IsLocalhostHost(targetHost) {
		if tlsOpts.AllowLocalhost && !strings.ContainsRune(targetHost, '%') {
			return baseDialer.DialContext(ctx, "tcp", targetAddr)
		}
		if proxyURL != "" && !strings.EqualFold(proxyURL, "direct") {
			return nil, fmt.Errorf("blocked direct loopback bypass while proxy configured: %w", ErrSSRFBlocked)
		}
	}
	if proxyURL == "" || strings.EqualFold(proxyURL, "direct") {
		return baseDialer.DialContext(ctx, "tcp", targetAddr)
	}

	pu, err := url.Parse(proxyURL)
	if err != nil {
		return nil, fmt.Errorf("parse proxy url: %w", err)
	}
	scheme := strings.ToLower(strings.TrimSpace(pu.Scheme))
	switch scheme {
	case "socks5", "socks5h":
		var auth *xproxy.Auth
		if pu.User != nil {
			pwd, _ := pu.User.Password()
			auth = &xproxy.Auth{User: pu.User.Username(), Password: pwd}
		}
		socksAddr := pu.Host
		if _, _, errSplit := net.SplitHostPort(socksAddr); errSplit != nil {
			socksAddr = net.JoinHostPort(pu.Hostname(), "1080")
		}
		socksDialer, errSocks := xproxy.SOCKS5("tcp", socksAddr, auth, baseDialer)
		if errSocks != nil {
			return nil, fmt.Errorf("init socks5 proxy: %w", errSocks)
		}
		if ctxDialer, ok := socksDialer.(xproxy.ContextDialer); ok {
			return ctxDialer.DialContext(ctx, "tcp", targetAddr)
		}
		return dialWithContextFallback(ctx, func() (net.Conn, error) {
			return socksDialer.Dial("tcp", targetAddr)
		})

	case "http", "https":
		proxyAddr := pu.Host
		if _, _, errSplit := net.SplitHostPort(proxyAddr); errSplit != nil {
			if scheme == "https" {
				proxyAddr = net.JoinHostPort(pu.Hostname(), "443")
			} else {
				proxyAddr = net.JoinHostPort(pu.Hostname(), "80")
			}
		}
		rawConn, errDial := baseDialer.DialContext(ctx, "tcp", proxyAddr)
		if errDial != nil {
			return nil, fmt.Errorf("dial proxy %s: %w", pu.Host, errDial)
		}
		conn := rawConn
		if scheme == "https" {
			// Never disable certificate verification for a remote HTTPS proxy when InsecureSkipVerify
			// was only enabled for a local loopback target endpoint.
			proxyInsecure := tlsOpts.InsecureSkipVerify && IsLocalhostHost(pu.Hostname())
			tlsConn := tls.Client(rawConn, &tls.Config{
				ServerName:         pu.Hostname(),
				RootCAs:            tlsOpts.RootCAs,
				InsecureSkipVerify: proxyInsecure,
			})
			if errHS := tlsConn.HandshakeContext(ctx); errHS != nil {
				_ = rawConn.Close()
				return nil, fmt.Errorf("proxy tls handshake: %w", errHS)
			}
			conn = tlsConn
		}
		deadline, hasDeadline := ctx.Deadline()
		if !hasDeadline {
			d := timeout
			if d <= 0 {
				d = 20 * time.Second
			}
			deadline = time.Now().Add(d)
		}
		_ = conn.SetDeadline(deadline)
		var cancelMu sync.Mutex
		connectDone := false
		stopCancel := context.AfterFunc(ctx, func() {
			cancelMu.Lock()
			if !connectDone {
				_ = conn.SetDeadline(time.Now())
			}
			cancelMu.Unlock()
		})
		finishCancelGuard := func() {
			cancelMu.Lock()
			connectDone = true
			cancelMu.Unlock()
			stopCancel()
		}
		if errConn := sendHTTPConnect(conn, targetAddr, pu.User); errConn != nil {
			finishCancelGuard()
			_ = conn.Close()
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, errConn
		}
		br := bufio.NewReader(conn)
		resp, errResp := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		finishCancelGuard()
		if errResp != nil {
			_ = conn.Close()
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, fmt.Errorf("read proxy CONNECT response: %w", errResp)
		}
		_ = resp.Body.Close()
		if ctx.Err() != nil {
			_ = conn.Close()
			return nil, ctx.Err()
		}
		_ = conn.SetDeadline(time.Time{})
		if resp.StatusCode != http.StatusOK {
			_ = conn.Close()
			return nil, fmt.Errorf("proxy CONNECT %s returned HTTP %d %s", targetAddr, resp.StatusCode, resp.Status)
		}
		if br.Buffered() > 0 {
			return &bufferedConn{Conn: conn, r: br}, nil
		}
		return conn, nil

	default:
		return nil, fmt.Errorf("unsupported proxy scheme %q", pu.Scheme)
	}
}

func dialWithContextFallback(ctx context.Context, fn func() (net.Conn, error)) (net.Conn, error) {
	type res struct {
		c   net.Conn
		err error
	}
	ch := make(chan res, 1)
	go func() {
		c, err := fn()
		ch <- res{c: c, err: err}
	}()
	select {
	case <-ctx.Done():
		go func() {
			r := <-ch
			if r.c != nil {
				_ = r.c.Close()
			}
		}()
		return nil, ctx.Err()
	case r := <-ch:
		return r.c, r.err
	}
}

func sendHTTPConnect(conn net.Conn, targetAddr string, user *url.Userinfo) error {
	var b strings.Builder
	b.WriteString("CONNECT ")
	b.WriteString(targetAddr)
	b.WriteString(" HTTP/1.1\r\nHost: ")
	b.WriteString(targetAddr)
	b.WriteString("\r\n")
	if user != nil {
		pwd, _ := user.Password()
		cred := base64.StdEncoding.EncodeToString([]byte(user.Username() + ":" + pwd))
		b.WriteString("Proxy-Authorization: Basic ")
		b.WriteString(cred)
		b.WriteString("\r\n")
	}
	b.WriteString("Proxy-Connection: Keep-Alive\r\n\r\n")
	_, err := io.WriteString(conn, b.String())
	return err
}

// DialUTLS establishes a TLS connection mimicking Chrome/BoringSSL via uTLS,
// forcing HTTP/1.1 ALPN so HTTP/1.1 transports and WebSocket upgrades succeed cleanly.
func DialUTLS(ctx context.Context, network, addr, proxyURL string, timeout time.Duration, tlsOpts TLSOptions) (net.Conn, error) {
	conn, _, err := dialUTLSWithRaw(ctx, network, addr, proxyURL, timeout, tlsOpts)
	return conn, err
}

// wrapConnTLS performs a standard Go TLS or Chrome uTLS handshake over an already-dialed TCP conn.
func wrapConnTLS(ctx context.Context, rawConn net.Conn, host string, tlsOpts TLSOptions) (net.Conn, error) {
	trimmedHost := strings.Trim(strings.TrimSpace(host), "[]")
	isIPLiteral := net.ParseIP(trimmedHost) != nil

	if tlsOpts.UseStandardTLS {
		// Go's crypto/tls automatically omits the wire SNI extension for IP literals (RFC 6066 §3)
		// while using ServerName to verify the peer certificate's IPAddresses SAN.
		stdConn := tls.Client(rawConn, &tls.Config{
			ServerName:         trimmedHost,
			RootCAs:            tlsOpts.RootCAs,
			InsecureSkipVerify: tlsOpts.InsecureSkipVerify,
			NextProtos:         []string{"http/1.1"},
		})
		if errHS := stdConn.HandshakeContext(ctx); errHS != nil {
			_ = rawConn.Close()
			return nil, fmt.Errorf("tls handshake %s: %w", host, errHS)
		}
		return stdConn, nil
	}

	spec, errSpec := utls.UTLSIdToSpec(utls.HelloChrome_Auto)
	if errSpec != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("build utls chrome spec: %w", errSpec)
	}
	forceHTTP11ALPN(&spec)

	uCfg := &utls.Config{
		ServerName:         trimmedHost,
		RootCAs:            tlsOpts.RootCAs,
		InsecureSkipVerify: tlsOpts.InsecureSkipVerify,
	}
	if isIPLiteral {
		// RFC 6066 §3 forbids IP literals in ClientHello SNI; strip SNIExtension from the uTLS
		// preset and verify the peer certificate chain + IP SAN explicitly when verification is enabled.
		stripUTLSSNIExtension(&spec)
		uCfg.ServerName = ""
		if !tlsOpts.InsecureSkipVerify {
			ipTarget := trimmedHost
			roots := tlsOpts.RootCAs
			uCfg.InsecureSkipVerify = true
			uCfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				if len(rawCerts) == 0 {
					return fmt.Errorf("tls: server presented no certificates for IP %s", ipTarget)
				}
				certs := make([]*x509.Certificate, 0, len(rawCerts))
				for _, asn1Data := range rawCerts {
					c, err := x509.ParseCertificate(asn1Data)
					if err != nil {
						return err
					}
					certs = append(certs, c)
				}
				opts := x509.VerifyOptions{
					Roots:         roots,
					DNSName:       ipTarget,
					Intermediates: x509.NewCertPool(),
					KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
				}
				for _, ic := range certs[1:] {
					opts.Intermediates.AddCert(ic)
				}
				_, err := certs[0].Verify(opts)
				return err
			}
		}
	}

	uconn := utls.UClient(rawConn, uCfg, utls.HelloCustom)
	if errPreset := uconn.ApplyPreset(&spec); errPreset != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("apply utls chrome preset: %w", errPreset)
	}
	if errHS := uconn.HandshakeContext(ctx); errHS != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("utls handshake %s: %w", host, errHS)
	}
	return uconn, nil
}

func stripUTLSSNIExtension(spec *utls.ClientHelloSpec) {
	kept := spec.Extensions[:0]
	for _, ext := range spec.Extensions {
		if _, isSNI := ext.(*utls.SNIExtension); isSNI {
			continue
		}
		kept = append(kept, ext)
	}
	spec.Extensions = kept
}

// dialUTLSWithRaw returns both the TLS/uTLS net.Conn and the underlying raw TCP net.Conn so
// callers (e.g. Conn.Close) can immediately abort a blocked TLS write without waiting on TLS out.Mutex.
func dialUTLSWithRaw(ctx context.Context, network, addr, proxyURL string, timeout time.Duration, tlsOpts TLSOptions) (net.Conn, net.Conn, error) {
	host, _, errSplit := net.SplitHostPort(addr)
	if errSplit != nil {
		host = strings.Trim(strings.TrimSpace(addr), "[]")
		addr = net.JoinHostPort(host, "443")
	}
	rawConn, err := DialTCPWithProxy(ctx, addr, proxyURL, timeout, tlsOpts)
	if err != nil {
		return nil, nil, err
	}
	tlsConn, err := wrapConnTLS(ctx, rawConn, host, tlsOpts)
	if err != nil {
		return nil, nil, err
	}
	return tlsConn, rawConn, nil
}

func forceHTTP11ALPN(spec *utls.ClientHelloSpec) {
	// Strip ALPS (`application_settings`) extensions advertising "h2" so forcing ALPN to
	// ["http/1.1"] never violates RFC ALPS/ALPN subset rules (which causes BoringSSL /
	// Cloudflare / Envoy gateways to abort with TLS alert illegal_parameter).
	kept := spec.Extensions[:0]
	foundALPN := false
	for _, ext := range spec.Extensions {
		switch e := ext.(type) {
		case *utls.ApplicationSettingsExtension, *utls.ApplicationSettingsExtensionNew:
			continue
		case *utls.ALPNExtension:
			e.AlpnProtocols = []string{"http/1.1"}
			foundALPN = true
			kept = append(kept, e)
		default:
			kept = append(kept, ext)
		}
	}
	spec.Extensions = kept
	if !foundALPN {
		spec.Extensions = append(spec.Extensions, &utls.ALPNExtension{
			AlpnProtocols: []string{"http/1.1"},
		})
	}
}
