package transport

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/eventstream"
	"github.com/cpa-awsquick/cpa-awsquick/internal/safego"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"
)

const (
	wsControlPingInterval       = 25 * time.Second
	wsReadIdleTimeout           = 135 * time.Second
	wsWriteTimeout              = 10 * time.Second
	defaultDirectConnIdleTTL    = 30 * time.Minute
	defaultProxiedConnIdleTTL   = 20 * time.Minute
	defaultTokenRefreshInterval = 12 * time.Minute
	idleSweepInterval           = 1 * time.Minute
	maxIdleAutoRefusals         = 8
)

// Conn is a single-owner WebSocket connection handling one active turn at a time.
// Unlike concurrent thread_id multiplexing, zero frame interleaving occurs here: while
// borrowed by a caller, every inbound frame belongs strictly to that caller; when returned
// idle, the same Conn can be serially borrowed by another thread_id on the same account.
type Conn struct {
	metaMu           sync.RWMutex
	snap             AuthSnapshot
	cfg              config.Config
	lastThreadID     string
	ownedThreadIDs   map[string]struct{}
	dedicatedOutpost bool
	// priorThreadIDs remembers threads this socket served before the current one so late
	// frames from a previous borrower can be recognised and dropped (bounded, newest last).
	priorThreadIDs   []string
	tokenRefresh     func(ctx context.Context) (string, error)
	tokenEvery       time.Duration
	connIdentity     ConnectedIdentity
	onIdentityUpdate func(ConnectedIdentity)

	isCBOR      bool
	ws          *websocket.Conn
	rawConn     net.Conn
	configEpoch uint64
	writeMu     sync.Mutex
	events      chan InboundEvent
	assembler   *ChunkAssembler

	lastInboundNano  atomic.Int64
	lastActiveNano   atomic.Int64
	dead             atomic.Bool
	idle             atomic.Bool
	poisoned         atomic.Bool
	idleEpoch        atomic.Uint64
	idleRefusalCount atomic.Int32
	termErrMu        sync.Mutex
	termErr          error
	closeOnce        sync.Once
	stopCh           chan struct{}
	doneCh           chan struct{}
	logger           func(level, msg string, fields map[string]any)
}

// ConnectedIdentity holds non-secret account identity metadata observed from WS handshake
// frames (`connected` / `session_established` / `session_connected`), used to populate
// AccountPIIRedactor even when StorageJSON omitted email/ARN/account ID.
type ConnectedIdentity struct {
	Email        string
	ActorARN     string
	AWSAccountID string
}

// ConnectedIdentity returns any account identity observed on this connection's handshake frames.
func (c *Conn) ConnectedIdentity() ConnectedIdentity {
	if c == nil {
		return ConnectedIdentity{}
	}
	c.metaMu.RLock()
	defer c.metaMu.RUnlock()
	return c.connIdentity
}

// SetIdentityCallback registers a hook invoked whenever handshake or late mid-stream
// frames (`connected`, `federate_auth_status`, etc.) populate new account identity fields.
func (c *Conn) SetIdentityCallback(fn func(ConnectedIdentity)) {
	if c == nil {
		return
	}
	c.metaMu.Lock()
	c.onIdentityUpdate = fn
	ci := c.connIdentity
	c.metaMu.Unlock()
	if fn != nil && (ci.Email != "" || ci.ActorARN != "" || ci.AWSAccountID != "") {
		fn(ci)
	}
}

func (c *Conn) captureConnectedIdentity(f Frame) {
	if c == nil {
		return
	}
	obj := extractMergedFrameMap(f)
	if len(obj) == 0 {
		return
	}
	email := firstMapString(obj, "email", "user_email", "userEmail")
	arn := firstMapString(obj, "actor_arn", "actorArn", "user_arn", "userArn")
	acct := firstMapString(obj, "aws_account_id", "awsAccountId", "account_id", "accountId")
	if userObj, ok := obj["user"].(map[string]any); ok {
		if email == "" {
			email = firstMapString(userObj, "email", "user_email", "userEmail")
		}
		if arn == "" {
			arn = firstMapString(userObj, "actor_arn", "actorArn", "user_arn", "userArn", "arn")
		}
		if acct == "" {
			acct = firstMapString(userObj, "aws_account_id", "awsAccountId", "account_id", "accountId")
		}
	}
	if acct == "" && strings.HasPrefix(strings.ToLower(arn), "arn:aws") {
		parts := strings.Split(arn, ":")
		if len(parts) >= 5 && len(parts[4]) == 12 {
			acct = parts[4]
		}
	}
	if email == "" && arn == "" && acct == "" {
		return
	}
	c.metaMu.Lock()
	changed := false
	if email != "" && c.connIdentity.Email == "" {
		c.connIdentity.Email = email
		changed = true
	}
	if arn != "" && c.connIdentity.ActorARN == "" {
		c.connIdentity.ActorARN = arn
		changed = true
	}
	if acct != "" && c.connIdentity.AWSAccountID == "" {
		c.connIdentity.AWSAccountID = acct
		changed = true
	}
	ci := c.connIdentity
	cb := c.onIdentityUpdate
	c.metaMu.Unlock()
	if changed && cb != nil {
		cb(ci)
	}
}

// Dial connects to the appropriate 4-mode Quick WebSocket endpoint and performs the
// session_connect -> federate_status -> session_established handshake.
func Dial(
	ctx context.Context,
	snap AuthSnapshot,
	cfg config.Config,
	handshakeTimeout time.Duration,
	logger func(level, msg string, fields map[string]any),
) (*Conn, error) {
	if strings.TrimSpace(snap.WSHost) == "" {
		snap.WSHost = cfg.WSHost
	}
	if strings.TrimSpace(snap.ProxyURL) == "" {
		snap.ProxyURL = cfg.ProxyURL
	}
	if strings.TrimSpace(snap.ClientInstanceID) == "" {
		snap.ClientInstanceID = uuid.NewString()
	}

	wsURL, headers, isCBOR, err := BuildWSConnection(snap, cfg, uuid.NewString())
	if err != nil {
		return nil, err
	}
	effectiveProxy := strings.TrimSpace(snap.ProxyURL)
	var (
		allowLocalWS     bool
		pinnedWSIPs      []netip.Addr
		pinnedWSViaProxy bool
		wsHost           string
		wsPort           string
	)
	if uWS, uErr := url.Parse(wsURL); uErr != nil || uWS.Hostname() == "" {
		return nil, fmt.Errorf("invalid quick ws url")
	} else {
		wsHost = uWS.Hostname()
		wsPort = uWS.Port()
		if wsPort == "" {
			if strings.EqualFold(uWS.Scheme, "wss") || strings.EqualFold(uWS.Scheme, "https") {
				wsPort = "443"
			} else {
				wsPort = "80"
			}
		}
		allowLocalWS = cfg.AllowInsecureLocalTLS && IsLocalhostHost(wsHost) && !strings.ContainsRune(wsHost, '%')
		if allowLocalWS {
			effectiveProxy = ""
		} else {
			if isSyntacticallyDisallowedHost(wsHost) {
				return nil, fmt.Errorf("blocked quick ws host: %w", ErrSSRFBlocked)
			}
			isDirectWS := effectiveProxy == "" || strings.EqualFold(effectiveProxy, "direct")
			if isDirectWS {
				ips, ipErr := resolveAndValidateRemoteIPsCore(ctx, wsHost, true)
				if ipErr != nil {
					return nil, fmt.Errorf("blocked quick ws host %q: %w", wsHost, ipErr)
				}
				pinnedWSIPs = ips
			} else {
				effectiveAllowFakeIP := proxyHostIsLocal(effectiveProxy)
				if hostMatchesSuffix(wsHost, quickVerifiedHostSuffixes) {
					if isDisallowedRemoteHostWithOptions(ctx, wsHost, true, true) {
						return nil, fmt.Errorf("blocked quick ws host: %w", ErrSSRFBlocked)
					}
				} else {
					ips, ipErr := resolveAndValidateRemoteIPsCore(ctx, wsHost, effectiveAllowFakeIP)
					if ipErr != nil || len(ips) == 0 {
						return nil, fmt.Errorf("blocked quick ws host %q: %w", wsHost, ErrSSRFBlocked)
					}
					allFake := effectiveAllowFakeIP
					if allFake {
						for _, ip := range ips {
							if !prefixBenchmark.Contains(ip.Unmap()) {
								allFake = false
								break
							}
						}
					}
					if !allFake {
						for _, ip := range ips {
							if effectiveAllowFakeIP && prefixBenchmark.Contains(ip.Unmap()) {
								continue
							}
							pinnedWSIPs = append(pinnedWSIPs, ip)
						}
						if len(pinnedWSIPs) == 0 {
							return nil, fmt.Errorf("blocked quick ws host %q: %w", wsHost, ErrSSRFBlocked)
						}
						pinnedWSViaProxy = true
					}
				}
			}
		}
	}

	tlsOpts := TLSOptions{
		UseStandardTLS: !strings.EqualFold(cfg.TLSFingerprint, "chrome"),
		AllowLocalhost: allowLocalWS,
	}
	if allowLocalWS {
		tlsOpts.InsecureSkipVerify = true
	}

	var (
		rawConnMu   sync.Mutex
		capturedRaw net.Conn
	)
	baseWSDialer := &net.Dialer{Timeout: 20 * time.Second, KeepAlive: 30 * time.Second}
	dialPinnedWSRaw := func(dctx context.Context, network, addr string) (net.Conn, string, error) {
		host, port, splitErr := net.SplitHostPort(addr)
		if splitErr != nil {
			host = wsHost
			port = wsPort
		}
		var lastErr error
		for _, ip := range pinnedWSIPs {
			targetAddr := net.JoinHostPort(ip.String(), port)
			var (
				cRaw net.Conn
				dErr error
			)
			if pinnedWSViaProxy {
				cRaw, dErr = DialTCPWithProxy(dctx, targetAddr, effectiveProxy, 20*time.Second, tlsOpts)
			} else {
				cRaw, dErr = baseWSDialer.DialContext(dctx, network, targetAddr)
			}
			if dErr == nil {
				return cRaw, host, nil
			}
			lastErr = dErr
		}
		return nil, "", lastErr
	}
	dialer := websocket.Dialer{
		HandshakeTimeout: 20 * time.Second,
		ReadBufferSize:   256 * 1024, // 256 KiB
		WriteBufferSize:  64 * 1024,
		NetDialTLSContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			var (
				tlsC net.Conn
				rawC net.Conn
				dErr error
			)
			if !allowLocalWS && len(pinnedWSIPs) > 0 {
				var host string
				rawC, host, dErr = dialPinnedWSRaw(dctx, network, addr)
				if dErr == nil {
					tlsC, dErr = wrapConnTLS(dctx, rawC, host, tlsOpts)
				}
			} else {
				tlsC, rawC, dErr = dialUTLSWithRaw(dctx, network, addr, effectiveProxy, 20*time.Second, tlsOpts)
			}
			if dErr == nil && rawC != nil {
				rawConnMu.Lock()
				capturedRaw = rawC
				rawConnMu.Unlock()
			}
			return tlsC, dErr
		},
		NetDialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			var (
				rawC net.Conn
				dErr error
			)
			if !allowLocalWS && len(pinnedWSIPs) > 0 {
				rawC, _, dErr = dialPinnedWSRaw(dctx, network, addr)
			} else {
				rawC, dErr = DialTCPWithProxy(dctx, addr, effectiveProxy, 20*time.Second, tlsOpts)
			}
			if dErr == nil && rawC != nil {
				rawConnMu.Lock()
				capturedRaw = rawC
				rawConnMu.Unlock()
			}
			return rawC, dErr
		},
	}

	ws, resp, errDial := dialer.DialContext(ctx, wsURL, headers)
	if errDial != nil {
		if resp != nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			return nil, &HandshakeError{
				StatusCode: resp.StatusCode,
				Message:    abi.RedactText(strings.TrimSpace(string(body))),
			}
		}
		return nil, fmt.Errorf("quick ws dial: %w", errDial)
	}
	ws.SetReadLimit(64 << 20)

	rawConnMu.Lock()
	underRaw := capturedRaw
	rawConnMu.Unlock()

	c := &Conn{
		snap:      snap,
		cfg:       cfg,
		isCBOR:    isCBOR,
		ws:        ws,
		rawConn:   underRaw,
		events:    make(chan InboundEvent, 1024),
		assembler: NewChunkAssembler(),
		stopCh:    make(chan struct{}),
		doneCh:    make(chan struct{}),
		logger:    logger,
	}
	c.touchInbound()
	_ = ws.SetReadDeadline(time.Now().Add(wsReadIdleTimeout))

	ws.SetPongHandler(func(string) error {
		c.touchInbound()
		_ = ws.SetReadDeadline(time.Now().Add(wsReadIdleTimeout))
		return nil
	})
	ws.SetPingHandler(func(appData string) error {
		c.touchInbound()
		_ = ws.SetReadDeadline(time.Now().Add(wsReadIdleTimeout))
		c.writeMu.Lock()
		defer c.writeMu.Unlock()
		if c.dead.Load() || c.ws == nil {
			return nil
		}
		return c.ws.WriteControl(websocket.PongMessage, []byte(appData), time.Now().Add(wsWriteTimeout))
	})

	go c.readLoop()

	if err := c.Send(BuildSessionConnectFrame(snap, cfg)); err != nil {
		if upErr := drainQueuedHandshakeError(c.events); upErr != nil {
			c.Close()
			return nil, upErr
		}
		c.Close()
		return nil, fmt.Errorf("send session_connect: %w", err)
	}
	if err := c.Send(BuildFederateStatusFrame()); err != nil {
		if upErr := drainQueuedHandshakeError(c.events); upErr != nil {
			c.Close()
			return nil, upErr
		}
		c.Close()
		return nil, fmt.Errorf("send federate_status: %w", err)
	}

	if handshakeTimeout <= 0 {
		handshakeTimeout = DefaultHandshakeTimeout
	}
	timer := time.NewTimer(handshakeTimeout)
	defer timer.Stop()
	sawEstablished := false

	for {
		select {
		case <-ctx.Done():
			c.Close()
			return nil, ctx.Err()
		case <-timer.C:
			c.Close()
			return nil, fmt.Errorf("quick handshake timed out waiting for backend connected (saw_established=%t)", sawEstablished)
		case ev, ok := <-c.events:
			if !ok {
				c.Close()
				return nil, errors.New("quick handshake connection closed unexpectedly")
			}
			if ev.Err != nil {
				c.Close()
				return nil, fmt.Errorf("quick handshake failed: %w", ev.Err)
			}
			ft := strings.ToLower(strings.TrimSpace(ev.Frame.Type))
			// Never auto-refuse account-level broadcast tool_call or sibling-session frames
			// during a brand-new socket's handshake before any session is attached.
			if ft == "tool_call" || HasAnyForeignSessionIdentity(ev.Frame, snap.OutpostID) {
				continue
			}
			// Fail-closed on session-less Dial handshake sockets: dedicatedOutpost is never
			// attached before Dial returns, so never auto-refuse blocking RPCs during handshake
			// to guarantee a shared outpost cannot abort a sibling active turn.
			if _, _, handled := AutoRefusalResponse(ev.Frame); handled {
				continue
			}
			if ev.Frame.Type == "error" {
				c.Close()
				return nil, fmt.Errorf("quick handshake upstream error: %s", string(ev.Frame.Payload))
			}
			if ev.Frame.Type == "federate_auth_status" || ev.Frame.Type == "federate_status_ack" {
				c.captureConnectedIdentity(ev.Frame)
				continue
			}
			if c.isCBOR {
				if ev.Frame.Type == "connected" || ev.Frame.Type == "session_connected" || ev.Frame.Type == "session_established" {
					c.captureConnectedIdentity(ev.Frame)
					go c.pingLoop()
					return c, nil
				}
				continue
			}
			switch ev.Frame.Type {
			case "session_established":
				c.captureConnectedIdentity(ev.Frame)
				if !sawEstablished {
					sawEstablished = true
					c.log("info", "ws session_established; waiting for backend connected", nil)
				}
			case "connected", "session_connected":
				c.captureConnectedIdentity(ev.Frame)
				go c.pingLoop()
				return c, nil
			}
		}
	}
}

// drainQueuedHandshakeError extracts an upstream exception/error frame that readLoop
// already decoded before an immediate server close aborted Send(session_connect/federate_status).
func drainQueuedHandshakeError(events <-chan InboundEvent) error {
	timer := time.NewTimer(25 * time.Millisecond)
	defer timer.Stop()
	for {
		select {
		case ev, ok := <-events:
			if !ok {
				return nil
			}
			if ev.Err != nil {
				return fmt.Errorf("quick handshake failed: %w", ev.Err)
			}
			if ev.Frame.Type == "error" {
				return fmt.Errorf("quick handshake upstream error: %s", string(ev.Frame.Payload))
			}
		case <-timer.C:
			return nil
		}
	}
}

// Events returns the unmultiplexed inbound event channel for this connection.
// Closed when readLoop exits.
func (c *Conn) Events() <-chan InboundEvent {
	return c.events
}

// DrainStaleFrames discards any idle frames (e.g. keepalive, status, marketplace_refresh_tick)
// that accumulated in the channel while this connection sat idle in the pool.
// Returns (drainedCount, stillAlive). If the channel is closed or has a transport error,
// the connection is closed and stillAlive is false.
func (c *Conn) DrainStaleFrames() (int, bool) {
	if c == nil || !c.Alive() {
		return 0, false
	}
	c.assembler.Reset()
	drained := 0
	for {
		select {
		case ev, ok := <-c.events:
			if !ok || ev.Err != nil {
				c.Close()
				return drained, false
			}
			if c.isFatalIdleFrameForConn(ev.Frame) {
				c.log("warn", "drain found fatal/auth error frame on pooled ws; closing socket", map[string]any{
					"frame_type": ev.Frame.Type,
				})
				c.Close()
				return drained, false
			}
			drained++
		default:
			return drained, true
		}
	}
}

// Done is closed when the connection's readLoop terminates or Close() is called.
func (c *Conn) Done() <-chan struct{} {
	return c.doneCh
}

// IsCBOR reports whether this connection uses Gateway EventStream+CBOR framing.
func (c *Conn) IsCBOR() bool {
	return c != nil && c.isCBOR
}

// Snapshot returns the auth/transport snapshot this connection dialed with.
func (c *Conn) Snapshot() AuthSnapshot {
	if c == nil {
		return AuthSnapshot{}
	}
	c.metaMu.RLock()
	defer c.metaMu.RUnlock()
	return c.snap
}

// Config returns the config snapshot this connection dialed with.
func (c *Conn) Config() config.Config {
	if c == nil {
		return config.Config{}
	}
	c.metaMu.RLock()
	defer c.metaMu.RUnlock()
	return c.cfg
}

// LastThreadID returns the most recent thread_id bound via session_connect on this Conn.
func (c *Conn) LastThreadID() string {
	if c == nil {
		return ""
	}
	c.metaMu.RLock()
	defer c.metaMu.RUnlock()
	return c.lastThreadID
}

// SetLastThreadID records the active thread_id bound via session_connect on this Conn
// so serial cross-conversation reuse knows when to re-send thread session_connect.
func (c *Conn) SetLastThreadID(threadID string) {
	if c == nil {
		return
	}
	next := strings.TrimSpace(threadID)
	c.metaMu.Lock()
	defer c.metaMu.Unlock()
	if prev := c.lastThreadID; prev != "" && prev != next {
		c.priorThreadIDs = appendPriorThread(c.priorThreadIDs, prev)
	}
	for id := range c.ownedThreadIDs {
		if id != "" && id != next {
			c.priorThreadIDs = appendPriorThread(c.priorThreadIDs, id)
		}
	}
	c.priorThreadIDs = removeThreadID(c.priorThreadIDs, next)
	c.lastThreadID = next
	if next != "" {
		c.ownedThreadIDs = map[string]struct{}{next: {}}
	} else {
		c.ownedThreadIDs = nil
	}
}

// AddOwnedThreadID registers an auxiliary thread ID (e.g. a native_outpost kernel_thread_id)
// as belonging to the active turn on this Conn.
func (c *Conn) AddOwnedThreadID(threadID string) {
	id := strings.TrimSpace(threadID)
	if c == nil || id == "" {
		return
	}
	c.metaMu.Lock()
	if c.ownedThreadIDs == nil {
		c.ownedThreadIDs = make(map[string]struct{}, 2)
	}
	c.ownedThreadIDs[id] = struct{}{}
	c.priorThreadIDs = removeThreadID(c.priorThreadIDs, id)
	c.metaMu.Unlock()
}

// OwnedThreadIDs returns a snapshot of all thread IDs owned by the active turn on this Conn.
func (c *Conn) OwnedThreadIDs() map[string]struct{} {
	if c == nil {
		return nil
	}
	c.metaMu.RLock()
	defer c.metaMu.RUnlock()
	if len(c.ownedThreadIDs) == 0 {
		if c.lastThreadID == "" {
			return nil
		}
		return map[string]struct{}{c.lastThreadID: {}}
	}
	out := make(map[string]struct{}, len(c.ownedThreadIDs))
	for k := range c.ownedThreadIDs {
		out[k] = struct{}{}
	}
	return out
}

// SetDedicatedOutpost marks this Conn as exclusively serving a single virtual native_outpost ID
// so frames carrying matching outpost_id automatically authorize and register new kernel_thread_ids.
func (c *Conn) SetDedicatedOutpost(v bool) {
	if c == nil {
		return
	}
	c.metaMu.Lock()
	c.dedicatedOutpost = v
	c.metaMu.Unlock()
}

func (c *Conn) isDedicatedOutpost() bool {
	if c == nil {
		return false
	}
	c.metaMu.RLock()
	defer c.metaMu.RUnlock()
	return c.dedicatedOutpost
}

// maxPriorThreadIDs bounds how many previously served threads are remembered per socket.
const maxPriorThreadIDs = 16

// IsPriorThread reports whether id belongs to a thread this socket served before the
// currently bound one; frames tagged with such ids are stale and must not reach the active turn.
func (c *Conn) IsPriorThread(id string) bool {
	id = strings.TrimSpace(id)
	if c == nil || id == "" {
		return false
	}
	c.metaMu.Lock()
	defer c.metaMu.Unlock()
	if id == c.lastThreadID {
		return false
	}
	if _, owned := c.ownedThreadIDs[id]; owned {
		return false
	}
	for _, prior := range c.priorThreadIDs {
		if prior == id {
			return true
		}
	}
	return false
}

func appendPriorThread(list []string, id string) []string {
	out := removeThreadID(list, id)
	out = append(out, id)
	if len(out) > maxPriorThreadIDs {
		out = append([]string(nil), out[len(out)-maxPriorThreadIDs:]...)
	}
	return out
}

func removeThreadID(list []string, id string) []string {
	out := make([]string, 0, len(list))
	for _, v := range list {
		if v != id {
			out = append(out, v)
		}
	}
	return out
}

// SetTokenRefresh configures periodic idle OAuth token_refresh frames on this Conn.
func (c *Conn) SetTokenRefresh(fn func(ctx context.Context) (string, error), interval time.Duration) {
	if c == nil {
		return
	}
	if interval <= 0 {
		interval = defaultTokenRefreshInterval
	}
	c.metaMu.Lock()
	c.tokenRefresh = fn
	c.tokenEvery = interval
	c.metaMu.Unlock()
}

// RefreshTokenNow sends an AIDP token_refresh frame over the live WebSocket and updates the
// cached IDToken snapshot on success (no-op on Gateway/CBOR sockets).
func (c *Conn) RefreshTokenNow(token string) error {
	trimmed := strings.TrimSpace(token)
	if c == nil || c.isCBOR || trimmed == "" || !c.Alive() {
		return nil
	}
	if err := c.Send(map[string]any{
		"type":  "token_refresh",
		"token": trimmed,
	}); err != nil {
		return err
	}
	c.metaMu.Lock()
	c.snap.IDToken = trimmed
	c.metaMu.Unlock()
	return nil
}

// Alive returns true if the connection has not closed or died.
func (c *Conn) Alive() bool {
	if c == nil || c.dead.Load() {
		return false
	}
	select {
	case <-c.stopCh:
		return false
	case <-c.doneCh:
		return false
	default:
		return true
	}
}

func (c *Conn) touchInbound() {
	now := time.Now().UnixNano()
	c.lastInboundNano.Store(now)
	c.lastActiveNano.Store(now)
}

func (c *Conn) touchActive() {
	c.lastActiveNano.Store(time.Now().UnixNano())
}

func (c *Conn) lastInboundTime() time.Time {
	ns := c.lastInboundNano.Load()
	if ns <= 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

// Send marshals inner JSON and encodes it via AIDP JSON+base64 or Gateway CBOR EventStream.
func (c *Conn) Send(inner any) error {
	if c == nil || c.dead.Load() {
		return errors.New("quick ws connection closed")
	}
	rawInner, err := json.Marshal(inner)
	if err != nil {
		return err
	}

	var wire []byte
	if c.isCBOR {
		wire, err = eventstream.EncodeGatewayRawInputEvent(rawInner)
		if err != nil {
			return err
		}
	} else {
		wire, err = eventstream.EncodeRawInputEvent(rawInner)
		if err != nil {
			return err
		}
	}

	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.dead.Load() || c.ws == nil {
		return errors.New("quick ws connection closed")
	}
	_ = c.ws.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
	if err := c.ws.WriteMessage(websocket.BinaryMessage, wire); err != nil {
		return err
	}
	c.touchActive()
	return nil
}

// SetIdle marks whether this Conn is sitting idle in the connection pool with no active consumer.
// While idle, readLoop discards non-error background frames instead of blocking on a full events buffer,
// ensuring WebSocket pings/pongs continue to flow and preventing readLoop/pingLoop deadlocks.
func (c *Conn) SetIdle(idle bool) {
	if c == nil {
		return
	}
	c.idleEpoch.Add(1)
	c.idleRefusalCount.Store(0)
	c.idle.Store(idle)
	if idle {
		// Non-blocking drain of any buffered frames before parking so a readLoop previously
		// blocked on a full c.events channel is released immediately and can keep reading pings.
		var fatalDetected bool
		for {
			select {
			case ev, ok := <-c.events:
				if !ok {
					return
				}
				if ev.Err == nil && c.isFatalIdleFrameForConn(ev.Frame) {
					fatalDetected = true
				}
			default:
				goto drained
			}
		}
	drained:
		c.assembler.Reset()
		c.metaMu.Lock()
		c.onIdentityUpdate = nil
		c.metaMu.Unlock()
		if fatalDetected {
			c.Close()
		}
	}
}

func (c *Conn) setTerminalErr(err error) {
	if err == nil {
		return
	}
	c.termErrMu.Lock()
	if c.termErr == nil {
		c.termErr = err
	}
	c.termErrMu.Unlock()
}

func (c *Conn) getTerminalErr() error {
	c.termErrMu.Lock()
	defer c.termErrMu.Unlock()
	return c.termErr
}

// closeWithErr records a terminal error (from pingLoop) and closes the connection so readLoop
// (the sole producer/closer of c.events) delivers the error safely without risking send-on-closed-channel.
func (c *Conn) closeWithErr(err error) {
	c.setTerminalErr(err)
	c.Close()
}

// HasPendingChunks reports whether incomplete `_chunked_frame` fragments remain unassembled.
func (c *Conn) HasPendingChunks() bool {
	if c == nil || c.assembler == nil {
		return false
	}
	return c.assembler.HasPendingChunks()
}

// Close terminates the underlying WebSocket and background loops without blocking on stuck TLS writes.
func (c *Conn) Close() {
	if c == nil {
		return
	}
	c.closeOnce.Do(func() {
		c.dead.Store(true)
		close(c.stopCh)
		if c.ws == nil {
			return
		}
		if c.writeMu.TryLock() {
			_ = c.ws.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""), time.Now().Add(200*time.Millisecond))
			_ = c.ws.Close()
			c.writeMu.Unlock()
			return
		}
		// Another goroutine holds writeMu (possibly blocked inside crypto/tls or utls Write holding TLS out.Mutex).
		// Abort the underlying raw TCP conn first so the stuck TLS write unblocks immediately instead of waiting wsWriteTimeout.
		if c.rawConn != nil {
			_ = c.rawConn.SetDeadline(time.Now())
			_ = c.rawConn.Close()
		}
		_ = c.ws.Close()
	})
}

func (c *Conn) readLoop() {
	// Deferred calls run LIFO. The outer guard runs last and only contains a panic in the
	// teardown itself; the inner guard runs FIRST so a decoder/frame-handling panic becomes a
	// terminal error event queued BEFORE c.events is closed. Without that ordering the borrower
	// would see a bare closed channel, which drainTurn treats as a normal end of stream once
	// text_complete was seen, and would report a truncated reply as success.
	defer safego.Recover("transport.readLoop.teardown", nil)
	defer close(c.doneCh)
	defer close(c.events)
	defer c.Close()
	defer safego.Recover("transport.readLoop", c.failFromPanic)

	dec := &eventstream.StreamDecoder{
		Tolerant: true,
		OnWarning: func(msg string) {
			c.log("warn", "eventstream tolerant decode warning", map[string]any{"detail": msg})
		},
	}
	for {
		select {
		case <-c.stopCh:
			if termErr := c.getTerminalErr(); termErr != nil {
				c.pushTerminalError(termErr)
			}
			return
		default:
		}

		msgType, data, err := c.ws.ReadMessage()
		if err != nil {
			if termErr := c.getTerminalErr(); termErr != nil {
				c.pushTerminalError(termErr)
			} else if !c.dead.Load() {
				c.pushTerminalError(err)
			}
			return
		}
		c.touchInbound()
		_ = c.ws.SetReadDeadline(time.Now().Add(wsReadIdleTimeout))

		if msgType == websocket.TextMessage {
			var f Frame
			if jsonErr := json.Unmarshal(data, &f); jsonErr == nil && f.Type != "" {
				f.Raw = append(json.RawMessage(nil), data...)
				c.handleDecodedFrame(f)
			}
			continue
		}

		msgs, decErr := dec.Feed(data)
		if decErr != nil {
			c.pushTerminalError(decErr)
			return
		}
		for _, msg := range msgs {
			var (
				inner   []byte
				handled bool
				exErr   error
			)
			if c.isCBOR {
				inner, handled, exErr = eventstream.ExtractGatewayPayload(msg)
			} else {
				inner, handled, exErr = eventstream.ExtractAIDPPayload(msg)
			}
			if exErr != nil {
				c.pushTerminalError(exErr)
				return
			}
			if !handled || len(inner) == 0 {
				continue
			}

			var f Frame
			if jsonErr := json.Unmarshal(inner, &f); jsonErr != nil {
				c.log("warn", "unmarshal inner ws json frame failed", map[string]any{"error": jsonErr.Error()})
				continue
			}
			f.Raw = append(json.RawMessage(nil), inner...)
			c.handleDecodedFrame(f)
		}
	}
}

// failFromPanic runs on readLoop (the sole producer of c.events) after a recovered panic: it
// records the terminal error and queues it for the active borrower so the turn fails as a
// transport error instead of completing on a truncated stream.
func (c *Conn) failFromPanic(err error) {
	c.setTerminalErr(err)
	c.pushTerminalError(err)
}

// frameHookForTest lets tests inject a panic into frame handling; always nil in production.
var frameHookForTest atomic.Pointer[func(Frame)]

func (c *Conn) handleDecodedFrame(f Frame) {
	if hook := frameHookForTest.Load(); hook != nil {
		(*hook)(f)
	}
	ownThreads := c.OwnedThreadIDs()
	ownOutpost := strings.TrimSpace(c.Snapshot().OutpostID)
	dedicated := c.isDedicatedOutpost()
	recordDedicatedKernel := func(fr Frame) {
		if !dedicated || ownOutpost == "" {
			return
		}
		if !FrameMatchesDedicatedOutpost(fr, ownOutpost) {
			return
		}
		if fr.ThreadID != "" {
			c.AddOwnedThreadID(fr.ThreadID)
		}
		obj := extractMergedFrameMap(fr)
		for _, k := range []string{"kernel_thread_id", "kernelThreadId"} {
			if kt := firstMapString(obj, k); kt != "" {
				c.AddOwnedThreadID(kt)
			}
		}
		ownThreads = c.OwnedThreadIDs()
	}
	isForeign := func(fr Frame) bool {
		if dedicated && ownOutpost != "" {
			if FrameMatchesDedicatedOutpost(fr, ownOutpost) {
				return false
			}
		}
		if len(ownThreads) == 0 {
			return HasAnyForeignSessionIdentity(fr, ownOutpost)
		}
		return IsForeignBroadcastFrameMulti(fr, ownThreads, ownOutpost)
	}
	if strings.TrimSpace(f.Type) == "_chunked_frame" {
		// Never buffer chunk fragments while idle or from a sibling session's broadcast
		// so HasPendingChunks() cannot falsely trigger 502 stream_truncated at turn end.
		if c.idle.Load() || isForeign(f) {
			return
		}
		if assembled, handled, completed, err, originVerified := c.assembler.FeedWithOriginCheckDetailed(f, func(outer Frame, chunk0Data string) (bool, bool) {
			return ClassifyChunkOrigin(outer, chunk0Data, ownThreads, ownOutpost, dedicated)
		}); handled {
			if err != nil {
				c.log("warn", "reassemble _chunked_frame failed", map[string]any{"error": err.Error(), "origin_verified": originVerified})
				// Only close the active socket when the failing fragment assembly belonged to us;
				// ignore malformed/oversized foreign sibling broadcast fragments.
				if !originVerified && !c.idle.Load() {
					return
				}
				if !c.idle.Load() {
					c.closeWithErr(err)
				} else {
					c.Close()
				}
				return
			}
			if completed {
				recordDedicatedKernel(assembled)
				if isForeign(assembled) {
					return
				}
				c.maybeCaptureIdentityFrame(assembled)
				c.pushEvent(InboundEvent{Frame: assembled})
			}
			return
		}
	}
	recordDedicatedKernel(f)
	c.maybeCaptureIdentityFrame(f)
	c.pushEvent(InboundEvent{Frame: f})
}

func (c *Conn) maybeCaptureIdentityFrame(f Frame) {
	switch strings.ToLower(strings.TrimSpace(f.Type)) {
	case "connected", "session_connected", "session_established", "federate_auth_status", "federate_status_ack":
		c.captureConnectedIdentity(f)
	}
}

// pushEvent is called strictly from readLoop (single producer for c.events).
func (c *Conn) pushEvent(ev InboundEvent) {
	if c.idle.Load() && ev.Err == nil {
		// While idle in the pool, a fatal/auth upstream error frame (for example a rejected
		// periodic token_refresh) means this socket is poisoned and must be closed immediately
		// rather than handed to the next borrower only to fail on first send.
		// Ignore session-scoped errors broadcast from a sibling session on the same account.
		if c.isFatalIdleFrameForConn(ev.Frame) {
			c.log("warn", "idle ws received fatal/auth error frame; closing idle socket", map[string]any{
				"frame_type": ev.Frame.Type,
			})
			c.Close()
			return
		}
		// While parked/idle, ONLY auto-refuse late blocking desktop/approval RPCs that
		// provably belong to this socket's own thread and are NOT `tool_call` or
		// `mcp__client_tools` native client-tool approvals (AWS Quick broadcasts account-level
		// frames across sockets, so blind idle refusal kills sibling active native_outpost turns).
		if c.shouldAutoRefuseWhileIdle(ev.Frame) {
			ownTID := c.LastThreadID()
			if resp, desc, handled := AutoRefusalResponseForSession(ev.Frame, ownTID); handled {
				if resp != nil {
					if c.idleRefusalCount.Add(1) > maxIdleAutoRefusals {
						c.log("warn", "idle ws exceeded max auto-refusals; closing socket", map[string]any{"rpc": desc})
						c.Close()
						return
					}
					epoch := c.idleEpoch.Load()
					c.log("warn", "auto-refusing late blocking RPC on idle/parked ws", map[string]any{"rpc": desc})
					safego.Go("transport.idleRefusal", func() {
						if !c.idle.Load() || c.idleEpoch.Load() != epoch || c.dead.Load() {
							return
						}
						_ = c.Send(resp)
					}, nil)
				}
				return
			}
		}
		// Connection sits idle in pool with no active turn reader: drop benign idle frames
		// rather than filling the buffer and blocking ws.ReadMessage / PongHandler.
		return
	}
	select {
	case c.events <- ev:
	case <-c.stopCh:
	}
}

func (c *Conn) isFatalIdleFrameForConn(f Frame) bool {
	if !isFatalIdleFrame(f) {
		return false
	}
	ft := strings.ToLower(strings.TrimSpace(f.Type))
	// Account/socket-level auth errors always poison this socket.
	if ft == "auth_error" || ft == "token_refresh_error" {
		return true
	}
	// Ignore session/outpost-scoped errors explicitly belonging to a sibling session.
	ownThreads := c.OwnedThreadIDs()
	ownOutpost := strings.TrimSpace(c.Snapshot().OutpostID)
	if len(ownThreads) == 0 {
		if HasAnyForeignSessionIdentity(f, ownOutpost) {
			return false
		}
	} else if IsForeignBroadcastFrameMulti(f, ownThreads, ownOutpost) {
		return false
	}
	return true
}

func (c *Conn) shouldAutoRefuseWhileIdle(f Frame) bool {
	ft := strings.ToLower(strings.TrimSpace(f.Type))
	// Never auto-refuse broadcast `tool_call` on an idle/parked socket; sibling native_outpost
	// runs on the same account share account-level broadcasts and would be aborted by capability_denied.
	if ft == "tool_call" {
		return false
	}
	frameSessID, _, _ := ExtractFrameSessionOwnership(f)
	// Never refuse virtual native_outpost tool approvals while idle/parked (sibling owns them).
	if HasAnyVirtualOutpostToolName(f) {
		return false
	}
	ownThreads := c.OwnedThreadIDs()
	ownOutpost := strings.TrimSpace(c.Snapshot().OutpostID)
	if IsForeignBroadcastFrameMulti(f, ownThreads, ownOutpost) {
		return false
	}
	// Require explicit proof that this idle blocking RPC targets THIS socket's own thread or outpost;
	// never auto-refuse session-less or dual-source conflicting broadcasts while idle.
	if frameSessID != "" {
		if explicitIDs := collectExplicitChatThreadIDs(f); len(explicitIDs) > 0 {
			for _, tid := range explicitIDs {
				if _, ok := ownThreads[tid]; !ok {
					return false
				}
			}
		}
		_, owned := ownThreads[frameSessID]
		return owned
	}
	return c.isDedicatedOutpost() && ownOutpost != "" && FrameMatchesDedicatedOutpost(f, ownOutpost)
}

func isFatalIdleFrame(f Frame) bool {
	ft := strings.ToLower(strings.TrimSpace(f.Type))
	switch ft {
	case "auth_error", "token_refresh_error":
		return true
	case "error", "session_error", "stream_error":
		obj := extractFrameMap(f)
		// Structured boolean check so `"turn_fatal": false` never trips false-positive closure.
		for _, k := range []string{"turn_fatal", "turnFatal"} {
			if b, ok := obj[k].(bool); ok && b {
				return true
			}
		}
		// Structured HTTP status check so UUIDs/timestamps containing "401"/"403" never match.
		for _, k := range []string{"status", "status_code", "statusCode", "http_status", "httpStatus"} {
			if st := firstMapInt(obj, k); st == 401 || st == 403 {
				return true
			}
		}
		if codeNum := firstMapInt(obj, "code"); codeNum == 401 || codeNum == 403 {
			return true
		}
		// Inspect only semantic error fields (never session_id / thread_id / message_id / timestamps).
		var errTexts []string
		for _, k := range []string{"code", "error", "error_code", "errorCode", "errorType", "message", "errorMessage", "reason", "detail"} {
			if s := firstMapString(obj, k); s != "" {
				errTexts = append(errTexts, s)
			}
		}
		// Fallback to raw payload only when payload is non-JSON plain text.
		if len(errTexts) == 0 && len(obj) == 0 && len(f.Payload) > 0 {
			errTexts = append(errTexts, string(f.Payload))
		}
		lc := strings.ToLower(strings.Join(errTexts, " "))
		for _, hint := range []string{
			"unauthorized", "unauthenticated", "token expired", "expired token",
			"expiredtoken", "jwt expired", "invalid_token", "invalid token",
			"token_refresh", "forbidden", "access denied", "accessdenied",
		} {
			if strings.Contains(lc, hint) {
				return true
			}
		}
	}
	return false
}

// pushTerminalError delivers a final transport/liveness error from readLoop without ever blocking.
func (c *Conn) pushTerminalError(err error) {
	if err == nil {
		return
	}
	ev := InboundEvent{Err: err}
	select {
	case c.events <- ev:
		return
	default:
	}
	// Make room by dropping one oldest buffered frame so the terminal error is never lost or deadlocked.
	select {
	case <-c.events:
	default:
	}
	select {
	case c.events <- ev:
	default:
	}
}

func (c *Conn) pingLoop() {
	// closeWithErr (not Close) so readLoop delivers the panic as a terminal error event; a bare
	// Close sets dead first and readLoop would then exit without telling the borrower anything.
	defer safego.Recover("transport.pingLoop", c.closeWithErr)
	interval := time.Duration(c.cfg.PingIntervalSeconds) * time.Second
	if interval < 5*time.Second {
		interval = config.DefaultPingIntervalSeconds * time.Second
	}
	jsonTicker := time.NewTicker(interval)
	wsTicker := time.NewTicker(wsControlPingInterval)
	defer jsonTicker.Stop()
	defer wsTicker.Stop()

	// Periodic idle token_refresh check (every 1 minute; triggers actual refresh once tokenEvery elapses).
	tokenCheckTicker := time.NewTicker(1 * time.Minute)
	defer tokenCheckTicker.Stop()
	lastTokenRefresh := time.Now()

	for {
		select {
		case <-c.stopCh:
			return
		case <-tokenCheckTicker.C:
			if c.dead.Load() || c.isCBOR || !c.idle.Load() {
				continue
			}
			c.metaMu.RLock()
			refreshFn := c.tokenRefresh
			every := c.tokenEvery
			c.metaMu.RUnlock()
			if refreshFn == nil || every <= 0 || time.Since(lastTokenRefresh) < every {
				continue
			}
			epoch := c.idleEpoch.Load()
			baseCtx, baseCancel := context.WithTimeout(context.Background(), 15*time.Second)
			stopDone := make(chan struct{})
			go func() {
				select {
				case <-c.stopCh:
					baseCancel()
				case <-baseCtx.Done():
				}
				close(stopDone)
			}()
			newTok, rErr := refreshFn(baseCtx)
			baseCancel()
			<-stopDone
			if !c.idle.Load() || c.idleEpoch.Load() != epoch || c.dead.Load() {
				// Connection was borrowed or cycled while token refresh was in flight;
				// never close or interleave frames on an active borrower's WebSocket.
				continue
			}
			if rErr != nil {
				c.log("warn", "idle ws token_refresh failed; closing idle socket", map[string]any{"error": rErr.Error()})
				c.Close()
				return
			}
			lastTokenRefresh = time.Now()
			if strings.TrimSpace(newTok) != "" && c.idle.Load() && c.idleEpoch.Load() == epoch && !c.dead.Load() {
				if err := c.RefreshTokenNow(newTok); err != nil {
					c.log("warn", "idle ws send token_refresh frame failed; closing idle socket", map[string]any{"error": err.Error()})
					c.Close()
					return
				}
			}
		case <-wsTicker.C:
			if c.dead.Load() {
				return
			}
			if last := c.lastInboundTime(); !last.IsZero() && time.Since(last) > wsReadIdleTimeout {
				// Avoid false liveness kills when readLoop is simply paused by full downstream buffer;
				// only allow an extra 1x window for backpressure before aborting.
				if len(c.events) >= cap(c.events) && time.Since(last) <= wsReadIdleTimeout*2 {
					c.log("warn", "quick ws inbound buffer saturated; deferring liveness timeout", map[string]any{
						"buffered": len(c.events),
					})
					continue
				}
				idleErr := errors.New("quick ws socket liveness timeout")
				c.log("warn", "quick ws socket liveness timeout", map[string]any{"idle_seconds": int(time.Since(last).Seconds())})
				c.closeWithErr(idleErr)
				return
			}
			c.writeMu.Lock()
			var err error
			if !c.dead.Load() && c.ws != nil {
				err = c.ws.WriteControl(websocket.PingMessage, []byte("ka"), time.Now().Add(10*time.Second))
			}
			c.writeMu.Unlock()
			if err != nil {
				c.log("warn", "quick ws control ping failed", map[string]any{"error": err.Error()})
				c.closeWithErr(err)
				return
			}
		case <-jsonTicker.C:
			if c.dead.Load() || c.isCBOR {
				continue
			}
			if err := c.Send(map[string]any{
				"type": "ping",
				"payload": map[string]any{
					"timestamp": time.Now().UnixMilli(),
				},
			}); err != nil {
				c.log("warn", "quick ws json ping failed", map[string]any{"error": err.Error()})
				c.closeWithErr(err)
				return
			}
		}
	}
}

func (c *Conn) log(level, msg string, fields map[string]any) {
	if c.logger != nil {
		c.logger(level, msg, fields)
	}
}
