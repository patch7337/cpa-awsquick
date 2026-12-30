package auth

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/accountgov"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/outpost"
	"github.com/cpa-awsquick/cpa-awsquick/internal/safego"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
)

const (
	defaultLoginTTL  = 10 * time.Minute
	oidcClientName   = "AmazonQuick-Desktop"
	enterpriseScope  = "openid profile email"
	userInfoEndpoint = "/integration/quick-work/user-info"
)

type loginSession struct {
	mu           sync.Mutex
	state        string
	nonce        string
	pkceVer      string
	port         int
	redirectURI  string
	cfg          config.Config
	authDir      string
	proxyURL     string
	accountProxy string
	expiresAt    time.Time

	oauthProvider string
	buildStage    string
	region        string

	status            string
	message           string
	authData          abi.AuthData
	discoveryInFlight bool
	discoveryDone     bool
	completing        bool

	clientID              string
	clientSecret          string
	clientSecretExpiresAt int64
	idcRegion             string
	issuerURL             string
	tenantURL             string
	oidcBase              string
	authEndpoint          string
	tokenEndpoint         string
	awsAccountID          string
	accountName           string
	wsPath                string

	ln  net.Listener
	ln6 net.Listener
	srv *http.Server
}

func (s *loginSession) closeServer() {
	s.mu.Lock()
	srv := s.srv
	ln := s.ln
	ln6 := s.ln6
	s.srv = nil
	s.ln = nil
	s.ln6 = nil
	s.mu.Unlock()
	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = srv.Shutdown(ctx)
		cancel()
	}
	if ln != nil {
		_ = ln.Close()
	}
	if ln6 != nil {
		_ = ln6.Close()
	}
}

type Manager struct {
	cfgStore *config.Store
	logger   outpost.Logger
	outpost  *outpost.Registrar

	loginMu        sync.Mutex
	loginClosed    bool
	callbackBindMu sync.Mutex
	sessions       map[string]*loginSession

	tokens       *tokenCache
	agents       *agentStateStore
	persistLocks *refKeyLockMap

	bgMu                 sync.Mutex
	wsPool               *transport.Pool
	coord                *accountgov.Coordinator
	hostBridge           abi.HostBridge
	hostProxyURL         string
	hostAuthDir          string
	accountReplacedHooks []func(authID string)
	bgCtx                context.Context
	bgCancel             context.CancelFunc
	bgClosed             bool
	bgWG                 *sync.WaitGroup
	pendingBGDrains      []<-chan struct{}
	agentSyncSem         chan struct{}

	agentPollInterval time.Duration
	agentPollTimeout  time.Duration
}

// SetPool attaches the shared transport.Pool so background WS operations
// (such as auto-managed chat agent sync) respect per-account WS limits.
func (m *Manager) SetPool(p *transport.Pool) {
	if m == nil {
		return
	}
	m.bgMu.Lock()
	m.wsPool = p
	m.bgMu.Unlock()
}

// SetCoordinator attaches the unified per-account WS/Run resource coordinator.
func (m *Manager) SetCoordinator(c *accountgov.Coordinator) {
	if m == nil {
		return
	}
	m.bgMu.Lock()
	m.coord = c
	m.bgMu.Unlock()
}

func (m *Manager) getCoordinator() *accountgov.Coordinator {
	if m == nil {
		return nil
	}
	m.bgMu.Lock()
	c := m.coord
	m.bgMu.Unlock()
	return c
}

// SetHostBridge attaches an optional HostBridge so rotated OIDC tokens and newly
// auto-provisioned chat agents are persisted immediately via host.auth.save.
func (m *Manager) SetHostBridge(b abi.HostBridge) {
	if m == nil {
		return
	}
	m.bgMu.Lock()
	m.hostBridge = b
	m.bgMu.Unlock()
}

func (m *Manager) getHostBridge() abi.HostBridge {
	if m == nil {
		return nil
	}
	m.bgMu.Lock()
	b := m.hostBridge
	m.bgMu.Unlock()
	if b != nil {
		return b
	}
	if hb, ok := m.logger.(abi.HostBridge); ok {
		return hb
	}
	return nil
}

// RecordHostProxy records the latest host proxy URL observed from CPA RPCs
// (including empty string when the host clears global proxy-url on reload).
func (m *Manager) RecordHostProxy(hostProxy string) {
	if m == nil {
		return
	}
	px := strings.TrimSpace(hostProxy)
	m.bgMu.Lock()
	m.hostProxyURL = px
	m.bgMu.Unlock()
}

// HostProxyURL returns the last observed host proxy URL.
func (m *Manager) HostProxyURL() string {
	if m == nil {
		return ""
	}
	m.bgMu.Lock()
	px := m.hostProxyURL
	m.bgMu.Unlock()
	return px
}

// RecordHostAuthDir remembers the host auth directory so PersistCredentialToHost
// can detect nested subdirectory auth files even when Name is only a basename.
func (m *Manager) RecordHostAuthDir(authDir string) {
	if m == nil {
		return
	}
	d := strings.TrimSpace(authDir)
	if d == "" {
		return
	}
	m.bgMu.Lock()
	m.hostAuthDir = d
	m.bgMu.Unlock()
}

// HostAuthDir returns the last observed host auth directory.
func (m *Manager) HostAuthDir() string {
	if m == nil {
		return ""
	}
	m.bgMu.Lock()
	d := m.hostAuthDir
	m.bgMu.Unlock()
	return d
}

// ResolveBackgroundProxy resolves the effective outbound proxy for background refresh/cleanup
// calls, enforcing account proxy (or "direct") > plugin cfg.ProxyURL > host ProxyURL.
func (m *Manager) ResolveBackgroundProxy(_ string, cred Credential, cfg config.Config) string {
	state := ResolveAccountProxyState(nil, nil, nil, cred.ProxyURL)
	return state.EffectiveProxy(cfg.ProxyURL, m.HostProxyURL())
}

func (m *Manager) acquirePersistLock(authID string) func() {
	if m == nil || m.persistLocks == nil {
		return func() {}
	}
	return m.persistLocks.acquire(authID)
}

// SetAccountReplacedHook registers a callback invoked when an authID's disk credential
// changes account/tenant lineage so downstream pools/caches evict stale account state.
func (m *Manager) SetAccountReplacedHook(fn func(authID string)) {
	m.AddAccountReplacedSubscriber(fn)
}

// AddAccountReplacedSubscriber appends a subscriber to the account-lineage eviction bus.
func (m *Manager) AddAccountReplacedSubscriber(fn func(authID string)) {
	if m == nil || fn == nil {
		return
	}
	m.bgMu.Lock()
	m.accountReplacedHooks = append(m.accountReplacedHooks, fn)
	m.bgMu.Unlock()
}

// SetOnEpochEvicted registers a callback invoked when an inactive account's epoch entry
// is evicted from the bounded tokenCache epoch map so transport.Pool can clear idle lineage state.
func (m *Manager) SetOnEpochEvicted(fn func(authID string, evictedEpoch uint64)) {
	if m == nil || m.tokens == nil {
		return
	}
	m.tokens.setOnEpochEvicted(fn)
}

// IsAccountEpochEvicted reports whether authID currently has neither an active cached entry
// nor a live tracked epoch entry in tokenCache (used to guard ResetLineageEpochIfIdle against ABA races).
func (m *Manager) IsAccountEpochEvicted(authID string) bool {
	if m == nil || m.tokens == nil {
		return false
	}
	return m.tokens.isEpochStillEvicted(authID)
}

// AccountEpoch returns the monotonic per-AuthID epoch, incremented strictly on account-lineage replacement.
func (m *Manager) AccountEpoch(authID string) uint64 {
	if m == nil || m.tokens == nil {
		return 0
	}
	return m.tokens.epoch(authID)
}

func (m *Manager) handleAccountLineageChange(authID string) uint64 {
	id := strings.TrimSpace(authID)
	if m == nil || id == "" {
		return 0
	}
	var newEpoch uint64
	if m.tokens != nil {
		newEpoch = m.tokens.bumpEpoch(id)
		m.tokens.delete(id)
	}
	if m.agents != nil {
		m.agents.forgetAccountAtEpoch(id, newEpoch)
	}
	if p := m.getPool(); p != nil {
		p.DropAccountForLineageChange(id, newEpoch)
	}
	m.bgMu.Lock()
	hooks := append([]func(string){}, m.accountReplacedHooks...)
	m.bgMu.Unlock()
	for _, cb := range hooks {
		if cb != nil {
			cb(id)
		}
	}
	return newEpoch
}

func (m *Manager) bgContext() context.Context {
	if m == nil {
		return context.Background()
	}
	m.bgMu.Lock()
	ctx := m.bgCtx
	m.bgMu.Unlock()
	if ctx == nil {
		return context.Background()
	}
	return ctx
}

func (m *Manager) getPool() *transport.Pool {
	if m == nil {
		return nil
	}
	m.bgMu.Lock()
	p := m.wsPool
	m.bgMu.Unlock()
	return p
}

// OnReconfigure clears agent provisioning cooldowns when agent or network/endpoint configuration changes.
func (m *Manager) OnReconfigure(prev, next config.Config) {
	if m == nil || m.agents == nil {
		return
	}
	if prev.ChatAgentName != next.ChatAgentName ||
		prev.ChatAgentID != next.ChatAgentID ||
		prev.AutoProvisionAgent != next.AutoProvisionAgent ||
		prev.ProxyURL != next.ProxyURL ||
		prev.WSHost != next.WSHost ||
		prev.WSPath != next.WSPath ||
		prev.OutpostIDOverride != next.OutpostIDOverride ||
		prev.UseStoredOutpostID != next.UseStoredOutpostID ||
		prev.OutpostRegistrationURL != next.OutpostRegistrationURL ||
		prev.TenantURL != next.TenantURL ||
		prev.BuildStage != next.BuildStage ||
		prev.TLSFingerprint != next.TLSFingerprint ||
		prev.AllowInsecureLocalTLS != next.AllowInsecureLocalTLS {
		m.agents.resetCooldowns()
	}
}

func NewManager(cfgStore *config.Store, logger outpost.Logger) *Manager {
	bgCtx, bgCancel := context.WithCancel(context.Background())
	return &Manager{
		cfgStore:     cfgStore,
		logger:       logger,
		outpost:      outpost.NewRegistrar(logger),
		sessions:     make(map[string]*loginSession),
		tokens:       newTokenCache(defaultMaxCachedCredentials),
		agents:       newAgentStateStore(defaultMaxTrackedAgents),
		persistLocks: newRefKeyLockMap(defaultMaxCachedCredentials),
		bgCtx:        bgCtx,
		bgCancel:     bgCancel,
		bgWG:         &sync.WaitGroup{},
		agentSyncSem: make(chan struct{}, 3),
	}
}

func (m *Manager) sealAndSnapshotBGDrainsLocked() []<-chan struct{} {
	if m.bgWG != nil {
		wg := m.bgWG
		ch := make(chan struct{})
		go func() {
			defer safego.Recover("auth.wait_bg", nil)
			defer close(ch)
			wg.Wait()
		}()
		m.pendingBGDrains = append(m.pendingBGDrains, ch)
	}
	m.bgWG = &sync.WaitGroup{}
	var kept []<-chan struct{}
	for _, ch := range m.pendingBGDrains {
		select {
		case <-ch:
		default:
			kept = append(kept, ch)
		}
	}
	m.pendingBGDrains = kept
	return append([]<-chan struct{}(nil), kept...)
}

// Quiesce cancels and waits up to ctx for in-flight background tasks (e.g. agent instruction sync)
// across all prior drain generations without aborting active interactive browser OAuth login sessions.
func (m *Manager) Quiesce(ctx context.Context) error {
	if m == nil {
		return nil
	}
	m.bgMu.Lock()
	oldCancel := m.bgCancel
	if !m.bgClosed {
		m.bgCtx, m.bgCancel = context.WithCancel(context.Background())
	}
	drains := m.sealAndSnapshotBGDrainsLocked()
	m.bgMu.Unlock()
	if oldCancel != nil {
		oldCancel()
	}

	for _, ch := range drains {
		if ctx == nil {
			<-ch
			continue
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func (m *Manager) Shutdown() {
	m.ShutdownContext(context.Background())
}

// ShutdownContext stops all login servers and waits for pending background drain generations,
// honoring ctx's deadline so a stuck background goroutine cannot hang plugin teardown indefinitely.
func (m *Manager) ShutdownContext(ctx context.Context) {
	if m == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	m.bgMu.Lock()
	m.bgClosed = true
	cancel := m.bgCancel
	drains := m.sealAndSnapshotBGDrainsLocked()
	m.bgMu.Unlock()
	if cancel != nil {
		cancel()
	}
	m.loginMu.Lock()
	m.loginClosed = true
	sessions := make([]*loginSession, 0, len(m.sessions))
	for _, s := range m.sessions {
		sessions = append(sessions, s)
	}
	m.sessions = make(map[string]*loginSession)
	m.loginMu.Unlock()
	var srvWG sync.WaitGroup
	for _, s := range sessions {
		s := s
		srvWG.Add(1)
		go func() {
			defer srvWG.Done()
			s.closeServer()
		}()
	}
	srvDone := make(chan struct{})
	go func() {
		defer safego.Recover("auth.shutdown_servers", nil)
		defer close(srvDone)
		srvWG.Wait()
	}()
	select {
	case <-srvDone:
	case <-ctx.Done():
		return
	}
	for _, ch := range drains {
		select {
		case <-ch:
		case <-ctx.Done():
			return
		}
	}
}

func isEnterpriseProvider(provider string) bool {
	p := config.NormalizeOAuthProvider(provider)
	return p == config.OAuthProviderEnterprise || p == config.OAuthProviderGateway
}

// StartLogin creates a Discovery + OIDC/OAuth2 PKCE loopback session across Social, Enterprise,
// Gateway, and Social-Gateway modes and returns a URL-safe state matching CPA requirements.
func (m *Manager) StartLogin(ctx context.Context, req abi.AuthLoginStartRequest) (abi.AuthLoginStartResponse, error) {
	cfg := m.cfgStore.Get()
	if !cfg.Enabled {
		return abi.AuthLoginStartResponse{}, abi.NewError(abi.ErrorCodeNotImplemented, "cpa-awsquick plugin is disabled by configuration", http.StatusServiceUnavailable)
	}
	state, err := randomHex(16)
	if err != nil {
		return abi.AuthLoginStartResponse{}, err
	}
	nonce, err := randomHex(12)
	if err != nil {
		return abi.AuthLoginStartResponse{}, err
	}
	pkceVer, pkceChallenge, err := generatePKCE()
	if err != nil {
		return abi.AuthLoginStartResponse{}, err
	}

	oauthProvider := config.NormalizeOAuthProvider(firstNonEmpty(
		metaString(req.Metadata, "oauth_provider", "provider", "oauthProvider"),
		cfg.OAuthProvider,
	))
	buildStage := config.NormalizeBuildStage(firstNonEmpty(
		metaString(req.Metadata, "build_stage", "stage", "buildStage"),
		cfg.BuildStage,
	))
	region := firstNonEmpty(
		metaString(req.Metadata, "region", "idc_region", "idcRegion"),
		cfg.Region,
		cfg.IDCRegion,
		config.DefaultSocialIDCRegion,
	)
	if !strings.EqualFold(region, "dynamic") && !config.IsValidAWSRegion(region) {
		return abi.AuthLoginStartResponse{}, abi.NewError(abi.ErrorCodeRequestScoped, fmt.Sprintf("invalid AWS region %q", region), http.StatusBadRequest)
	}

	m.bgMu.Lock()
	closed := m.bgClosed
	m.bgMu.Unlock()
	if closed {
		return abi.AuthLoginStartResponse{}, abi.NewError(abi.ErrorCodeTransientTransport, "auth manager is shutting down", http.StatusServiceUnavailable)
	}

	bindLocked := false
	unlockBind := func() {
		if bindLocked {
			bindLocked = false
			m.callbackBindMu.Unlock()
		}
	}
	if cfg.OAuthCallbackPort > 0 {
		m.callbackBindMu.Lock()
		bindLocked = true
		defer unlockBind()
	}

	const maxActiveLoginSessions = 16
	var toClose []*loginSession
	m.loginMu.Lock()
	now := time.Now().UTC()
	for k, existing := range m.sessions {
		if now.After(existing.expiresAt) {
			toClose = append(toClose, existing)
			delete(m.sessions, k)
			continue
		}
		if cfg.OAuthCallbackPort > 0 && existing.port == cfg.OAuthCallbackPort {
			existing.mu.Lock()
			st := existing.status
			existing.mu.Unlock()
			toClose = append(toClose, existing)
			if st == abi.AuthLoginStatusPending {
				delete(m.sessions, k)
			} else {
				// Completed/errored login still awaiting PollLogin: release its loopback TCP
				// listener without discarding the pending poll result.
				existing.port = 0
			}
		}
	}
	for len(m.sessions) >= maxActiveLoginSessions {
		var oldestKey string
		var oldestExp time.Time
		for k, existing := range m.sessions {
			if oldestKey == "" || existing.expiresAt.Before(oldestExp) {
				oldestKey = k
				oldestExp = existing.expiresAt
			}
		}
		if oldestKey == "" {
			break
		}
		toClose = append(toClose, m.sessions[oldestKey])
		delete(m.sessions, oldestKey)
	}
	m.loginMu.Unlock()
	for _, existing := range toClose {
		existing.closeServer()
	}

	callbackHost := "127.0.0.1"
	if isEnterpriseProvider(oauthProvider) {
		callbackHost = "localhost"
	}

	var (
		ln    net.Listener
		ln6   net.Listener
		lnErr error
		port  int
	)
	for bindAttempt := 0; bindAttempt < 6; bindAttempt++ {
		listenAddr := "127.0.0.1:0"
		if cfg.OAuthCallbackPort > 0 {
			listenAddr = fmt.Sprintf("127.0.0.1:%d", cfg.OAuthCallbackPort)
		}
		ln, lnErr = net.Listen("tcp", listenAddr)
		if lnErr != nil {
			if cfg.OAuthCallbackPort <= 0 {
				break
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		port = ln.Addr().(*net.TCPAddr).Port
		// Dual-stack protection for enterprise/gateway `http://localhost:<port>` callbacks:
		// bind [::1]:<same_port> so browsers preferring IPv6 loopback connect to us instead of
		// failing or hitting an unprivileged process squatting on [::1].
		if callbackHost == "localhost" {
			l6, err6 := net.Listen("tcp6", fmt.Sprintf("[::1]:%d", port))
			if err6 == nil {
				ln6 = l6
				break
			}
			if cfg.OAuthCallbackPort <= 0 && isAddrInUseError(err6) {
				_ = ln.Close()
				ln = nil
				lnErr = err6
				continue
			}
		}
		break
	}
	if lnErr != nil || ln == nil {
		if ln6 != nil {
			_ = ln6.Close()
		}
		if ln != nil {
			_ = ln.Close()
		}
		return abi.AuthLoginStartResponse{}, fmt.Errorf("listen loopback oauth callback: %w", lnErr)
	}
	redirectURI := fmt.Sprintf("http://%s:%d", callbackHost, port)

	metaProxy := ""
	if req.Metadata != nil {
		if raw, ok := req.Metadata["proxy_url"].(string); ok {
			metaProxy = strings.TrimSpace(raw)
		}
	}
	proxyState := ResolveAccountProxyState(nil, nil, nil, metaProxy)
	m.RecordHostProxy(req.Host.ProxyURL)
	m.RecordHostAuthDir(req.Host.AuthDir)
	proxyURL := proxyState.EffectiveProxy(cfg.ProxyURL, req.Host.ProxyURL)

	sess := &loginSession{
		state:         state,
		nonce:         nonce,
		pkceVer:       pkceVer,
		port:          port,
		redirectURI:   redirectURI,
		cfg:           cfg,
		authDir:       req.Host.AuthDir,
		proxyURL:      proxyURL,
		accountProxy:  proxyState.StorageValue(),
		expiresAt:     time.Now().UTC().Add(defaultLoginTTL),
		oauthProvider: oauthProvider,
		buildStage:    buildStage,
		region:        region,
		status:        abi.AuthLoginStatusPending,
		ln:            ln,
		ln6:           ln6,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		m.handleDiscoveryCallback(sess, pkceChallenge, w, r)
	})
	mux.HandleFunc("/index.html", func(w http.ResponseWriter, r *http.Request) {
		m.handleOIDCCallback(sess, w, r)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		m.handleOIDCCallback(sess, w, r)
	})
	sess.srv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	// Captured before the goroutine starts: closeServer nils sess.srv under sess.mu, so reading
	// the field from the goroutine would race (and could dereference nil).
	srv := sess.srv
	serveOn := func(listener net.Listener, label string) {
		go func() {
			defer safego.Recover(label, func(err error) {
				sess.mu.Lock()
				if sess.status == abi.AuthLoginStatusPending {
					sess.status = abi.AuthLoginStatusError
					sess.message = err.Error()
				}
				sess.mu.Unlock()
			})
			if serveErr := srv.Serve(listener); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
				sess.mu.Lock()
				if sess.status == abi.AuthLoginStatusPending {
					sess.status = abi.AuthLoginStatusError
					sess.message = serveErr.Error()
				}
				sess.mu.Unlock()
			}
		}()
	}
	m.loginMu.Lock()
	if m.loginClosed || (ctx != nil && ctx.Err() != nil) {
		m.loginMu.Unlock()
		sess.closeServer()
		unlockBind()
		if ctx != nil && ctx.Err() != nil {
			return abi.AuthLoginStartResponse{}, ctx.Err()
		}
		return abi.AuthLoginStartResponse{}, abi.NewError(abi.ErrorCodeTransientTransport, "auth manager is shutting down", http.StatusServiceUnavailable)
	}
	m.sessions[state] = sess
	m.loginMu.Unlock()
	serveOn(ln, "auth.oauthCallbackServer")
	if ln6 != nil {
		serveOn(ln6, "auth.oauthCallbackServer6")
	}
	// Release fixed-port bind lock immediately after the loopback listener is bound and
	// registered so downstream OIDC registration network I/O never blocks concurrent logins.
	unlockBind()

	time.AfterFunc(defaultLoginTTL, func() {
		defer safego.Recover("auth.loginExpiry", nil)
		var expired *loginSession
		m.loginMu.Lock()
		if cur, ok := m.sessions[state]; ok && cur == sess {
			delete(m.sessions, state)
			expired = cur
		}
		m.loginMu.Unlock()
		if expired != nil {
			expired.closeServer()
		}
	})

	awsAllowedDomains := trustedAWSOAuthDomainSuffixes
	failStart := func(msg string) (abi.AuthLoginStartResponse, error) {
		sess.closeServer()
		m.loginMu.Lock()
		if cur, ok := m.sessions[state]; ok && cur == sess {
			delete(m.sessions, state)
		}
		m.loginMu.Unlock()
		return abi.AuthLoginStartResponse{}, abi.NewError(abi.ErrorCodeRequestScoped, msg, http.StatusBadRequest)
	}

	if authEp := metaString(req.Metadata, "auth_endpoint", "authEndpoint"); authEp != "" {
		tokEp := metaString(req.Metadata, "token_endpoint", "tokenEndpoint")
		cid := metaString(req.Metadata, "client_id", "clientId")
		if tokEp != "" && cid != "" {
			tenantURL := firstNonEmpty(metaString(req.Metadata, "tenant_url", "tenantUrl"), cfg.TenantURL)
			issuerMeta := metaString(req.Metadata, "issuer_url", "issuerUrl", "issuer")
			wsPathMeta := metaString(req.Metadata, "ws_path", "wsPath")
			var epDomains []string
			if !isEnterpriseProvider(oauthProvider) {
				epDomains = awsAllowedDomains
			}
			if vErr := validateOAuthCallbackURLWithProxy(authEp, cfg.AllowInsecureLocalTLS, epDomains, "", proxyURL); vErr != nil {
				return failStart("invalid auth_endpoint: " + vErr.Error())
			}
			if vErr := validateOAuthCallbackURLWithProxy(tokEp, cfg.AllowInsecureLocalTLS, epDomains, "", proxyURL); vErr != nil {
				return failStart("invalid token_endpoint: " + vErr.Error())
			}
			if tenantURL != "" {
				if vErr := validateOAuthCallbackURLWithProxy(tenantURL, cfg.AllowInsecureLocalTLS, awsAllowedDomains, cfg.TenantURL, proxyURL); vErr != nil {
					return failStart("invalid tenant_url: " + vErr.Error())
				}
			}
			if issuerMeta != "" {
				if vErr := validateOAuthCallbackURLWithProxy(issuerMeta, cfg.AllowInsecureLocalTLS, epDomains, cfg.IssuerURL, proxyURL); vErr != nil {
					return failStart("invalid issuer_url: " + vErr.Error())
				}
			}
			if wsPathMeta != "" {
				if vErr := config.ValidateWSPath(wsPathMeta); vErr != nil {
					return failStart("invalid ws_path: " + vErr.Error())
				}
			}
			sess.mu.Lock()
			sess.clientID = cid
			sess.clientSecret = metaString(req.Metadata, "client_secret", "clientSecret")
			sess.authEndpoint = authEp
			sess.tokenEndpoint = tokEp
			sess.tenantURL = strings.TrimRight(tenantURL, "/")
			sess.issuerURL = issuerMeta
			sess.awsAccountID = metaString(req.Metadata, "aws_account_id", "awsAccountId")
			sess.accountName = metaString(req.Metadata, "account_name", "accountName")
			sess.wsPath = wsPathMeta
			sess.mu.Unlock()

			scope := firstNonEmpty(metaString(req.Metadata, "scope"), enterpriseScope)
			authURL := buildEnterpriseAuthorizeURL(authEp, cid, redirectURI, state, pkceChallenge, scope)
			return abi.AuthLoginStartResponse{
				Provider:  ProviderID,
				URL:       authURL,
				State:     state,
				ExpiresAt: sess.expiresAt,
				Metadata: map[string]any{
					"callback_url":   redirectURI,
					"nonce":          nonce,
					"oauth_mode":     "direct_oidc",
					"oauth_provider": oauthProvider,
					"build_stage":    buildStage,
				},
			}, nil
		}
	}

	if !isEnterpriseProvider(oauthProvider) && shouldUseDirectOIDC(cfg, req.Metadata) {
		idcRegion := firstNonEmpty(metaString(req.Metadata, "idc_region", "idcRegion"), cfg.IDCRegion, region, config.DefaultSocialIDCRegion)
		issuerURL := firstNonEmpty(metaString(req.Metadata, "issuer_url", "issuerUrl"), cfg.IssuerURL, config.DefaultSocialIssuerURL)
		tenantURL := firstNonEmpty(metaString(req.Metadata, "tenant_url", "tenantUrl"), cfg.TenantURL)
		if tenantURL == "" && oauthProvider != config.OAuthProviderSocialGateway {
			tenantURL = config.SocialDataPlaneURL(buildStage)
		}
		if issuerURL != "" {
			if vErr := validateOAuthCallbackURLWithProxy(issuerURL, cfg.AllowInsecureLocalTLS, nil, cfg.IssuerURL, proxyURL); vErr != nil {
				return failStart("invalid issuer_url: " + vErr.Error())
			}
		}
		if tenantURL != "" {
			if vErr := validateOAuthCallbackURLWithProxy(tenantURL, cfg.AllowInsecureLocalTLS, awsAllowedDomains, cfg.TenantURL, proxyURL); vErr != nil {
				return failStart("invalid tenant_url: " + vErr.Error())
			}
		}
		oidcBase := strings.TrimRight(strings.TrimSpace(cfg.OAuthOIDCBaseURL), "/")
		if oidcBase == "" {
			if !config.IsValidAWSRegion(idcRegion) {
				return failStart("invalid idc_region format")
			}
			oidcBase = fmt.Sprintf("https://oidc.%s.amazonaws.com", idcRegion)
		} else if vErr := validateOAuthCallbackURLWithProxy(oidcBase, cfg.AllowInsecureLocalTLS, nil, cfg.OAuthOIDCBaseURL, proxyURL); vErr != nil {
			return failStart("invalid oidc base url: " + vErr.Error())
		}
		scope := config.SocialScopeForStage(buildStage)

		regResp, regErr := m.registerOIDCClient(ctx, cfg, proxyURL, oidcBase, redirectURI, issuerURL, scope)
		if regErr != nil {
			sess.closeServer()
			m.loginMu.Lock()
			if cur, ok := m.sessions[state]; ok && cur == sess {
				delete(m.sessions, state)
			}
			m.loginMu.Unlock()
			return abi.AuthLoginStartResponse{}, fmt.Errorf("oidc client registration failed: %w", regErr)
		}

		m.loginMu.Lock()
		stillActive := m.sessions[state] == sess
		m.loginMu.Unlock()
		if !stillActive {
			sess.closeServer()
			return abi.AuthLoginStartResponse{}, abi.NewError(abi.ErrorCodeTransientTransport, "oauth callback port was preempted by a newer login session; retry login", http.StatusConflict)
		}

		sess.mu.Lock()
		sess.clientID = regResp.ClientID
		sess.clientSecret = regResp.ClientSecret
		sess.clientSecretExpiresAt = regResp.ClientSecretExpiresAt
		sess.idcRegion = idcRegion
		sess.issuerURL = issuerURL
		sess.tenantURL = strings.TrimRight(tenantURL, "/")
		sess.oidcBase = oidcBase
		sess.mu.Unlock()

		authURL := buildAuthorizeURL(oidcBase, regResp.ClientID, redirectURI, state, pkceChallenge, scope)
		return abi.AuthLoginStartResponse{
			Provider:  ProviderID,
			URL:       authURL,
			State:     state,
			ExpiresAt: sess.expiresAt,
			Metadata: map[string]any{
				"callback_url":   redirectURI,
				"nonce":          nonce,
				"oauth_mode":     "direct_oidc",
				"oauth_provider": oauthProvider,
				"build_stage":    buildStage,
			},
		}, nil
	}

	discoveryMeta := metaString(req.Metadata, "discovery_url", "discoveryUrl")
	if discoveryMeta != "" {
		if vErr := validateOAuthCallbackURLWithProxy(discoveryMeta, cfg.AllowInsecureLocalTLS, awsAllowedDomains, cfg.OAuthDiscoveryBaseURL, proxyURL); vErr != nil {
			return failStart("invalid discovery_url: " + vErr.Error())
		}
	}
	discoveryBase := firstNonEmpty(
		discoveryMeta,
		strings.TrimSpace(cfg.OAuthDiscoveryBaseURL),
	)
	if discoveryBase == "" {
		if isEnterpriseProvider(oauthProvider) {
			discoveryBase = config.EnterpriseDiscoveryURL(buildStage, region)
		} else {
			discoveryBase = config.SocialDiscoveryURL(buildStage)
		}
	}
	qwSurface := fmt.Sprintf("desktop:%s:%d:%s", nonce, port, cfg.ClientVersion)
	sep := "?"
	if strings.Contains(discoveryBase, "?") {
		sep = "&"
	}
	loginURL := discoveryBase + sep + "qwSurface=" + url.QueryEscape(qwSurface)

	return abi.AuthLoginStartResponse{
		Provider:  ProviderID,
		URL:       loginURL,
		State:     state,
		ExpiresAt: sess.expiresAt,
		Metadata: map[string]any{
			"callback_url":   redirectURI,
			"nonce":          nonce,
			"oauth_mode":     "discovery",
			"oauth_provider": oauthProvider,
			"build_stage":    buildStage,
		},
	}, nil
}

func shouldUseDirectOIDC(cfg config.Config, meta map[string]any) bool {
	mode := strings.ToLower(strings.TrimSpace(firstNonEmpty(metaString(meta, "oauth_mode", "oauthMode"), cfg.OAuthMode, config.DefaultOAuthMode)))
	switch mode {
	case "direct_oidc":
		return true
	case "discovery":
		return false
	default:
		if firstNonEmpty(metaString(meta, "issuer_url", "issuerUrl"), cfg.IssuerURL) != "" {
			return true
		}
		if isMetaTruthy(meta, "is_webui") && firstNonEmpty(metaString(meta, "tenant_url", "tenantUrl"), cfg.TenantURL) != "" {
			return true
		}
		return false
	}
}

func metaString(meta map[string]any, keys ...string) string {
	if len(meta) == 0 {
		return ""
	}
	for _, k := range keys {
		if v, ok := meta[k]; ok {
			if s, okStr := v.(string); okStr && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func isMetaTruthy(meta map[string]any, key string) bool {
	if len(meta) == 0 {
		return false
	}
	v, ok := meta[key]
	if !ok {
		return false
	}
	switch x := v.(type) {
	case bool:
		return x
	case string:
		switch strings.ToLower(strings.TrimSpace(x)) {
		case "1", "true", "yes", "on":
			return true
		}
	}
	return false
}

func (m *Manager) PollLogin(ctx context.Context, req abi.AuthLoginPollRequest) (abi.AuthLoginPollResponse, error) {
	if !m.cfgStore.Get().Enabled {
		return abi.AuthLoginPollResponse{}, abi.NewError(abi.ErrorCodeNotImplemented, "cpa-awsquick plugin is disabled by configuration", http.StatusServiceUnavailable)
	}
	state := strings.TrimSpace(req.State)
	if state == "" {
		return abi.AuthLoginPollResponse{
			Status:  abi.AuthLoginStatusError,
			Message: "missing login state",
		}, nil
	}

	m.loginMu.Lock()
	sess, ok := m.sessions[state]
	m.loginMu.Unlock()
	if !ok {
		return abi.AuthLoginPollResponse{
			Status:  abi.AuthLoginStatusError,
			Message: "unknown or expired oauth login session",
		}, nil
	}

	sess.mu.Lock()
	status := sess.status
	msg := sess.message
	authData := sess.authData
	expired := time.Now().UTC().After(sess.expiresAt)
	authDir := sess.authDir
	if strings.TrimSpace(req.Host.AuthDir) != "" {
		authDir = req.Host.AuthDir
	}
	sess.mu.Unlock()

	if status == abi.AuthLoginStatusSuccess {
		sess.closeServer()
		m.loginMu.Lock()
		delete(m.sessions, state)
		m.loginMu.Unlock()
		return abi.AuthLoginPollResponse{
			Status: abi.AuthLoginStatusSuccess,
			Auth:   authData,
		}, nil
	}
	if status == abi.AuthLoginStatusError {
		sess.closeServer()
		m.loginMu.Lock()
		delete(m.sessions, state)
		m.loginMu.Unlock()
		return abi.AuthLoginPollResponse{
			Status:  abi.AuthLoginStatusError,
			Message: msg,
		}, nil
	}
	if expired {
		sess.closeServer()
		m.loginMu.Lock()
		delete(m.sessions, state)
		m.loginMu.Unlock()
		return abi.AuthLoginPollResponse{
			Status:  abi.AuthLoginStatusError,
			Message: "oauth login session timed out",
		}, nil
	}

	if authDir != "" {
		if doneResp, handled := m.tryProcessCPAFileCallback(ctx, sess, authDir); handled {
			if doneResp.Status != abi.AuthLoginStatusPending {
				sess.closeServer()
				m.loginMu.Lock()
				delete(m.sessions, state)
				m.loginMu.Unlock()
			}
			return doneResp, nil
		}
	}

	return abi.AuthLoginPollResponse{
		Status: abi.AuthLoginStatusPending,
	}, nil
}
