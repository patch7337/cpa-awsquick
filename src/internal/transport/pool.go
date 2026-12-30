package transport

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/eventstream"
	"github.com/cpa-awsquick/cpa-awsquick/internal/safego"
)

const (
	defaultMaxIdleConns        = 64
	defaultMaxConnsPerAccount  = 4
	defaultMaxIdlePerAccount   = 2
	defaultConnLimitRetryGrace = 300 * time.Millisecond
	connLimitMaxBackoff        = 1 * time.Second
)

// IsConnectionLimitError reports whether err indicates AWS Quick's per-account
// active WebSocket connection cap (currently 5 active connections).
func IsConnectionLimitError(err error) bool {
	if err == nil {
		return false
	}
	var upErr *eventstream.UpstreamError
	if errors.As(err, &upErr) {
		if strings.EqualFold(strings.TrimSpace(upErr.Code), "LimitExceededException") {
			return true
		}
		if strings.Contains(strings.ToLower(upErr.Message), "too many active connections") {
			return true
		}
	}
	lc := strings.ToLower(err.Error())
	return strings.Contains(lc, "limitexceededexception") ||
		strings.Contains(lc, "too many active connections")
}

type ConvPoolKey struct {
	AuthID          string
	ConversationKey string
}

type poolEntry struct {
	key      ConvPoolKey
	conn     *Conn
	inUse    bool
	lastUsed time.Time
}

// Pool manages per-account Primary Shared WebSockets (serially borrowed across
// conversations with exclusive ownership per active turn) plus auxiliary burst
// connections for concurrent requests, keeping zero thread_id frame interleaving.
type Pool struct {
	mu                     sync.Mutex
	entries                map[ConvPoolKey]*poolEntry
	activeExtra            map[*Conn]ConvPoolKey
	waitingDials           map[string]int
	inflightDials          map[string]int
	dialAttempts           map[string]int
	nextDialAllowed        map[string]time.Time
	handshakeTimeout       time.Duration
	idleTTL                time.Duration
	idleTTLOverride        bool
	maxIdle                int
	maxConnsPerAccount     int
	maxIdlePerAccount      int
	connLimitRetryGrace    time.Duration
	tokenRefresher         func(ctx context.Context, authID string) (string, error)
	snapshotTokenRefresher func(ctx context.Context, snap AuthSnapshot) (string, error)
	tokenRefreshEvery      time.Duration
	externalConnCount      func(authID string) int
	externalEvictIdle      func(authID string) int
	configEpoch            uint64
	accountEpoch           map[string]uint64
	lineageEpoch           map[string]uint64
	closed                 bool
	stopCh                 chan struct{}
	stopOnce               sync.Once
	logger                 func(level, msg string, fields map[string]any)
}

func NewPool(logger func(level, msg string, fields map[string]any)) *Pool {
	p := &Pool{
		entries:             make(map[ConvPoolKey]*poolEntry),
		activeExtra:         make(map[*Conn]ConvPoolKey),
		waitingDials:        make(map[string]int),
		inflightDials:       make(map[string]int),
		dialAttempts:        make(map[string]int),
		nextDialAllowed:     make(map[string]time.Time),
		handshakeTimeout:    DefaultHandshakeTimeout,
		idleTTL:             defaultDirectConnIdleTTL,
		maxIdle:             defaultMaxIdleConns,
		maxConnsPerAccount:  defaultMaxConnsPerAccount,
		maxIdlePerAccount:   defaultMaxIdlePerAccount,
		connLimitRetryGrace: defaultConnLimitRetryGrace,
		tokenRefreshEvery:   defaultTokenRefreshInterval,
		configEpoch:         1,
		accountEpoch:        make(map[string]uint64),
		lineageEpoch:        make(map[string]uint64),
		stopCh:              make(chan struct{}),
		logger:              logger,
	}
	go p.idleSweepLoop()
	return p
}

func (p *Pool) SetIdleTTL(d time.Duration) {
	p.mu.Lock()
	p.idleTTL = d
	p.idleTTLOverride = true
	p.mu.Unlock()
}

// SetTokenRefresher registers an optional callback that supplies a fresh OAuth bearer
// token for idle AIDP WebSockets every 12 minutes so long-lived primary connections
// stay authenticated across 30m idle keepalive windows.
func (p *Pool) SetTokenRefresher(fn func(ctx context.Context, authID string) (string, error)) {
	p.mu.Lock()
	p.tokenRefresher = fn
	p.mu.Unlock()
}

// SetSnapshotTokenRefresher registers an epoch-aware callback that supplies a fresh OAuth
// bearer token for idle AIDP WebSockets strictly matching snap.AccountEpoch.
func (p *Pool) SetSnapshotTokenRefresher(fn func(ctx context.Context, snap AuthSnapshot) (string, error)) {
	p.mu.Lock()
	p.snapshotTokenRefresher = fn
	p.mu.Unlock()
}

// SetExternalPoolCoordinator connects an external account WS pool (e.g. nativeoutpost.SessionPool)
// so per-account 5-WS accounting and LimitExceededException idle eviction coordinate across both pools.
func (p *Pool) SetExternalPoolCoordinator(connCount func(authID string) int, evictIdle func(authID string) int) {
	p.mu.Lock()
	p.externalConnCount = connCount
	p.externalEvictIdle = evictIdle
	p.mu.Unlock()
}

// BumpConfigEpoch increments the pool config epoch on plugin.reconfigure so in-flight connections
// dialed under older config close on return instead of re-entering the idle pool.
func (p *Pool) BumpConfigEpoch() {
	p.mu.Lock()
	p.configEpoch++
	p.mu.Unlock()
}

// AccountConnStats returns current dial backoff status and active/total connection counts for authID.
func (p *Pool) AccountConnStats(authID string) (inBackoff bool, activeConns int, totalConns int) {
	inBackoff, active, idle, dialing := p.AccountPoolBreakdown(authID)
	return inBackoff, active + dialing, active + idle + dialing
}

// AccountPoolBreakdown returns granular backoff, active, idle, and dialing counts for authID.
func (p *Pool) AccountPoolBreakdown(authID string) (inBackoff bool, active int, idle int, dialing int) {
	id := strings.TrimSpace(authID)
	if p == nil || id == "" {
		return false, 0, 0, 0
	}
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	if until, ok := p.nextDialAllowed[id]; ok && until.After(now) {
		inBackoff = true
	}
	dialing = p.inflightDials[id]
	for k, e := range p.entries {
		if k.AuthID != id || e == nil || e.conn == nil || !e.conn.Alive() {
			continue
		}
		if e.inUse {
			active++
		} else {
			idle++
		}
	}
	for c, k := range p.activeExtra {
		if k.AuthID == id && c != nil && c.Alive() {
			active++
		}
	}
	return inBackoff, active, idle, dialing
}

// EvictOneIdleForAccount closes the single oldest idle (!inUse) pooled connection for authID.
func (p *Pool) EvictOneIdleForAccount(authID string) bool {
	id := strings.TrimSpace(authID)
	if p == nil || id == "" {
		return false
	}
	var victim *Conn
	p.mu.Lock()
	var oldestKey ConvPoolKey
	var oldestTime time.Time
	hasOldest := false
	for k, e := range p.entries {
		if k.AuthID != id || e == nil || e.inUse {
			continue
		}
		if e.conn == nil || !e.conn.Alive() {
			oldestKey = k
			hasOldest = true
			break
		}
		if !hasOldest || e.lastUsed.Before(oldestTime) {
			oldestKey = k
			oldestTime = e.lastUsed
			hasOldest = true
		}
	}
	if hasOldest {
		if e := p.entries[oldestKey]; e != nil {
			victim = e.conn
		}
		delete(p.entries, oldestKey)
	}
	p.mu.Unlock()
	if victim != nil {
		victim.Close()
		return true
	}
	return false
}

func (p *Pool) effectiveIdleTTLLocked(c *Conn) time.Duration {
	if p.idleTTLOverride {
		return p.idleTTL
	}
	ttl := p.idleTTL
	if ttl <= 0 {
		ttl = defaultDirectConnIdleTTL
	}
	if c == nil {
		return ttl
	}
	snap := c.Snapshot()
	cfg := c.Config()
	if c.IsCBOR() || effectiveSnapProxy(snap, cfg) != "" {
		if ttl > defaultProxiedConnIdleTTL {
			return defaultProxiedConnIdleTTL
		}
	}
	return ttl
}

func (p *Pool) SetHandshakeTimeout(d time.Duration) {
	p.mu.Lock()
	if d > 0 {
		p.handshakeTimeout = d
	}
	p.mu.Unlock()
}

func (p *Pool) SetMaxConnsPerAccount(n int) {
	p.mu.Lock()
	p.maxConnsPerAccount = n
	p.mu.Unlock()
}

func (p *Pool) SetMaxIdlePerAccount(n int) {
	p.mu.Lock()
	p.maxIdlePerAccount = n
	p.mu.Unlock()
}

func (p *Pool) SetConnLimitRetryGrace(d time.Duration) {
	p.mu.Lock()
	if d >= 0 {
		p.connLimitRetryGrace = d
	}
	p.mu.Unlock()
}

func (p *Pool) idleSweepLoop() {
	ticker := time.NewTicker(idleSweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-p.stopCh:
			return
		case <-ticker.C:
			p.sweepIdleSafely(time.Now())
		}
	}
}

// sweepIdleSafely runs one sweep with panic containment so a single bad entry can neither
// crash the host nor permanently stop idle reclamation. Every critical section of the pool
// releases p.mu via defer, so a recovered panic can never leave the mutex held (which would
// silently hang every checkout instead of crashing).
func (p *Pool) sweepIdleSafely(now time.Time) {
	defer safego.Recover("transport.idleSweep", nil)
	p.SweepIdle(now)
}

// SweepIdle closes only idle (!inUse) pooled connections past their effective idle TTL
// (30m for direct OAuth sockets, capped at 20m for proxied or Gateway/CBOR sockets).
// Active checked-out connections are never disrupted.
func (p *Pool) SweepIdle(now time.Time) int {
	retired := p.detachExpiredIdle(now)
	closeConns(retired)
	return len(retired)
}

func (p *Pool) detachExpiredIdle(now time.Time) []*Conn {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.idleTTLOverride && p.idleTTL <= 0 {
		return nil
	}
	var retired []*Conn
	for key, e := range p.entries {
		if e == nil || e.conn == nil {
			delete(p.entries, key)
			continue
		}
		if e.inUse {
			continue
		}
		ttl := p.effectiveIdleTTLLocked(e.conn)
		if !e.conn.Alive() || (ttl > 0 && now.Sub(e.lastUsed) >= ttl) {
			delete(p.entries, key)
			retired = append(retired, e.conn)
		}
	}
	return retired
}

// closeConns closes connections outside p.mu (concurrently when >1 so 25+ black-holed
// sockets tear down within ~200ms rather than blocking for 5+ seconds).
func closeConns(conns []*Conn) {
	if len(conns) == 0 {
		return
	}
	if len(conns) == 1 {
		conns[0].Close()
		return
	}
	var wg sync.WaitGroup
	for _, c := range conns {
		if c == nil {
			continue
		}
		wg.Add(1)
		go func(conn *Conn) {
			defer wg.Done()
			conn.Close()
		}(c)
	}
	wg.Wait()
}

// DialEphemeral creates a brand-new isolated Conn without storing it in the idle cache,
// while tracking it in activeExtra so per-account connection accounting stays accurate until closed/returned.
func (p *Pool) DialEphemeral(ctx context.Context, snap AuthSnapshot, cfg config.Config) (*Conn, error) {
	return p.dialWithBackoff(ctx, snap, cfg, func(c *Conn) {
		p.activeExtra[c] = ConvPoolKey{AuthID: snap.AuthID}
	})
}

// CheckoutConversation checks out an idle healthy Conn for (snap.AuthID, convKey) if one exists,
// or serially borrows any idle healthy Primary Shared Conn belonging to the same snap.AuthID with
// matching connection parameters (re-keying it to convKey under exclusive inUse ownership so multi-window
// IDE sessions share 1 warm WS with zero frame interleaving). Concurrent requests while all sockets are
// busy automatically dial an isolated auxiliary Conn without blocking.
func (p *Pool) CheckoutConversation(ctx context.Context, convKey string, snap AuthSnapshot, cfg config.Config) (*Conn, bool, error) {
	if strings.TrimSpace(convKey) == "" {
		c, err := p.dialWithBackoff(ctx, snap, cfg, func(c *Conn) {
			p.activeExtra[c] = ConvPoolKey{AuthID: snap.AuthID}
		})
		return c, false, err
	}

	key := ConvPoolKey{AuthID: snap.AuthID, ConversationKey: convKey}
	conn, needsTokenSync, stale := p.checkoutIdle(key, snap, cfg)
	closeConns(stale)
	if conn != nil {
		if needsTokenSync {
			if err := conn.RefreshTokenNow(snap.IDToken); err != nil {
				p.DiscardConn(conn)
				conn = nil
			}
		}
		if conn != nil {
			return conn, true, nil
		}
	}

	c, err := p.dialWithBackoff(ctx, snap, cfg, func(c *Conn) {
		if existing, has := p.entries[key]; !has || existing == nil {
			p.entries[key] = &poolEntry{
				key:      key,
				conn:     c,
				inUse:    true,
				lastUsed: time.Now(),
			}
		} else {
			// Another request currently owns the primary slot for this conversation; track extra separately.
			p.activeExtra[c] = key
		}
	})
	if err != nil {
		return nil, false, err
	}

	return c, false, nil
}

// checkoutIdle claims an idle healthy socket for key (exact match first, then the freshest idle
// Primary Shared socket of the same account) and returns stale entries it detached; the caller
// closes them outside p.mu. When an AIDP socket matches all parameters except a refreshed IDToken,
// it is still reused with needsTokenSync=true so the caller sends an in-band token_refresh frame.
func (p *Pool) checkoutIdle(key ConvPoolKey, snap AuthSnapshot, cfg config.Config) (*Conn, bool, []*Conn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var stale []*Conn

	matchConn := func(c *Conn) (ok bool, needsTokenSync bool) {
		if sameConnParams(c.Snapshot(), snap, c.Config(), cfg) {
			return true, false
		}
		if !c.IsCBOR() && sameConnParamsExceptToken(c.Snapshot(), snap, c.Config(), cfg) && strings.TrimSpace(snap.IDToken) != "" {
			return true, true
		}
		return false, false
	}

	// 1. Exact conversation match first.
	if e, ok := p.entries[key]; ok && e != nil && !e.inUse {
		if e.conn != nil && e.conn.Alive() && e.conn.configEpoch == p.configEpoch {
			if matched, syncTok := matchConn(e.conn); matched {
				e.inUse = true
				e.lastUsed = time.Now()
				e.conn.SetIdle(false)
				return e.conn, syncTok, stale
			}
		}
		if e.conn != nil {
			stale = append(stale, e.conn)
		}
		delete(p.entries, key)
	}

	// 2. Single-account Primary Shared WS serial borrow: reuse the freshest idle healthy socket
	// on the same AuthID across different conversations when no entry exists yet for key.
	if _, alreadyOccupied := p.entries[key]; alreadyOccupied || snap.AuthID == "" {
		return nil, false, stale
	}
	var bestKey ConvPoolKey
	var bestEntry *poolEntry
	bestNeedsSync := false
	for k, e := range p.entries {
		if k.AuthID != snap.AuthID || e == nil || e.inUse {
			continue
		}
		if e.conn == nil || !e.conn.Alive() || e.conn.configEpoch != p.configEpoch {
			delete(p.entries, k)
			if e.conn != nil {
				stale = append(stale, e.conn)
			}
			continue
		}
		matched, syncTok := matchConn(e.conn)
		if !matched {
			continue
		}
		if bestEntry == nil || e.lastUsed.After(bestEntry.lastUsed) {
			bestKey = k
			bestEntry = e
			bestNeedsSync = syncTok
		}
	}
	if bestEntry == nil {
		return nil, false, stale
	}
	delete(p.entries, bestKey)
	bestEntry.key = key
	bestEntry.inUse = true
	bestEntry.lastUsed = time.Now()
	bestEntry.conn.SetIdle(false)
	p.entries[key] = bestEntry
	return bestEntry.conn, bestNeedsSync, stale
}

// ReturnConversation returns a checked-out Conn back to idle cache when healthy,
// or closes it if unhealthy or superseded.
func (p *Pool) ReturnConversation(convKey string, conn *Conn, healthy bool) {
	if conn == nil {
		return
	}
	if strings.TrimSpace(convKey) == "" {
		p.forgetExtra(conn)
		conn.Close()
		return
	}
	key := ConvPoolKey{AuthID: conn.Snapshot().AuthID, ConversationKey: convKey}
	closeConns(p.releaseConversation(key, conn, healthy, time.Now()))
}

func (p *Pool) forgetExtra(conn *Conn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.activeExtra, conn)
}

// releaseConversation re-idles (or detaches) conn under p.mu and returns the connections the
// caller must close outside the lock.
func (p *Pool) releaseConversation(key ConvPoolKey, conn *Conn, healthy bool, now time.Time) []*Conn {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		delete(p.activeExtra, conn)
		if e, ok := p.entries[key]; ok && e != nil && e.conn == conn {
			delete(p.entries, key)
		}
		return []*Conn{conn}
	}
	epochMatch := conn.configEpoch == p.configEpoch && !conn.poisoned.Load()
	if _, isExtra := p.activeExtra[conn]; isExtra {
		delete(p.activeExtra, conn)
		if healthy && epochMatch && conn.Alive() {
			if existing, has := p.entries[key]; !has || existing == nil {
				conn.SetIdle(true)
				p.entries[key] = &poolEntry{key: key, conn: conn, inUse: false, lastUsed: now}
				return p.evictIdleOverflowLocked(key)
			}
		}
		return []*Conn{conn}
	}

	e, ok := p.entries[key]
	if !ok || e == nil || e.conn != conn {
		return []*Conn{conn}
	}
	if healthy && epochMatch && conn.Alive() {
		e.inUse = false
		e.lastUsed = now
		conn.SetIdle(true)
		return p.evictIdleOverflowLocked(key)
	}
	delete(p.entries, key)
	return []*Conn{conn}
}

func (p *Pool) evictIdleOverflowLocked(keepKey ConvPoolKey) []*Conn {
	var victims []*Conn

	// 1. Evict dead idle entries first so they never consume account or global slots.
	for k, e := range p.entries {
		if e == nil || e.inUse {
			continue
		}
		if e.conn == nil || !e.conn.Alive() {
			delete(p.entries, k)
			if e.conn != nil {
				victims = append(victims, e.conn)
			}
		}
	}

	// 2. Enforce per-account idle cap to stay safely below AWS Quick's 5-connection limit.
	if p.maxIdlePerAccount >= 0 && keepKey.AuthID != "" {
		for {
			acctIdle := 0
			var oldestKey ConvPoolKey
			var oldestTime time.Time
			hasOldest := false
			for k, e := range p.entries {
				if e == nil || e.inUse || k.AuthID != keepKey.AuthID {
					continue
				}
				acctIdle++
				if k == keepKey && p.maxIdlePerAccount > 0 {
					continue
				}
				if !hasOldest || e.lastUsed.Before(oldestTime) {
					hasOldest = true
					oldestKey = k
					oldestTime = e.lastUsed
				}
			}
			if acctIdle <= p.maxIdlePerAccount || !hasOldest {
				break
			}
			victim := p.entries[oldestKey]
			delete(p.entries, oldestKey)
			if victim != nil && victim.conn != nil {
				victims = append(victims, victim.conn)
			}
		}
	}

	// 3. Enforce global idle cap.
	if p.maxIdle > 0 {
		for {
			idleCount := 0
			var oldestKey ConvPoolKey
			var oldestTime time.Time
			hasOldest := false
			for k, e := range p.entries {
				if e == nil || e.inUse {
					continue
				}
				idleCount++
				if k == keepKey {
					continue
				}
				if !hasOldest || e.lastUsed.Before(oldestTime) {
					hasOldest = true
					oldestKey = k
					oldestTime = e.lastUsed
				}
			}
			if idleCount <= p.maxIdle || !hasOldest {
				break
			}
			victim := p.entries[oldestKey]
			delete(p.entries, oldestKey)
			if victim != nil && victim.conn != nil {
				victims = append(victims, victim.conn)
			}
		}
	}

	return victims
}

// prepareDialSlotLocked cleans dead entries for authID, counts entries + activeExtra + inflightDials,
// and proactively evicts oldest idle connections when the account is already at or above maxConnsPerAccount.
// Caller must hold p.mu; returned conns must be closed outside p.mu.
func (p *Pool) prepareDialSlotLocked(authID string) []*Conn {
	if authID == "" {
		return nil
	}
	var toClose []*Conn
	for k, e := range p.entries {
		if k.AuthID != authID || e == nil || e.inUse {
			continue
		}
		if e.conn == nil || !e.conn.Alive() {
			delete(p.entries, k)
			if e.conn != nil {
				toClose = append(toClose, e.conn)
			}
		}
	}
	if p.maxConnsPerAccount > 0 {
		extCount := 0
		if p.externalConnCount != nil {
			extCount = p.externalConnCount(authID)
		}
		for {
			total := p.inflightDials[authID] + extCount
			var oldestKey ConvPoolKey
			var oldestTime time.Time
			hasOldest := false
			for k, e := range p.entries {
				if k.AuthID != authID || e == nil {
					continue
				}
				total++
				if !e.inUse && (!hasOldest || e.lastUsed.Before(oldestTime)) {
					hasOldest = true
					oldestKey = k
					oldestTime = e.lastUsed
				}
			}
			for c, k := range p.activeExtra {
				if c == nil || !c.Alive() {
					delete(p.activeExtra, c)
					continue
				}
				if k.AuthID == authID {
					total++
				}
			}
			if total < p.maxConnsPerAccount || !hasOldest {
				break
			}
			victim := p.entries[oldestKey]
			delete(p.entries, oldestKey)
			if victim != nil && victim.conn != nil {
				toClose = append(toClose, victim.conn)
			}
		}
	}
	return toClose
}

// evictAllIdleForAccount closes every idle (!inUse) pooled connection for authID
// without disrupting any active in-flight requests. Returns (evictedIdle, activeCount).
func (p *Pool) evictAllIdleForAccount(authID string) (int, int) {
	if authID == "" {
		return 0, 0
	}
	toClose, active := p.detachIdleForAccount(authID)
	closeConns(toClose)
	return len(toClose), active
}

func (p *Pool) evictAllIdleForAccountForEpoch(authID string, acctEpoch, snapAccountEpoch uint64) (int, int, bool) {
	if authID == "" {
		return 0, 0, true
	}
	toClose, active, okEpoch := p.detachIdleForAccountForEpoch(authID, true, acctEpoch, snapAccountEpoch)
	if !okEpoch {
		return 0, active, false
	}
	closeConns(toClose)
	return len(toClose), active, true
}

func (p *Pool) detachIdleForAccount(authID string) ([]*Conn, int) {
	toClose, active, _ := p.detachIdleForAccountForEpoch(authID, false, 0, 0)
	return toClose, active
}

func (p *Pool) detachIdleForAccountForEpoch(authID string, checkEpoch bool, acctEpoch, snapAccountEpoch uint64) ([]*Conn, int, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if checkEpoch && authID != "" {
		if p.accountEpoch[authID] != acctEpoch || (snapAccountEpoch > 0 && snapAccountEpoch < p.lineageEpoch[authID]) {
			return nil, 0, false
		}
	}
	var toClose []*Conn
	active := 0
	for k, e := range p.entries {
		if k.AuthID != authID || e == nil {
			continue
		}
		if e.inUse {
			active++
			continue
		}
		delete(p.entries, k)
		if e.conn != nil {
			toClose = append(toClose, e.conn)
		}
	}
	for c, k := range p.activeExtra {
		if c == nil || !c.Alive() {
			delete(p.activeExtra, c)
			continue
		}
		if k.AuthID == authID {
			active++
		}
	}
	return toClose, active, true
}

// DiscardConn detaches only this specific Conn instance from the pool (entries or activeExtra)
// and closes it outside p.mu, without disturbing any other concurrent conversation's socket.
func (p *Pool) DiscardConn(conn *Conn) {
	if conn == nil {
		return
	}
	p.mu.Lock()
	delete(p.activeExtra, conn)
	for k, e := range p.entries {
		if e != nil && e.conn == conn {
			delete(p.entries, k)
			break
		}
	}
	p.mu.Unlock()
	conn.Close()
}

// DropConversation removes any cached connection for (authID, convKey) and closes idle ones.
// Active in-use connections are detached from the pool so they close cleanly on return without
// killing an in-flight stream mid-turn.
func (p *Pool) DropConversation(authID, convKey string) {
	key := ConvPoolKey{AuthID: authID, ConversationKey: convKey}
	closeConns(func() []*Conn {
		p.mu.Lock()
		defer p.mu.Unlock()
		var closeList []*Conn
		if e := p.entries[key]; e != nil {
			delete(p.entries, key)
			if e.conn != nil {
				if !e.inUse {
					closeList = append(closeList, e.conn)
				} else {
					e.conn.poisoned.Store(true)
					e.conn.configEpoch = 0
					p.activeExtra[e.conn] = key
				}
			}
		}
		for c, k := range p.activeExtra {
			if c == nil || !c.Alive() {
				if k == key || (authID != "" && k.AuthID == authID) {
					delete(p.activeExtra, c)
				}
			} else if k == key {
				c.poisoned.Store(true)
				c.configEpoch = 0
			}
		}
		return closeList
	}())
}

// EvictIdleForAccount closes ONLY idle (!inUse) pooled connections for authID without
// detaching active in-use streams or clearing the account's dial backoff state.
func (p *Pool) EvictIdleForAccount(authID string) int {
	toClose, _ := p.detachIdleForAccount(authID)
	closeConns(toClose)
	return len(toClose)
}

// DropAccount detaches all pooled connections for authID and closes idle ones immediately
// without aborting active in-flight streams on other goroutines.
func (p *Pool) DropAccount(authID string) {
	_ = p.DropAccountIdle(authID)
}

// DropAccountIdle detaches all pooled connections for authID (used on auth/credential
// invalidation), closes idle ones immediately, and moves still-active in-use connections into
// activeExtra with epoch=0 so active-slot accounting and Shutdown() stay accurate while those
// old-token sockets close cleanly upon turn completion instead of re-pooling.
func (p *Pool) DropAccountIdle(authID string) int {
	return p.dropAccountIdleCore(authID, 0)
}

// DropAccountForLineageChange detaches all pooled connections for authID on an account-lineage
// replacement, bumping both pool-drop fencing epoch (accountEpoch) and lineageEpoch atomically.
func (p *Pool) DropAccountForLineageChange(authID string, newLineageEpoch uint64) int {
	return p.dropAccountIdleCore(authID, newLineageEpoch)
}

// ResetLineageEpochIfIdle clears p.lineageEpoch[authID] only when authID has no live
// pooled, active, waiting, or inflight-dialing connections, its lineageEpoch does not exceed
// maxEvictedEpoch, and isStillEvicted confirms the account has not been re-activated in auth.
// p.accountEpoch is intentionally retained monotonically until idle >4096 pruning.
func (p *Pool) ResetLineageEpochIfIdle(authID string, maxEvictedEpoch uint64, isStillEvicted func(string) bool) {
	id := strings.TrimSpace(authID)
	if p == nil || id == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.waitingDials[id] > 0 || p.inflightDials[id] > 0 {
		return
	}
	for k := range p.entries {
		if k.AuthID == id {
			return
		}
	}
	for _, k := range p.activeExtra {
		if k.AuthID == id {
			return
		}
	}
	if maxEvictedEpoch > 0 && p.lineageEpoch[id] > maxEvictedEpoch {
		return
	}
	if isStillEvicted != nil && !isStillEvicted(id) {
		return
	}
	delete(p.lineageEpoch, id)
}

func (p *Pool) dropAccountIdleCore(authID string, newLineageEpoch uint64) int {
	closeList := func() []*Conn {
		p.mu.Lock()
		defer p.mu.Unlock()
		if authID != "" {
			if p.accountEpoch == nil {
				p.accountEpoch = make(map[string]uint64)
			}
			p.accountEpoch[authID]++
			if newLineageEpoch > 0 {
				if p.lineageEpoch == nil {
					p.lineageEpoch = make(map[string]uint64)
				}
				cur := p.lineageEpoch[authID] + 1
				if newLineageEpoch > cur {
					cur = newLineageEpoch
				}
				p.lineageEpoch[authID] = cur
			}
		}
		var list []*Conn
		for k, e := range p.entries {
			if k.AuthID == authID {
				delete(p.entries, k)
				if e == nil || e.conn == nil {
					continue
				}
				if !e.inUse {
					list = append(list, e.conn)
				} else {
					e.conn.poisoned.Store(true)
					e.conn.configEpoch = 0
					p.activeExtra[e.conn] = k
				}
			}
		}
		for c, k := range p.activeExtra {
			if k.AuthID == authID {
				if c == nil || !c.Alive() {
					delete(p.activeExtra, c)
				} else {
					c.poisoned.Store(true)
					c.configEpoch = 0
				}
			}
		}
		delete(p.dialAttempts, authID)
		delete(p.nextDialAllowed, authID)
		if len(p.accountEpoch) > 4096 || len(p.lineageEpoch) > 4096 {
			inUse := make(map[string]struct{})
			for k := range p.entries {
				inUse[k.AuthID] = struct{}{}
			}
			for _, k := range p.activeExtra {
				inUse[k.AuthID] = struct{}{}
			}
			for id, n := range p.waitingDials {
				if n > 0 {
					inUse[id] = struct{}{}
				}
			}
			for id, n := range p.inflightDials {
				if n > 0 {
					inUse[id] = struct{}{}
				}
			}
			for k := range p.accountEpoch {
				if len(p.accountEpoch) <= 4096 {
					break
				}
				if k == authID {
					continue
				}
				if _, busy := inUse[k]; !busy {
					delete(p.accountEpoch, k)
					if p.lineageEpoch[k] == 0 {
						delete(p.lineageEpoch, k)
					}
				}
			}
			for len(p.lineageEpoch) > 4096 {
				var (
					minKey string
					minEp  uint64
					found  bool
				)
				for k, v := range p.lineageEpoch {
					if k == authID {
						continue
					}
					if _, busy := inUse[k]; busy {
						continue
					}
					if !found || v < minEp || (v == minEp && k < minKey) {
						minKey = k
						minEp = v
						found = true
					}
				}
				if !found {
					break
				}
				delete(p.lineageEpoch, minKey)
			}
		}
		return list
	}()
	closeConns(closeList)
	return len(closeList)
}

// CloseAllIdle closes all idle (!inUse) pooled WebSockets without shutting down the
// background idleSweepLoop (safe for Quiesce/reconfigure cycles).
func (p *Pool) CloseAllIdle() {
	closeConns(func() []*Conn {
		p.mu.Lock()
		defer p.mu.Unlock()
		var closeList []*Conn
		for k, e := range p.entries {
			if e == nil || !e.inUse {
				delete(p.entries, k)
				if e != nil && e.conn != nil {
					closeList = append(closeList, e.conn)
				}
			}
		}
		return closeList
	}())
}

// CloseAll shuts down every idle and active WebSocket in the pool.
func (p *Pool) CloseAll() {
	p.stopOnce.Do(func() {
		if p.stopCh != nil {
			close(p.stopCh)
		}
	})

	closeConns(func() []*Conn {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.closed = true
		var closeList []*Conn
		for k, e := range p.entries {
			delete(p.entries, k)
			if e != nil && e.conn != nil {
				closeList = append(closeList, e.conn)
			}
		}
		for c := range p.activeExtra {
			delete(p.activeExtra, c)
			closeList = append(closeList, c)
		}
		return closeList
	}())
}

func (p *Pool) dialWithBackoff(ctx context.Context, snap AuthSnapshot, cfg config.Config, onConnectedLocked func(*Conn)) (*Conn, error) {
	var (
		waitUntil  time.Time
		hsTimeout  time.Duration
		retryGrace time.Duration
		dialEpoch  uint64
		acctEpoch  uint64
		extEvict   func(authID string) int
	)
	func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		waitUntil = p.nextDialAllowed[snap.AuthID]
		hsTimeout = p.handshakeTimeout
		retryGrace = p.connLimitRetryGrace
		dialEpoch = p.configEpoch
		if snap.AuthID != "" {
			acctEpoch = p.accountEpoch[snap.AuthID]
			if p.waitingDials == nil {
				p.waitingDials = make(map[string]int)
			}
			p.waitingDials[snap.AuthID]++
		}
		extEvict = p.externalEvictIdle
	}()
	waitingReleased := false
	releaseWaitingLocked := func() {
		if waitingReleased || snap.AuthID == "" {
			return
		}
		waitingReleased = true
		if p.waitingDials[snap.AuthID] > 1 {
			p.waitingDials[snap.AuthID]--
		} else {
			delete(p.waitingDials, snap.AuthID)
		}
	}
	defer func() {
		p.mu.Lock()
		releaseWaitingLocked()
		p.mu.Unlock()
	}()

	if delay := time.Until(waitUntil); delay > 0 {
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}

	// Atomically verify account epoch, evict idle slots (accounting for concurrent inflight dials),
	// and reserve an inflight dial slot.
	staleAbort := false
	evictList := func() []*Conn {
		p.mu.Lock()
		defer p.mu.Unlock()
		releaseWaitingLocked()
		if snap.AuthID != "" && (p.accountEpoch[snap.AuthID] != acctEpoch || (snap.AccountEpoch > 0 && snap.AccountEpoch < p.lineageEpoch[snap.AuthID])) {
			staleAbort = true
			return nil
		}
		list := p.prepareDialSlotLocked(snap.AuthID)
		if snap.AuthID != "" {
			p.inflightDials[snap.AuthID]++
		}
		return list
	}()
	if staleAbort {
		return nil, errors.New("ws dial aborted: account superseded during backoff")
	}
	closeConns(evictList)
	proactiveEvicted := len(evictList)
	// If local pool had no idle sockets left but external pool holds parked sockets pushing
	// total open WS to AWS Quick's hard 5-WS ceiling, proactively reclaim external idle slot(s).
	if extEvict != nil && snap.AuthID != "" && p.maxConnsPerAccount > 0 && !p.isDialEpochStale(snap.AuthID, acctEpoch, snap.AccountEpoch) {
		_, act, idl, dng := p.AccountPoolBreakdown(snap.AuthID)
		p.mu.Lock()
		extFn := p.externalConnCount
		p.mu.Unlock()
		if extFn != nil {
			extCount := extFn(snap.AuthID)
			if act+idl+dng+extCount > 5 && !p.isDialEpochStale(snap.AuthID, acctEpoch, snap.AccountEpoch) {
				proactiveEvicted += extEvict(snap.AuthID)
			}
		}
	}

	releasedSlot := false
	releaseSlotLocked := func() {
		if releasedSlot || snap.AuthID == "" {
			return
		}
		releasedSlot = true
		if p.inflightDials[snap.AuthID] > 1 {
			p.inflightDials[snap.AuthID]--
		} else {
			delete(p.inflightDials, snap.AuthID)
		}
	}
	defer func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		releaseSlotLocked()
	}()

	if p.isDialEpochStale(snap.AuthID, acctEpoch, snap.AccountEpoch) {
		return nil, errors.New("ws dial aborted: account superseded before dial")
	}
	conn, err := Dial(ctx, snap, cfg, hsTimeout, p.logger)
	if err != nil && IsConnectionLimitError(err) {
		if evictedIdle, activeConns, okEpoch := p.evictAllIdleForAccountForEpoch(snap.AuthID, acctEpoch, snap.AccountEpoch); okEpoch {
			evictedExternal := 0
			// Only sacrifice parked native outpost sessions when standard idle eviction freed nothing.
			if extEvict != nil && snap.AuthID != "" && evictedIdle == 0 && !p.isDialEpochStale(snap.AuthID, acctEpoch, snap.AccountEpoch) {
				evictedExternal = extEvict(snap.AuthID)
			}
			if p.logger != nil {
				p.logger("warn", "ws dial hit account connection limit; evicted idle connections", map[string]any{
					"auth_id":           snap.AuthID,
					"evicted_idle":      evictedIdle,
					"evicted_external":  evictedExternal,
					"proactive_evicted": proactiveEvicted,
					"active_conns":      activeConns,
				})
			}
			if evictedIdle > 0 || evictedExternal > 0 || proactiveEvicted > 0 {
				if retryGrace > 0 {
					timer := time.NewTimer(retryGrace)
					select {
					case <-ctx.Done():
						timer.Stop()
						return nil, ctx.Err()
					case <-timer.C:
					}
				}
				if !p.isDialEpochStale(snap.AuthID, acctEpoch, snap.AccountEpoch) {
					conn, err = Dial(ctx, snap, cfg, hsTimeout, p.logger)
				}
			}
		}
	}
	if err != nil {
		if !errors.Is(err, context.Canceled) && !errors.Is(ctx.Err(), context.Canceled) {
			p.recordFailureForEpoch(snap.AuthID, true, acctEpoch, snap.AccountEpoch, err)
		}
		return nil, err
	}
	conn.configEpoch = dialEpoch

	p.mu.Lock()
	defer p.mu.Unlock()
	releaseSlotLocked()
	if p.closed {
		conn.Close()
		return nil, errors.New("transport pool is closed")
	}
	if snap.AuthID != "" && (p.accountEpoch[snap.AuthID] != acctEpoch || (snap.AccountEpoch > 0 && snap.AccountEpoch < p.lineageEpoch[snap.AuthID])) {
		// Account lineage was replaced while this dial was in flight: mark poisoned so
		// it completes its single caller safely without entering the new account's idle pool.
		conn.poisoned.Store(true)
		conn.configEpoch = 0
		p.activeExtra[conn] = ConvPoolKey{AuthID: snap.AuthID}
		return conn, nil
	}
	p.dialAttempts[snap.AuthID] = 0
	delete(p.nextDialAllowed, snap.AuthID)
	if (p.snapshotTokenRefresher != nil || p.tokenRefresher != nil) && snap.AuthID != "" && !conn.IsCBOR() {
		snapRefresher := p.snapshotTokenRefresher
		refresher := p.tokenRefresher
		authSnap := snap
		every := p.tokenRefreshEvery
		conn.SetTokenRefresh(func(rctx context.Context) (string, error) {
			p.mu.Lock()
			superseded := conn.poisoned.Load() || (authSnap.AccountEpoch > 0 && authSnap.AccountEpoch < p.lineageEpoch[authSnap.AuthID])
			p.mu.Unlock()
			if superseded {
				return "", errors.New("connection superseded by account replacement")
			}
			if snapRefresher != nil {
				return snapRefresher(rctx, authSnap)
			}
			return refresher(rctx, authSnap.AuthID)
		}, every)
	}
	if onConnectedLocked != nil {
		onConnectedLocked(conn)
	}
	return conn, nil
}

func (p *Pool) isDialEpochStale(authID string, acctEpoch, snapAccountEpoch uint64) bool {
	if authID == "" {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.accountEpoch[authID] != acctEpoch || (snapAccountEpoch > 0 && snapAccountEpoch < p.lineageEpoch[authID])
}

func (p *Pool) recordFailure(authID string, err error) {
	p.recordFailureForEpoch(authID, false, 0, 0, err)
}

func (p *Pool) recordFailureForEpoch(authID string, checkEpoch bool, acctEpoch, snapAccountEpoch uint64, err error) {
	var hsErr *HandshakeError
	if errors.As(err, &hsErr) && (hsErr.StatusCode == 401 || hsErr.StatusCode == 403) {
		return
	}
	limitErr := IsConnectionLimitError(err)
	p.mu.Lock()
	defer p.mu.Unlock()
	if checkEpoch && authID != "" && (p.accountEpoch[authID] != acctEpoch || (snapAccountEpoch > 0 && snapAccountEpoch < p.lineageEpoch[authID])) {
		return
	}
	attempt := p.dialAttempts[authID] + 1
	p.dialAttempts[authID] = attempt
	backoff := 500 * time.Millisecond << min(attempt-1, 5)
	maxBackoff := 15 * time.Second
	if limitErr {
		maxBackoff = connLimitMaxBackoff
	}
	if backoff > maxBackoff {
		backoff = maxBackoff
	}
	p.nextDialAllowed[authID] = time.Now().Add(backoff)
}

func effectiveSnapHost(s AuthSnapshot, cfg config.Config) string {
	if h := strings.TrimSpace(s.WSHost); h != "" {
		return h
	}
	return strings.TrimSpace(cfg.WSHost)
}

func effectiveSnapProxy(s AuthSnapshot, cfg config.Config) string {
	p := strings.TrimSpace(s.ProxyURL)
	if p == "" {
		p = strings.TrimSpace(cfg.ProxyURL)
	}
	if strings.EqualFold(p, "direct") {
		return ""
	}
	return p
}

func firstNonEmptyStrPool(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func sameConnParams(a, b AuthSnapshot, aCfg, bCfg config.Config) bool {
	return a.IDToken == b.IDToken && sameConnParamsExceptToken(a, b, aCfg, bCfg)
}

func sameConnParamsExceptToken(a, b AuthSnapshot, aCfg, bCfg config.Config) bool {
	return a.NormalizedProvider() == b.NormalizedProvider() &&
		config.NormalizeBuildStage(firstNonEmptyStrPool(a.Stage, aCfg.BuildStage)) == config.NormalizeBuildStage(firstNonEmptyStrPool(b.Stage, bCfg.BuildStage)) &&
		effectiveSnapHost(a, aCfg) == effectiveSnapHost(b, bCfg) &&
		a.EffectiveWSPath(aCfg) == b.EffectiveWSPath(bCfg) &&
		a.OutpostID == b.OutpostID &&
		effectiveSnapProxy(a, aCfg) == effectiveSnapProxy(b, bCfg) &&
		a.ActorARN == b.ActorARN &&
		(b.AccountEpoch == 0 || a.AccountEpoch == 0 || a.AccountEpoch == b.AccountEpoch) &&
		(b.ClientInstanceID == "" || a.ClientInstanceID == b.ClientInstanceID) &&
		aCfg.ClientVersion == bCfg.ClientVersion &&
		aCfg.TLSFingerprint == bCfg.TLSFingerprint &&
		aCfg.PingIntervalSeconds == bCfg.PingIntervalSeconds &&
		aCfg.AllowInsecureLocalTLS == bCfg.AllowInsecureLocalTLS
}
