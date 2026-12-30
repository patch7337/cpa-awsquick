package nativeoutpost

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/attachment"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickapi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/safego"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
)

const (
	// MaxConcurrentNativeRunsPerAccount reflects AWS Quick's hard per-account limit of 2
	// concurrent active runs (a parked native WS awaiting tool_result still holds 1 run slot).
	MaxConcurrentNativeRunsPerAccount = 2
	DefaultParkedIdleTTL              = 15 * time.Minute
	unregisterCleanupTimeout          = 10 * time.Second
)

// Conn abstracts a live WebSocket transport connection for a native outpost session.
type Conn interface {
	Send(inner any) error
	Events() <-chan transport.InboundEvent
	Alive() bool
	Close()
}

var _ Conn = (*transport.Conn)(nil)

// ParkedSession holds a live per-conversation native outpost WebSocket awaiting `tool_result`.
type ParkedSession struct {
	Key                   string
	AuthID                string
	AccountEpoch          uint64
	LineageKey            string
	ConversationKey       string
	BaseConvKey           string
	Conn                  Conn
	OutpostID             string
	ThreadID              string
	WorkingSessionID      string
	DeviceName            string
	RegisteredFingerprint string
	PendingToolCallIDs    []string
	KnownAttachments      []attachment.AttachmentRef
	DynamicRasterPaths    []string
	SawRasterTool         bool
	AllowTaskStreamScope  bool
	IsIncognito           bool
	Target                quickapi.Target
	Cfg                   config.Config
	ExpiresAt             time.Time
	LastUsedAt            time.Time
	Busy                  bool
	Dead                  bool
	AccountReplaced       bool

	idleTimer     *time.Timer
	watchStop     chan struct{}
	watchDone     chan struct{}
	parkSeq       uint64
	pendingRetire bool
	retired       bool
}

// SessionPool manages live & parked per-conversation native outpost WebSockets, enforcing
// AWS Quick's 2-run/account cap, exact tool_call_id matching, idle TTL eviction, and
// best-effort `unregisterOutpost` cleanup.
type SessionPool struct {
	mu              sync.Mutex
	sessions        map[string]*ParkedSession
	inflightRuns    map[string]int
	acctGens        map[string]uint64
	globalGen       uint64
	idleTTL         time.Duration
	maxPerAcct      int
	api             API
	logger          abi.Logger
	cfgStore        *config.Store
	cleanupWG       sync.WaitGroup
	closing         bool
	disposed        bool
	disposeDone     chan struct{}
	onRetireHook    func(authID, threadID string) // optional cloud soft-delete callback
	targetRefresher func(ctx context.Context, authID string, accountEpoch uint64, lineageKey string, target quickapi.Target) (quickapi.Target, error)
}

func WithPoolConfigStore(store *config.Store) PoolOption {
	return func(p *SessionPool) {
		p.cfgStore = store
	}
}

type PoolOption func(*SessionPool)

func WithPoolAPI(api API) PoolOption {
	return func(p *SessionPool) {
		if api != nil {
			p.api = api
		}
	}
}

func WithPoolIdleTTL(ttl time.Duration) PoolOption {
	return func(p *SessionPool) {
		if ttl > 0 {
			p.idleTTL = ttl
		}
	}
}

func WithPoolMaxPerAccount(n int) PoolOption {
	return func(p *SessionPool) {
		if n > 0 {
			p.maxPerAcct = n
		}
	}
}

func WithPoolRetireThreadHook(fn func(authID, threadID string)) PoolOption {
	return func(p *SessionPool) {
		p.onRetireHook = fn
	}
}

func WithPoolTargetRefresher(fn func(ctx context.Context, authID string, accountEpoch uint64, lineageKey string, target quickapi.Target) (quickapi.Target, error)) PoolOption {
	return func(p *SessionPool) {
		p.targetRefresher = fn
	}
}

// SetIdleTTL dynamically updates the idle TTL applied to subsequently parked native sessions.
func (p *SessionPool) SetIdleTTL(ttl time.Duration) {
	if p == nil || ttl <= 0 {
		return
	}
	p.mu.Lock()
	p.idleTTL = ttl
	p.mu.Unlock()
}

func NewSessionPool(logger abi.Logger, opts ...PoolOption) *SessionPool {
	p := &SessionPool{
		sessions:   make(map[string]*ParkedSession),
		acctGens:   make(map[string]uint64),
		idleTTL:    DefaultParkedIdleTTL,
		maxPerAcct: MaxConcurrentNativeRunsPerAccount,
		api:        NewDefaultAPI(),
		logger:     logger,
	}
	for _, o := range opts {
		if o != nil {
			o(p)
		}
	}
	return p
}

// Generation captures the invalidation epoch before an async WS dial.
type Generation struct {
	Global  uint64
	Account uint64
}

func (p *SessionPool) GetGeneration(authID string) Generation {
	p.mu.Lock()
	defer p.mu.Unlock()
	return Generation{
		Global:  p.globalGen,
		Account: p.acctGens[strings.TrimSpace(authID)],
	}
}

func (p *SessionPool) IsGenerationStale(authID string, captured Generation) bool {
	cur := p.GetGeneration(authID)
	return cur.Global != captured.Global || cur.Account != captured.Account
}

// RegisterBusy registers an in-flight Path 2 native session so EnsureRunCapacity and
// InvalidateAccount accurately account for live streams against the 2-run/account cap.
func (p *SessionPool) RegisterBusy(s *ParkedSession) {
	if p == nil || s == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closing || p.disposed || s.retired || s.Dead {
		return
	}
	s.Busy = true
	s.LastUsedAt = time.Now()
	p.sessions[s.Key] = s
}

// RegisterBusyIfGen atomically validates captured invalidation generation and registers s
// as busy under a single lock, closing the TOCTOU gap between IsGenerationStale and RegisterBusy.
func (p *SessionPool) RegisterBusyIfGen(s *ParkedSession, captured Generation) bool {
	if p == nil || s == nil {
		return false
	}
	id := strings.TrimSpace(s.AuthID)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closing || p.disposed || p.globalGen != captured.Global || p.acctGens[id] != captured.Account || s.retired || s.Dead {
		return false
	}
	s.Busy = true
	s.LastUsedAt = time.Now()
	p.sessions[s.Key] = s
	return true
}

// HasParkedForConversation reports whether authID holds a live, non-expired parked session
// awaiting tool_result for the specified conversation keys.
func (p *SessionPool) HasParkedForConversation(authID, convKey, baseConvKey string) bool {
	if p == nil || strings.TrimSpace(authID) == "" {
		return false
	}
	cleanAuth := strings.TrimSpace(authID)
	cleanConv := strings.TrimSpace(convKey)
	cleanBase := strings.TrimSpace(baseConvKey)
	if cleanConv == "" && cleanBase == "" {
		return false
	}
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, s := range p.sessions {
		if s.Dead || s.Busy || s.retired || s.AuthID != cleanAuth || len(s.PendingToolCallIDs) == 0 {
			continue
		}
		if s.Conn == nil || !s.Conn.Alive() {
			continue
		}
		if !s.ExpiresAt.IsZero() && !now.Before(s.ExpiresAt) {
			continue
		}
		sBase := strings.TrimSpace(s.BaseConvKey)
		matchesKey := func(query, target string) bool {
			if query == "" || target == "" {
				return false
			}
			if query == target {
				return true
			}
			if strings.HasPrefix(query, "cc_sess:") && !strings.Contains(query, ":tb:") && strings.HasPrefix(target, query+":tb:") {
				return true
			}
			return false
		}
		if cleanBase != "" && (matchesKey(cleanBase, sBase) || matchesKey(cleanBase, s.ConversationKey)) {
			return true
		}
		if cleanConv != "" && (matchesKey(cleanConv, s.ConversationKey) || matchesKey(cleanConv, sBase)) {
			return true
		}
	}
	return false
}

// IsSessionDead reports whether s has been marked dead or retired (thread-safe).
func (p *SessionPool) IsSessionDead(s *ParkedSession) bool {
	if p == nil || s == nil {
		return true
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return s.Dead || s.retired
}

// SnapshotKnownAttachments returns a copy of s.KnownAttachments under p.mu.
func (p *SessionPool) SnapshotKnownAttachments(s *ParkedSession) []attachment.AttachmentRef {
	if p == nil || s == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]attachment.AttachmentRef(nil), s.KnownAttachments...)
}

// UpdateSessionRuntime safely updates mutable session metadata under p.mu.
func (p *SessionPool) UpdateSessionRuntime(
	s *ParkedSession,
	target quickapi.Target,
	cfg config.Config,
	knownAttachments []attachment.AttachmentRef,
	clearPending bool,
) {
	if p == nil || s == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	s.Target = target
	s.Cfg = cfg
	if knownAttachments != nil {
		s.KnownAttachments = append([]attachment.AttachmentRef(nil), knownAttachments...)
	}
	if clearPending {
		s.PendingToolCallIDs = nil
	}
}

// UpdateRegisteredFingerprint safely updates s.RegisteredFingerprint under p.mu.
func (p *SessionPool) UpdateRegisteredFingerprint(s *ParkedSession, fp string) {
	if p == nil || s == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	s.RegisteredFingerprint = fp
}

// UpdateSessionThread safely updates s.ThreadID, s.WorkingSessionID, and s.Target.WorkingSessionID
// under p.mu (prevents data race with concurrent RetireSession / InvalidateAll).
func (p *SessionPool) UpdateSessionThread(s *ParkedSession, threadID, workingSessionID string) {
	if p == nil || s == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	s.ThreadID = threadID
	s.WorkingSessionID = workingSessionID
	s.Target.WorkingSessionID = workingSessionID
}

// SnapshotRasterState returns a copy of s.SawRasterTool and s.DynamicRasterPaths under p.mu.
func (p *SessionPool) SnapshotRasterState(s *ParkedSession) (bool, []string) {
	if p == nil || s == nil {
		return false, nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return s.SawRasterTool, append([]string(nil), s.DynamicRasterPaths...)
}

// UpdateRasterState safely persists dynamic raster state across Path 1 resumes under p.mu.
func (p *SessionPool) UpdateRasterState(s *ParkedSession, sawRaster bool, paths []string) {
	if p == nil || s == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if sawRaster {
		s.SawRasterTool = true
	}
	if len(paths) > 0 {
		seen := make(map[string]struct{}, len(s.DynamicRasterPaths)+len(paths))
		for _, existing := range s.DynamicRasterPaths {
			seen[existing] = struct{}{}
		}
		for _, path := range paths {
			if _, dup := seen[path]; !dup && path != "" {
				seen[path] = struct{}{}
				s.DynamicRasterPaths = append(s.DynamicRasterPaths, path)
			}
		}
	}
}

// BorrowForToolResults matches an idle, open, non-expired parked session for authID whose
// PendingToolCallIDs has exact set equality with trailingToolResultIDs.
func (p *SessionPool) BorrowForToolResults(authID, convKey string, trailingToolResultIDs []string) *ParkedSession {
	return p.BorrowForToolResultsScoped(authID, convKey, "", trailingToolResultIDs)
}

// BorrowForToolResultsScoped enforces strict BaseConvKey isolation when either the caller
// or parked session carries a non-empty BaseConvKey, preventing short tool_call_id collisions
// (e.g. `call_1`) from hijacking or retiring another conversation's parked WebSocket.
// detachForRetireLocked removes s from p.sessions and reserves a cleanupWG ticket while p.mu
// is held so a concurrent DisposeAll never finishes before the detached session enters RetireSession.
func (p *SessionPool) detachForRetireLocked(s *ParkedSession) {
	if s == nil {
		return
	}
	delete(p.sessions, s.Key)
	if !s.retired && !s.pendingRetire && !p.disposed {
		s.pendingRetire = true
		p.cleanupWG.Add(1)
	}
}

func (p *SessionPool) BorrowForToolResultsScoped(authID, convKey, baseConvKey string, trailingToolResultIDs []string) *ParkedSession {
	if p == nil || len(trailingToolResultIDs) == 0 {
		return nil
	}
	reqSet := make(map[string]struct{}, len(trailingToolResultIDs))
	for _, id := range trailingToolResultIDs {
		if clean := strings.TrimSpace(id); clean != "" {
			reqSet[clean] = struct{}{}
		}
	}
	if len(reqSet) == 0 {
		return nil
	}
	cleanBase := strings.TrimSpace(baseConvKey)

	now := time.Now()
	var toRetire []*ParkedSession
	var chosen *ParkedSession
	bestScore := -1

	p.mu.Lock()
	for _, s := range p.sessions {
		if s.Dead || s.Busy || s.retired {
			continue
		}
		if s.Conn == nil || !s.Conn.Alive() {
			p.detachForRetireLocked(s)
			toRetire = append(toRetire, s)
			continue
		}
		if !s.ExpiresAt.IsZero() && now.After(s.ExpiresAt) {
			p.detachForRetireLocked(s)
			toRetire = append(toRetire, s)
			continue
		}
		if s.AuthID != authID || len(s.PendingToolCallIDs) == 0 {
			continue
		}
		sBase := strings.TrimSpace(s.BaseConvKey)
		if (cleanBase != "" || sBase != "") && sBase != cleanBase {
			continue
		}
		pendSet := make(map[string]struct{}, len(s.PendingToolCallIDs))
		for _, id := range s.PendingToolCallIDs {
			pendSet[id] = struct{}{}
		}
		allInPending := true
		for id := range reqSet {
			if _, ok := pendSet[id]; !ok {
				allInPending = false
				break
			}
		}
		if !allInPending {
			continue
		}
		if len(reqSet) < len(pendSet) {
			// Strict subset returned: retire parked WS immediately so caller falls back to Path 2.
			p.detachForRetireLocked(s)
			toRetire = append(toRetire, s)
			continue
		}
		if len(reqSet) != len(pendSet) {
			continue
		}
		score := 1
		if convKey != "" && s.ConversationKey == convKey {
			score += 4
		}
		if chosen == nil || score > bestScore || (score == bestScore && s.LastUsedAt.After(chosen.LastUsedAt)) {
			chosen = s
			bestScore = score
		}
	}

	var watchDone chan struct{}
	if chosen != nil {
		watchDone = p.detachWatchLocked(chosen)
		chosen.parkSeq++
		chosen.Busy = true
		chosen.LastUsedAt = now
	}
	p.mu.Unlock()

	for _, victim := range toRetire {
		p.RetireSession(victim, victim.IsIncognito)
	}
	if watchDone != nil {
		<-watchDone
	}
	return chosen
}

// Park transitions an open native outpost session into parked idle state awaiting `tool_result`,
// enforcing the per-account cap and starting the idle TTL & socket-close watchdog.
func (p *SessionPool) Park(
	s *ParkedSession,
	pendingToolCallIDs []string,
	knownAttachments []attachment.AttachmentRef,
	idleTTLOverride time.Duration,
) {
	if p == nil || s == nil {
		return
	}
	dedup := make([]string, 0, len(pendingToolCallIDs))
	seen := make(map[string]struct{}, len(pendingToolCallIDs))
	for _, id := range pendingToolCallIDs {
		if clean := strings.TrimSpace(id); clean != "" {
			if _, dup := seen[clean]; !dup {
				seen[clean] = struct{}{}
				dedup = append(dedup, clean)
			}
		}
	}

	ttl := p.idleTTL
	if idleTTLOverride > 0 {
		ttl = idleTTLOverride
	}

	p.mu.Lock()
	s.PendingToolCallIDs = dedup
	if knownAttachments != nil {
		s.KnownAttachments = append([]attachment.AttachmentRef(nil), knownAttachments...)
	}
	if p.closing || p.disposed || s.Dead || s.retired || s.Conn == nil || !s.Conn.Alive() {
		p.detachForRetireLocked(s)
		p.mu.Unlock()
		p.RetireSession(s, true)
		return
	}

	prevWatch := p.detachWatchLocked(s)
	now := time.Now()
	s.parkSeq++
	seq := s.parkSeq
	s.Busy = false
	s.LastUsedAt = now
	s.ExpiresAt = now.Add(ttl)
	// Mark transport Conn idle immediately before releasing p.mu so readLoop does not buffer
	// trailing post-tool_call status/completion frames while evicted sessions are being retired.
	if tc, ok := s.Conn.(*transport.Conn); ok {
		tc.SetIdle(true)
	}
	p.sessions[s.Key] = s
	evicted := p.evictOverflowLocked(s.AuthID, s.Key)

	isIncog := s.IsIncognito
	cfgCleanup := s.Cfg.CloudSessionCleanup
	watchStop := make(chan struct{})
	watchDone := make(chan struct{})
	s.watchStop = watchStop
	s.watchDone = watchDone
	s.idleTimer = time.AfterFunc(ttl, func() {
		defer safego.Recover("nativeoutpost.idleTimer", nil)
		delCloud := isIncog || cfgCleanup
		if p.cfgStore != nil {
			delCloud = isIncog || p.cfgStore.Get().CloudSessionCleanup
		}
		p.retireIfParkedSeq(s, seq, delCloud)
	})
	p.mu.Unlock()

	if prevWatch != nil {
		<-prevWatch
	}

	// Start parkWatch BEFORE retiring evicted sessions so a concurrent borrow waiting on
	// <-watchDone is never blocked by evicted session network teardown.
	safego.Go("nativeoutpost.parkWatch", func() {
		defer close(watchDone)
		if tc, ok := s.Conn.(*transport.Conn); ok {
			select {
			case <-watchStop:
				tc.SetIdle(false)
				return
			case <-tc.Done():
				delCloud := isIncog || cfgCleanup
				if p.cfgStore != nil {
					delCloud = isIncog || p.cfgStore.Get().CloudSessionCleanup
				}
				p.retireIfParkedSeq(s, seq, delCloud)
				return
			}
		}
		<-watchStop
	}, nil)

	for _, v := range evicted {
		p.RetireSession(v, true)
	}
}

func (p *SessionPool) retireIfParkedSeq(s *ParkedSession, expectedSeq uint64, deleteCloudSession bool) {
	if p == nil || s == nil {
		return
	}
	p.mu.Lock()
	if s.retired || s.Dead || s.Busy || s.parkSeq != expectedSeq {
		p.mu.Unlock()
		return
	}
	s.Dead = true
	p.detachForRetireLocked(s)
	p.mu.Unlock()
	p.RetireSession(s, deleteCloudSession)
}

func (p *SessionPool) detachWatchLocked(s *ParkedSession) chan struct{} {
	if s.idleTimer != nil {
		s.idleTimer.Stop()
		s.idleTimer = nil
	}
	var done chan struct{}
	if s.watchStop != nil {
		close(s.watchStop)
		s.watchStop = nil
		done = s.watchDone
		s.watchDone = nil
	}
	return done
}

func (p *SessionPool) evictOverflowLocked(authID, keepKey string) []*ParkedSession {
	var parked []*ParkedSession
	busy := p.inflightRuns[authID]
	for _, s := range p.sessions {
		if s.retired || s.AuthID != authID {
			continue
		}
		if s.Busy {
			busy++
			continue
		}
		if !s.Dead {
			parked = append(parked, s)
		}
	}
	if busy+len(parked) <= p.maxPerAcct {
		return nil
	}
	var victims []*ParkedSession
	excess := (busy + len(parked)) - p.maxPerAcct
	for excess > 0 {
		var oldest *ParkedSession
		for _, s := range parked {
			if s.Key == keepKey || s.Dead {
				continue
			}
			if oldest == nil || s.LastUsedAt.Before(oldest.LastUsedAt) {
				oldest = s
			}
		}
		if oldest == nil {
			break
		}
		oldest.Dead = true
		p.detachForRetireLocked(oldest)
		victims = append(victims, oldest)
		excess--
	}
	return victims
}

// AcquireRunSlot atomically reserves one in-flight Path 2 run slot for authID and evicts
// oldest idle parked sessions until `live + inflight <= maxPerAcct`, closing the TOCTOU gap
// during WS Dial + HTTP PutOutpost before RegisterBusy is called. Callers must release the
// returned function once RegisterBusy succeeds or setup aborts.
func (p *SessionPool) AcquireRunSlot(authID string) (evicted int, release func()) {
	if p == nil {
		return 0, func() {}
	}
	id := strings.TrimSpace(authID)
	var victims []*ParkedSession
	p.mu.Lock()
	if p.inflightRuns == nil {
		p.inflightRuns = make(map[string]int)
	}
	p.inflightRuns[id]++
	for {
		live := p.inflightRuns[id]
		var oldest *ParkedSession
		for _, s := range p.sessions {
			if s.retired || (s.Dead && !s.Busy) || s.AuthID != id {
				continue
			}
			live++
			if !s.Busy {
				if oldest == nil || s.LastUsedAt.Before(oldest.LastUsedAt) {
					oldest = s
				}
			}
		}
		if live <= p.maxPerAcct || oldest == nil {
			break
		}
		oldest.Dead = true
		p.detachForRetireLocked(oldest)
		victims = append(victims, oldest)
	}
	p.mu.Unlock()
	for _, v := range victims {
		p.RetireSession(v, true)
	}
	var once sync.Once
	return len(victims), func() {
		once.Do(func() {
			p.mu.Lock()
			if p.inflightRuns[id] > 0 {
				p.inflightRuns[id]--
				if p.inflightRuns[id] == 0 {
					delete(p.inflightRuns, id)
				}
			}
			p.mu.Unlock()
		})
	}
}

// EnsureRunCapacity evicts oldest idle parked session(s) for authID until `live + 1 <= maxRuns`
// so AWS Quick's 2-run/account cap never silently queues a fresh native turn.
func (p *SessionPool) EnsureRunCapacity(authID string) int {
	if p == nil {
		return 0
	}
	evicted := 0
	for {
		var victim *ParkedSession
		p.mu.Lock()
		live := p.inflightRuns[strings.TrimSpace(authID)]
		for _, s := range p.sessions {
			if s.retired || (s.Dead && !s.Busy) || s.AuthID != authID {
				continue
			}
			live++
			if !s.Busy {
				if victim == nil || s.LastUsedAt.Before(victim.LastUsedAt) {
					victim = s
				}
			}
		}
		if live+1 <= p.maxPerAcct || victim == nil {
			p.mu.Unlock()
			break
		}
		victim.Dead = true
		p.detachForRetireLocked(victim)
		p.mu.Unlock()
		p.RetireSession(victim, true)
		evicted++
	}
	return evicted
}

// EvictOldestIdle evicts one idle parked session for authID (e.g. on WS connection limit error).
func (p *SessionPool) EvictOldestIdle(authID string) bool {
	if p == nil {
		return false
	}
	p.mu.Lock()
	var victim *ParkedSession
	for _, s := range p.sessions {
		if s.Dead || s.Busy || s.retired || s.AuthID != authID {
			continue
		}
		if victim == nil || s.LastUsedAt.Before(victim.LastUsedAt) {
			victim = s
		}
	}
	if victim == nil {
		p.mu.Unlock()
		return false
	}
	victim.Dead = true
	p.detachForRetireLocked(victim)
	p.mu.Unlock()
	p.RetireSession(victim, true)
	return true
}

// RetireSession cleanly terminates a native outpost session: detaches timers, sends
// `stop_generation` (freeing AWS Quick's 2-run slot immediately), optionally sends `session_delete`,
// closes the WS, and fires best-effort background `unregisterOutpost`.
func (p *SessionPool) RetireSession(s *ParkedSession, deleteCloudSession bool) {
	if p == nil || s == nil {
		return
	}
	p.mu.Lock()
	hadPending := s.pendingRetire
	s.pendingRetire = false
	if s.retired {
		p.mu.Unlock()
		if hadPending {
			p.cleanupWG.Done()
		}
		return
	}
	wasBusy := s.Busy
	accountReplaced := s.AccountReplaced
	cfgCloudCleanup := s.Cfg.CloudSessionCleanup
	if p.cfgStore != nil {
		cfgCloudCleanup = p.cfgStore.Get().CloudSessionCleanup
	}
	shouldDelete := !accountReplaced && (deleteCloudSession || s.IsIncognito || cfgCloudCleanup)
	s.retired = true
	s.Dead = true
	s.Busy = false
	delete(p.sessions, s.Key)
	p.detachWatchLocked(s)
	outpostID := strings.TrimSpace(s.OutpostID)
	threadID := strings.TrimSpace(s.ThreadID)
	authID := s.AuthID
	accountEpoch := s.AccountEpoch
	lineageKey := s.LineageKey
	pendingCount := len(s.PendingToolCallIDs)
	conn := s.Conn
	target := s.Target
	cfg := s.Cfg
	retireHook := p.onRetireHook
	targetRefresher := p.targetRefresher
	willUnregister := (!p.disposed || hadPending) && outpostID != "" && !target.IsGateway && strings.TrimSpace(target.BearerToken) != ""
	if willUnregister && !hadPending {
		p.cleanupWG.Add(1)
	}
	p.mu.Unlock()
	if hadPending && !willUnregister {
		defer p.cleanupWG.Done()
	}

	if conn != nil && conn.Alive() && threadID != "" {
		if pendingCount > 0 || wasBusy {
			_ = conn.Send(map[string]any{
				"type":    "stop_generation",
				"payload": map[string]any{"thread_id": threadID, "session_id": threadID},
			})
		}
		if shouldDelete && !strings.HasPrefix(threadID, "scheduled-") {
			_ = conn.Send(map[string]any{
				"type":    "session_delete",
				"payload": map[string]any{"session_id": threadID},
			})
		}
	}
	if conn != nil {
		conn.Close()
	}

	if shouldDelete && threadID != "" && retireHook != nil {
		retireHook(authID, threadID)
	}

	if willUnregister {
		safego.Go("nativeoutpost.unregister", func() {
			defer p.cleanupWG.Done()
			ctx, cancel := context.WithTimeout(context.Background(), unregisterCleanupTimeout)
			defer cancel()
			effTarget := target
			if !accountReplaced && targetRefresher != nil && strings.TrimSpace(authID) != "" {
				fresh, err := targetRefresher(ctx, authID, accountEpoch, lineageKey, effTarget)
				if err != nil {
					if err == ErrJanitorAccountRemoved {
						return
					}
				} else {
					effTarget = fresh
				}
			}
			_ = p.api.UnregisterOutpost(ctx, cfg, effTarget, outpostID)
		}, nil)
	}
}

// InvalidateAccount bumps authID's generation, immediately retires idle sessions, and marks
// active busy sessions dead (retaining them in p.sessions until RetireSession/DisposeAll so
// busy slot accounting and shutdown teardown remain accurate).
func (p *SessionPool) InvalidateAccount(authID string) int {
	return p.invalidateAccountCore(authID, false)
}

// InvalidateAccountForReplacement behaves like InvalidateAccount while suppressing cloud
// session deletion and credential-refreshed unregisterOutpost against a replaced account.
func (p *SessionPool) InvalidateAccountForReplacement(authID string) int {
	return p.invalidateAccountCore(authID, true)
}

func (p *SessionPool) invalidateAccountCore(authID string, replaced bool) int {
	if p == nil {
		return 0
	}
	id := strings.TrimSpace(authID)
	var idleVictims []*ParkedSession
	p.mu.Lock()
	p.acctGens[id]++
	count := 0
	for _, s := range p.sessions {
		if s.AuthID != id {
			continue
		}
		count++
		s.Dead = true
		if replaced {
			s.AccountReplaced = true
		}
		if !s.Busy {
			p.detachForRetireLocked(s)
			idleVictims = append(idleVictims, s)
		}
	}
	p.mu.Unlock()
	for _, v := range idleVictims {
		p.RetireSession(v, !replaced)
	}
	return count
}

// InvalidateAll non-destructively retires all idle sessions and marks busy sessions dead
// while retaining busy sessions in p.sessions until completion or DisposeAll.
func (p *SessionPool) InvalidateAll() int {
	if p == nil {
		return 0
	}
	var idleVictims []*ParkedSession
	p.mu.Lock()
	p.globalGen++
	count := 0
	for _, s := range p.sessions {
		count++
		s.Dead = true
		if !s.Busy {
			p.detachForRetireLocked(s)
			idleVictims = append(idleVictims, s)
		}
	}
	p.mu.Unlock()
	for _, v := range idleVictims {
		p.RetireSession(v, true)
	}
	return count
}

// Stats returns counts of currently parked and busy native sessions.
func (p *SessionPool) Stats() (parked, busy int) {
	if p == nil {
		return 0, 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, n := range p.inflightRuns {
		busy += n
	}
	for _, s := range p.sessions {
		if s.retired {
			continue
		}
		if s.Busy {
			busy++
		} else if !s.Dead && s.Conn != nil && s.Conn.Alive() {
			parked++
		}
	}
	return parked, busy
}

// AccountStats returns counts of currently parked (idle) and busy native sessions for authID.
func (p *SessionPool) AccountStats(authID string) (parked, busy int) {
	if p == nil || strings.TrimSpace(authID) == "" {
		return 0, 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	busy += p.inflightRuns[strings.TrimSpace(authID)]
	for _, s := range p.sessions {
		if s.retired || s.AuthID != authID {
			continue
		}
		if s.Busy {
			busy++
		} else if !s.Dead && s.Conn != nil && s.Conn.Alive() {
			parked++
		}
	}
	return parked, busy
}

// AccountConnCount returns total live native WS connections (parked + busy) held for authID.
func (p *SessionPool) AccountConnCount(authID string) int {
	parked, busy := p.AccountStats(authID)
	return parked + busy
}

// EvictOldestIdleForAccount retires at most ONE oldest idle parked session for authID
// (used when standard transport.Pool hits AWS Quick's 5-WS limit so healthy sibling Turn-2
// parked sessions are preserved whenever freeing a single slot suffices).
func (p *SessionPool) EvictOldestIdleForAccount(authID string) int {
	if p == nil || strings.TrimSpace(authID) == "" {
		return 0
	}
	var oldest *ParkedSession
	p.mu.Lock()
	for _, s := range p.sessions {
		if s.Dead || s.Busy || s.retired || s.AuthID != authID {
			continue
		}
		if oldest == nil || s.LastUsedAt.Before(oldest.LastUsedAt) {
			oldest = s
		}
	}
	if oldest != nil {
		oldest.Dead = true
		p.detachForRetireLocked(oldest)
	}
	p.mu.Unlock()
	if oldest != nil {
		p.RetireSession(oldest, true)
		return 1
	}
	return 0
}

// EvictIdleForAccount retires all idle parked sessions for authID (used when standard transport.Pool
// hits AWS Quick's per-account 5-WS limit and needs to reclaim slots across both pools).
func (p *SessionPool) EvictIdleForAccount(authID string) int {
	if p == nil || strings.TrimSpace(authID) == "" {
		return 0
	}
	var victims []*ParkedSession
	p.mu.Lock()
	for _, s := range p.sessions {
		if s.Dead || s.Busy || s.retired || s.AuthID != authID {
			continue
		}
		s.Dead = true
		p.detachForRetireLocked(s)
		victims = append(victims, s)
	}
	p.mu.Unlock()
	for _, v := range victims {
		p.RetireSession(v, true)
	}
	return len(victims)
}

// RetireIdleForConversation retires any idle parked WS matching (authID, convKey/baseConvKey)
// when a conversation switches away from native_outpost (e.g. tool_choice=none summary turn),
// immediately freeing AWS Quick's 2-run slot instead of waiting up to 15 minutes for idle TTL.
func (p *SessionPool) RetireIdleForConversation(authID, convKey, baseConvKey string) int {
	if p == nil || strings.TrimSpace(authID) == "" {
		return 0
	}
	cleanConv := strings.TrimSpace(convKey)
	cleanBase := strings.TrimSpace(baseConvKey)
	if cleanConv == "" && cleanBase == "" {
		return 0
	}
	var victims []*ParkedSession
	p.mu.Lock()
	for _, s := range p.sessions {
		if s.Dead || s.Busy || s.retired || s.AuthID != authID {
			continue
		}
		if (cleanConv != "" && s.ConversationKey == cleanConv) || (cleanBase != "" && s.BaseConvKey == cleanBase) {
			s.Dead = true
			p.detachForRetireLocked(s)
			victims = append(victims, s)
		}
	}
	p.mu.Unlock()
	for _, v := range victims {
		p.RetireSession(v, v.IsIncognito || v.Cfg.CloudSessionCleanup)
	}
	return len(victims)
}

// DisposeAll retires all sessions and waits up to ctx deadline for pending `unregisterOutpost` calls.
func (p *SessionPool) DisposeAll(ctx context.Context) {
	if p == nil {
		return
	}
	p.mu.Lock()
	if !p.closing {
		p.closing = true
		p.globalGen++
		p.cleanupWG.Add(1) // master gate keeps cleanupWG > 0 until all drained sessions call RetireSession
		ch := make(chan struct{})
		p.disposeDone = ch
		all := make([]*ParkedSession, 0, len(p.sessions))
		for _, s := range p.sessions {
			p.detachForRetireLocked(s)
			all = append(all, s)
		}
		p.mu.Unlock()

		for _, s := range all {
			p.RetireSession(s, true)
		}

		p.mu.Lock()
		p.disposed = true
		p.cleanupWG.Done()
		go func() {
			p.cleanupWG.Wait()
			close(ch)
		}()
	}
	done := p.disposeDone
	p.mu.Unlock()
	if ctx == nil {
		<-done
		return
	}
	select {
	case <-done:
	case <-ctx.Done():
	}
}
