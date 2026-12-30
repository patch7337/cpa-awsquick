package accountgov

import (
	"strings"
	"sync"
)

const (
	// DefaultSoftWSCap leaves 1 slot of headroom below AWS Quick's hard 5-WS/account cap.
	DefaultSoftWSCap = 4
	// HardWSCap is AWS Quick's upstream per-account active WebSocket limit.
	HardWSCap = 5
	// HardRunCap is AWS Quick's upstream per-account concurrent agent run limit.
	HardRunCap = 2
)

// LoadSnapshot summarizes real-time per-account WebSocket and run utilization across
// standard transport pool, native outpost pool, and background agent WS publishers.
type LoadSnapshot struct {
	InBackoff    bool
	StdActive    int
	StdIdle      int
	StdDialing   int
	NativeBusy   int
	NativeParked int
	BgActive     int
}

// BusyRuns returns actively streaming or dialing runs across both XML/plain-chat and native outpost pools.
func (s LoadSnapshot) BusyRuns() int {
	return s.StdActive + s.StdDialing + s.NativeBusy
}

// TotalRuns returns all upstream-occupied or dialing runs including parked native sessions awaiting tool_result.
func (s LoadSnapshot) TotalRuns() int {
	return s.StdActive + s.StdDialing + s.NativeBusy + s.NativeParked
}

// TotalOpenWS returns all live/dialing WebSockets opened by this process for the account.
func (s LoadSnapshot) TotalOpenWS() int {
	return s.StdActive + s.StdIdle + s.StdDialing + s.NativeBusy + s.NativeParked + s.BgActive
}

// EvictableActiveWS returns open WebSockets excluding evictable idle standard sockets.
func (s LoadSnapshot) EvictableActiveWS() int {
	n := s.TotalOpenWS() - s.StdIdle
	if n < 0 {
		return 0
	}
	return n
}

// NonParkedWS returns open WebSockets that are not parked waiting for Turn-2 tool_result.
func (s LoadSnapshot) NonParkedWS() int {
	n := s.TotalOpenWS() - s.NativeParked
	if n < 0 {
		return 0
	}
	return n
}

type stdStatsFn func(authID string) (inBackoff bool, active, idle, dialing int)
type nativeStatsFn func(authID string) (parked, busy int)
type hasParkedConvFn func(authID, convKey string) bool
type evictOneFn func(authID string) bool
type evictAllFn func(authID string) int

// Coordinator centralizes AWS Quick's per-account 5-WS and 2-Run limits across
// transport.Pool, nativeoutpost.SessionPool, auth background WS calls, and Scheduler.
type Coordinator struct {
	mu             sync.Mutex
	stdStats       stdStatsFn
	stdEvictOne    evictOneFn
	stdEvictAll    evictAllFn
	nativeStats    nativeStatsFn
	nativeEvictOne evictOneFn
	hasParkedConv  hasParkedConvFn
	bgWS           map[string]int
}

// NewCoordinator constructs a thread-safe per-account resource coordinator.
func NewCoordinator() *Coordinator {
	return &Coordinator{
		bgWS: make(map[string]int),
	}
}

// SetStdPoolHooks registers inspection and idle-eviction hooks for transport.Pool.
func (c *Coordinator) SetStdPoolHooks(stats stdStatsFn, evictOne evictOneFn, evictAll evictAllFn) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.stdStats = stats
	c.stdEvictOne = evictOne
	c.stdEvictAll = evictAll
	c.mu.Unlock()
}

// SetNativePoolHooks registers inspection and parked-eviction hooks for nativeoutpost.SessionPool.
func (c *Coordinator) SetNativePoolHooks(stats nativeStatsFn, evictOne evictOneFn) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.nativeStats = stats
	c.nativeEvictOne = evictOne
	c.mu.Unlock()
}

// SetParkedLookupHook registers a predicate checking whether authID holds a parked
// native_outpost session matching convKey (protecting Turn-2 tool_result resumptions).
func (c *Coordinator) SetParkedLookupHook(fn hasParkedConvFn) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.hasParkedConv = fn
	c.mu.Unlock()
}

// HasParkedConversation reports whether authID currently holds a parked native_outpost
// session tied to convKey.
func (c *Coordinator) HasParkedConversation(authID, convKey string) bool {
	id := strings.TrimSpace(authID)
	ck := strings.TrimSpace(convKey)
	if c == nil || id == "" || ck == "" {
		return false
	}
	c.mu.Lock()
	fn := c.hasParkedConv
	c.mu.Unlock()
	if fn == nil {
		return false
	}
	return fn(id, ck)
}

// AcquireBackgroundWS tracks a transient background WebSocket (e.g. agent config publish)
// after proactively clearing idle sockets to stay below the 5-WS ceiling.
func (c *Coordinator) AcquireBackgroundWS(authID string) func() {
	id := strings.TrimSpace(authID)
	if c == nil || id == "" {
		return func() {}
	}
	c.PrepareWSDial(id, DefaultSoftWSCap)
	c.mu.Lock()
	c.bgWS[id]++
	c.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			c.mu.Lock()
			if cur := c.bgWS[id] - 1; cur <= 0 {
				delete(c.bgWS, id)
			} else {
				c.bgWS[id] = cur
			}
			c.mu.Unlock()
		})
	}
}

// Snapshot gathers a consistent view of account load across all registered pools.
func (c *Coordinator) Snapshot(authID string) LoadSnapshot {
	id := strings.TrimSpace(authID)
	if c == nil || id == "" {
		return LoadSnapshot{}
	}
	c.mu.Lock()
	stdFn := c.stdStats
	natFn := c.nativeStats
	bg := c.bgWS[id]
	c.mu.Unlock()

	var snap LoadSnapshot
	snap.BgActive = bg
	if stdFn != nil {
		snap.InBackoff, snap.StdActive, snap.StdIdle, snap.StdDialing = stdFn(id)
	}
	if natFn != nil {
		snap.NativeParked, snap.NativeBusy = natFn(id)
	}
	return snap
}

// ExternalNonStdWSCount returns live non-pool WS count (native busy + native parked + bgWS)
// without querying stdStats, avoiding lock-reentry deadlocks when invoked by transport.Pool.
func (c *Coordinator) ExternalNonStdWSCount(authID string) int {
	id := strings.TrimSpace(authID)
	if c == nil || id == "" {
		return 0
	}
	c.mu.Lock()
	natFn := c.nativeStats
	bg := c.bgWS[id]
	c.mu.Unlock()
	nativeTotal := 0
	if natFn != nil {
		parked, busy := natFn(id)
		nativeTotal = parked + busy
	}
	return nativeTotal + bg
}

// PrepareWSDial proactively evicts idle standard sockets (and, only when still at the
// hard 5-WS cap with zero idle standard sockets left, oldest parked native sessions)
// before a new WebSocket dial starts. Returns the number of evicted connections.
func (c *Coordinator) PrepareWSDial(authID string, softCap int) int {
	id := strings.TrimSpace(authID)
	if c == nil || id == "" {
		return 0
	}
	if softCap <= 0 {
		softCap = DefaultSoftWSCap
	}
	c.mu.Lock()
	evictStdOne := c.stdEvictOne
	evictNatOne := c.nativeEvictOne
	c.mu.Unlock()

	evicted := 0
	for attempts := 0; attempts < 16; attempts++ {
		snap := c.Snapshot(id)
		total := snap.TotalOpenWS()
		if total < softCap {
			break
		}
		if snap.StdIdle > 0 && evictStdOne != nil && evictStdOne(id) {
			evicted++
			continue
		}
		// Only sacrifice a parked native outpost session when actually hitting the hard 5-WS ceiling.
		if total >= HardWSCap && snap.NativeParked > 0 && evictNatOne != nil && evictNatOne(id) {
			evicted++
			continue
		}
		break
	}
	return evicted
}

// EnsureRunSlotForStdTurn frees parked native outpost session(s) when a new turn
// would otherwise exceed AWS Quick's hard 2-run/account limit.
func (c *Coordinator) EnsureRunSlotForStdTurn(authID string) int {
	return c.EnsureRunSlotForTurn(authID)
}

// EnsureRunSlotForTurn frees parked native outpost session(s) whenever StdActive +
// StdDialing + NativeBusy + NativeParked >= HardRunCap across both engines.
func (c *Coordinator) EnsureRunSlotForTurn(authID string) int {
	id := strings.TrimSpace(authID)
	if c == nil || id == "" {
		return 0
	}
	c.mu.Lock()
	evictNatOne := c.nativeEvictOne
	c.mu.Unlock()
	if evictNatOne == nil {
		return 0
	}
	evicted := 0
	for attempts := 0; attempts < 4; attempts++ {
		snap := c.Snapshot(id)
		totalWithDialing := snap.TotalRuns()
		if totalWithDialing < HardRunCap || snap.NativeParked <= 0 {
			break
		}
		if !evictNatOne(id) {
			break
		}
		evicted++
	}
	return evicted
}

// EvictAllStdIdle closes all idle standard-pool sockets for authID without interrupting active turns.
func (c *Coordinator) EvictAllStdIdle(authID string) int {
	id := strings.TrimSpace(authID)
	if c == nil || id == "" {
		return 0
	}
	c.mu.Lock()
	evictAll := c.stdEvictAll
	c.mu.Unlock()
	if evictAll == nil {
		return 0
	}
	return evictAll(id)
}
