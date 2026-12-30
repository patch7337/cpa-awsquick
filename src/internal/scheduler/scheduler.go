package scheduler

import (
	"context"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
)

const (
	defaultStickyMax = 4096
	defaultStickyTTL = 6 * time.Hour
)

type stickyEntry struct {
	authID   string
	lastUsed time.Time
	sequence uint64
}

// AccountLoad exposes live downstream transport/native-run pressure to Scheduler.Pick
// so saturated or dial-backoff accounts can spill parallel bursts onto healthy peers
// without kicking parked Turn-2 tool_result resumptions off their owning account.
type AccountLoad struct {
	InBackoff    bool
	BusyRuns     int // actively streaming native_outpost runs
	ParkedRuns   int // parked native_outpost sessions waiting for Turn 2 tool_result
	ActiveRuns   int // total native runs (or legacy busy-equivalent when BusyRuns==0 && ParkedRuns==0)
	ActiveConns  int
	IdleStdConns int // evictable idle standard WS sockets included in ActiveConns
}

func (l AccountLoad) nonIdleConns() int {
	n := l.ActiveConns - l.IdleStdConns
	if n < 0 {
		return 0
	}
	return n
}

func (l AccountLoad) effectiveBusyRuns() int {
	if l.BusyRuns > 0 || l.ParkedRuns > 0 {
		return l.BusyRuns
	}
	return l.ActiveRuns
}

func (l AccountLoad) totalNativeRuns() int {
	if l.BusyRuns > 0 || l.ParkedRuns > 0 {
		return l.BusyRuns + l.ParkedRuns
	}
	return l.ActiveRuns
}

// Scheduler implements abi.SchedulerHandler for awsquick sticky account routing
// while leaving all foreign providers untouched (Handled: false).
type Scheduler struct {
	mu                     sync.Mutex
	cfgStore               *config.Store
	loadProvider           func(authID string) AccountLoad
	parkedConvChecker      func(authID, convKey string) bool
	sticky                 map[string]*stickyEntry
	restore                map[string]*restoreEntry
	restoreBySession       map[string]map[string]struct{}
	releasedSeq            map[string]uint64
	releasedAuthSeq        map[string]uint64
	releasedBindingAuthSeq map[string]uint64
	releasedSessionSeq     map[string]uint64
	releasedSessionAuthSeq map[string]uint64
	releasedAt             map[string]time.Time
	releasedAuthAt         map[string]time.Time
	releasedBindingAuthAt  map[string]time.Time
	releasedSessionAt      map[string]time.Time
	releasedSessionAuthAt  map[string]time.Time
	maxSize                int
	ttl                    time.Duration
	rrSeq                  atomic.Uint64
}

func New() *Scheduler {
	return NewWithConfig(nil)
}

func NewWithConfig(cfgStore *config.Store) *Scheduler {
	return &Scheduler{
		cfgStore:               cfgStore,
		sticky:                 make(map[string]*stickyEntry),
		restore:                make(map[string]*restoreEntry),
		restoreBySession:       make(map[string]map[string]struct{}),
		releasedSeq:            make(map[string]uint64),
		releasedAuthSeq:        make(map[string]uint64),
		releasedBindingAuthSeq: make(map[string]uint64),
		releasedSessionSeq:     make(map[string]uint64),
		releasedSessionAuthSeq: make(map[string]uint64),
		releasedAt:             make(map[string]time.Time),
		releasedAuthAt:         make(map[string]time.Time),
		releasedBindingAuthAt:  make(map[string]time.Time),
		releasedSessionAt:      make(map[string]time.Time),
		releasedSessionAuthAt:  make(map[string]time.Time),
		maxSize:                defaultStickyMax,
		ttl:                    defaultStickyTTL,
	}
}

func (s *Scheduler) isDisabled() bool {
	if s == nil || s.cfgStore == nil {
		return false
	}
	cfg := s.cfgStore.Get()
	return !cfg.Enabled || strings.EqualFold(strings.TrimSpace(cfg.SchedulerMode), "off")
}

func (s *Scheduler) allowCrossPriority() bool {
	if s == nil || s.cfgStore == nil {
		return true
	}
	return !strings.EqualFold(strings.TrimSpace(s.cfgStore.Get().SchedulerMode), "advisor")
}

// SetAccountLoadProvider attaches a live account load inspector (backing transport.Pool + nativePool).
func (s *Scheduler) SetAccountLoadProvider(fn func(authID string) AccountLoad) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.loadProvider = fn
	s.mu.Unlock()
}

// SetParkedConversationChecker registers a lookup reporting whether authID currently holds a
// live parked native_outpost session for convKey so Turn 2 tool_result resumes never spill.
func (s *Scheduler) SetParkedConversationChecker(fn func(authID, convKey string) bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.parkedConvChecker = fn
	s.mu.Unlock()
}

// ForgetAccount removes all sticky and restore mappings pointing to authID (e.g. after account lineage replacement).
func (s *Scheduler) ForgetAccount(authID string) {
	id := strings.TrimSpace(authID)
	if s == nil || id == "" {
		return
	}
	s.mu.Lock()
	s.forgetRestoreAccountLocked(id)
	for k := range s.sticky {
		s.reconcileStickyForKeyLocked(k, id)
	}
	s.mu.Unlock()
}

// ObserveBindingOutcome satisfies Schema v15 session_binding.outcome observer notifications.
func (s *Scheduler) ObserveBindingOutcome(_ context.Context, _ abi.SessionBindingOutcomeEvent) error {
	return nil
}

func (s *Scheduler) Pick(_ context.Context, req abi.SchedulerPickRequest) (abi.SchedulerPickResponse, error) {
	if s.isDisabled() {
		return abi.SchedulerPickResponse{Handled: false}, nil
	}
	if !isAWSQuickRequest(req) {
		return abi.SchedulerPickResponse{Handled: false}, nil
	}

	eligible := filterEligible(req.Candidates)
	if len(eligible) == 0 {
		return abi.SchedulerPickResponse{Handled: false}, nil
	}

	convKey := ExtractConversationKeyFromOptions(req.Options.Headers, req.Options.Metadata)
	now := time.Now().UTC()
	crossPrio := s.allowCrossPriority()

	if convKey != "" {
		s.mu.Lock()
		s.evictExpiredLocked(now)
		loadFn := s.loadProvider
		parkedFn := s.parkedConvChecker
		if entry, ok := s.sticky[convKey]; ok {
			for _, cand := range eligible {
				if cand.ID == entry.authID {
					// If a terminal-level `cc_sess:` sticky account is currently in dial backoff,
					// busy-saturated (2 actively streaming native runs), or near AWS Quick's 5-WS
					// ceiling (ignoring evictable IdleStdConns), spill parallel bursts to an
					// unsaturated peer — UNLESS this exact conversation owns a live parked
					// native_outpost WS on cand.ID (and cand is not in backoff).
					ownsParked := parkedFn != nil && parkedFn(cand.ID, convKey)
					isTerminalSess := strings.HasPrefix(convKey, "cc_sess:")
					isTerminalPrefix := isTerminalSess && !strings.Contains(convKey, ":tb:")
					if loadFn != nil && len(eligible) > 1 {
						ld := loadFn(cand.ID)
						if ownsParked && !isTerminalPrefix && !ld.InBackoff {
							entry.lastUsed = now
							s.mu.Unlock()
							return abi.SchedulerPickResponse{
								AuthID:  cand.ID,
								Handled: true,
							}, nil
						}
						activeNonIdle := ld.nonIdleConns()
						nonParkedConns := activeNonIdle - ld.ParkedRuns
						connSaturated := activeNonIdle >= 5 || (activeNonIdle >= 4 && (ld.ParkedRuns == 0 || nonParkedConns >= 3))
						backoffSpill := ld.InBackoff && ld.ParkedRuns == 0
						// For terminal-level `cc_sess:` keys, spill when 1+ run is busy AND total runs >= 2
						// (or 2+ busy runs). For non-`cc_sess:` keys, spill when no parked native session
						// is tied to this account and it is in dial backoff or at hard saturation.
						runSaturated := (isTerminalSess && (ld.effectiveBusyRuns() >= 2 || (ld.BusyRuns >= 1 && ld.totalNativeRuns() >= 2))) ||
							(!isTerminalSess && ld.ParkedRuns == 0 && (ld.effectiveBusyRuns() >= 2 || ld.totalNativeRuns() >= 2))
						if (!ownsParked || isTerminalPrefix) && (backoffSpill || runSaturated || connSaturated) {
							if peer, found := s.pickUnsaturatedPeerLocked(eligible, cand.Priority, cand.ID, loadFn, crossPrio && backoffSpill); found {
								s.mu.Unlock()
								return abi.SchedulerPickResponse{
									AuthID:  peer.ID,
									Handled: true,
								}, nil
							}
						}
					}
					entry.lastUsed = now
					s.mu.Unlock()
					return abi.SchedulerPickResponse{
						AuthID:  cand.ID,
						Handled: true,
					}, nil
				}
			}
		}
		// Cross-priority sticky resume: if any eligible candidate (including lower-priority tiers
		// when cross-priority routing is enabled) currently holds a live parked native_outpost
		// session for convKey, bind directly to it. In advisor mode (SchedulerAcrossPriorities=false),
		// restrict the scan to the top-priority tier.
		skippedParkedOwner := false
		if parkedFn != nil {
			topPrio := eligible[0].Priority
			isTerminalSess := strings.HasPrefix(convKey, "cc_sess:")
			isTerminalPrefix := isTerminalSess && !strings.Contains(convKey, ":tb:")
			for _, cand := range eligible {
				if !crossPrio && cand.Priority != topPrio {
					continue
				}
				if !parkedFn(cand.ID, convKey) {
					continue
				}
				if loadFn != nil {
					ld := loadFn(cand.ID)
					if ld.InBackoff {
						skippedParkedOwner = true
						continue
					}
					if isTerminalPrefix {
						activeNonIdle := ld.nonIdleConns()
						nonParkedConns := activeNonIdle - ld.ParkedRuns
						connSaturated := activeNonIdle >= 5 || (activeNonIdle >= 4 && (ld.ParkedRuns == 0 || nonParkedConns >= 3))
						runSaturated := ld.effectiveBusyRuns() >= 2 || (ld.BusyRuns >= 1 && ld.totalNativeRuns() >= 2)
						if runSaturated || connSaturated {
							skippedParkedOwner = true
							continue
						}
					}
				}
				s.sticky[convKey] = &stickyEntry{authID: cand.ID, lastUsed: now}
				s.evictLRULocked()
				s.mu.Unlock()
				return abi.SchedulerPickResponse{
					AuthID:  cand.ID,
					Handled: true,
				}, nil
			}
		}
		// Keep lock held across selection + sticky assignment so concurrent Turn-1
		// requests with the same conversation key never split across two accounts.
		// Never overwrite sticky[convKey] if we skipped a live parked owner due to transient saturation/backoff.
		chosen := s.selectCandidateWithLoad(eligible, loadFn)
		if !skippedParkedOwner {
			s.sticky[convKey] = &stickyEntry{authID: chosen.ID, lastUsed: now}
			s.evictLRULocked()
		}
		s.mu.Unlock()
		return abi.SchedulerPickResponse{
			AuthID:  chosen.ID,
			Handled: true,
		}, nil
	}

	s.mu.Lock()
	loadFn := s.loadProvider
	s.mu.Unlock()
	chosen := s.selectCandidateWithLoad(eligible, loadFn)
	return abi.SchedulerPickResponse{
		AuthID:  chosen.ID,
		Handled: true,
	}, nil
}

func isAWSQuickRequest(req abi.SchedulerPickRequest) bool {
	if p := strings.TrimSpace(req.Provider); p != "" {
		return strings.EqualFold(p, auth.ProviderID)
	}
	if len(req.Providers) > 0 {
		hasQuick := false
		for _, p := range req.Providers {
			tp := strings.TrimSpace(p)
			if tp == "" {
				continue
			}
			if !strings.EqualFold(tp, auth.ProviderID) {
				// Multi-provider pool (e.g. ["anthropic", "awsquick"]): yield to host scheduler
				// so foreign providers are never starved or hijacked by awsquick.
				return false
			}
			hasQuick = true
		}
		if hasQuick {
			return true
		}
	}
	// If neither Provider nor Providers was populated, check whether all candidates belong to awsquick.
	if len(req.Candidates) == 0 {
		return false
	}
	hasQuickCand := false
	for _, c := range req.Candidates {
		cp := strings.TrimSpace(c.Provider)
		if cp == "" {
			continue
		}
		if !strings.EqualFold(cp, auth.ProviderID) {
			return false
		}
		hasQuickCand = true
	}
	return hasQuickCand
}

func filterEligible(cands []abi.SchedulerAuthCandidate) []abi.SchedulerAuthCandidate {
	var out []abi.SchedulerAuthCandidate
	for _, c := range cands {
		if c.Provider != "" && !strings.EqualFold(strings.TrimSpace(c.Provider), auth.ProviderID) {
			continue
		}
		st := strings.ToLower(strings.TrimSpace(c.Status))
		switch st {
		case "disabled", "unavailable", "cooling", "cooldown", "exhausted", "error", "revoked", "expired":
			continue
		}
		out = append(out, c)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority > out[j].Priority
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func (s *Scheduler) selectCandidate(eligible []abi.SchedulerAuthCandidate) abi.SchedulerAuthCandidate {
	return s.selectCandidateWithLoad(eligible, nil)
}

func (s *Scheduler) selectCandidateWithLoad(eligible []abi.SchedulerAuthCandidate, loadFn func(string) AccountLoad) abi.SchedulerAuthCandidate {
	if len(eligible) == 1 {
		return eligible[0]
	}
	// Group highest-priority tier and round-robin across peers at the same priority.
	topPrio := eligible[0].Priority
	tierEnd := 1
	for tierEnd < len(eligible) && eligible[tierEnd].Priority == topPrio {
		tierEnd++
	}
	tier := eligible[:tierEnd]
	if loadFn != nil && len(tier) > 1 {
		var ideal []abi.SchedulerAuthCandidate
		var fallback []abi.SchedulerAuthCandidate
		for _, c := range tier {
			ld := loadFn(c.ID)
			if ld.InBackoff {
				continue
			}
			if ld.totalNativeRuns() < 2 && ld.nonIdleConns() < 4 {
				ideal = append(ideal, c)
			} else if ld.effectiveBusyRuns() < 2 && ld.nonIdleConns() < 4 {
				fallback = append(fallback, c)
			}
		}
		if len(ideal) > 0 {
			tier = ideal
		} else if len(fallback) > 0 {
			tier = fallback
		}
	}
	idx := int((s.rrSeq.Add(1) - 1) % uint64(len(tier)))
	return tier[idx]
}

func (s *Scheduler) pickUnsaturatedPeerLocked(eligible []abi.SchedulerAuthCandidate, prio int, excludeID string, loadFn func(string) AccountLoad, allowCrossPriority bool) (abi.SchedulerAuthCandidate, bool) {
	pickFrom := func(sameTierOnly bool) (abi.SchedulerAuthCandidate, bool) {
		var ideal []abi.SchedulerAuthCandidate
		var fallback []abi.SchedulerAuthCandidate
		for _, c := range eligible {
			if c.ID == excludeID {
				continue
			}
			if sameTierOnly && c.Priority != prio {
				continue
			}
			if !sameTierOnly && c.Priority == prio {
				continue
			}
			ld := loadFn(c.ID)
			if ld.InBackoff {
				continue
			}
			if ld.totalNativeRuns() < 2 && ld.nonIdleConns() < 4 {
				ideal = append(ideal, c)
			} else if ld.effectiveBusyRuns() < 2 && ld.nonIdleConns() < 4 {
				fallback = append(fallback, c)
			}
		}
		peers := ideal
		if len(peers) == 0 {
			peers = fallback
		}
		if len(peers) == 0 {
			return abi.SchedulerAuthCandidate{}, false
		}
		idx := int((s.rrSeq.Add(1) - 1) % uint64(len(peers)))
		return peers[idx], true
	}
	if peer, ok := pickFrom(true); ok {
		return peer, true
	}
	if allowCrossPriority {
		return pickFrom(false)
	}
	return abi.SchedulerAuthCandidate{}, false
}

// ExtractConversationKeyFromOptions extracts explicit conversation continuity keys
// from HTTP headers and CPA Scheduler/Executor metadata.
func ExtractConversationKeyFromOptions(headers map[string][]string, metadata map[string]any) string {
	return session.ExtractConversationKeyFromOptions(headers, metadata)
}

// ExtractConversationKey resolves a deterministic conversation identity across headers,
// metadata, Claude request JSON (metadata.user_id / conversation_id), or first user turn hash.
func ExtractConversationKey(headers http.Header, metadata map[string]any, payload []byte) string {
	return session.ResolveConversationKey(headers, metadata, payload)
}

// ExtractSessionIDFromUserID delegates to session.ExtractSessionIDFromUserID.
func ExtractSessionIDFromUserID(raw string) string {
	return session.ExtractSessionIDFromUserID(raw)
}

func (s *Scheduler) evictExpiredLocked(now time.Time) {
	for k, e := range s.sticky {
		if now.Sub(e.lastUsed) > s.ttl {
			delete(s.sticky, k)
		}
	}
}

func (s *Scheduler) evictLRULocked() {
	for len(s.sticky) > s.maxSize {
		var oldestKey string
		var oldest time.Time
		first := true
		for k, e := range s.sticky {
			if first || e.lastUsed.Before(oldest) {
				oldestKey = k
				oldest = e.lastUsed
				first = false
			}
		}
		delete(s.sticky, oldestKey)
	}
}
