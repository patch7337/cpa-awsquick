package auth

import (
	"strings"
	"sync"
	"time"
)

const (
	defaultMaxCachedCredentials = 512
	defaultMaxTrackedAgents     = 512
)

type accountLockEntry struct {
	mu       *sync.Mutex
	refs     int
	lastUsed time.Time
}

type cachedCredEntry struct {
	cred     Credential
	lastUsed time.Time
	epoch    uint64
}

// refKeyLockMap provides reference-counted per-key mutex serialization with idempotent
// sync.Once unlock and bounded eviction of idle (refs == 0) lock entries.
type refKeyLockMap struct {
	mu         sync.Mutex
	locks      map[string]*accountLockEntry
	maxEntries int
}

func newRefKeyLockMap(maxEntries int) *refKeyLockMap {
	if maxEntries <= 0 {
		maxEntries = defaultMaxCachedCredentials
	}
	return &refKeyLockMap{
		locks:      make(map[string]*accountLockEntry),
		maxEntries: maxEntries,
	}
}

func (km *refKeyLockMap) acquire(rawKey string) func() {
	key := strings.TrimSpace(rawKey)
	if key == "" {
		key = "__anonymous__"
	}
	now := time.Now().UTC()
	km.mu.Lock()
	ent, ok := km.locks[key]
	if !ok {
		ent = &accountLockEntry{mu: &sync.Mutex{}, lastUsed: now}
		km.locks[key] = ent
		if len(km.locks) > km.maxEntries*2 {
			evictOldestLocks(km.locks, km.maxEntries*2, key)
		}
	}
	ent.refs++
	ent.lastUsed = now
	km.mu.Unlock()

	ent.mu.Lock()
	var once sync.Once
	return func() {
		once.Do(func() {
			ent.mu.Unlock()
			km.mu.Lock()
			ent.refs--
			ent.lastUsed = time.Now().UTC()
			if len(km.locks) > km.maxEntries*2 {
				evictOldestLocks(km.locks, km.maxEntries*2, key)
			}
			km.mu.Unlock()
		})
	}
}

// tokenCache encapsulates per-account token refresh serialization and a bounded
// in-process credential cache (decoupled from chat-agent provisioning locks),
// plus a monotonic per-AuthID epoch bumped strictly on account-lineage replacement.
type epochEviction struct {
	authID string
	epoch  uint64
}

type tokenCache struct {
	mu             sync.Mutex
	locks          *refKeyLockMap
	entries        map[string]cachedCredEntry
	epochs         map[string]uint64
	epochUsed      map[string]uint64
	epochTick      uint64
	onEpochEvicted func(authID string, evictedEpoch uint64)
	maxEntries     int
}

func newTokenCache(maxEntries int) *tokenCache {
	if maxEntries <= 0 {
		maxEntries = defaultMaxCachedCredentials
	}
	return &tokenCache{
		locks:      newRefKeyLockMap(maxEntries),
		entries:    make(map[string]cachedCredEntry),
		epochs:     make(map[string]uint64),
		epochUsed:  make(map[string]uint64),
		maxEntries: maxEntries,
	}
}

func (tc *tokenCache) setOnEpochEvicted(fn func(authID string, evictedEpoch uint64)) {
	tc.mu.Lock()
	tc.onEpochEvicted = fn
	tc.mu.Unlock()
}

func (tc *tokenCache) isEpochStillEvicted(authID string) bool {
	id := strings.TrimSpace(authID)
	if id == "" {
		return false
	}
	tc.mu.Lock()
	defer tc.mu.Unlock()
	if _, hasEp := tc.epochs[id]; hasEp {
		return false
	}
	if _, hasEnt := tc.entries[id]; hasEnt {
		return false
	}
	return true
}

func (tc *tokenCache) epochLocked(id string) uint64 {
	if ep, ok := tc.epochs[id]; ok && ep > 0 {
		return ep
	}
	if ent, ok := tc.entries[id]; ok && ent.epoch > 0 {
		return ent.epoch
	}
	return 1
}

func (tc *tokenCache) epoch(authID string) uint64 {
	id := strings.TrimSpace(authID)
	if id == "" {
		return 0
	}
	tc.mu.Lock()
	defer tc.mu.Unlock()
	return tc.epochLocked(id)
}

func (tc *tokenCache) bumpEpoch(authID string) uint64 {
	id := strings.TrimSpace(authID)
	if id == "" {
		return 0
	}
	var evicted []epochEviction
	tc.mu.Lock()
	if tc.epochs == nil {
		tc.epochs = make(map[string]uint64)
	}
	if tc.epochUsed == nil {
		tc.epochUsed = make(map[string]uint64)
	}
	ep := tc.epochLocked(id) + 1
	tc.epochs[id] = ep
	tc.epochTick++
	tc.epochUsed[id] = tc.epochTick
	if ent, ok := tc.entries[id]; ok {
		ent.epoch = ep
		tc.entries[id] = ent
	}
	for len(tc.epochs) > tc.maxEntries*4 {
		// Evict ONLY inactive (!in tc.entries) keys k != id, preferring lowest (epoch, epochUsed)
		// so multi-replaced accounts (e.g. epoch=5) survive transient epoch=2 churn and active
		// or unreplaced accounts never lose or jump their epoch.
		var (
			minKey  string
			minEp   uint64
			minTick uint64
			found   bool
		)
		for k, v := range tc.epochs {
			if k == id {
				continue
			}
			if _, active := tc.entries[k]; active {
				continue
			}
			tu := tc.epochUsed[k]
			if !found || v < minEp || (v == minEp && tu < minTick) || (v == minEp && tu == minTick && k < minKey) {
				minKey = k
				minEp = v
				minTick = tu
				found = true
			}
		}
		if !found {
			break
		}
		delete(tc.epochs, minKey)
		delete(tc.epochUsed, minKey)
		evicted = append(evicted, epochEviction{authID: minKey, epoch: minEp})
	}
	cb := tc.onEpochEvicted
	tc.mu.Unlock()
	if cb != nil {
		for _, ek := range evicted {
			cb(ek.authID, ek.epoch)
		}
	}
	return ep
}

func (tc *tokenCache) acquireAccountLock(authID string) func() {
	return tc.locks.acquire(strings.TrimSpace(authID))
}

func (tc *tokenCache) get(authID string) (Credential, bool) {
	id := strings.TrimSpace(authID)
	if id == "" {
		return Credential{}, false
	}
	tc.mu.Lock()
	defer tc.mu.Unlock()
	ent, ok := tc.entries[id]
	if !ok {
		return Credential{}, false
	}
	ent.lastUsed = time.Now().UTC()
	tc.entries[id] = ent
	return ent.cred, true
}

func (tc *tokenCache) getWithEpoch(authID string) (Credential, uint64, bool) {
	id := strings.TrimSpace(authID)
	if id == "" {
		return Credential{}, 0, false
	}
	tc.mu.Lock()
	defer tc.mu.Unlock()
	ent, ok := tc.entries[id]
	if !ok {
		return Credential{}, 0, false
	}
	ent.lastUsed = time.Now().UTC()
	tc.entries[id] = ent
	return ent.cred, tc.epochLocked(id), true
}

func (tc *tokenCache) set(authID string, cred Credential) {
	id := strings.TrimSpace(authID)
	if id == "" {
		return
	}
	now := time.Now().UTC()
	tc.mu.Lock()
	defer tc.mu.Unlock()
	if existing, ok := tc.entries[id]; ok && SameAccountLineage(existing.cred, cred) {
		if !existing.cred.LastRefresh.IsZero() && (cred.LastRefresh.IsZero() || cred.LastRefresh.Before(existing.cred.LastRefresh)) {
			return
		}
		if existing.cred.LastRefresh.IsZero() && cred.LastRefresh.IsZero() &&
			!existing.cred.ExpiresAt.IsZero() && !cred.ExpiresAt.IsZero() &&
			cred.ExpiresAt.Before(existing.cred.ExpiresAt) {
			return
		}
	}
	tc.entries[id] = cachedCredEntry{cred: cred, lastUsed: now, epoch: tc.epochLocked(id)}
	tc.evictOverflowLocked(id)
}

// rememberIfSameEpoch atomically caches cred only when tc.epochLocked(authID) still matches
// expectedEpoch and any existing cached entry belongs to the same account lineage.
func (tc *tokenCache) rememberIfSameEpoch(authID string, expectedEpoch uint64, cred Credential) bool {
	id := strings.TrimSpace(authID)
	if id == "" {
		return false
	}
	now := time.Now().UTC()
	tc.mu.Lock()
	defer tc.mu.Unlock()
	curEp := tc.epochLocked(id)
	if expectedEpoch > 0 && curEp != expectedEpoch {
		return false
	}
	if existing, ok := tc.entries[id]; ok {
		if !SameAccountLineage(existing.cred, cred) {
			return false
		}
		if !existing.cred.LastRefresh.IsZero() && (cred.LastRefresh.IsZero() || cred.LastRefresh.Before(existing.cred.LastRefresh)) {
			return false
		}
		if existing.cred.LastRefresh.IsZero() && cred.LastRefresh.IsZero() &&
			!existing.cred.ExpiresAt.IsZero() && !cred.ExpiresAt.IsZero() &&
			cred.ExpiresAt.Before(existing.cred.ExpiresAt) {
			return false
		}
	}
	tc.entries[id] = cachedCredEntry{cred: cred, lastUsed: now, epoch: curEp}
	tc.evictOverflowLocked(id)
	return true
}

func (tc *tokenCache) epochIfCompatible(authID string, cred Credential) (uint64, bool) {
	id := strings.TrimSpace(authID)
	if id == "" {
		return 0, false
	}
	tc.mu.Lock()
	defer tc.mu.Unlock()
	ent, ok := tc.entries[id]
	if !ok || !SameAccountLineage(ent.cred, cred) {
		return 0, false
	}
	return tc.epochLocked(id), true
}

// mutateLocked atomically applies fn to the cached credential for authID under tc.mu
// (verifying SameAccountLineage when baseline != nil) so non-token metadata updates never
// clobber concurrently rotated tokens, resurrect an evicted account lineage, or wipe setAgent writes.
func (tc *tokenCache) mutateLocked(authID string, baseline *Credential, fn func(dst *Credential) bool) (Credential, bool) {
	return tc.mutateForEpochOrBaseline(authID, 0, baseline, fn)
}

func (tc *tokenCache) mutateForEpochOrBaseline(authID string, expectedEpoch uint64, baseline *Credential, fn func(dst *Credential) bool) (Credential, bool) {
	id := strings.TrimSpace(authID)
	if id == "" || fn == nil {
		return Credential{}, false
	}
	now := time.Now().UTC()
	tc.mu.Lock()
	defer tc.mu.Unlock()
	if expectedEpoch > 0 && tc.epochLocked(id) != expectedEpoch {
		return Credential{}, false
	}
	ent, ok := tc.entries[id]
	if !ok {
		return Credential{}, false
	}
	if baseline != nil && !SameAccountLineage(ent.cred, *baseline) {
		return Credential{}, false
	}
	dst := ent.cred
	if fn(&dst) {
		ent.cred = dst
	}
	ent.lastUsed = now
	tc.entries[id] = ent
	return ent.cred, true
}

func (tc *tokenCache) delete(authID string) {
	id := strings.TrimSpace(authID)
	if id == "" {
		return
	}
	tc.mu.Lock()
	delete(tc.entries, id)
	tc.mu.Unlock()
}

// mergeMetadata merges non-token profile/outpost/agent fields into the cached credential
// without clobbering any newer tokens or writing stale metadata across an account lineage change.
func (tc *tokenCache) mergeMetadata(authID string, meta Credential) {
	_ = tc.mergeMetadataForEpoch(authID, 0, meta)
}

// mergeMetadataForEpoch atomically merges non-token fields only when the cached epoch still
// matches expectedEpoch (when > 0) and any existing entry shares the same account lineage.
func (tc *tokenCache) mergeMetadataForEpoch(authID string, expectedEpoch uint64, meta Credential) bool {
	id := strings.TrimSpace(authID)
	if id == "" {
		return false
	}
	now := time.Now().UTC()
	tc.mu.Lock()
	defer tc.mu.Unlock()
	curEp := tc.epochLocked(id)
	if expectedEpoch > 0 && curEp != expectedEpoch {
		return false
	}
	ent, ok := tc.entries[id]
	if !ok {
		return false
	}
	if !SameAccountLineage(ent.cred, meta) {
		return false
	}
	dst := ent.cred
	if meta.ActorARN != "" && dst.ActorARN == "" {
		dst.ActorARN = meta.ActorARN
	}
	if meta.UserAccountID != "" && dst.UserAccountID == "" {
		dst.UserAccountID = meta.UserAccountID
	}
	if meta.AWSAccountID != "" && dst.AWSAccountID == "" {
		dst.AWSAccountID = meta.AWSAccountID
	}
	if meta.IdentityID != "" && dst.IdentityID == "" {
		dst.IdentityID = meta.IdentityID
	}
	if meta.Email != "" && dst.Email == "" {
		dst.Email = meta.Email
	}
	if meta.Name != "" && dst.Name == "" {
		dst.Name = meta.Name
	}
	if meta.UserRole != "" && dst.UserRole == "" {
		dst.UserRole = meta.UserRole
	}
	if meta.OutpostID != "" {
		dst.OutpostID = meta.OutpostID
	}
	if meta.ClientInstanceID != "" {
		dst.ClientInstanceID = meta.ClientInstanceID
	}
	if meta.ChatAgentID != "" {
		dst.ChatAgentID = meta.ChatAgentID
		dst.ChatAgentName = meta.ChatAgentName
	}
	tc.entries[id] = cachedCredEntry{cred: dst, lastUsed: now, epoch: curEp}
	return true
}

func (tc *tokenCache) setAgent(authID string, expectedEpoch uint64, cred Credential) {
	id := strings.TrimSpace(authID)
	if id == "" {
		return
	}
	now := time.Now().UTC()
	tc.mu.Lock()
	defer tc.mu.Unlock()
	curEp := tc.epochLocked(id)
	if expectedEpoch > 0 && curEp != expectedEpoch {
		return
	}
	if existing, ok := tc.entries[id]; ok {
		if !SameAccountLineage(existing.cred, cred) {
			return
		}
		existing.cred.ChatAgentID = cred.ChatAgentID
		existing.cred.ChatAgentName = cred.ChatAgentName
		existing.lastUsed = now
		existing.epoch = curEp
		tc.entries[id] = existing
		return
	}
	tc.entries[id] = cachedCredEntry{cred: cred, lastUsed: now, epoch: curEp}
	tc.evictOverflowLocked(id)
}

// upsertRotatedTokens atomically merges rotated OAuth token fields into tokenCache under tc.mu
// fenced by expectedEpoch so stale pre-replacement refreshes never poison a new account lineage.
// When preserveNonTokensFromCache is true, concurrent SyncCachedProxy, UpdateCachedIdentity,
// and setAgent mutations are preserved over the caller's pre-refresh snapshot.
func (tc *tokenCache) upsertRotatedTokens(authID string, expectedEpoch uint64, rotated Credential, preserveNonTokensFromCache bool) (Credential, bool) {
	id := strings.TrimSpace(authID)
	if id == "" {
		return rotated, true
	}
	now := time.Now().UTC()
	tc.mu.Lock()
	defer tc.mu.Unlock()
	if expectedEpoch > 0 && tc.epochLocked(id) != expectedEpoch {
		return Credential{}, false
	}
	if existing, ok := tc.entries[id]; ok {
		if !SameAccountLineage(existing.cred, rotated) {
			return Credential{}, false
		}
		if !existing.cred.LastRefresh.IsZero() && (rotated.LastRefresh.IsZero() || rotated.LastRefresh.Before(existing.cred.LastRefresh)) {
			existing.lastUsed = now
			tc.entries[id] = existing
			return existing.cred, true
		}
		if existing.cred.LastRefresh.IsZero() && rotated.LastRefresh.IsZero() &&
			!existing.cred.ExpiresAt.IsZero() && !rotated.ExpiresAt.IsZero() &&
			rotated.ExpiresAt.Before(existing.cred.ExpiresAt) {
			existing.lastUsed = now
			tc.entries[id] = existing
			return existing.cred, true
		}
		if preserveNonTokensFromCache {
			dst := existing.cred
			dst.AccessToken = rotated.AccessToken
			dst.RefreshToken = rotated.RefreshToken
			dst.IDToken = rotated.IDToken
			dst.ExpiresAt = rotated.ExpiresAt
			dst.LastRefresh = rotated.LastRefresh
			if rotated.ClientID != "" {
				dst.ClientID = rotated.ClientID
			}
			if rotated.ClientSecret != "" {
				dst.ClientSecret = rotated.ClientSecret
			}
			if rotated.ClientSecretExpiresAt > 0 {
				dst.ClientSecretExpiresAt = rotated.ClientSecretExpiresAt
			}
			if dst.Email == "" && rotated.Email != "" {
				dst.Email = rotated.Email
			}
			if dst.ActorARN == "" && rotated.ActorARN != "" {
				dst.ActorARN = rotated.ActorARN
			}
			if dst.AWSAccountID == "" && rotated.AWSAccountID != "" {
				dst.AWSAccountID = rotated.AWSAccountID
			}
			if dst.UserAccountID == "" && rotated.UserAccountID != "" {
				dst.UserAccountID = rotated.UserAccountID
			}
			if dst.IdentityID == "" && rotated.IdentityID != "" {
				dst.IdentityID = rotated.IdentityID
			}
			if dst.Name == "" && rotated.Name != "" {
				dst.Name = rotated.Name
			}
			if dst.UserRole == "" && rotated.UserRole != "" {
				dst.UserRole = rotated.UserRole
			}
			if dst.OutpostID == "" && rotated.OutpostID != "" {
				dst.OutpostID = rotated.OutpostID
			}
			if dst.ClientInstanceID == "" && rotated.ClientInstanceID != "" {
				dst.ClientInstanceID = rotated.ClientInstanceID
			}
			ReconcileChatAgentFromAuthoritative(&dst, rotated)
			if dst.ChatAgentID != "" && !ChatAgentMatchesAccount(dst.ChatAgentID, dst.EffectiveAWSAccountID()) {
				dst.ChatAgentID = ""
				dst.ChatAgentName = ""
			}
			tc.entries[id] = cachedCredEntry{cred: dst, lastUsed: now, epoch: tc.epochLocked(id)}
			return dst, true
		}
		if rotated.ChatAgentID == "" && CanInheritCachedChatAgent(rotated.ChatAgentName, existing.cred, rotated.EffectiveAWSAccountID()) {
			rotated.ChatAgentID = existing.cred.ChatAgentID
			rotated.ChatAgentName = existing.cred.ChatAgentName
		}
		tc.entries[id] = cachedCredEntry{cred: rotated, lastUsed: now, epoch: tc.epochLocked(id)}
		return rotated, true
	}
	tc.entries[id] = cachedCredEntry{cred: rotated, lastUsed: now, epoch: tc.epochLocked(id)}
	tc.evictOverflowLocked(id)
	return rotated, true
}

// upsertFromHostRefresh atomically stores a host RefreshAuth result fenced by expectedEpoch
// while preserving concurrent SyncCachedProxy, UpdateCachedIdentity, setAgent, OutpostID,
// ClientInstanceID, and newer token writes.
func (tc *tokenCache) upsertFromHostRefresh(authID string, expectedEpoch uint64, refreshed Credential, preSyncProxy string, preserveRegisteredOutpost bool) (Credential, bool) {
	return tc.upsertFromHostRefreshWithClears(authID, expectedEpoch, refreshed, preSyncProxy, preserveRegisteredOutpost, true, true)
}

func (tc *tokenCache) upsertFromHostRefreshWithClears(authID string, expectedEpoch uint64, refreshed Credential, preSyncProxy string, preserveRegisteredOutpost, preserveCachedChatAgent, preserveCachedClientInst bool) (Credential, bool) {
	id := strings.TrimSpace(authID)
	if id == "" {
		return refreshed, true
	}
	now := time.Now().UTC()
	tc.mu.Lock()
	defer tc.mu.Unlock()
	if expectedEpoch > 0 && tc.epochLocked(id) != expectedEpoch {
		return Credential{}, false
	}
	if existing, ok := tc.entries[id]; ok {
		if !SameAccountLineage(existing.cred, refreshed) {
			return Credential{}, false
		}
		dst := refreshed
		if !existing.cred.LastRefresh.IsZero() && (dst.LastRefresh.IsZero() || dst.LastRefresh.Before(existing.cred.LastRefresh)) {
			dst.AccessToken = existing.cred.AccessToken
			dst.RefreshToken = existing.cred.RefreshToken
			dst.IDToken = existing.cred.IDToken
			dst.ExpiresAt = existing.cred.ExpiresAt
			dst.LastRefresh = existing.cred.LastRefresh
		} else if existing.cred.LastRefresh.IsZero() && dst.LastRefresh.IsZero() &&
			!existing.cred.ExpiresAt.IsZero() && !dst.ExpiresAt.IsZero() &&
			dst.ExpiresAt.Before(existing.cred.ExpiresAt) {
			dst.AccessToken = existing.cred.AccessToken
			dst.RefreshToken = existing.cred.RefreshToken
			dst.IDToken = existing.cred.IDToken
			dst.ExpiresAt = existing.cred.ExpiresAt
		}
		if existing.cred.ProxyURL != preSyncProxy {
			dst.ProxyURL = existing.cred.ProxyURL
		}
		if dst.OutpostID == "" && existing.cred.OutpostID != "" && preserveRegisteredOutpost {
			dst.OutpostID = existing.cred.OutpostID
		}
		if dst.ClientInstanceID == "" && existing.cred.ClientInstanceID != "" && preserveCachedClientInst {
			dst.ClientInstanceID = existing.cred.ClientInstanceID
		}
		if dst.ChatAgentID == "" && preserveCachedChatAgent && CanInheritCachedChatAgent(dst.ChatAgentName, existing.cred, dst.EffectiveAWSAccountID()) {
			dst.ChatAgentID = existing.cred.ChatAgentID
			dst.ChatAgentName = existing.cred.ChatAgentName
		}
		if dst.Email == "" && existing.cred.Email != "" {
			dst.Email = existing.cred.Email
		}
		if dst.ActorARN == "" && existing.cred.ActorARN != "" {
			dst.ActorARN = existing.cred.ActorARN
		}
		if dst.AWSAccountID == "" && existing.cred.AWSAccountID != "" {
			dst.AWSAccountID = existing.cred.AWSAccountID
		}
		if dst.UserAccountID == "" && existing.cred.UserAccountID != "" {
			dst.UserAccountID = existing.cred.UserAccountID
		}
		if dst.IdentityID == "" && existing.cred.IdentityID != "" {
			dst.IdentityID = existing.cred.IdentityID
		}
		if dst.Name == "" && existing.cred.Name != "" {
			dst.Name = existing.cred.Name
		}
		if dst.UserRole == "" && existing.cred.UserRole != "" {
			dst.UserRole = existing.cred.UserRole
		}
		tc.entries[id] = cachedCredEntry{cred: dst, lastUsed: now, epoch: tc.epochLocked(id)}
		return dst, true
	}
	tc.entries[id] = cachedCredEntry{cred: refreshed, lastUsed: now, epoch: tc.epochLocked(id)}
	tc.evictOverflowLocked(id)
	return refreshed, true
}

func (tc *tokenCache) len() int {
	tc.mu.Lock()
	defer tc.mu.Unlock()
	return len(tc.entries)
}

func (tc *tokenCache) evictOverflowLocked(keepKey string) {
	for len(tc.entries) > tc.maxEntries {
		var oldestKey string
		var oldestTime time.Time
		found := false
		for k, ent := range tc.entries {
			if k == keepKey {
				continue
			}
			if !found || ent.lastUsed.Before(oldestTime) {
				oldestKey = k
				oldestTime = ent.lastUsed
				found = true
			}
		}
		if !found {
			break
		}
		delete(tc.entries, oldestKey)
	}
}

// agentStateStore encapsulates per-account chat-agent provisioning locks, bounded
// retry cooldowns, and background instruction-sync deduplication.
type agentStateStore struct {
	mu             sync.Mutex
	refLocks       *refKeyLockMap
	retryAfter     map[string]time.Time
	minEpoch       map[string]uint64
	syncRetryAfter map[string]time.Time
	synced         map[string]time.Time
	syncInFlight   map[string]bool
	maxEntries     int
}

func newAgentStateStore(maxEntries int) *agentStateStore {
	if maxEntries <= 0 {
		maxEntries = defaultMaxTrackedAgents
	}
	return &agentStateStore{
		refLocks:       newRefKeyLockMap(maxEntries),
		retryAfter:     make(map[string]time.Time),
		minEpoch:       make(map[string]uint64),
		syncRetryAfter: make(map[string]time.Time),
		synced:         make(map[string]time.Time),
		syncInFlight:   make(map[string]bool),
		maxEntries:     maxEntries,
	}
}

func (as *agentStateStore) acquireAccountLock(authID string) func() {
	if as.refLocks == nil {
		as.mu.Lock()
		if as.refLocks == nil {
			as.refLocks = newRefKeyLockMap(as.maxEntries)
		}
		as.mu.Unlock()
	}
	return as.refLocks.acquire(strings.TrimSpace(authID))
}

func (as *agentStateStore) getRetryAfter(authID string) (time.Time, bool) {
	id := strings.TrimSpace(authID)
	if id == "" {
		return time.Time{}, false
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	t, ok := as.retryAfter[id]
	return t, ok
}

func (as *agentStateStore) setRetryAfter(authID string, until time.Time) {
	as.setRetryAfterForEpoch(authID, 0, until)
}

func (as *agentStateStore) setRetryAfterForEpoch(authID string, expectedEpoch uint64, until time.Time) {
	id := strings.TrimSpace(authID)
	if id == "" {
		return
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	if expectedEpoch > 0 && expectedEpoch < as.minEpoch[id] {
		return
	}
	as.retryAfter[id] = until
	trimTimeMapLocked(as.retryAfter, as.maxEntries, id)
}

func (as *agentStateStore) clearRetryAfter(authID string) {
	as.clearRetryAfterForEpoch(authID, 0)
}

func (as *agentStateStore) clearRetryAfterForEpoch(authID string, expectedEpoch uint64) {
	id := strings.TrimSpace(authID)
	if id == "" {
		return
	}
	as.mu.Lock()
	if expectedEpoch == 0 || expectedEpoch >= as.minEpoch[id] {
		delete(as.retryAfter, id)
	}
	as.mu.Unlock()
}

func (as *agentStateStore) markSynced(key string) {
	as.mu.Lock()
	defer as.mu.Unlock()
	as.synced[key] = time.Now().UTC()
	trimTimeMapLocked(as.synced, as.maxEntries, key)
}

func (as *agentStateStore) isSyncedOrCooling(key string) bool {
	as.mu.Lock()
	defer as.mu.Unlock()
	if _, ok := as.synced[key]; ok {
		return true
	}
	if until, ok := as.syncRetryAfter[key]; ok && time.Now().UTC().Before(until) {
		return true
	}
	return false
}

func (as *agentStateStore) setSyncBackoff(key string, d time.Duration) {
	as.mu.Lock()
	defer as.mu.Unlock()
	as.syncRetryAfter[key] = time.Now().UTC().Add(d)
	trimTimeMapLocked(as.syncRetryAfter, as.maxEntries, key)
}

func (as *agentStateStore) tryStartSync(key string) bool {
	as.mu.Lock()
	defer as.mu.Unlock()
	if as.syncInFlight[key] {
		return false
	}
	as.syncInFlight[key] = true
	return true
}

func (as *agentStateStore) finishSync(key string) {
	as.mu.Lock()
	delete(as.syncInFlight, key)
	as.mu.Unlock()
}

// forgetAccount evicts all provisioning/sync cooldowns for a replaced authID.
func (as *agentStateStore) forgetAccount(authID string) {
	as.forgetAccountAtEpoch(authID, 0)
}

func (as *agentStateStore) forgetAccountAtEpoch(authID string, newEpoch uint64) {
	id := strings.TrimSpace(authID)
	if id == "" {
		return
	}
	prefix := id + "|"
	as.mu.Lock()
	if newEpoch > as.minEpoch[id] {
		if as.minEpoch == nil {
			as.minEpoch = make(map[string]uint64)
		}
		as.minEpoch[id] = newEpoch
		for len(as.minEpoch) > as.maxEntries*4 {
			var (
				minKey string
				minVal uint64
				found  bool
			)
			for k, v := range as.minEpoch {
				if k == id {
					continue
				}
				if _, active := as.retryAfter[k]; active {
					continue
				}
				if !found || v < minVal || (v == minVal && k < minKey) {
					minKey = k
					minVal = v
					found = true
				}
			}
			if !found {
				break
			}
			delete(as.minEpoch, minKey)
		}
	}
	delete(as.retryAfter, id)
	for k := range as.synced {
		if k == id || strings.HasPrefix(k, prefix) {
			delete(as.synced, k)
		}
	}
	for k := range as.syncRetryAfter {
		if k == id || strings.HasPrefix(k, prefix) {
			delete(as.syncRetryAfter, k)
		}
	}
	as.mu.Unlock()
}

// resetCooldowns clears cached provisioning/sync cooldowns on plugin.reconfigure so
// updated chat_agent_name / auto_provision_agent settings take effect immediately.
func (as *agentStateStore) resetCooldowns() {
	as.mu.Lock()
	as.retryAfter = make(map[string]time.Time)
	as.syncRetryAfter = make(map[string]time.Time)
	as.synced = make(map[string]time.Time)
	as.mu.Unlock()
}

func evictOldestLocks(m map[string]*accountLockEntry, maxLen int, keepKey string) {
	for len(m) > maxLen {
		var oldestKey string
		var oldest time.Time
		found := false
		for k, ent := range m {
			if k == keepKey || ent == nil || ent.refs > 0 {
				continue
			}
			if !found || ent.lastUsed.Before(oldest) {
				oldestKey = k
				oldest = ent.lastUsed
				found = true
			}
		}
		if !found {
			break
		}
		delete(m, oldestKey)
	}
}

func trimTimeMapLocked(m map[string]time.Time, maxEntries int, keepKey string) {
	for len(m) > maxEntries {
		var oldestKey string
		var oldest time.Time
		found := false
		for k, ts := range m {
			if k == keepKey {
				continue
			}
			if !found || ts.Before(oldest) {
				oldestKey = k
				oldest = ts
				found = true
			}
		}
		if !found {
			break
		}
		delete(m, oldestKey)
	}
}
