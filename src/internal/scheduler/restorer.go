package scheduler

import (
	"context"
	"strings"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
)

type restoreEntry struct {
	bindingKey   string
	sessionKey   string
	aliases      []string
	model        string
	authID       string
	lastActiveAt time.Time
	expiresAt    time.Time
	crossAccount bool
	sequence     uint64
	lastUsed     time.Time
}

var _ abi.SessionBindingRestorer = (*Scheduler)(nil)

func (s *Scheduler) ensureRestoreMapsLocked() {
	if s.restore == nil {
		s.restore = make(map[string]*restoreEntry)
	}
	if s.restoreBySession == nil {
		s.restoreBySession = make(map[string]map[string]struct{})
	}
	if s.releasedSeq == nil {
		s.releasedSeq = make(map[string]uint64)
	}
	if s.releasedAuthSeq == nil {
		s.releasedAuthSeq = make(map[string]uint64)
	}
	if s.releasedBindingAuthSeq == nil {
		s.releasedBindingAuthSeq = make(map[string]uint64)
	}
	if s.releasedSessionSeq == nil {
		s.releasedSessionSeq = make(map[string]uint64)
	}
	if s.releasedSessionAuthSeq == nil {
		s.releasedSessionAuthSeq = make(map[string]uint64)
	}
	if s.releasedAt == nil {
		s.releasedAt = make(map[string]time.Time)
	}
	if s.releasedAuthAt == nil {
		s.releasedAuthAt = make(map[string]time.Time)
	}
	if s.releasedBindingAuthAt == nil {
		s.releasedBindingAuthAt = make(map[string]time.Time)
	}
	if s.releasedSessionAt == nil {
		s.releasedSessionAt = make(map[string]time.Time)
	}
	if s.releasedSessionAuthAt == nil {
		s.releasedSessionAuthAt = make(map[string]time.Time)
	}
	if s.maxSize <= 0 {
		s.maxSize = defaultStickyMax
	}
}

func (s *Scheduler) recordBoundedTimeLocked(m map[string]time.Time, key string, ts time.Time) {
	if key == "" || ts.IsZero() {
		return
	}
	if cur, ok := m[key]; !ok || ts.After(cur) {
		m[key] = ts
	}
	limit := s.maxSize * 2
	for len(m) > limit {
		var minKey string
		var minTS time.Time
		first := true
		for k, v := range m {
			if k == key {
				continue
			}
			if first || v.Before(minTS) {
				minKey = k
				minTS = v
				first = false
			}
		}
		if first {
			break
		}
		delete(m, minKey)
	}
}

func (s *Scheduler) recordBoundedSeqLocked(m map[string]uint64, key string, seq uint64) {
	if key == "" || seq == 0 {
		return
	}
	if seq > m[key] {
		m[key] = seq
	}
	limit := s.maxSize * 2
	for len(m) > limit {
		var minKey string
		var minSeq uint64
		first := true
		for k, v := range m {
			if k == key {
				continue
			}
			if first || v < minSeq {
				minKey = k
				minSeq = v
				first = false
			}
		}
		if first {
			break
		}
		delete(m, minKey)
	}
}

func (s *Scheduler) recordReleasedAuthLocked(authID string, seq uint64, releasedAt time.Time) {
	s.recordBoundedSeqLocked(s.releasedAuthSeq, authID, seq)
	s.recordBoundedTimeLocked(s.releasedAuthAt, authID, releasedAt)
}

func (s *Scheduler) recordReleasedBindingAuthLocked(bindingKey, authID string, seq uint64, releasedAt time.Time) {
	if bindingKey == "" || authID == "" {
		return
	}
	k := bindingKey + "\x00" + authID
	s.recordBoundedSeqLocked(s.releasedBindingAuthSeq, k, seq)
	s.recordBoundedTimeLocked(s.releasedBindingAuthAt, k, releasedAt)
}

func (s *Scheduler) recordReleasedSessionLocked(sessionKey string, seq uint64, releasedAt time.Time) {
	s.recordBoundedSeqLocked(s.releasedSessionSeq, sessionKey, seq)
	s.recordBoundedTimeLocked(s.releasedSessionAt, sessionKey, releasedAt)
}

func (s *Scheduler) recordReleasedSessionAuthLocked(sessionKey, authID string, seq uint64, releasedAt time.Time) {
	if sessionKey == "" || authID == "" {
		return
	}
	k := sessionKey + "\x00" + authID
	s.recordBoundedSeqLocked(s.releasedSessionAuthSeq, k, seq)
	s.recordBoundedTimeLocked(s.releasedSessionAuthAt, k, releasedAt)
}

// reconcileStickyForKeyLocked ensures s.sticky[sk] never stays bound to a released authID:
// if no surviving restore entry for sk matches sticky.authID, it rebinds to the freshest
// surviving entry (by lastActiveAt, lastUsed, sequence) or deletes sticky[sk] when empty.
func (s *Scheduler) reconcileStickyForKeyLocked(sk string, authFilter string) {
	s.reconcileStickyForKeyAtLocked(sk, authFilter, 0, time.Time{})
}

func restoreEntryBetter(a, b *restoreEntry) bool {
	if (a.sequence > 0) != (b.sequence > 0) {
		return a.sequence > 0
	}
	if a.sequence != b.sequence {
		return a.sequence > b.sequence
	}
	if !a.lastActiveAt.Equal(b.lastActiveAt) {
		return a.lastActiveAt.After(b.lastActiveAt)
	}
	if !a.lastUsed.Equal(b.lastUsed) {
		return a.lastUsed.After(b.lastUsed)
	}
	return a.bindingKey < b.bindingKey
}

func (s *Scheduler) reconcileStickyForKeyAtLocked(sk string, authFilter string, evSeq uint64, releasedAt time.Time) {
	if sk == "" {
		return
	}
	se, ok := s.sticky[sk]
	if !ok || se == nil {
		return
	}
	if authFilter != "" && se.authID != authFilter {
		return
	}
	if se.sequence > 0 && evSeq > 0 {
		if evSeq < se.sequence {
			return
		}
	} else if !releasedAt.IsZero() && se.lastUsed.After(releasedAt) {
		return
	}
	set := s.restoreBySession[sk]
	if len(set) == 0 {
		delete(s.sticky, sk)
		return
	}
	refTime := releasedAt
	if refTime.IsZero() {
		refTime = time.Now().UTC()
	}
	var best *restoreEntry
	for bk := range set {
		ent := s.restore[bk]
		if ent == nil {
			continue
		}
		if !ent.expiresAt.IsZero() && !refTime.Before(ent.expiresAt) {
			continue
		}
		if ent.authID == se.authID && (se.sequence == 0 || ent.sequence >= se.sequence) {
			return
		}
		if best == nil || restoreEntryBetter(ent, best) {
			best = ent
		}
	}
	if best != nil {
		s.sticky[sk] = &stickyEntry{authID: best.authID, lastUsed: best.lastUsed, sequence: best.sequence}
	} else {
		delete(s.sticky, sk)
	}
}

func (s *Scheduler) cleanupStickyForEntryLocked(ent *restoreEntry, authFilter string) {
	s.cleanupStickyForEntryAtLocked(ent, authFilter, 0, time.Time{})
}

func (s *Scheduler) cleanupStickyForEntryAtLocked(ent *restoreEntry, authFilter string, evSeq uint64, releasedAt time.Time) {
	if ent == nil {
		return
	}
	s.reconcileStickyForKeyAtLocked(ent.sessionKey, authFilter, evSeq, releasedAt)
	for _, a := range ent.aliases {
		s.reconcileStickyForKeyAtLocked(a, authFilter, evSeq, releasedAt)
	}
}

func (s *Scheduler) indexSessionKeyLocked(sessionKey, bindingKey string) {
	if sessionKey == "" || bindingKey == "" {
		return
	}
	set := s.restoreBySession[sessionKey]
	if set == nil {
		set = make(map[string]struct{})
		s.restoreBySession[sessionKey] = set
	}
	set[bindingKey] = struct{}{}
}

func (s *Scheduler) unindexSessionKeyLocked(sessionKey, bindingKey string) {
	if sessionKey == "" || bindingKey == "" {
		return
	}
	set := s.restoreBySession[sessionKey]
	if set == nil {
		return
	}
	delete(set, bindingKey)
	if len(set) == 0 {
		delete(s.restoreBySession, sessionKey)
	}
}

func (s *Scheduler) recordReleasedBindingLocked(bindingKey string, seq uint64, releasedAt time.Time) {
	s.recordBoundedSeqLocked(s.releasedSeq, bindingKey, seq)
	s.recordBoundedTimeLocked(s.releasedAt, bindingKey, releasedAt)
}

func (s *Scheduler) LookupSessionBindingRestore(_ context.Context, req abi.SessionBindingRestoreLookupRequest) (abi.SessionBindingRestoreLookupResponse, error) {
	if s.isDisabled() {
		return abi.SessionBindingRestoreLookupResponse{Handled: false}, nil
	}
	if prov := strings.TrimSpace(req.Provider); prov != "" && !strings.EqualFold(prov, auth.ProviderID) {
		return abi.SessionBindingRestoreLookupResponse{Handled: false}, nil
	}
	bk := strings.TrimSpace(req.BindingKey)
	if bk == "" {
		return abi.SessionBindingRestoreLookupResponse{Handled: false}, nil
	}
	now := req.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureRestoreMapsLocked()

	// Strict exact BindingKey match only: never cross caller/model namespaces via SessionKey fallback.
	ent, ok := s.restore[bk]
	if !ok || ent == nil {
		return abi.SessionBindingRestoreLookupResponse{Handled: false}, nil
	}
	// Align strictly with upstream CLIProxyAPI normalizeSessionBindingRestoreLookupResponse invariants.
	if ent.lastActiveAt.IsZero() || ent.lastActiveAt.After(now) {
		return abi.SessionBindingRestoreLookupResponse{Handled: false}, nil
	}
	if !req.HostStartedAt.IsZero() && ent.lastActiveAt.After(req.HostStartedAt) {
		return abi.SessionBindingRestoreLookupResponse{Handled: false}, nil
	}
	if req.AffinityTTL > 0 && now.Sub(ent.lastActiveAt) >= req.AffinityTTL {
		s.deleteRestoreEntryLocked(ent)
		s.cleanupStickyForEntryLocked(ent, ent.authID)
		return abi.SessionBindingRestoreLookupResponse{Handled: false}, nil
	}
	if !ent.expiresAt.IsZero() && !now.Before(ent.expiresAt) {
		s.deleteRestoreEntryLocked(ent)
		s.cleanupStickyForEntryLocked(ent, ent.authID)
		return abi.SessionBindingRestoreLookupResponse{Handled: false}, nil
	}
	if len(req.Candidates) > 0 {
		eligible := filterEligible(req.Candidates)
		allowed := false
		for _, c := range eligible {
			if c.ID == ent.authID {
				allowed = true
				break
			}
		}
		if !allowed {
			return abi.SessionBindingRestoreLookupResponse{Handled: false}, nil
		}
	}
	ent.lastUsed = now
	return abi.SessionBindingRestoreLookupResponse{
		AuthID:       ent.authID,
		Handled:      true,
		LastActiveAt: ent.lastActiveAt,
		ExpiresAt:    ent.expiresAt,
		CrossAccount: ent.crossAccount,
	}, nil
}

func (s *Scheduler) ObserveSessionBindingRestore(_ context.Context, ev abi.SessionBindingRestoreEvent) error {
	if s.isDisabled() {
		return nil
	}
	if prov := strings.TrimSpace(ev.Provider); prov != "" && !strings.EqualFold(prov, auth.ProviderID) {
		return nil
	}
	authID := strings.TrimSpace(ev.AuthID)
	bindingKey := strings.TrimSpace(ev.BindingKey)
	sessionKey := strings.TrimSpace(ev.SessionKey)
	if !ev.Committed || authID == "" || bindingKey == "" {
		return nil
	}
	now := ev.ObservedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	exp := ev.ExpiresAt
	if exp.IsZero() && ev.AffinityTTL > 0 {
		exp = now.Add(ev.AffinityTTL)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureRestoreMapsLocked()

	isBlockedByTombstone := func(relSeq uint64, relAt time.Time) bool {
		if relSeq > 0 && ev.Sequence > 0 {
			return ev.Sequence <= relSeq
		}
		if !relAt.IsZero() && !ev.ObservedAt.IsZero() {
			return !ev.ObservedAt.After(relAt)
		}
		return false
	}
	if isBlockedByTombstone(s.releasedSeq[bindingKey], s.releasedAt[bindingKey]) {
		return nil
	}
	if isBlockedByTombstone(s.releasedBindingAuthSeq[bindingKey+"\x00"+authID], s.releasedBindingAuthAt[bindingKey+"\x00"+authID]) {
		return nil
	}
	if isBlockedByTombstone(s.releasedAuthSeq[authID], s.releasedAuthAt[authID]) {
		return nil
	}
	isBlockedBySessionTombstone := func(sk string) bool {
		if sk == "" {
			return false
		}
		if isBlockedByTombstone(s.releasedSessionSeq[sk], s.releasedSessionAt[sk]) {
			return true
		}
		if isBlockedByTombstone(s.releasedSessionAuthSeq[sk+"\x00"+authID], s.releasedSessionAuthAt[sk+"\x00"+authID]) {
			return true
		}
		return false
	}
	if isBlockedBySessionTombstone(sessionKey) {
		return nil
	}
	for _, rawAlias := range ev.AliasSessionKeys {
		if isBlockedBySessionTombstone(strings.TrimSpace(rawAlias)) {
			return nil
		}
	}

	var (
		prevAliases            []string
		prevSessionKey         string
		prevAuthID             string
		prevLastActiveAt       time.Time
		replacedExpiredSeqPrev bool
	)
	wallNow := time.Now().UTC()
	if prev, ok := s.restore[bindingKey]; ok && prev != nil {
		if prev.sequence > 0 && ev.Sequence > 0 && ev.Sequence < prev.sequence {
			return nil
		}
		if prev.sequence > 0 && ev.Sequence == 0 {
			prevExpired := !prev.expiresAt.IsZero() && !now.Before(prev.expiresAt) && !wallNow.Before(prev.expiresAt)
			if !prevExpired {
				return nil
			}
			replacedExpiredSeqPrev = true
		}
		if (prev.sequence == 0 || ev.Sequence == 0) && !ev.ObservedAt.IsZero() && !prev.lastActiveAt.IsZero() && ev.ObservedAt.Before(prev.lastActiveAt) {
			return nil
		}
		prevAliases = prev.aliases
		prevSessionKey = prev.sessionKey
		prevAuthID = prev.authID
		prevLastActiveAt = prev.lastActiveAt
		s.deleteRestoreEntryLocked(prev)
	}

	// Preserve/union prior AliasSessionKeys and changed sessionKey per upstream CPA schema v16 contract.
	aliases := make([]string, 0, len(prevAliases)+len(ev.AliasSessionKeys)+1)
	seenAlias := make(map[string]struct{}, len(prevAliases)+len(ev.AliasSessionKeys)+1)
	addAlias := func(raw string) {
		a := strings.TrimSpace(raw)
		if a == "" || a == sessionKey {
			return
		}
		if _, dup := seenAlias[a]; dup {
			return
		}
		seenAlias[a] = struct{}{}
		aliases = append(aliases, a)
	}
	for _, raw := range prevAliases {
		if !isBlockedBySessionTombstone(strings.TrimSpace(raw)) {
			addAlias(raw)
		}
	}
	if prevSessionKey != "" && prevSessionKey != sessionKey && !isBlockedBySessionTombstone(strings.TrimSpace(prevSessionKey)) {
		addAlias(prevSessionKey)
	}
	for _, raw := range ev.AliasSessionKeys {
		addAlias(raw)
	}

	ent := &restoreEntry{
		bindingKey:   bindingKey,
		sessionKey:   sessionKey,
		aliases:      aliases,
		model:        strings.TrimSpace(ev.Model),
		authID:       authID,
		lastActiveAt: now,
		expiresAt:    exp,
		crossAccount: ev.CrossAccount,
		sequence:     ev.Sequence,
		lastUsed:     now,
	}
	s.restore[bindingKey] = ent
	shouldUpdateSticky := func(key string, existing *stickyEntry) bool {
		if existing != nil && existing.sequence > 0 {
			if ev.Sequence > 0 && ev.Sequence < existing.sequence {
				return false
			}
			if ev.Sequence == 0 && s.hasHigherSequenceRestoreForKeyLocked(key, 0, now, wallNow) {
				return false
			}
		}
		if s.hasHigherSequenceRestoreForKeyLocked(key, ev.Sequence, now, wallNow) {
			return false
		}
		if existing == nil || !existing.lastUsed.After(now) {
			return true
		}
		if replacedExpiredSeqPrev && existing.authID == prevAuthID {
			if !prevLastActiveAt.IsZero() && existing.lastUsed.After(prevLastActiveAt) {
				return false
			}
			return !s.hasNewerCommittedStickyOwnerLocked(key, existing.authID, now, ev.Sequence)
		}
		if prevAuthID != "" && prevAuthID != authID && existing.authID == prevAuthID {
			if (existing.sequence == 0 || ev.Sequence == 0) && !prevLastActiveAt.IsZero() && existing.lastUsed.After(prevLastActiveAt) {
				return false
			}
			return !s.hasNewerCommittedStickyOwnerLocked(key, existing.authID, now, ev.Sequence)
		}
		if ev.CrossAccount && existing.authID != authID {
			if existing.sequence > 0 && ev.Sequence == 0 {
				return false
			}
			return !s.hasNewerCommittedStickyOwnerLocked(key, existing.authID, now, ev.Sequence)
		}
		return false
	}
	if sessionKey != "" {
		s.indexSessionKeyLocked(sessionKey, bindingKey)
		if shouldUpdateSticky(sessionKey, s.sticky[sessionKey]) {
			s.sticky[sessionKey] = &stickyEntry{authID: authID, lastUsed: now, sequence: ev.Sequence}
		}
	}
	for _, a := range aliases {
		s.indexSessionKeyLocked(a, bindingKey)
		if shouldUpdateSticky(a, s.sticky[a]) {
			s.sticky[a] = &stickyEntry{authID: authID, lastUsed: now, sequence: ev.Sequence}
		}
	}
	if prevAuthID != "" && (prevAuthID != authID || replacedExpiredSeqPrev) {
		s.reconcileStickyForKeyAtLocked(prevSessionKey, prevAuthID, ev.Sequence, now)
		for _, raw := range prevAliases {
			if pa := strings.TrimSpace(raw); pa != "" {
				s.reconcileStickyForKeyAtLocked(pa, prevAuthID, ev.Sequence, now)
			}
		}
		for _, a := range aliases {
			s.reconcileStickyForKeyAtLocked(a, prevAuthID, ev.Sequence, now)
		}
	}
	s.evictRestoreLRULocked()
	s.evictLRULocked()
	return nil
}

func (s *Scheduler) ReleaseSessionBindingRestore(_ context.Context, ev abi.SessionBindingRestoreReleaseEvent) error {
	if s == nil {
		return nil
	}
	authFilter := strings.TrimSpace(ev.AuthID)
	excludeModels := make(map[string]struct{}, len(ev.ExcludeModels))
	for _, m := range ev.ExcludeModels {
		if lm := strings.ToLower(strings.TrimSpace(m)); lm != "" {
			excludeModels[lm] = struct{}{}
		}
	}
	isStaleReleaseForEntry := func(ent *restoreEntry) bool {
		if ent == nil {
			return false
		}
		if ent.sequence > 0 && ev.Sequence > 0 && ev.Sequence < ent.sequence {
			return true
		}
		if (ent.sequence == 0 || ev.Sequence == 0) && !ev.ReleasedAt.IsZero() && !ent.lastActiveAt.IsZero() && ev.ReleasedAt.Before(ent.lastActiveAt) {
			return true
		}
		return false
	}
	shouldRelease := func(ent *restoreEntry) bool {
		if ent == nil || isStaleReleaseForEntry(ent) {
			return false
		}
		if authFilter != "" && ent.authID != authFilter {
			return false
		}
		if len(excludeModels) > 0 && ent.model != "" {
			if _, excluded := excludeModels[strings.ToLower(ent.model)]; excluded {
				return false
			}
		}
		return true
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.ensureRestoreMapsLocked()

	if len(ev.BindingKeys) == 0 && len(ev.SessionKeys) == 0 {
		if authFilter == "" {
			return nil
		}
		if len(excludeModels) == 0 {
			s.recordReleasedAuthLocked(authFilter, ev.Sequence, ev.ReleasedAt)
		}
		released := make([]*restoreEntry, 0)
		for _, ent := range s.restore {
			if shouldRelease(ent) {
				s.recordReleasedBindingAuthLocked(ent.bindingKey, authFilter, ev.Sequence, ev.ReleasedAt)
				s.deleteRestoreEntryLocked(ent)
				released = append(released, ent)
			}
		}
		for _, ent := range released {
			s.cleanupStickyForEntryAtLocked(ent, authFilter, ev.Sequence, ev.ReleasedAt)
		}
		for sk := range s.sticky {
			if s.hasNewerRestoreForSessionAtLocked(sk, authFilter, ev.Sequence, ev.ReleasedAt) {
				continue
			}
			s.reconcileStickyForKeyAtLocked(sk, authFilter, ev.Sequence, ev.ReleasedAt)
		}
		return nil
	}

	for _, bk := range ev.BindingKeys {
		bk = strings.TrimSpace(bk)
		if bk == "" {
			continue
		}
		if len(excludeModels) == 0 {
			if authFilter != "" {
				s.recordReleasedBindingAuthLocked(bk, authFilter, ev.Sequence, ev.ReleasedAt)
			} else {
				s.recordReleasedBindingLocked(bk, ev.Sequence, ev.ReleasedAt)
			}
		}
		if ent, ok := s.restore[bk]; ok {
			if shouldRelease(ent) {
				s.deleteRestoreEntryLocked(ent)
				s.cleanupStickyForEntryAtLocked(ent, authFilter, ev.Sequence, ev.ReleasedAt)
			} else if authFilter != "" && ent.authID != authFilter && !isStaleReleaseForEntry(ent) {
				s.cleanupStickyForEntryAtLocked(ent, authFilter, ev.Sequence, ev.ReleasedAt)
			}
		}
	}
	for _, sk := range ev.SessionKeys {
		sk = strings.TrimSpace(sk)
		if sk == "" {
			continue
		}
		set := s.restoreBySession[sk]
		if len(set) == 0 {
			if len(excludeModels) == 0 {
				if authFilter != "" {
					s.recordReleasedSessionAuthLocked(sk, authFilter, ev.Sequence, ev.ReleasedAt)
				} else {
					s.recordReleasedSessionLocked(sk, ev.Sequence, ev.ReleasedAt)
				}
			}
			if len(excludeModels) == 0 || authFilter != "" {
				s.reconcileStickyForKeyAtLocked(sk, authFilter, ev.Sequence, ev.ReleasedAt)
			}
			continue
		}
		bks := make([]string, 0, len(set))
		for bk := range set {
			bks = append(bks, bk)
		}
		released := make([]*restoreEntry, 0, len(bks))
		skippedStale := false
		skippedStaleForAuth := false
		for _, bk := range bks {
			ent := s.restore[bk]
			if ent == nil {
				s.unindexSessionKeyLocked(sk, bk)
				continue
			}
			if isStaleReleaseForEntry(ent) {
				skippedStale = true
				if authFilter == "" || ent.authID == authFilter {
					skippedStaleForAuth = true
				}
				continue
			}
			if shouldRelease(ent) {
				if authFilter != "" {
					s.recordReleasedBindingAuthLocked(ent.bindingKey, authFilter, ev.Sequence, ev.ReleasedAt)
				} else {
					s.recordReleasedBindingLocked(ent.bindingKey, ev.Sequence, ev.ReleasedAt)
				}
				s.deleteRestoreEntryLocked(ent)
				released = append(released, ent)
			}
		}
		if len(excludeModels) == 0 {
			if authFilter != "" {
				s.recordReleasedSessionAuthLocked(sk, authFilter, ev.Sequence, ev.ReleasedAt)
			} else {
				s.recordReleasedSessionLocked(sk, ev.Sequence, ev.ReleasedAt)
			}
		}
		for _, ent := range released {
			s.cleanupStickyForEntryAtLocked(ent, authFilter, ev.Sequence, ev.ReleasedAt)
		}
		if len(released) > 0 || (authFilter != "" && !skippedStaleForAuth) || (len(excludeModels) == 0 && !skippedStale) {
			s.reconcileStickyForKeyAtLocked(sk, authFilter, ev.Sequence, ev.ReleasedAt)
		}
	}
	return nil
}

func (s *Scheduler) hasHigherSequenceRestoreForKeyLocked(sk string, evSeq uint64, evNow time.Time, wallNow time.Time) bool {
	if sk == "" {
		return false
	}
	for bk := range s.restoreBySession[sk] {
		ent := s.restore[bk]
		if ent == nil {
			continue
		}
		if !ent.expiresAt.IsZero() && !evNow.Before(ent.expiresAt) && !wallNow.Before(ent.expiresAt) {
			continue
		}
		if ent.sequence > evSeq {
			return true
		}
	}
	return false
}

func (s *Scheduler) hasNewerCommittedStickyOwnerLocked(sk, ownerAuthID string, cutoff time.Time, evSeq uint64) bool {
	if sk == "" || ownerAuthID == "" {
		return false
	}
	for bk := range s.restoreBySession[sk] {
		ent := s.restore[bk]
		if ent == nil || ent.authID != ownerAuthID {
			continue
		}
		if !ent.expiresAt.IsZero() && !cutoff.Before(ent.expiresAt) {
			continue
		}
		if evSeq > 0 && ent.sequence > 0 {
			if ent.sequence > evSeq {
				return true
			}
			continue
		}
		if ent.lastActiveAt.After(cutoff) {
			return true
		}
	}
	return false
}

func (s *Scheduler) hasNewerRestoreForSessionAtLocked(sk, authFilter string, evSeq uint64, releasedAt time.Time) bool {
	if sk == "" {
		return false
	}
	for bk := range s.restoreBySession[sk] {
		ent := s.restore[bk]
		if ent == nil {
			continue
		}
		if authFilter != "" && ent.authID != authFilter {
			continue
		}
		if ent.sequence > 0 && evSeq > 0 && ent.sequence > evSeq {
			return true
		}
		if (ent.sequence == 0 || evSeq == 0) && !releasedAt.IsZero() && !ent.lastActiveAt.IsZero() && ent.lastActiveAt.After(releasedAt) {
			return true
		}
	}
	return false
}

func (s *Scheduler) deleteRestoreEntryLocked(ent *restoreEntry) {
	if ent == nil {
		return
	}
	if cur, ok := s.restore[ent.bindingKey]; ok && cur == ent {
		delete(s.restore, ent.bindingKey)
	}
	s.unindexSessionKeyLocked(ent.sessionKey, ent.bindingKey)
	for _, a := range ent.aliases {
		s.unindexSessionKeyLocked(a, ent.bindingKey)
	}
}

func (s *Scheduler) forgetRestoreAccountLocked(authID string) {
	for _, ent := range s.restore {
		if ent != nil && ent.authID == authID {
			s.deleteRestoreEntryLocked(ent)
		}
	}
}

func (s *Scheduler) evictRestoreLRULocked() {
	for len(s.restore) > s.maxSize {
		var oldest *restoreEntry
		for _, ent := range s.restore {
			if oldest == nil || ent.lastUsed.Before(oldest.lastUsed) {
				oldest = ent
			}
		}
		if oldest == nil {
			break
		}
		s.deleteRestoreEntryLocked(oldest)
	}
}
