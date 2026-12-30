package session

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"sync"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/safego"
	"github.com/google/uuid"
)

const (
	IncognitoRequested  = "requested"
	IncognitoDowngraded = "downgraded"
	IncognitoDisabled   = "disabled"

	defaultMaxEntries = 2048
	defaultTTL        = 6 * time.Hour
)

// SessionKey isolates upstream Shadow Transcripts strictly per (AuthID, ConversationKey)
// to eliminate cross-account / cross-conversation pollution.
type SessionKey struct {
	AuthID          string
	ConversationKey string
}

// ThreadAttachmentMeta records a verified attachment filename and server path uploaded
// to a warm upstream thread so subsequent delta turns preserve exact allowlist scoping.
type ThreadAttachmentMeta struct {
	Name string
	Path string
}

const maxThreadAttachmentRefs = 256

// State tracks a conversation thread's upstream watermark and runtime incognito state.
type State struct {
	Key                    SessionKey
	ThreadID               string
	Created                bool
	LastSyncedCount        int
	LastSyncedDigest       string
	LastSyncedTurnHashes   []string
	LastSyncedTurnHashAlts [][]string
	EditPrefixCount        int
	EditPrefixDigest       string
	EditPrefixHashes       []string
	EditPrefixHashAlts     [][]string
	EditPrefixToolsHash    string
	EditPrefixSystemHash   string
	LastUserMessageID      string
	LastToolsHash          string
	LastSystemHash         string
	HasAttachments         bool
	ThreadAttachments      []ThreadAttachmentMeta
	SawRasterTool          bool
	DynamicRasterPaths     []string
	IncognitoMode          string
	TurnCount              int
	TurnsSinceToolSpec     int
	ThreadIDGen            func() string
	IdleTTL                time.Duration
	CreatedAt              time.Time
	LastUsedAt             time.Time
}

// AcquirePlan describes what turns the executor should send on this request.
type AcquirePlan struct {
	ThreadID              string
	AlreadyCreated        bool
	Incognito             bool
	IncognitoDowngraded   bool
	IsDelta               bool
	IsEditBranch          bool
	EditOriginalMessageID string
	ToolsUnchanged        bool
	NeedsToolSpecRefresh  bool
	SystemChanged         bool
	HasThreadAttachments  bool
	ThreadAttachments     []ThreadAttachmentMeta
	SawRasterTool         bool
	DynamicRasterPaths    []string
	StartIndex            int
	ShouldDeleteAfterTurn bool
	DeltaMissReason       string
	MismatchTurnIndex     int
}

// PrepareOptions controls optional per-lane overrides on PrepareTurnWithOptions
// (used by the experimental Task Lane without affecting standard cloud sessions).
type PrepareOptions struct {
	SessionReuse      bool
	ConfigIncognito   bool
	ToolsHash         string
	SystemHash        string
	ThreadIDGen       func() string
	IdleTTL           time.Duration
	ToolSpecEvery     int
	MaxTurnsPerThread int
	DisableEditBranch bool
}

type turnMutex struct {
	ch   chan struct{}
	refs int
}

// Manager manages Shadow Transcripts, delta prefix verification, incognito downgrade,
// and bounded LRU/TTL eviction.
type Manager struct {
	mu         sync.Mutex
	entries    map[SessionKey]*State
	turnMu     sync.Mutex
	turnLocks  map[SessionKey]*turnMutex
	maxEntries int
	ttl        time.Duration
	// onAbandon is notified (under m.mu; it MUST NOT block or call back into the Manager)
	// whenever an upstream-created thread is abandoned by rotation, eviction or Drop.
	onAbandon func(key SessionKey, threadID string)
}

// SetThreadAbandonedHook installs a non-blocking callback for abandoned upstream threads
// (used by the opt-in cloud session cleanup). Pass nil to disable.
func (m *Manager) SetThreadAbandonedHook(hook func(key SessionKey, threadID string)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.onAbandon = hook
}

func (m *Manager) abandonLocked(st *State) {
	if m.onAbandon == nil || st == nil || !st.Created || strings.TrimSpace(st.ThreadID) == "" {
		return
	}
	// The hook runs mid-mutation under m.mu: contain a panic so the caller's state transition
	// (reset, drop, eviction) always completes.
	func() {
		defer safego.Recover("session.threadAbandonedHook", nil)
		m.onAbandon(st.Key, st.ThreadID)
	}()
}

func NewManager() *Manager {
	return &Manager{
		entries:    make(map[SessionKey]*State),
		turnLocks:  make(map[SessionKey]*turnMutex),
		maxEntries: defaultMaxEntries,
		ttl:        defaultTTL,
	}
}

func NewManagerWithLimits(maxEntries int, ttl time.Duration) *Manager {
	if maxEntries <= 0 {
		maxEntries = defaultMaxEntries
	}
	if ttl <= 0 {
		ttl = defaultTTL
	}
	return &Manager{
		entries:    make(map[SessionKey]*State),
		turnLocks:  make(map[SessionKey]*turnMutex),
		maxEntries: maxEntries,
		ttl:        ttl,
	}
}

// AcquireTurnLock serializes active turns sharing a non-empty ConversationKey so concurrent
// requests or streaming watermarks on the same upstream thread cannot race or corrupt deltas.
func (m *Manager) AcquireTurnLock(ctx context.Context, key SessionKey) (func(), error) {
	if m == nil || strings.TrimSpace(key.ConversationKey) == "" {
		return func() {}, nil
	}
	m.turnMu.Lock()
	if m.turnLocks == nil {
		m.turnLocks = make(map[SessionKey]*turnMutex)
	}
	entry := m.turnLocks[key]
	if entry == nil {
		entry = &turnMutex{ch: make(chan struct{}, 1)}
		m.turnLocks[key] = entry
	}
	entry.refs++
	m.turnMu.Unlock()

	releaseRef := func() {
		m.turnMu.Lock()
		entry.refs--
		if entry.refs <= 0 && m.turnLocks[key] == entry {
			delete(m.turnLocks, key)
		}
		m.turnMu.Unlock()
	}

	select {
	case entry.ch <- struct{}{}:
		var once sync.Once
		return func() {
			once.Do(func() {
				<-entry.ch
				releaseRef()
			})
		}, nil
	case <-ctx.Done():
		releaseRef()
		return nil, ctx.Err()
	}
}

// ComputePrefixDigest produces a deterministic SHA-256 over canonicalized message slices.
func ComputePrefixDigest(canonicalMessages []string) string {
	h := sha256.New()
	for _, m := range canonicalMessages {
		h.Write([]byte(m))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ComputeTextHash returns a deterministic SHA-256 hex digest for non-empty text, or "" if empty.
func ComputeTextHash(s string) string {
	if strings.TrimSpace(s) == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// PrepareTurn resolves whether to reuse an existing upstream thread with delta history,
// reset to a fresh thread due to prefix mismatch, or create a non-reused ephemeral thread.
func (m *Manager) PrepareTurn(
	key SessionKey,
	canonicalMessages []string,
	sessionReuse bool,
	configIncognito bool,
) AcquirePlan {
	return m.PrepareTurnWithContext(key, canonicalMessages, sessionReuse, configIncognito, "", "")
}

// PrepareTurnWithTools extends PrepareTurn with caller tool signature tracking so
// subsequent delta turns can emit compact reminders when tool schemas haven't changed.
func (m *Manager) PrepareTurnWithTools(
	key SessionKey,
	canonicalMessages []string,
	sessionReuse bool,
	configIncognito bool,
	toolsHash string,
) AcquirePlan {
	return m.PrepareTurnWithContext(key, canonicalMessages, sessionReuse, configIncognito, toolsHash, "")
}

// PrepareTurnWithContext extends PrepareTurnWithTools by also verifying system prompt hash
// stability so system prompt updates trigger a clean thread instead of dropping the new prompt.
func (m *Manager) PrepareTurnWithContext(
	key SessionKey,
	canonicalMessages []string,
	sessionReuse bool,
	configIncognito bool,
	toolsHash string,
	systemHash string,
) AcquirePlan {
	return m.PrepareTurnWithOptions(key, canonicalMessages, PrepareOptions{
		SessionReuse:    sessionReuse,
		ConfigIncognito: configIncognito,
		ToolsHash:       toolsHash,
		SystemHash:      systemHash,
	})
}

func nextThreadID(gen func() string) string {
	if gen != nil {
		if id := strings.TrimSpace(gen()); id != "" {
			return id
		}
	}
	return uuid.NewString()
}

// PrepareTurnWithOptions extends PrepareTurnWithContext with per-lane custom thread ID
// generation, per-session idle TTL, periodic tool-spec refresh cadence, and edit-branch gating.
func (m *Manager) PrepareTurnWithOptions(
	key SessionKey,
	canonicalMessages []string,
	opts PrepareOptions,
) AcquirePlan {
	now := time.Now().UTC()
	sessionReuse := opts.SessionReuse
	configIncognito := opts.ConfigIncognito
	toolsHash := opts.ToolsHash
	systemHash := opts.SystemHash

	if !sessionReuse || strings.TrimSpace(key.ConversationKey) == "" {
		missReason := "disabled"
		if sessionReuse {
			missReason = "no_conv_key"
		}
		return AcquirePlan{
			ThreadID:              nextThreadID(opts.ThreadIDGen),
			AlreadyCreated:        false,
			Incognito:             configIncognito,
			IsDelta:               false,
			NeedsToolSpecRefresh:  true,
			StartIndex:            0,
			ShouldDeleteAfterTurn: !sessionReuse,
			DeltaMissReason:       missReason,
			MismatchTurnIndex:     -1,
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.evictExpiredLocked(now)

	st, exists := m.entries[key]
	if exists && opts.IdleTTL > 0 && now.Sub(st.LastUsedAt) >= opts.IdleTTL {
		m.abandonLocked(st)
		delete(m.entries, key)
		exists = false
	}
	if !exists {
		incMode := IncognitoDisabled
		if configIncognito {
			incMode = IncognitoRequested
		}
		st = &State{
			Key:           key,
			ThreadID:      nextThreadID(opts.ThreadIDGen),
			IncognitoMode: incMode,
			ThreadIDGen:   opts.ThreadIDGen,
			IdleTTL:       opts.IdleTTL,
			CreatedAt:     now,
			LastUsedAt:    now,
		}
		m.entries[key] = st
		m.evictLRULocked()
	} else {
		st.LastUsedAt = now
		if opts.ThreadIDGen != nil {
			st.ThreadIDGen = opts.ThreadIDGen
		}
		if opts.IdleTTL > 0 {
			st.IdleTTL = opts.IdleTTL
		}
		if !st.Created {
			if !configIncognito {
				st.IncognitoMode = IncognitoDisabled
			} else if st.IncognitoMode == IncognitoDisabled {
				st.IncognitoMode = IncognitoRequested
			}
		}
	}

	useIncognito := st.IncognitoMode == IncognitoRequested
	downgraded := st.IncognitoMode == IncognitoDowngraded

	// Verify prefix continuity before enabling Shadow Transcript delta skip.
	// Decouple systemHash changes from prefix invalidation so dynamic system reminders
	// re-inject cleanly on delta turns without forcing full-history re-uploads.
	missReason := "new_session"
	mismatchIdx := -1
	if st.Created && ((configIncognito && st.IncognitoMode == IncognitoDisabled) || (!configIncognito && st.IncognitoMode != IncognitoDisabled)) {
		// Never mix incognito and persisted turns on the same upstream ThreadID (P2-1).
		missReason = "incognito_toggled"
		m.abandonLocked(st)
		resetStateThreadLocked(st, now)
		if configIncognito {
			st.IncognitoMode = IncognitoRequested
		} else {
			st.IncognitoMode = IncognitoDisabled
		}
		useIncognito = configIncognito
		downgraded = false
	} else if st.Created && opts.MaxTurnsPerThread > 0 && st.TurnCount >= opts.MaxTurnsPerThread {
		missReason = "max_turns_reached"
		m.abandonLocked(st)
		resetStateThreadLocked(st, now)
	} else if st.Created && st.LastSyncedCount > 0 && len(canonicalMessages) > st.LastSyncedCount {
		prefixSlice := canonicalMessages[:st.LastSyncedCount]
		prefixDigest := ComputePrefixDigest(prefixSlice)
		matched := prefixDigest == st.LastSyncedDigest
		if !matched && len(st.LastSyncedTurnHashAlts) == st.LastSyncedCount {
			matched = findFirstMismatchTurnWithAlts(st.LastSyncedTurnHashes, st.LastSyncedTurnHashAlts, prefixSlice) == -1
		}
		if matched {
			toolsUnchanged := st.LastToolsHash == toolsHash
			needsRefresh := !toolsUnchanged || (opts.ToolSpecEvery > 0 && st.TurnsSinceToolSpec >= opts.ToolSpecEvery)
			return AcquirePlan{
				ThreadID:             st.ThreadID,
				AlreadyCreated:       true,
				Incognito:            useIncognito,
				IncognitoDowngraded:  downgraded,
				IsDelta:              true,
				ToolsUnchanged:       toolsUnchanged,
				NeedsToolSpecRefresh: needsRefresh,
				SystemChanged:        st.LastSystemHash != systemHash,
				HasThreadAttachments: st.HasAttachments,
				ThreadAttachments:    append([]ThreadAttachmentMeta(nil), st.ThreadAttachments...),
				SawRasterTool:        st.SawRasterTool,
				DynamicRasterPaths:   append([]string(nil), st.DynamicRasterPaths...),
				StartIndex:           st.LastSyncedCount,
				DeltaMissReason:      "",
				MismatchTurnIndex:    -1,
			}
		}
		missReason = "prefix_mismatch"
		mismatchIdx = findFirstMismatchTurnWithAlts(st.LastSyncedTurnHashes, st.LastSyncedTurnHashAlts, prefixSlice)
		m.abandonLocked(st)
		resetStateThreadLocked(st, now)
	} else if st.Created && len(canonicalMessages) <= st.LastSyncedCount {
		// Native edit_message branching on client Retry / Edit of the last user turn:
		// requires matching prefix BEFORE the last user turn, no thread attachments,
		// and either an explicit session key or >= 2 prior turns (privacy guard).
		// System/tools changes are allowed and signaled via ToolsUnchanged /
		// NeedsToolSpecRefresh / SystemChanged so Turn-1 and changed-context edits
		// re-inject full SystemPrompt and Tool Schema instead of losing them (P0-3).
		if !opts.DisableEditBranch &&
			st.LastUserMessageID != "" &&
			!st.HasAttachments &&
			len(canonicalMessages) == st.EditPrefixCount+1 &&
			(IsExplicitConversationKey(key.ConversationKey) || st.EditPrefixCount >= 2) {
			editPrefix := canonicalMessages[:st.EditPrefixCount]
			editMatched := st.EditPrefixCount == 0 || ComputePrefixDigest(editPrefix) == st.EditPrefixDigest
			if !editMatched && len(st.EditPrefixHashAlts) == st.EditPrefixCount {
				editMatched = findFirstMismatchTurnWithAlts(st.EditPrefixHashes, st.EditPrefixHashAlts, editPrefix) == -1
			}
			if editMatched {
				var toolsUnchanged bool
				if st.EditPrefixCount == 0 {
					toolsUnchanged = toolsHash == "" && st.EditPrefixToolsHash == ""
				} else {
					toolsUnchanged = st.EditPrefixToolsHash == toolsHash
				}
				needsToolRefresh := toolsHash != "" && (st.EditPrefixCount == 0 || st.EditPrefixToolsHash != toolsHash)
				systemChanged := (st.EditPrefixCount == 0 && systemHash != "") || (st.EditPrefixCount > 0 && st.EditPrefixSystemHash != systemHash)
				return AcquirePlan{
					ThreadID:              st.ThreadID,
					AlreadyCreated:        true,
					Incognito:             useIncognito,
					IncognitoDowngraded:   downgraded,
					IsDelta:               true,
					IsEditBranch:          true,
					EditOriginalMessageID: st.LastUserMessageID,
					ToolsUnchanged:        toolsUnchanged,
					NeedsToolSpecRefresh:  needsToolRefresh,
					SystemChanged:         systemChanged,
					HasThreadAttachments:  false,
					StartIndex:            st.EditPrefixCount,
					DeltaMissReason:       "",
					MismatchTurnIndex:     -1,
				}
			}
		}
		missReason = "history_rewound"
		m.abandonLocked(st)
		resetStateThreadLocked(st, now)
	}

	return AcquirePlan{
		ThreadID:             st.ThreadID,
		AlreadyCreated:       st.Created,
		Incognito:            useIncognito,
		IncognitoDowngraded:  downgraded,
		IsDelta:              false,
		NeedsToolSpecRefresh: true,
		StartIndex:           0,
		DeltaMissReason:      missReason,
		MismatchTurnIndex:    mismatchIdx,
	}
}

// MarkThreadCreated marks thread creation done (kept separate from turn watermark
// so session_create need not repeat on retry).
func (m *Manager) MarkThreadCreated(key SessionKey, threadID string) {
	if strings.TrimSpace(key.ConversationKey) == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if st, ok := m.entries[key]; ok && st.ThreadID == threadID {
		st.Created = true
		st.LastUsedAt = time.Now().UTC()
	}
}

// MarkThreadHasAttachments records that an upstream thread has received at least one
// file attachment (e.g. context_part_1.txt or user media) so subsequent delta turns do
// not enable direct_chat and lose visibility into attached files.
func (m *Manager) MarkThreadHasAttachments(key SessionKey, threadID string) {
	m.RecordThreadAttachments(key, threadID, nil)
}

// RecordThreadAttachments marks HasAttachments=true and merges verified attachment names/paths
// into the thread's bounded allowlist (capped at maxThreadAttachmentRefs, preserving newest).
func (m *Manager) RecordThreadAttachments(key SessionKey, threadID string, atts []ThreadAttachmentMeta) {
	if strings.TrimSpace(key.ConversationKey) == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if st, ok := m.entries[key]; ok && st.ThreadID == threadID {
		st.HasAttachments = true
		if len(atts) > 0 {
			seen := make(map[string]struct{}, len(st.ThreadAttachments)+len(atts))
			merged := make([]ThreadAttachmentMeta, 0, len(st.ThreadAttachments)+len(atts))
			add := func(item ThreadAttachmentMeta) {
				n := strings.TrimSpace(item.Name)
				p := strings.TrimSpace(item.Path)
				if n == "" && p == "" {
					return
				}
				k := strings.ToLower(n) + "\x00" + strings.ToLower(p)
				if _, dup := seen[k]; dup {
					return
				}
				seen[k] = struct{}{}
				merged = append(merged, ThreadAttachmentMeta{Name: n, Path: p})
			}
			for _, existing := range st.ThreadAttachments {
				add(existing)
			}
			for _, cur := range atts {
				add(cur)
			}
			if len(merged) > maxThreadAttachmentRefs {
				merged = append([]ThreadAttachmentMeta(nil), merged[len(merged)-maxThreadAttachmentRefs:]...)
			}
			st.ThreadAttachments = merged
		}
		st.LastUsedAt = time.Now().UTC()
	}
}

// RecordThreadRasterState persists verified same-session raster rendering tool usage and
// output PNG/image paths across warm delta turns (capped at maxThreadAttachmentRefs).
func (m *Manager) RecordThreadRasterState(key SessionKey, threadID string, sawRaster bool, paths []string) {
	if strings.TrimSpace(key.ConversationKey) == "" || (!sawRaster && len(paths) == 0) {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.entries[key]
	if !ok || st.ThreadID != threadID {
		return
	}
	if sawRaster {
		st.SawRasterTool = true
	}
	if len(paths) > 0 {
		seen := make(map[string]struct{}, len(st.DynamicRasterPaths)+len(paths))
		merged := make([]string, 0, len(st.DynamicRasterPaths)+len(paths))
		add := func(p string) {
			p = strings.TrimSpace(p)
			if p == "" {
				return
			}
			if _, dup := seen[p]; dup {
				return
			}
			seen[p] = struct{}{}
			merged = append(merged, p)
		}
		for _, ex := range st.DynamicRasterPaths {
			add(ex)
		}
		for _, cur := range paths {
			add(cur)
		}
		if len(merged) > maxThreadAttachmentRefs {
			merged = append([]string(nil), merged[len(merged)-maxThreadAttachmentRefs:]...)
		}
		st.DynamicRasterPaths = merged
	}
	st.LastUsedAt = time.Now().UTC()
}

// CommitTurn advances the Shadow Transcript watermark only after upstream message_complete succeeds.
func (m *Manager) CommitTurn(key SessionKey, threadID string, canonicalMessages []string) {
	m.CommitTurnWithContext(key, threadID, canonicalMessages, "", "")
}

// CommitTurnWithTools advances both the conversation watermark and last tool signature hash.
func (m *Manager) CommitTurnWithTools(key SessionKey, threadID string, canonicalMessages []string, toolsHash string) {
	m.CommitTurnWithContext(key, threadID, canonicalMessages, toolsHash, "")
}

// CommitTurnWithContext advances the conversation watermark, tool signature hash, and system prompt hash.
func (m *Manager) CommitTurnWithContext(key SessionKey, threadID string, canonicalMessages []string, toolsHash, systemHash string) {
	m.CommitTurnWithVariants(key, threadID, canonicalMessages, nil, toolsHash, systemHash)
}

// CommitTurnWithVariants advances the conversation watermark while also recording optional
// equivalent canonical representations for the final committed turn (e.g., when a client
// downgrades historical thinking blocks into plain text blocks on the next request).
func (m *Manager) CommitTurnWithVariants(key SessionKey, threadID string, canonicalMessages []string, lastTurnAlts []string, toolsHash, systemHash string) {
	m.CommitTurnWithMetadata(key, threadID, canonicalMessages, lastTurnAlts, toolsHash, systemHash, "")
}

// CommitTurnWithMetadata extends CommitTurnWithVariants by also recording the last user
// message_id and pre-turn edit prefix so subsequent Retry/Edit requests can branch via edit_message.
func (m *Manager) CommitTurnWithMetadata(key SessionKey, threadID string, canonicalMessages []string, lastTurnAlts []string, toolsHash, systemHash, lastUserMessageID string) {
	if strings.TrimSpace(key.ConversationKey) == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	st, ok := m.entries[key]
	if !ok || st.ThreadID != threadID {
		return
	}
	hashes := computeTurnHashes(canonicalMessages)
	var alts [][]string
	// Preserve previously recorded equivalent turn hash variants across earlier turns
	// so multi-turn clients that strip or rewrite historical thinking blocks never
	// suffer spurious prefix_mismatch@turn=N on later turns.
	if len(st.LastSyncedTurnHashAlts) > 0 && len(hashes) > 0 {
		keep := len(st.LastSyncedTurnHashAlts)
		if keep > len(hashes) {
			keep = len(hashes)
		}
		hasPrior := false
		for i := 0; i < keep; i++ {
			if len(st.LastSyncedTurnHashAlts[i]) > 0 {
				hasPrior = true
				break
			}
		}
		if hasPrior {
			alts = make([][]string, len(hashes))
			for i := 0; i < keep; i++ {
				if len(st.LastSyncedTurnHashAlts[i]) > 0 {
					// Only inherit prior alternate hashes when turn i still matches the prior
					// primary or one of its known alternates; drop stale alts after divergence (P1-7).
					if i >= len(st.LastSyncedTurnHashes) {
						continue
					}
					prevPrimary := st.LastSyncedTurnHashes[i]
					if hashes[i] != prevPrimary && !containsString(st.LastSyncedTurnHashAlts[i], hashes[i]) {
						continue
					}
					cp := append([]string(nil), st.LastSyncedTurnHashAlts[i]...)
					// Also retain the prior primary hash if the client echoed an alternate form in canonicalMessages[i].
					if prevPrimary != hashes[i] && !containsString(cp, prevPrimary) {
						cp = append(cp, prevPrimary)
					}
					alts[i] = cp
				}
			}
		}
	}
	if len(lastTurnAlts) > 0 && len(hashes) > 0 {
		lastIdx := len(hashes) - 1
		primary := hashes[lastIdx]
		var extra []string
		if alts != nil && len(alts[lastIdx]) > 0 {
			extra = append(extra, alts[lastIdx]...)
		}
		for _, alt := range lastTurnAlts {
			if strings.TrimSpace(alt) == "" {
				continue
			}
			h := hashTurn(alt)
			if h != primary && !containsString(extra, h) {
				extra = append(extra, h)
			}
		}
		if len(extra) > 0 {
			if alts == nil {
				alts = make([][]string, len(hashes))
			}
			alts[lastIdx] = extra
		}
	}

	wasCreated := st.Created
	prevSyncedCount := st.LastSyncedCount
	prevEditPrefixCount := st.EditPrefixCount
	prevEditPrefixDigest := st.EditPrefixDigest
	prevEditPrefixHashes := st.EditPrefixHashes
	prevEditPrefixHashAlts := st.EditPrefixHashAlts
	prevEditPrefixToolsHash := st.EditPrefixToolsHash
	prevEditPrefixSystemHash := st.EditPrefixSystemHash
	st.Created = true
	st.LastSyncedCount = len(canonicalMessages)
	st.LastSyncedDigest = ComputePrefixDigest(canonicalMessages)
	st.LastSyncedTurnHashes = hashes
	st.LastSyncedTurnHashAlts = alts
	// Record edit_message branch anchor: prefix strictly before the just-sent user turn.
	// canonicalMessages ends with [..., lastUserTurn, lastAssistantTurn].
	prevToolsHash := st.LastToolsHash
	prevSystemHash := st.LastSystemHash
	if msgID := strings.TrimSpace(lastUserMessageID); msgID != "" && len(canonicalMessages) >= 2 {
		editCount := len(canonicalMessages) - 2
		editDigest := ComputePrefixDigest(canonicalMessages[:editCount])
		st.EditPrefixCount = editCount
		st.EditPrefixDigest = editDigest
		st.EditPrefixHashes = append([]string(nil), hashes[:editCount]...)
		if editCount == 0 {
			st.EditPrefixToolsHash = ""
			st.EditPrefixSystemHash = ""
		} else if wasCreated && prevSyncedCount == len(canonicalMessages) && prevEditPrefixCount == editCount &&
			(prevEditPrefixDigest == editDigest || hashesMatchWithAlts(prevEditPrefixHashes, prevEditPrefixHashAlts, hashes[:editCount])) {
			// Repeated edit_message at the same turn index: preserve pre-edit tools/system hashes.
			st.EditPrefixToolsHash = prevEditPrefixToolsHash
			st.EditPrefixSystemHash = prevEditPrefixSystemHash
		} else {
			st.EditPrefixToolsHash = prevToolsHash
			st.EditPrefixSystemHash = prevSystemHash
		}
		if alts != nil && editCount <= len(alts) {
			st.EditPrefixHashAlts = make([][]string, editCount)
			for i := 0; i < editCount; i++ {
				if len(alts[i]) > 0 {
					st.EditPrefixHashAlts[i] = append([]string(nil), alts[i]...)
				}
			}
		} else {
			st.EditPrefixHashAlts = nil
		}
		st.LastUserMessageID = msgID
	} else {
		st.EditPrefixCount = 0
		st.EditPrefixDigest = ""
		st.EditPrefixHashes = nil
		st.EditPrefixHashAlts = nil
		st.EditPrefixToolsHash = ""
		st.EditPrefixSystemHash = ""
		st.LastUserMessageID = ""
	}
	st.LastToolsHash = toolsHash
	st.LastSystemHash = systemHash
	st.TurnCount++
	st.TurnsSinceToolSpec++
	st.LastUsedAt = time.Now().UTC()
}

// MarkToolSpecRefreshed resets the per-thread periodic tool-spec refresh counter.
func (m *Manager) MarkToolSpecRefreshed(key SessionKey, threadID string) {
	if strings.TrimSpace(key.ConversationKey) == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if st, ok := m.entries[key]; ok && st.ThreadID == threadID {
		st.TurnsSinceToolSpec = 0
	}
}

func hashTurn(m string) string {
	sum := sha256.Sum256([]byte(m))
	return hex.EncodeToString(sum[:8])
}

func computeTurnHashes(canonicalMessages []string) []string {
	out := make([]string, len(canonicalMessages))
	for i, m := range canonicalMessages {
		out[i] = hashTurn(m)
	}
	return out
}

func containsString(ss []string, target string) bool {
	for _, s := range ss {
		if s == target {
			return true
		}
	}
	return false
}

func findFirstMismatchTurn(prevHashes []string, curMessages []string) int {
	return findFirstMismatchTurnWithAlts(prevHashes, nil, curMessages)
}

func findFirstMismatchTurnWithAlts(prevHashes []string, prevAlts [][]string, curMessages []string) int {
	for i, m := range curMessages {
		if i >= len(prevHashes) {
			return i
		}
		h := hashTurn(m)
		if h == prevHashes[i] {
			continue
		}
		if i < len(prevAlts) && containsString(prevAlts[i], h) {
			continue
		}
		return i
	}
	return -1
}

func hashesMatchWithAlts(prevHashes []string, prevAlts [][]string, curHashes []string) bool {
	if len(prevHashes) != len(curHashes) {
		return false
	}
	for i, h := range curHashes {
		if h == prevHashes[i] {
			continue
		}
		if i < len(prevAlts) && containsString(prevAlts[i], h) {
			continue
		}
		return false
	}
	return true
}

// ResetUncommittedThread rotates to a clean ThreadID when an uncommitted initial turn
// fails transiently before receiving a response, preserving any incognito downgrade state.
func resetStateThreadLocked(st *State, now time.Time) {
	st.ThreadID = nextThreadID(st.ThreadIDGen)
	st.Created = false
	st.LastSyncedCount = 0
	st.LastSyncedDigest = ""
	st.LastSyncedTurnHashes = nil
	st.LastSyncedTurnHashAlts = nil
	st.EditPrefixCount = 0
	st.EditPrefixDigest = ""
	st.EditPrefixHashes = nil
	st.EditPrefixHashAlts = nil
	st.EditPrefixToolsHash = ""
	st.EditPrefixSystemHash = ""
	st.LastUserMessageID = ""
	st.LastToolsHash = ""
	st.LastSystemHash = ""
	st.HasAttachments = false
	st.ThreadAttachments = nil
	st.SawRasterTool = false
	st.DynamicRasterPaths = nil
	st.TurnCount = 0
	st.TurnsSinceToolSpec = 0
	st.LastUsedAt = now
}

func (m *Manager) ResetUncommittedThread(key SessionKey) AcquirePlan {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	st, ok := m.entries[key]
	if !ok {
		return AcquirePlan{ThreadID: nextThreadID(nil), NeedsToolSpecRefresh: true, DeltaMissReason: "uncommitted_reset", MismatchTurnIndex: -1}
	}
	m.abandonLocked(st)
	resetStateThreadLocked(st, now)
	return AcquirePlan{
		ThreadID:             st.ThreadID,
		AlreadyCreated:       false,
		Incognito:            st.IncognitoMode == IncognitoRequested,
		IncognitoDowngraded:  st.IncognitoMode == IncognitoDowngraded,
		IsDelta:              false,
		NeedsToolSpecRefresh: true,
		StartIndex:           0,
		DeltaMissReason:      "uncommitted_reset",
		MismatchTurnIndex:    -1,
	}
}

// DowngradeIncognito transitions the session from incognito to regular mode cleanly
// (resetting thread ID + watermark + attachment state so retry sends the complete conversation).
func (m *Manager) DowngradeIncognito(key SessionKey) AcquirePlan {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	st, ok := m.entries[key]
	if !ok {
		st = &State{
			Key:           key,
			ThreadID:      nextThreadID(nil),
			IncognitoMode: IncognitoDowngraded,
			CreatedAt:     now,
			LastUsedAt:    now,
		}
		if strings.TrimSpace(key.ConversationKey) != "" {
			m.entries[key] = st
			m.evictLRULocked()
		}
	} else {
		st.IncognitoMode = IncognitoDowngraded
		m.abandonLocked(st)
		resetStateThreadLocked(st, now)
	}
	return AcquirePlan{
		ThreadID:             st.ThreadID,
		AlreadyCreated:       false,
		Incognito:            false,
		IncognitoDowngraded:  true,
		IsDelta:              false,
		NeedsToolSpecRefresh: true,
		StartIndex:           0,
		DeltaMissReason:      "incognito_downgrade",
		MismatchTurnIndex:    -1,
	}
}

// ResetForNewSession rotates to a clean ThreadID and clears committed watermarks + attachment state when
// a reused upstream thread expires or returns session_not_found/thread_not_found,
// allowing the caller to replay the full transcript transparently on a fresh thread.
func (m *Manager) ResetForNewSession(key SessionKey, sessionReuse, configIncognito bool) AcquirePlan {
	return m.ResetForNewSessionWithGen(key, sessionReuse, configIncognito, nil)
}

// ResetForNewSessionWithGen behaves like ResetForNewSession using an optional custom ThreadID generator.
func (m *Manager) ResetForNewSessionWithGen(key SessionKey, sessionReuse, configIncognito bool, threadIDGen func() string) AcquirePlan {
	if !sessionReuse || strings.TrimSpace(key.ConversationKey) == "" {
		return AcquirePlan{
			ThreadID:              nextThreadID(threadIDGen),
			AlreadyCreated:        false,
			Incognito:             configIncognito,
			IsDelta:               false,
			NeedsToolSpecRefresh:  true,
			StartIndex:            0,
			ShouldDeleteAfterTurn: !sessionReuse,
			DeltaMissReason:       "session_not_found_reset",
			MismatchTurnIndex:     -1,
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	st, ok := m.entries[key]
	if !ok {
		incMode := IncognitoDisabled
		if configIncognito {
			incMode = IncognitoRequested
		}
		st = &State{
			Key:           key,
			ThreadID:      nextThreadID(threadIDGen),
			IncognitoMode: incMode,
			ThreadIDGen:   threadIDGen,
			CreatedAt:     now,
			LastUsedAt:    now,
		}
		m.entries[key] = st
		m.evictLRULocked()
	} else {
		// Always update ThreadIDGen (including clearing to nil on Task Lane -> Cloud Lane fallback)
		// so a stale scheduled-anchor closure never survives degradation to standard cloud threads.
		st.ThreadIDGen = threadIDGen
		m.abandonLocked(st)
		resetStateThreadLocked(st, now)
	}
	return AcquirePlan{
		ThreadID:             st.ThreadID,
		AlreadyCreated:       false,
		Incognito:            st.IncognitoMode == IncognitoRequested,
		IncognitoDowngraded:  st.IncognitoMode == IncognitoDowngraded,
		IsDelta:              false,
		NeedsToolSpecRefresh: true,
		StartIndex:           0,
		DeltaMissReason:      "session_not_found_reset",
		MismatchTurnIndex:    -1,
	}
}

// Drop removes cached thread state (e.g. after session_delete or unrecoverable thread error).
func (m *Manager) Drop(key SessionKey) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if st, ok := m.entries[key]; ok {
		m.abandonLocked(st)
	}
	delete(m.entries, key)
}

// DropAccount evicts every cached thread belonging to authID WITHOUT invoking onAbandon
// (used when an authID's disk file is replaced with a different AWS Quick account so the
// previous account's threads are never soft-deleted or purged using the new account's token).
func (m *Manager) DropAccount(authID string) {
	id := strings.TrimSpace(authID)
	if m == nil || id == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for k := range m.entries {
		if k.AuthID == id {
			delete(m.entries, k)
		}
	}
}

// DropTaskLaneSessions drops all cached Task Lane (`task:*` / `scheduled-*`) sessions on reconfigure.
func (m *Manager) DropTaskLaneSessions() {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, st := range m.entries {
		if strings.HasPrefix(k.ConversationKey, "task:") || (st != nil && strings.HasPrefix(st.ThreadID, "scheduled-")) {
			m.abandonLocked(st)
			delete(m.entries, k)
		}
	}
}

// ClearAll drops every cached session thread (e.g. when WSHost / TenantURL / BuildStage changes).
func (m *Manager) ClearAll() {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, st := range m.entries {
		m.abandonLocked(st)
		delete(m.entries, k)
	}
}

func (m *Manager) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.entries)
}

func (m *Manager) evictExpiredLocked(now time.Time) {
	for k, st := range m.entries {
		ttl := m.ttl
		if st.IdleTTL > 0 && st.IdleTTL < ttl {
			ttl = st.IdleTTL
		}
		if now.Sub(st.LastUsedAt) > ttl {
			m.abandonLocked(st)
			delete(m.entries, k)
		}
	}
}

func (m *Manager) evictLRULocked() {
	for len(m.entries) > m.maxEntries {
		var oldestKey SessionKey
		var oldestTime time.Time
		first := true
		for k, st := range m.entries {
			if first || st.LastUsedAt.Before(oldestTime) {
				oldestKey = k
				oldestTime = st.LastUsedAt
				first = false
			}
		}
		m.abandonLocked(m.entries[oldestKey])
		delete(m.entries, oldestKey)
	}
}
