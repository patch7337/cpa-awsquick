package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/outpost"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
)

func normalizeAuthDirPath(dir string) string {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return ""
	}
	norm := filepath.FromSlash(strings.ReplaceAll(trimmed, `\`, `/`))
	if abs, err := filepath.Abs(norm); err == nil {
		norm = abs
	}
	norm = filepath.Clean(norm)
	cur := norm
	var tail []string
	for {
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			out := filepath.Clean(resolved)
			for i := len(tail) - 1; i >= 0; i-- {
				out = filepath.Join(out, tail[i])
			}
			return filepath.Clean(out)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return norm
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

func normalizeAuthFilePathNoLeafDeref(p string) string {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return ""
	}
	norm := filepath.FromSlash(strings.ReplaceAll(trimmed, `\`, `/`))
	if abs, err := filepath.Abs(norm); err == nil {
		norm = abs
	}
	norm = filepath.Clean(norm)
	base := filepath.Base(norm)
	dir := filepath.Dir(norm)
	if dir == norm {
		return norm
	}
	return filepath.Clean(filepath.Join(normalizeAuthDirPath(dir), base))
}

func isNestedRelPath(base, target string) bool {
	if base == "" || target == "" {
		return false
	}
	if rel, rErr := filepath.Rel(base, target); rErr == nil {
		cleanRel := filepath.ToSlash(filepath.Clean(rel))
		if cleanRel != "." && strings.Contains(cleanRel, "/") && !strings.HasPrefix(cleanRel, "..") {
			return true
		}
	}
	return false
}

func isCompatibleHostAuthProvider(prov string) bool {
	p := strings.ToLower(strings.TrimSpace(prov))
	switch p {
	case "", ProviderID, "quickwork", "aws-quick",
		config.OAuthProviderSocial, config.OAuthProviderEnterprise,
		config.OAuthProviderGateway, config.OAuthProviderSocialGateway:
		return true
	default:
		return false
	}
}

func isNestedHostAuthFileEntry(f abi.HostAuthFileEntry, rawPath, authDir string) bool {
	trimmedRaw := strings.TrimSpace(rawPath)
	if authDir != "" && trimmedRaw != "" {
		// Check lexical paths first (without dereferencing any leaf symlink).
		lexBase := filepath.Clean(filepath.FromSlash(strings.ReplaceAll(strings.TrimSpace(authDir), `\`, `/`)))
		lexPath := filepath.Clean(filepath.FromSlash(strings.ReplaceAll(trimmedRaw, `\`, `/`)))
		if absB, err := filepath.Abs(lexBase); err == nil {
			lexBase = filepath.Clean(absB)
		}
		if absP, err := filepath.Abs(lexPath); err == nil {
			lexPath = filepath.Clean(absP)
		}
		if isNestedRelPath(lexBase, lexPath) {
			return true
		}
		// After normalizing authDir and rawPath's ancestor directories (never dereferencing the
		// leaf file), any path with a directory separator whose normalized parent != normBase
		// lives outside authDir root (catches directory symlinks like auths/teamA -> /ext/teamA).
		if strings.ContainsAny(trimmedRaw, "/\\") {
			normBase := normalizeAuthDirPath(authDir)
			normPath := normalizeAuthFilePathNoLeafDeref(trimmedRaw)
			if normBase != "" && normPath != "" && filepath.Clean(filepath.Dir(normPath)) != normBase {
				return true
			}
		}
	}
	return strings.ContainsAny(strings.TrimSpace(f.ID), "/\\") ||
		strings.ContainsAny(strings.TrimSpace(f.Name), "/\\")
}

type hostAuthCandidate struct {
	entry *abi.HostAuthFileEntry
	exact bool
}

// hostAuthFileCandidates returns candidate entries in strict three-pass order so nested
// subdirectory files (e.g. ID="sub/work.json", Name="work.json") never hijack root "work.json":
// pass 1: exact ID/AuthIndex; pass 2: non-nested Name; pass 3: non-nested .json stem.
func (m *Manager) hostAuthFileCandidates(files []abi.HostAuthFileEntry, authID string, requireAuthIndex bool) []hostAuthCandidate {
	id := strings.TrimSpace(authID)
	if id == "" {
		return nil
	}
	authDir := m.HostAuthDir()
	var out []hostAuthCandidate
	for i := range files {
		f := &files[i]
		if f.RuntimeOnly || !isCompatibleHostAuthProvider(f.Provider) || (requireAuthIndex && strings.TrimSpace(f.AuthIndex) == "") {
			continue
		}
		if f.ID == id || f.AuthIndex == id {
			out = append(out, hostAuthCandidate{entry: f, exact: true})
		}
	}
	for i := range files {
		f := &files[i]
		if f.RuntimeOnly || !isCompatibleHostAuthProvider(f.Provider) || (requireAuthIndex && strings.TrimSpace(f.AuthIndex) == "") {
			continue
		}
		if f.ID == id || f.AuthIndex == id || isNestedHostAuthFileEntry(*f, strings.TrimSpace(f.Path), authDir) {
			continue
		}
		if f.Name == id {
			out = append(out, hostAuthCandidate{entry: f, exact: false})
		}
	}
	for i := range files {
		f := &files[i]
		if f.RuntimeOnly || !isCompatibleHostAuthProvider(f.Provider) || (requireAuthIndex && strings.TrimSpace(f.AuthIndex) == "") {
			continue
		}
		if f.ID == id || f.AuthIndex == id || f.Name == id || isNestedHostAuthFileEntry(*f, strings.TrimSpace(f.Path), authDir) {
			continue
		}
		stem := strings.TrimSuffix(strings.TrimSuffix(f.Name, ".json"), ".JSON")
		if stem != "" && stem == id {
			out = append(out, hostAuthCandidate{entry: f, exact: false})
		}
	}
	return out
}

// readDiskCred performs a strict three-pass lookup (exact ID/AuthIndex, then non-nested Name,
// then non-nested .json stem) and re-checks got.Path/got.Name after AuthGet so subdirectory
// auth files never hijack root account lookups.
func (m *Manager) readDiskCred(authID string, cfg config.Config) (raw []byte, diskCred Credential, ok bool) {
	raw, dc, ok, _ := m.readDiskCredDetailed(authID, cfg)
	return raw, dc, ok
}

// readDiskCredDetailed behaves like readDiskCred while preserving transient host AuthList/AuthGet
// RPC errors so callers never mistake a bridge error for an absent disk file.
func (m *Manager) readDiskCredDetailed(authID string, cfg config.Config) (raw []byte, diskCred Credential, ok bool, rpcErr error) {
	bridge := m.getHostBridge()
	id := strings.TrimSpace(authID)
	if bridge == nil || id == "" {
		return nil, Credential{}, false, nil
	}
	files, listErr := bridge.AuthList()
	if listErr != nil {
		return nil, Credential{}, false, listErr
	}
	if len(files) == 0 {
		return nil, Credential{}, false, nil
	}
	idIsNested := strings.ContainsAny(id, "/\\")
	authDir := m.HostAuthDir()
	var firstGetErr error
	for _, cand := range m.hostAuthFileCandidates(files, id, true) {
		if !isCompatibleHostAuthProvider(cand.entry.Provider) {
			continue
		}
		got, gErr := bridge.AuthGet(cand.entry.AuthIndex)
		if gErr != nil {
			if firstGetErr == nil {
				firstGetErr = gErr
			}
			continue
		}
		if len(bytes.TrimSpace(got.JSON)) == 0 {
			continue
		}
		if !cand.exact && !idIsNested {
			rawPath := strings.TrimSpace(firstNonEmpty(got.Path, cand.entry.Path))
			if isNestedHostAuthFileEntry(*cand.entry, rawPath, authDir) || strings.ContainsAny(strings.TrimSpace(got.Name), "/\\") {
				continue
			}
		}
		candName := firstNonEmpty(strings.TrimSpace(got.Name), strings.TrimSpace(cand.entry.Name), strings.TrimSpace(cand.entry.ID))
		dc, okDisk, pErr := ParseRawCredential(got.JSON, candName, cfg)
		if pErr != nil || !okDisk {
			continue
		}
		return got.JSON, dc, true, nil
	}
	return nil, Credential{}, false, firstGetErr
}

// RefreshAuth implements auth.refresh and uses a per-AuthID mutex + latestCache so concurrent
// callers for the same account execute only a single upstream /token call.
func (m *Manager) RefreshAuth(ctx context.Context, req abi.AuthRefreshRequest) (abi.AuthRefreshResponse, error) {
	cfg := m.cfgStore.Get()
	if !cfg.Enabled {
		return abi.AuthRefreshResponse{}, abi.NewError(abi.ErrorCodeNotImplemented, "cpa-awsquick plugin is disabled by configuration", http.StatusServiceUnavailable)
	}
	cred, ok, err := ParseRawCredential(req.StorageJSON, req.AuthID, cfg)
	if err != nil {
		return abi.AuthRefreshResponse{}, abi.NewError(abi.ErrorCodeRequestScoped, "parse auth storage_json: "+err.Error(), http.StatusBadRequest)
	}
	if !ok {
		return abi.AuthRefreshResponse{}, abi.NewError(abi.ErrorCodeUnauthorized, "invalid or empty awsquick credentials", http.StatusUnauthorized)
	}
	m.RecordHostProxy(req.Host.ProxyURL)
	m.RecordHostAuthDir(req.Host.AuthDir)

	origProxy := strings.TrimSpace(cred.ProxyURL)
	var (
		preRaw     []byte
		preDisk    Credential
		hasPreDisk bool
		preRPCErr  error
	)
	resolveRefreshProxy := func(diskCred Credential, hasDisk bool) AccountProxyResolution {
		if hasDisk {
			dp := strings.TrimSpace(diskCred.ProxyURL)
			// Direct disk JSON edit diverged from req.StorageJSON (including deleting/clearing
			// proxy_url to ""): honor the edited disk value over stale req.Attributes["proxy_url"]
			// (fixes v0.9.3 P1-12 & v0.9.4 P1-3).
			if dp != origProxy {
				return ResolveAccountProxyState(nil, nil, nil, diskCred.ProxyURL)
			}
			return ResolveAccountProxyState(req.Attributes, req.Metadata, nil, diskCred.ProxyURL)
		}
		return ResolveAccountProxyState(req.Attributes, req.Metadata, nil, cred.ProxyURL)
	}
	unlockPre := m.tokens.acquireAccountLock(req.AuthID)
	preRaw, preDisk, hasPreDisk, preRPCErr = m.readDiskCredDetailed(req.AuthID, cfg)
	if preRPCErr != nil {
		unlockPre()
		return abi.AuthRefreshResponse{}, abi.NewError(abi.ErrorCodeTransientTransport, "verify disk credential lineage failed: "+abi.RedactText(preRPCErr.Error()), http.StatusServiceUnavailable)
	}
	if hasPreDisk && !SameAccountLineage(preDisk, cred) {
		// Disk file was replaced in-place with a different account: evict old cached lineage
		// (only if cache still holds the old account) and pivot refresh to the new disk credential
		// instead of overwriting disk with stale old-account tokens (fixes v0.9.4 P1-2).
		if cached, okC := m.getCachedCred(req.AuthID); !okC || !SameAccountLineage(cached, preDisk) {
			m.handleAccountLineageChange(req.AuthID)
		}
		cred = preDisk
		origProxy = strings.TrimSpace(preDisk.ProxyURL)
		req.StorageJSON = preRaw
		req.Attributes = nil
		req.Metadata = nil
	} else if hasPreDisk {
		// Honor disk edits/deletions to non-token fields over stale req.StorageJSON copies.
		cred.OutpostID = preDisk.OutpostID
		cred.ChatAgentID = preDisk.ChatAgentID
		cred.ChatAgentName = preDisk.ChatAgentName
		cred.ClientInstanceID = preDisk.ClientInstanceID
		cred.Email = preDisk.Email
		cred.ActorARN = preDisk.ActorARN
		cred.AWSAccountID = preDisk.AWSAccountID
	}
	proxyState := resolveRefreshProxy(preDisk, hasPreDisk)
	if hasPreDisk && isStrictlyNewerCredential(preDisk, cred) {
		cred.AccessToken = preDisk.AccessToken
		cred.RefreshToken = preDisk.RefreshToken
		cred.IDToken = preDisk.IDToken
		cred.ExpiresAt = preDisk.ExpiresAt
		cred.LastRefresh = preDisk.LastRefresh
	}
	if cached, okC := m.getCachedCred(req.AuthID); okC && !SameAccountLineage(cached, cred) {
		if !hasPreDisk && isOlderCrossLineageSnapshotWithoutDisk(cached, cred) {
			unlockPre()
			return abi.AuthRefreshResponse{}, abi.NewError(abi.ErrorCodeTransientTransport, "stale credential superseded by newer cached account", http.StatusConflict)
		}
		m.handleAccountLineageChange(req.AuthID)
	}
	cred.ProxyURL = proxyState.StorageValue()
	preSyncProxy := cred.ProxyURL
	m.SyncCachedProxyForCredential(req.AuthID, &cred, preSyncProxy)
	expectedEpoch := m.AccountEpoch(req.AuthID)
	unlockPre()
	proxyURL := proxyState.EffectiveProxy(cfg.ProxyURL, req.Host.ProxyURL)
	origCred := cred

	refreshed, usedEpoch, err := m.refreshCredentialWithLeadFullWithEpoch(ctx, req.AuthID, cred, proxyURL, true, 5*time.Minute, false, false, true, expectedEpoch)
	if err != nil {
		return abi.AuthRefreshResponse{}, err
	}
	if usedEpoch != 0 {
		expectedEpoch = usedEpoch
	}
	unlockPersist := m.acquirePersistLock(req.AuthID)
	defer unlockPersist()
	baseStorage := req.StorageJSON
	if hasPreDisk {
		baseStorage = preRaw
	}
	diskRaw, diskCred, hasDisk, postRPCErr := m.readDiskCredDetailed(req.AuthID, cfg)
	if postRPCErr != nil {
		return abi.AuthRefreshResponse{}, abi.NewError(abi.ErrorCodeTransientTransport, "verify disk credential lineage failed: "+abi.RedactText(postRPCErr.Error()), http.StatusServiceUnavailable)
	}
	if hasDisk {
		if !SameAccountLineage(diskCred, refreshed) || !SameAccountLineage(origCred, diskCred) || (hasPreDisk && !SameAccountLineage(preDisk, diskCred)) {
			unlockPersist()
			unlockAcct := m.tokens.acquireAccountLock(req.AuthID)
			_, latestDisk, hasLatest, latestErr := m.readDiskCredDetailed(req.AuthID, cfg)
			if latestErr == nil && hasLatest {
				if cached, okC := m.getCachedCred(req.AuthID); !okC || !SameAccountLineage(cached, latestDisk) {
					m.handleAccountLineageChange(req.AuthID)
				}
			}
			unlockAcct()
			return abi.AuthRefreshResponse{}, abi.NewError(abi.ErrorCodeTransientTransport, "credential replaced on disk during refresh", http.StatusConflict)
		}
		baseStorage = diskRaw
		preserveCachedOutpost := strings.TrimSpace(cfg.OutpostRegistrationURL) != ""
		preserveCachedChatAgent := true
		preserveCachedClientInst := true
		if hasPreDisk && SameAccountLineage(preDisk, diskCred) {
			if preDisk.OutpostID != "" && diskCred.OutpostID == "" {
				preserveCachedOutpost = false
				refreshed.OutpostID = ""
			} else if diskCred.OutpostID != preDisk.OutpostID || diskCred.OutpostID != "" {
				refreshed.OutpostID = diskCred.OutpostID
			} else if strings.TrimSpace(cfg.OutpostRegistrationURL) == "" {
				refreshed.OutpostID = ""
			}
			if (preDisk.ChatAgentID != "" && diskCred.ChatAgentID == "") ||
				(diskCred.ChatAgentID == "" && diskCred.ChatAgentName != preDisk.ChatAgentName) ||
				(diskCred.ChatAgentID == "" && strings.TrimSpace(diskCred.ChatAgentName) != "" && !strings.EqualFold(strings.TrimSpace(diskCred.ChatAgentName), strings.TrimSpace(refreshed.ChatAgentName))) {
				preserveCachedChatAgent = false
				refreshed.ChatAgentID = ""
				refreshed.ChatAgentName = diskCred.ChatAgentName
			} else if diskCred.ChatAgentID != preDisk.ChatAgentID || diskCred.ChatAgentID != "" {
				refreshed.ChatAgentID = diskCred.ChatAgentID
				refreshed.ChatAgentName = diskCred.ChatAgentName
			} else if strings.TrimSpace(refreshed.ChatAgentName) == "" {
				refreshed.ChatAgentID = ""
			}
			if preDisk.ClientInstanceID != "" && diskCred.ClientInstanceID == "" {
				preserveCachedClientInst = false
				refreshed.ClientInstanceID = ""
			} else if diskCred.ClientInstanceID != preDisk.ClientInstanceID {
				refreshed.ClientInstanceID = diskCred.ClientInstanceID
			}
			if diskCred.Email != preDisk.Email || diskCred.Email != "" {
				refreshed.Email = diskCred.Email
			}
			if diskCred.ActorARN != preDisk.ActorARN || diskCred.ActorARN != "" {
				refreshed.ActorARN = diskCred.ActorARN
			}
			if diskCred.AWSAccountID != preDisk.AWSAccountID || diskCred.AWSAccountID != "" {
				refreshed.AWSAccountID = diskCred.AWSAccountID
			}
		} else {
			if diskCred.OutpostID != "" {
				refreshed.OutpostID = diskCred.OutpostID
			} else if strings.TrimSpace(cfg.OutpostRegistrationURL) == "" {
				preserveCachedOutpost = false
				refreshed.OutpostID = ""
			}
			if diskCred.ChatAgentID != "" {
				refreshed.ChatAgentID = diskCred.ChatAgentID
				refreshed.ChatAgentName = diskCred.ChatAgentName
			} else if strings.TrimSpace(diskCred.ChatAgentName) != "" {
				if !strings.EqualFold(strings.TrimSpace(diskCred.ChatAgentName), strings.TrimSpace(refreshed.ChatAgentName)) {
					preserveCachedChatAgent = false
					refreshed.ChatAgentID = ""
				}
				refreshed.ChatAgentName = diskCred.ChatAgentName
			} else if strings.TrimSpace(refreshed.ChatAgentName) == "" && refreshed.ChatAgentID != "" {
				preserveCachedChatAgent = false
				refreshed.ChatAgentID = ""
			}
		}
		if strings.TrimSpace(diskCred.ProxyURL) != "" && strings.TrimSpace(refreshed.ProxyURL) == "" {
			refreshed.ProxyURL = diskCred.ProxyURL
		}
		proxyState = resolveRefreshProxy(diskCred, true)
		if isStrictlyNewerCredential(diskCred, refreshed) {
			refreshed.AccessToken = diskCred.AccessToken
			refreshed.RefreshToken = diskCred.RefreshToken
			refreshed.IDToken = diskCred.IDToken
			refreshed.ExpiresAt = diskCred.ExpiresAt
			refreshed.LastRefresh = diskCred.LastRefresh
		}
		if latest, okLatest := m.getCachedCred(req.AuthID); okLatest && SameAccountLineage(latest, refreshed) && isStrictlyNewerCredential(latest, refreshed) {
			refreshed.AccessToken = latest.AccessToken
			refreshed.RefreshToken = latest.RefreshToken
			refreshed.IDToken = latest.IDToken
			refreshed.ExpiresAt = latest.ExpiresAt
			refreshed.LastRefresh = latest.LastRefresh
		}
		refreshed.ProxyURL = proxyState.StorageValue()
		if req.AuthID != "" && m.tokens != nil {
			merged, okUpsert := m.tokens.upsertFromHostRefreshWithClears(req.AuthID, expectedEpoch, refreshed, preSyncProxy, preserveCachedOutpost, preserveCachedChatAgent, preserveCachedClientInst)
			if !okUpsert {
				return abi.AuthRefreshResponse{}, abi.NewError(abi.ErrorCodeTransientTransport, "credential replaced during refresh", http.StatusConflict)
			}
			refreshed = merged
		}
	} else {
		if latest, okLatest := m.getCachedCred(req.AuthID); okLatest && SameAccountLineage(latest, refreshed) && isStrictlyNewerCredential(latest, refreshed) {
			refreshed.AccessToken = latest.AccessToken
			refreshed.RefreshToken = latest.RefreshToken
			refreshed.IDToken = latest.IDToken
			refreshed.ExpiresAt = latest.ExpiresAt
			refreshed.LastRefresh = latest.LastRefresh
		}
		refreshed.ProxyURL = proxyState.StorageValue()
		if req.AuthID != "" && m.tokens != nil {
			merged, okUpsert := m.tokens.upsertFromHostRefresh(req.AuthID, expectedEpoch, refreshed, preSyncProxy, strings.TrimSpace(cfg.OutpostRegistrationURL) != "")
			if !okUpsert {
				return abi.AuthRefreshResponse{}, abi.NewError(abi.ErrorCodeTransientTransport, "credential replaced during refresh", http.StatusConflict)
			}
			refreshed = merged
		}
	}
	authData, err := PatchAuthData(req.AuthID, baseStorage, req.Attributes, req.Metadata, refreshed, true)
	if err != nil {
		return abi.AuthRefreshResponse{}, err
	}
	return abi.AuthRefreshResponse{
		Auth:             authData,
		NextRefreshAfter: authData.NextRefreshAfter,
	}, nil
}

// RefreshCredential refreshes tokens for a specific AuthID under a per-account token lock.
// When skipIfNewerInCache is true (e.g. 401 fallback in executor), if another goroutine
// already refreshed the token for this AuthID, the fresh cached credential is returned immediately.
// Best-effort profile/outpost/agent enrichment runs OUTSIDE the token lock so concurrent
// callers waiting for a fresh token never stall on slow agent discovery/creation polls.
func (m *Manager) RefreshCredential(
	ctx context.Context,
	authID string,
	cred Credential,
	proxyURL string,
	skipIfNewerInCache bool,
) (Credential, error) {
	return m.refreshCredentialWithLead(ctx, authID, cred, proxyURL, skipIfNewerInCache, 30*time.Second, false)
}

// RefreshCredentialAfter401 refreshes tokens following an upstream HTTP 401 rejection.
// If the OAuth token endpoint returns a fresh AccessToken without a replacement IDToken,
// any stale IDToken (even if its local JWT exp is >15m away) is cleared so PreferredAIDPToken
// never retries with the rejected IDToken.
func (m *Manager) RefreshCredentialAfter401(
	ctx context.Context,
	authID string,
	cred Credential,
	proxyURL string,
) (Credential, error) {
	return m.refreshCredentialWithLead(ctx, authID, cred, proxyURL, true, 30*time.Second, true)
}

func (m *Manager) refreshCredentialWithLead(
	ctx context.Context,
	authID string,
	cred Credential,
	proxyURL string,
	skipIfNewerInCache bool,
	minFreshLead time.Duration,
	clearStaleIDToken bool,
) (Credential, error) {
	return m.refreshCredentialWithLeadOptions(ctx, authID, cred, proxyURL, skipIfNewerInCache, minFreshLead, clearStaleIDToken, true)
}

// RefreshTokenForKeepalive refreshes OAuth tokens strictly for WS keepalive loops,
// skipping slow user-info/outpost/agent enrichment so pingLoop never stalls.
func (m *Manager) RefreshTokenForKeepalive(
	ctx context.Context,
	authID string,
	cred Credential,
	proxyURL string,
) (Credential, error) {
	return m.refreshTokenForKeepaliveWithEpoch(ctx, authID, cred, proxyURL, 0)
}

func (m *Manager) refreshTokenForKeepaliveWithEpoch(
	ctx context.Context,
	authID string,
	cred Credential,
	proxyURL string,
	expectedEpoch uint64,
) (Credential, error) {
	id := strings.TrimSpace(authID)
	cfg := m.cfgStore.Get()
	if strings.TrimSpace(proxyURL) == "" {
		if strings.EqualFold(strings.TrimSpace(cred.ProxyURL), "direct") {
			proxyURL = "direct"
		} else {
			proxyURL = ResolveAccountProxyState(nil, nil, nil, cred.ProxyURL).EffectiveProxy(cfg.ProxyURL, m.HostProxyURL())
		}
	}
	cred.Normalize(cfg)
	if expectedEpoch == 0 && id != "" {
		expectedEpoch = m.AccountEpoch(id)
	}
	origCred := cred
	refreshed, fromCache, usedEpoch, err := m.refreshTokenOnlyWithEpoch(ctx, cfg, id, cred, proxyURL, true, 3*time.Minute, false, true, false, expectedEpoch)
	if err != nil {
		return Credential{}, err
	}
	if id != "" && usedEpoch > 0 && m.AccountEpoch(id) != usedEpoch {
		return Credential{}, abi.NewError(abi.ErrorCodeTransientTransport, "stale credential superseded by replaced account", http.StatusConflict)
	}
	if !fromCache && id != "" {
		m.persistCredentialToHostWithBaseline(id, usedEpoch, &origCred, refreshed, true, true)
	}
	if id != "" && usedEpoch > 0 && m.AccountEpoch(id) != usedEpoch {
		return Credential{}, abi.NewError(abi.ErrorCodeTransientTransport, "stale credential superseded by replaced account", http.StatusConflict)
	}
	return refreshed, nil
}

func (m *Manager) refreshCredentialWithLeadOptions(
	ctx context.Context,
	authID string,
	cred Credential,
	proxyURL string,
	skipIfNewerInCache bool,
	minFreshLead time.Duration,
	clearStaleIDToken bool,
	persistToHost bool,
) (Credential, error) {
	return m.refreshCredentialWithLeadFull(ctx, authID, cred, proxyURL, skipIfNewerInCache, minFreshLead, clearStaleIDToken, persistToHost, false)
}

func (m *Manager) refreshCredentialWithLeadFull(
	ctx context.Context,
	authID string,
	cred Credential,
	proxyURL string,
	skipIfNewerInCache bool,
	minFreshLead time.Duration,
	clearStaleIDToken bool,
	persistToHost bool,
	fromHostRefresh bool,
) (Credential, error) {
	c, _, err := m.refreshCredentialWithLeadFullWithEpoch(ctx, authID, cred, proxyURL, skipIfNewerInCache, minFreshLead, clearStaleIDToken, persistToHost, fromHostRefresh, 0)
	return c, err
}

func (m *Manager) refreshCredentialWithLeadFullWithEpoch(
	ctx context.Context,
	authID string,
	cred Credential,
	proxyURL string,
	skipIfNewerInCache bool,
	minFreshLead time.Duration,
	clearStaleIDToken bool,
	persistToHost bool,
	fromHostRefresh bool,
	expectedEpoch uint64,
) (Credential, uint64, error) {
	cfg := m.cfgStore.Get()
	if strings.TrimSpace(proxyURL) == "" {
		if strings.EqualFold(strings.TrimSpace(cred.ProxyURL), "direct") {
			proxyURL = "direct"
		} else {
			proxyURL = ResolveAccountProxyState(nil, nil, nil, cred.ProxyURL).EffectiveProxy(cfg.ProxyURL, m.HostProxyURL())
		}
	}
	cred.Normalize(cfg)
	if expectedEpoch == 0 && authID != "" {
		expectedEpoch = m.AccountEpoch(authID)
	}
	origCred := cred
	origRefresh := cred.RefreshToken

	refreshed, fromCache, usedEpoch, err := m.refreshTokenOnlyWithEpoch(ctx, cfg, authID, cred, proxyURL, skipIfNewerInCache, minFreshLead, clearStaleIDToken, !fromHostRefresh, fromHostRefresh, expectedEpoch)
	if err != nil {
		return Credential{}, expectedEpoch, err
	}
	if usedEpoch != 0 {
		expectedEpoch = usedEpoch
	}
	if fromCache {
		if authID != "" && expectedEpoch > 0 && m.AccountEpoch(authID) != expectedEpoch {
			return Credential{}, expectedEpoch, abi.NewError(abi.ErrorCodeTransientTransport, "stale credential superseded by replaced account", http.StatusConflict)
		}
		return refreshed, expectedEpoch, nil
	}

	// Best-effort enrichment runs outside the token-refresh mutex so concurrent callers
	// immediately observe the fresh token without waiting for user-info/agent polling.
	m.populateUserInfoAndOutpost(ctx, &refreshed, cfg, proxyURL)
	if authID != "" && expectedEpoch > 0 && m.AccountEpoch(authID) != expectedEpoch {
		return Credential{}, expectedEpoch, abi.NewError(abi.ErrorCodeTransientTransport, "stale credential superseded by replaced account", http.StatusConflict)
	}
	m.ensureChatAgentOnAuthOptsWithEpoch(ctx, authID, &refreshed, cfg, proxyURL, persistToHost, expectedEpoch)
	if authID != "" && expectedEpoch > 0 && m.AccountEpoch(authID) != expectedEpoch {
		return Credential{}, expectedEpoch, abi.NewError(abi.ErrorCodeTransientTransport, "stale credential superseded by replaced account", http.StatusConflict)
	}
	if authID != "" {
		id := strings.TrimSpace(authID)
		if !m.tokens.mergeMetadataForEpoch(id, expectedEpoch, refreshed) {
			if expectedEpoch > 0 && m.AccountEpoch(id) != expectedEpoch {
				return Credential{}, expectedEpoch, abi.NewError(abi.ErrorCodeTransientTransport, "stale credential superseded by replaced account", http.StatusConflict)
			}
			if cur, ok := m.getCachedCred(id); ok && !SameAccountLineage(cur, refreshed) {
				return Credential{}, expectedEpoch, abi.NewError(abi.ErrorCodeTransientTransport, "stale credential superseded by replaced account", http.StatusConflict)
			}
		}
		if latest, ok := m.getCachedCred(id); ok && SameAccountLineage(latest, refreshed) {
			if isStrictlyNewerCredential(latest, refreshed) {
				refreshed.AccessToken = latest.AccessToken
				refreshed.RefreshToken = latest.RefreshToken
				refreshed.IDToken = latest.IDToken
				refreshed.ExpiresAt = latest.ExpiresAt
				refreshed.LastRefresh = latest.LastRefresh
			}
			if !fromHostRefresh {
				refreshed.ProxyURL = latest.ProxyURL
				if refreshed.Email == "" && latest.Email != "" {
					refreshed.Email = latest.Email
				}
				if refreshed.ActorARN == "" && latest.ActorARN != "" {
					refreshed.ActorARN = latest.ActorARN
				}
				if refreshed.AWSAccountID == "" && latest.AWSAccountID != "" {
					refreshed.AWSAccountID = latest.AWSAccountID
				}
			}
		}
	}
	if persistToHost && authID != "" && (refreshed.RefreshToken != origRefresh || refreshed.AccessToken != "" || refreshed.IDToken != "") {
		m.persistCredentialToHostWithBaseline(authID, expectedEpoch, &origCred, refreshed, true, false)
		if authID != "" && expectedEpoch > 0 && m.AccountEpoch(authID) != expectedEpoch {
			return Credential{}, expectedEpoch, abi.NewError(abi.ErrorCodeTransientTransport, "stale credential superseded by replaced account", http.StatusConflict)
		}
		if latest, ok := m.getCachedCred(authID); ok && SameAccountLineage(latest, refreshed) {
			refreshed.OutpostID = latest.OutpostID
			refreshed.ChatAgentID = latest.ChatAgentID
			refreshed.ChatAgentName = latest.ChatAgentName
			if !fromHostRefresh {
				refreshed.ProxyURL = latest.ProxyURL
				if refreshed.Email == "" && latest.Email != "" {
					refreshed.Email = latest.Email
				}
				if refreshed.ActorARN == "" && latest.ActorARN != "" {
					refreshed.ActorARN = latest.ActorARN
				}
				if refreshed.AWSAccountID == "" && latest.AWSAccountID != "" {
					refreshed.AWSAccountID = latest.AWSAccountID
				}
			}
		}
	}
	return refreshed, expectedEpoch, nil
}

// EnsureUserIdentity populates missing AWS account identity (such as aws_account_id
// for imported social_gateway credentials) on demand and merges it into the cache.
func (m *Manager) EnsureUserIdentity(ctx context.Context, authID string, cred Credential, proxyURL string) (Credential, error) {
	cfg := m.cfgStore.Get()
	if strings.TrimSpace(proxyURL) == "" {
		proxyURL = m.ResolveBackgroundProxy(authID, cred, cfg)
	}
	id := strings.TrimSpace(authID)
	expectedEpoch := m.AccountEpoch(id)
	cred.Normalize(cfg)
	origCred := cred
	userInfoStatus := m.populateUserInfoAndOutpostStatus(ctx, &cred, cfg, proxyURL)
	if id != "" && (expectedEpoch == 0 || m.AccountEpoch(id) == expectedEpoch) {
		merged := m.tokens.mergeMetadataForEpoch(id, expectedEpoch, cred)
		canPersist := merged
		if !canPersist {
			_, hasCached := m.getCachedCred(id)
			canPersist = !hasCached && (expectedEpoch == 0 || m.AccountEpoch(id) == expectedEpoch)
		}
		if canPersist && cred.EffectiveAWSAccountID() != "" {
			m.persistCredentialToHostWithBaseline(id, expectedEpoch, &origCred, cred, false, false)
		}
	}
	if userInfoStatus == http.StatusUnauthorized && strings.TrimSpace(cred.EffectiveAWSAccountID()) == "" {
		return cred, abi.NewError(abi.ErrorCodeUnauthorized, "quick user-info unauthorized (HTTP 401)", http.StatusUnauthorized)
	}
	return cred, nil
}

// PersistCredentialToHost atomically writes rotated OAuth tokens (or newly provisioned
// chat_agent_id/metadata) back to the host auth JSON file via host.auth.list/get/save so
// container restarts never resurrect a revoked refresh_token (P0-1).
func (m *Manager) PersistCredentialToHost(authID string, expectedEpoch uint64, cred Credential, tokensUpdated bool) {
	m.persistCredentialToHostWithBaseline(authID, expectedEpoch, nil, cred, tokensUpdated, false)
}

func (m *Manager) persistCredentialToHost(authID string, expectedEpoch uint64, cred Credential, tokensUpdated, tokensOnly bool) {
	m.persistCredentialToHostWithBaseline(authID, expectedEpoch, nil, cred, tokensUpdated, tokensOnly)
}

func (m *Manager) persistCredentialToHostWithBaseline(authID string, expectedEpoch uint64, baseline *Credential, cred Credential, tokensUpdated, tokensOnly bool) {
	_, _ = m.persistCredentialToHostChecked(authID, expectedEpoch, baseline, cred, tokensUpdated, tokensOnly)
}

func (m *Manager) persistCredentialToHostChecked(authID string, expectedEpoch uint64, baseline *Credential, cred Credential, tokensUpdated, tokensOnly bool) (Credential, bool) {
	id := strings.TrimSpace(authID)
	if m == nil || id == "" {
		return cred, true
	}
	bridge := m.getHostBridge()
	if bridge == nil {
		return cred, true
	}
	unlock := m.acquirePersistLock(id)
	defer unlock()
	if expectedEpoch > 0 && m.AccountEpoch(id) != expectedEpoch {
		return cred, false
	}
	files, err := bridge.AuthList()
	if err != nil || len(files) == 0 {
		return cred, err == nil && m.AccountEpoch(id) <= 1
	}
	cfg := m.cfgStore.Get()
	idIsNested := strings.ContainsAny(id, "/\\")
	authDir := m.HostAuthDir()
	var (
		matched   *abi.HostAuthFileEntry
		got       abi.HostAuthGetResponse
		diskCred  Credential
		sawGetErr bool
	)
	for _, cand := range m.hostAuthFileCandidates(files, id, false) {
		if strings.TrimSpace(cand.entry.AuthIndex) == "" || !isCompatibleHostAuthProvider(cand.entry.Provider) {
			continue
		}
		resp, gErr := bridge.AuthGet(cand.entry.AuthIndex)
		if gErr != nil {
			sawGetErr = true
			continue
		}
		if len(bytes.TrimSpace(resp.JSON)) == 0 {
			continue
		}
		if !cand.exact && !idIsNested {
			candPath := strings.TrimSpace(firstNonEmpty(resp.Path, cand.entry.Path))
			if isNestedHostAuthFileEntry(*cand.entry, candPath, authDir) || strings.ContainsAny(strings.TrimSpace(resp.Name), "/\\") {
				continue
			}
		}
		candName := firstNonEmpty(strings.TrimSpace(resp.Name), strings.TrimSpace(cand.entry.Name), strings.TrimSpace(cand.entry.ID))
		dc, ok, parseErr := ParseRawCredential(resp.JSON, candName, cfg)
		if parseErr != nil || !ok {
			continue
		}
		matched = cand.entry
		got = resp
		diskCred = dc
		break
	}
	if matched == nil || strings.TrimSpace(matched.AuthIndex) == "" {
		return cred, !sawGetErr && m.AccountEpoch(id) <= 1
	}
	if expectedEpoch > 0 && m.AccountEpoch(id) != expectedEpoch {
		return cred, false
	}
	if !SameAccountLineage(diskCred, cred) || (baseline != nil && !SameAccountLineage(*baseline, diskCred)) {
		unlock()
		if m.tokens != nil {
			unlockAcct := m.tokens.acquireAccountLock(id)
			if expectedEpoch == 0 || m.AccountEpoch(id) == expectedEpoch {
				_, latestDisk, hasLatest, latestErr := m.readDiskCredDetailed(id, cfg)
				if latestErr == nil && hasLatest {
					if cached, okC := m.getCachedCred(id); !okC || !SameAccountLineage(cached, latestDisk) {
						m.handleAccountLineageChange(id)
					}
				}
			}
			unlockAcct()
		}
		return cred, false
	}
	// Sync authoritative disk non-token metadata back to tokenCache before checking nested
	// subdirectory save skip so nested credentials still clear deleted outpost_id / chat_agent_id.
	// Do NOT overwrite dst.ProxyURL with diskCred.ProxyURL so CPA Admin Attributes["proxy_url"]
	// applied via SyncCachedProxy stays intact.
	if m.tokens != nil {
		if _, okMut := m.tokens.mutateForEpochOrBaseline(id, expectedEpoch, &diskCred, func(dst *Credential) bool {
			changed := false
			if diskCred.OutpostID != "" {
				if dst.OutpostID != diskCred.OutpostID {
					dst.OutpostID = diskCred.OutpostID
					changed = true
				}
			} else if strings.TrimSpace(cfg.OutpostRegistrationURL) == "" && dst.OutpostID != "" {
				dst.OutpostID = ""
				changed = true
			}
			if ReconcileChatAgentFromAuthoritative(dst, diskCred) {
				changed = true
			}
			return changed
		}); !okMut && expectedEpoch > 0 && m.AccountEpoch(id) != expectedEpoch {
			return cred, false
		}
	}
	if tokensUpdated && isStrictlyNewerCredential(diskCred, cred) {
		tokensUpdated = false
	}
	if tokensOnly {
		// Keepalive refresh persists only rotated OAuth tokens onto diskCred so any concurrent
		// edit or deletion of outpost_id / chat_agent_id / chat_agent_name / client_instance_id
		// / proxy_url is never clobbered or resurrected from cached memory.
		merged := diskCred
		if tokensUpdated {
			merged.AccessToken = cred.AccessToken
			merged.RefreshToken = cred.RefreshToken
			merged.IDToken = cred.IDToken
			merged.ExpiresAt = cred.ExpiresAt
			merged.LastRefresh = cred.LastRefresh
		}
		cred = merged
	} else {
		// Preserve operator-edited disk non-token fields; fill only when disk is empty
		// for runtime-provisioned fields (never resurrect deleted manual chat_agent_id or outpost_id).
		if diskCred.OutpostID != "" {
			cred.OutpostID = diskCred.OutpostID
		} else if strings.TrimSpace(cfg.OutpostRegistrationURL) == "" {
			cred.OutpostID = ""
		}
		ReconcileChatAgentFromAuthoritative(&cred, diskCred)
	}
	// Never flatten a subdirectory auth file into auth-dir root via host.auth.save (CPA uses filepath.Base).
	rawPath := strings.TrimSpace(firstNonEmpty(got.Path, matched.Path))
	if isNestedHostAuthFileEntry(*matched, rawPath, authDir) ||
		strings.ContainsAny(strings.TrimSpace(got.Name), "/\\") {
		m.logWarn("skipping host.auth.save for nested subdirectory auth file to prevent root duplication", map[string]any{
			"auth_id": id,
			"path":    filepath.ToSlash(rawPath),
		})
		return cred, true
	}
	// Never overwrite a deleted/edited disk proxy_url or persist a host attribute proxy onto disk,
	// while keeping caller's in-memory ProxyURL intact on the returned Credential.
	toSave := cred
	if !tokensOnly {
		toSave.ProxyURL = diskCred.ProxyURL
	}
	ad, err := PatchAuthData(id, got.JSON, nil, nil, toSave, tokensUpdated)
	if err != nil || len(ad.StorageJSON) == 0 || bytes.Equal(bytes.TrimSpace(ad.StorageJSON), bytes.TrimSpace(got.JSON)) {
		return cred, true
	}
	name := strings.TrimSpace(got.Name)
	if name == "" {
		name = strings.TrimSpace(matched.Name)
	}
	if name == "" || !strings.HasSuffix(strings.ToLower(name), ".json") {
		return cred, true
	}
	if expectedEpoch > 0 && m.AccountEpoch(id) != expectedEpoch {
		return cred, false
	}
	if saveErr := bridge.AuthSave(name, ad.StorageJSON); saveErr != nil {
		m.logWarn("persist rotated awsquick credential to host failed", map[string]any{
			"auth_id": id,
			"error":   abi.RedactText(saveErr.Error()),
		})
	}
	return cred, true
}

func (m *Manager) refreshTokenOnly(
	ctx context.Context,
	cfg config.Config,
	authID string,
	cred Credential,
	proxyURL string,
	skipIfNewerInCache bool,
	minFreshLead time.Duration,
	clearStaleIDToken bool,
) (Credential, bool, error) {
	return m.refreshTokenOnlyWithMode(ctx, cfg, authID, cred, proxyURL, skipIfNewerInCache, minFreshLead, clearStaleIDToken, false, false)
}

func (m *Manager) refreshTokenOnlyWithMode(
	ctx context.Context,
	cfg config.Config,
	authID string,
	cred Credential,
	proxyURL string,
	skipIfNewerInCache bool,
	minFreshLead time.Duration,
	clearStaleIDToken bool,
	callerFromRuntimeSnapshot bool,
	preserveConcurrentNonTokens bool,
) (Credential, bool, error) {
	c, fromCache, _, err := m.refreshTokenOnlyWithEpoch(ctx, cfg, authID, cred, proxyURL, skipIfNewerInCache, minFreshLead, clearStaleIDToken, callerFromRuntimeSnapshot, preserveConcurrentNonTokens, 0)
	return c, fromCache, err
}

func (m *Manager) refreshTokenOnlyWithEpoch(
	ctx context.Context,
	cfg config.Config,
	authID string,
	cred Credential,
	proxyURL string,
	skipIfNewerInCache bool,
	minFreshLead time.Duration,
	clearStaleIDToken bool,
	callerFromRuntimeSnapshot bool,
	preserveConcurrentNonTokens bool,
	expectedEpoch uint64,
) (Credential, bool, uint64, error) {
	authID = strings.TrimSpace(authID)
	unlock := m.tokens.acquireAccountLock(authID)
	defer unlock()
	if authID != "" && expectedEpoch > 0 && m.AccountEpoch(authID) != expectedEpoch {
		return Credential{}, false, expectedEpoch, abi.NewError(abi.ErrorCodeTransientTransport, "stale credential superseded by replaced account", http.StatusConflict)
	}

	origCred := cred
	usedEpoch := expectedEpoch
	if usedEpoch == 0 && authID != "" {
		usedEpoch = m.AccountEpoch(authID)
	}
	if minFreshLead <= 0 {
		minFreshLead = 30 * time.Second
	}
	if authID != "" {
		cached, ok := m.getCachedCred(authID)
		if ok && !SameAccountLineage(cached, cred) {
			// Verify against disk before treating caller cred as a replacement: a stale
			// pre-replacement caller (e.g. 401 retry or keepalive loop) must NEVER evict
			// an already-swapped live account in tokenCache.
			_, diskCred, hasDisk, rpcErr := m.readDiskCredDetailed(authID, cfg)
			if rpcErr != nil {
				return Credential{}, false, usedEpoch, abi.NewError(abi.ErrorCodeTransientTransport, "verify disk credential lineage failed: "+abi.RedactText(rpcErr.Error()), http.StatusServiceUnavailable)
			}
			if hasDisk && !SameAccountLineage(diskCred, cred) {
				if !SameAccountLineage(cached, diskCred) {
					_ = m.handleAccountLineageChange(authID)
				}
				return Credential{}, false, usedEpoch, abi.NewError(abi.ErrorCodeTransientTransport, "stale credential superseded by replaced account on disk", http.StatusConflict)
			}
			if !hasDisk && isOlderCrossLineageSnapshotWithoutDisk(cached, cred) {
				return Credential{}, false, usedEpoch, abi.NewError(abi.ErrorCodeTransientTransport, "stale credential superseded by newer cached account", http.StatusConflict)
			}
			usedEpoch = m.handleAccountLineageChange(authID)
		} else if !ok {
			_, diskCred, hasDisk, rpcErr := m.readDiskCredDetailed(authID, cfg)
			if rpcErr != nil {
				return Credential{}, false, usedEpoch, abi.NewError(abi.ErrorCodeTransientTransport, "verify disk credential lineage failed: "+abi.RedactText(rpcErr.Error()), http.StatusServiceUnavailable)
			}
			if hasDisk && !SameAccountLineage(diskCred, cred) {
				return Credential{}, false, usedEpoch, abi.NewError(abi.ErrorCodeTransientTransport, "stale credential superseded by replaced account on disk", http.StatusConflict)
			}
		} else {
			cachedIsNewer := !cached.LastRefresh.IsZero() && (cred.LastRefresh.IsZero() || cached.LastRefresh.After(cred.LastRefresh))
			credStrictlyNewerThanCache := (!cred.LastRefresh.IsZero() && (cached.LastRefresh.IsZero() || cred.LastRefresh.After(cached.LastRefresh))) ||
				(cred.LastRefresh.IsZero() && cached.LastRefresh.IsZero() && !cred.ExpiresAt.IsZero() && (cached.ExpiresAt.IsZero() || cred.ExpiresAt.After(cached.ExpiresAt)))
			sameRejectedIDToken := clearStaleIDToken && cred.IDToken != "" && cached.IDToken == cred.IDToken
			callerIsStaleSnapshot := (clearStaleIDToken || callerFromRuntimeSnapshot) && !credStrictlyNewerThanCache
			diskEffID, _, _ := cred.EffectiveChatAgentID(cfg)
			cachedEffID, _, _ := cached.EffectiveChatAgentID(cfg)
			manualPinClearedOnDisk := false
			var (
				diskCred    Credential
				hasSameDisk bool
			)
			if cachedIsNewer || callerIsStaleSnapshot || (diskEffID == "" && cachedEffID != "" && cached.ChatAgentID != "" && strings.TrimSpace(cached.ChatAgentName) == "") {
				_, dc, hasDisk, rpcErr := m.readDiskCredDetailed(authID, cfg)
				if rpcErr != nil {
					return Credential{}, false, usedEpoch, abi.NewError(abi.ErrorCodeTransientTransport, "verify disk credential lineage failed: "+abi.RedactText(rpcErr.Error()), http.StatusServiceUnavailable)
				}
				if hasDisk {
					if !SameAccountLineage(origCred, dc) {
						if !SameAccountLineage(cached, dc) {
							m.handleAccountLineageChange(authID)
						}
						return Credential{}, false, usedEpoch, abi.NewError(abi.ErrorCodeTransientTransport, "stale credential superseded by replaced account on disk", http.StatusConflict)
					}
					diskCred = dc
					hasSameDisk = true
					if strings.TrimSpace(dc.ChatAgentID) == "" && cached.ChatAgentID != "" && strings.TrimSpace(cached.ChatAgentName) == "" {
						manualPinClearedOnDisk = true
						m.tokens.mutateLocked(authID, &cred, func(dst *Credential) bool {
							if strings.TrimSpace(dst.ChatAgentName) == "" && dst.ChatAgentID != "" {
								dst.ChatAgentID = ""
								return true
							}
							return false
						})
						cached.ChatAgentID = ""
					}
				}
			}
			if skipIfNewerInCache && cachedIsNewer && !sameRejectedIDToken &&
				(cached.AccessToken != cred.AccessToken || cached.RefreshToken != cred.RefreshToken || cached.IDToken != cred.IDToken) &&
				!cached.NeedsRefresh(time.Now().UTC(), minFreshLead) {
				if callerIsStaleSnapshot {
					// Never let an in-flight older runtime snapshot overwrite fresher cache metadata
					// or resurrect a proxy_url cleared by SyncCachedProxy("").
					if updated, okMut := m.tokens.mutateLocked(authID, &cred, func(dst *Credential) bool {
						changed := false
						if hasSameDisk {
							if ReconcileChatAgentFromAuthoritative(dst, diskCred) {
								changed = true
							}
							if strings.TrimSpace(diskCred.OutpostID) != "" {
								if dst.OutpostID != diskCred.OutpostID {
									dst.OutpostID = diskCred.OutpostID
									changed = true
								}
							} else if strings.TrimSpace(cfg.OutpostRegistrationURL) == "" && dst.OutpostID != "" {
								dst.OutpostID = ""
								changed = true
							}
						}
						return changed
					}); okMut {
						return updated, true, usedEpoch, nil
					}
					return cached, true, usedEpoch, nil
				}
				if updated, okMut := m.tokens.mutateLocked(authID, &cred, func(dst *Credential) bool {
					changed := false
					if dst.ProxyURL != cred.ProxyURL {
						dst.ProxyURL = cred.ProxyURL
						changed = true
					}
					if manualPinClearedOnDisk {
						if dst.ChatAgentID != "" {
							dst.ChatAgentID = ""
							changed = true
						}
					} else if ReconcileChatAgentFromAuthoritative(dst, cred) {
						changed = true
					}
					if strings.TrimSpace(cred.OutpostID) != "" {
						if dst.OutpostID != cred.OutpostID {
							dst.OutpostID = cred.OutpostID
							changed = true
						}
					} else if strings.TrimSpace(cfg.OutpostRegistrationURL) == "" && dst.OutpostID != "" {
						dst.OutpostID = ""
						changed = true
					}
					return changed
				}); okMut {
					return updated, true, usedEpoch, nil
				}
				return cached, true, usedEpoch, nil
			}
			if cached.RefreshToken != "" && cachedIsNewer {
				cred.RefreshToken = cached.RefreshToken
				if cached.ClientID != "" {
					cred.ClientID = cached.ClientID
				}
				if cached.ClientSecret != "" {
					cred.ClientSecret = cached.ClientSecret
				}
			}
			if callerIsStaleSnapshot {
				// Inherit newer non-token metadata from cache/disk so a slow refresh never
				// re-stamps deleted proxy_url, manual chat_agent_id, or outpost_id with LastRefresh=now.
				cred.ProxyURL = cached.ProxyURL
				if hasSameDisk {
					if strings.TrimSpace(diskCred.ChatAgentID) != "" {
						cred.ChatAgentID = diskCred.ChatAgentID
						cred.ChatAgentName = diskCred.ChatAgentName
					} else if CanInheritCachedChatAgent(diskCred.ChatAgentName, cached, cred.EffectiveAWSAccountID()) {
						cred.ChatAgentID = cached.ChatAgentID
						cred.ChatAgentName = cached.ChatAgentName
					} else {
						cred.ChatAgentID = ""
						cred.ChatAgentName = diskCred.ChatAgentName
					}
					if strings.TrimSpace(diskCred.OutpostID) != "" {
						cred.OutpostID = diskCred.OutpostID
					} else if strings.TrimSpace(cfg.OutpostRegistrationURL) != "" {
						cred.OutpostID = cached.OutpostID
					} else {
						cred.OutpostID = ""
					}
				} else {
					cred.ChatAgentID = cached.ChatAgentID
					cred.ChatAgentName = cached.ChatAgentName
					cred.OutpostID = cached.OutpostID
				}
			} else {
				if !manualPinClearedOnDisk && diskEffID == "" && cachedEffID != "" && CanInheritCachedChatAgent(cred.ChatAgentName, cached, cred.EffectiveAWSAccountID()) {
					cred.ChatAgentID = cached.ChatAgentID
					cred.ChatAgentName = cached.ChatAgentName
				}
				if strings.TrimSpace(cred.OutpostID) == "" && strings.TrimSpace(cfg.OutpostRegistrationURL) != "" && strings.TrimSpace(cached.OutpostID) != "" {
					cred.OutpostID = cached.OutpostID
				}
			}
		}
	}

	if strings.TrimSpace(cred.RefreshToken) == "" {
		return Credential{}, false, usedEpoch, abi.NewError(abi.ErrorCodeUnauthorized, "missing refresh_token for awsquick credential", http.StatusUnauthorized)
	}
	if strings.TrimSpace(cred.ClientID) == "" {
		return Credential{}, false, usedEpoch, abi.NewError(abi.ErrorCodeUnauthorized, "missing client_id for token refresh", http.StatusUnauthorized)
	}

	var tok oidcTokenResponse
	var err error
	useFormRefresh := cred.IsEnterpriseDiscovery() ||
		(strings.TrimSpace(cred.TokenEndpoint) != "" && strings.TrimSpace(cred.OIDCEndpoint) == "" && strings.TrimSpace(cred.IDCRegion) == "")
	if useFormRefresh {
		tokenEp := cred.EffectiveTokenEndpoint(cfg)
		if tokenEp == "" {
			return Credential{}, false, usedEpoch, abi.NewError(abi.ErrorCodeUnauthorized, "missing token_endpoint for enterprise/gateway refresh", http.StatusUnauthorized)
		}
		tok, err = m.refreshFormToken(ctx, cfg, proxyURL, tokenEp, cred.ClientID, cred.ClientSecret, cred.RefreshToken)
	} else {
		oidcBase := cred.EffectiveOIDCBaseURL(cfg)
		if oidcBase == "" {
			return Credential{}, false, usedEpoch, abi.NewError(abi.ErrorCodeUnauthorized, "missing oidc_endpoint/idc_region for token refresh", http.StatusUnauthorized)
		}
		tok, err = m.refreshOIDCToken(ctx, cfg, proxyURL, oidcBase, cred.ClientID, cred.ClientSecret, cred.RefreshToken)
	}
	if err != nil {
		if strings.TrimSpace(cred.ClientSecret) != "" && cred.ClientSecretExpiresAt > 0 && time.Now().UTC().Unix() >= cred.ClientSecretExpiresAt {
			return Credential{}, false, usedEpoch, abi.NewError(
				abi.ErrorCodeUnauthorized,
				"aws quick oidc client_secret expired; please re-authenticate this account",
				http.StatusUnauthorized,
			)
		}
		return Credential{}, false, usedEpoch, err
	}

	now := time.Now().UTC()
	if tok.AccessToken != "" {
		cred.AccessToken = tok.AccessToken
	}
	if tok.RefreshToken != "" {
		cred.RefreshToken = tok.RefreshToken
	}
	if tok.IDToken != "" {
		cred.IDToken = tok.IDToken
	} else if cred.IDToken != "" && tok.AccessToken != "" {
		// Enterprise/Gateway form /oauth2/token often returns only access_token without id_token.
		//  - After an upstream HTTP 401 (clearStaleIDToken == true), always clear the retained
		//    IDToken (even if opaque/JWE or local JWT exp > 15m) so the retry uses the fresh AccessToken.
		//  - On routine proactive refreshes, clear the retained JWT IDToken only when exp is missing
		//    or within 15m (preserving valid non-expired id_tokens when upstream omits id_token).
		if clearStaleIDToken {
			cred.IDToken = ""
		} else if claims, okJWT := DecodeJWTClaims(cred.IDToken); okJWT {
			exp := int64Claim(claims, "exp")
			if exp <= 0 || time.Unix(exp, 0).UTC().Before(now.Add(15*time.Minute)) {
				cred.IDToken = ""
			}
		}
	}
	cred.ExpiresAt = computeTokenExpiry(now, tok.ExpiresIn, cred.IDToken, cred.AccessToken)
	cred.LastRefresh = now
	cred.Normalize(cfg)
	if authID != "" {
		if usedEpoch > 0 && m.AccountEpoch(authID) != usedEpoch {
			return Credential{}, false, usedEpoch, abi.NewError(abi.ErrorCodeTransientTransport, "stale credential superseded by replaced account", http.StatusConflict)
		}
		if curCached, okC := m.getCachedCred(authID); okC && !SameAccountLineage(origCred, curCached) {
			return Credential{}, false, usedEpoch, abi.NewError(abi.ErrorCodeTransientTransport, "stale credential superseded by replaced account", http.StatusConflict)
		}
		_, dc, hasDisk, rpcErr := m.readDiskCredDetailed(authID, cfg)
		if rpcErr != nil {
			return Credential{}, false, usedEpoch, abi.NewError(abi.ErrorCodeTransientTransport, "verify disk credential lineage failed: "+abi.RedactText(rpcErr.Error()), http.StatusServiceUnavailable)
		}
		if hasDisk && !SameAccountLineage(origCred, dc) {
			if curCached, okC := m.getCachedCred(authID); !okC || !SameAccountLineage(curCached, dc) {
				_ = m.handleAccountLineageChange(authID)
			}
			return Credential{}, false, usedEpoch, abi.NewError(abi.ErrorCodeTransientTransport, "stale credential superseded by replaced account on disk", http.StatusConflict)
		}
		preserveNonTokens := clearStaleIDToken || callerFromRuntimeSnapshot || preserveConcurrentNonTokens
		reconcileDiskNonTokens := clearStaleIDToken || callerFromRuntimeSnapshot
		if m.tokens != nil {
			merged, okUpsert := m.tokens.upsertRotatedTokens(authID, usedEpoch, cred, preserveNonTokens)
			if !okUpsert {
				return Credential{}, false, usedEpoch, abi.NewError(abi.ErrorCodeTransientTransport, "stale credential superseded by replaced account", http.StatusConflict)
			}
			cred = merged
			if hasDisk && reconcileDiskNonTokens {
				if updated, okMut := m.tokens.mutateForEpochOrBaseline(authID, usedEpoch, &dc, func(dst *Credential) bool {
					changed := false
					if ReconcileChatAgentFromAuthoritative(dst, dc) {
						changed = true
					}
					if strings.TrimSpace(dc.OutpostID) == "" && strings.TrimSpace(cfg.OutpostRegistrationURL) == "" && dst.OutpostID != "" {
						dst.OutpostID = ""
						changed = true
					}
					return changed
				}); okMut {
					cred = updated
				}
			}
		}
	}
	return cred, false, usedEpoch, nil
}

// RefreshIdleWebsocketToken supplies a fresh AIDP bearer token strictly for the captured
// account lineage epoch, refusing to send an old account's token down a replaced socket.
func (m *Manager) RefreshIdleWebsocketToken(ctx context.Context, authID string, expectedEpoch uint64) (string, error) {
	id := strings.TrimSpace(authID)
	if m == nil || id == "" {
		return "", nil
	}
	curCfg := m.cfgStore.Get()
	if !curCfg.Enabled {
		return "", abi.NewError(abi.ErrorCodeTransientTransport, "plugin disabled", http.StatusServiceUnavailable)
	}
	unlock := m.tokens.acquireAccountLock(id)
	curEpoch := m.AccountEpoch(id)
	if expectedEpoch > 0 && curEpoch != expectedEpoch {
		unlock()
		return "", abi.NewError(abi.ErrorCodeTransientTransport, "idle websocket credential superseded by account replacement", http.StatusConflict)
	}
	if expectedEpoch == 0 {
		expectedEpoch = curEpoch
	}
	cached, ok := m.GetLatestCached(id)
	if !ok {
		unlock()
		return "", nil
	}
	_, dc, hasDisk, rpcErr := m.readDiskCredDetailed(id, curCfg)
	if rpcErr != nil {
		unlock()
		return "", abi.NewError(abi.ErrorCodeTransientTransport, "verify idle websocket disk credential failed: "+abi.RedactText(rpcErr.Error()), http.StatusServiceUnavailable)
	}
	if hasDisk && !SameAccountLineage(cached, dc) {
		if curCached, okC := m.getCachedCred(id); !okC || !SameAccountLineage(curCached, dc) {
			m.handleAccountLineageChange(id)
		}
		unlock()
		return "", abi.NewError(abi.ErrorCodeTransientTransport, "idle websocket credential superseded on disk", http.StatusConflict)
	}
	unlock()
	effProxy := ResolveAccountProxyState(nil, nil, nil, cached.ProxyURL).EffectiveProxy(curCfg.ProxyURL, m.HostProxyURL())
	if cached.NeedsRefresh(time.Now().UTC(), 3*time.Minute) && cached.RefreshToken != "" {
		refreshed, err := m.refreshTokenForKeepaliveWithEpoch(ctx, id, cached, effProxy, expectedEpoch)
		if err != nil {
			return "", err
		}
		cached = refreshed
	}
	if expectedEpoch > 0 && m.AccountEpoch(id) != expectedEpoch {
		return "", abi.NewError(abi.ErrorCodeTransientTransport, "idle websocket credential superseded by account replacement", http.StatusConflict)
	}
	if tok := strings.TrimSpace(cached.PreferredAIDPToken()); tok != "" {
		return tok, nil
	}
	return strings.TrimSpace(cached.AccessToken), nil
}

func (m *Manager) getCachedCred(authID string) (Credential, bool) {
	if m == nil || m.tokens == nil {
		return Credential{}, false
	}
	return m.tokens.get(authID)
}

func (m *Manager) setCachedCred(authID string, cred Credential) {
	if m == nil || m.tokens == nil {
		return
	}
	m.tokens.set(authID, cred)
}

// GetLatestCached returns an updated in-process credential if RefreshCredential has rotated it
// or if RememberCredential seeded it from steady-state StorageJSON.
func (m *Manager) GetLatestCached(authID string) (Credential, bool) {
	if strings.TrimSpace(authID) == "" {
		return Credential{}, false
	}
	return m.getCachedCred(authID)
}

// RememberCredential seeds the in-memory credential cache from steady-state StorageJSON
// whenever no entry exists yet or the supplied credential is at least as fresh, enabling
// 12-minute WS token_refresh, SessionPool UnregisterOutpost, and 1-hour OutpostJanitor sweeps
// to refresh tokens while allowing disk metadata updates (proxy_url, chat_agent_id, etc.) to propagate.
func (m *Manager) RememberCredential(authID string, cred Credential) {
	id := strings.TrimSpace(authID)
	if m == nil || m.tokens == nil || id == "" {
		return
	}
	if strings.TrimSpace(cred.AccessToken) == "" && strings.TrimSpace(cred.IDToken) == "" && strings.TrimSpace(cred.RefreshToken) == "" {
		return
	}
	cfg := m.cfgStore.Get()
	existing, expectedEpoch, ok := m.tokens.getWithEpoch(id)
	if expectedEpoch == 0 {
		expectedEpoch = m.AccountEpoch(id)
	}
	if !ok || !SameAccountLineage(existing, cred) {
		unlock := m.tokens.acquireAccountLock(id)
		defer unlock()
		expectedEpoch = m.AccountEpoch(id)
		existing, ok = m.getCachedCred(id)
		if !ok {
			_, diskCred, hasDisk, rpcErr := m.readDiskCredDetailed(id, cfg)
			if rpcErr != nil {
				return
			}
			if hasDisk && !SameAccountLineage(diskCred, cred) {
				return
			}
			m.tokens.rememberIfSameEpoch(id, expectedEpoch, cred)
			return
		}
		if !SameAccountLineage(existing, cred) {
			_, diskCred, hasDisk, rpcErr := m.readDiskCredDetailed(id, cfg)
			if rpcErr != nil {
				return
			}
			if hasDisk {
				if !SameAccountLineage(diskCred, cred) {
					if !SameAccountLineage(existing, diskCred) {
						_ = m.handleAccountLineageChange(id)
					}
					return
				}
			} else if isOlderCrossLineageSnapshotWithoutDisk(existing, cred) {
				return
			}
			newEp := m.handleAccountLineageChange(id)
			m.tokens.rememberIfSameEpoch(id, newEp, cred)
			return
		}
	}
	if ok {
		if isStrictlyNewerCredential(existing, cred) {
			// Atomically propagate account-level ProxyURL (including clearing) and authoritative
			// disk non-token metadata without clobbering concurrently rotated tokens or setAgent writes.
			m.tokens.mutateForEpochOrBaseline(id, expectedEpoch, &cred, func(dst *Credential) bool {
				changed := false
				if dst.ProxyURL != cred.ProxyURL {
					dst.ProxyURL = cred.ProxyURL
					changed = true
				}
				if cred.Email != "" && dst.Email == "" {
					dst.Email = cred.Email
					changed = true
				}
				if cred.ActorARN != "" && dst.ActorARN == "" {
					dst.ActorARN = cred.ActorARN
					changed = true
				}
				if cred.AWSAccountID != "" && dst.AWSAccountID == "" {
					dst.AWSAccountID = cred.AWSAccountID
					changed = true
				}
				if ReconcileChatAgentFromAuthoritative(dst, cred) {
					changed = true
				}
				if strings.TrimSpace(cred.OutpostID) != "" {
					if dst.OutpostID != cred.OutpostID {
						dst.OutpostID = cred.OutpostID
						changed = true
					}
				} else if strings.TrimSpace(cfg.OutpostRegistrationURL) == "" && dst.OutpostID != "" {
					dst.OutpostID = ""
					changed = true
				}
				return changed
			})
			return
		}
		// Preserve runtime-learned identity and auto-provisioned agent metadata when StorageJSON omits them
		// (never resurrect deleted manually pinned chat_agent_id or non-registered outpost_id).
		if cred.Email == "" && existing.Email != "" {
			cred.Email = existing.Email
		}
		if cred.ActorARN == "" && existing.ActorARN != "" {
			cred.ActorARN = existing.ActorARN
		}
		if cred.AWSAccountID == "" && existing.AWSAccountID != "" {
			cred.AWSAccountID = existing.AWSAccountID
		}
		credEffID, _, _ := cred.EffectiveChatAgentID(cfg)
		existEffID, _, _ := existing.EffectiveChatAgentID(cfg)
		if credEffID == "" && existEffID != "" && CanInheritCachedChatAgent(cred.ChatAgentName, existing, cred.EffectiveAWSAccountID()) {
			cred.ChatAgentID = existing.ChatAgentID
			cred.ChatAgentName = existing.ChatAgentName
		}
		if strings.TrimSpace(cred.OutpostID) == "" && strings.TrimSpace(cfg.OutpostRegistrationURL) != "" && strings.TrimSpace(existing.OutpostID) != "" {
			cred.OutpostID = existing.OutpostID
		}
	}
	m.tokens.rememberIfSameEpoch(id, expectedEpoch, cred)
}

// SyncCachedProxy records ONLY the account-scoped proxy URL (from disk StorageJSON or host
// AuthAttributes/AuthMetadata — never global cfg.ProxyURL) on the cached credential so global
// proxy_url hot-reloads or switching back to direct connections are never shadowed by stale cache.
func (m *Manager) SyncCachedProxy(authID, accountProxyURL string) {
	m.SyncCachedProxyForCredential(authID, nil, accountProxyURL)
}

// SyncCachedProxyForCredential updates the cached account-scoped proxy URL only when the cached
// entry matches baseline's account lineage (when baseline is non-nil), preventing stale requests
// from polluting a newly replaced account's cached ProxyURL.
func (m *Manager) SyncCachedProxyForCredential(authID string, baseline *Credential, accountProxyURL string) {
	id := strings.TrimSpace(authID)
	if m == nil || m.tokens == nil || id == "" {
		return
	}
	nextProxy := strings.TrimSpace(accountProxyURL)
	m.tokens.mutateLocked(id, baseline, func(dst *Credential) bool {
		if dst.ProxyURL == nextProxy {
			return false
		}
		dst.ProxyURL = nextProxy
		return true
	})
}

func latestCredActivityTime(c Credential) time.Time {
	if c.LastRefresh.After(c.CreatedAt) {
		return c.LastRefresh
	}
	if !c.CreatedAt.IsZero() {
		return c.CreatedAt
	}
	return c.LastRefresh
}

// isOlderCrossLineageSnapshotWithoutDisk reports whether a cross-lineage candidate snapshot
// carries an explicit activity timestamp (max of CreatedAt and LastRefresh) strictly older
// than the cached credential when no disk file is available to adjudicate replacement
// (avoiding false rejection of operator-replaced credentials that omit LastRefresh/CreatedAt).
func isOlderCrossLineageSnapshotWithoutDisk(cached, candidate Credential) bool {
	cachedTS := latestCredActivityTime(cached)
	candTS := latestCredActivityTime(candidate)
	if cachedTS.IsZero() || candTS.IsZero() {
		return false
	}
	if candTS.Before(cachedTS) {
		return true
	}
	if candTS.Equal(cachedTS) && !candidate.CreatedAt.IsZero() && !cached.CreatedAt.IsZero() && candidate.CreatedAt.Before(cached.CreatedAt) {
		return true
	}
	return false
}

// EpochForCachedCredential returns the current lineage epoch only if authID is cached and
// still matches cred's account lineage.
func (m *Manager) EpochForCachedCredential(authID string, cred Credential) (uint64, bool) {
	if m == nil || m.tokens == nil {
		return 0, false
	}
	return m.tokens.epochIfCompatible(authID, cred)
}

// CanPersistCredentialSnapshot reports whether snapshot may safely be emitted in a host
// AuthUpdate without clobbering a replaced account in cache or on disk (fails closed on RPC errors).
func (m *Manager) CanPersistCredentialSnapshot(authID string, snapshot Credential) bool {
	id := strings.TrimSpace(authID)
	if m == nil || m.tokens == nil || id == "" {
		return false
	}
	cfg := m.cfgStore.Get()
	unlock := m.tokens.acquireAccountLock(id)
	defer unlock()
	if cached, ok := m.getCachedCred(id); ok && !SameAccountLineage(cached, snapshot) {
		return false
	}
	_, diskCred, hasDisk, rpcErr := m.readDiskCredDetailed(id, cfg)
	if rpcErr != nil {
		return false
	}
	if hasDisk && !SameAccountLineage(diskCred, snapshot) {
		return false
	}
	return true
}

// isStrictlyNewerCredential reports whether candidate is strictly fresher than baseline.
func isStrictlyNewerCredential(candidate, baseline Credential) bool {
	if strings.TrimSpace(candidate.AccessToken) == strings.TrimSpace(baseline.AccessToken) &&
		strings.TrimSpace(candidate.RefreshToken) == strings.TrimSpace(baseline.RefreshToken) &&
		strings.TrimSpace(candidate.IDToken) == strings.TrimSpace(baseline.IDToken) {
		return false
	}
	if !candidate.LastRefresh.IsZero() {
		if !baseline.LastRefresh.IsZero() && !candidate.LastRefresh.After(baseline.LastRefresh) {
			return false
		}
		if !baseline.ExpiresAt.IsZero() && !candidate.ExpiresAt.IsZero() && baseline.ExpiresAt.After(candidate.ExpiresAt) {
			return false
		}
		return true
	}
	// Candidate has no LastRefresh (e.g. seeded via RememberCredential from Turn 1 StorageJSON):
	// ONLY treat it as newer when baseline also has no LastRefresh AND candidate expires strictly later.
	if !baseline.LastRefresh.IsZero() {
		return false
	}
	return !candidate.ExpiresAt.IsZero() && !baseline.ExpiresAt.IsZero() && candidate.ExpiresAt.After(baseline.ExpiresAt)
}

// PreferNewerCached returns the cached credential ONLY when it belongs to the same account
// lineage AND is strictly newer than onDisk. When lineage mismatches (in-place file replacement
// with another account/tenant), it evicts stale cached state and returns (onDisk, false).
func (m *Manager) PreferNewerCached(authID string, onDisk Credential, now time.Time) (Credential, bool) {
	id := strings.TrimSpace(authID)
	if m == nil || m.tokens == nil || id == "" {
		return onDisk, false
	}
	cached, expectedEpoch, ok := m.tokens.getWithEpoch(id)
	if !ok {
		return onDisk, false
	}
	cfg := m.cfgStore.Get()
	if !SameAccountLineage(cached, onDisk) {
		unlock := m.tokens.acquireAccountLock(id)
		defer unlock()
		cached, expectedEpoch, ok = m.tokens.getWithEpoch(id)
		if !ok {
			return onDisk, false
		}
		if !SameAccountLineage(cached, onDisk) {
			_, diskCred, hasDisk, rpcErr := m.readDiskCredDetailed(id, cfg)
			if rpcErr != nil {
				return onDisk, false
			}
			if hasDisk {
				if !SameAccountLineage(diskCred, onDisk) {
					if !SameAccountLineage(cached, diskCred) {
						_ = m.handleAccountLineageChange(id)
					}
					return onDisk, false
				}
			} else if isOlderCrossLineageSnapshotWithoutDisk(cached, onDisk) {
				return onDisk, false
			}
			_ = m.handleAccountLineageChange(id)
			return onDisk, false
		}
	}
	if !isStrictlyNewerCredential(onDisk, cached) {
		if updated, okMut := m.tokens.mutateForEpochOrBaseline(id, expectedEpoch, &onDisk, func(dst *Credential) bool {
			changed := false
			if ReconcileChatAgentFromAuthoritative(dst, onDisk) {
				changed = true
			}
			if strings.TrimSpace(onDisk.OutpostID) != "" {
				if dst.OutpostID != onDisk.OutpostID {
					dst.OutpostID = onDisk.OutpostID
					changed = true
				}
			} else if strings.TrimSpace(cfg.OutpostRegistrationURL) == "" && dst.OutpostID != "" {
				dst.OutpostID = ""
				changed = true
			}
			if onDisk.Email != "" && dst.Email == "" {
				dst.Email = onDisk.Email
				changed = true
			}
			if onDisk.ActorARN != "" && dst.ActorARN == "" {
				dst.ActorARN = onDisk.ActorARN
				changed = true
			}
			if onDisk.AWSAccountID != "" && dst.AWSAccountID == "" {
				dst.AWSAccountID = onDisk.AWSAccountID
				changed = true
			}
			return changed
		}); okMut {
			cached = updated
		} else {
			return onDisk, false
		}
	}
	if cached.NeedsRefresh(now, 30*time.Second) {
		return onDisk, false
	}
	if !isStrictlyNewerCredential(cached, onDisk) {
		return onDisk, false
	}
	return cached, true
}

// UpdateCachedIdentity merges runtime identity fields (observed from WS `connected` /
// `session_established` frames) into the in-memory credential cache without touching tokens.
func (m *Manager) UpdateCachedIdentity(authID, email, actorARN, awsAccountID string) {
	m.UpdateCachedIdentityForSession(authID, 0, nil, email, actorARN, awsAccountID)
}

// UpdateCachedIdentityForSession merges runtime identity fields only when the cached entry
// still matches expectedEpoch (if > 0) and baseline's account lineage (if non-nil), preventing
// late frames from a replaced account's dying connection from polluting the new account.
func (m *Manager) UpdateCachedIdentityForSession(authID string, expectedEpoch uint64, baseline *Credential, email, actorARN, awsAccountID string) {
	id := strings.TrimSpace(authID)
	if m == nil || m.tokens == nil || id == "" {
		return
	}
	m.tokens.mutateForEpochOrBaseline(id, expectedEpoch, baseline, func(dst *Credential) bool {
		changed := false
		if s := strings.TrimSpace(email); s != "" && dst.Email == "" {
			dst.Email = s
			changed = true
		}
		if s := strings.TrimSpace(actorARN); s != "" && dst.ActorARN == "" {
			dst.ActorARN = s
			changed = true
		}
		if s := strings.TrimSpace(awsAccountID); s != "" && dst.AWSAccountID == "" {
			dst.AWSAccountID = s
			changed = true
		}
		return changed
	})
}

func computeTokenExpiry(now time.Time, expiresIn int64, tokens ...string) time.Time {
	expiresAt := now.Add(1 * time.Hour)
	if expiresIn > 0 {
		expiresAt = now.Add(time.Duration(expiresIn) * time.Second)
	}
	for _, tok := range tokens {
		if strings.TrimSpace(tok) == "" {
			continue
		}
		if claims, ok := DecodeJWTClaims(tok); ok {
			if exp := int64Claim(claims, "exp"); exp > 0 {
				jwtExp := time.Unix(exp, 0).UTC()
				if jwtExp.Before(expiresAt) {
					expiresAt = jwtExp
				}
			}
		}
	}
	return expiresAt
}

func (m *Manager) populateUserInfoAndOutpost(ctx context.Context, cred *Credential, cfg config.Config, proxyURL string) {
	_ = m.populateUserInfoAndOutpostStatus(ctx, cred, cfg, proxyURL)
}

func (m *Manager) populateUserInfoAndOutpostStatus(ctx context.Context, cred *Credential, cfg config.Config, proxyURL string) int {
	userInfoStatus := 0
	tenantURL := cred.EffectiveTenantURL(cfg)
	// Social IDC accounts (both `social` and `social_gateway`) resolve actor_arn/email/aws_account_id
	// via the Social DataPlane user-info endpoint when those fields are absent from the OIDC token.
	userInfoBase := tenantURL
	if !cred.IsEnterpriseDiscovery() && (cred.IsGateway() || userInfoBase == "") {
		userInfoBase = config.SocialDataPlaneURL(cred.NormalizedStage())
	}
	if (!cred.IsGateway() || !cred.IsEnterpriseDiscovery()) && userInfoBase != "" && cred.AccessToken != "" && (cred.ActorARN == "" || cred.Email == "" || cred.EffectiveAWSAccountID() == "") {
		endpoint := userInfoBase + userInfoEndpoint
		resp, err := transport.DoQuickREST(
			ctx,
			cfg,
			proxyURL,
			http.MethodPost,
			endpoint,
			cred.AccessToken,
			map[string]string{"Content-Type": "application/json", "Accept": "application/json"},
			[]byte("{}"),
			15*time.Second,
			transport.TLSOptions{},
		)
		if err == nil {
			userInfoStatus = resp.StatusCode
		}
		if err == nil && resp.StatusCode >= 200 && resp.StatusCode < 300 {
			var info map[string]any
			if json.Unmarshal(resp.Body, &info) == nil {
				if nested, ok := info["userInfo"].(map[string]any); ok {
					info = nested
				}
				if v := firstString(info, "userArn", "actorArn", "actor_arn"); v != "" && cred.ActorARN == "" {
					cred.ActorARN = v
				}
				if v := firstString(info, "awsAccountId", "userAccountId", "user_account_id"); v != "" {
					if cred.UserAccountID == "" {
						cred.UserAccountID = v
					}
					if cred.AWSAccountID == "" && cred.EffectiveAWSAccountID() == "" {
						cred.AWSAccountID = v
					}
				}
				if v := firstString(info, "externalId", "identityId", "identity_id"); v != "" && cred.IdentityID == "" {
					cred.IdentityID = v
				}
				if cred.Email == "" {
					if v := firstString(info, "email", "notificationEmail"); v != "" {
						cred.Email = v
					} else if v := firstString(info, "userName"); strings.Contains(v, "@") {
						cred.Email = v
					}
				}
				if v := firstString(info, "displayName", "name"); v != "" && cred.Name == "" {
					cred.Name = v
				}
				if v := firstString(info, "role", "userRole", "user_role"); v != "" && cred.UserRole == "" {
					cred.UserRole = v
				}
			}
		} else if m.logger != nil {
			errMsg := ""
			if err != nil {
				errMsg = err.Error()
			} else {
				errMsg = fmt.Sprintf("HTTP %d", resp.StatusCode)
			}
			m.logger.Log("warn", "quick user-info lookup failed", map[string]any{"error": errMsg})
		}
	}

	outRes := m.outpost.Resolve(ctx, cfg, outpost.ResolveRequest{
		ExistingOutpostID:        cred.OutpostID,
		ExistingClientInstanceID: cred.ClientInstanceID,
		AccessToken:              cred.AccessToken,
		IDToken:                  cred.IDToken,
		ActorARN:                 cred.ActorARN,
		TenantURL:                tenantURL,
		ProxyURL:                 proxyURL,
	})
	// Never bake a transient global cfg.OutpostIDOverride into per-account persisted credentials;
	// only persist outpost IDs resolved from stored credentials or HTTPS outpost registration.
	if outRes.OutpostID != "" && outRes.Source != outpost.SourceOverride {
		cred.OutpostID = outRes.OutpostID
	}
	cred.ClientInstanceID = outRes.ClientInstanceID
	return userInfoStatus
}
