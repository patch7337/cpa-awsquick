package cloudcleanup

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/auth"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickapi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/safego"
	"github.com/cpa-awsquick/cpa-awsquick/internal/session"
	"github.com/cpa-awsquick/cpa-awsquick/internal/tasklane"
	"github.com/cpa-awsquick/cpa-awsquick/internal/transport"
)

const (
	QueueSize     = 256
	CallTimeout   = 20 * time.Second
	PurgeInterval = time.Hour
	TickInterval  = 5 * time.Minute
	QuiescePoll   = 500 * time.Millisecond
	RefreshSkew   = 3 * time.Minute
)

var errNoCleanupCredential = errors.New("no credential cached for account")

var safeCloudSessionIDRe = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,200}$`)

func IsSafeSessionID(id string) bool {
	return safeCloudSessionIDRe.MatchString(id) && strings.Trim(id, ".") != ""
}

// Job represents one abandoned upstream thread queued for soft deletion.
type Job struct {
	AuthID     string
	ThreadID   string
	LineageKey string
	Epoch      uint64
	CredSnap   auth.Credential
}

// CredEntry holds account-scoped cleanup metadata. ProxyURL holds ONLY account-level
// override ("" | "direct" | account URL); global/host proxy is resolved dynamically per call.
type CredEntry struct {
	Cred       auth.Credential
	LineageKey string
	Epoch      uint64
	ProxyURL   string
	OutpostID  string
}

type purgeCandidate struct {
	authID     string
	epoch      uint64
	lineageKey string
	credSnap   auth.Credential
}

// RPCFunc abstracts REST invocation (quickapi.InvokeAgentRPC in production).
type RPCFunc func(ctx context.Context, cfg config.Config, target quickapi.Target, innerPath, method string, extraQuery map[string]string, body map[string]any) ([]byte, int, map[string]any, int, error)

// Deps supplies host dependencies decoupled from package claude.
type Deps struct {
	CfgStore    *config.Store
	AuthMgr     *auth.Manager
	IsQuiescing func() bool
	LogWarn     func(msg string, fields map[string]any)
	LogInfo     func(msg string, fields map[string]any)
}

// Cleaner asynchronously soft-deletes abandoned warm threads and coalesces account-wide purges
// with strict (authID, epoch, AccountLineage) guards against replacement TOCTOU races (P1-8).
type Cleaner struct {
	Deps        Deps
	RPC         RPCFunc
	Queue       chan Job
	QuiescePoll time.Duration
	Now         func() time.Time

	running  atomic.Bool
	stopped  atomic.Bool
	stopOnce sync.Once
	stopCh   chan struct{}
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup

	Mu           sync.Mutex
	Creds        map[string]CredEntry
	LocalEpochs  map[string]uint64
	LastPurge    map[string]time.Time
	PendingPurge map[string]bool

	dropped atomic.Int64
}

func New(deps Deps) *Cleaner {
	ctx, cancel := context.WithCancel(context.Background())
	return &Cleaner{
		Deps:         deps,
		RPC:          quickapi.InvokeAgentRPC,
		Queue:        make(chan Job, QueueSize),
		QuiescePoll:  QuiescePoll,
		Now:          time.Now,
		stopCh:       make(chan struct{}),
		ctx:          ctx,
		cancel:       cancel,
		Creds:        make(map[string]CredEntry),
		LocalEpochs:  make(map[string]uint64),
		LastPurge:    make(map[string]time.Time),
		PendingPurge: make(map[string]bool),
	}
}

func (c *Cleaner) logWarn(msg string, fields map[string]any) {
	if c != nil && c.Deps.LogWarn != nil {
		c.Deps.LogWarn(msg, fields)
	}
}

func (c *Cleaner) logInfo(msg string, fields map[string]any) {
	if c != nil && c.Deps.LogInfo != nil {
		c.Deps.LogInfo(msg, fields)
	}
}

func (c *Cleaner) Enabled() bool {
	if c == nil || c.stopped.Load() || c.Deps.CfgStore == nil {
		return false
	}
	cfg := c.Deps.CfgStore.Get()
	return cfg.Enabled && (cfg.CloudSessionCleanup || cfg.TaskLaneAutoCleanup)
}

func (c *Cleaner) EnabledForThread(threadID string) bool {
	if c == nil || c.stopped.Load() || c.Deps.CfgStore == nil {
		return false
	}
	cfg := c.Deps.CfgStore.Get()
	if !cfg.Enabled {
		return false
	}
	if tasklane.IsTaskLaneThreadID(threadID) {
		return cfg.TaskLaneAutoCleanup
	}
	return cfg.CloudSessionCleanup
}

func (c *Cleaner) EnqueueThread(authID, threadID string) {
	if !c.EnabledForThread(threadID) {
		return
	}
	threadID = strings.TrimSpace(threadID)
	authID = strings.TrimSpace(authID)
	if !IsSafeSessionID(threadID) || authID == "" {
		return
	}
	c.Mu.Lock()
	entry, ok := c.Creds[authID]
	c.Mu.Unlock()
	if !ok || entry.Epoch == 0 {
		return
	}
	c.ensureWorker()
	select {
	case c.Queue <- Job{
		AuthID:     authID,
		ThreadID:   threadID,
		LineageKey: entry.LineageKey,
		Epoch:      entry.Epoch,
		CredSnap:   entry.Cred,
	}:
	default:
		c.dropped.Add(1)
	}
}

func (c *Cleaner) ForgetAccount(authID string) {
	id := strings.TrimSpace(authID)
	if c == nil || id == "" {
		return
	}
	c.Mu.Lock()
	if c.LocalEpochs == nil {
		c.LocalEpochs = make(map[string]uint64)
	}
	c.LocalEpochs[id]++
	delete(c.Creds, id)
	delete(c.PendingPurge, id)
	delete(c.LastPurge, id)
	c.Mu.Unlock()
}

// RememberCredential stores the freshest credential and ONLY account-level proxy override
// (never baking transient global cfg.ProxyURL into CredEntry).
func (c *Cleaner) RememberCredential(authID string, cred auth.Credential, accountProxyOverride, outpostID string) {
	c.RememberCredentialWithEpoch(authID, 0, cred, accountProxyOverride, outpostID)
}

// RememberCredentialWithEpoch stores the freshest credential only if AuthMgr still holds
// the same lineage epoch (preventing stale in-flight requests from overwriting a replaced
// account or clearing its PendingPurge/LastPurge state).
func (c *Cleaner) RememberCredentialWithEpoch(authID string, expectedEpoch uint64, cred auth.Credential, accountProxyOverride, outpostID string) {
	id := strings.TrimSpace(authID)
	if !c.Enabled() || id == "" || cred.IsGateway() {
		return
	}
	lk := cred.AccountLineageKey()
	var mgrEpoch uint64
	if c.Deps.AuthMgr != nil {
		mgrEpoch = c.Deps.AuthMgr.AccountEpoch(id)
		if expectedEpoch > 0 && mgrEpoch != expectedEpoch {
			return
		}
		if latest, ok := c.Deps.AuthMgr.GetLatestCached(id); ok && !auth.SameAccountLineage(latest, cred) {
			return
		}
	}
	c.Mu.Lock()
	defer c.Mu.Unlock()
	if c.stopped.Load() {
		return
	}
	if c.Deps.AuthMgr != nil {
		curEpoch := c.Deps.AuthMgr.AccountEpoch(id)
		if curEpoch != mgrEpoch || (expectedEpoch > 0 && curEpoch != expectedEpoch) {
			return
		}
		if latest, ok := c.Deps.AuthMgr.GetLatestCached(id); ok && !auth.SameAccountLineage(latest, cred) {
			return
		}
	}
	if c.LocalEpochs == nil {
		c.LocalEpochs = make(map[string]uint64)
	}
	if c.Deps.AuthMgr == nil && expectedEpoch > 0 && c.LocalEpochs[id] > expectedEpoch {
		return
	}
	prev, hadPrev := c.Creds[id]
	lineageReplaced := hadPrev && !auth.SameAccountLineage(prev.Cred, cred)
	epoch := mgrEpoch
	floor := c.LocalEpochs[id]
	if epoch == 0 {
		epoch = floor
		if epoch == 0 {
			epoch = 1
		}
		if lineageReplaced {
			epoch++
		}
	} else if lineageReplaced && epoch == prev.Epoch {
		epoch = prev.Epoch + 1
	} else if prev.Epoch > epoch && !lineageReplaced {
		epoch = prev.Epoch
	}
	if epoch <= floor {
		if !hadPrev || lineageReplaced {
			epoch = floor + 1
		} else {
			epoch = floor
		}
	}
	c.LocalEpochs[id] = epoch
	if hadPrev && (lineageReplaced || (prev.Epoch != 0 && prev.Epoch != epoch)) {
		delete(c.PendingPurge, id)
		delete(c.LastPurge, id)
	}
	if hadPrev && !lineageReplaced && prev.LineageKey != "" {
		lk = prev.LineageKey
	}
	c.Creds[id] = CredEntry{
		Cred:       cred,
		LineageKey: lk,
		Epoch:      epoch,
		ProxyURL:   strings.TrimSpace(accountProxyOverride),
		OutpostID:  outpostID,
	}
}

func (c *Cleaner) OnThreadAbandoned(key session.SessionKey, threadID string) {
	c.EnqueueThread(key.AuthID, threadID)
}

func (c *Cleaner) ensureWorker() {
	c.Mu.Lock()
	if c.stopped.Load() || c.running.Load() {
		c.Mu.Unlock()
		return
	}
	c.running.Store(true)
	c.wg.Add(1)
	c.Mu.Unlock()
	safego.Go("cloudcleanup.worker", func() {
		defer c.wg.Done()
		c.run()
	}, func(error) {
		c.running.Store(false)
	})
}

func (c *Cleaner) Stop() {
	if c == nil {
		return
	}
	c.stopOnce.Do(func() {
		c.Mu.Lock()
		c.stopped.Store(true)
		c.Mu.Unlock()
		close(c.stopCh)
		c.cancel()
		c.wg.Wait()
		c.Mu.Lock()
		c.Creds = make(map[string]CredEntry)
		c.PendingPurge = make(map[string]bool)
		c.Mu.Unlock()
	})
}

func (c *Cleaner) run() {
	ticker := time.NewTicker(TickInterval)
	defer ticker.Stop()
	for {
		select {
		case <-c.stopCh:
			return
		case job := <-c.Queue:
			if !c.awaitActive() {
				return
			}
			c.step("delete", func() { c.ProcessJob(job) })
			if len(c.Queue) == 0 {
				c.step("purge", func() { c.FlushPurges(false) })
			}
		case <-ticker.C:
			c.reportDropped()
			if !c.isQuiescing() {
				c.step("purge", func() { c.FlushPurges(false) })
			}
		}
	}
}

func (c *Cleaner) step(name string, fn func()) {
	defer safego.Recover("cloudcleanup."+name, nil)
	fn()
}

func (c *Cleaner) awaitActive() bool {
	for c.isQuiescing() {
		poll := c.QuiescePoll
		if poll <= 0 {
			poll = QuiescePoll
		}
		timer := time.NewTimer(poll)
		select {
		case <-c.stopCh:
			timer.Stop()
			return false
		case <-timer.C:
		}
	}
	return !c.stopped.Load()
}

func (c *Cleaner) reportDropped() {
	if n := c.dropped.Swap(0); n > 0 {
		c.logWarn(fmt.Sprintf("cloud session cleanup queue full; dropped %d abandoned threads", n), nil)
	}
}

func (c *Cleaner) isQuiescing() bool {
	if c == nil || c.Deps.IsQuiescing == nil {
		return false
	}
	return c.Deps.IsQuiescing()
}

func (c *Cleaner) callContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(transport.WithStaleConnRetry(c.ctx), CallTimeout)
}

func (c *Cleaner) resolveLiveProxy(credProxy, entryOverride string, cfg config.Config) string {
	var hostProxy string
	if c.Deps.AuthMgr != nil {
		hostProxy = c.Deps.AuthMgr.HostProxyURL()
	}
	diskProxy := strings.TrimSpace(credProxy)
	if diskProxy == "" {
		diskProxy = strings.TrimSpace(entryOverride)
	}
	return auth.ResolveAccountProxyState(nil, nil, nil, diskProxy).EffectiveProxy(cfg.ProxyURL, hostProxy)
}

func (c *Cleaner) forgetAccountIfEpoch(authID string, expectedEpoch uint64, expectedCred auth.Credential) {
	id := strings.TrimSpace(authID)
	if c == nil || id == "" {
		return
	}
	c.Mu.Lock()
	cur, ok := c.Creds[id]
	if !ok || (expectedEpoch != 0 && cur.Epoch != expectedEpoch) || !auth.SameAccountLineage(cur.Cred, expectedCred) {
		c.Mu.Unlock()
		return
	}
	if c.LocalEpochs == nil {
		c.LocalEpochs = make(map[string]uint64)
	}
	c.LocalEpochs[id]++
	delete(c.Creds, id)
	delete(c.PendingPurge, id)
	delete(c.LastPurge, id)
	c.Mu.Unlock()
}

func (c *Cleaner) freshCredential(authID string, entry CredEntry, proxyURL string) (auth.Credential, error) {
	cred := entry.Cred
	mgr := c.Deps.AuthMgr
	if mgr == nil {
		return cred, nil
	}
	now := time.Now().UTC()
	if cached, ok := mgr.GetLatestCached(authID); ok {
		if !auth.SameAccountLineage(cached, entry.Cred) {
			c.forgetAccountIfEpoch(authID, entry.Epoch, entry.Cred)
			return auth.Credential{}, errNoCleanupCredential
		}
		if !cached.LastRefresh.IsZero() && (cred.LastRefresh.IsZero() || !cached.LastRefresh.Before(cred.LastRefresh)) {
			cred = cached
		} else if !cached.NeedsRefresh(now, 30*time.Second) {
			cred = cached
		} else if cached.ProxyURL != cred.ProxyURL {
			cred.ProxyURL = cached.ProxyURL
		}
	}
	if !cred.NeedsRefresh(now, RefreshSkew) || strings.TrimSpace(cred.RefreshToken) == "" {
		return cred, nil
	}
	ctx, cancel := context.WithTimeout(c.ctx, CallTimeout)
	defer cancel()
	refreshed, err := mgr.RefreshCredential(ctx, authID, cred, proxyURL, true)
	if err != nil {
		return auth.Credential{}, fmt.Errorf("refresh credential for cleanup: %w", err)
	}
	c.Mu.Lock()
	if cur, ok := c.Creds[authID]; ok && cur.Epoch == entry.Epoch && auth.SameAccountLineage(cur.Cred, entry.Cred) {
		cur.Cred = refreshed
		cur.ProxyURL = refreshed.ProxyURL
		c.Creds[authID] = cur
	} else {
		c.Mu.Unlock()
		return auth.Credential{}, errNoCleanupCredential
	}
	c.Mu.Unlock()
	return refreshed, nil
}

// Target resolves a live authenticated quickapi.Target for authID (kept exported for tests).
func (c *Cleaner) Target(authID string) (quickapi.Target, config.Config, CredEntry, error) {
	c.Mu.Lock()
	entry, ok := c.Creds[authID]
	c.Mu.Unlock()
	if !ok {
		return quickapi.Target{}, config.Config{}, CredEntry{}, errNoCleanupCredential
	}
	return c.targetForCandidate(purgeCandidate{
		authID:     authID,
		epoch:      entry.Epoch,
		lineageKey: entry.LineageKey,
		credSnap:   entry.Cred,
	})
}

func (c *Cleaner) targetForCandidate(cand purgeCandidate) (quickapi.Target, config.Config, CredEntry, error) {
	c.Mu.Lock()
	entry, ok := c.Creds[cand.authID]
	c.Mu.Unlock()
	if !ok || entry.Epoch == 0 || entry.Cred.IsGateway() {
		return quickapi.Target{}, config.Config{}, CredEntry{}, errNoCleanupCredential
	}
	if cand.epoch != 0 && entry.Epoch != cand.epoch {
		return quickapi.Target{}, config.Config{}, CredEntry{}, errNoCleanupCredential
	}
	if (cand.credSnap.Provider != "" || cand.credSnap.TenantURL != "" || cand.credSnap.Email != "" || cand.credSnap.AWSAccountID != "") &&
		!auth.SameAccountLineage(entry.Cred, cand.credSnap) {
		return quickapi.Target{}, config.Config{}, CredEntry{}, errNoCleanupCredential
	}
	cfg := c.Deps.CfgStore.Get()
	hasLatest := false
	diskProxy := entry.Cred.ProxyURL
	if c.Deps.AuthMgr != nil {
		if latest, has := c.Deps.AuthMgr.GetLatestCached(cand.authID); has {
			if !auth.SameAccountLineage(latest, entry.Cred) {
				c.forgetAccountIfEpoch(cand.authID, entry.Epoch, entry.Cred)
				return quickapi.Target{}, config.Config{}, CredEntry{}, errNoCleanupCredential
			}
			hasLatest = true
			diskProxy = latest.ProxyURL
		}
	}
	override := entry.ProxyURL
	if hasLatest {
		override = ""
	}
	effProxy := c.resolveLiveProxy(diskProxy, override, cfg)
	cred, err := c.freshCredential(cand.authID, entry, effProxy)
	if err != nil {
		return quickapi.Target{}, config.Config{}, CredEntry{}, err
	}
	if cred.IsGateway() {
		return quickapi.Target{}, config.Config{}, CredEntry{}, errNoCleanupCredential
	}
	if hasLatest {
		effProxy = c.resolveLiveProxy(cred.ProxyURL, "", cfg)
	} else {
		effProxy = c.resolveLiveProxy(cred.ProxyURL, entry.ProxyURL, cfg)
	}
	return quickapi.Target{
		TenantURL:    cred.EffectiveTenantURL(cfg),
		BearerToken:  firstNonEmpty(cred.PreferredAIDPToken(), cred.AccessToken),
		ProxyURL:     effProxy,
		IsGateway:    cred.IsGateway(),
		AWSAccountID: cred.EffectiveAWSAccountID(),
		OutpostID:    cred.EffectiveOutpostID(cfg),
	}, cfg, entry, nil
}

func (c *Cleaner) refreshTargetAfter401(authID string, expectedEpoch uint64, expectedCred auth.Credential) (quickapi.Target, config.Config, bool) {
	mgr := c.Deps.AuthMgr
	if mgr == nil {
		return quickapi.Target{}, config.Config{}, false
	}
	c.Mu.Lock()
	entry, ok := c.Creds[authID]
	c.Mu.Unlock()
	if !ok || entry.Cred.IsGateway() || entry.Epoch == 0 {
		return quickapi.Target{}, config.Config{}, false
	}
	if expectedEpoch != 0 && (entry.Epoch != expectedEpoch || !auth.SameAccountLineage(entry.Cred, expectedCred)) {
		return quickapi.Target{}, config.Config{}, false
	}
	baseCred := entry.Cred
	hasLatest := false
	if cached, has := mgr.GetLatestCached(authID); has {
		if !auth.SameAccountLineage(cached, entry.Cred) {
			c.forgetAccountIfEpoch(authID, entry.Epoch, entry.Cred)
			return quickapi.Target{}, config.Config{}, false
		}
		hasLatest = true
		if !cached.LastRefresh.IsZero() && (baseCred.LastRefresh.IsZero() || cached.LastRefresh.After(baseCred.LastRefresh)) {
			baseCred = cached
		} else if cached.ProxyURL != baseCred.ProxyURL {
			baseCred.ProxyURL = cached.ProxyURL
		}
	}
	cfg := c.Deps.CfgStore.Get()
	override := entry.ProxyURL
	if hasLatest {
		override = ""
	}
	effProxy := c.resolveLiveProxy(baseCred.ProxyURL, override, cfg)
	if strings.TrimSpace(baseCred.RefreshToken) == "" {
		return quickapi.Target{}, config.Config{}, false
	}
	rCtx, rCancel := context.WithTimeout(c.ctx, CallTimeout)
	defer rCancel()
	refreshed, rErr := mgr.RefreshCredentialAfter401(rCtx, authID, baseCred, effProxy)
	if rErr != nil {
		return quickapi.Target{}, config.Config{}, false
	}
	c.Mu.Lock()
	cur, exists := c.Creds[authID]
	if exists && cur.Epoch == entry.Epoch && auth.SameAccountLineage(cur.Cred, entry.Cred) {
		cur.Cred = refreshed
		cur.ProxyURL = refreshed.ProxyURL
		c.Creds[authID] = cur
	} else {
		c.Mu.Unlock()
		return quickapi.Target{}, config.Config{}, false
	}
	c.Mu.Unlock()
	effProxy = c.resolveLiveProxy(refreshed.ProxyURL, "", cfg)
	return quickapi.Target{
		TenantURL:    refreshed.EffectiveTenantURL(cfg),
		BearerToken:  firstNonEmpty(refreshed.PreferredAIDPToken(), refreshed.AccessToken),
		ProxyURL:     effProxy,
		IsGateway:    refreshed.IsGateway(),
		AWSAccountID: refreshed.EffectiveAWSAccountID(),
		OutpostID:    refreshed.EffectiveOutpostID(cfg),
	}, cfg, true
}

func (c *Cleaner) ProcessJob(job Job) {
	if !c.EnabledForThread(job.ThreadID) {
		return
	}
	c.Mu.Lock()
	curEntry, hasEntry := c.Creds[job.AuthID]
	c.Mu.Unlock()
	if !hasEntry || curEntry.Epoch == 0 {
		return
	}
	if job.Epoch != 0 {
		if curEntry.Epoch != job.Epoch {
			return
		}
		if (job.CredSnap.Provider != "" || job.CredSnap.TenantURL != "" || job.CredSnap.Email != "" || job.CredSnap.AWSAccountID != "") &&
			!auth.SameAccountLineage(curEntry.Cred, job.CredSnap) {
			return
		}
	} else if job.LineageKey != "" && curEntry.LineageKey != job.LineageKey {
		return
	} else if job.Epoch == 0 && job.LineageKey == "" {
		return
	}
	target, cfg, usedEntry, err := c.targetForCandidate(purgeCandidate{
		authID:     job.AuthID,
		epoch:      curEntry.Epoch,
		lineageKey: curEntry.LineageKey,
		credSnap:   curEntry.Cred,
	})
	if err != nil {
		c.logWarn(fmt.Sprintf("cloud session cleanup skipped thread=%s err=%s", job.ThreadID, abi.RedactText(err.Error())), map[string]any{"auth_id": job.AuthID})
		return
	}
	ctx, cancel := c.callContext()
	_, httpStatus, _, innerStatus, err := c.RPC(ctx, cfg, target, "store/sessions/"+url.PathEscape(job.ThreadID), http.MethodDelete, nil, nil)
	cancel()
	status := firstPositiveInt(innerStatus, httpStatus)
	if status == http.StatusUnauthorized {
		if refreshedTarget, refreshedCfg, ok := c.refreshTargetAfter401(job.AuthID, usedEntry.Epoch, usedEntry.Cred); ok {
			rCtx, rCancel := c.callContext()
			_, httpStatus, _, innerStatus, err = c.RPC(rCtx, refreshedCfg, refreshedTarget, "store/sessions/"+url.PathEscape(job.ThreadID), http.MethodDelete, nil, nil)
			rCancel()
			status = firstPositiveInt(innerStatus, httpStatus)
		}
	}
	switch {
	case err != nil:
		c.logWarn(fmt.Sprintf("cloud session soft-delete failed thread=%s err=%s", job.ThreadID, abi.RedactText(err.Error())), map[string]any{"auth_id": job.AuthID})
		return
	case status == http.StatusNotFound || (status >= 200 && status < 300):
	default:
		c.logWarn(fmt.Sprintf("cloud session soft-delete rejected thread=%s status=%d", job.ThreadID, status), map[string]any{"auth_id": job.AuthID})
		return
	}
	if cfg.CloudSessionCleanup {
		c.Mu.Lock()
		if !c.stopped.Load() {
			if cur, ok := c.Creds[job.AuthID]; ok && cur.Epoch == usedEntry.Epoch && auth.SameAccountLineage(cur.Cred, usedEntry.Cred) {
				c.PendingPurge[job.AuthID] = true
			}
		}
		c.Mu.Unlock()
	}
}

// FlushPurges snapshots (authID, epoch, lineageKey, credSnap) under c.Mu so an account
// replacement happening between snapshot and purge cannot trigger purge on the new account (P1-8).
func (c *Cleaner) FlushPurges(force bool) {
	if c == nil || c.stopped.Load() || c.Deps.CfgStore == nil {
		return
	}
	cfg := c.Deps.CfgStore.Get()
	if !cfg.Enabled || !cfg.CloudSessionCleanup {
		return
	}
	now := c.Now()
	var due []purgeCandidate
	c.Mu.Lock()
	for authID := range c.PendingPurge {
		entry, ok := c.Creds[authID]
		if !ok || entry.Epoch == 0 {
			continue
		}
		if force || now.Sub(c.LastPurge[authID]) >= PurgeInterval {
			due = append(due, purgeCandidate{
				authID:     authID,
				epoch:      entry.Epoch,
				lineageKey: entry.LineageKey,
				credSnap:   entry.Cred,
			})
		}
	}
	c.Mu.Unlock()
	for _, cand := range due {
		c.purgeAccount(cand, now)
	}
}

func (c *Cleaner) purgeAccount(cand purgeCandidate, now time.Time) {
	c.Mu.Lock()
	cur, ok := c.Creds[cand.authID]
	if !ok || cur.Epoch != cand.epoch || !auth.SameAccountLineage(cur.Cred, cand.credSnap) || !c.PendingPurge[cand.authID] {
		c.Mu.Unlock()
		return
	}
	c.LastPurge[cand.authID] = now
	c.Mu.Unlock()

	target, cfg, usedEntry, err := c.targetForCandidate(cand)
	if err != nil {
		c.logWarn("cloud session purge skipped err="+abi.RedactText(err.Error()), map[string]any{"auth_id": cand.authID})
		return
	}
	ctx, cancel := c.callContext()
	_, httpStatus, _, innerStatus, err := c.RPC(ctx, cfg, target, "store/sessions/purge", http.MethodPost, nil, map[string]any{"max_age_days": 0})
	cancel()
	status := firstPositiveInt(innerStatus, httpStatus)
	if status == http.StatusUnauthorized {
		if refreshedTarget, refreshedCfg, ok := c.refreshTargetAfter401(cand.authID, usedEntry.Epoch, usedEntry.Cred); ok {
			rCtx, rCancel := c.callContext()
			_, httpStatus, _, innerStatus, err = c.RPC(rCtx, refreshedCfg, refreshedTarget, "store/sessions/purge", http.MethodPost, nil, map[string]any{"max_age_days": 0})
			rCancel()
			status = firstPositiveInt(innerStatus, httpStatus)
		}
	}
	if err != nil {
		c.logWarn("cloud session purge failed err="+abi.RedactText(err.Error()), map[string]any{"auth_id": cand.authID})
		return
	}
	if status < 200 || status >= 300 {
		c.logWarn(fmt.Sprintf("cloud session purge rejected status=%d", status), map[string]any{"auth_id": cand.authID})
		return
	}
	c.Mu.Lock()
	if curAfter, exists := c.Creds[cand.authID]; exists && curAfter.Epoch == cand.epoch {
		delete(c.PendingPurge, cand.authID)
	}
	c.Mu.Unlock()
	c.logInfo("cloud session purge completed", map[string]any{"auth_id": cand.authID})
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func firstPositiveInt(vals ...int) int {
	for _, v := range vals {
		if v > 0 {
			return v
		}
	}
	return 0
}
