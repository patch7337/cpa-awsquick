package nativeoutpost

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cpa-awsquick/cpa-awsquick/internal/abi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/config"
	"github.com/cpa-awsquick/cpa-awsquick/internal/quickapi"
	"github.com/cpa-awsquick/cpa-awsquick/internal/safego"
)

type OutpostKind string

const (
	OutpostKindGateway  OutpostKind = "gateway"
	OutpostKindOfficial OutpostKind = "official"
	OutpostKindEmpty    OutpostKind = "empty"
	OutpostKindOther    OutpostKind = "other"

	OfflineOutpostMinAge    = time.Hour
	DefaultJanitorFirstRun  = 5 * time.Minute
	DefaultJanitorInterval  = 10 * time.Minute
	DefaultJanitorRateLimit = time.Second
	maxListPagesPerAccount  = 10
)

var (
	officialDesktopCapabilityRe = regexp.MustCompile(`(?i)^(?:local_files|filesystem|file_system|shell|terminal|desktop|browser|spotlight|clipboard|screen|applescript|notes|calendar|mail|quick_desktop|mcp__local)$`)
	gatewayDeviceNameRe         = regexp.MustCompile(`^device [0-9a-f]{16}$`)
)

func extractCapabilityName(cap any) string {
	switch x := cap.(type) {
	case string:
		return strings.TrimSpace(x)
	case map[string]any:
		return firstStr(x, "name", "connectorName", "connector_name", "id")
	}
	return ""
}

// ClassifyOutpostRecord classifies an AWS Quick outpost into gateway, official, empty, or other.
func ClassifyOutpostRecord(rec OutpostRecord) OutpostKind {
	var capNames []string
	for _, c := range rec.Capabilities {
		if n := extractCapabilityName(c); n != "" {
			capNames = append(capNames, n)
		}
	}
	for _, n := range capNames {
		if n == NativeClientConnectorName {
			return OutpostKindGateway
		}
	}
	if len(rec.Capabilities) == 0 {
		id := strings.TrimSpace(rec.OutpostID)
		name := strings.TrimSpace(rec.Name)
		if gatewayDeviceNameRe.MatchString(name) {
			return OutpostKindGateway
		}
		if id != "" && name == id {
			return OutpostKindEmpty
		}
		return OutpostKindOther
	}
	for _, n := range capNames {
		if officialDesktopCapabilityRe.MatchString(n) {
			return OutpostKindOfficial
		}
	}
	return OutpostKindOther
}

// IsRemovableOfflineOutpost returns true ONLY when ALL safety predicates hold:
//  1. status == "OFFLINE"
//  2. lastSeenAt is non-zero and strictly older than 1 hour
//  3. ClassifyOutpostRecord(rec) is "gateway" or "empty"
//
// NEVER removes "official", "other", or "ONLINE" outposts.
func IsRemovableOfflineOutpost(rec OutpostRecord, now time.Time) bool {
	if !strings.EqualFold(strings.TrimSpace(rec.Status), "OFFLINE") {
		return false
	}
	kind := ClassifyOutpostRecord(rec)
	if kind != OutpostKindGateway && kind != OutpostKindEmpty {
		return false
	}
	refTime := rec.LastSeenAt
	if refTime.IsZero() && kind == OutpostKindGateway {
		// Fall back to CreatedAt ONLY for unambiguously gateway-owned outposts when lastSeenAt is omitted.
		refTime = rec.CreatedAt
	}
	if refTime.IsZero() || now.Sub(refTime) <= OfflineOutpostMinAge {
		return false
	}
	return true
}

// ErrJanitorAccountRemoved signals that an account was evicted or switched to Gateway
// and should be dropped from the janitor's periodic sweep roster.
var ErrJanitorAccountRemoved = errors.New("account removed from janitor sweep")

const maxJanitorAccounts = 512

// JanitorAccount holds the latest OAuth target remembered for an account that used native_outpost.
type JanitorAccount struct {
	AuthID       string
	AccountEpoch uint64
	LineageKey   string
	Target       quickapi.Target
	Cfg          config.Config
	LastSeen     time.Time
}

// JanitorSweepSummary reports the outcome of one orphan-outpost sweep pass.
type JanitorSweepSummary struct {
	ScannedAccounts int
	RemovedCount    int
	FailedAccounts  int
}

// OutpostJanitor periodically scans `listOutposts` on remembered OAuth accounts and removes
// stale OFFLINE (>1h) gateway virtual outposts left behind by crashes or abrupt kills.
type OutpostJanitor struct {
	api            API
	logger         abi.Logger
	cfgStore       *config.Store
	firstRunDelay  time.Duration
	interval       time.Duration
	rateLimitDelay time.Duration
	nowFn          func() time.Time
	refreshTarget  func(ctx context.Context, authID string, accountEpoch uint64, lineageKey string, target quickapi.Target) (quickapi.Target, error)

	mu       sync.Mutex
	accounts map[string]JanitorAccount
	running  atomic.Bool
	stopped  atomic.Bool
	stopOnce sync.Once
	stopCh   chan struct{}
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup
}

type JanitorOption func(*OutpostJanitor)

func WithJanitorAPI(api API) JanitorOption {
	return func(j *OutpostJanitor) {
		if api != nil {
			j.api = api
		}
	}
}

func WithJanitorTiming(firstRun, interval, rateLimit time.Duration) JanitorOption {
	return func(j *OutpostJanitor) {
		if firstRun >= 0 {
			j.firstRunDelay = firstRun
		}
		if interval > 0 {
			j.interval = interval
		}
		if rateLimit >= 0 {
			j.rateLimitDelay = rateLimit
		}
	}
}

func WithJanitorNow(fn func() time.Time) JanitorOption {
	return func(j *OutpostJanitor) {
		if fn != nil {
			j.nowFn = fn
		}
	}
}

func WithJanitorTargetRefresher(fn func(ctx context.Context, authID string, accountEpoch uint64, lineageKey string, target quickapi.Target) (quickapi.Target, error)) JanitorOption {
	return func(j *OutpostJanitor) {
		j.refreshTarget = fn
	}
}

func WithJanitorConfigStore(store *config.Store) JanitorOption {
	return func(j *OutpostJanitor) {
		j.cfgStore = store
	}
}

func NewOutpostJanitor(logger abi.Logger, opts ...JanitorOption) *OutpostJanitor {
	ctx, cancel := context.WithCancel(context.Background())
	j := &OutpostJanitor{
		api:            NewDefaultAPI(),
		logger:         logger,
		firstRunDelay:  DefaultJanitorFirstRun,
		interval:       DefaultJanitorInterval,
		rateLimitDelay: DefaultJanitorRateLimit,
		nowFn:          func() time.Time { return time.Now().UTC() },
		accounts:       make(map[string]JanitorAccount),
		stopCh:         make(chan struct{}),
		ctx:            ctx,
		cancel:         cancel,
	}
	for _, o := range opts {
		if o != nil {
			o(j)
		}
	}
	return j
}

// RememberAccount registers an OAuth account for periodic orphan outpost sweeping and lazily
// starts the background worker loop.
func (j *OutpostJanitor) RememberAccount(authID string, cfg config.Config, target quickapi.Target) {
	j.RememberAccountWithLineage(authID, 0, "", cfg, target)
}

// RememberAccountWithLineage registers an OAuth account together with its (epoch, lineageKey)
// so periodic sweeps never refresh credentials or delete outposts for a replaced account (P1-8).
func (j *OutpostJanitor) RememberAccountWithLineage(authID string, accountEpoch uint64, lineageKey string, cfg config.Config, target quickapi.Target) {
	if j == nil || j.stopped.Load() || target.IsGateway || strings.TrimSpace(authID) == "" {
		return
	}
	j.mu.Lock()
	if j.stopped.Load() {
		j.mu.Unlock()
		return
	}
	now := j.nowFn()
	j.accounts[authID] = JanitorAccount{
		AuthID:       authID,
		AccountEpoch: accountEpoch,
		LineageKey:   strings.TrimSpace(lineageKey),
		Target:       target,
		Cfg:          cfg,
		LastSeen:     now,
	}
	for len(j.accounts) > maxJanitorAccounts {
		var oldestKey string
		var oldestTime time.Time
		found := false
		for k, v := range j.accounts {
			if k == authID {
				continue
			}
			if !found || v.LastSeen.Before(oldestTime) {
				oldestKey = k
				oldestTime = v.LastSeen
				found = true
			}
		}
		if !found {
			break
		}
		delete(j.accounts, oldestKey)
	}
	j.mu.Unlock()
	j.ensureStarted()
}

func (j *OutpostJanitor) forgetAccountIfMatch(authID string, expectedEpoch uint64, expectedLineage string) {
	id := strings.TrimSpace(authID)
	if id == "" {
		return
	}
	j.mu.Lock()
	if cur, ok := j.accounts[id]; ok && cur.AccountEpoch == expectedEpoch && cur.LineageKey == expectedLineage {
		delete(j.accounts, id)
	}
	j.mu.Unlock()
}

// ForgetAccount removes authID from the periodic janitor sweep table (called on account replacement).
func (j *OutpostJanitor) ForgetAccount(authID string) {
	id := strings.TrimSpace(authID)
	if j == nil || id == "" {
		return
	}
	j.mu.Lock()
	delete(j.accounts, id)
	j.mu.Unlock()
}

func (j *OutpostJanitor) ensureStarted() {
	j.mu.Lock()
	if j.stopped.Load() || j.running.Load() {
		j.mu.Unlock()
		return
	}
	j.running.Store(true)
	j.wg.Add(1)
	j.mu.Unlock()
	safego.Go("nativeoutpost.janitor", func() {
		defer j.wg.Done()
		j.loop()
	}, func(error) {
		j.running.Store(false)
	})
}

func (j *OutpostJanitor) loop() {
	firstTimer := time.NewTimer(j.firstRunDelay)
	select {
	case <-j.stopCh:
		firstTimer.Stop()
		return
	case <-firstTimer.C:
	}
	j.sweepSafely()

	ticker := time.NewTicker(j.interval)
	defer ticker.Stop()
	for {
		select {
		case <-j.stopCh:
			return
		case <-ticker.C:
			j.sweepSafely()
		}
	}
}

func (j *OutpostJanitor) sweepSafely() {
	defer safego.Recover("nativeoutpost.janitor.sweep", nil)
	sum := j.SweepOnce(j.ctx)
	if sum.RemovedCount > 0 && j.logger != nil {
		j.logger.Log("info", "native outpost janitor swept stale offline virtual outposts", map[string]any{
			"scanned_accounts": sum.ScannedAccounts,
			"removed_count":    sum.RemovedCount,
			"failed_accounts":  sum.FailedAccounts,
		})
	}
}

// SweepOnce performs a single rate-limited pass across all remembered OAuth accounts.
func (j *OutpostJanitor) SweepOnce(ctx context.Context) JanitorSweepSummary {
	var sum JanitorSweepSummary
	if j == nil || j.stopped.Load() {
		return sum
	}
	if j.cfgStore != nil && !j.cfgStore.Get().Enabled {
		return sum
	}
	j.mu.Lock()
	list := make([]JanitorAccount, 0, len(j.accounts))
	for _, acc := range j.accounts {
		list = append(list, acc)
	}
	j.mu.Unlock()

	now := j.nowFn()
	for _, acc := range list {
		if ctx.Err() != nil || j.stopped.Load() {
			break
		}
		effCfg := acc.Cfg
		if j.cfgStore != nil {
			effCfg = j.cfgStore.Get()
			if !effCfg.Enabled {
				break
			}
		}
		sum.ScannedAccounts++
		target := acc.Target
		if j.refreshTarget != nil {
			if fresh, err := j.refreshTarget(ctx, acc.AuthID, acc.AccountEpoch, acc.LineageKey, target); err == nil {
				if fresh.IsGateway {
					j.forgetAccountIfMatch(acc.AuthID, acc.AccountEpoch, acc.LineageKey)
					continue
				}
				target = fresh
				j.mu.Lock()
				if cur, ok := j.accounts[acc.AuthID]; ok && cur.AccountEpoch == acc.AccountEpoch && cur.LineageKey == acc.LineageKey {
					cur.Target = fresh
					j.accounts[acc.AuthID] = cur
				}
				j.mu.Unlock()
			} else if errors.Is(err, ErrJanitorAccountRemoved) {
				j.forgetAccountIfMatch(acc.AuthID, acc.AccountEpoch, acc.LineageKey)
				continue
			} else {
				sum.FailedAccounts++
				continue
			}
		}

		var removable []string
		nextToken := ""
		failed := false
		for page := 0; page < maxListPagesPerAccount; page++ {
			if ctx.Err() != nil || j.stopped.Load() {
				break
			}
			res, err := j.api.ListOutposts(ctx, effCfg, target, nextToken, 50)
			if err != nil {
				failed = true
				break
			}
			for _, rec := range res.Outposts {
				if IsRemovableOfflineOutpost(rec, now) {
					removable = append(removable, rec.OutpostID)
				}
			}
			if res.NextToken == "" || res.NextToken == nextToken {
				break
			}
			nextToken = res.NextToken
		}
		if failed {
			sum.FailedAccounts++
			continue
		}
		unregFailed := false
		for i, oid := range removable {
			if ctx.Err() != nil || j.stopped.Load() {
				break
			}
			if err := j.api.UnregisterOutpost(ctx, effCfg, target, oid); err != nil {
				if !unregFailed {
					unregFailed = true
					sum.FailedAccounts++
				}
				continue
			}
			sum.RemovedCount++
			if i+1 < len(removable) && j.rateLimitDelay > 0 {
				t := time.NewTimer(j.rateLimitDelay)
				select {
				case <-ctx.Done():
					t.Stop()
					return sum
				case <-j.stopCh:
					t.Stop()
					return sum
				case <-t.C:
				}
			}
		}
	}
	return sum
}

// Stop permanently halts the background janitor, cancels any in-flight HTTP sweep,
// and waits for the worker goroutine to exit.
func (j *OutpostJanitor) Stop() {
	if j == nil {
		return
	}
	j.stopOnce.Do(func() {
		j.mu.Lock()
		j.stopped.Store(true)
		j.mu.Unlock()
		close(j.stopCh)
		j.cancel()
		j.wg.Wait()
		j.mu.Lock()
		j.accounts = make(map[string]JanitorAccount)
		j.mu.Unlock()
	})
}
