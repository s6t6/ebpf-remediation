package manager

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/s6t6/ebpf-remediation/pkg/compiler"
	"github.com/s6t6/ebpf-remediation/pkg/ebpf"
	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

// defaultReconciler implements Reconciler.
// It runs two convergence paths concurrently:
//   - fsnotify (event-driven): debounced file-change triggers
//   - ticker (periodic): full drift check every FullSyncInterval
//
// In addition, an optional PathWatcher monitors the protected file
// paths themselves so that a file replacement (e.g. apt upgrade of
// /bin/bash) triggers a fast reconcile instead of waiting up to one
// FullSyncInterval for the next tick.
type defaultReconciler struct {
	cfg         ReconcileConfig
	parser      compiler.RuleParser
	engine      compiler.Engine
	injector    ebpf.MapInjector
	pathWatcher compiler.PathWatcher // never nil; defaults to NoopPathWatcher

	mu           sync.RWMutex
	lastReport   *DriftReport
	consecErrors int
	running      bool

	stopOnce sync.Once
	stopCh   chan struct{}
	doneCh   chan struct{}
	forceCh  chan chan *syncResult
}

type syncResult struct {
	report *DriftReport
	err    error
}

// NewReconciler creates a Reconciler that keeps kernel map state in sync with
// YAML rule definitions on disk.
//
// pathWatcher may be nil — the reconciler substitutes a no-op watcher
// in that case, which preserves the older behaviour (file replacement
// is only detected on the next FullSyncInterval tick). Existing
// callers that don't pass one get correctness, just slower detection.
func NewReconciler(
	cfg ReconcileConfig,
	parser compiler.RuleParser,
	engine compiler.Engine,
	injector ebpf.MapInjector,
	pathWatcher compiler.PathWatcher,
) (Reconciler, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if pathWatcher == nil {
		pathWatcher = compiler.NewNoopPathWatcher()
	}
	return &defaultReconciler{
		cfg:         cfg,
		parser:      parser,
		engine:      engine,
		injector:    injector,
		pathWatcher: pathWatcher,
		stopCh:      make(chan struct{}),
		doneCh:      make(chan struct{}),
		forceCh:     make(chan chan *syncResult, 1),
	}, nil
}

// Start runs the reconciliation loop until ctx is cancelled or Stop is called.
func (r *defaultReconciler) Start(ctx context.Context) error {
	r.mu.Lock()
	r.running = true
	r.mu.Unlock()

	defer func() {
		r.mu.Lock()
		r.running = false
		r.mu.Unlock()
		close(r.doneCh)
	}()

	watchCh, err := r.parser.Watch(ctx, r.cfg.RuleDirectory)
	if err != nil {
		return fmt.Errorf("reconciler: start watch: %w", err)
	}

	// Start the path watcher. Failures are logged and downgraded to
	// no-op — slower detection is still correct (the ticker catches up).
	if err := r.pathWatcher.Start(ctx); err != nil {
		slog.Warn("reconciler: path watcher start failed; falling back to ticker-only detection", "err", err)
	}
	pathCh := r.pathWatcher.Events()

	// Initial full sync on startup. doFullSync also calls UpdatePaths
	// on the path watcher so the initial rule set is being monitored.
	r.runFullSync(ctx)

	ticker := time.NewTicker(r.cfg.FullSyncInterval)
	defer ticker.Stop()

	var debounceTimer *time.Timer
	var debounceCh <-chan time.Time

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()

		case <-r.stopCh:
			return nil

		case respCh := <-r.forceCh:
			report, syncErr := r.doFullSync(ctx)
			respCh <- &syncResult{report: report, err: syncErr}

		case <-ticker.C:
			r.runFullSync(ctx)

		case _, ok := <-watchCh:
			if !ok {
				watchCh = nil
				continue
			}
			// Debounce: reset timer on every incoming change event.
			if debounceTimer != nil {
				debounceTimer.Stop()
			}
			debounceTimer = time.NewTimer(r.cfg.WatchDebounce)
			debounceCh = debounceTimer.C

		case _, ok := <-pathCh:
			if !ok {
				pathCh = nil
				continue
			}
			// Same debounce as rule-file changes — both feed the same
			// trigger because both represent "the policy desired state
			// may have changed, recompile and reconcile".
			if debounceTimer != nil {
				debounceTimer.Stop()
			}
			debounceTimer = time.NewTimer(r.cfg.WatchDebounce)
			debounceCh = debounceTimer.C
			slog.Debug("reconciler: protected path changed, scheduling sync")

		case <-debounceCh:
			debounceCh = nil
			r.runFullSync(ctx)
		}
	}
}

func (r *defaultReconciler) runFullSync(ctx context.Context) {
	_, err := r.doFullSync(ctx)
	r.mu.Lock()
	if err != nil {
		r.consecErrors++
		consec := r.consecErrors
		r.mu.Unlock()
		slog.Warn("reconciler: full sync failed",
			"err", err,
			"consecutive_errors", consec,
			"max_consecutive_errors", r.cfg.MaxConsecutiveErrors,
		)
		return
	}
	r.consecErrors = 0
	r.mu.Unlock()
}

// computeDrift parses rules, compiles to IR, snapshots maps, and computes
// what's missing, stale, and modified. Does NOT apply any changes.
//
// Returns the report and the exact set of IR entries that must be injected to
// converge (the missing entries plus the value-changed entries). The inject
// set is computed here, at (map, key) granularity, because this is the only
// place that holds both desired and actual state. Earlier the convergence
// step re-derived what to inject by matching report.Missing (a list of rule
// IDs) back against the desired set and stopping at the first match per rule —
// which silently dropped every entry after the first for any rule that expands
// to multiple map entries (e.g. a rate-limited network rule seeds both
// net_ingress_v4 and xdp_rate_state under one rule ID). The straggler stayed
// perpetually missing.
func (r *defaultReconciler) computeDrift(ctx context.Context) (*DriftReport, []rules.IR, error) {
	parsed, _ := r.parser.Parse(ctx, r.cfg.RuleDirectory)

	// Drop rules whose subsystem isn't enabled — otherwise the engine
	// compiles them to IR for maps that aren't pinned, ApplyAtomic fails
	// on the first such map, and rolls back every other write too.
	parsed = r.filterByEnabledSubsystem(parsed)

	// Refresh the protected-path watch set. The reconciler is the only
	// place that knows the current canonical list of paths to monitor
	// (it comes out of the same Parse step we just did). Updating here
	// keeps the watcher in sync with rule additions/removals on every
	// reconcile cycle — including the initial sync.
	r.refreshPathWatcher(parsed)

	irs, _ := r.engine.Process(ctx, parsed)

	// Build desired state: mapName+key → IR (keyed for comparison).
	desired := make(map[string]rules.IR, len(irs))
	for _, ir := range irs {
		desired[mapEntryKey(ir.MapName, ir.Key)] = ir
	}

	// Snapshot current map state. PolicyMaps (if configured) is the
	// authoritative list — runtime state maps written by the remediator
	// MUST NOT appear here, otherwise the reconciler would treat the
	// remediator's writes as stale and delete them. Empty PolicyMaps
	// preserves the older behaviour (iterate every open map) so tests
	// without explicit configuration still work.
	mapsToScan := r.cfg.PolicyMaps
	if len(mapsToScan) == 0 {
		var err error
		mapsToScan, err = r.injector.MapNames(ctx)
		if err != nil {
			return nil, nil, fmt.Errorf("compute drift: list maps: %w", err)
		}
	}

	actual := make(map[string]rules.IR)
	for _, mapName := range mapsToScan {
		snaps, err := r.injector.Snapshot(ctx, mapName)
		if err != nil {
			continue // best-effort: map may not be pinned yet
		}
		for _, ir := range snaps {
			actual[mapEntryKey(ir.MapName, ir.Key)] = ir
		}
	}

	report := &DriftReport{
		Timestamp:   time.Now(),
		BySubsystem: make(map[rules.Subsystem]SubsystemDrift),
	}

	// Pre-compute the set of map names for which value-equality is skipped.
	// xdp_rate_state lives here because the kernel mutates the rate-state
	// value in place — every reconcile cycle would otherwise see "modified"
	// and overwrite the running counter back to zero.
	additive := make(map[string]bool, len(r.cfg.AdditiveMaps))
	for _, m := range r.cfg.AdditiveMaps {
		additive[m] = true
	}

	// Desired vs actual. toInject collects the precise entries to write —
	// one per drifted (map, key), never per rule ID — so a rule that expands
	// to several map entries converges all of them in a single cycle.
	var toInject []rules.IR
	for k, dIR := range desired {
		aIR, exists := actual[k]
		switch {
		case !exists:
			// Absent from the kernel — inject it. This covers additive maps
			// too: a missing xdp_rate_state seed SHOULD be written. Only an
			// already-present additive entry is left alone (the default arm),
			// which is what protects the kernel's live counter.
			report.Missing = append(report.Missing, dIR.SourceRuleID)
			toInject = append(toInject, dIR)
		case !additive[dIR.MapName] && !bytes.Equal(dIR.Value, aIR.Value):
			report.Modified = append(report.Modified, dIR.SourceRuleID)
			toInject = append(toInject, dIR)
		default:
			report.Healthy = append(report.Healthy, dIR.SourceRuleID)
		}
	}

	// Entries in actual but not in desired are stale.
	for k := range actual {
		if _, ok := desired[k]; !ok {
			report.Stale = append(report.Stale, k)
		}
	}

	report.InSync = len(report.Missing) == 0 &&
		len(report.Stale) == 0 &&
		len(report.Modified) == 0

	return report, toInject, nil
}

// doFullSync computes drift and applies corrections to converge.
// Returns an error if the injector fails to apply or delete — silent failure
// here was the bug that let the daemon report "in sync" while no rules
// ever reached the kernel.
func (r *defaultReconciler) doFullSync(ctx context.Context) (*DriftReport, error) {
	report, toInject, err := r.computeDrift(ctx)
	if err != nil {
		return nil, err
	}

	if !report.InSync {
		// Operator-visible log of what the reconciler is about to do. The
		// counts are precise; per-rule detail is in the report's slices
		// (available via /metrics labels and a debug log below).
		slog.Info("reconciler: converging drift",
			"missing", len(report.Missing),
			"modified", len(report.Modified),
			"stale", len(report.Stale),
		)

		// toInject is the exact set of drifted (map, key) entries computed
		// during drift detection — missing entries plus value-changed
		// non-additive entries. No per-rule-ID lookup here, so multi-entry
		// rules converge fully in one cycle.
		if len(toInject) > 0 {
			if err := r.injector.ApplyAtomic(ctx, toInject); err != nil {
				r.mu.Lock()
				r.lastReport = report
				r.mu.Unlock()
				return report, fmt.Errorf("apply atomic: %w", err)
			}
			slog.Debug("reconciler: applied entries", "count", len(toInject))
		}

		// Delete stale entries (stored as "mapName:key" in report.Stale).
		staleByMap := make(map[string][][]byte)
		for _, staleKey := range report.Stale {
			mapName, rawKey := splitMapEntryKey(staleKey)
			if mapName != "" {
				staleByMap[mapName] = append(staleByMap[mapName], rawKey)
			}
		}
		for mapName, keys := range staleByMap {
			if err := r.injector.Delete(ctx, mapName, keys); err != nil {
				r.mu.Lock()
				r.lastReport = report
				r.mu.Unlock()
				return report, fmt.Errorf("delete stale entries in %q: %w", mapName, err)
			}
			slog.Debug("reconciler: deleted stale entries", "map", mapName, "count", len(keys))
		}
	}

	r.mu.Lock()
	r.lastReport = report
	r.mu.Unlock()

	return report, nil
}

func (r *defaultReconciler) Stop(ctx context.Context) error {
	r.stopOnce.Do(func() {
		close(r.stopCh)
		// Best-effort close of the path watcher. Failure here would only
		// leak an inotify fd until process exit, so we just log.
		if err := r.pathWatcher.Close(); err != nil {
			slog.Warn("reconciler: path watcher close", "err", err)
		}
	})
	select {
	case <-r.doneCh:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// refreshPathWatcher pushes the current set of protected paths into
// the PathWatcher. Called from computeDrift after Parse so the watch
// set always matches the live rule set. Errors are logged but never
// returned — the ticker-driven sync will eventually catch missed
// updates, so a transient watcher failure shouldn't fail reconciliation.
func (r *defaultReconciler) refreshPathWatcher(parsed []rules.Rule) {
	paths := make([]interface{ WatchedPath() string }, 0, len(parsed))
	for _, ru := range parsed {
		if wp, ok := ru.(interface{ WatchedPath() string }); ok {
			paths = append(paths, wp)
		}
	}
	if err := r.pathWatcher.UpdatePaths(compiler.PathsFromRules(paths)); err != nil {
		slog.Warn("reconciler: path watcher UpdatePaths", "err", err)
	}
}

func (r *defaultReconciler) ForceSync(ctx context.Context) (*DriftReport, error) {
	respCh := make(chan *syncResult, 1)
	select {
	case r.forceCh <- respCh:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	select {
	case res := <-respCh:
		return res.report, res.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (r *defaultReconciler) DriftCheck(ctx context.Context) (*DriftReport, error) {
	report, _, err := r.computeDrift(ctx)
	return report, err
}

func (r *defaultReconciler) LastReport() *DriftReport {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.lastReport
}

func (r *defaultReconciler) Healthy() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.running && r.consecErrors < r.cfg.MaxConsecutiveErrors
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// filterByEnabledSubsystem drops rules whose Subsystem() isn't in the
// reconciler's enabled list. An empty enabled list means "accept all".
func (r *defaultReconciler) filterByEnabledSubsystem(in []rules.Rule) []rules.Rule {
	if len(r.cfg.EnabledSubsystems) == 0 {
		return in
	}
	enabled := make(map[rules.Subsystem]bool, len(r.cfg.EnabledSubsystems))
	for _, s := range r.cfg.EnabledSubsystems {
		enabled[s] = true
	}
	out := in[:0]
	for _, rule := range in {
		if enabled[rule.Subsystem()] {
			out = append(out, rule)
		}
	}
	return out
}

// mapEntryKey builds a unique string key from a map name and raw entry key.
// Format: "<mapName>\x00<key bytes>" — the null byte is safe since map names
// are printable ASCII and the key bytes are arbitrary.
func mapEntryKey(mapName string, key []byte) string {
	return mapName + "\x00" + string(key)
}

// splitMapEntryKey is the inverse of mapEntryKey.
func splitMapEntryKey(s string) (mapName string, key []byte) {
	for i := 0; i < len(s); i++ {
		if s[i] == 0 {
			return s[:i], []byte(s[i+1:])
		}
	}
	return s, nil
}
