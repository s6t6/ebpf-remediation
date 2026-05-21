package manager

import (
	"context"
	"fmt"
	"time"

	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

// ---------------------------------------------------------------------------
// DriftReport — delta between desired state and actual kernel state.
// ---------------------------------------------------------------------------

// DriftReport describes the difference between what YAML says the kernel
// maps should contain (desired) and what the maps actually contain (actual).
//
// The reconciler produces a DriftReport before deciding what to do.
// If InSync is true, no action is needed. Otherwise, the reconciler
// calls the injector to converge actual state to desired state.
type DriftReport struct {
	// Timestamp is when this report was generated.
	Timestamp time.Time

	// Missing contains rule IDs that exist in YAML but not in the maps.
	// These rules need to be compiled and injected.
	Missing []string

	// Stale contains rule IDs that exist in the maps but not in YAML.
	// These entries need to be deleted from the maps.
	Stale []string

	// Modified contains rule IDs present in both but with different
	// compiled IR. The map entries need to be updated.
	Modified []string

	// Healthy contains rule IDs that are in sync — present in both
	// YAML and maps with identical IR.
	Healthy []string

	// InSync is true only when Missing, Stale, and Modified are all empty.
	InSync bool

	// BySubsystem breaks down drift per subsystem for targeted logging.
	BySubsystem map[rules.Subsystem]SubsystemDrift
}

// SubsystemDrift is the per-subsystem breakdown within a DriftReport.
type SubsystemDrift struct {
	Missing  int
	Stale    int
	Modified int
	Healthy  int
}

// TotalDrift returns the total number of rules that need action.
func (d *DriftReport) TotalDrift() int {
	return len(d.Missing) + len(d.Stale) + len(d.Modified)
}

// Summary returns a one-line human-readable summary.
func (d *DriftReport) Summary() string {
	if d.InSync {
		return fmt.Sprintf("[%s] in sync: %d rules healthy",
			d.Timestamp.Format(time.RFC3339), len(d.Healthy))
	}
	return fmt.Sprintf("[%s] drift detected: %d missing, %d stale, %d modified, %d healthy",
		d.Timestamp.Format(time.RFC3339),
		len(d.Missing), len(d.Stale), len(d.Modified), len(d.Healthy))
}

// NewInSyncReport creates a DriftReport indicating perfect sync.
func NewInSyncReport(healthyIDs []string) *DriftReport {
	return &DriftReport{
		Timestamp: time.Now(),
		Healthy:   healthyIDs,
		InSync:    true,
	}
}

// ---------------------------------------------------------------------------
// ReconcileConfig — tunable parameters for the reconciliation loop.
// ---------------------------------------------------------------------------

// ReconcileConfig controls the reconciler's behaviour.
type ReconcileConfig struct {
	// RuleDirectory is the root path containing YAML rule files.
	// Subdirectories: network/, filesystem/, process/
	RuleDirectory string

	// FullSyncInterval is how often the ticker-based full reconciliation runs.
	// This catches any drift that fsnotify missed. Default: 30s.
	FullSyncInterval time.Duration

	// WatchDebounce is how long to wait after a filesystem change before
	// triggering a reconciliation. Prevents thrashing when an editor
	// writes multiple files in quick succession. Default: 500ms.
	WatchDebounce time.Duration

	// MaxConsecutiveErrors is how many full sync failures in a row before
	// the reconciler enters a degraded backoff state. Default: 5.
	MaxConsecutiveErrors int
}

// Validate checks config fields and applies defaults.
func (c *ReconcileConfig) Validate() error {
	if c.RuleDirectory == "" {
		return fmt.Errorf("reconcile config: rule_directory must not be empty")
	}
	if c.FullSyncInterval <= 0 {
		c.FullSyncInterval = 30 * time.Second
	}
	if c.WatchDebounce <= 0 {
		c.WatchDebounce = 500 * time.Millisecond
	}
	if c.MaxConsecutiveErrors <= 0 {
		c.MaxConsecutiveErrors = 5
	}
	return nil
}

// ---------------------------------------------------------------------------
// Reconciler — the main control loop.
// ---------------------------------------------------------------------------

// Reconciler keeps kernel map state synchronised with YAML rule definitions.
//
// It operates two convergence paths simultaneously:
//
//   1. Event-driven (fsnotify):
//      - RuleParser.Watch() emits WatchEvents when files change
//      - Reconciler debounces rapid changes (WatchDebounce)
//      - Incremental: only re-parses and recompiles the changed file
//      - Calls MapInjector.ApplyAtomic() if policy maps changed
//
//   2. Periodic (ticker):
//      - Every FullSyncInterval, performs a full reconciliation
//      - Parses ALL rules from disk
//      - Compiles ALL rules to IR
//      - Takes a Snapshot of current map state
//      - Compares IR vs snapshot to produce a DriftReport
//      - Applies corrections to converge
//
// The periodic path catches drift that fsnotify misses:
//   - Files moved from outside the watched directory
//   - inotify event queue overflow under heavy filesystem activity
//   - Map state modified by an external tool (bpftool, etc.)
//   - Clock drift or race conditions in the incremental path
//
// Error handling:
//   - Individual rule failures do NOT prevent other rules from syncing
//   - Consecutive full sync failures trigger exponential backoff
//   - After MaxConsecutiveErrors, the reconciler enters degraded mode
//     and emits a health check failure (but does not stop)
type Reconciler interface {
	// Start begins the reconciliation loop. Blocks until ctx is cancelled
	// or Stop() is called. Returns the reason for termination.
	Start(ctx context.Context) error

	// Stop gracefully shuts down the reconciler. Waits for any in-progress
	// reconciliation to complete before returning.
	Stop(ctx context.Context) error

	// ForceSync triggers an immediate full reconciliation outside the
	// normal tick schedule. Returns the DriftReport describing what
	// was found and fixed. Used by gRPC API for manual override.
	ForceSync(ctx context.Context) (*DriftReport, error)

	// DriftCheck performs a read-only comparison without making changes.
	// Used for health checks and Prometheus metrics.
	DriftCheck(ctx context.Context) (*DriftReport, error)

	// LastReport returns the most recent DriftReport. Returns nil if
	// no reconciliation has run yet.
	LastReport() *DriftReport

	// Healthy returns true if the reconciler is running and has not
	// exceeded MaxConsecutiveErrors.
	Healthy() bool
}