package manager

import (
	"context"
	"fmt"
	"time"

	"github.com/s6t6/ebpf-remediation/pkg/ebpf"
	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

// ---------------------------------------------------------------------------
// RemediationAction — the type of automated response.
// ---------------------------------------------------------------------------

// RemediationAction enumerates the types of automated responses the
// remediation engine can take. Each maps to a specific subsystem operation.
type RemediationAction string

const (
	// Safe to automate (SafetyReversible)
	ActionBlockSource    RemediationAction = "block_source"        // Add IP to blocklist map
	ActionThrottleSource RemediationAction = "throttle_source"     // Tighten rate limit for source
	ActionDenyOperation  RemediationAction = "deny_operation"      // Already denied by kernel, log it
	ActionSuspendProcess RemediationAction = "suspend_process"     // SIGSTOP via map flag
	ActionAlertOnly      RemediationAction = "alert_only"          // Log + metrics, no enforcement

	// Requires confirmation (SafetyConfirmable)
	ActionKillProcess RemediationAction = "kill_process" // SIGKILL via map flag

	// Manual only (SafetyManual)
	ActionRestoreFile    RemediationAction = "restore_file"     // Restore from snapshot
	ActionKillContainer  RemediationAction = "kill_container"   // Kill via container runtime
	ActionIsolateHost    RemediationAction = "isolate_host"     // Network isolation
)

// RemediationActionSafety classifies each action for circuit breaker decisions.
var RemediationActionSafety = map[RemediationAction]rules.SafetyLevel{
	ActionBlockSource:    rules.SafetyReversible,
	ActionThrottleSource: rules.SafetyReversible,
	ActionDenyOperation:  rules.SafetyReversible,
	ActionSuspendProcess: rules.SafetyReversible,
	ActionAlertOnly:      rules.SafetyReversible,
	ActionKillProcess:    rules.SafetyConfirmable,
	ActionRestoreFile:    rules.SafetyManual,
	ActionKillContainer:  rules.SafetyManual,
	ActionIsolateHost:    rules.SafetyManual,
}

// ---------------------------------------------------------------------------
// RemediationEvent — an inbound event requiring automated response.
// ---------------------------------------------------------------------------

// RemediationEvent wraps a kernel event with the context the remediator
// needs to decide what action to take and whether it's safe to proceed.
type RemediationEvent struct {
	// KernelEvent is the raw event from the ring buffer.
	KernelEvent ebpf.Event

	// MatchedRuleID is the rule whose policy triggered this event.
	// May be empty if the event is purely behavioural (e.g., ransomware
	// detection from write pattern analysis, not a specific rule match).
	MatchedRuleID string

	// SuggestedAction is what the event handler thinks should happen.
	// The circuit breaker may override this (e.g., downgrade kill → alert).
	SuggestedAction RemediationAction

	// Source identifies the entity being remediated.
	// For network: source IP string. For process: PID string. For FS: path.
	Source string
}

// ---------------------------------------------------------------------------
// RemediationResult — outcome of an attempted remediation.
// ---------------------------------------------------------------------------

// RemediationResult records what the remediator actually did (or didn't do)
// in response to an event. Stored for audit trail and fed to Prometheus.
type RemediationResult struct {
	// Event is the trigger.
	Event RemediationEvent

	// Executed is true if the action was actually performed.
	// False if the circuit breaker suppressed it, or dry-run mode is on.
	Executed bool

	// ActionTaken is what was actually done. May differ from SuggestedAction
	// if the circuit breaker downgraded the action.
	ActionTaken RemediationAction

	// Suppressed is true if the circuit breaker blocked the action.
	Suppressed bool

	// SuppressReason explains why the circuit breaker blocked it.
	// Empty if not suppressed.
	SuppressReason string

	// DryRun is true if the action was computed but not executed because
	// the rule or global config has dry_run enabled.
	DryRun bool

	// Timestamp is when the remediation decision was made.
	Timestamp time.Time

	// Duration is how long the remediation took (including map writes).
	Duration time.Duration

	// Error is non-nil if the action was attempted but failed.
	Error error
}

// ---------------------------------------------------------------------------
// CircuitBreakerConfig — prevents remediation feedback loops.
// ---------------------------------------------------------------------------

// CircuitBreakerConfig controls the safeguards that prevent the
// auto-remediation loop from cascading.
//
// The feedback loop risk:
//   Kernel event → RingBuf → Daemon → Remediate → Map update → Kernel →
//   New event from remediation → RingBuf → Daemon → Remediate → ...
//
// Without a circuit breaker, a DDoS generating 1M events/sec would
// cause 1M map writes/sec, overwhelming the daemon and the maps.
type CircuitBreakerConfig struct {
	// MaxActionsPerWindow caps total remediation actions in a time window.
	// After this limit, ALL actions are suppressed until the window resets.
	// Default: 100 actions per window.
	MaxActionsPerWindow int

	// WindowDuration is the sliding window for MaxActionsPerWindow.
	// Default: 60 seconds.
	WindowDuration time.Duration

	// CooldownPeriod is enforced after a burst. When MaxActionsPerWindow
	// is hit, the circuit breaker suppresses everything for this duration
	// before allowing actions again. Default: 30 seconds.
	CooldownPeriod time.Duration

	// DeduplicationWindow prevents the same (source, action) pair from
	// being executed twice within this window. Prevents redundant work.
	// Example: blocking the same IP 1000 times in a second.
	// Default: 10 seconds.
	DeduplicationWindow time.Duration

	// DryRunMode overrides ALL rule-level dry_run settings.
	// When true globally, no remediation action is ever executed.
	// Used during initial deployment to validate detection logic.
	DryRunMode bool

	// ConfirmableActionDefault controls what happens to SafetyConfirmable
	// actions (like SIGKILL) when the rule doesn't explicitly set
	// require_confirmation. True = require confirmation. False = auto-execute.
	// Default: true (safe by default).
	ConfirmableActionDefault bool
}

// Validate checks config and applies defaults.
func (c *CircuitBreakerConfig) Validate() error {
	if c.MaxActionsPerWindow <= 0 {
		c.MaxActionsPerWindow = 100
	}
	if c.WindowDuration <= 0 {
		c.WindowDuration = 60 * time.Second
	}
	if c.CooldownPeriod <= 0 {
		c.CooldownPeriod = 30 * time.Second
	}
	if c.DeduplicationWindow <= 0 {
		c.DeduplicationWindow = 10 * time.Second
	}
	return nil
}

// ---------------------------------------------------------------------------
// CircuitBreakerStatus — runtime state of the circuit breaker.
// ---------------------------------------------------------------------------

// CircuitBreakerStatus reports the current state of the circuit breaker.
// Exposed via gRPC API and Prometheus metrics.
type CircuitBreakerStatus struct {
	// State is "closed" (normal), "open" (suppressing), or "half-open" (testing).
	State string

	// ActionsInWindow is how many actions have fired in the current window.
	ActionsInWindow int

	// ActionsRemaining is how many more actions are allowed before tripping.
	ActionsRemaining int

	// SuppressedTotal is the lifetime count of suppressed actions.
	SuppressedTotal uint64

	// CooldownEnds is when the current cooldown expires. Zero if not cooling.
	CooldownEnds time.Time

	// DeduplicationEntries is how many (source, action) pairs are tracked.
	DeduplicationEntries int
}

// IsOpen returns true if the circuit breaker is currently suppressing actions.
func (s *CircuitBreakerStatus) IsOpen() bool {
	return s.State == "open"
}

// ---------------------------------------------------------------------------
// Remediator — the auto-remediation engine.
// ---------------------------------------------------------------------------

// Remediator is the automated response engine that subscribes to kernel
// events from the EventStreamer and executes remediation actions through
// the MapInjector.
//
// Event flow:
//
//   EventStreamer.Subscribe() → per-subsystem channels
//       ↓
//   Event handlers (one per subsystem) classify the event and produce
//   a RemediationEvent with a SuggestedAction
//       ↓
//   Circuit breaker evaluates:
//     1. Is this a duplicate? (deduplication window)
//     2. Are we over the rate limit? (max actions per window)
//     3. Are we in cooldown? (post-burst suppression)
//     4. Is this action SafetyManual? (reject unless explicitly opted in)
//     5. Is this action SafetyConfirmable? (check rule's require_confirmation)
//     6. Is dry-run mode active? (log but don't execute)
//       ↓
//   If approved: execute the action (map write, signal, etc.)
//   Always: produce a RemediationResult for audit trail + metrics
//
// The remediator NEVER modifies YAML rule files. It only writes to
// runtime state maps (blocklists, rate limit overrides). The reconciler
// is unaware of these writes — they live in state maps, not policy maps.
// On daemon restart, runtime remediations are lost. This is intentional:
// automated remediations are ephemeral; persistent policy changes require
// a human to edit YAML.
type Remediator interface {
	// Start begins listening to all EventStreamer channels and processing
	// events. Blocks until ctx is cancelled or Stop() is called.
	Start(ctx context.Context) error

	// Stop gracefully shuts down. Drains in-flight events and waits for
	// pending actions to complete before returning.
	Stop(ctx context.Context) error

	// CircuitBreakerStatus returns the current state of the circuit breaker.
	CircuitBreakerStatus() CircuitBreakerStatus

	// RecentResults returns the last N remediation results for audit.
	// Used by gRPC API and dashboard.
	RecentResults(limit int) []RemediationResult

	// PendingConfirmations returns actions waiting for human approval.
	// Only populated when SafetyConfirmable actions have
	// require_confirmation: true.
	PendingConfirmations() []RemediationEvent

	// Confirm approves a pending action. The operator identifies the
	// event by source + action. Returns the result of executing it.
	Confirm(ctx context.Context, source string, action RemediationAction) (*RemediationResult, error)

	// Reject dismisses a pending action without executing it.
	Reject(ctx context.Context, source string, action RemediationAction) error

	// Healthy returns true if the remediator is running and the circuit
	// breaker is not stuck in open state.
	Healthy() bool
}

// ---------------------------------------------------------------------------
// Convenience: dedup key generation.
// ---------------------------------------------------------------------------

// DedupKey generates a unique key for deduplication from source + action.
func DedupKey(source string, action RemediationAction) string {
	return fmt.Sprintf("%s::%s", source, action)
}