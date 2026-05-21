package daemon

import (
	"sync"
	"time"

	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

// ---------------------------------------------------------------------------
// SubsystemHealth — per-subsystem status.
// ---------------------------------------------------------------------------

// SubsystemHealth tracks the health of a single subsystem.
type SubsystemHealth struct {
	// Subsystem name.
	Name rules.Subsystem

	// Enabled is true if the kernel features were available at startup.
	Enabled bool

	// Reason explains why the subsystem is disabled (empty if enabled).
	DisabledReason string

	// ProgramsHealthy is the count of programs that are loaded AND attached.
	ProgramsHealthy int

	// ProgramsTotal is the total count of programs for this subsystem.
	ProgramsTotal int

	// LastEventTime is the most recent event received from this subsystem.
	// Zero value means no events have been received.
	LastEventTime time.Time

	// EventsDropped is the total ring buffer drops for this subsystem.
	EventsDropped uint64
}

// Healthy returns true if the subsystem is functioning normally.
func (h *SubsystemHealth) Healthy() bool {
	if !h.Enabled {
		// A disabled subsystem is not unhealthy — it's gracefully degraded.
		return true
	}
	return h.ProgramsHealthy == h.ProgramsTotal
}

// ---------------------------------------------------------------------------
// HealthReport — aggregate daemon health.
// ---------------------------------------------------------------------------

// HealthReport is the complete health status of the daemon.
// Exposed via gRPC health check and Prometheus metrics.
type HealthReport struct {
	// Overall is true when all enabled subsystems are healthy,
	// the reconciler is running, and the circuit breaker is not stuck.
	Overall bool

	// Uptime since daemon start.
	Uptime time.Duration

	// StartTime is when the daemon started.
	StartTime time.Time

	// Subsystems is per-subsystem health.
	Subsystems map[rules.Subsystem]*SubsystemHealth

	// ReconcilerHealthy is true if the reconciler hasn't exceeded
	// its max consecutive error threshold.
	ReconcilerHealthy bool

	// CircuitBreakerState is "closed", "open", or "half-open".
	CircuitBreakerState string

	// LastDriftCheck is the time of the most recent drift report.
	LastDriftCheck time.Time

	// RulesLoaded is the total number of rules currently active.
	RulesLoaded int
}

// ---------------------------------------------------------------------------
// HealthAggregator — collects health from all subsystems.
// ---------------------------------------------------------------------------

// HealthAggregator collects health information from all daemon components
// and produces a unified HealthReport. Thread-safe.
type HealthAggregator struct {
	mu        sync.RWMutex
	startTime time.Time
	subsystems map[rules.Subsystem]*SubsystemHealth
	reconcilerHealthy   bool
	circuitBreakerState string
	lastDriftCheck      time.Time
	rulesLoaded         int
}

// NewHealthAggregator creates a new aggregator. Call at daemon startup.
func NewHealthAggregator() *HealthAggregator {
	return &HealthAggregator{
		startTime:           time.Now(),
		subsystems:          make(map[rules.Subsystem]*SubsystemHealth),
		reconcilerHealthy:   true,
		circuitBreakerState: "closed",
	}
}

// SetSubsystemHealth updates the health status for a subsystem.
func (h *HealthAggregator) SetSubsystemHealth(health *SubsystemHealth) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.subsystems[health.Name] = health
}

// SetReconcilerHealthy updates the reconciler health flag.
func (h *HealthAggregator) SetReconcilerHealthy(healthy bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.reconcilerHealthy = healthy
}

// SetCircuitBreakerState updates the circuit breaker state string.
func (h *HealthAggregator) SetCircuitBreakerState(state string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.circuitBreakerState = state
}

// SetLastDriftCheck records when the most recent drift check completed.
func (h *HealthAggregator) SetLastDriftCheck(t time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.lastDriftCheck = t
}

// SetRulesLoaded updates the total active rule count.
func (h *HealthAggregator) SetRulesLoaded(count int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.rulesLoaded = count
}

// Report generates the current HealthReport.
func (h *HealthAggregator) Report() *HealthReport {
	h.mu.RLock()
	defer h.mu.RUnlock()

	report := &HealthReport{
		Uptime:              time.Since(h.startTime),
		StartTime:           h.startTime,
		Subsystems:          make(map[rules.Subsystem]*SubsystemHealth, len(h.subsystems)),
		ReconcilerHealthy:   h.reconcilerHealthy,
		CircuitBreakerState: h.circuitBreakerState,
		LastDriftCheck:      h.lastDriftCheck,
		RulesLoaded:         h.rulesLoaded,
	}

	// Deep copy subsystem health
	allHealthy := true
	for name, sub := range h.subsystems {
		copied := *sub
		report.Subsystems[name] = &copied
		if !copied.Healthy() {
			allHealthy = false
		}
	}

	report.Overall = allHealthy &&
		h.reconcilerHealthy &&
		h.circuitBreakerState != "open"

	return report
}