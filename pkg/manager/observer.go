package manager

import (
	"github.com/s6t6/ebpf-remediation/pkg/ebpf"
	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

// Observer is the push-based hook the Remediator calls inline as events
// and remediation results flow through. It exists so that observability
// concerns (Prometheus, tracing, audit log shipping) can be plugged in
// without coupling the manager package to any specific implementation.
//
// All methods MUST be cheap and non-blocking — they run on the remediator's
// hot path. Implementations should defer expensive work (network I/O,
// disk writes) to background goroutines.
//
// A nil Observer is valid and means "no observation." The remediator
// guards each call with a nil check.
type Observer interface {
	// OnEvent fires once for every kernel event the remediator receives,
	// before any classification or circuit-breaker decision. Use this
	// for raw event-rate metrics.
	OnEvent(subsystem rules.Subsystem, evtType ebpf.EventType)

	// OnRemediation fires once per RemediationResult — after the circuit
	// breaker has made its decision. Use this for action-outcome metrics
	// and audit-log shipping.
	OnRemediation(result RemediationResult)
}

// NoopObserver discards all observations. Useful as a default and in tests.
type NoopObserver struct{}

func (NoopObserver) OnEvent(rules.Subsystem, ebpf.EventType) {}
func (NoopObserver) OnRemediation(RemediationResult)         {}
