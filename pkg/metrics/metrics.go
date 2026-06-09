// Package metrics exposes Prometheus collectors for the sentinel daemon.
//
// The metrics package polls existing daemon interfaces (Reconciler, Remediator,
// EventStreamer) on a tick and serves Prometheus scrapes over HTTP. It does
// not require any changes to the core daemon contracts — observability is
// bolted on as a sidecar concern.
package metrics

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/s6t6/ebpf-remediation/pkg/ebpf"
	"github.com/s6t6/ebpf-remediation/pkg/manager"
	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

// Metrics owns the prometheus collectors and the HTTP server.
//
// Counters (eventsTotal, remediations*) are updated inline via the
// manager.Observer hook to avoid the sampling loss that would happen
// if we polled the remediator's bounded RecentResults window.
//
// Gauges (drift, circuit-breaker, dropped) are polled because they
// describe instantaneous state rather than event streams.
type Metrics struct {
	registry *prometheus.Registry

	// Reconciler / drift
	driftCount      *prometheus.GaugeVec // {kind=missing|stale|modified|healthy}
	lastSyncSeconds prometheus.Gauge
	reconcilerOK    prometheus.Gauge

	// Circuit breaker
	cbState      prometheus.Gauge // 0=closed 1=half-open 2=open
	cbActionsIn  prometheus.Gauge
	cbActionsRem prometheus.Gauge
	cbSuppressed prometheus.Gauge
	cbPending    prometheus.Gauge

	// Events — push-based, incremented inline by the Observer hook.
	eventsTotal   *prometheus.CounterVec // {subsystem, type}
	eventsDropped *prometheus.GaugeVec   // {subsystem}

	// Remediation results — push-based, incremented from OnRemediation.
	remediationsExecuted   *prometheus.CounterVec // {action}
	remediationsSuppressed *prometheus.CounterVec // {action, reason}
	remediationsDryRun     *prometheus.CounterVec // {action}
	remediationsFailed     *prometheus.CounterVec // {action}
}

// New constructs a Metrics instance with all collectors registered on a new registry.
func New() *Metrics {
	reg := prometheus.NewRegistry()

	m := &Metrics{
		registry: reg,

		driftCount: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "sentinel_reconciler_drift_count",
			Help: "Number of rules in each drift category from the most recent reconciliation.",
		}, []string{"kind"}),

		lastSyncSeconds: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "sentinel_reconciler_last_sync_timestamp_seconds",
			Help: "Unix timestamp of the most recent successful reconciliation.",
		}),

		reconcilerOK: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "sentinel_reconciler_healthy",
			Help: "1 when the reconciler is running and under its consecutive-error threshold.",
		}),

		cbState: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "sentinel_circuit_breaker_state",
			Help: "Circuit breaker state. 0=closed, 1=half-open, 2=open.",
		}),

		cbActionsIn: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "sentinel_circuit_breaker_actions_in_window",
			Help: "Number of remediation actions executed in the current sliding window.",
		}),

		cbActionsRem: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "sentinel_circuit_breaker_actions_remaining",
			Help: "Remaining action budget before the circuit breaker trips.",
		}),

		cbSuppressed: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "sentinel_circuit_breaker_suppressed_total",
			Help: "Cumulative count of suppressed remediation actions (reported as gauge, value is monotonic).",
		}),

		cbPending: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "sentinel_circuit_breaker_pending_confirmations",
			Help: "Number of remediation actions awaiting operator confirmation.",
		}),

		remediationsExecuted: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "sentinel_remediations_executed_total",
			Help: "Cumulative count of executed remediation actions, by action type.",
		}, []string{"action"}),

		remediationsSuppressed: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "sentinel_remediations_suppressed_total",
			Help: "Cumulative count of suppressed remediations, by action and reason.",
		}, []string{"action", "reason"}),

		remediationsDryRun: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "sentinel_remediations_dryrun_total",
			Help: "Cumulative count of dry-run remediations, by action.",
		}, []string{"action"}),

		remediationsFailed: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "sentinel_remediations_failed_total",
			Help: "Cumulative count of remediations whose executeAction returned an error. " +
				"Label cardinality kept low (action only) — operators correlate with daemon logs for the underlying cause.",
		}, []string{"action"}),

		eventsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "sentinel_events_total",
			Help: "Cumulative kernel events received by the remediator, by subsystem and event type.",
		}, []string{"subsystem", "type"}),

		eventsDropped: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "sentinel_events_dropped",
			Help: "Cumulative ring buffer drops per subsystem (kernel-side, monotonic).",
		}, []string{"subsystem"}),
	}

	reg.MustRegister(
		m.driftCount, m.lastSyncSeconds, m.reconcilerOK,
		m.cbState, m.cbActionsIn, m.cbActionsRem, m.cbSuppressed, m.cbPending,
		m.eventsTotal, m.eventsDropped,
		m.remediationsExecuted, m.remediationsSuppressed, m.remediationsDryRun, m.remediationsFailed,
		prometheus.NewGoCollector(),
		prometheus.NewProcessCollector(prometheus.ProcessCollectorOpts{}),
	)

	return m
}

// OnEvent implements manager.Observer. Called inline from the remediator's
// hot path for every kernel event.
func (m *Metrics) OnEvent(sub rules.Subsystem, evtType ebpf.EventType) {
	m.eventsTotal.WithLabelValues(string(sub), evtType.String()).Inc()
}

// OnRemediation implements manager.Observer. Called inline after each
// circuit-breaker decision.
//
// Branch order matters: DryRun and Suppressed are mutually exclusive with
// Executed (the remediator never executes a suppressed or dry-run result).
// A result that's none of those AND has Error != nil is a failed execution
// — those used to be invisible; they now increment the failed counter so
// operators can alert on them.
func (m *Metrics) OnRemediation(r manager.RemediationResult) {
	action := string(r.ActionTaken)
	switch {
	case r.DryRun:
		m.remediationsDryRun.WithLabelValues(action).Inc()
	case r.Suppressed:
		m.remediationsSuppressed.WithLabelValues(action, r.SuppressReason).Inc()
	case r.Executed:
		m.remediationsExecuted.WithLabelValues(action).Inc()
	case r.Error != nil:
		m.remediationsFailed.WithLabelValues(action).Inc()
	}
}

// Handler returns an http.Handler that serves Prometheus scrapes.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{
		ErrorHandling: promhttp.ContinueOnError,
	})
}

// Serve runs an HTTP server exposing /metrics on addr until ctx is cancelled.
// Returns nil on clean shutdown.
func (m *Metrics) Serve(ctx context.Context, addr string) error {
	mux := http.NewServeMux()
	mux.Handle("/metrics", m.Handler())
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		slog.Info("metrics: listening", "addr", addr)
		errCh <- srv.ListenAndServe()
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
		return nil
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

// Sources bundles the read-only interfaces the metrics poller consults.
// All fields are optional — nil sources are skipped.
type Sources struct {
	Reconciler manager.Reconciler
	Remediator manager.Remediator
	Streamer   ebpf.EventStreamer
	Subsystems []rules.Subsystem
}

// Poll updates all pollable gauges and counters once. Intended to be called
// on a ticker by RunPoller, but exposed for use in tests.
func (m *Metrics) Poll(ctx context.Context, src Sources) {
	if src.Reconciler != nil {
		if report := src.Reconciler.LastReport(); report != nil {
			m.driftCount.WithLabelValues("missing").Set(float64(len(report.Missing)))
			m.driftCount.WithLabelValues("stale").Set(float64(len(report.Stale)))
			m.driftCount.WithLabelValues("modified").Set(float64(len(report.Modified)))
			m.driftCount.WithLabelValues("healthy").Set(float64(len(report.Healthy)))
			if !report.Timestamp.IsZero() {
				m.lastSyncSeconds.Set(float64(report.Timestamp.Unix()))
			}
		}
		if src.Reconciler.Healthy() {
			m.reconcilerOK.Set(1)
		} else {
			m.reconcilerOK.Set(0)
		}
	}

	if src.Remediator != nil {
		s := src.Remediator.CircuitBreakerStatus()
		m.cbState.Set(cbStateValue(s.State))
		m.cbActionsIn.Set(float64(s.ActionsInWindow))
		m.cbActionsRem.Set(float64(s.ActionsRemaining))
		m.cbSuppressed.Set(float64(s.SuppressedTotal))
		m.cbPending.Set(float64(len(src.Remediator.PendingConfirmations())))
	}

	if src.Streamer != nil {
		for _, sub := range src.Subsystems {
			n, err := src.Streamer.DroppedCount(ctx, sub)
			if err != nil {
				continue
			}
			m.eventsDropped.WithLabelValues(string(sub)).Set(float64(n))
		}
	}
}

// RunPoller calls Poll every interval until ctx is cancelled.
func (m *Metrics) RunPoller(ctx context.Context, interval time.Duration, src Sources) {
	if interval <= 0 {
		interval = 10 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.Poll(ctx, src)
		}
	}
}

func cbStateValue(state string) float64 {
	switch state {
	case "closed":
		return 0
	case "half-open":
		return 1
	case "open":
		return 2
	default:
		return -1
	}
}
