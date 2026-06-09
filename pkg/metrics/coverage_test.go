package metrics

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/s6t6/ebpf-remediation/pkg/ebpf"
	"github.com/s6t6/ebpf-remediation/pkg/manager"
	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

// ===========================================================================
// cbStateValue — pure function, every branch
// ===========================================================================

func TestCBStateValueAllBranches(t *testing.T) {
	cases := map[string]float64{
		"closed":    0,
		"half-open": 1,
		"open":      2,
		"weird":     -1,
		"":          -1,
	}
	for state, want := range cases {
		if got := cbStateValue(state); got != want {
			t.Errorf("cbStateValue(%q): got %v, want %v", state, got, want)
		}
	}
}

// ===========================================================================
// Poll — every Sources field non-nil + every field nil branch
// ===========================================================================

type pollReconciler struct {
	report *manager.DriftReport
	healthy bool
}

func (r *pollReconciler) Start(context.Context) error            { return nil }
func (r *pollReconciler) Stop(context.Context) error             { return nil }
func (r *pollReconciler) ForceSync(context.Context) (*manager.DriftReport, error) { return nil, nil }
func (r *pollReconciler) DriftCheck(context.Context) (*manager.DriftReport, error) { return nil, nil }
func (r *pollReconciler) LastReport() *manager.DriftReport       { return r.report }
func (r *pollReconciler) Healthy() bool                          { return r.healthy }

type pollRemediator struct {
	status  manager.CircuitBreakerStatus
	pending []manager.RemediationEvent
}

func (r *pollRemediator) Start(context.Context) error            { return nil }
func (r *pollRemediator) Stop(context.Context) error             { return nil }
func (r *pollRemediator) CircuitBreakerStatus() manager.CircuitBreakerStatus { return r.status }
func (r *pollRemediator) RecentResults(int) []manager.RemediationResult      { return nil }
func (r *pollRemediator) PendingConfirmations() []manager.RemediationEvent   { return r.pending }
func (r *pollRemediator) Confirm(context.Context, string, manager.RemediationAction) (*manager.RemediationResult, error) {
	return nil, nil
}
func (r *pollRemediator) Reject(context.Context, string, manager.RemediationAction) error {
	return nil
}
func (r *pollRemediator) Healthy() bool { return true }

type pollStreamer struct {
	drops    uint64
	dropsErr error
}

func (s *pollStreamer) Subscribe(ctx context.Context, _ rules.Subsystem) (<-chan ebpf.Event, error) {
	ch := make(chan ebpf.Event)
	go func() { <-ctx.Done(); close(ch) }()
	return ch, nil
}
func (s *pollStreamer) DroppedCount(context.Context, rules.Subsystem) (uint64, error) {
	return s.drops, s.dropsErr
}
func (s *pollStreamer) ActiveSubscribers(context.Context) map[rules.Subsystem]int { return nil }
func (s *pollStreamer) Close() error                                              { return nil }

func TestPollUpdatesAllGauges(t *testing.T) {
	m := New()
	src := Sources{
		Reconciler: &pollReconciler{
			report: &manager.DriftReport{
				Timestamp: time.Now(),
				Missing:   []string{"a", "b"},
				Stale:     []string{"c"},
				Modified:  []string{"d"},
				Healthy:   []string{"e", "f", "g"},
			},
			healthy: true,
		},
		Remediator: &pollRemediator{
			status: manager.CircuitBreakerStatus{
				State:            "open",
				ActionsInWindow:  10,
				ActionsRemaining: 0,
				SuppressedTotal:  42,
			},
			pending: []manager.RemediationEvent{{Source: "x"}, {Source: "y"}},
		},
		Streamer:   &pollStreamer{drops: 7},
		Subsystems: []rules.Subsystem{rules.SubsystemNetwork},
	}

	m.Poll(context.Background(), src)

	body := scrapeBody(t, m)
	for _, want := range []string{
		`sentinel_reconciler_drift_count{kind="missing"} 2`,
		`sentinel_reconciler_drift_count{kind="stale"} 1`,
		`sentinel_reconciler_drift_count{kind="modified"} 1`,
		`sentinel_reconciler_drift_count{kind="healthy"} 3`,
		`sentinel_reconciler_healthy 1`,
		`sentinel_circuit_breaker_state 2`,
		`sentinel_circuit_breaker_actions_in_window 10`,
		`sentinel_circuit_breaker_actions_remaining 0`,
		`sentinel_circuit_breaker_suppressed_total 42`,
		`sentinel_circuit_breaker_pending_confirmations 2`,
		`sentinel_events_dropped{subsystem="network"} 7`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestPollHandlesNilSources(t *testing.T) {
	m := New()
	// All sources nil — Poll should not panic and not crash.
	m.Poll(context.Background(), Sources{})
}

func TestPollReconcilerWithoutReport(t *testing.T) {
	m := New()
	// Reconciler returns nil LastReport — branch where we skip the drift
	// gauge update but still set the healthy gauge.
	m.Poll(context.Background(), Sources{
		Reconciler: &pollReconciler{report: nil, healthy: false},
	})
	body := scrapeBody(t, m)
	if !strings.Contains(body, "sentinel_reconciler_healthy 0") {
		t.Error("missing unhealthy gauge")
	}
}

func TestPollStreamerErrorIsSwallowed(t *testing.T) {
	m := New()
	// DroppedCount returns an error — Poll should skip the gauge update
	// without panicking.
	m.Poll(context.Background(), Sources{
		Streamer: &pollStreamer{dropsErr: errors.New("nope")},
		Subsystems: []rules.Subsystem{rules.SubsystemNetwork},
	})
}

// ===========================================================================
// RunPoller — runs Poll on a ticker until ctx cancellation.
// ===========================================================================

func TestRunPollerExitsOnContextCancel(t *testing.T) {
	m := New()
	src := Sources{
		Reconciler: &pollReconciler{healthy: true},
	}
	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan struct{})
	go func() {
		m.RunPoller(ctx, 10*time.Millisecond, src)
		close(done)
	}()
	time.Sleep(40 * time.Millisecond) // let at least one tick fire
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Error("RunPoller did not exit after ctx cancel")
	}
}

func TestRunPollerDefaultsZeroInterval(t *testing.T) {
	m := New()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		// interval <= 0 → defaults to 10s; we cancel right away so the
		// ticker is created and immediately torn down.
		m.RunPoller(ctx, 0, Sources{})
		close(done)
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Error("RunPoller didn't exit")
	}
}

// ===========================================================================
// Serve — boot the HTTP server, scrape /metrics and /healthz, shut down.
// ===========================================================================

func TestServeRespondsToMetricsAndHealthz(t *testing.T) {
	m := New()
	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan error, 1)
	go func() {
		// Use port :0 to let the OS pick. We need to know the port though,
		// so instead bind to 127.0.0.1:0 isn't directly observable.
		// Use a fixed test port that's unlikely to clash.
		done <- m.Serve(ctx, "127.0.0.1:38291")
	}()

	// Poll until the server is reachable.
	deadline := time.Now().Add(time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		resp, err := http.Get("http://127.0.0.1:38291/metrics")
		if err == nil {
			resp.Body.Close()
			lastErr = nil
			break
		}
		lastErr = err
		time.Sleep(20 * time.Millisecond)
	}
	if lastErr != nil {
		t.Fatalf("server never came up: %v", lastErr)
	}

	// /metrics returns 200 with prometheus content.
	resp, err := http.Get("http://127.0.0.1:38291/metrics")
	if err != nil {
		t.Fatalf("metrics GET: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Errorf("metrics status: got %d", resp.StatusCode)
	}
	if !strings.Contains(string(body), "go_goroutines") {
		t.Error("metrics body missing go_goroutines")
	}

	// /healthz returns 200 "ok".
	resp, err = http.Get("http://127.0.0.1:38291/healthz")
	if err != nil {
		t.Fatalf("healthz GET: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "ok" {
		t.Errorf("healthz: got status=%d body=%q", resp.StatusCode, body)
	}

	cancel()
	if err := <-done; err != nil {
		t.Errorf("Serve returned: %v", err)
	}
}

func TestServeReturnsErrorOnBadAddr(t *testing.T) {
	m := New()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Port out of range → ListenAndServe immediately errors.
	err := m.Serve(ctx, "127.0.0.1:999999")
	if err == nil {
		t.Error("expected error from bad addr")
	}
}

// ===========================================================================
// Helper used across tests
// ===========================================================================

func scrapeBody(t *testing.T, m *Metrics) string {
	t.Helper()
	return scrape(t, m) // reuses the helper from metrics_test.go
}
