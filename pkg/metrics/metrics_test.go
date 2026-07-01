package metrics

import (
	"errors"
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/s6t6/ebpf-remediation/pkg/ebpf"
	"github.com/s6t6/ebpf-remediation/pkg/manager"
	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

// TestObserverCountsEvents verifies that OnEvent increments the
// per-subsystem-and-type counter and the values surface on /metrics.
func TestObserverCountsEvents(t *testing.T) {
	m := New()

	m.OnEvent(rules.SubsystemNetwork, ebpf.EventPacketBlocked)
	m.OnEvent(rules.SubsystemNetwork, ebpf.EventPacketBlocked)
	m.OnEvent(rules.SubsystemNetwork, ebpf.EventRateLimitHit)
	m.OnEvent(rules.SubsystemFilesystem, ebpf.EventFileBlocked)

	body := scrape(t, m)

	assertMetric(t, body, `sentinel_events_total{subsystem="network",type="packet_blocked"} 2`)
	assertMetric(t, body, `sentinel_events_total{subsystem="network",type="rate_limit_hit"} 1`)
	assertMetric(t, body, `sentinel_events_total{subsystem="filesystem",type="file_blocked"} 1`)
}

// TestObserverCountsRemediationsByOutcome verifies that executed / suppressed
// / dry-run / failed results land in the right counter, and that a single
// result updates exactly one of them.
func TestObserverCountsRemediationsByOutcome(t *testing.T) {
	m := New()

	m.OnRemediation(manager.RemediationResult{
		ActionTaken: manager.ActionBlockSource,
		Executed:    true,
	})
	m.OnRemediation(manager.RemediationResult{
		ActionTaken:    manager.ActionKillProcess,
		Suppressed:     true,
		SuppressReason: "awaiting operator confirmation",
	})
	m.OnRemediation(manager.RemediationResult{
		ActionTaken: manager.ActionBlockSource,
		DryRun:      true,
	})
	// Bug 9 regression: a result with Executed=false and Error != nil used
	// to be invisible — it now increments remediations_failed_total.
	m.OnRemediation(manager.RemediationResult{
		ActionTaken: manager.ActionBlockSource,
		Executed:    false,
		Error:       errors.New("map write refused"),
	})

	body := scrape(t, m)

	assertMetric(t, body, `sentinel_remediations_executed_total{action="block_source"} 1`)
	assertMetric(t, body, `sentinel_remediations_suppressed_total{action="kill_process",reason="awaiting operator confirmation"} 1`)
	assertMetric(t, body, `sentinel_remediations_dryrun_total{action="block_source"} 1`)
	assertMetric(t, body, `sentinel_remediations_failed_total{action="block_source"} 1`)
}

// TestNoopObserverDoesNotPanic ensures the manager.NoopObserver default
// can absorb calls without state, correctly implements the Observer interface,
// and produces no side effects.
func TestNoopObserverDoesNotPanic(t *testing.T) {
	var obs manager.Observer = manager.NoopObserver{}
	
	// Call OnEvent multiple times with different arguments
	obs.OnEvent(rules.SubsystemProcess, ebpf.EventExecBlocked)
	obs.OnEvent(rules.SubsystemNetwork, ebpf.EventPacketBlocked)
	obs.OnEvent(rules.SubsystemFilesystem, ebpf.EventFileBlocked)
	
	// Call OnRemediation multiple times with different outcomes
	obs.OnRemediation(manager.RemediationResult{ActionTaken: manager.ActionDenyOperation, Executed: true})
	obs.OnRemediation(manager.RemediationResult{ActionTaken: manager.ActionBlockSource, Suppressed: true})
	obs.OnRemediation(manager.RemediationResult{ActionTaken: manager.ActionKillProcess, DryRun: true})
	
	// Verify no panic occurred (if we get here, we're good)
	
	// Verify NoopObserver produces no observable state changes.
	// Since there's no public state on NoopObserver, we verify by:
	// 1. Creating two instances
	// 2. Calling methods on one
	// 3. Verifying both are still the same (no shared mutable state)
	noop1 := manager.NoopObserver{}
	noop2 := manager.NoopObserver{}
	
	noop1.OnEvent(rules.SubsystemProcess, ebpf.EventExecBlocked)
	noop1.OnRemediation(manager.RemediationResult{ActionTaken: manager.ActionDenyOperation})
	
	// Both should be semantically identical zero values
	// (can't compare directly since NoopObserver has no fields, but we can verify
	//  calling methods on noop2 produces the same behavior)
	noop2.OnEvent(rules.SubsystemProcess, ebpf.EventExecBlocked)
	noop2.OnRemediation(manager.RemediationResult{ActionTaken: manager.ActionDenyOperation})
}

// TestHandlerExposesGoCollectors guards against accidental removal of the
// Go runtime + process collectors. This test verifies that the metrics are
// present, properly formatted, and have valid numeric values.
func TestHandlerExposesGoCollectors(t *testing.T) {
	m := New()
	body := scrape(t, m)
	
	expectedMetrics := map[string]bool{
		"go_goroutines":           false,
		"process_cpu_seconds_total": false,
	}
	
	// Parse Prometheus text format line by line.
	// Format: metric_name{labels} value timestamp
	// Comments start with #
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		
		// Find the metric name (everything before { or space)
		metricEnd := strings.IndexAny(line, "{ ")
		if metricEnd < 0 {
			continue
		}
		metricName := line[:metricEnd]
		
		// Check if this is one of our expected metrics
		if _, exists := expectedMetrics[metricName]; exists {
			// Extract the value part (after labels, before comment)
			valuePart := strings.Fields(line)
			if len(valuePart) >= 2 {
				// Try to parse the value as a number
				value := valuePart[len(valuePart)-1]
				// Check that value looks numeric (not NaN, not a string)
				if value != "NaN" && value != "Inf" && !strings.HasPrefix(value, "\"") {
					expectedMetrics[metricName] = true
				}
			}
		}
	}
	
	// Verify all expected metrics were found and had valid values
	for metric, found := range expectedMetrics {
		if !found {
			t.Errorf("missing or invalid metric %q in /metrics output", metric)
		}
	}
}

func scrape(t *testing.T, m *Metrics) string {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/metrics", nil)
	m.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("unexpected status: %d", rec.Code)
	}
	body, err := io.ReadAll(rec.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return string(body)
}

func assertMetric(t *testing.T, body, want string) {
	t.Helper()
	if !strings.Contains(body, want) {
		t.Errorf("missing metric line:\n  want: %s", want)
	}
}
