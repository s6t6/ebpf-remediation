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
// can absorb calls without state.
func TestNoopObserverDoesNotPanic(t *testing.T) {
	var obs manager.Observer = manager.NoopObserver{}
	obs.OnEvent(rules.SubsystemProcess, ebpf.EventExecBlocked)
	obs.OnRemediation(manager.RemediationResult{ActionTaken: manager.ActionDenyOperation, Executed: true})
}

// TestHandlerExposesGoCollectors guards against accidental removal of the
// Go runtime + process collectors.
func TestHandlerExposesGoCollectors(t *testing.T) {
	m := New()
	body := scrape(t, m)

	for _, want := range []string{"go_goroutines", "process_cpu_seconds_total"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing collector %q in /metrics output", want)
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
