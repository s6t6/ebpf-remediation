package manager

import (
	"testing"
	"time"

	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

// ===========================================================================
// DriftReport tests
// ===========================================================================

func TestDriftReportInSync(t *testing.T) {
	report := NewInSyncReport([]string{"r1", "r2", "r3"})

	if !report.InSync {
		t.Error("expected InSync to be true")
	}
	if report.TotalDrift() != 0 {
		t.Errorf("expected 0 drift, got %d", report.TotalDrift())
	}
	if len(report.Healthy) != 3 {
		t.Errorf("expected 3 healthy rules, got %d", len(report.Healthy))
	}

	summary := report.Summary()
	if summary == "" {
		t.Fatal("expected non-empty summary")
	}
	// Should mention "in sync"
	if !containsSubstr(summary, "in sync") {
		t.Errorf("summary should contain 'in sync', got: %s", summary)
	}
}

func TestDriftReportWithDrift(t *testing.T) {
	report := &DriftReport{
		Timestamp: time.Now(),
		Missing:   []string{"r1", "r2"},
		Stale:     []string{"r3"},
		Modified:  []string{"r4"},
		Healthy:   []string{"r5", "r6"},
		InSync:    false,
	}

	if report.InSync {
		t.Error("expected InSync to be false")
	}
	if report.TotalDrift() != 4 {
		t.Errorf("expected 4 total drift, got %d", report.TotalDrift())
	}

	summary := report.Summary()
	if !containsSubstr(summary, "drift detected") {
		t.Errorf("summary should contain 'drift detected', got: %s", summary)
	}
	if !containsSubstr(summary, "2 missing") {
		t.Errorf("summary should contain '2 missing', got: %s", summary)
	}
	if !containsSubstr(summary, "1 stale") {
		t.Errorf("summary should contain '1 stale', got: %s", summary)
	}
	if !containsSubstr(summary, "1 modified") {
		t.Errorf("summary should contain '1 modified', got: %s", summary)
	}
}

func TestDriftReportZeroDrift(t *testing.T) {
	report := &DriftReport{
		Timestamp: time.Now(),
		InSync:    true,
	}

	if report.TotalDrift() != 0 {
		t.Errorf("expected 0 drift for empty report, got %d", report.TotalDrift())
	}
}

func TestDriftReportWithSubsystemBreakdown(t *testing.T) {
	report := &DriftReport{
		Timestamp: time.Now(),
		Missing:   []string{"net-1", "fs-1"},
		InSync:    false,
		BySubsystem: map[rules.Subsystem]SubsystemDrift{
			rules.SubsystemNetwork: {
				Missing: 1,
				Healthy: 5,
			},
			rules.SubsystemFilesystem: {
				Missing: 1,
				Healthy: 3,
			},
		},
	}

	netDrift := report.BySubsystem[rules.SubsystemNetwork]
	if netDrift.Missing != 1 {
		t.Errorf("expected 1 missing in network, got %d", netDrift.Missing)
	}
	if netDrift.Healthy != 5 {
		t.Errorf("expected 5 healthy in network, got %d", netDrift.Healthy)
	}
}

// ===========================================================================
// ReconcileConfig tests
// ===========================================================================

func TestReconcileConfigValidateDefaults(t *testing.T) {
	cfg := &ReconcileConfig{
		RuleDirectory: "/etc/sentinel/rules",
	}

	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid config, got: %v", err)
	}

	if cfg.FullSyncInterval != 30*time.Second {
		t.Errorf("expected default FullSyncInterval 30s, got %v", cfg.FullSyncInterval)
	}
	if cfg.WatchDebounce != 500*time.Millisecond {
		t.Errorf("expected default WatchDebounce 500ms, got %v", cfg.WatchDebounce)
	}
	if cfg.MaxConsecutiveErrors != 5 {
		t.Errorf("expected default MaxConsecutiveErrors 5, got %d", cfg.MaxConsecutiveErrors)
	}
}

func TestReconcileConfigValidateEmptyDirectory(t *testing.T) {
	cfg := &ReconcileConfig{}

	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected error for empty rule directory")
	}
}

func TestReconcileConfigValidateCustomValues(t *testing.T) {
	cfg := &ReconcileConfig{
		RuleDirectory:        "/custom/rules",
		FullSyncInterval:     10 * time.Second,
		WatchDebounce:        200 * time.Millisecond,
		MaxConsecutiveErrors: 3,
	}

	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid config, got: %v", err)
	}

	// Custom values should NOT be overwritten by defaults
	if cfg.FullSyncInterval != 10*time.Second {
		t.Errorf("custom FullSyncInterval was overwritten: %v", cfg.FullSyncInterval)
	}
	if cfg.WatchDebounce != 200*time.Millisecond {
		t.Errorf("custom WatchDebounce was overwritten: %v", cfg.WatchDebounce)
	}
	if cfg.MaxConsecutiveErrors != 3 {
		t.Errorf("custom MaxConsecutiveErrors was overwritten: %d", cfg.MaxConsecutiveErrors)
	}
}

// ===========================================================================
// Helpers
// ===========================================================================

func containsSubstr(s, substr string) bool {
	if len(substr) > len(s) {
		return false
	}
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}