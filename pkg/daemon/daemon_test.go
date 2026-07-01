package daemon

import (
	"testing"
	"time"

	"github.com/s6t6/ebpf-remediation/pkg/manager"
	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

// ===========================================================================
// Config tests
// ===========================================================================

func TestConfigValidateMinimal(t *testing.T) {
	cfg := Config{
		RuleDirectory: "/etc/sentinel/rules",
		Interface:     "eth0",
	}

	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid config, got: %v", err)
	}

	// Check defaults applied
	if cfg.BPFPinPath != "/sys/fs/bpf/sentinel" {
		t.Errorf("expected default BPFPinPath, got %q", cfg.BPFPinPath)
	}
	if cfg.BPFObjectDir != "/opt/sentinel/bpf" {
		t.Errorf("expected default BPFObjectDir, got %q", cfg.BPFObjectDir)
	}
	if cfg.MetricsAddr != "127.0.0.1:9090" {
		t.Errorf("expected default MetricsAddr loopback-only, got %q", cfg.MetricsAddr)
	}
	if cfg.GRPCAddr != ":50051" {
		t.Errorf("expected default GRPCAddr, got %q", cfg.GRPCAddr)
	}
	if cfg.LogLevel != "info" {
		t.Errorf("expected default LogLevel, got %q", cfg.LogLevel)
	}
	if cfg.ShutdownTimeout != 10*time.Second {
		t.Errorf("expected default ShutdownTimeout, got %v", cfg.ShutdownTimeout)
	}
}

func TestConfigValidateMissingRuleDir(t *testing.T) {
	cfg := Config{Interface: "eth0"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for missing rule_directory")
	}
}

func TestConfigValidateMissingInterface(t *testing.T) {
	cfg := Config{RuleDirectory: "/etc/sentinel/rules"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for missing interface")
	}
}

func TestConfigValidatePropagatesRuleDir(t *testing.T) {
	cfg := Config{
		RuleDirectory: "/custom/rules",
		Interface:     "eth0",
	}

	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid config, got: %v", err)
	}

	if cfg.Reconciler.RuleDirectory != "/custom/rules" {
		t.Errorf("expected rule dir propagated to reconciler, got %q",
			cfg.Reconciler.RuleDirectory)
	}
}

func TestConfigGRPCTLSEnabled(t *testing.T) {
	tests := []struct {
		name   string
		cert   string
		key    string
		ca     string
		expect bool
	}{
		{"all set", "cert.pem", "key.pem", "ca.pem", true},
		{"missing cert", "", "key.pem", "ca.pem", false},
		{"missing key", "cert.pem", "", "ca.pem", false},
		{"missing ca", "cert.pem", "key.pem", "", false},
		{"all empty", "", "", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Config{
				GRPCTLSCert:   tt.cert,
				GRPCTLSKey:    tt.key,
				GRPCTLSCACert: tt.ca,
			}
			if got := cfg.GRPCTLSEnabled(); got != tt.expect {
				t.Errorf("GRPCTLSEnabled() = %v, want %v", got, tt.expect)
			}
		})
	}
}

// ===========================================================================
// HealthAggregator tests
// ===========================================================================

func TestHealthAggregatorInitialState(t *testing.T) {
	h := NewHealthAggregator()
	report := h.Report()

	if !report.Overall {
		t.Error("initial state should be healthy (no subsystems registered = vacuously true)")
	}
	if report.Uptime <= 0 {
		t.Error("uptime should be positive")
	}
	if !report.ReconcilerHealthy {
		t.Error("reconciler should default to healthy")
	}
	if report.CircuitBreakerState != "closed" {
		t.Errorf("expected circuit breaker 'closed', got %q", report.CircuitBreakerState)
	}
}

func TestHealthAggregatorSubsystemHealth(t *testing.T) {
	h := NewHealthAggregator()

	h.SetSubsystemHealth(&SubsystemHealth{
		Name:            rules.SubsystemNetwork,
		Enabled:         true,
		ProgramsHealthy: 3,
		ProgramsTotal:   3,
	})
	h.SetSubsystemHealth(&SubsystemHealth{
		Name:           rules.SubsystemFilesystem,
		Enabled:        false,
		DisabledReason: "missing features: [bpf_lsm]",
	})

	report := h.Report()

	// Network should be present and healthy
	netHealth, ok := report.Subsystems[rules.SubsystemNetwork]
	if !ok {
		t.Fatal("expected network subsystem in report")
	}
	if !netHealth.Healthy() {
		t.Error("network subsystem should be healthy")
	}

	// Filesystem is disabled — still "healthy" (gracefully degraded)
	fsHealth, ok := report.Subsystems[rules.SubsystemFilesystem]
	if !ok {
		t.Fatal("expected filesystem subsystem in report")
	}
	if !fsHealth.Enabled {
		// Disabled subsystem is considered healthy
		if !fsHealth.Healthy() {
			t.Error("disabled subsystem should be considered healthy (graceful degradation)")
		}
	}
}

func TestHealthAggregatorUnhealthyPrograms(t *testing.T) {
	h := NewHealthAggregator()

	h.SetSubsystemHealth(&SubsystemHealth{
		Name:            rules.SubsystemNetwork,
		Enabled:         true,
		ProgramsHealthy: 2,
		ProgramsTotal:   3, // One program is down
	})

	report := h.Report()

	if report.Overall {
		t.Error("expected overall unhealthy when a program is down")
	}

	netHealth := report.Subsystems[rules.SubsystemNetwork]
	if netHealth.Healthy() {
		t.Error("expected network subsystem unhealthy (2/3 programs)")
	}
}

func TestHealthAggregatorCircuitBreakerOpen(t *testing.T) {
	h := NewHealthAggregator()
	h.SetCircuitBreakerState("open")

	report := h.Report()

	if report.Overall {
		t.Error("expected overall unhealthy when circuit breaker is open")
	}
	if report.CircuitBreakerState != "open" {
		t.Errorf("expected circuit breaker 'open', got %q", report.CircuitBreakerState)
	}
}

func TestHealthAggregatorReconcilerUnhealthy(t *testing.T) {
	h := NewHealthAggregator()
	h.SetReconcilerHealthy(false)

	report := h.Report()

	if report.Overall {
		t.Error("expected overall unhealthy when reconciler is failing")
	}
	if report.ReconcilerHealthy {
		t.Error("expected reconciler unhealthy")
	}
}

func TestHealthAggregatorRulesLoaded(t *testing.T) {
	h := NewHealthAggregator()
	h.SetRulesLoaded(42)

	report := h.Report()
	if report.RulesLoaded != 42 {
		t.Errorf("expected 42 rules loaded, got %d", report.RulesLoaded)
	}
}

func TestHealthAggregatorDeepCopy(t *testing.T) {
	h := NewHealthAggregator()
	h.SetSubsystemHealth(&SubsystemHealth{
		Name:            rules.SubsystemNetwork,
		Enabled:         true,
		ProgramsHealthy: 3,
		ProgramsTotal:   3,
	})

	report1 := h.Report()

	// Mutate the aggregator after taking the report
	h.SetSubsystemHealth(&SubsystemHealth{
		Name:            rules.SubsystemNetwork,
		Enabled:         true,
		ProgramsHealthy: 1, // Changed!
		ProgramsTotal:   3,
	})

	report2 := h.Report()

	// report1 should NOT be affected by the mutation
	if report1.Subsystems[rules.SubsystemNetwork].ProgramsHealthy != 3 {
		t.Error("report1 was mutated — deep copy failed")
	}
	if report2.Subsystems[rules.SubsystemNetwork].ProgramsHealthy != 1 {
		t.Error("report2 should reflect the update")
	}
}

// ===========================================================================
// DaemonDeps validation tests
// ===========================================================================

func TestDaemonDepsValidateAllNil(t *testing.T) {
	deps := DaemonDeps{}
	err := deps.Validate()
	if err == nil {
		t.Fatal("expected error for all-nil deps")
	}
}

// We can't easily test DaemonDeps with mock implementations without
// importing the interface types — but we CAN verify nil checks work
// for each field by testing them individually.

func TestDaemonDepsValidateEachFieldRequired(t *testing.T) {
	// This test verifies the error messages point to the right field.
	// We can't construct real implementations here (that's integration),
	// but we verify the nil guard for the first field.
	deps := DaemonDeps{}
	err := deps.Validate()
	if err == nil {
		t.Fatal("expected error")
	}

	// The error should mention "FeatureDetector" since it's checked first
	errStr := err.Error()
	if !containsSubstr(errStr, "FeatureDetector") {
		t.Errorf("expected error to mention FeatureDetector, got: %s", errStr)
	}
}

// ===========================================================================
// SubsystemHealth tests
// ===========================================================================

func TestSubsystemHealthDisabledIsHealthy(t *testing.T) {
	h := SubsystemHealth{
		Name:    rules.SubsystemProcess,
		Enabled: false,
	}

	if !h.Healthy() {
		t.Error("disabled subsystem should be considered healthy")
	}
}

func TestSubsystemHealthAllProgramsUp(t *testing.T) {
	h := SubsystemHealth{
		Name:            rules.SubsystemNetwork,
		Enabled:         true,
		ProgramsHealthy: 5,
		ProgramsTotal:   5,
	}

	if !h.Healthy() {
		t.Error("all programs up should be healthy")
	}
}

func TestSubsystemHealthProgramDown(t *testing.T) {
	h := SubsystemHealth{
		Name:            rules.SubsystemNetwork,
		Enabled:         true,
		ProgramsHealthy: 4,
		ProgramsTotal:   5,
	}

	if h.Healthy() {
		t.Error("should be unhealthy when a program is down")
	}
}

// ===========================================================================
// ReconcileConfig validation edge case
// ===========================================================================

// TestReconcileConfigNegativeValuesRejected asserts the post-fix contract:
// explicit negatives are operator errors, not silent defaults. Zero/unset
// fields still get defaults (covered separately).
func TestReconcileConfigNegativeValuesRejected(t *testing.T) {
	cfg := &manager.ReconcileConfig{
		RuleDirectory:    "/test",
		FullSyncInterval: -1,
	}
	if err := cfg.Validate(); err == nil {
		t.Error("expected error for negative FullSyncInterval")
	}
}

// TestReconcileConfigZeroValuesDefaulted covers the still-OK path:
// zero (unset) → default applied without error.
// This test verifies not just that defaults are applied, but that they are
// *reasonable* for the intended use case (fsnotify debouncing, periodic
// reconciliation, error handling backoff).
func TestReconcileConfigZeroValuesDefaulted(t *testing.T) {
	cfg := &manager.ReconcileConfig{RuleDirectory: "/test"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("zero values should default cleanly, got: %v", err)
	}
	
	// Verify defaults are applied
	if cfg.FullSyncInterval != 30*time.Second {
		t.Errorf("expected default FullSyncInterval, got %v", cfg.FullSyncInterval)
	}
	if cfg.WatchDebounce != 500*time.Millisecond {
		t.Errorf("expected default WatchDebounce, got %v", cfg.WatchDebounce)
	}
	if cfg.MaxConsecutiveErrors != 5 {
		t.Errorf("expected default MaxConsecutiveErrors, got %d", cfg.MaxConsecutiveErrors)
	}
	
	// Verify defaults are *sensible* for the use case:
	// - FullSyncInterval should be reasonable (1s to 5min range)
	if cfg.FullSyncInterval < 1*time.Second || cfg.FullSyncInterval > 5*time.Minute {
		t.Errorf("FullSyncInterval should be reasonable for periodic reconciliation: %v", cfg.FullSyncInterval)
	}
	
	// - WatchDebounce should be short enough to feel responsive (<1s) but
	//   long enough to debounce rapid edits (>10ms)
	if cfg.WatchDebounce < 10*time.Millisecond || cfg.WatchDebounce > 1*time.Second {
		t.Errorf("WatchDebounce should be reasonable for fsnotify debouncing: %v", cfg.WatchDebounce)
	}
	
	// - MaxConsecutiveErrors should be >0 to trigger backoff
	if cfg.MaxConsecutiveErrors <= 0 {
		t.Errorf("MaxConsecutiveErrors should be >0 to enable error backoff: %d", cfg.MaxConsecutiveErrors)
	}
	
	// Verify operator can override defaults
	cfgCustom := &manager.ReconcileConfig{
		RuleDirectory:       "/custom",
		FullSyncInterval:    60 * time.Second,
		WatchDebounce:       1 * time.Second,
		MaxConsecutiveErrors: 10,
	}
	if err := cfgCustom.Validate(); err != nil {
		t.Fatalf("custom config should validate: %v", err)
	}
	if cfgCustom.FullSyncInterval != 60*time.Second {
		t.Errorf("custom FullSyncInterval was overridden: got %v", cfgCustom.FullSyncInterval)
	}
	if cfgCustom.WatchDebounce != 1*time.Second {
		t.Errorf("custom WatchDebounce was overridden: got %v", cfgCustom.WatchDebounce)
	}
	if cfgCustom.MaxConsecutiveErrors != 10 {
		t.Errorf("custom MaxConsecutiveErrors was overridden: got %d", cfgCustom.MaxConsecutiveErrors)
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