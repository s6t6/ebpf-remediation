package manager

import (
	"testing"
	"time"

	"github.com/s6t6/ebpf-remediation/pkg/ebpf"
	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

// ===========================================================================
// CircuitBreakerConfig tests
// ===========================================================================

func TestCircuitBreakerConfigDefaults(t *testing.T) {
	cfg := &CircuitBreakerConfig{}

	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid config, got: %v", err)
	}

	if cfg.MaxActionsPerWindow != 100 {
		t.Errorf("expected default MaxActionsPerWindow 100, got %d", cfg.MaxActionsPerWindow)
	}
	if cfg.WindowDuration != 60*time.Second {
		t.Errorf("expected default WindowDuration 60s, got %v", cfg.WindowDuration)
	}
	if cfg.CooldownPeriod != 30*time.Second {
		t.Errorf("expected default CooldownPeriod 30s, got %v", cfg.CooldownPeriod)
	}
	if cfg.DeduplicationWindow != 10*time.Second {
		t.Errorf("expected default DeduplicationWindow 10s, got %v", cfg.DeduplicationWindow)
	}
	if cfg.DryRunMode {
		t.Error("expected DryRunMode to default to false")
	}
	if cfg.ConfirmableActionDefault {
		t.Error("expected ConfirmableActionDefault to default to false (zero value)")
	}
}

func TestCircuitBreakerConfigCustomValues(t *testing.T) {
	cfg := &CircuitBreakerConfig{
		MaxActionsPerWindow:      50,
		WindowDuration:           30 * time.Second,
		CooldownPeriod:           15 * time.Second,
		DeduplicationWindow:      5 * time.Second,
		DryRunMode:               true,
		ConfirmableActionDefault: true,
	}

	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid config, got: %v", err)
	}

	// Custom values should NOT be overwritten
	if cfg.MaxActionsPerWindow != 50 {
		t.Errorf("custom MaxActionsPerWindow was overwritten: %d", cfg.MaxActionsPerWindow)
	}
	if cfg.WindowDuration != 30*time.Second {
		t.Errorf("custom WindowDuration was overwritten: %v", cfg.WindowDuration)
	}
	if cfg.CooldownPeriod != 15*time.Second {
		t.Errorf("custom CooldownPeriod was overwritten: %v", cfg.CooldownPeriod)
	}
	if !cfg.DryRunMode {
		t.Error("DryRunMode should remain true")
	}
	if !cfg.ConfirmableActionDefault {
		t.Error("ConfirmableActionDefault should remain true")
	}
}

// ===========================================================================
// CircuitBreakerStatus tests
// ===========================================================================

func TestCircuitBreakerStatusIsOpen(t *testing.T) {
	tests := []struct {
		state string
		want  bool
	}{
		{"closed", false},
		{"open", true},
		{"half-open", false},
	}

	for _, tt := range tests {
		s := CircuitBreakerStatus{State: tt.state}
		if got := s.IsOpen(); got != tt.want {
			t.Errorf("state=%q: IsOpen()=%v, want %v", tt.state, got, tt.want)
		}
	}
}

// ===========================================================================
// RemediationActionSafety tests
// ===========================================================================

func TestRemediationActionSafetyMapping(t *testing.T) {
	reversible := []RemediationAction{
		ActionBlockSource, ActionThrottleSource, ActionDenyOperation,
		ActionSuspendProcess, ActionAlertOnly,
	}
	for _, a := range reversible {
		level, ok := RemediationActionSafety[a]
		if !ok {
			t.Errorf("action %q not in safety map", a)
			continue
		}
		if level != rules.SafetyReversible {
			t.Errorf("action %q: expected SafetyReversible, got %d", a, level)
		}
	}

	confirmable := []RemediationAction{ActionKillProcess}
	for _, a := range confirmable {
		level, ok := RemediationActionSafety[a]
		if !ok {
			t.Errorf("action %q not in safety map", a)
			continue
		}
		if level != rules.SafetyConfirmable {
			t.Errorf("action %q: expected SafetyConfirmable, got %d", a, level)
		}
	}

	manual := []RemediationAction{ActionRestoreFile, ActionKillContainer, ActionIsolateHost}
	for _, a := range manual {
		level, ok := RemediationActionSafety[a]
		if !ok {
			t.Errorf("action %q not in safety map", a)
			continue
		}
		if level != rules.SafetyManual {
			t.Errorf("action %q: expected SafetyManual, got %d", a, level)
		}
	}
}

// ===========================================================================
// DedupKey tests
// ===========================================================================

func TestDedupKey(t *testing.T) {
	key1 := DedupKey("10.0.0.1", ActionBlockSource)
	key2 := DedupKey("10.0.0.1", ActionThrottleSource)
	key3 := DedupKey("10.0.0.2", ActionBlockSource)

	if key1 == key2 {
		t.Error("different actions for same source should produce different keys")
	}
	if key1 == key3 {
		t.Error("same action for different sources should produce different keys")
	}

	// Same inputs should produce same key
	key1b := DedupKey("10.0.0.1", ActionBlockSource)
	if key1 != key1b {
		t.Error("same inputs should produce identical keys")
	}

	// Verify format
	expected := "10.0.0.1::block_source"
	if key1 != expected {
		t.Errorf("expected key %q, got %q", expected, key1)
	}
}

// ===========================================================================
// RemediationEvent construction tests
// ===========================================================================

func TestRemediationEventConstruction(t *testing.T) {
	evt := RemediationEvent{
		KernelEvent: ebpf.Event{
			Subsystem: rules.SubsystemNetwork,
			Type:      ebpf.EventRateLimitHit,
			PID:       0,
			Timestamp: 1234567890,
			CPU:       3,
		},
		MatchedRuleID:   "block-10.0.0.1",
		SuggestedAction: ActionBlockSource,
		Source:          "10.0.0.1",
	}

	if evt.KernelEvent.Subsystem != rules.SubsystemNetwork {
		t.Errorf("expected network subsystem, got %q", evt.KernelEvent.Subsystem)
	}
	if evt.SuggestedAction != ActionBlockSource {
		t.Errorf("expected block_source action, got %q", evt.SuggestedAction)
	}
	if evt.Source != "10.0.0.1" {
		t.Errorf("expected source 10.0.0.1, got %q", evt.Source)
	}
}

// ===========================================================================
// RemediationResult construction tests
// ===========================================================================

func TestRemediationResultExecuted(t *testing.T) {
	result := RemediationResult{
		Event: RemediationEvent{
			Source:          "10.0.0.1",
			SuggestedAction: ActionBlockSource,
		},
		Executed:    true,
		ActionTaken: ActionBlockSource,
		Suppressed:  false,
		DryRun:      false,
		Timestamp:   time.Now(),
		Duration:    2 * time.Millisecond,
	}

	if !result.Executed {
		t.Error("expected Executed to be true")
	}
	if result.Suppressed {
		t.Error("expected Suppressed to be false")
	}
	if result.ActionTaken != ActionBlockSource {
		t.Errorf("expected action %q, got %q", ActionBlockSource, result.ActionTaken)
	}
}

func TestRemediationResultSuppressed(t *testing.T) {
	result := RemediationResult{
		Event: RemediationEvent{
			Source:          "10.0.0.1",
			SuggestedAction: ActionKillProcess,
		},
		Executed:       false,
		ActionTaken:    ActionAlertOnly,
		Suppressed:     true,
		SuppressReason: "circuit breaker: max actions per window exceeded",
		Timestamp:      time.Now(),
	}

	if result.Executed {
		t.Error("expected Executed to be false")
	}
	if !result.Suppressed {
		t.Error("expected Suppressed to be true")
	}
	if result.SuppressReason == "" {
		t.Error("suppressed result should have a reason")
	}
	if result.ActionTaken != ActionAlertOnly {
		t.Errorf("expected downgraded action %q, got %q", ActionAlertOnly, result.ActionTaken)
	}
}

func TestRemediationResultDryRun(t *testing.T) {
	result := RemediationResult{
		Event: RemediationEvent{
			Source:          "192.168.1.50",
			SuggestedAction: ActionBlockSource,
		},
		Executed:    false,
		ActionTaken: ActionBlockSource,
		DryRun:      true,
		Timestamp:   time.Now(),
	}

	if result.Executed {
		t.Error("dry run should not execute")
	}
	if !result.DryRun {
		t.Error("expected DryRun to be true")
	}
	// ActionTaken should still reflect what WOULD have been done
	if result.ActionTaken != ActionBlockSource {
		t.Errorf("dry run should record intended action, got %q", result.ActionTaken)
	}
}