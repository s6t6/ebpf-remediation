package features

import (
	"testing"

	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

// ===========================================================================
// FeatureSet.Supports tests
// ===========================================================================

func TestFeatureSetSupportsNilMap(t *testing.T) {
	fs := &FeatureSet{}
	if fs.Supports(FeatureXDP) {
		t.Error("nil Available map should return false for any feature")
	}
}

func TestFeatureSetSupportsPresent(t *testing.T) {
	fs := &FeatureSet{
		Available: map[KernelFeature]bool{
			FeatureXDP:    true,
			FeatureLSM:    false,
			FeatureFentry: true,
		},
	}

	if !fs.Supports(FeatureXDP) {
		t.Error("expected XDP to be supported")
	}
	if fs.Supports(FeatureLSM) {
		t.Error("LSM is explicitly false, should not be supported")
	}
	if !fs.Supports(FeatureFentry) {
		t.Error("expected Fentry to be supported")
	}
	if fs.Supports(FeatureRingBuf) {
		t.Error("RingBuf not in map, should not be supported")
	}
}

// ===========================================================================
// FeatureSet.CheckSubsystem tests
// ===========================================================================

func TestCheckSubsystemAllRequiredPresent(t *testing.T) {
	// Simulate a fully capable kernel
	fs := &FeatureSet{
		Available: map[KernelFeature]bool{
			FeatureXDP:         true,
			FeatureTC:          true,
			FeatureRingBuf:     true,
			FeatureTailCalls:   true,
			FeatureHashOfMaps:  true,
			FeatureBTF:         true,
			FeatureProgReplace: true, // optional
		},
	}

	ok, missing, degraded := fs.CheckSubsystem(rules.SubsystemNetwork)

	if !ok {
		t.Error("expected network subsystem to be OK with all required features")
	}
	if len(missing) != 0 {
		t.Errorf("expected 0 missing, got %v", missing)
	}
	if len(degraded) != 0 {
		t.Errorf("expected 0 degraded, got %v", degraded)
	}
}

func TestCheckSubsystemMissingRequired(t *testing.T) {
	// Kernel without XDP or TailCalls
	fs := &FeatureSet{
		Available: map[KernelFeature]bool{
			FeatureTC:         true,
			FeatureRingBuf:    true,
			FeatureHashOfMaps: true,
			FeatureBTF:        true,
		},
	}

	ok, missing, _ := fs.CheckSubsystem(rules.SubsystemNetwork)

	if ok {
		t.Error("expected network subsystem to be NOT OK without XDP and TailCalls")
	}
	if len(missing) != 2 {
		t.Errorf("expected 2 missing features, got %d: %v", len(missing), missing)
	}

	// Check that both XDP and TailCalls are in the missing list
	missingSet := make(map[KernelFeature]bool)
	for _, f := range missing {
		missingSet[f] = true
	}
	if !missingSet[FeatureXDP] {
		t.Error("expected FeatureXDP in missing")
	}
	if !missingSet[FeatureTailCalls] {
		t.Error("expected FeatureTailCalls in missing")
	}
}

func TestCheckSubsystemOptionalMissing(t *testing.T) {
	// Filesystem subsystem with all required but missing optional fentry
	fs := &FeatureSet{
		Available: map[KernelFeature]bool{
			FeatureLSM:        true,
			FeatureRingBuf:    true,
			FeatureHashOfMaps: true,
			FeatureBTF:        true,
			// Fentry and SendSignal both missing
		},
	}

	ok, missing, degraded := fs.CheckSubsystem(rules.SubsystemFilesystem)

	if !ok {
		t.Error("expected filesystem subsystem to be OK (optional features don't block)")
	}
	if len(missing) != 0 {
		t.Errorf("expected 0 missing required, got %v", missing)
	}
	if len(degraded) != 2 {
		t.Errorf("expected 2 degraded optional, got %d: %v", len(degraded), degraded)
	}

	degradedSet := make(map[KernelFeature]bool)
	for _, f := range degraded {
		degradedSet[f] = true
	}
	if !degradedSet[FeatureFentry] {
		t.Error("expected FeatureFentry in degraded")
	}
	if !degradedSet[FeatureSendSignal] {
		t.Error("expected FeatureSendSignal in degraded")
	}
}

func TestCheckSubsystemProcessMinimal(t *testing.T) {
	// Process subsystem with only required features
	fs := &FeatureSet{
		Available: map[KernelFeature]bool{
			FeatureLSM:        true,
			FeatureHashOfMaps: true,
			FeatureBTF:        true,
		},
	}

	ok, missing, degraded := fs.CheckSubsystem(rules.SubsystemProcess)

	if !ok {
		t.Error("expected process subsystem to be OK")
	}
	if len(missing) != 0 {
		t.Errorf("expected 0 missing, got %v", missing)
	}
	// SendSignal is optional for process
	if len(degraded) != 1 {
		t.Errorf("expected 1 degraded (SendSignal), got %d: %v", len(degraded), degraded)
	}
}

func TestCheckSubsystemUnknown(t *testing.T) {
	fs := &FeatureSet{
		Available: map[KernelFeature]bool{FeatureXDP: true},
	}

	ok, missing, degraded := fs.CheckSubsystem(rules.Subsystem("imaginary"))

	if ok {
		t.Error("unknown subsystem should return false")
	}
	if missing != nil {
		t.Errorf("expected nil missing for unknown subsystem, got %v", missing)
	}
	if degraded != nil {
		t.Errorf("expected nil degraded for unknown subsystem, got %v", degraded)
	}
}

// ===========================================================================
// FeatureSet.EnabledSubsystems tests
// ===========================================================================

func TestEnabledSubsystemsFullKernel(t *testing.T) {
	// Everything available
	fs := &FeatureSet{
		Available: map[KernelFeature]bool{
			FeatureXDP:         true,
			FeatureTC:          true,
			FeatureRingBuf:     true,
			FeatureTailCalls:   true,
			FeatureHashOfMaps:  true,
			FeatureBTF:         true,
			FeatureLSM:         true,
			FeatureSendSignal:  true,
			FeatureFentry:      true,
			FeatureProgReplace: true,
		},
	}

	enabled := fs.EnabledSubsystems()

	if len(enabled) != 3 {
		t.Fatalf("expected 3 enabled subsystems, got %d: %v", len(enabled), enabled)
	}

	enabledSet := make(map[rules.Subsystem]bool)
	for _, s := range enabled {
		enabledSet[s] = true
	}
	for _, expected := range []rules.Subsystem{
		rules.SubsystemNetwork,
		rules.SubsystemFilesystem,
		rules.SubsystemProcess,
	} {
		if !enabledSet[expected] {
			t.Errorf("expected %q to be enabled", expected)
		}
	}
}

func TestEnabledSubsystemsNoLSM(t *testing.T) {
	// Kernel without LSM — only network should be enabled
	fs := &FeatureSet{
		Available: map[KernelFeature]bool{
			FeatureXDP:        true,
			FeatureTC:         true,
			FeatureRingBuf:    true,
			FeatureTailCalls:  true,
			FeatureHashOfMaps: true,
			FeatureBTF:        true,
			// No LSM
		},
	}

	enabled := fs.EnabledSubsystems()

	if len(enabled) != 1 {
		t.Fatalf("expected 1 enabled subsystem, got %d: %v", len(enabled), enabled)
	}
	if enabled[0] != rules.SubsystemNetwork {
		t.Errorf("expected network, got %q", enabled[0])
	}
}

func TestEnabledSubsystemsBareMinimum(t *testing.T) {
	// Kernel with almost nothing — nothing should be enabled
	fs := &FeatureSet{
		Available: map[KernelFeature]bool{
			FeatureBTF: true,
		},
	}

	enabled := fs.EnabledSubsystems()

	if len(enabled) != 0 {
		t.Errorf("expected 0 enabled subsystems, got %d: %v", len(enabled), enabled)
	}
}

// ===========================================================================
// UnavailableReason tests
// ===========================================================================

func TestUnavailableReason(t *testing.T) {
	reason := UnavailableReason(FeatureLSM, "5.4.0-generic")

	// Should mention the feature, minimum version, and current version
	if reason == "" {
		t.Fatal("expected non-empty reason")
	}

	// Check it contains the key information
	expected := []string{"bpf_lsm", "5.7", "5.4.0-generic"}
	for _, substr := range expected {
		found := false
		for i := 0; i <= len(reason)-len(substr); i++ {
			if reason[i:i+len(substr)] == substr {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("expected reason to contain %q, got: %s", substr, reason)
		}
	}
}

func TestUnavailableReasonUnknownFeature(t *testing.T) {
	reason := UnavailableReason(KernelFeature("magic"), "6.0.0")
	if reason == "" {
		t.Fatal("expected non-empty reason for unknown feature")
	}
}

// ===========================================================================
// ValidFeature tests
// ===========================================================================

func TestValidFeature(t *testing.T) {
	valid := []KernelFeature{
		FeatureXDP, FeatureTC, FeatureLSM, FeatureRingBuf,
		FeatureBTF, FeatureSendSignal, FeatureHashOfMaps,
		FeatureTailCalls, FeatureFentry, FeatureCORE,
		FeatureProgReplace, FeatureBPFLink,
	}
	for _, f := range valid {
		if !ValidFeature(f) {
			t.Errorf("expected %q to be valid", f)
		}
	}

	invalid := []KernelFeature{"kprobe", "uprobe", "", "imaginary"}
	for _, f := range invalid {
		if ValidFeature(f) {
			t.Errorf("expected %q to be invalid", f)
		}
	}
}