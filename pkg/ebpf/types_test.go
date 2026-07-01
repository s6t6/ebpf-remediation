package ebpf

import (
	"testing"

	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

// ===========================================================================
// GroupIRsByMap tests
// ===========================================================================

func TestGroupIRsByMapEmpty(t *testing.T) {
	result := GroupIRsByMap(nil)
	if result != nil {
		t.Errorf("expected nil for nil input, got %v", result)
	}

	result = GroupIRsByMap([]rules.IR{})
	if result != nil {
		t.Errorf("expected nil for empty input, got %v", result)
	}
}

func TestGroupIRsByMapSingleMap(t *testing.T) {
	irs := []rules.IR{
		{MapName: "net_blocklist", Key: []byte{10, 0, 0, 1}, Value: []byte{1}, SourceRuleID: "r1"},
		{MapName: "net_blocklist", Key: []byte{10, 0, 0, 2}, Value: []byte{1}, SourceRuleID: "r2"},
		{MapName: "net_blocklist", Key: []byte{10, 0, 0, 3}, Value: []byte{1}, SourceRuleID: "r3"},
	}

	batches := GroupIRsByMap(irs)

	if len(batches) != 1 {
		t.Fatalf("expected 1 batch, got %d", len(batches))
	}
	if batches[0].MapName != "net_blocklist" {
		t.Errorf("expected map name %q, got %q", "net_blocklist", batches[0].MapName)
	}
	if len(batches[0].Entries) != 3 {
		t.Errorf("expected 3 entries, got %d", len(batches[0].Entries))
	}
}

func TestGroupIRsByMapMultipleMaps(t *testing.T) {
	irs := []rules.IR{
		{MapName: "net_blocklist", Key: []byte{1}, Value: []byte{1}, SourceRuleID: "r1"},
		{MapName: "fs_policy", Key: []byte{2}, Value: []byte{2}, SourceRuleID: "r2"},
		{MapName: "net_blocklist", Key: []byte{3}, Value: []byte{1}, SourceRuleID: "r3"},
		{MapName: "proc_exec", Key: []byte{4}, Value: []byte{3}, SourceRuleID: "r4"},
		{MapName: "fs_policy", Key: []byte{5}, Value: []byte{2}, SourceRuleID: "r5"},
	}

	batches := GroupIRsByMap(irs)

	if len(batches) != 3 {
		t.Fatalf("expected 3 batches, got %d", len(batches))
	}

	// Verify sorted order: fs_policy, net_blocklist, proc_exec
	expectedOrder := []string{"fs_policy", "net_blocklist", "proc_exec"}
	for i, expected := range expectedOrder {
		if batches[i].MapName != expected {
			t.Errorf("batch[%d]: expected map %q, got %q", i, expected, batches[i].MapName)
		}
	}

	// Verify entry counts
	expectedCounts := map[string]int{
		"fs_policy":     2,
		"net_blocklist": 2,
		"proc_exec":     1,
	}
	for _, batch := range batches {
		expected := expectedCounts[batch.MapName]
		if len(batch.Entries) != expected {
			t.Errorf("map %q: expected %d entries, got %d", batch.MapName, expected, len(batch.Entries))
		}
	}
}

func TestGroupIRsByMapPreservesEntryData(t *testing.T) {
	irs := []rules.IR{
		{MapName: "test_map", Key: []byte{0xDE, 0xAD}, Value: []byte{0xBE, 0xEF}, SourceRuleID: "rule-1"},
	}

	batches := GroupIRsByMap(irs)

	if len(batches) != 1 || len(batches[0].Entries) != 1 {
		t.Fatal("unexpected batch structure")
	}

	entry := batches[0].Entries[0]

	if entry.SourceRuleID != "rule-1" {
		t.Errorf("SourceRuleID: expected %q, got %q", "rule-1", entry.SourceRuleID)
	}
	if len(entry.Key) != 2 || entry.Key[0] != 0xDE || entry.Key[1] != 0xAD {
		t.Errorf("Key: expected [0xDE, 0xAD], got %v", entry.Key)
	}
	if len(entry.Value) != 2 || entry.Value[0] != 0xBE || entry.Value[1] != 0xEF {
		t.Errorf("Value: expected [0xBE, 0xEF], got %v", entry.Value)
	}
}

func TestGroupIRsByMapDeterministicOrder(t *testing.T) {
	// Test 1: Verify deterministic (consistent) ordering across multiple runs
	for attempt := 0; attempt < 10; attempt++ {
		irs := []rules.IR{
			{MapName: "zebra", Key: []byte{1}, Value: []byte{1}},
			{MapName: "alpha", Key: []byte{2}, Value: []byte{2}},
			{MapName: "middle", Key: []byte{3}, Value: []byte{3}},
		}

		batches := GroupIRsByMap(irs)

		if len(batches) != 3 {
			t.Fatalf("attempt %d: expected 3 batches, got %d", attempt, len(batches))
		}
		if batches[0].MapName != "alpha" {
			t.Fatalf("attempt %d: expected first batch %q, got %q", attempt, "alpha", batches[0].MapName)
		}
		if batches[1].MapName != "middle" {
			t.Fatalf("attempt %d: expected second batch %q, got %q", attempt, "middle", batches[1].MapName)
		}
		if batches[2].MapName != "zebra" {
			t.Fatalf("attempt %d: expected third batch %q, got %q", attempt, "zebra", batches[2].MapName)
		}
	}

	// Test 2: Verify sorting correctness with more diverse map names
	// This ensures the sorting algorithm is actually lexicographic, not just
	// handling 3 specific names.
	irs2 := []rules.IR{
		{MapName: "xray", Key: []byte{1}, Value: []byte{1}},
		{MapName: "apple", Key: []byte{2}, Value: []byte{2}},
		{MapName: "apple_extended", Key: []byte{3}, Value: []byte{3}},
		{MapName: "banana", Key: []byte{4}, Value: []byte{4}},
		{MapName: "zebra_striped", Key: []byte{5}, Value: []byte{5}},
		{MapName: "aardvark", Key: []byte{6}, Value: []byte{6}},
	}

	batches2 := GroupIRsByMap(irs2)
	expectedOrder := []string{"aardvark", "apple", "apple_extended", "banana", "xray", "zebra_striped"}

	if len(batches2) != len(expectedOrder) {
		t.Fatalf("expected %d batches, got %d", len(expectedOrder), len(batches2))
	}

	for i, expected := range expectedOrder {
		if batches2[i].MapName != expected {
			t.Errorf("batch[%d]: expected %q, got %q", i, expected, batches2[i].MapName)
		}
	}

	// Test 3: Verify that entries are preserved within each batch
	// (entries with same map name stay grouped, even if entries differ)
	irs3 := []rules.IR{
		{MapName: "config", Key: []byte{1}, Value: []byte{1}},
		{MapName: "config", Key: []byte{2}, Value: []byte{2}},
		{MapName: "blocklist", Key: []byte{3}, Value: []byte{3}},
	}

	batches3 := GroupIRsByMap(irs3)

	// First batch should be "blocklist" (alphabetically first)
	if batches3[0].MapName != "blocklist" || len(batches3[0].Entries) != 1 {
		t.Errorf("first batch should be blocklist with 1 entry, got %s with %d entries",
			batches3[0].MapName, len(batches3[0].Entries))
	}

	// Second batch should be "config" (alphabetically second)
	if batches3[1].MapName != "config" || len(batches3[1].Entries) != 2 {
		t.Errorf("second batch should be config with 2 entries, got %s with %d entries",
			batches3[1].MapName, len(batches3[1].Entries))
	}
}

// ===========================================================================
// EventType tests
// ===========================================================================

func TestEventTypeString(t *testing.T) {
	tests := []struct {
		et       EventType
		expected string
	}{
		{EventPacketBlocked, "packet_blocked"},
		{EventRateLimitHit, "rate_limit_hit"},
		{EventPortScanDetected, "port_scan_detected"},
		{EventFileBlocked, "file_blocked"},
		{EventFileAudit, "file_audit"},
		{EventSUIDAttempt, "suid_attempt"},
		{EventRansomwareSignal, "ransomware_signal"},
		{EventExecBlocked, "exec_blocked"},
		{EventCapabilityDeny, "capability_deny"},
		{EventProcessKilled, "process_killed"},
		{EventProcessStopped, "process_stopped"},
	}

	for _, tt := range tests {
		got := tt.et.String()
		if got != tt.expected {
			t.Errorf("EventType(0x%04x).String() = %q, want %q", uint32(tt.et), got, tt.expected)
		}
	}
}

func TestEventTypeStringUnknown(t *testing.T) {
	unknown := EventType(0xFFFF)
	result := unknown.String()
	if result != "unknown_event(0xffff)" {
		t.Errorf("expected unknown format, got %q", result)
	}
}

func TestEventTypeSubsystemFor(t *testing.T) {
	tests := []struct {
		et       EventType
		expected rules.Subsystem
	}{
		{EventPacketBlocked, rules.SubsystemNetwork},
		{EventRateLimitHit, rules.SubsystemNetwork},
		{EventPortScanDetected, rules.SubsystemNetwork},
		{EventL7Anomaly, rules.SubsystemNetwork},
		{EventConnTrackNew, rules.SubsystemNetwork},
		{EventFileBlocked, rules.SubsystemFilesystem},
		{EventFileAudit, rules.SubsystemFilesystem},
		{EventSUIDAttempt, rules.SubsystemFilesystem},
		{EventRansomwareSignal, rules.SubsystemFilesystem},
		{EventExecBlocked, rules.SubsystemProcess},
		{EventCapabilityDeny, rules.SubsystemProcess},
		{EventSetuidAttempt, rules.SubsystemProcess},
		{EventProcessKilled, rules.SubsystemProcess},
		{EventProcessStopped, rules.SubsystemProcess},
	}

	for _, tt := range tests {
		got := tt.et.SubsystemFor()
		if got != tt.expected {
			t.Errorf("EventType(0x%04x).SubsystemFor() = %q, want %q",
				uint32(tt.et), got, tt.expected)
		}
	}
}

// ===========================================================================
// ProgramInfo validation tests
// ===========================================================================

func TestProgramInfoValidateHappyPath(t *testing.T) {
	info := ProgramInfo{
		Name:       "xdp_blocklist",
		ObjectPath: "bpf/xdp_pipeline.o",
		Hook:       HookXDP,
		AttachTo:   "eth0",
		PinnedPath: "/sys/fs/bpf/sentinel/xdp_blocklist",
		Subsystem:  rules.SubsystemNetwork,
	}

	if err := info.Validate(); err != nil {
		t.Errorf("expected valid ProgramInfo to pass, got: %v", err)
	}
}

func TestProgramInfoValidateEmptyName(t *testing.T) {
	info := ProgramInfo{
		ObjectPath: "bpf/test.o",
		Hook:       HookXDP,
		AttachTo:   "eth0",
		PinnedPath: "/sys/fs/bpf/sentinel/test",
	}

	err := info.Validate()
	if err == nil {
		t.Fatal("expected error for empty name")
	}
}

func TestProgramInfoValidateEmptyObjectPath(t *testing.T) {
	info := ProgramInfo{
		Name:       "test",
		Hook:       HookXDP,
		AttachTo:   "eth0",
		PinnedPath: "/sys/fs/bpf/sentinel/test",
	}

	err := info.Validate()
	if err == nil {
		t.Fatal("expected error for empty object path")
	}
}

func TestProgramInfoValidateBadHookType(t *testing.T) {
	info := ProgramInfo{
		Name:       "test",
		ObjectPath: "bpf/test.o",
		Hook:       HookType("kprobe"), // not in our supported set
		AttachTo:   "eth0",
		PinnedPath: "/sys/fs/bpf/sentinel/test",
	}

	err := info.Validate()
	if err == nil {
		t.Fatal("expected error for unsupported hook type")
	}
}

func TestProgramInfoValidateEmptyAttachTo(t *testing.T) {
	info := ProgramInfo{
		Name:       "test",
		ObjectPath: "bpf/test.o",
		Hook:       HookLSM,
		PinnedPath: "/sys/fs/bpf/sentinel/test",
	}

	err := info.Validate()
	if err == nil {
		t.Fatal("expected error for empty attach_to")
	}
}

func TestProgramInfoValidateEmptyPinnedPath(t *testing.T) {
	info := ProgramInfo{
		Name:       "test",
		ObjectPath: "bpf/test.o",
		Hook:       HookLSM,
		AttachTo:   "security_file_open",
	}

	err := info.Validate()
	if err == nil {
		t.Fatal("expected error for empty pinned_path")
	}
}

// ===========================================================================
// ProgramStatus tests
// ===========================================================================

func TestProgramStatusHealthy(t *testing.T) {
	tests := []struct {
		name     string
		loaded   bool
		attached bool
		want     bool
	}{
		{"both true", true, true, true},
		{"loaded only", true, false, false},
		{"attached only", false, true, false},
		{"neither", false, false, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := ProgramStatus{Loaded: tt.loaded, Attached: tt.attached}
			if got := s.Healthy(); got != tt.want {
				t.Errorf("Healthy() = %v, want %v", got, tt.want)
			}
		})
	}
}

// ===========================================================================
// ValidHookType tests
// ===========================================================================

func TestValidHookType(t *testing.T) {
	valid := []HookType{HookXDP, HookTCIngress, HookTCEgress, HookLSM, HookFentry, HookTracepoint}
	for _, h := range valid {
		if !ValidHookType(h) {
			t.Errorf("expected %q to be valid", h)
		}
	}

	invalid := []HookType{"kprobe", "uprobe", "", "xdp_typo"}
	for _, h := range invalid {
		if ValidHookType(h) {
			t.Errorf("expected %q to be invalid", h)
		}
	}
}
