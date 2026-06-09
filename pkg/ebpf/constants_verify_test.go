package ebpf

import (
	"testing"

	"github.com/s6t6/ebpf-remediation/pkg/compiler"
)

// TestConstantsMatchBPF verifies that Go-side constants match the
// values used by the BPF C programs. This is the Go-side counterpart
// to bpf/headers/struct_assertions.h.
//
// If this test fails, either a Go constant or a C struct was changed
// without updating the other side. Fix both sides and re-run
// `go generate ./pkg/ebpf/...`.

func TestNetworkKeySizes(t *testing.T) {
	tests := []struct {
		name     string
		goConst  int
		expected int
	}{
		{"NetKeyV4Size", compiler.NetKeyV4Size, 8},
		{"NetKeyV6Size", compiler.NetKeyV6Size, 20},
		{"NetValueSize", compiler.NetValueSize, 12},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.goConst != tt.expected {
				t.Errorf("%s = %d, want %d", tt.name, tt.goConst, tt.expected)
			}
		})
	}
}

func TestFSKeySizes(t *testing.T) {
	tests := []struct {
		name     string
		goConst  int
		expected int
	}{
		// fs_key is (dev:u32, _pad:u32, inode:u64) = 16 bytes after the
		// inode-uniqueness fix. See bpf/headers/sentinel.h fs_key.
		{"FSKeySize", compiler.FSKeySize, 16},
		{"FSValueSize", compiler.FSValueSize, 8},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.goConst != tt.expected {
				t.Errorf("%s = %d, want %d", tt.name, tt.goConst, tt.expected)
			}
		})
	}
}

func TestProcessKeySizes(t *testing.T) {
	tests := []struct {
		name     string
		goConst  int
		expected int
	}{
		// (dev:u32, _pad:u32, inode:u64) = 16 bytes — same shape as fs_key
		// after the inode-uniqueness fix.
		{"ProcExecKeySize", compiler.ProcExecKeySize, 16},
		{"ProcSetattrKeySize", compiler.ProcSetattrKeySize, 16},
		{"ProcCapsKeySize", compiler.ProcCapsKeySize, 4},
		{"ProcValueSize", compiler.ProcValueSize, 4},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.goConst != tt.expected {
				t.Errorf("%s = %d, want %d", tt.name, tt.goConst, tt.expected)
			}
		})
	}
}

func TestNetworkActionCodes(t *testing.T) {
	tests := []struct {
		name     string
		goConst  uint8
		expected uint8
	}{
		{"ActionCodeDrop", compiler.ActionCodeDrop, 1},
		{"ActionCodeAllow", compiler.ActionCodeAllow, 2},
		{"ActionCodeAudit", compiler.ActionCodeAudit, 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.goConst != tt.expected {
				t.Errorf("%s = %d, want %d", tt.name, tt.goConst, tt.expected)
			}
		})
	}
}

func TestFSActionCodes(t *testing.T) {
	tests := []struct {
		name     string
		goConst  uint8
		expected uint8
	}{
		{"FSActionCodeDeny", compiler.FSActionCodeDeny, 1},
		{"FSActionCodeAudit", compiler.FSActionCodeAudit, 2},
		{"FSActionCodeKill", compiler.FSActionCodeKill, 3},
		{"FSActionCodeSuspend", compiler.FSActionCodeSuspend, 4},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.goConst != tt.expected {
				t.Errorf("%s = %d, want %d", tt.name, tt.goConst, tt.expected)
			}
		})
	}
}

func TestProcessActionCodes(t *testing.T) {
	tests := []struct {
		name     string
		goConst  uint8
		expected uint8
	}{
		{"ProcActionCodeDeny", compiler.ProcActionCodeDeny, 1},
		{"ProcActionCodeAllow", compiler.ProcActionCodeAllow, 2},
		{"ProcActionCodeAudit", compiler.ProcActionCodeAudit, 3},
		{"ProcActionCodeKill", compiler.ProcActionCodeKill, 4},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.goConst != tt.expected {
				t.Errorf("%s = %d, want %d", tt.name, tt.goConst, tt.expected)
			}
		})
	}
}

func TestProtocolCodes(t *testing.T) {
	tests := []struct {
		name     string
		goConst  uint8
		expected uint8
	}{
		{"ProtoCodeAny", compiler.ProtoCodeAny, 0},
		{"ProtoCodeICMP", compiler.ProtoCodeICMP, 1},
		{"ProtoCodeTCP", compiler.ProtoCodeTCP, 6},
		{"ProtoCodeUDP", compiler.ProtoCodeUDP, 17},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.goConst != tt.expected {
				t.Errorf("%s = %d, want %d", tt.name, tt.goConst, tt.expected)
			}
		})
	}
}

func TestFlagBits(t *testing.T) {
	tests := []struct {
		name     string
		goConst  uint8
		expected uint8
	}{
		{"FSFlagRemediationEnabled", compiler.FSFlagRemediationEnabled, 0x01},
		{"FSFlagDryRun", compiler.FSFlagDryRun, 0x02},
		{"ProcFlagRemediationEnabled", compiler.ProcFlagRemediationEnabled, 0x01},
		{"ProcFlagDryRun", compiler.ProcFlagDryRun, 0x02},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.goConst != tt.expected {
				t.Errorf("%s = 0x%02x, want 0x%02x", tt.name, tt.goConst, tt.expected)
			}
		})
	}
}

func TestEventTypeCodes(t *testing.T) {
	tests := []struct {
		name     string
		goConst  EventType
		expected EventType
	}{
		// Network
		{"EventPacketBlocked", EventPacketBlocked, 0x0100},
		{"EventRateLimitHit", EventRateLimitHit, 0x0101},
		{"EventPortScanDetected", EventPortScanDetected, 0x0102},
		{"EventL7Anomaly", EventL7Anomaly, 0x0103},
		{"EventConnTrackNew", EventConnTrackNew, 0x0104},
		// Filesystem
		{"EventFileBlocked", EventFileBlocked, 0x0200},
		{"EventFileAudit", EventFileAudit, 0x0201},
		{"EventSUIDAttempt", EventSUIDAttempt, 0x0202},
		{"EventRansomwareSignal", EventRansomwareSignal, 0x0203},
		// Process
		{"EventExecBlocked", EventExecBlocked, 0x0300},
		{"EventCapabilityDeny", EventCapabilityDeny, 0x0301},
		{"EventSetuidAttempt", EventSetuidAttempt, 0x0302},
		{"EventProcessKilled", EventProcessKilled, 0x0303},
		{"EventProcessStopped", EventProcessStopped, 0x0304},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.goConst != tt.expected {
				t.Errorf("%s = 0x%04x, want 0x%04x", tt.name, tt.goConst, tt.expected)
			}
		})
	}
}
