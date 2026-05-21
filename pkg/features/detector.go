package features

import (
	"context"
	"fmt"

	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

// ---------------------------------------------------------------------------
// KernelFeature — enumeration of eBPF capabilities we depend on.
// ---------------------------------------------------------------------------

// KernelFeature identifies a specific kernel capability the daemon may
// require. Each subsystem declares which features it needs; the detector
// probes the running kernel at startup and the daemon gracefully disables
// subsystems whose requirements are not met.
type KernelFeature string

const (
	FeatureXDP          KernelFeature = "xdp"
	FeatureTC           KernelFeature = "tc"
	FeatureLSM          KernelFeature = "bpf_lsm"
	FeatureRingBuf      KernelFeature = "ringbuf"
	FeatureBTF          KernelFeature = "btf"
	FeatureSendSignal   KernelFeature = "bpf_send_signal"
	FeatureHashOfMaps   KernelFeature = "hash_of_maps"
	FeatureTailCalls    KernelFeature = "tail_calls"
	FeatureFentry       KernelFeature = "fentry"
	FeatureCORE         KernelFeature = "co_re"
	FeatureProgReplace  KernelFeature = "prog_replace"
	FeatureBPFLink      KernelFeature = "bpf_link"
)

// allFeatures is the complete set for iteration and validation.
var allFeatures = map[KernelFeature]bool{
	FeatureXDP:         true,
	FeatureTC:          true,
	FeatureLSM:         true,
	FeatureRingBuf:     true,
	FeatureBTF:         true,
	FeatureSendSignal:  true,
	FeatureHashOfMaps:  true,
	FeatureTailCalls:   true,
	FeatureFentry:      true,
	FeatureCORE:        true,
	FeatureProgReplace: true,
	FeatureBPFLink:     true,
}

// ValidFeature returns true if the feature is known.
func ValidFeature(f KernelFeature) bool {
	return allFeatures[f]
}

// ---------------------------------------------------------------------------
// Minimum kernel versions for documentation and runtime messages.
// ---------------------------------------------------------------------------

// FeatureMinKernel documents the minimum kernel version that introduced
// each feature. Used in error messages to help operators understand
// upgrade requirements.
var FeatureMinKernel = map[KernelFeature]string{
	FeatureXDP:         "4.8",
	FeatureTC:          "4.1",
	FeatureLSM:         "5.7",
	FeatureRingBuf:     "5.8",
	FeatureBTF:         "5.2",
	FeatureSendSignal:  "5.3",
	FeatureHashOfMaps:  "4.12",
	FeatureTailCalls:   "4.2",
	FeatureFentry:      "5.5",
	FeatureCORE:        "5.2",
	FeatureProgReplace: "5.3",
	FeatureBPFLink:     "5.7",
}

// ---------------------------------------------------------------------------
// SubsystemRequirements — what each subsystem needs to function.
// ---------------------------------------------------------------------------

// SubsystemReqs defines required and optional features per subsystem.
type SubsystemReqs struct {
	// Required features — subsystem cannot function without ALL of these.
	Required []KernelFeature

	// Optional features — subsystem works without them but with reduced
	// capability. Example: fentry for vfs_write is optional because the
	// LSM security_file_permission hook is the fallback.
	Optional []KernelFeature
}

// SubsystemRequirements maps each subsystem to its feature dependencies.
//
// Network pipeline:
//   Required: XDP, TC, RingBuf, TailCalls, HashOfMaps, BTF (for CO-RE)
//   Optional: ProgReplace (enables zero-downtime hot replacement)
//
// Filesystem integrity:
//   Required: LSM, RingBuf, HashOfMaps, BTF
//   Optional: Fentry (for vfs_write forensics; falls back to tracepoint),
//             SendSignal (for SIGKILL/SIGSTOP; falls back to deny-only)
//
// Process control:
//   Required: LSM, HashOfMaps, BTF
//   Optional: SendSignal (for kill/suspend actions)
var SubsystemRequirements = map[rules.Subsystem]SubsystemReqs{
	rules.SubsystemNetwork: {
		Required: []KernelFeature{
			FeatureXDP, FeatureTC, FeatureRingBuf,
			FeatureTailCalls, FeatureHashOfMaps, FeatureBTF,
		},
		Optional: []KernelFeature{
			FeatureProgReplace,
		},
	},
	rules.SubsystemFilesystem: {
		Required: []KernelFeature{
			FeatureLSM, FeatureRingBuf, FeatureHashOfMaps, FeatureBTF,
		},
		Optional: []KernelFeature{
			FeatureFentry, FeatureSendSignal,
		},
	},
	rules.SubsystemProcess: {
		Required: []KernelFeature{
			FeatureLSM, FeatureHashOfMaps, FeatureBTF,
		},
		Optional: []KernelFeature{
			FeatureSendSignal,
		},
	},
}

// ---------------------------------------------------------------------------
// FeatureSet — result of probing the running kernel.
// ---------------------------------------------------------------------------

// FeatureSet is the complete result of a kernel feature probe.
// Immutable after creation — the kernel's capabilities don't change
// at runtime (barring module loads, which we don't support).
type FeatureSet struct {
	// KernelVersion is the running kernel (e.g., "6.8.0-45-generic").
	KernelVersion string

	// Available maps each feature to its probe result.
	Available map[KernelFeature]bool

	// LSMEnabled is true when BOTH conditions are met:
	//   1. CONFIG_BPF_LSM=y in the kernel config
	//   2. "bpf" appears in the lsm= boot parameter
	// Many distros compile with CONFIG_BPF_LSM=y but don't enable it
	// in the boot params. Both must be true.
	LSMEnabled bool

	// BTFAvailable is true when CONFIG_DEBUG_INFO_BTF=y and
	// /sys/kernel/btf/vmlinux exists. Required for CO-RE.
	BTFAvailable bool

	// MaxTailCalls is the kernel-enforced limit (currently 33).
	// Read from the kernel at probe time rather than hardcoded,
	// in case a future kernel changes this.
	MaxTailCalls int
}

// Supports returns true if a specific feature is available.
func (fs *FeatureSet) Supports(f KernelFeature) bool {
	if fs.Available == nil {
		return false
	}
	return fs.Available[f]
}

// CheckSubsystem evaluates whether all required features for a subsystem
// are available. Returns:
//   - ok:      true if ALL required features are present
//   - missing: slice of required features that are NOT available
//   - degraded: slice of optional features that are NOT available
func (fs *FeatureSet) CheckSubsystem(sub rules.Subsystem) (ok bool, missing []KernelFeature, degraded []KernelFeature) {
	reqs, exists := SubsystemRequirements[sub]
	if !exists {
		return false, nil, nil
	}

	for _, f := range reqs.Required {
		if !fs.Supports(f) {
			missing = append(missing, f)
		}
	}

	for _, f := range reqs.Optional {
		if !fs.Supports(f) {
			degraded = append(degraded, f)
		}
	}

	ok = len(missing) == 0
	return ok, missing, degraded
}

// EnabledSubsystems returns all subsystems whose required features are
// fully satisfied. Used at startup to determine which eBPF programs to load.
func (fs *FeatureSet) EnabledSubsystems() []rules.Subsystem {
	var enabled []rules.Subsystem
	for _, sub := range []rules.Subsystem{
		rules.SubsystemNetwork,
		rules.SubsystemFilesystem,
		rules.SubsystemProcess,
	} {
		ok, _, _ := fs.CheckSubsystem(sub)
		if ok {
			enabled = append(enabled, sub)
		}
	}
	return enabled
}

// UnavailableReason returns a human-readable explanation of why a
// feature is not available, including the minimum kernel version needed.
func UnavailableReason(f KernelFeature, kernelVersion string) string {
	minVer, ok := FeatureMinKernel[f]
	if !ok {
		return fmt.Sprintf("feature %q is unknown", f)
	}
	return fmt.Sprintf(
		"feature %q requires kernel >= %s (running: %s)",
		f, minVer, kernelVersion,
	)
}

// ---------------------------------------------------------------------------
// FeatureDetector — interface for probing kernel capabilities.
// ---------------------------------------------------------------------------

// FeatureDetector probes the running kernel for available eBPF capabilities.
// Must be called before any program loading to determine which subsystems
// to activate.
//
// Implementation uses:
//   - bpf(BPF_PROG_LOAD) with minimal programs to probe feature support
//   - /proc/config.gz or /boot/config-$(uname -r) for CONFIG_BPF_LSM
//   - /proc/cmdline for lsm= boot parameter
//   - /sys/kernel/btf/vmlinux existence for BTF
//   - uname() for kernel version string
//
// The result is cached after the first Detect() call — subsequent calls
// return the cached FeatureSet without re-probing.
type FeatureDetector interface {
	// Detect performs a full probe and returns the complete feature set.
	// Thread-safe; caches the result after the first call.
	Detect(ctx context.Context) (*FeatureSet, error)

	// Supports is a convenience wrapper: calls Detect() if needed,
	// then checks a single feature.
	Supports(ctx context.Context, feature KernelFeature) (bool, error)

	// CheckSubsystem is a convenience wrapper: calls Detect() if needed,
	// then evaluates all requirements for a subsystem.
	// Returns (ok, missingRequired, missingOptional, error).
	CheckSubsystem(ctx context.Context, sub rules.Subsystem) (bool, []KernelFeature, []KernelFeature, error)
}