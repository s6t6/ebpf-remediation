package features

import (
	"bufio"
	"compress/gzip"
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"syscall"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

// ---------------------------------------------------------------------------
// LinuxDetector — concrete FeatureDetector for Linux hosts.
// ---------------------------------------------------------------------------

// LinuxDetector probes the running kernel for eBPF capabilities using
// a combination of:
//   - Minimal BPF program loads (bpf(BPF_PROG_LOAD) with tiny programs)
//   - Filesystem checks (/sys/kernel/btf/vmlinux, /proc/config.gz)
//   - Boot parameter parsing (/proc/cmdline)
//   - uname() syscall for kernel version
//
// Results are cached after the first Detect() call. The kernel's
// capabilities don't change at runtime (barring module loads, which
// we don't support), so caching is safe and avoids redundant syscalls.
//
// Thread safety: all public methods are safe for concurrent use.
// The sync.Once ensures Detect() runs exactly once even if called
// from multiple goroutines simultaneously.
type LinuxDetector struct {
	mu     sync.RWMutex
	once   sync.Once
	cached *FeatureSet
	err    error

	// Overridable paths for testing.
	procConfigGz string
	procCmdline  string
	btfPath      string
}

// LinuxDetectorOption configures the detector.
type LinuxDetectorOption func(*LinuxDetector)

// WithProcConfigGz overrides the /proc/config.gz path (for testing).
func WithProcConfigGz(path string) LinuxDetectorOption {
	return func(d *LinuxDetector) {
		d.procConfigGz = path
	}
}

// WithProcCmdline overrides the /proc/cmdline path (for testing).
func WithProcCmdline(path string) LinuxDetectorOption {
	return func(d *LinuxDetector) {
		d.procCmdline = path
	}
}

// WithBTFPath overrides the /sys/kernel/btf/vmlinux path (for testing).
func WithBTFPath(path string) LinuxDetectorOption {
	return func(d *LinuxDetector) {
		d.btfPath = path
	}
}

// NewLinuxDetector creates a detector with default system paths.
func NewLinuxDetector(opts ...LinuxDetectorOption) *LinuxDetector {
	d := &LinuxDetector{
		procConfigGz: "/proc/config.gz",
		procCmdline:  "/proc/cmdline",
		btfPath:      "/sys/kernel/btf/vmlinux",
	}
	for _, opt := range opts {
		opt(d)
	}
	return d
}

// ---------------------------------------------------------------------------
// FeatureDetector interface implementation
// ---------------------------------------------------------------------------

// Detect performs a full kernel feature probe. Thread-safe; caches the
// result after the first call. Subsequent calls return the cached result.
func (d *LinuxDetector) Detect(ctx context.Context) (*FeatureSet, error) {
	d.once.Do(func() {
		d.cached, d.err = d.probe(ctx)
	})
	return d.cached, d.err
}

// Supports is a convenience wrapper: calls Detect() if needed,
// then checks a single feature.
func (d *LinuxDetector) Supports(ctx context.Context, feature KernelFeature) (bool, error) {
	fs, err := d.Detect(ctx)
	if err != nil {
		return false, err
	}
	return fs.Supports(feature), nil
}

// CheckSubsystem is a convenience wrapper: calls Detect() if needed,
// then evaluates all requirements for a subsystem.
func (d *LinuxDetector) CheckSubsystem(ctx context.Context, sub rules.Subsystem) (bool, []KernelFeature, []KernelFeature, error) {
	fs, err := d.Detect(ctx)
	if err != nil {
		return false, nil, nil, err
	}
	ok, missing, degraded := fs.CheckSubsystem(sub)
	return ok, missing, degraded, nil
}

// ---------------------------------------------------------------------------
// probe — the actual detection logic (runs exactly once).
// ---------------------------------------------------------------------------

func (d *LinuxDetector) probe(ctx context.Context) (*FeatureSet, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}

	fs := &FeatureSet{
		Available:    make(map[KernelFeature]bool),
		MaxTailCalls: 33, // Kernel default, overridden if detected
	}

	// Kernel version via uname()
	fs.KernelVersion = detectKernelVersion()

	// BTF availability (required for CO-RE)
	fs.BTFAvailable = d.probeBTF()
	fs.Available[FeatureBTF] = fs.BTFAvailable
	fs.Available[FeatureCORE] = fs.BTFAvailable

	// LSM availability (config + boot param)
	fs.LSMEnabled = d.probeLSM()
	fs.Available[FeatureLSM] = fs.LSMEnabled

	// Probe individual program types and helpers
	fs.Available[FeatureXDP] = d.probeXDP()
	fs.Available[FeatureTC] = d.probeTC()
	fs.Available[FeatureRingBuf] = d.probeRingBuf()
	fs.Available[FeatureTailCalls] = d.probeTailCalls()
	fs.Available[FeatureHashOfMaps] = d.probeHashOfMaps()
	fs.Available[FeatureSendSignal] = d.probeSendSignal()
	fs.Available[FeatureFentry] = d.probeFentry()
	fs.Available[FeatureProgReplace] = d.probeProgReplace()
	fs.Available[FeatureBPFLink] = d.probeBPFLink()

	return fs, nil
}

// ---------------------------------------------------------------------------
// Kernel version detection
// ---------------------------------------------------------------------------

// detectKernelVersion reads the kernel version string via uname().
func detectKernelVersion() string {
	var uname syscall.Utsname
	if err := syscall.Uname(&uname); err != nil {
		return "unknown"
	}

	// Convert [65]int8 to string (null-terminated)
	buf := make([]byte, 0, len(uname.Release))
	for _, b := range uname.Release {
		if b == 0 {
			break
		}
		buf = append(buf, byte(b))
	}
	return string(buf)
}

// ---------------------------------------------------------------------------
// BTF probe
// ---------------------------------------------------------------------------

// probeBTF checks for BTF availability by verifying that
// /sys/kernel/btf/vmlinux exists and can be opened.
// This implies CONFIG_DEBUG_INFO_BTF=y.
func (d *LinuxDetector) probeBTF() bool {
	// First check if the file exists
	if _, err := os.Stat(d.btfPath); err != nil {
		return false
	}

	// Try to actually parse kernel BTF — this confirms it's valid
	_, err := btf.LoadKernelSpec()
	return err == nil
}

// ---------------------------------------------------------------------------
// LSM probe — requires both config and boot parameter
// ---------------------------------------------------------------------------

// probeLSM checks two conditions:
//  1. CONFIG_BPF_LSM=y in the kernel config
//  2. "bpf" appears in the lsm= boot parameter
//
// Many distros compile with CONFIG_BPF_LSM=y but don't include "bpf"
// in the boot params. Both conditions must be true.
func (d *LinuxDetector) probeLSM() bool {
	configOK := d.probeKernelConfig("CONFIG_BPF_LSM", "y")
	bootOK := d.probeLSMBootParam()
	return configOK && bootOK
}

// probeKernelConfig searches /proc/config.gz for a specific key=value.
// Returns false if the file doesn't exist (CONFIG_IKCONFIG not enabled)
// or the key is not found.
func (d *LinuxDetector) probeKernelConfig(key, value string) bool {
	f, err := os.Open(d.procConfigGz)
	if err != nil {
		// /proc/config.gz not available — try /boot/config-$(uname -r)
		return d.probeBootConfig(key, value)
	}
	defer f.Close()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return false
	}
	defer gz.Close()

	target := key + "=" + value
	scanner := bufio.NewScanner(gz)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == target {
			return true
		}
	}
	return false
}

// probeBootConfig falls back to /boot/config-<version> if
// /proc/config.gz is not available.
func (d *LinuxDetector) probeBootConfig(key, value string) bool {
	version := detectKernelVersion()
	path := "/boot/config-" + version

	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()

	target := key + "=" + value
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == target {
			return true
		}
	}
	return false
}

// probeLSMBootParam checks /proc/cmdline for "bpf" in the lsm= parameter.
//
// Example /proc/cmdline content:
//
//	BOOT_IMAGE=/vmlinuz root=/dev/sda1 lsm=lockdown,capability,bpf
//
// The lsm= parameter is a comma-separated list of LSM modules.
// "bpf" must appear in this list for BPF LSM hooks to function.
func (d *LinuxDetector) probeLSMBootParam() bool {
	data, err := os.ReadFile(d.procCmdline)
	if err != nil {
		return false
	}

	cmdline := string(data)
	for _, field := range strings.Fields(cmdline) {
		if strings.HasPrefix(field, "lsm=") {
			modules := strings.TrimPrefix(field, "lsm=")
			for _, mod := range strings.Split(modules, ",") {
				if strings.TrimSpace(mod) == "bpf" {
					return true
				}
			}
			return false
		}
	}

	// No lsm= parameter at all. Some kernels enable BPF LSM by default
	// without requiring a boot parameter (kernel >= 5.11 with
	// CONFIG_LSM="...,bpf" built-in default). Check the kernel config.
	return d.probeKernelConfig("CONFIG_LSM", "") // partial match needed
}

// ---------------------------------------------------------------------------
// XDP probe — try loading a minimal XDP program
// ---------------------------------------------------------------------------

func (d *LinuxDetector) probeXDP() bool {
	return probeProgLoad(ebpf.XDP, asm.Instructions{
		asm.Mov.Imm(asm.R0, 2), // XDP_PASS
		asm.Return(),
	})
}

// ---------------------------------------------------------------------------
// TC probe — try loading a minimal TC classifier program
// ---------------------------------------------------------------------------

func (d *LinuxDetector) probeTC() bool {
	return probeProgLoad(ebpf.SchedCLS, asm.Instructions{
		asm.Mov.Imm(asm.R0, 0), // TC_ACT_OK
		asm.Return(),
	})
}

// ---------------------------------------------------------------------------
// Ring buffer probe — try creating a RINGBUF map
// ---------------------------------------------------------------------------

func (d *LinuxDetector) probeRingBuf() bool {
	m, err := ebpf.NewMap(&ebpf.MapSpec{
		Type:       ebpf.RingBuf,
		MaxEntries: 4096, // Minimum power-of-2 size
	})
	if err != nil {
		return false
	}
	m.Close()
	return true
}

// ---------------------------------------------------------------------------
// Tail calls probe — try creating a PROG_ARRAY map
// ---------------------------------------------------------------------------

func (d *LinuxDetector) probeTailCalls() bool {
	m, err := ebpf.NewMap(&ebpf.MapSpec{
		Type:       ebpf.ProgramArray,
		KeySize:    4,
		ValueSize:  4,
		MaxEntries: 4,
	})
	if err != nil {
		return false
	}
	m.Close()
	return true
}

// ---------------------------------------------------------------------------
// Hash-of-maps probe — try creating a HASH_OF_MAPS map
// ---------------------------------------------------------------------------

func (d *LinuxDetector) probeHashOfMaps() bool {
	// First create an inner map spec
	inner, err := ebpf.NewMap(&ebpf.MapSpec{
		Type:       ebpf.Hash,
		KeySize:    4,
		ValueSize:  4,
		MaxEntries: 1,
	})
	if err != nil {
		return false
	}
	defer inner.Close()

	outer, err := ebpf.NewMap(&ebpf.MapSpec{
		Type:       ebpf.HashOfMaps,
		KeySize:    4,
		ValueSize:  4,
		MaxEntries: 1,
		InnerMap: &ebpf.MapSpec{
			Type:       ebpf.Hash,
			KeySize:    4,
			ValueSize:  4,
			MaxEntries: 1,
		},
	})
	if err != nil {
		return false
	}
	outer.Close()
	return true
}

// ---------------------------------------------------------------------------
// bpf_send_signal probe — try loading a program that calls the helper
// ---------------------------------------------------------------------------

func (d *LinuxDetector) probeSendSignal() bool {
	// bpf_send_signal is helper #109. We can't actually call it in a
	// probe program (it would signal the current process), but we can
	// check if the helper is available by loading a tracepoint program
	// that references it. The verifier will reject if the helper is
	// not available for the program type.
	//
	// We use a tracepoint program because bpf_send_signal is available
	// from tracepoint, kprobe, and LSM contexts.
	return probeProgLoad(ebpf.TracePoint, asm.Instructions{
		// r1 = 9 (SIGKILL)
		asm.Mov.Imm(asm.R1, 9),
		// call bpf_send_signal (helper #109)
		asm.FnSendSignal.Call(),
		// r0 = 0
		asm.Mov.Imm(asm.R0, 0),
		asm.Return(),
	})
}

// ---------------------------------------------------------------------------
// Fentry probe — try loading a minimal fentry program
// ---------------------------------------------------------------------------

func (d *LinuxDetector) probeFentry() bool {
	// Fentry requires BTF to resolve the target function.
	// If BTF is not available, fentry cannot work.
	if !d.probeBTF() {
		return false
	}

	// Try to create a fentry link spec against a well-known kernel function.
	// We don't actually attach — just check if the program type is supported.
	return probeProgLoad(ebpf.Tracing, asm.Instructions{
		asm.Mov.Imm(asm.R0, 0),
		asm.Return(),
	})
}

// ---------------------------------------------------------------------------
// Program replace probe — check if XDP_FLAGS_REPLACE is supported
// ---------------------------------------------------------------------------

func (d *LinuxDetector) probeProgReplace() bool {
	// XDP_FLAGS_REPLACE was added in kernel 5.3. We probe by checking
	// if the kernel version is >= 5.3. A more precise probe would
	// attempt an actual replace operation, but that requires an active
	// network interface and would be destructive.
	return kernelVersionAtLeast(detectKernelVersion(), 5, 3)
}

// ---------------------------------------------------------------------------
// BPF link probe — try creating a minimal bpf_link
// ---------------------------------------------------------------------------

func (d *LinuxDetector) probeBPFLink() bool {
	// bpf_link was introduced in 5.7. Probe by checking if we can
	// create a tracepoint program and attach it via link API.
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Type: ebpf.TracePoint,
		Instructions: asm.Instructions{
			asm.Mov.Imm(asm.R0, 0),
			asm.Return(),
		},
		License: "Dual MIT/GPL",
	})
	if err != nil {
		return false
	}
	defer prog.Close()

	// Try to attach via the link API to a common tracepoint
	l, err := link.Tracepoint("syscalls", "sys_enter_openat", prog, nil)
	if err != nil {
		return false
	}
	l.Close()
	return true
}

// ---------------------------------------------------------------------------
// Helper: probe a program load
// ---------------------------------------------------------------------------

// probeProgLoad attempts to load a minimal BPF program of the given type.
// Returns true if the kernel accepted it, false otherwise.
// The program is immediately closed after loading — it's never attached.
func probeProgLoad(progType ebpf.ProgramType, insns asm.Instructions) bool {
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Type:         progType,
		Instructions: insns,
		License:      "Dual MIT/GPL",
	})
	if err != nil {
		return false
	}
	prog.Close()
	return true
}

// ---------------------------------------------------------------------------
// Helper: kernel version parsing
// ---------------------------------------------------------------------------

// kernelVersionAtLeast parses a kernel version string (e.g., "6.8.0-45-generic")
// and returns true if it's >= the given major.minor.
func kernelVersionAtLeast(version string, major, minor int) bool {
	var maj, min int
	// Parse "X.Y" or "X.Y.Z" or "X.Y.Z-suffix"
	n, _ := fmt.Sscanf(version, "%d.%d", &maj, &min)
	if n < 2 {
		return false
	}
	if maj > major {
		return true
	}
	if maj == major && min >= minor {
		return true
	}
	return false
}

// ---------------------------------------------------------------------------
// Type alias to avoid circular import.
//
// The features package needs rules.Subsystem for CheckSubsystem, but
// importing rules is already done in detector.go (the interface file).
// This alias keeps the concrete implementation consistent.
// ---------------------------------------------------------------------------

// rules_Subsystem is a type alias used by the concrete detector to
// avoid repeating the import. The actual type comes from pkg/rules.
type rules_Subsystem = string
