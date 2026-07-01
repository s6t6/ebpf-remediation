package ebpf

import (
	"fmt"

	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

// ---------------------------------------------------------------------------
// HookType — where in the kernel an eBPF program attaches.
// ---------------------------------------------------------------------------

// HookType identifies the eBPF attachment point.
type HookType string

const (
	HookXDP        HookType = "xdp"
	HookTCIngress  HookType = "tc_ingress"
	HookTCEgress   HookType = "tc_egress"
	HookLSM        HookType = "lsm"
	HookFentry     HookType = "fentry"
	HookTracepoint HookType = "tracepoint"
)

// ValidHookType returns true if the hook type is known.
func ValidHookType(h HookType) bool {
	switch h {
	case HookXDP, HookTCIngress, HookTCEgress, HookLSM, HookFentry, HookTracepoint:
		return true
	default:
		return false
	}
}

// ---------------------------------------------------------------------------
// ProgramInfo — describes an eBPF program to load and attach.
// ---------------------------------------------------------------------------

// ProgramInfo carries everything the ProgramManager needs to load, attach,
// pin, and replace an eBPF program. Populated from daemon configuration,
// NOT from YAML rules — rules control map data, not programs.
type ProgramInfo struct {
	// Name is the logical identifier, e.g., "xdp_blocklist", "lsm_file_open".
	// Must be unique across all managed programs.
	Name string

	// ObjectPath is the path to the compiled CO-RE .o file.
	// Example: "bpf/xdp_pipeline.o"
	ObjectPath string

	// Hook identifies where this program attaches.
	Hook HookType

	// AttachTo is hook-specific:
	//   XDP/TC:       network interface name (e.g., "eth0")
	//   LSM:          LSM hook function (e.g., "security_file_open")
	//   Fentry:       kernel function name (e.g., "vfs_write")
	//   Tracepoint:   tracepoint path (e.g., "syscalls/sys_enter_write")
	AttachTo string

	// PinnedPath is where the program is pinned under /sys/fs/bpf.
	// Enables crash recovery — the daemon can reclaim pinned programs.
	// Example: "/sys/fs/bpf/sentinel/xdp_blocklist"
	PinnedPath string

	// TailCallIndex is the index in the BPF_PROG_ARRAY for this program.
	// -1 means this program is not a tail call target (it's a root program).
	TailCallIndex int

	// Subsystem ties this program to a feature-gated subsystem.
	// If the subsystem's required kernel features are unavailable,
	// the ProgramManager skips loading this program entirely.
	Subsystem rules.Subsystem
}

// Validate checks that all required fields are populated and consistent.
func (p *ProgramInfo) Validate() error {
	if p.Name == "" {
		return fmt.Errorf("program info: name must not be empty")
	}
	if p.ObjectPath == "" {
		return fmt.Errorf("program %q: object_path must not be empty", p.Name)
	}
	if !ValidHookType(p.Hook) {
		return fmt.Errorf("program %q: unknown hook type %q", p.Name, p.Hook)
	}
	if p.AttachTo == "" {
		return fmt.Errorf("program %q: attach_to must not be empty", p.Name)
	}
	if p.PinnedPath == "" {
		return fmt.Errorf("program %q: pinned_path must not be empty", p.Name)
	}
	return nil
}

// ---------------------------------------------------------------------------
// ProgramStatus — runtime state of a loaded program.
// ---------------------------------------------------------------------------

// ProgramStatus reports the health and activity of a managed eBPF program.
// Read from kernel via bpf_prog_info.
type ProgramStatus struct {
	// Info is the original program descriptor.
	Info ProgramInfo

	// Loaded is true if the program is in the kernel's program store.
	Loaded bool

	// Attached is true if the program is hooked to its target.
	// A program can be loaded but not attached (e.g., during replacement).
	Attached bool

	// ProgramID is the kernel-assigned identifier (from bpf_prog_info).
	ProgramID uint32

	// RunCount is how many times the program has been invoked.
	RunCount uint64

	// RunTimeNs is cumulative execution time in nanoseconds.
	RunTimeNs uint64
}

// Healthy returns true if the program is both loaded and attached.
func (s *ProgramStatus) Healthy() bool {
	return s.Loaded && s.Attached
}

// ---------------------------------------------------------------------------
// Event types — what the kernel sends through ring buffers.
// ---------------------------------------------------------------------------

// EventType is a uint32 discriminator sent as the first field of every
// ring buffer record. Each subsystem defines its own event codes.
type EventType uint32

// Network event types (0x01xx)
const (
	EventPacketBlocked    EventType = 0x0100 // XDP_DROP or TC_ACT_SHOT fired
	EventRateLimitHit     EventType = 0x0101 // Source exceeded packets/sec threshold
	EventPortScanDetected EventType = 0x0102 // Source hit N distinct ports in window
	EventL7Anomaly        EventType = 0x0103 // TC detected suspicious L7 pattern
	EventConnTrackNew     EventType = 0x0104 // New connection tracked
	// EventAuditHit fires when a rule with action=audit matches. The kernel
	// passed the packet — this is observe-only. Userspace classifier maps
	// it to ActionAlertOnly. Distinct from EventPacketBlocked so audit-mode
	// rules don't trigger source auto-blocking.
	EventAuditHit EventType = 0x0105
	// EventSynFlood fires when a source exceeds the half-open-connection
	// threshold: more TCP SYNs that never completed a handshake (no matching
	// ACK) than configured. Correlated detection, so a legitimate burst of
	// completed connections does NOT trigger it. Maps to ActionBlockSource.
	EventSynFlood EventType = 0x0106
	// EventDryRunDrop fires when a drop rule with dry-run set matches: the
	// packet was passed (not dropped) and this reports what WOULD have been
	// blocked. Alert-only — never auto-blocks the source.
	EventDryRunDrop EventType = 0x0107
)

// Filesystem event types (0x02xx)
const (
	EventFileBlocked      EventType = 0x0200 // LSM denied file_open
	EventFileAudit        EventType = 0x0201 // Write to monitored file (allowed, logged)
	EventSUIDAttempt      EventType = 0x0202 // chmod +s blocked by setattr hook
	EventRansomwareSignal EventType = 0x0203 // Mass write pattern detected
)

// Process event types (0x03xx)
const (
	EventExecBlocked    EventType = 0x0300 // security_bprm_check denied execution
	EventCapabilityDeny EventType = 0x0301 // security_capable blocked a capability
	EventSetuidAttempt  EventType = 0x0302 // Unauthorized UID change attempted
	EventProcessKilled  EventType = 0x0303 // bpf_send_signal(SIGKILL) sent
	EventProcessStopped EventType = 0x0304 // bpf_send_signal(SIGSTOP) sent
)

// eventTypeNames provides human-readable names for logging and metrics.
var eventTypeNames = map[EventType]string{
	EventPacketBlocked:    "packet_blocked",
	EventRateLimitHit:     "rate_limit_hit",
	EventPortScanDetected: "port_scan_detected",
	EventL7Anomaly:        "l7_anomaly",
	EventConnTrackNew:     "conntrack_new",
	EventAuditHit:         "audit_hit",
	EventSynFlood:         "syn_flood",
	EventDryRunDrop:       "dryrun_drop",
	EventFileBlocked:      "file_blocked",
	EventFileAudit:        "file_audit",
	EventSUIDAttempt:      "suid_attempt",
	EventRansomwareSignal: "ransomware_signal",
	EventExecBlocked:      "exec_blocked",
	EventCapabilityDeny:   "capability_deny",
	EventSetuidAttempt:    "setuid_attempt",
	EventProcessKilled:    "process_killed",
	EventProcessStopped:   "process_stopped",
}

// String returns the human-readable name for an EventType.
func (et EventType) String() string {
	if name, ok := eventTypeNames[et]; ok {
		return name
	}
	return fmt.Sprintf("unknown_event(0x%04x)", uint32(et))
}

// SubsystemFor returns which subsystem generated this event type,
// derived from the high byte: 0x01=network, 0x02=filesystem, 0x03=process.
func (et EventType) SubsystemFor() rules.Subsystem {
	switch et & 0xFF00 {
	case 0x0100:
		return rules.SubsystemNetwork
	case 0x0200:
		return rules.SubsystemFilesystem
	case 0x0300:
		return rules.SubsystemProcess
	default:
		return rules.Subsystem(fmt.Sprintf("unknown(0x%04x)", uint32(et)))
	}
}

// ---------------------------------------------------------------------------
// Event — a single record read from a kernel ring buffer.
// ---------------------------------------------------------------------------

// Event represents one ring buffer record delivered to userspace.
// The EventStreamer reads raw bytes, populates this struct, and sends
// it on the subscriber channel.
type Event struct {
	// Subsystem identifies which ring buffer this came from.
	Subsystem rules.Subsystem

	// Timestamp is the kernel timestamp (ktime_get_ns) when the event fired.
	Timestamp uint64

	// CPU is the processor core that generated the event.
	CPU int

	// Type is the event discriminator parsed from the first 4 bytes.
	Type EventType

	// PID is the process ID associated with the event (0 for network events
	// that have no process context, e.g., XDP).
	PID uint32

	// Comm is the process name (up to 16 bytes, from task_struct->comm).
	// Empty for network events without process context.
	Comm string

	// RawData is the full raw byte payload from the ring buffer.
	// Subsystem-specific handlers decode this into detailed structs.
	RawData []byte
}

// ---------------------------------------------------------------------------
// MapBatch — groups IRs by target map for atomic swap operations.
// ---------------------------------------------------------------------------

// MapBatch groups IR entries by their target map name. The MapInjector
// uses this to perform atomic inner-map swaps: all entries for a given
// map are written to a new inner map, then the inner map FD is swapped
// atomically in the outer HASH_OF_MAPS.
type MapBatch struct {
	MapName string
	Entries []rules.IR
}

// GroupIRsByMap takes a flat slice of IR entries and groups them by MapName.
// Returns batches in deterministic order (sorted by map name) so that
// tests can make reliable assertions and the injector processes maps
// in a predictable sequence.
func GroupIRsByMap(irs []rules.IR) []MapBatch {
	if len(irs) == 0 {
		return nil
	}

	// Collect into a map first
	grouped := make(map[string][]rules.IR)
	var order []string // Preserve first-seen order, then sort

	for _, ir := range irs {
		if _, exists := grouped[ir.MapName]; !exists {
			order = append(order, ir.MapName)
		}
		grouped[ir.MapName] = append(grouped[ir.MapName], ir)
	}

	// Sort for determinism
	sortStrings(order)

	batches := make([]MapBatch, 0, len(order))
	for _, name := range order {
		batches = append(batches, MapBatch{
			MapName: name,
			Entries: grouped[name],
		})
	}
	return batches
}

// sortStrings is a minimal insertion sort to avoid importing "sort"
// for a small slice of map names (typically 3-6 entries).
func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}
