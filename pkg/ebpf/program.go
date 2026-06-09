package ebpf

import "context"

// ---------------------------------------------------------------------------
// ProgramManager — full lifecycle of eBPF programs.
// ---------------------------------------------------------------------------

// ProgramManager handles loading, attaching, replacing, and reclaiming
// eBPF programs. It is the ONLY component that interacts with the kernel's
// program subsystem — everything else goes through this interface.
//
// Lifecycle phases:
//
//   Clean startup:
//     1. FeatureDetector determines available subsystems
//     2. ProgramManager.LoadAll() loads programs for enabled subsystems
//     3. ProgramManager.AttachAll() hooks them to XDP/TC/LSM targets
//
//   Crash recovery (daemon restarts, programs still pinned):
//     1. ProgramManager.Reclaim() scans /sys/fs/bpf/sentinel/ for pins
//     2. For each pinned program, verify it's still attached and healthy
//     3. Reclaimed programs are adopted — no reload needed
//     4. Programs that are pinned but detached are re-attached
//     5. Programs that are corrupt or stale are torn down and reloaded
//
//   Hot replacement (program update without traffic interruption):
//     1. Load new program version
//     2. Atomically replace via XDP_FLAGS_REPLACE / tc filter replace
//     3. Verify new program is running (check run count delta)
//     4. Close old program FD
//
//   Graceful shutdown:
//     1. DetachAll() removes all hooks
//     2. Programs remain pinned (for crash recovery on next start)
//        OR are unpinned (for clean uninstall) depending on config
//
// Tail call budget tracking:
//   The kernel enforces a maximum of 33 tail calls per execution chain.
//   ProgramManager tracks the allocated depth per pipeline:
//     XDP:      3 stages (parser → blocklist → rate limiter)
//     TC in:    2 stages (conntrack → L7 analysis)
//     TC out:   1 stage  (egress filter)
//     LSM:      1 per hook (no chaining)
//   Total used: 7 of 33. The manager rejects program registrations
//   that would exceed the budget for a pipeline.
type ProgramManager interface {
	// -----------------------------------------------------------------------
	// Individual program operations
	// -----------------------------------------------------------------------

	// Load reads the compiled CO-RE .o file, loads it into the kernel via
	// bpf(BPF_PROG_LOAD), and pins it to PinnedPath. The program is loaded
	// but NOT attached — call Attach() separately.
	//
	// If a program with the same name is already loaded, returns an error.
	// Use Replace() for atomic updates.
	Load(ctx context.Context, info ProgramInfo) error

	// Attach hooks a loaded program to its kernel target.
	// The program must already be loaded via Load() or Reclaim().
	Attach(ctx context.Context, name string) error

	// Detach removes a program's hook. The program remains loaded and
	// pinned — it can be re-attached via Attach() or replaced via Replace().
	Detach(ctx context.Context, name string) error

	// Replace atomically swaps a running program with a new version.
	// The old program is detached and closed; the new one takes its place
	// with zero packet/event loss (for XDP: uses XDP_FLAGS_REPLACE;
	// for TC: tc filter replace; for LSM: detach + attach is NOT atomic,
	// so there is a brief window — documented as a known limitation).
	Replace(ctx context.Context, info ProgramInfo) error

	// Unload detaches (if attached), unpins, and closes a program.
	// Used during clean uninstall when you don't want crash recovery.
	Unload(ctx context.Context, name string) error

	// -----------------------------------------------------------------------
	// Batch operations
	// -----------------------------------------------------------------------

	// LoadAll loads every program in the given slice. Stops on first error
	// and returns which programs were successfully loaded.
	LoadAll(ctx context.Context, programs []ProgramInfo) (loaded []string, err error)

	// AttachAll attaches every loaded program. Stops on first error.
	AttachAll(ctx context.Context) (attached []string, err error)

	// DetachAll detaches all attached programs. Best-effort — tries every
	// program and collects errors rather than stopping on the first.
	DetachAll(ctx context.Context) []error

	// -----------------------------------------------------------------------
	// Crash recovery
	// -----------------------------------------------------------------------

	// Reclaim scans the pinned path prefix for programs left by a previous
	// daemon instance. Returns info for programs it successfully reclaimed.
	//
	// Reclaim checks each pinned program:
	//   - Still loaded in kernel? (verify via bpf_obj_get)
	//   - Still attached to its target? (verify via netlink / bpf_link)
	//   - Match expected object hash? (detect stale compiled versions)
	//
	// Programs that pass all checks are adopted. Programs that fail are
	// cleaned up (unpinned + closed) and returned in the error.
	Reclaim(ctx context.Context) ([]ProgramInfo, []error)

	// -----------------------------------------------------------------------
	// Observability
	// -----------------------------------------------------------------------

	// Status returns runtime metrics for a single managed program.
	Status(ctx context.Context, name string) (ProgramStatus, error)

	// StatusAll returns status for every managed program.
	StatusAll(ctx context.Context) ([]ProgramStatus, error)

	// TailCallBudget returns the remaining tail call depth for a pipeline.
	// pipeline is one of "xdp", "tc_ingress", "tc_egress".
	// Returns (used, max, error).
	TailCallBudget(ctx context.Context, pipeline string) (used int, max int, err error)

	// -----------------------------------------------------------------------
	// Tail-call dispatch setup
	// -----------------------------------------------------------------------

	// RegisterTailCall writes a loaded program's FD into a pinned PROG_ARRAY
	// map at the given index, enabling bpf_tail_call from a caller program.
	//
	// MUST be called after the target program has been loaded but BEFORE the
	// caller program is attached — otherwise the very first kernel invocation
	// of the caller can hit an empty PROG_ARRAY slot and tail-call falls
	// through.
	//
	// The PROG_ARRAY map must already be pinned at pinPrefix/mapName (i.e.,
	// declared in a .o that has already been loaded). The target program must
	// be tracked by this ProgramManager (i.e., previously Load()ed).
	RegisterTailCall(ctx context.Context, mapName, programName string, index uint32) error
}