package compiler

import (
	"context"

	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

// ---------------------------------------------------------------------------
// RuleCompiler — Strategy pattern: one implementation per rule category.
// ---------------------------------------------------------------------------

// RuleCompiler translates a single category of rules.Rule into the byte-level
// IR entries that the eBPF map injector will write to the kernel.
//
// Implementations exist per subsystem:
//   - NetworkCompiler  handles TypeNetworkIngress / TypeNetworkEgress
//   - FSCompiler       handles TypeFSBlock / TypeFSAudit
//   - ProcessCompiler  handles TypeProcessExec / TypeProcessSetattr / TypeProcessCaps
//
// Each compiler owns the byte-encoding contract for its map keys and values.
// The compiler knows network byte order, inode representation, action codes, etc.
// No other component in the system needs to understand those details.
type RuleCompiler interface {
	// CanCompile reports whether this compiler handles the given rule.
	// The Engine iterates registered compilers and uses the first one
	// that returns true. Implementations typically check rule.Type().
	CanCompile(rule rules.Rule) bool

	// Compile transforms a validated Rule into one or more IR entries.
	// A single rule may produce multiple IRs:
	//   - A CIDR block might expand into multiple map entries
	//   - A rule might write to both a policy map and a stats map
	//
	// Compile MUST NOT be called on a rule that fails Validate().
	// The Engine enforces this — individual compilers can assume valid input.
	//
	// Context is threaded through for future compilers that may perform
	// async work (DNS resolution, inode lookup via stat syscall, etc.).
	Compile(ctx context.Context, rule rules.Rule) ([]rules.IR, error)
}

// ---------------------------------------------------------------------------
// Engine — the top-level compilation coordinator.
// ---------------------------------------------------------------------------

// AdditiveMapNames lists maps where the reconciler manages KEY presence
// only — value comparison is skipped because the kernel mutates the
// stored value in place. Re-writing the userspace-seeded zero value on
// every reconcile tick would clobber the running state (e.g. reset rate
// limiter counters mid-window).
//
// Entries in these maps are still added (Missing) and removed (Stale)
// in the normal way; only the Modified path is suppressed.
func AdditiveMapNames() []string {
	return []string{
		MapXDPRateState,
	}
}

// PolicyMapNames lists every eBPF map the reconciler is responsible for.
// These are the maps that hold *declarative policy* — entries written from
// parsed YAML rules. The reconciler reads each one to compute drift and
// writes corrections to converge.
//
// Maps NOT in this list are runtime state maps owned by other components:
//   - net_runtime_blocklist: written by manager.Remediator on rate-limit /
//     port-scan events. The reconciler MUST ignore it; otherwise it would
//     classify the remediator's writes as "stale" entries and delete them.
//   - xdp_rate_state, drops_network, drops_*: runtime counters / state.
//   - rb_network, rb_filesystem, rb_process: ring buffers.
//
// If a future rule type writes to a new map, add the constant here.
func PolicyMapNames() []string {
	return []string{
		MapNetIngressV4, MapNetEgressV4,
		MapNetIngressV6, MapNetEgressV6,
		MapFSInodePolicy,
		MapProcExecPolicy, MapProcSetattrPolicy, MapProcCapsPolicy,
		// xdp_rate_state is also reconciler-managed, but only additively
		// (see AdditiveMapNames). The reconciler must include it in
		// PolicyMaps so missing/stale detection works; the value-compare
		// in computeDrift is skipped per-map.
		MapXDPRateState,
		// net_behavior_config holds the port-scan / SYN-flood thresholds
		// seeded from rules; value-compared so threshold edits converge.
		MapNetBehaviorConfig,
	}
}

// Engine orchestrates the full rule→IR pipeline:
//  1. Validate each rule (calls rule.Validate())
//  2. Route to the correct RuleCompiler (via CanCompile)
//  3. Compile to IR (via Compile)
//  4. Collect all IRs and all errors
//
// The current implementation is a 1:1 mapper — each rule produces IR
// independently. The interface is designed so a future "smart engine" can:
//   - Detect conflicting rules (two rules for the same IP with different actions)
//   - Merge overlapping CIDR ranges into a single LPM trie entry
//   - Optimise rule ordering for tail-call budget efficiency
//
// All of that happens behind this same interface — zero changes to the
// reconciler, injector, or any other consumer.
type Engine interface {
	// Register adds a RuleCompiler strategy to the engine.
	// Returns the Engine itself for builder-style chaining:
	//
	//   engine := compiler.NewEngine().
	//       Register(&NetworkCompiler{}).
	//       Register(&FSCompiler{}).
	//       Register(&ProcessCompiler{})
	//
	Register(rc RuleCompiler) Engine

	// Process runs the full validate→route→compile pipeline on all rules.
	//
	// Partial success: rules that fail validation or compilation produce
	// errors in the error slice, but do NOT prevent other rules from
	// compiling. The caller receives both the successful IRs and the
	// collected errors, and decides how to proceed (e.g., log errors
	// but inject the valid IRs, or reject the entire batch).
	//
	// Context cancellation: if ctx is cancelled mid-processing, the engine
	// stops immediately and returns whatever it has so far, plus ctx.Err().
	Process(ctx context.Context, parsed []rules.Rule) ([]rules.IR, []error)
}
