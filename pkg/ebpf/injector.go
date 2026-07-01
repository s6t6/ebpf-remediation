package ebpf

import (
	"context"

	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

// ---------------------------------------------------------------------------
// MapInjector — writes compiled IR into pinned eBPF maps.
// ---------------------------------------------------------------------------

// MapInjector manages the kernel-side map state. It is the ONLY component
// that writes to eBPF maps — the compiler produces IR, the injector writes it.
//
// Atomic swap strategy (for policy maps backed by HASH_OF_MAPS):
//
//  1. Call GroupIRsByMap to batch IRs by target map
//  2. For each batch:
//     a. Create a new inner map (same spec as the existing inner map)
//     b. Populate it with ALL entries from the batch
//     c. Atomically swap the inner map FD in the outer HASH_OF_MAPS
//     d. Close the old inner map FD
//
// This guarantees the kernel NEVER reads partially-applied policy.
// At any given moment, a kernel-side eBPF program sees either the
// complete old policy set or the complete new policy set.
//
// For state tracking maps (LRU_HASH, PERCPU_ARRAY), the injector does NOT
// perform atomic swaps — these are written to directly because they contain
// runtime state, not declarative policy.
type MapInjector interface {
	// ApplyAtomic performs a full transactional policy update.
	// All IRs are grouped by MapName and each group is swapped atomically.
	//
	// If any single map swap fails, the entire operation is rolled back:
	// maps that were already swapped are reverted to their previous state.
	// This all-or-nothing semantic prevents split-brain policy.
	ApplyAtomic(ctx context.Context, irs []rules.IR) error

	// ApplyIncremental writes individual IR entries without a full swap.
	// Used for runtime state updates (e.g., adding an IP to the blocklist
	// from auto-remediation) that don't warrant a full reconciliation.
	//
	// NOT atomic — callers must understand that concurrent kernel reads
	// may see partial updates. Acceptable for state maps, not for policy.
	ApplyIncremental(ctx context.Context, irs []rules.IR) error

	// Delete removes specific keys from a map. Used by incremental
	// reconciliation when a rule is deleted from YAML.
	Delete(ctx context.Context, mapName string, keys [][]byte) error

	// Snapshot reads the current contents of a policy map.
	// Returns IR entries with SourceRuleID set to "" (the map doesn't
	// store rule IDs — only keys and values). The reconciler compares
	// Key+Value bytes against the compiled IR to detect drift.
	Snapshot(ctx context.Context, mapName string) ([]rules.IR, error)

	// MapNames returns the names of all maps the injector manages.
	// Used by the reconciler to enumerate maps for drift detection.
	MapNames(ctx context.Context) ([]string, error)

	// Close releases all held map file descriptors. Must be called
	// during daemon shutdown to avoid FD leaks.
	Close() error
}
