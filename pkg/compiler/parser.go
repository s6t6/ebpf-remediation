package compiler

import (
	"context"

	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

// ---------------------------------------------------------------------------
// Watch primitives — describe filesystem changes to the rule source.
// ---------------------------------------------------------------------------

// WatchOp describes the kind of change detected in the rule directory.
type WatchOp string

const (
	OpCreate WatchOp = "create"
	OpModify WatchOp = "modify"
	OpDelete WatchOp = "delete"
)

// WatchEvent carries enough context for the reconciler to decide whether
// to do an incremental update (recompile one file) or a full reconciliation.
type WatchEvent struct {
	// Path is the absolute path to the changed file.
	Path string

	// Operation is what happened — create, modify, or delete.
	Operation WatchOp
}

// ---------------------------------------------------------------------------
// RuleParser — reads rule definitions from an external source.
// ---------------------------------------------------------------------------

// RuleParser converts raw rule sources (YAML files on disk, API payloads, etc.)
// into typed Go structs that satisfy rules.Rule.
//
// Design decisions:
//   - Parse returns ([]rules.Rule, []error) — partial success. A single
//     malformed file must NOT prevent all other rules from loading. In a
//     security system, loading 99 of 100 rules is far better than loading 0.
//   - ParseFile exists for incremental updates triggered by WatchEvents.
//     The reconciler calls Parse on startup and ParseFile on change events.
//   - Watch returns a channel of WatchEvent (not bare struct{}) so the
//     reconciler knows WHAT changed and can act incrementally.
type RuleParser interface {
	// Parse loads and deserialises every rule file in the given directory
	// (recursing into subdirectories: network/, filesystem/, process/).
	// Each file is parsed independently. Files that fail produce an error
	// in the error slice; successfully parsed rules are still returned.
	Parse(ctx context.Context, directory string) ([]rules.Rule, []error)

	// ParseFile loads rules from a single file. Returns all rules defined
	// in that file, or an error if the file cannot be read or parsed.
	ParseFile(ctx context.Context, path string) ([]rules.Rule, error)

	// Watch monitors the rule directory for filesystem changes.
	// It emits WatchEvents on the returned channel. The channel is closed
	// when ctx is cancelled. Implementations should use fsnotify internally
	// and coalesce rapid successive events (debounce) to avoid thrashing.
	Watch(ctx context.Context, directory string) (<-chan WatchEvent, error)
}
