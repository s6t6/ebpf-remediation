package compiler

import (
	"context"
	"fmt"
	"sync"

	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

// ---------------------------------------------------------------------------
// DefaultEngine — the 1:1 rule-to-IR compiler engine.
// ---------------------------------------------------------------------------

// DefaultEngine is the initial "1:1 mapper" implementation of Engine.
// It validates each rule, finds the first registered RuleCompiler that
// can handle it, and delegates compilation. No optimisation, no merging,
// no conflict detection — just correct, predictable translation.
//
// Thread safety: Register and Process may be called from different
// goroutines (e.g., hot-reloading compiler plugins). A RWMutex protects
// the compiler slice.
type DefaultEngine struct {
	mu        sync.RWMutex
	compilers []RuleCompiler
}

// NewEngine creates an empty DefaultEngine with no registered compilers.
// Call Register() to add compilers before calling Process().
func NewEngine() *DefaultEngine {
	return &DefaultEngine{
		compilers: make([]RuleCompiler, 0),
	}
}

// Register adds a RuleCompiler to the engine. Returns the Engine interface
// for builder-style chaining. Thread-safe.
func (e *DefaultEngine) Register(rc RuleCompiler) Engine {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.compilers = append(e.compilers, rc)
	return e
}

// Process runs validate → route → compile for each rule.
//
// Pipeline per rule:
//  1. Check context cancellation (bail early under shutdown)
//  2. Call rule.Validate() — skip on failure, record error
//  3. Find a RuleCompiler via CanCompile() — skip if none found, record error
//  4. Call compiler.Compile() — skip on failure, record error
//  5. Append resulting IRs to the output slice
//
// Returns all successfully compiled IRs and all collected errors.
func (e *DefaultEngine) Process(ctx context.Context, parsed []rules.Rule) ([]rules.IR, []error) {
	e.mu.RLock()
	defer e.mu.RUnlock()

	var allIRs []rules.IR
	var allErrs []error

	for _, rule := range parsed {
		// 1. Respect context cancellation between rules
		select {
		case <-ctx.Done():
			allErrs = append(allErrs, fmt.Errorf("engine: context cancelled: %w", ctx.Err()))
			return allIRs, allErrs
		default:
		}

		// 2. Validate
		if err := rule.Validate(); err != nil {
			allErrs = append(allErrs, err)
			continue
		}

		// 3. Find compiler
		rc := e.findCompiler(rule)
		if rc == nil {
			allErrs = append(allErrs, &rules.CompileError{
				RuleID: rule.RuleID(),
				Reason: fmt.Sprintf("no registered compiler for rule type %q", rule.Type()),
			})
			continue
		}

		// 4. Compile
		irs, err := rc.Compile(ctx, rule)
		if err != nil {
			allErrs = append(allErrs, err)
			continue
		}

		// 5. Collect IRs
		allIRs = append(allIRs, irs...)
	}

	return allIRs, allErrs
}

// findCompiler returns the first registered compiler that can handle the rule,
// or nil if no compiler matches.
func (e *DefaultEngine) findCompiler(rule rules.Rule) RuleCompiler {
	for _, rc := range e.compilers {
		if rc.CanCompile(rule) {
			return rc
		}
	}
	return nil
}

// CompilerCount returns how many compilers are registered.
// Useful for startup health checks.
func (e *DefaultEngine) CompilerCount() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return len(e.compilers)
}
