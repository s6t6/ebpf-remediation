package rules

import "fmt"

// ---------------------------------------------------------------------------
// ParseError — structural failure reading a rule file.
// ---------------------------------------------------------------------------

// ParseError indicates a YAML syntax or structural problem in a rule file.
// Returned by the parser when a file cannot be deserialized.
type ParseError struct {
	File    string // Path to the problematic file
	Line    int    // Line number, 0 if unknown
	Message string
}

func (e *ParseError) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("parse error in %s:%d: %s", e.File, e.Line, e.Message)
	}
	return fmt.Sprintf("parse error in %s: %s", e.File, e.Message)
}

// ---------------------------------------------------------------------------
// ValidationError — semantically invalid rule (parsed OK, but nonsensical).
// ---------------------------------------------------------------------------

// ValidationError indicates a rule that parsed correctly from YAML but
// contains invalid data — wrong action for the rule type, missing required
// fields, out-of-range values, etc.
type ValidationError struct {
	RuleID string
	Field  string
	Reason string
}

func (e *ValidationError) Error() string {
	return fmt.Sprintf("validation error [rule=%s, field=%s]: %s", e.RuleID, e.Field, e.Reason)
}

// ---------------------------------------------------------------------------
// CompileError — failure converting a valid rule into IR bytes.
// ---------------------------------------------------------------------------

// CompileError indicates that a validated rule could not be translated
// into its byte-level IR. This typically means a missing inode resolution,
// an unsupported address family, or an internal bug.
type CompileError struct {
	RuleID string
	Reason string
}

func (e *CompileError) Error() string {
	return fmt.Sprintf("compile error [rule=%s]: %s", e.RuleID, e.Reason)
}

// ---------------------------------------------------------------------------
// InjectionError — failure writing IR to an eBPF map.
// ---------------------------------------------------------------------------

// InjectionError indicates that compiled IR could not be written to the
// target eBPF map. Causes include: map not pinned, wrong key/value size,
// map full, permission denied.
type InjectionError struct {
	MapName string
	RuleID  string
	Reason  string
}

func (e *InjectionError) Error() string {
	return fmt.Sprintf("injection error [map=%s, rule=%s]: %s", e.MapName, e.RuleID, e.Reason)
}

// ---------------------------------------------------------------------------
// FeatureUnavailableError — required kernel capability is missing.
// ---------------------------------------------------------------------------

// FeatureUnavailableError is returned when a rule targets a subsystem
// whose kernel features are not available on this host. The subsystem
// degrades gracefully rather than crashing.
type FeatureUnavailableError struct {
	Feature   string
	Reason    string
	Subsystem Subsystem
}

func (e *FeatureUnavailableError) Error() string {
	return fmt.Sprintf("feature unavailable [%s, subsystem=%s]: %s",
		e.Feature, e.Subsystem, e.Reason)
}

// ---------------------------------------------------------------------------
// RemediationError — failure during auto-remediation.
// ---------------------------------------------------------------------------

// RemediationError indicates a failure during automated response.
// Includes the action that was attempted so the circuit breaker can
// decide whether to retry, escalate, or back off.
type RemediationError struct {
	RuleID          string
	AttemptedAction Action
	Reason          string
}

func (e *RemediationError) Error() string {
	return fmt.Sprintf("remediation error [rule=%s, action=%s]: %s",
		e.RuleID, e.AttemptedAction, e.Reason)
}
