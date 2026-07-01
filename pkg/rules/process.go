package rules

import "fmt"

// ProcessRule represents a process execution or privilege control policy.
//
// Threat coverage:
//   - Container escape via namespace manipulation (security_capable hook)
//   - Execution of dropped binaries (security_bprm_check + inode allowlist)
//   - Privilege escalation via SUID abuse (bprm_check + setattr interaction)
//   - Reverse shell spawning (inode allowlist blocks unauthorized interpreters)
//   - SUID binary planting (security_inode_setattr blocks chmod +s)
type ProcessRule struct {
	ID          string            `yaml:"id"`
	ProcessType RuleType          `yaml:"type"`                 // TypeProcessExec, TypeProcessSetattr, TypeProcessCaps
	Binary      string            `yaml:"binary"`               // Path to binary, resolved to (dev,inode) at compile time
	Device      uint32            `yaml:"device"`               // Populated by compiler from Binary; manual override possible
	Inode       uint64            `yaml:"inode"`                // Populated by compiler from Binary; manual override possible
	Capability  string            `yaml:"capability,omitempty"` // e.g., "cap_sys_admin" (only for TypeProcessCaps)
	RuleAction  Action            `yaml:"action"`
	Remediation RemediationConfig `yaml:"remediation,omitempty"`
}

func (r *ProcessRule) RuleID() string       { return r.ID }
func (r *ProcessRule) Type() RuleType       { return r.ProcessType }
func (r *ProcessRule) Subsystem() Subsystem { return SubsystemProcess }

// WatchedPath returns the binary path the compiler will stat() to
// resolve the inode. See FSRule.WatchedPath for the broader rationale.
// Capability rules (no binary) and hand-keyed Inode rules return "".
func (r *ProcessRule) WatchedPath() string { return r.Binary }

func (r *ProcessRule) Validate() error {
	if r.ID == "" {
		return &ValidationError{RuleID: "(empty)", Field: "id", Reason: "must not be empty"}
	}

	switch r.ProcessType {
	case TypeProcessExec:
		return r.validateExec()
	case TypeProcessSetattr:
		return r.validateSetattr()
	case TypeProcessCaps:
		return r.validateCaps()
	default:
		return &ValidationError{
			RuleID: r.ID,
			Field:  "type",
			Reason: fmt.Sprintf("must be %q, %q, or %q — got %q",
				TypeProcessExec, TypeProcessSetattr, TypeProcessCaps, r.ProcessType),
		}
	}
}

// validateExec checks rules for security_bprm_check (execution control).
func (r *ProcessRule) validateExec() error {
	if r.Binary == "" && r.Inode == 0 {
		return &ValidationError{
			RuleID: r.ID,
			Field:  "binary",
			Reason: "binary path or inode required for exec rules",
		}
	}
	// Exec rules support: deny (block execution), allow (allowlist entry),
	// kill (terminate the process attempting exec), audit (log only).
	if !actionAllowed(r.ProcessType, r.RuleAction) {
		return actionError(r.ID, r.ProcessType, r.RuleAction)
	}
	return nil
}

// validateSetattr checks rules for security_inode_setattr (SUID/SGID control).
func (r *ProcessRule) validateSetattr() error {
	// Setattr rules support deny or audit — the only purpose is blocking
	// (or logging) chmod +s.
	if !actionAllowed(r.ProcessType, r.RuleAction) {
		return actionError(r.ID, r.ProcessType, r.RuleAction)
	}
	return nil
}

// validateCaps checks rules for security_capable (capability restriction).
func (r *ProcessRule) validateCaps() error {
	if r.Capability == "" {
		return &ValidationError{
			RuleID: r.ID,
			Field:  "capability",
			Reason: "capability field is required for caps rules (e.g., cap_sys_admin)",
		}
	}
	if !validCapability(r.Capability) {
		return &ValidationError{
			RuleID: r.ID,
			Field:  "capability",
			Reason: fmt.Sprintf("unknown capability %q", r.Capability),
		}
	}
	if !actionAllowed(r.ProcessType, r.RuleAction) {
		return actionError(r.ID, r.ProcessType, r.RuleAction)
	}
	return nil
}

// validCapability checks against the capabilities we actually handle, defined
// once in knownCapabilities (see schema.go) and shared with KnownCapabilities()
// so the validator and any UI picker can never disagree.
func validCapability(cap string) bool {
	return knownCapabilities[cap]
}
