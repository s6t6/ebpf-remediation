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
	ID             string            `yaml:"id"`
	ProcessType    RuleType          `yaml:"type"`   // TypeProcessExec, TypeProcessSetattr, TypeProcessCaps
	Binary         string            `yaml:"binary"` // Path to binary, resolved to (dev,inode) at compile time
	Device         uint32            `yaml:"device"` // Populated by compiler from Binary; manual override possible
	Inode          uint64            `yaml:"inode"`  // Populated by compiler from Binary; manual override possible
	Capability     string            `yaml:"capability,omitempty"` // e.g., "cap_sys_admin" (only for TypeProcessCaps)
	RuleAction     Action            `yaml:"action"`
	Remediation    RemediationConfig `yaml:"remediation,omitempty"`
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
	switch r.RuleAction {
	case ActionDeny, ActionAllow, ActionKill, ActionAudit:
		// valid
	default:
		return &ValidationError{
			RuleID: r.ID,
			Field:  "action",
			Reason: fmt.Sprintf("exec rules support deny, allow, kill, audit — got %q", r.RuleAction),
		}
	}
	return nil
}

// validateSetattr checks rules for security_inode_setattr (SUID/SGID control).
func (r *ProcessRule) validateSetattr() error {
	// Setattr rules always deny — the only purpose is blocking chmod +s.
	if r.RuleAction != ActionDeny && r.RuleAction != ActionAudit {
		return &ValidationError{
			RuleID: r.ID,
			Field:  "action",
			Reason: fmt.Sprintf("setattr rules support deny or audit — got %q", r.RuleAction),
		}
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
	switch r.RuleAction {
	case ActionDeny, ActionAudit, ActionAllow:
		// valid
	default:
		return &ValidationError{
			RuleID: r.ID,
			Field:  "action",
			Reason: fmt.Sprintf("caps rules support deny, audit, allow — got %q", r.RuleAction),
		}
	}
	return nil
}

// validCapability checks against the capabilities we actually handle.
// This is deliberately a subset — only capabilities that are security-relevant
// for the threat model (namespace escapes, privilege escalation).
func validCapability(cap string) bool {
	known := map[string]bool{
		"cap_sys_admin":  true, // Namespace escapes (CVE-2022-0492)
		"cap_net_admin":  true, // Network namespace manipulation
		"cap_sys_ptrace": true, // Process injection
		"cap_setuid":     true, // UID manipulation
		"cap_setgid":     true, // GID manipulation
		"cap_dac_override": true, // Bypass file permission checks
		"cap_fowner":     true, // Bypass ownership checks
	}
	return known[cap]
}