package rules

import "fmt"

// FSRule represents a filesystem integrity rule.
//
// Threat coverage:
//   - Ransomware (mass write detection via fentry on vfs_write)
//   - Credential file tampering (/etc/passwd, /etc/shadow, etc.)
//   - Log tampering (writes/unlinks to /var/log/*)
//   - Rootkit staging (writes to /lib, /usr/lib, /etc/cron.d)
//   - SUID binary planting (chmod +s detection via setattr hook)
type FSRule struct {
	ID          string            `yaml:"id"`
	FSRuleType  RuleType          `yaml:"type"`   // TypeFSBlock or TypeFSAudit
	Path        string            `yaml:"path"`   // Filesystem path, resolved to (dev,inode) at compile time
	Device      uint32            `yaml:"device"` // Populated by compiler from Path; manual override possible
	Inode       uint64            `yaml:"inode"`  // Populated by compiler from Path; manual override possible
	RuleAction  Action            `yaml:"action"` // deny, audit, kill, suspend
	Remediation RemediationConfig `yaml:"remediation,omitempty"`
}

func (r *FSRule) RuleID() string       { return r.ID }
func (r *FSRule) Type() RuleType       { return r.FSRuleType }
func (r *FSRule) Subsystem() Subsystem { return SubsystemFilesystem }

// WatchedPath returns the filesystem path the compiler will stat() to
// resolve the inode for this rule. The reconciler uses this to keep
// its PathWatcher's watch set in sync — when this path is replaced
// (apt upgrade etc.) the inode changes and the policy map needs to be
// re-keyed. Returns empty when the rule was hand-keyed by Inode and
// has no associated path.
func (r *FSRule) WatchedPath() string { return r.Path }

func (r *FSRule) Validate() error {
	if r.ID == "" {
		return &ValidationError{RuleID: "(empty)", Field: "id", Reason: "must not be empty"}
	}
	if r.FSRuleType != TypeFSBlock && r.FSRuleType != TypeFSAudit {
		return &ValidationError{
			RuleID: r.ID,
			Field:  "type",
			Reason: fmt.Sprintf("must be %q or %q, got %q", TypeFSBlock, TypeFSAudit, r.FSRuleType),
		}
	}
	if r.Path == "" && r.Inode == 0 {
		return &ValidationError{
			RuleID: r.ID,
			Field:  "path",
			Reason: "at least one of path or inode is required",
		}
	}

	// FS rules support deny, audit, kill (SIGKILL), suspend (SIGSTOP).
	// "drop" makes no sense — there's no packet to drop.
	switch r.RuleAction {
	case ActionDeny, ActionAudit, ActionKill, ActionSuspend:
		// valid
	default:
		return &ValidationError{
			RuleID: r.ID,
			Field:  "action",
			Reason: fmt.Sprintf("fs rules support deny, audit, kill, suspend — got %q", r.RuleAction),
		}
	}

	// Audit rules with kill/suspend actions are contradictory.
	// Audit means "allow but log"; kill means "terminate the process".
	if r.FSRuleType == TypeFSAudit && (r.RuleAction == ActionKill || r.RuleAction == ActionSuspend) {
		return &ValidationError{
			RuleID: r.ID,
			Field:  "action",
			Reason: "audit rules cannot use kill or suspend — use fs_block type instead",
		}
	}

	return nil
}