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
	if r.FSRuleType != TypeFSOpen && r.FSRuleType != TypeFSSetattr {
		return &ValidationError{
			RuleID: r.ID,
			Field:  "type",
			Reason: fmt.Sprintf("must be %q or %q, got %q", TypeFSOpen, TypeFSSetattr, r.FSRuleType),
		}
	}
	if r.Path == "" && r.Inode == 0 {
		return &ValidationError{
			RuleID: r.ID,
			Field:  "path",
			Reason: "at least one of path or inode is required",
		}
	}

	// Action validity is defined per type in the schema (validActionsByType):
	// fs_block accepts deny, audit, kill, suspend; fs_audit accepts only
	// deny, audit (kill/suspend on an audit rule are contradictory). "drop"
	// makes no sense here — there's no packet to drop.
	if !actionAllowed(r.FSRuleType, r.RuleAction) {
		return actionError(r.ID, r.FSRuleType, r.RuleAction)
	}

	return nil
}
