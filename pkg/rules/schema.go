package rules

import (
	"fmt"
	"sort"
	"strings"
)

// ---------------------------------------------------------------------------
// Rule schema — the single source of truth for what each rule type accepts.
//
// Both the validators in this package AND any rule-authoring UI consume these,
// so the two can never drift: a UI that renders ValidActions(t) offers exactly
// the actions Validate(t) will accept. schema_test.go pins that invariant.
// ---------------------------------------------------------------------------

// validActionsByType lists, per rule type, the actions Validate accepts.
// This is the authoritative table; the per-type Validate methods enforce it.
var validActionsByType = map[RuleType][]Action{
	TypeNetworkIngress: {ActionDrop, ActionAllow, ActionAudit},
	TypeNetworkEgress:  {ActionDrop, ActionAllow, ActionAudit},
	TypeFSOpen:         {ActionDeny, ActionAudit, ActionKill, ActionSuspend},
	TypeFSSetattr:      {ActionDeny, ActionAudit, ActionKill, ActionSuspend},
	TypeProcessExec:    {ActionDeny, ActionAllow, ActionKill, ActionAudit},
	TypeProcessSetattr: {ActionDeny, ActionAudit},
	TypeProcessCaps:    {ActionDeny, ActionAudit, ActionAllow},
}

// ValidActions returns the actions accepted for the given rule type, in a
// stable order suitable for rendering. Unknown types return nil.
func ValidActions(t RuleType) []Action {
	src := validActionsByType[t]
	out := make([]Action, len(src))
	copy(out, src)
	return out
}

// actionAllowed reports whether action is valid for rule type t.
func actionAllowed(t RuleType, a Action) bool {
	for _, x := range validActionsByType[t] {
		if x == a {
			return true
		}
	}
	return false
}

// actionError builds the standard "unsupported action" validation error,
// listing the actions this type does accept.
func actionError(ruleID string, t RuleType, got Action) *ValidationError {
	allowed := make([]string, 0, len(validActionsByType[t]))
	for _, a := range validActionsByType[t] {
		allowed = append(allowed, string(a))
	}
	return &ValidationError{
		RuleID: ruleID,
		Field:  "action",
		Reason: fmt.Sprintf("%s rules support %s — got %q",
			t, strings.Join(allowed, ", "), got),
	}
}

// ---------------------------------------------------------------------------
// Capabilities
// ---------------------------------------------------------------------------

// knownCapabilities is the set of capabilities process_caps rules may target.
// Deliberately a subset — only those that matter for the threat model
// (namespace escapes, privilege escalation, process injection).
var knownCapabilities = map[string]bool{
	"cap_sys_admin":    true, // Namespace escapes (CVE-2022-0492)
	"cap_net_admin":    true, // Network namespace manipulation
	"cap_sys_ptrace":   true, // Process injection
	"cap_setuid":       true, // UID manipulation
	"cap_setgid":       true, // GID manipulation
	"cap_dac_override": true, // Bypass file permission checks
	"cap_fowner":       true, // Bypass ownership checks
}

// KnownCapabilities returns the capabilities a process_caps rule may target,
// sorted for stable rendering. This is the source of truth shared by
// validCapability and any capability picker in a UI.
func KnownCapabilities() []string {
	out := make([]string, 0, len(knownCapabilities))
	for c := range knownCapabilities {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}
