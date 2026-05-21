package rules

// ---------------------------------------------------------------------------
// Rule — the central abstraction everything revolves around.
// ---------------------------------------------------------------------------

// Rule is the contract every rule type must satisfy. The compiler, injector,
// reconciler, and remediator all operate on this interface. Concrete types
// (NetworkRule, FSRule, ProcessRule) carry the subsystem-specific data.
type Rule interface {
	// RuleID returns a stable, unique identifier for this rule.
	// Used as the key for drift detection, deduplication, and logging.
	RuleID() string

	// Type returns the specific rule category. The compiler uses this
	// to route the rule to the correct RuleCompiler strategy.
	Type() RuleType

	// Validate checks semantic correctness after parsing.
	// Returns nil if the rule is valid, or a *ValidationError with details.
	Validate() error

	// Subsystem returns which kernel pipeline this rule targets.
	// Used by the feature detector to skip rules for disabled subsystems.
	Subsystem() Subsystem
}

// ---------------------------------------------------------------------------
// Enumerations
// ---------------------------------------------------------------------------

// Subsystem identifies which kernel pipeline owns a rule.
type Subsystem string

const (
	SubsystemNetwork    Subsystem = "network"
	SubsystemFilesystem Subsystem = "filesystem"
	SubsystemProcess    Subsystem = "process"
)

// RuleType enumerates every specific rule kind the system understands.
type RuleType string

const (
	// Network
	TypeNetworkIngress RuleType = "network_ingress"
	TypeNetworkEgress  RuleType = "network_egress"

	// Filesystem
	TypeFSBlock RuleType = "fs_block"
	TypeFSAudit RuleType = "fs_audit"

	// Process
	TypeProcessExec    RuleType = "process_exec"
	TypeProcessSetattr RuleType = "process_setattr"
	TypeProcessCaps    RuleType = "process_caps"
)

// RuleTypeSubsystem maps every RuleType to its owning Subsystem.
// Used as the single source of truth so concrete types don't duplicate this.
var RuleTypeSubsystem = map[RuleType]Subsystem{
	TypeNetworkIngress: SubsystemNetwork,
	TypeNetworkEgress:  SubsystemNetwork,
	TypeFSBlock:        SubsystemFilesystem,
	TypeFSAudit:        SubsystemFilesystem,
	TypeProcessExec:    SubsystemProcess,
	TypeProcessSetattr: SubsystemProcess,
	TypeProcessCaps:    SubsystemProcess,
}

// ValidRuleType returns true if the given RuleType is known.
func ValidRuleType(rt RuleType) bool {
	_, ok := RuleTypeSubsystem[rt]
	return ok
}

// ---------------------------------------------------------------------------
// Actions — what the kernel does when a rule matches.
// ---------------------------------------------------------------------------

// Action defines the enforcement behaviour in kernel space.
type Action string

const (
	ActionDrop    Action = "drop"    // XDP_DROP or TC_ACT_SHOT
	ActionDeny    Action = "deny"    // return -EPERM from LSM hook
	ActionAllow   Action = "allow"   // explicit allowlist entry
	ActionAudit   Action = "audit"   // log to ringbuf, permit the operation
	ActionKill    Action = "kill"    // bpf_send_signal(SIGKILL)
	ActionSuspend Action = "suspend" // bpf_send_signal(SIGSTOP)
)

// SafetyLevel classifies how dangerous an automated action is.
type SafetyLevel int

const (
	// SafetyReversible — action can be trivially undone.
	// Safe to automate without human review.
	SafetyReversible SafetyLevel = iota

	// SafetyConfirmable — action is impactful but may be automated
	// with an explicit opt-in flag (require_confirmation: false).
	SafetyConfirmable

	// SafetyManual — action requires explicit operator configuration.
	// Never automated by default.
	SafetyManual
)

// ActionSafety maps each action to its safety classification.
// This drives the circuit breaker's decision logic.
var ActionSafety = map[Action]SafetyLevel{
	ActionDrop:    SafetyReversible,  // Blocks packets, trivially undone
	ActionDeny:    SafetyReversible,  // Blocks syscall, trivially undone
	ActionAllow:   SafetyReversible,  // Allowlist entry, trivially undone
	ActionAudit:   SafetyReversible,  // Logging only, zero blast radius
	ActionSuspend: SafetyReversible,  // SIGSTOP — process can be resumed
	ActionKill:    SafetyConfirmable, // SIGKILL — irreversible for in-flight work
}

// ValidAction returns true if the given Action is known.
func ValidAction(a Action) bool {
	_, ok := ActionSafety[a]
	return ok
}

// ---------------------------------------------------------------------------
// IR — the compiled output handed to the eBPF map injector.
// ---------------------------------------------------------------------------

// IR (Intermediate Representation) is the byte-level output of the compiler.
// Each IR entry corresponds to exactly one key-value write to an eBPF map.
// A single Rule may compile to multiple IR entries.
type IR struct {
	// MapName identifies the target eBPF map (e.g., "net_ingress_blocklist").
	MapName string

	// Key is the serialized map key in network byte order.
	// Example: 4-byte IPv4 address, 8-byte inode number.
	Key []byte

	// Value is the serialized map value.
	// Example: action code + rate limit thresholds.
	Value []byte

	// SourceRuleID traces this IR back to the Rule that produced it.
	// Used by the reconciler for drift detection.
	SourceRuleID string
}

// ---------------------------------------------------------------------------
// Rate Limiting Configuration (embedded in network rules)
// ---------------------------------------------------------------------------

// RateLimitConfig defines the parameters for the fixed-window rate limiter.
type RateLimitConfig struct {
	// PacketsPerSecond is the threshold. Exceeding this triggers the action.
	PacketsPerSecond uint32

	// BurstSize allows a short spike above the per-second rate.
	// The counter resets each window; this controls the window's max.
	BurstSize uint32
}

// ---------------------------------------------------------------------------
// Remediation metadata — embedded in rules to control automation.
// ---------------------------------------------------------------------------

// RemediationConfig controls how the auto-remediation loop handles
// events generated by this rule. Embedded in concrete rule types.
type RemediationConfig struct {
	// Enabled turns auto-remediation on or off for this specific rule.
	Enabled bool

	// RequireConfirmation gates SafetyConfirmable actions.
	// When true, the daemon logs the intended action but does not execute it
	// until an operator confirms via gRPC. Defaults to true for SIGKILL.
	RequireConfirmation bool

	// DryRun logs all remediation decisions without executing any of them.
	// Overrides Enabled — if DryRun is true, no action is taken.
	DryRun bool
}