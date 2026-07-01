package compiler

import (
	"context"
	"encoding/binary"
	"fmt"

	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

// ---------------------------------------------------------------------------
// Map names — must match pinned map names in bpf/lsm_process.c
// ---------------------------------------------------------------------------

const (
	MapProcExecPolicy    = "proc_exec_policy"
	MapProcSetattrPolicy = "proc_setattr_policy"
	MapProcCapsPolicy    = "proc_caps_policy"
)

// ---------------------------------------------------------------------------
// Action codes for process rules.
// Must match #define constants in bpf/headers/sentinel.h
// ---------------------------------------------------------------------------

const (
	ProcActionCodeDeny  uint8 = 1 // return -EPERM
	ProcActionCodeAllow uint8 = 2 // explicit allowlist entry
	ProcActionCodeAudit uint8 = 3 // log to ringbuf, return 0
	ProcActionCodeKill  uint8 = 4 // bpf_send_signal(SIGKILL)
)

// ---------------------------------------------------------------------------
// Capability codes — mapped from string to the kernel CAP_* integer.
// Must match include/uapi/linux/capability.h
// ---------------------------------------------------------------------------

var capabilityCodeMap = map[string]uint16{
	"cap_sys_admin":    21,
	"cap_net_admin":    12,
	"cap_sys_ptrace":   19,
	"cap_setuid":       7,
	"cap_setgid":       6,
	"cap_dac_override": 1,
	"cap_fowner":       3,
}

// ---------------------------------------------------------------------------
// Key/Value sizes — must match C structs
// ---------------------------------------------------------------------------

const (
	// ProcExecKeySize is the key for execution policy.
	//
	// C struct (must match bpf/headers/sentinel.h proc_exec_key):
	//   struct proc_exec_key {
	//       __u32 dev;     // [0:4]   superblock device ID
	//       __u32 _pad;    // [4:8]   alignment
	//       __u64 inode;   // [8:16]  binary inode, host byte order
	//   };
	// See FSKeySize for why dev disambiguation matters.
	ProcExecKeySize = 16

	// ProcSetattrKeySize is the key for setattr policy.
	// Same shape as proc_exec_key — (dev, inode) of the file being chmod'd.
	// dev=0 + inode=0 is the global setattr wildcard.
	ProcSetattrKeySize = 16

	// ProcCapsKeySize is the key for capability policy.
	//
	// C struct:
	//   struct proc_caps_key {
	//       __u16 capability;  // [0:2] CAP_* number, host byte order
	//       __u16 _pad;        // [2:4] alignment
	//   };
	ProcCapsKeySize = 4

	// ProcValueSize is the value for all process policy maps.
	//
	// C struct:
	//   struct proc_value {
	//       __u8  action;    // [0]   1=deny, 2=allow, 3=audit, 4=kill
	//       __u8  flags;     // [1]   bit 0: remediation enabled, bit 1: dry_run
	//       __u16 _pad;      // [2:4] alignment
	//   };
	ProcValueSize = 4
)

// Process value flags (same bit layout as FS flags).
const (
	ProcFlagRemediationEnabled uint8 = 1 << 0
	ProcFlagDryRun             uint8 = 1 << 1
)

// ---------------------------------------------------------------------------
// ProcessCompiler — translates ProcessRule → IR
// ---------------------------------------------------------------------------

// ProcessCompiler converts ProcessRule instances into byte-level IR entries
// targeting the process policy maps. Implements compiler.RuleCompiler.
//
// Three distinct map targets based on rule type:
//   - TypeProcessExec    → proc_exec_policy    (keyed by binary inode)
//   - TypeProcessSetattr → proc_setattr_policy  (keyed by target file inode)
//   - TypeProcessCaps    → proc_caps_policy     (keyed by capability number)
type ProcessCompiler struct {
	inodeResolver InodeResolver
}

// ProcessCompilerOption configures the ProcessCompiler.
type ProcessCompilerOption func(*ProcessCompiler)

// WithProcessInodeResolver injects a custom inode resolver.
func WithProcessInodeResolver(r InodeResolver) ProcessCompilerOption {
	return func(c *ProcessCompiler) {
		c.inodeResolver = r
	}
}

// NewProcessCompiler creates a process compiler with default inode resolution.
func NewProcessCompiler(opts ...ProcessCompilerOption) *ProcessCompiler {
	c := &ProcessCompiler{
		inodeResolver: DefaultInodeResolver,
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

// CanCompile returns true for all process rule types.
func (c *ProcessCompiler) CanCompile(rule rules.Rule) bool {
	switch rule.Type() {
	case rules.TypeProcessExec, rules.TypeProcessSetattr, rules.TypeProcessCaps:
		return true
	default:
		return false
	}
}

// Compile routes to the appropriate sub-compiler based on rule type.
func (c *ProcessCompiler) Compile(ctx context.Context, rule rules.Rule) ([]rules.IR, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}

	pr, ok := rule.(*rules.ProcessRule)
	if !ok {
		return nil, &rules.CompileError{
			RuleID: rule.RuleID(),
			Reason: fmt.Sprintf("expected *rules.ProcessRule, got %T", rule),
		}
	}

	switch pr.ProcessType {
	case rules.TypeProcessExec:
		return c.compileExec(ctx, pr)
	case rules.TypeProcessSetattr:
		return c.compileSetattr(ctx, pr)
	case rules.TypeProcessCaps:
		return c.compileCaps(ctx, pr)
	default:
		return nil, &rules.CompileError{
			RuleID: pr.ID,
			Reason: fmt.Sprintf("unhandled process rule type: %q", pr.ProcessType),
		}
	}
}

// ---------------------------------------------------------------------------
// Exec compilation: binary inode → proc_exec_policy
// ---------------------------------------------------------------------------

func (c *ProcessCompiler) compileExec(ctx context.Context, pr *rules.ProcessRule) ([]rules.IR, error) {
	dev, inode, err := c.getDevInode(pr, ctx)
	if err != nil {
		return nil, &rules.CompileError{
			RuleID: pr.ID,
			Reason: fmt.Sprintf("inode resolution: %v", err),
		}
	}

	actionCode, err := EncodeProcAction(pr.RuleAction)
	if err != nil {
		return nil, &rules.CompileError{
			RuleID: pr.ID,
			Reason: fmt.Sprintf("action encoding: %v", err),
		}
	}

	key := encodeProcKey(dev, inode)
	value := c.encodeValue(actionCode, pr.Remediation)

	return []rules.IR{
		{
			MapName:      MapProcExecPolicy,
			Key:          key,
			Value:        value,
			SourceRuleID: pr.ID,
		},
	}, nil
}

// encodeProcKey produces the 16-byte (dev, _pad, inode) key shared by
// proc_exec_policy and proc_setattr_policy. Layout matches the C struct.
func encodeProcKey(dev uint32, inode uint64) []byte {
	key := make([]byte, ProcExecKeySize)
	binary.NativeEndian.PutUint32(key[0:4], dev)
	// [4:8] padding stays zero
	binary.NativeEndian.PutUint64(key[8:16], inode)
	return key
}

// ---------------------------------------------------------------------------
// Setattr compilation: target inode → proc_setattr_policy
// ---------------------------------------------------------------------------

func (c *ProcessCompiler) compileSetattr(ctx context.Context, pr *rules.ProcessRule) ([]rules.IR, error) {
	// Setattr rules may optionally specify a binary/path to restrict
	// which files can have their attributes changed.
	// If no binary/inode is set, the key stays (dev=0, inode=0) — the
	// BPF wildcard slot meaning "block setattr globally".
	var dev uint32
	var inode uint64

	if pr.Binary != "" || pr.Inode != 0 {
		var err error
		dev, inode, err = c.getDevInode(pr, ctx)
		if err != nil {
			return nil, &rules.CompileError{
				RuleID: pr.ID,
				Reason: fmt.Sprintf("inode resolution: %v", err),
			}
		}
	}

	actionCode, err := EncodeProcAction(pr.RuleAction)
	if err != nil {
		return nil, &rules.CompileError{
			RuleID: pr.ID,
			Reason: fmt.Sprintf("action encoding: %v", err),
		}
	}

	key := encodeProcKey(dev, inode)

	value := c.encodeValue(actionCode, pr.Remediation)

	return []rules.IR{
		{
			MapName:      MapProcSetattrPolicy,
			Key:          key,
			Value:        value,
			SourceRuleID: pr.ID,
		},
	}, nil
}

// ---------------------------------------------------------------------------
// Caps compilation: capability number → proc_caps_policy
// ---------------------------------------------------------------------------

func (c *ProcessCompiler) compileCaps(ctx context.Context, pr *rules.ProcessRule) ([]rules.IR, error) {
	capCode, ok := capabilityCodeMap[pr.Capability]
	if !ok {
		return nil, &rules.CompileError{
			RuleID: pr.ID,
			Reason: fmt.Sprintf("unknown capability: %q", pr.Capability),
		}
	}

	actionCode, err := EncodeProcAction(pr.RuleAction)
	if err != nil {
		return nil, &rules.CompileError{
			RuleID: pr.ID,
			Reason: fmt.Sprintf("action encoding: %v", err),
		}
	}

	key := make([]byte, ProcCapsKeySize)
	binary.NativeEndian.PutUint16(key[0:2], capCode)
	// key[2:4] = padding, stays zero

	value := c.encodeValue(actionCode, pr.Remediation)

	return []rules.IR{
		{
			MapName:      MapProcCapsPolicy,
			Key:          key,
			Value:        value,
			SourceRuleID: pr.ID,
		},
	}, nil
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

func (c *ProcessCompiler) getDevInode(pr *rules.ProcessRule, ctx context.Context) (uint32, uint64, error) {
	if pr.Inode != 0 {
		return pr.Device, pr.Inode, nil
	}

	if pr.Binary == "" {
		return 0, 0, fmt.Errorf("neither binary path nor inode is set")
	}

	select {
	case <-ctx.Done():
		return 0, 0, ctx.Err()
	default:
	}

	return c.inodeResolver(pr.Binary)
}

func (c *ProcessCompiler) encodeValue(actionCode uint8, remediation rules.RemediationConfig) []byte {
	val := make([]byte, ProcValueSize)
	val[0] = actionCode

	var flags uint8
	if remediation.Enabled {
		flags |= ProcFlagRemediationEnabled
	}
	if remediation.DryRun {
		flags |= ProcFlagDryRun
	}
	val[1] = flags

	return val
}

// ---------------------------------------------------------------------------
// Exported encoding helper
// ---------------------------------------------------------------------------

// EncodeProcAction converts a rules.Action to its eBPF map byte value.
func EncodeProcAction(a rules.Action) (uint8, error) {
	switch a {
	case rules.ActionDeny:
		return ProcActionCodeDeny, nil
	case rules.ActionAllow:
		return ProcActionCodeAllow, nil
	case rules.ActionAudit:
		return ProcActionCodeAudit, nil
	case rules.ActionKill:
		return ProcActionCodeKill, nil
	default:
		return 0, fmt.Errorf("unsupported process action: %q", a)
	}
}
