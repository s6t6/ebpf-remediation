package compiler

import (
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"syscall"

	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

// ---------------------------------------------------------------------------
// Map names — must match pinned map names in bpf/lsm_fs.c
// ---------------------------------------------------------------------------

const (
	MapFSInodePolicy = "fs_inode_policy"
)

// ---------------------------------------------------------------------------
// Action codes for filesystem rules.
// Must match #define constants in bpf/headers/sentinel.h
// ---------------------------------------------------------------------------

const (
	FSActionCodeDeny    uint8 = 1 // return -EPERM
	FSActionCodeAudit   uint8 = 2 // log to ringbuf, return 0
	FSActionCodeKill    uint8 = 3 // bpf_send_signal(SIGKILL)
	FSActionCodeSuspend uint8 = 4 // bpf_send_signal(SIGSTOP)
)

// ---------------------------------------------------------------------------
// Key/Value sizes — must match C structs in bpf/lsm_fs.c
// ---------------------------------------------------------------------------

const (
	// FSKeySize is the byte size of a filesystem policy map key.
	//
	// C struct:
	//   struct fs_key {
	//       __u64 inode;  // [0:8] inode number, little-endian
	//   };
	FSKeySize = 8

	// FSValueSize is the byte size of a filesystem policy map value.
	//
	// C struct:
	//   struct fs_value {
	//       __u8  action;    // [0]   1=deny, 2=audit, 3=kill, 4=suspend
	//       __u8  flags;     // [1]   bit 0: remediation enabled, bit 1: dry_run
	//       __u16 _pad;      // [2:4] alignment
	//       __u32 reserved;  // [4:8] future use
	//   };
	FSValueSize = 8
)

// Flags for fs_value.flags field.
const (
	FSFlagRemediationEnabled uint8 = 1 << 0
	FSFlagDryRun             uint8 = 1 << 1
)

// ---------------------------------------------------------------------------
// InodeResolver — abstraction for testing without real filesystem.
// ---------------------------------------------------------------------------

// InodeResolver looks up the inode number for a filesystem path.
// Abstracted as a function type so tests can inject a mock resolver
// that doesn't require the files to actually exist on disk.
type InodeResolver func(path string) (uint64, error)

// DefaultInodeResolver uses the stat syscall to resolve path → inode.
func DefaultInodeResolver(path string) (uint64, error) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, fmt.Errorf("stat %q: %w", path, err)
	}

	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, fmt.Errorf("stat %q: unsupported platform (no Stat_t)", path)
	}

	return stat.Ino, nil
}

// ---------------------------------------------------------------------------
// FSCompiler — translates FSRule → IR
// ---------------------------------------------------------------------------

// FSCompiler converts FSRule instances into byte-level IR entries
// targeting the filesystem inode policy map. Implements compiler.RuleCompiler.
//
// Key insight: YAML rules specify file paths (human-readable), but the
// eBPF map is keyed by inode number (kernel-level). The compiler bridges
// this gap by calling stat() at compile time to resolve path → inode.
//
// If the rule already has an Inode field set (e.g., from a previous
// compilation or manual specification), the stat lookup is skipped.
type FSCompiler struct {
	inodeResolver InodeResolver
}

// FSCompilerOption configures the FSCompiler.
type FSCompilerOption func(*FSCompiler)

// WithInodeResolver injects a custom inode resolver (used in tests).
func WithInodeResolver(r InodeResolver) FSCompilerOption {
	return func(c *FSCompiler) {
		c.inodeResolver = r
	}
}

// NewFSCompiler creates a filesystem compiler with default inode resolution.
func NewFSCompiler(opts ...FSCompilerOption) *FSCompiler {
	c := &FSCompiler{
		inodeResolver: DefaultInodeResolver,
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

// CanCompile returns true for fs_block and fs_audit rules.
func (c *FSCompiler) CanCompile(rule rules.Rule) bool {
	switch rule.Type() {
	case rules.TypeFSBlock, rules.TypeFSAudit:
		return true
	default:
		return false
	}
}

// Compile transforms an FSRule into a single IR entry.
//
// Steps:
//  1. Resolve path → inode (if path is set and inode is 0)
//  2. Encode the inode as an 8-byte little-endian key
//  3. Encode the action + flags as an 8-byte value
//  4. Return the IR with source tracing
func (c *FSCompiler) Compile(ctx context.Context, rule rules.Rule) ([]rules.IR, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}

	fr, ok := rule.(*rules.FSRule)
	if !ok {
		return nil, &rules.CompileError{
			RuleID: rule.RuleID(),
			Reason: fmt.Sprintf("expected *rules.FSRule, got %T", rule),
		}
	}

	inode, err := c.getInode(fr, ctx)
	if err != nil {
		return nil, &rules.CompileError{
			RuleID: fr.ID,
			Reason: fmt.Sprintf("inode resolution: %v", err),
		}
	}

	actionCode, err := EncodeFSAction(fr.RuleAction)
	if err != nil {
		return nil, &rules.CompileError{
			RuleID: fr.ID,
			Reason: fmt.Sprintf("action encoding: %v", err),
		}
	}

	key := c.encodeKey(inode)
	value := c.encodeValue(actionCode, fr.Remediation)

	return []rules.IR{
		{
			MapName:      MapFSInodePolicy,
			Key:          key,
			Value:        value,
			SourceRuleID: fr.ID,
		},
	}, nil
}

// getInode determines the inode for the rule, either from the
// Inode field directly or by stat-ing the Path.
func (c *FSCompiler) getInode(fr *rules.FSRule, ctx context.Context) (uint64, error) {
	if fr.Inode != 0 {
		return fr.Inode, nil
	}

	if fr.Path == "" {
		return 0, fmt.Errorf("neither path nor inode is set")
	}

	select {
	case <-ctx.Done():
		return 0, ctx.Err()
	default:
	}

	return c.inodeResolver(fr.Path)
}

// encodeKey produces an 8-byte key containing the inode number.
func (c *FSCompiler) encodeKey(inode uint64) []byte {
	key := make([]byte, FSKeySize)
	binary.LittleEndian.PutUint64(key[0:8], inode)
	return key
}

// encodeValue produces an 8-byte value with action and flags.
func (c *FSCompiler) encodeValue(actionCode uint8, remediation rules.RemediationConfig) []byte {
	val := make([]byte, FSValueSize)
	val[0] = actionCode

	var flags uint8
	if remediation.Enabled {
		flags |= FSFlagRemediationEnabled
	}
	if remediation.DryRun {
		flags |= FSFlagDryRun
	}
	val[1] = flags

	return val
}

// ---------------------------------------------------------------------------
// Exported encoding helper
// ---------------------------------------------------------------------------

// EncodeFSAction converts a rules.Action to its eBPF map byte value.
func EncodeFSAction(a rules.Action) (uint8, error) {
	switch a {
	case rules.ActionDeny:
		return FSActionCodeDeny, nil
	case rules.ActionAudit:
		return FSActionCodeAudit, nil
	case rules.ActionKill:
		return FSActionCodeKill, nil
	case rules.ActionSuspend:
		return FSActionCodeSuspend, nil
	default:
		return 0, fmt.Errorf("unsupported filesystem action: %q", a)
	}
}