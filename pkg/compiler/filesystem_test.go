package compiler

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"testing"

	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

// ===========================================================================
// Mock inode resolver for testing
// ===========================================================================

// mockInodeResolver returns a resolver that maps paths to fixed inodes.
// dev is always 0 in the mock — the dev disambiguation is exercised by
// kernel tests, not unit tests.
func mockInodeResolver(mapping map[string]uint64) InodeResolver {
	return func(path string) (uint32, uint64, error) {
		inode, ok := mapping[path]
		if !ok {
			return 0, 0, fmt.Errorf("mock: path %q not found", path)
		}
		return 0, inode, nil
	}
}

// failingInodeResolver always returns an error.
func failingInodeResolver(path string) (uint32, uint64, error) {
	return 0, 0, fmt.Errorf("mock: stat failed for %q", path)
}

// keyInode decodes the inode field from a 16-byte (dev,_pad,inode) key.
func keyInode(key []byte) uint64 {
	return binary.NativeEndian.Uint64(key[8:16])
}

// ===========================================================================
// CanCompile tests
// ===========================================================================

func TestFSCompilerCanCompile(t *testing.T) {
	c := NewFSCompiler()

	tests := []struct {
		name     string
		ruleType rules.RuleType
		want     bool
	}{
		{"fs_block", rules.TypeFSBlock, true},
		{"fs_audit", rules.TypeFSAudit, true},
		{"network_ingress", rules.TypeNetworkIngress, false},
		{"network_egress", rules.TypeNetworkEgress, false},
		{"process_exec", rules.TypeProcessExec, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rule := &mockRule{ruleType: tt.ruleType}
			if got := c.CanCompile(rule); got != tt.want {
				t.Errorf("CanCompile(%s) = %v, want %v", tt.ruleType, got, tt.want)
			}
		})
	}
}

// ===========================================================================
// Compile: FSBlock with path → inode resolution
// ===========================================================================

func TestCompileFSBlockWithPath(t *testing.T) {
	resolver := mockInodeResolver(map[string]uint64{
		"/etc/passwd": 12345,
	})

	c := NewFSCompiler(WithInodeResolver(resolver))

	rule := &rules.FSRule{
		ID:         "protect-passwd",
		FSRuleType: rules.TypeFSBlock,
		Path:       "/etc/passwd",
		RuleAction: rules.ActionDeny,
		Remediation: rules.RemediationConfig{
			Enabled: true,
		},
	}

	irs, err := c.Compile(context.Background(), rule)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(irs) != 1 {
		t.Fatalf("expected 1 IR, got %d", len(irs))
	}

	ir := irs[0]

	// Verify map name
	if ir.MapName != MapFSInodePolicy {
		t.Errorf("map name: expected %q, got %q", MapFSInodePolicy, ir.MapName)
	}

	// Verify source tracing
	if ir.SourceRuleID != "protect-passwd" {
		t.Errorf("source rule: expected %q, got %q", "protect-passwd", ir.SourceRuleID)
	}

	// Verify key: inode 12345 in host byte order
	if len(ir.Key) != FSKeySize {
		t.Fatalf("key size: expected %d, got %d", FSKeySize, len(ir.Key))
	}
	inode := keyInode(ir.Key)
	if inode != 12345 {
		t.Errorf("key inode: expected 12345, got %d", inode)
	}

	// Verify value
	if len(ir.Value) != FSValueSize {
		t.Fatalf("value size: expected %d, got %d", FSValueSize, len(ir.Value))
	}
	if ir.Value[0] != FSActionCodeDeny {
		t.Errorf("action: expected %d (deny), got %d", FSActionCodeDeny, ir.Value[0])
	}
	// Flags: remediation enabled = bit 0
	if ir.Value[1]&FSFlagRemediationEnabled == 0 {
		t.Error("expected remediation enabled flag to be set")
	}
}

// ===========================================================================
// Compile: FSBlock with inode directly (no path resolution needed)
// ===========================================================================

func TestCompileFSBlockWithInodeDirectly(t *testing.T) {
	// Use failing resolver to prove it's never called
	c := NewFSCompiler(WithInodeResolver(failingInodeResolver))

	rule := &rules.FSRule{
		ID:         "protect-by-inode",
		FSRuleType: rules.TypeFSBlock,
		Inode:      99999,
		RuleAction: rules.ActionDeny,
	}

	irs, err := c.Compile(context.Background(), rule)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	inode := keyInode(irs[0].Key)
	if inode != 99999 {
		t.Errorf("expected inode 99999, got %d", inode)
	}
}

// ===========================================================================
// Compile: FSAudit
// ===========================================================================

func TestCompileFSAudit(t *testing.T) {
	resolver := mockInodeResolver(map[string]uint64{
		"/var/log/syslog": 67890,
	})

	c := NewFSCompiler(WithInodeResolver(resolver))

	rule := &rules.FSRule{
		ID:         "audit-syslog",
		FSRuleType: rules.TypeFSAudit,
		Path:       "/var/log/syslog",
		RuleAction: rules.ActionAudit,
	}

	irs, err := c.Compile(context.Background(), rule)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if irs[0].Value[0] != FSActionCodeAudit {
		t.Errorf("action: expected %d (audit), got %d", FSActionCodeAudit, irs[0].Value[0])
	}
}

// ===========================================================================
// Compile: Kill and Suspend actions
// ===========================================================================

func TestCompileFSKill(t *testing.T) {
	c := NewFSCompiler(WithInodeResolver(mockInodeResolver(map[string]uint64{
		"/etc/shadow": 11111,
	})))

	rule := &rules.FSRule{
		ID:         "kill-shadow-access",
		FSRuleType: rules.TypeFSBlock,
		Path:       "/etc/shadow",
		RuleAction: rules.ActionKill,
	}

	irs, err := c.Compile(context.Background(), rule)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if irs[0].Value[0] != FSActionCodeKill {
		t.Errorf("action: expected %d (kill), got %d", FSActionCodeKill, irs[0].Value[0])
	}
}

func TestCompileFSSuspend(t *testing.T) {
	c := NewFSCompiler(WithInodeResolver(mockInodeResolver(map[string]uint64{
		"/etc/sudoers": 22222,
	})))

	rule := &rules.FSRule{
		ID:         "suspend-sudoers-access",
		FSRuleType: rules.TypeFSBlock,
		Path:       "/etc/sudoers",
		RuleAction: rules.ActionSuspend,
	}

	irs, err := c.Compile(context.Background(), rule)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if irs[0].Value[0] != FSActionCodeSuspend {
		t.Errorf("action: expected %d (suspend), got %d", FSActionCodeSuspend, irs[0].Value[0])
	}
}

// ===========================================================================
// Compile: Remediation flags encoding
// ===========================================================================

func TestCompileFSRemediationFlags(t *testing.T) {
	c := NewFSCompiler(WithInodeResolver(mockInodeResolver(map[string]uint64{
		"/etc/passwd": 12345,
	})))

	tests := []struct {
		name        string
		remediation rules.RemediationConfig
		wantFlags   uint8
	}{
		{
			"all disabled",
			rules.RemediationConfig{},
			0x00,
		},
		{
			"enabled only",
			rules.RemediationConfig{Enabled: true},
			FSFlagRemediationEnabled,
		},
		{
			"dry run only",
			rules.RemediationConfig{DryRun: true},
			FSFlagDryRun,
		},
		{
			"both enabled",
			rules.RemediationConfig{Enabled: true, DryRun: true},
			FSFlagRemediationEnabled | FSFlagDryRun,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rule := &rules.FSRule{
				ID:          "flag-test",
				FSRuleType:  rules.TypeFSBlock,
				Path:        "/etc/passwd",
				RuleAction:  rules.ActionDeny,
				Remediation: tt.remediation,
			}

			irs, err := c.Compile(context.Background(), rule)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			if irs[0].Value[1] != tt.wantFlags {
				t.Errorf("flags: expected 0x%02x, got 0x%02x", tt.wantFlags, irs[0].Value[1])
			}
		})
	}
}

// ===========================================================================
// Compile: Inode resolution failure
// ===========================================================================

func TestCompileFSInodeResolutionFailure(t *testing.T) {
	c := NewFSCompiler(WithInodeResolver(failingInodeResolver))

	rule := &rules.FSRule{
		ID:         "missing-file",
		FSRuleType: rules.TypeFSBlock,
		Path:       "/nonexistent/file",
		RuleAction: rules.ActionDeny,
	}

	_, err := c.Compile(context.Background(), rule)

	if err == nil {
		t.Fatal("expected error for failed inode resolution")
	}

	var compErr *rules.CompileError
	if !errors.As(err, &compErr) {
		t.Fatalf("expected *rules.CompileError, got %T: %v", err, err)
	}
	if compErr.RuleID != "missing-file" {
		t.Errorf("expected rule ID %q, got %q", "missing-file", compErr.RuleID)
	}
}

// ===========================================================================
// Compile: Wrong rule type
// ===========================================================================

func TestCompileFSWrongRuleType(t *testing.T) {
	c := NewFSCompiler()

	rule := &rules.NetworkRule{
		ID:        "not-an-fs-rule",
		Direction: rules.TypeNetworkIngress,
	}

	_, err := c.Compile(context.Background(), rule)

	if err == nil {
		t.Fatal("expected error for wrong rule type")
	}

	var compErr *rules.CompileError
	if !errors.As(err, &compErr) {
		t.Fatalf("expected *rules.CompileError, got %T: %v", err, err)
	}
}

// ===========================================================================
// Compile: Unsupported action
// ===========================================================================

func TestCompileFSUnsupportedAction(t *testing.T) {
	c := NewFSCompiler(WithInodeResolver(mockInodeResolver(map[string]uint64{
		"/test": 100,
	})))

	rule := &rules.FSRule{
		ID:         "bad-action",
		FSRuleType: rules.TypeFSBlock,
		Path:       "/test",
		RuleAction: rules.ActionDrop, // drop is for network, not FS
	}

	_, err := c.Compile(context.Background(), rule)

	if err == nil {
		t.Fatal("expected error for unsupported action")
	}

	var compErr *rules.CompileError
	if !errors.As(err, &compErr) {
		t.Fatalf("expected *rules.CompileError, got %T: %v", err, err)
	}
}

// ===========================================================================
// Compile: Context cancellation
// ===========================================================================

func TestCompileFSContextCancelled(t *testing.T) {
	c := NewFSCompiler()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	rule := &rules.FSRule{
		ID:         "test",
		FSRuleType: rules.TypeFSBlock,
		Inode:      12345,
		RuleAction: rules.ActionDeny,
	}

	_, err := c.Compile(ctx, rule)

	if err == nil {
		t.Fatal("expected error for cancelled context")
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("expected context.Canceled, got: %v", err)
	}
}

// ===========================================================================
// Compile: Large inode number (verify full 64-bit encoding)
// ===========================================================================

func TestCompileFSLargeInode(t *testing.T) {
	c := NewFSCompiler(WithInodeResolver(failingInodeResolver))

	largeInode := uint64(0xDEADBEEFCAFEBABE)

	rule := &rules.FSRule{
		ID:         "large-inode",
		FSRuleType: rules.TypeFSBlock,
		Inode:      largeInode,
		RuleAction: rules.ActionDeny,
	}

	irs, err := c.Compile(context.Background(), rule)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	got := keyInode(irs[0].Key)
	if got != largeInode {
		t.Errorf("inode: expected 0x%016x, got 0x%016x", largeInode, got)
	}
}

// ===========================================================================
// Compile: Value padding is zeroed
// ===========================================================================

func TestCompileFSValuePaddingZeroed(t *testing.T) {
	c := NewFSCompiler(WithInodeResolver(failingInodeResolver))

	rule := &rules.FSRule{
		ID:         "padding-test",
		FSRuleType: rules.TypeFSBlock,
		Inode:      100,
		RuleAction: rules.ActionDeny,
	}

	irs, err := c.Compile(context.Background(), rule)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	val := irs[0].Value

	// [2:4] padding should be zero
	if val[2] != 0 || val[3] != 0 {
		t.Errorf("padding bytes [2:4] should be zero, got %v", val[2:4])
	}

	// [4:8] reserved should be zero
	reserved := binary.NativeEndian.Uint32(val[4:8])
	if reserved != 0 {
		t.Errorf("reserved bytes [4:8] should be zero, got %d", reserved)
	}
}

// ===========================================================================
// EncodeFSAction helper
// ===========================================================================

func TestEncodeFSAction(t *testing.T) {
	tests := []struct {
		action rules.Action
		want   uint8
		err    bool
	}{
		{rules.ActionDeny, FSActionCodeDeny, false},
		{rules.ActionAudit, FSActionCodeAudit, false},
		{rules.ActionKill, FSActionCodeKill, false},
		{rules.ActionSuspend, FSActionCodeSuspend, false},
		{rules.ActionDrop, 0, true},
		{rules.ActionAllow, 0, true},
		{rules.Action("invalid"), 0, true},
	}

	for _, tt := range tests {
		t.Run(string(tt.action), func(t *testing.T) {
			got, err := EncodeFSAction(tt.action)
			if tt.err {
				if err == nil {
					t.Error("expected error")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tt.want {
				t.Errorf("expected %d, got %d", tt.want, got)
			}
		})
	}
}

// ===========================================================================
// Integration: DefaultInodeResolver on a real file
// ===========================================================================

func TestDefaultInodeResolverRealFile(t *testing.T) {
	// /etc/hostname exists on virtually every Linux system
	dev, inode, err := DefaultInodeResolver("/etc/hostname")
	if err != nil {
		t.Skipf("skipping: /etc/hostname not available: %v", err)
	}

	if inode == 0 {
		t.Error("expected non-zero inode for /etc/hostname")
	}
	if dev == 0 {
		t.Error("expected non-zero device for /etc/hostname")
	}
}

func TestDefaultInodeResolverMissingFile(t *testing.T) {
	_, _, err := DefaultInodeResolver("/nonexistent/file/path")
	if err == nil {
		t.Fatal("expected error for nonexistent file")
	}
}

// ===========================================================================
// Integration: Parser → Engine → FSCompiler
// ===========================================================================

func TestEndToEndFSCompiler(t *testing.T) {
	dir := makeTempDir(t)
	writeTempYAML(t, dir, "filesystem.yaml", `
rules:
  - id: protect-passwd
    type: fs_block
    action: deny
    path: /etc/passwd
    remediation:
      enabled: true
      dry_run: false
  - id: audit-syslog
    type: fs_audit
    action: audit
    path: /var/log/syslog
`)

	resolver := mockInodeResolver(map[string]uint64{
		"/etc/passwd":     12345,
		"/var/log/syslog": 67890,
	})

	parser := NewYAMLParser()
	parsed, parseErrs := parser.Parse(context.Background(), dir)

	if len(parseErrs) != 0 {
		t.Fatalf("parse errors: %v", parseErrs)
	}
	if len(parsed) != 2 {
		t.Fatalf("expected 2 rules, got %d", len(parsed))
	}

	engine := NewEngine()
	engine.Register(NewFSCompiler(WithInodeResolver(resolver)))

	irs, compileErrs := engine.Process(context.Background(), parsed)

	if len(compileErrs) != 0 {
		t.Fatalf("compile errors: %v", compileErrs)
	}
	if len(irs) != 2 {
		t.Fatalf("expected 2 IRs, got %d", len(irs))
	}

	// Both should target fs_inode_policy
	for _, ir := range irs {
		if ir.MapName != MapFSInodePolicy {
			t.Errorf("expected map %q, got %q", MapFSInodePolicy, ir.MapName)
		}
		if len(ir.Key) != FSKeySize {
			t.Errorf("key size: expected %d, got %d", FSKeySize, len(ir.Key))
		}
		if len(ir.Value) != FSValueSize {
			t.Errorf("value size: expected %d, got %d", FSValueSize, len(ir.Value))
		}
	}

	// Verify specific inodes
	inodes := make(map[uint64]string)
	for _, ir := range irs {
		ino := keyInode(ir.Key)
		inodes[ino] = ir.SourceRuleID
	}

	if inodes[12345] != "protect-passwd" {
		t.Errorf("expected inode 12345 → protect-passwd, got %q", inodes[12345])
	}
	if inodes[67890] != "audit-syslog" {
		t.Errorf("expected inode 67890 → audit-syslog, got %q", inodes[67890])
	}
}
