package compiler

import (
	"context"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

// ===========================================================================
// CanCompile tests
// ===========================================================================

func TestProcessCompilerCanCompile(t *testing.T) {
	c := NewProcessCompiler()

	tests := []struct {
		name     string
		ruleType rules.RuleType
		want     bool
	}{
		{"process_exec", rules.TypeProcessExec, true},
		{"process_setattr", rules.TypeProcessSetattr, true},
		{"process_caps", rules.TypeProcessCaps, true},
		{"network_ingress", rules.TypeNetworkIngress, false},
		{"fs_block", rules.TypeFSBlock, false},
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
// Compile: ProcessExec with binary path resolution
// ===========================================================================

func TestCompileProcessExecWithBinary(t *testing.T) {
	resolver := mockInodeResolver(map[string]uint64{
		"/tmp/evil": 55555,
	})

	c := NewProcessCompiler(WithProcessInodeResolver(resolver))

	rule := &rules.ProcessRule{
		ID:          "block-tmp-exec",
		ProcessType: rules.TypeProcessExec,
		Binary:      "/tmp/evil",
		RuleAction:  rules.ActionDeny,
		Remediation: rules.RemediationConfig{Enabled: true},
	}

	irs, err := c.Compile(context.Background(), rule)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(irs) != 1 {
		t.Fatalf("expected 1 IR, got %d", len(irs))
	}

	ir := irs[0]

	if ir.MapName != MapProcExecPolicy {
		t.Errorf("map name: expected %q, got %q", MapProcExecPolicy, ir.MapName)
	}
	if ir.SourceRuleID != "block-tmp-exec" {
		t.Errorf("source rule: expected %q, got %q", "block-tmp-exec", ir.SourceRuleID)
	}

	if len(ir.Key) != ProcExecKeySize {
		t.Fatalf("key size: expected %d, got %d", ProcExecKeySize, len(ir.Key))
	}
	inode := binary.LittleEndian.Uint64(ir.Key)
	if inode != 55555 {
		t.Errorf("inode: expected 55555, got %d", inode)
	}

	if len(ir.Value) != ProcValueSize {
		t.Fatalf("value size: expected %d, got %d", ProcValueSize, len(ir.Value))
	}
	if ir.Value[0] != ProcActionCodeDeny {
		t.Errorf("action: expected %d (deny), got %d", ProcActionCodeDeny, ir.Value[0])
	}
	if ir.Value[1]&ProcFlagRemediationEnabled == 0 {
		t.Error("expected remediation enabled flag")
	}
}

// ===========================================================================
// Compile: ProcessExec with inode directly
// ===========================================================================

func TestCompileProcessExecWithInode(t *testing.T) {
	c := NewProcessCompiler(WithProcessInodeResolver(failingInodeResolver))

	rule := &rules.ProcessRule{
		ID:          "block-by-inode",
		ProcessType: rules.TypeProcessExec,
		Inode:       88888,
		RuleAction:  rules.ActionKill,
	}

	irs, err := c.Compile(context.Background(), rule)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	inode := binary.LittleEndian.Uint64(irs[0].Key)
	if inode != 88888 {
		t.Errorf("expected inode 88888, got %d", inode)
	}

	if irs[0].Value[0] != ProcActionCodeKill {
		t.Errorf("action: expected %d (kill), got %d", ProcActionCodeKill, irs[0].Value[0])
	}
}

// ===========================================================================
// Compile: ProcessExec allow (allowlist entry)
// ===========================================================================

func TestCompileProcessExecAllow(t *testing.T) {
	c := NewProcessCompiler(WithProcessInodeResolver(failingInodeResolver))

	rule := &rules.ProcessRule{
		ID:          "allow-bash",
		ProcessType: rules.TypeProcessExec,
		Inode:       77777,
		RuleAction:  rules.ActionAllow,
	}

	irs, err := c.Compile(context.Background(), rule)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if irs[0].Value[0] != ProcActionCodeAllow {
		t.Errorf("action: expected %d (allow), got %d", ProcActionCodeAllow, irs[0].Value[0])
	}
}

// ===========================================================================
// Compile: ProcessExec audit
// ===========================================================================

func TestCompileProcessExecAudit(t *testing.T) {
	c := NewProcessCompiler(WithProcessInodeResolver(failingInodeResolver))

	rule := &rules.ProcessRule{
		ID:          "audit-exec",
		ProcessType: rules.TypeProcessExec,
		Inode:       44444,
		RuleAction:  rules.ActionAudit,
	}

	irs, err := c.Compile(context.Background(), rule)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if irs[0].Value[0] != ProcActionCodeAudit {
		t.Errorf("action: expected %d (audit), got %d", ProcActionCodeAudit, irs[0].Value[0])
	}
}

// ===========================================================================
// Compile: ProcessSetattr with wildcard (no binary specified)
// ===========================================================================

func TestCompileProcessSetattrWildcard(t *testing.T) {
	c := NewProcessCompiler()

	rule := &rules.ProcessRule{
		ID:          "block-all-suid",
		ProcessType: rules.TypeProcessSetattr,
		RuleAction:  rules.ActionDeny,
	}

	irs, err := c.Compile(context.Background(), rule)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	ir := irs[0]

	if ir.MapName != MapProcSetattrPolicy {
		t.Errorf("map name: expected %q, got %q", MapProcSetattrPolicy, ir.MapName)
	}

	inode := binary.LittleEndian.Uint64(ir.Key)
	if inode != 0 {
		t.Errorf("expected wildcard inode 0, got %d", inode)
	}
}

// ===========================================================================
// Compile: ProcessSetattr with specific binary
// ===========================================================================

func TestCompileProcessSetattrWithBinary(t *testing.T) {
	resolver := mockInodeResolver(map[string]uint64{
		"/usr/bin/chmod": 33333,
	})

	c := NewProcessCompiler(WithProcessInodeResolver(resolver))

	rule := &rules.ProcessRule{
		ID:          "block-chmod-suid",
		ProcessType: rules.TypeProcessSetattr,
		Binary:      "/usr/bin/chmod",
		RuleAction:  rules.ActionDeny,
	}

	irs, err := c.Compile(context.Background(), rule)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	inode := binary.LittleEndian.Uint64(irs[0].Key)
	if inode != 33333 {
		t.Errorf("expected inode 33333, got %d", inode)
	}
}

// ===========================================================================
// Compile: ProcessSetattr audit
// ===========================================================================

func TestCompileProcessSetattrAudit(t *testing.T) {
	c := NewProcessCompiler()

	rule := &rules.ProcessRule{
		ID:          "audit-setattr",
		ProcessType: rules.TypeProcessSetattr,
		RuleAction:  rules.ActionAudit,
	}

	irs, err := c.Compile(context.Background(), rule)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if irs[0].Value[0] != ProcActionCodeAudit {
		t.Errorf("action: expected %d (audit), got %d", ProcActionCodeAudit, irs[0].Value[0])
	}
}

// ===========================================================================
// Compile: ProcessCaps
// ===========================================================================

func TestCompileProcessCaps(t *testing.T) {
	c := NewProcessCompiler()

	rule := &rules.ProcessRule{
		ID:          "restrict-sysadmin",
		ProcessType: rules.TypeProcessCaps,
		Capability:  "cap_sys_admin",
		RuleAction:  rules.ActionDeny,
		Remediation: rules.RemediationConfig{Enabled: true, DryRun: true},
	}

	irs, err := c.Compile(context.Background(), rule)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	ir := irs[0]

	if ir.MapName != MapProcCapsPolicy {
		t.Errorf("map name: expected %q, got %q", MapProcCapsPolicy, ir.MapName)
	}

	if len(ir.Key) != ProcCapsKeySize {
		t.Fatalf("key size: expected %d, got %d", ProcCapsKeySize, len(ir.Key))
	}
	capNum := binary.LittleEndian.Uint16(ir.Key[0:2])
	if capNum != 21 {
		t.Errorf("capability: expected 21 (CAP_SYS_ADMIN), got %d", capNum)
	}
	if ir.Key[2] != 0 || ir.Key[3] != 0 {
		t.Errorf("padding: expected zeros, got %v", ir.Key[2:4])
	}

	if ir.Value[0] != ProcActionCodeDeny {
		t.Errorf("action: expected %d (deny), got %d", ProcActionCodeDeny, ir.Value[0])
	}
	expectedFlags := ProcFlagRemediationEnabled | ProcFlagDryRun
	if ir.Value[1] != expectedFlags {
		t.Errorf("flags: expected 0x%02x, got 0x%02x", expectedFlags, ir.Value[1])
	}
}

// ===========================================================================
// Compile: All supported capabilities
// ===========================================================================

func TestCompileProcessCapsAllCapabilities(t *testing.T) {
	c := NewProcessCompiler()

	expectedCaps := map[string]uint16{
		"cap_sys_admin":    21,
		"cap_net_admin":    12,
		"cap_sys_ptrace":   19,
		"cap_setuid":       7,
		"cap_setgid":       6,
		"cap_dac_override": 1,
		"cap_fowner":       3,
	}

	for capName, expectedCode := range expectedCaps {
		t.Run(capName, func(t *testing.T) {
			rule := &rules.ProcessRule{
				ID:          "test-" + capName,
				ProcessType: rules.TypeProcessCaps,
				Capability:  capName,
				RuleAction:  rules.ActionDeny,
			}

			irs, err := c.Compile(context.Background(), rule)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			gotCode := binary.LittleEndian.Uint16(irs[0].Key[0:2])
			if gotCode != expectedCode {
				t.Errorf("capability code: expected %d, got %d", expectedCode, gotCode)
			}
		})
	}
}

// ===========================================================================
// Compile: Caps with allow and audit actions
// ===========================================================================

func TestCompileProcessCapsAllow(t *testing.T) {
	c := NewProcessCompiler()

	rule := &rules.ProcessRule{
		ID:          "allow-net-admin",
		ProcessType: rules.TypeProcessCaps,
		Capability:  "cap_net_admin",
		RuleAction:  rules.ActionAllow,
	}

	irs, err := c.Compile(context.Background(), rule)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if irs[0].Value[0] != ProcActionCodeAllow {
		t.Errorf("action: expected %d (allow), got %d", ProcActionCodeAllow, irs[0].Value[0])
	}
}

func TestCompileProcessCapsAudit(t *testing.T) {
	c := NewProcessCompiler()

	rule := &rules.ProcessRule{
		ID:          "audit-ptrace",
		ProcessType: rules.TypeProcessCaps,
		Capability:  "cap_sys_ptrace",
		RuleAction:  rules.ActionAudit,
	}

	irs, err := c.Compile(context.Background(), rule)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if irs[0].Value[0] != ProcActionCodeAudit {
		t.Errorf("action: expected %d (audit), got %d", ProcActionCodeAudit, irs[0].Value[0])
	}
}

// ===========================================================================
// Compile: Unknown capability
// ===========================================================================

func TestCompileProcessCapsUnknown(t *testing.T) {
	c := NewProcessCompiler()

	rule := &rules.ProcessRule{
		ID:          "unknown-cap",
		ProcessType: rules.TypeProcessCaps,
		Capability:  "cap_imaginary",
		RuleAction:  rules.ActionDeny,
	}

	_, err := c.Compile(context.Background(), rule)
	if err == nil {
		t.Fatal("expected error for unknown capability")
	}

	var compErr *rules.CompileError
	if !errors.As(err, &compErr) {
		t.Fatalf("expected *rules.CompileError, got %T", err)
	}
}

// ===========================================================================
// Compile: Wrong rule type
// ===========================================================================

func TestCompileProcessWrongRuleType(t *testing.T) {
	c := NewProcessCompiler()

	rule := &rules.NetworkRule{
		ID:        "not-a-process-rule",
		Direction: rules.TypeNetworkIngress,
	}

	_, err := c.Compile(context.Background(), rule)
	if err == nil {
		t.Fatal("expected error for wrong rule type")
	}

	var compErr *rules.CompileError
	if !errors.As(err, &compErr) {
		t.Fatalf("expected *rules.CompileError, got %T", err)
	}
}

// ===========================================================================
// Compile: Unsupported action for process
// ===========================================================================

func TestCompileProcessUnsupportedAction(t *testing.T) {
	c := NewProcessCompiler(WithProcessInodeResolver(failingInodeResolver))

	rule := &rules.ProcessRule{
		ID:          "bad-action",
		ProcessType: rules.TypeProcessExec,
		Inode:       12345,
		RuleAction:  rules.ActionDrop, // drop is for network, not process
	}

	_, err := c.Compile(context.Background(), rule)
	if err == nil {
		t.Fatal("expected error for unsupported action")
	}

	var compErr *rules.CompileError
	if !errors.As(err, &compErr) {
		t.Fatalf("expected *rules.CompileError, got %T", err)
	}
}

// ===========================================================================
// Compile: Inode resolution failure
// ===========================================================================

func TestCompileProcessInodeResolutionFailure(t *testing.T) {
	c := NewProcessCompiler(WithProcessInodeResolver(failingInodeResolver))

	rule := &rules.ProcessRule{
		ID:          "missing-binary",
		ProcessType: rules.TypeProcessExec,
		Binary:      "/nonexistent/binary",
		RuleAction:  rules.ActionDeny,
	}

	_, err := c.Compile(context.Background(), rule)
	if err == nil {
		t.Fatal("expected error for failed inode resolution")
	}

	var compErr *rules.CompileError
	if !errors.As(err, &compErr) {
		t.Fatalf("expected *rules.CompileError, got %T", err)
	}
}

// ===========================================================================
// Compile: Context cancellation
// ===========================================================================

func TestCompileProcessContextCancelled(t *testing.T) {
	c := NewProcessCompiler()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	rule := &rules.ProcessRule{
		ID:          "test",
		ProcessType: rules.TypeProcessExec,
		Inode:       12345,
		RuleAction:  rules.ActionDeny,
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
// Compile: Remediation flags
// ===========================================================================

func TestCompileProcessRemediationFlags(t *testing.T) {
	c := NewProcessCompiler(WithProcessInodeResolver(failingInodeResolver))

	tests := []struct {
		name        string
		remediation rules.RemediationConfig
		wantFlags   uint8
	}{
		{"all disabled", rules.RemediationConfig{}, 0x00},
		{"enabled only", rules.RemediationConfig{Enabled: true}, ProcFlagRemediationEnabled},
		{"dry run only", rules.RemediationConfig{DryRun: true}, ProcFlagDryRun},
		{"both", rules.RemediationConfig{Enabled: true, DryRun: true}, ProcFlagRemediationEnabled | ProcFlagDryRun},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rule := &rules.ProcessRule{
				ID:          "flag-test",
				ProcessType: rules.TypeProcessExec,
				Inode:       100,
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
// EncodeProcAction helper
// ===========================================================================

func TestEncodeProcAction(t *testing.T) {
	tests := []struct {
		action rules.Action
		want   uint8
		err    bool
	}{
		{rules.ActionDeny, ProcActionCodeDeny, false},
		{rules.ActionAllow, ProcActionCodeAllow, false},
		{rules.ActionAudit, ProcActionCodeAudit, false},
		{rules.ActionKill, ProcActionCodeKill, false},
		{rules.ActionDrop, 0, true},
		{rules.ActionSuspend, 0, true},
		{rules.Action("invalid"), 0, true},
	}

	for _, tt := range tests {
		t.Run(string(tt.action), func(t *testing.T) {
			got, err := EncodeProcAction(tt.action)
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
// Integration: Parser → Engine with all 3 compilers
// ===========================================================================

func TestEndToEndAllThreeCompilers(t *testing.T) {
	dir := makeTempDir(t)
	netDir := dir + "/network"
	fsDir := dir + "/filesystem"
	procDir := dir + "/process"
	mkdirAll(t, netDir)
	mkdirAll(t, fsDir)
	mkdirAll(t, procDir)

	writeTempYAML(t, netDir, "ingress.yaml", `
rules:
  - id: block-rfc1918
    type: network_ingress
    action: drop
    prefix: "10.0.0.0/8"
    protocol: tcp
    port: 443
`)

	writeTempYAML(t, fsDir, "critical.yaml", `
rules:
  - id: protect-shadow
    type: fs_block
    action: deny
    path: /etc/shadow
`)

	writeTempYAML(t, procDir, "exec.yaml", `
rules:
  - id: block-tmp-exec
    type: process_exec
    action: deny
    binary: /tmp/backdoor
  - id: restrict-sysadmin
    type: process_caps
    action: deny
    capability: cap_sys_admin
  - id: block-suid
    type: process_setattr
    action: deny
`)

	fsResolver := mockInodeResolver(map[string]uint64{
		"/etc/shadow": 11111,
	})
	procResolver := mockInodeResolver(map[string]uint64{
		"/tmp/backdoor": 22222,
	})

	parser := NewYAMLParser()
	parsed, parseErrs := parser.Parse(context.Background(), dir)

	if len(parseErrs) != 0 {
		t.Fatalf("parse errors: %v", parseErrs)
	}
	if len(parsed) != 5 {
		t.Fatalf("expected 5 rules, got %d", len(parsed))
	}

	engine := NewEngine()
	engine.Register(NewNetworkCompiler())
	engine.Register(NewFSCompiler(WithInodeResolver(fsResolver)))
	engine.Register(NewProcessCompiler(WithProcessInodeResolver(procResolver)))

	irs, compileErrs := engine.Process(context.Background(), parsed)

	if len(compileErrs) != 0 {
		t.Fatalf("compile errors: %v", compileErrs)
	}
	if len(irs) != 5 {
		t.Fatalf("expected 5 IRs, got %d", len(irs))
	}

	// Verify map distribution
	mapCounts := make(map[string]int)
	for _, ir := range irs {
		mapCounts[ir.MapName]++
	}

	expected := map[string]int{
		MapNetIngressV4:      1,
		MapFSInodePolicy:     1,
		MapProcExecPolicy:    1,
		MapProcCapsPolicy:    1,
		MapProcSetattrPolicy: 1,
	}

	for mapName, expectedCount := range expected {
		if mapCounts[mapName] != expectedCount {
			t.Errorf("map %q: expected %d IRs, got %d", mapName, expectedCount, mapCounts[mapName])
		}
	}

	// Verify every IR has source tracing
	for _, ir := range irs {
		if ir.SourceRuleID == "" {
			t.Errorf("IR for map %q has empty SourceRuleID", ir.MapName)
		}
	}
}