package compiler

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

// ===========================================================================
// Helpers: create temp rule files for testing
// ===========================================================================

func writeTempYAML(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatalf("failed to write temp file %s: %v", path, err)
	}
	return path
}

func makeTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "sentinel-parser-test-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// ===========================================================================
// Parse: single file happy paths
// ===========================================================================

func TestParseFileNetworkIngress(t *testing.T) {
	dir := makeTempDir(t)
	writeTempYAML(t, dir, "net.yaml", `
rules:
  - id: block-bad-cidr
    type: network_ingress
    action: drop
    prefix: "10.0.0.0/8"
    port: 443
    protocol: tcp
    rate_limit:
      packets_per_second: 1000
      burst_size: 2000
    remediation:
      enabled: true
      require_confirmation: false
      dry_run: false
`)

	parser := NewYAMLParser()
	parsed, err := parser.ParseFile(context.Background(), filepath.Join(dir, "net.yaml"))

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(parsed) != 1 {
		t.Fatalf("expected 1 rule, got %d", len(parsed))
	}

	rule := parsed[0]
	if rule.RuleID() != "block-bad-cidr" {
		t.Errorf("expected id %q, got %q", "block-bad-cidr", rule.RuleID())
	}
	if rule.Type() != rules.TypeNetworkIngress {
		t.Errorf("expected type %q, got %q", rules.TypeNetworkIngress, rule.Type())
	}
	if rule.Subsystem() != rules.SubsystemNetwork {
		t.Errorf("expected subsystem %q, got %q", rules.SubsystemNetwork, rule.Subsystem())
	}

	nr, ok := rule.(*rules.NetworkRule)
	if !ok {
		t.Fatalf("expected *rules.NetworkRule, got %T", rule)
	}
	if nr.Port != 443 {
		t.Errorf("expected port 443, got %d", nr.Port)
	}
	if nr.Protocol != rules.ProtoTCP {
		t.Errorf("expected protocol tcp, got %q", nr.Protocol)
	}
	if nr.RuleAction != rules.ActionDrop {
		t.Errorf("expected action drop, got %q", nr.RuleAction)
	}
	if nr.RateLimit == nil {
		t.Fatal("expected rate_limit to be set")
	}
	if nr.RateLimit.PacketsPerSecond != 1000 {
		t.Errorf("expected pps 1000, got %d", nr.RateLimit.PacketsPerSecond)
	}
	if nr.RateLimit.BurstSize != 2000 {
		t.Errorf("expected burst 2000, got %d", nr.RateLimit.BurstSize)
	}
	if !nr.Remediation.Enabled {
		t.Error("expected remediation enabled")
	}
}

func TestParseFileNetworkEgress(t *testing.T) {
	dir := makeTempDir(t)
	writeTempYAML(t, dir, "egress.yaml", `
rules:
  - id: audit-lateral
    type: network_egress
    action: audit
    prefix: "192.168.0.0/16"
    protocol: any
`)

	parser := NewYAMLParser()
	parsed, err := parser.ParseFile(context.Background(), filepath.Join(dir, "egress.yaml"))

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(parsed) != 1 {
		t.Fatalf("expected 1 rule, got %d", len(parsed))
	}

	rule := parsed[0]
	if rule.Type() != rules.TypeNetworkEgress {
		t.Errorf("expected type %q, got %q", rules.TypeNetworkEgress, rule.Type())
	}

	nr := rule.(*rules.NetworkRule)
	if nr.RuleAction != rules.ActionAudit {
		t.Errorf("expected action audit, got %q", nr.RuleAction)
	}
	if nr.Protocol != rules.ProtoAny {
		t.Errorf("expected protocol any, got %q", nr.Protocol)
	}
	if nr.RateLimit != nil {
		t.Error("expected no rate_limit")
	}
}

func TestParseFileFSBlock(t *testing.T) {
	dir := makeTempDir(t)
	writeTempYAML(t, dir, "fs.yaml", `
rules:
  - id: protect-passwd
    type: fs_block
    action: deny
    path: /etc/passwd
  - id: audit-logs
    type: fs_audit
    action: audit
    path: /var/log/syslog
`)

	parser := NewYAMLParser()
	parsed, err := parser.ParseFile(context.Background(), filepath.Join(dir, "fs.yaml"))

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(parsed) != 2 {
		t.Fatalf("expected 2 rules, got %d", len(parsed))
	}

	// First rule: fs_block
	fs1 := parsed[0].(*rules.FSRule)
	if fs1.ID != "protect-passwd" {
		t.Errorf("expected id protect-passwd, got %q", fs1.ID)
	}
	if fs1.FSRuleType != rules.TypeFSBlock {
		t.Errorf("expected type fs_block, got %q", fs1.FSRuleType)
	}
	if fs1.Path != "/etc/passwd" {
		t.Errorf("expected path /etc/passwd, got %q", fs1.Path)
	}
	if fs1.RuleAction != rules.ActionDeny {
		t.Errorf("expected action deny, got %q", fs1.RuleAction)
	}

	// Second rule: fs_audit
	fs2 := parsed[1].(*rules.FSRule)
	if fs2.FSRuleType != rules.TypeFSAudit {
		t.Errorf("expected type fs_audit, got %q", fs2.FSRuleType)
	}
	if fs2.RuleAction != rules.ActionAudit {
		t.Errorf("expected action audit, got %q", fs2.RuleAction)
	}
}

func TestParseFileProcessExec(t *testing.T) {
	dir := makeTempDir(t)
	writeTempYAML(t, dir, "proc.yaml", `
rules:
  - id: block-tmp-exec
    type: process_exec
    action: deny
    binary: /tmp/evil
  - id: block-suid
    type: process_setattr
    action: deny
  - id: restrict-sysadmin
    type: process_caps
    action: deny
    capability: cap_sys_admin
`)

	parser := NewYAMLParser()
	parsed, err := parser.ParseFile(context.Background(), filepath.Join(dir, "proc.yaml"))

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(parsed) != 3 {
		t.Fatalf("expected 3 rules, got %d", len(parsed))
	}

	// process_exec
	p1 := parsed[0].(*rules.ProcessRule)
	if p1.Binary != "/tmp/evil" {
		t.Errorf("expected binary /tmp/evil, got %q", p1.Binary)
	}

	// process_setattr
	p2 := parsed[1].(*rules.ProcessRule)
	if p2.ProcessType != rules.TypeProcessSetattr {
		t.Errorf("expected type process_setattr, got %q", p2.ProcessType)
	}

	// process_caps
	p3 := parsed[2].(*rules.ProcessRule)
	if p3.Capability != "cap_sys_admin" {
		t.Errorf("expected capability cap_sys_admin, got %q", p3.Capability)
	}
}

// ===========================================================================
// Parse: error cases
// ===========================================================================

func TestParseFileNotFound(t *testing.T) {
	parser := NewYAMLParser()
	_, err := parser.ParseFile(context.Background(), "/nonexistent/rules.yaml")

	if err == nil {
		t.Fatal("expected error for missing file")
	}

	pe, ok := err.(*rules.ParseError)
	if !ok {
		t.Fatalf("expected *rules.ParseError, got %T", err)
	}
	if pe.File != "/nonexistent/rules.yaml" {
		t.Errorf("expected file path in error, got %q", pe.File)
	}
}

func TestParseFileEmptyFile(t *testing.T) {
	dir := makeTempDir(t)
	writeTempYAML(t, dir, "empty.yaml", "")

	parser := NewYAMLParser()
	_, err := parser.ParseFile(context.Background(), filepath.Join(dir, "empty.yaml"))

	if err == nil {
		t.Fatal("expected error for empty file")
	}
}

func TestParseFileBadYAML(t *testing.T) {
	dir := makeTempDir(t)
	writeTempYAML(t, dir, "bad.yaml", `
rules:
  - id: broken
    type: [this is not valid YAML
`)

	parser := NewYAMLParser()
	_, err := parser.ParseFile(context.Background(), filepath.Join(dir, "bad.yaml"))

	if err == nil {
		t.Fatal("expected error for bad YAML")
	}
	pe, ok := err.(*rules.ParseError)
	if !ok {
		t.Fatalf("expected *rules.ParseError, got %T", err)
	}
	if pe.File == "" {
		t.Error("ParseError should contain the file path")
	}
}

func TestParseFileNoRulesKey(t *testing.T) {
	dir := makeTempDir(t)
	writeTempYAML(t, dir, "norules.yaml", `
something_else:
  - name: not a rule
`)

	parser := NewYAMLParser()
	_, err := parser.ParseFile(context.Background(), filepath.Join(dir, "norules.yaml"))

	if err == nil {
		t.Fatal("expected error for file with no rules key")
	}
}

func TestParseFileMissingID(t *testing.T) {
	dir := makeTempDir(t)
	writeTempYAML(t, dir, "noid.yaml", `
rules:
  - type: network_ingress
    action: drop
    prefix: "10.0.0.0/8"
`)

	parser := NewYAMLParser()
	_, err := parser.ParseFile(context.Background(), filepath.Join(dir, "noid.yaml"))

	if err == nil {
		t.Fatal("expected error for rule missing id")
	}
}

func TestParseFileMissingType(t *testing.T) {
	dir := makeTempDir(t)
	writeTempYAML(t, dir, "notype.yaml", `
rules:
  - id: test-rule
    action: drop
    prefix: "10.0.0.0/8"
`)

	parser := NewYAMLParser()
	_, err := parser.ParseFile(context.Background(), filepath.Join(dir, "notype.yaml"))

	if err == nil {
		t.Fatal("expected error for rule missing type")
	}
}

func TestParseFileUnknownType(t *testing.T) {
	dir := makeTempDir(t)
	writeTempYAML(t, dir, "badtype.yaml", `
rules:
  - id: test-rule
    type: imaginary_type
    action: drop
`)

	parser := NewYAMLParser()
	_, err := parser.ParseFile(context.Background(), filepath.Join(dir, "badtype.yaml"))

	if err == nil {
		t.Fatal("expected error for unknown rule type")
	}
}

func TestParseFileNetworkMissingPrefix(t *testing.T) {
	dir := makeTempDir(t)
	writeTempYAML(t, dir, "noprefix.yaml", `
rules:
  - id: test-rule
    type: network_ingress
    action: drop
`)

	parser := NewYAMLParser()
	_, err := parser.ParseFile(context.Background(), filepath.Join(dir, "noprefix.yaml"))

	if err == nil {
		t.Fatal("expected error for network rule missing prefix")
	}
}

func TestParseFileNetworkBadCIDR(t *testing.T) {
	dir := makeTempDir(t)
	writeTempYAML(t, dir, "badcidr.yaml", `
rules:
  - id: test-rule
    type: network_ingress
    action: drop
    prefix: "999.999.999.999/8"
`)

	parser := NewYAMLParser()
	_, err := parser.ParseFile(context.Background(), filepath.Join(dir, "badcidr.yaml"))

	if err == nil {
		t.Fatal("expected error for invalid CIDR")
	}
}

func TestParseFileFSMissingPathAndInode(t *testing.T) {
	dir := makeTempDir(t)
	writeTempYAML(t, dir, "nopath.yaml", `
rules:
  - id: test-rule
    type: fs_block
    action: deny
`)

	parser := NewYAMLParser()
	_, err := parser.ParseFile(context.Background(), filepath.Join(dir, "nopath.yaml"))

	if err == nil {
		t.Fatal("expected error for fs rule missing path and inode")
	}
}

// ===========================================================================
// Parse: directory walk
// ===========================================================================

func TestParseDirectoryMultipleFiles(t *testing.T) {
	dir := makeTempDir(t)

	// Create subdirectories matching real layout
	netDir := filepath.Join(dir, "network")
	fsDir := filepath.Join(dir, "filesystem")
	procDir := filepath.Join(dir, "process")
	os.MkdirAll(netDir, 0755)
	os.MkdirAll(fsDir, 0755)
	os.MkdirAll(procDir, 0755)

	writeTempYAML(t, netDir, "ingress.yaml", `
rules:
  - id: block-rfc1918
    type: network_ingress
    action: drop
    prefix: "10.0.0.0/8"
  - id: block-loopback
    type: network_ingress
    action: drop
    prefix: "127.0.0.0/8"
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
  - id: block-tmp
    type: process_exec
    action: deny
    binary: /tmp/backdoor
`)

	// Also create a non-YAML file that should be ignored
	os.WriteFile(filepath.Join(dir, "README.md"), []byte("# Rules"), 0644)

	parser := NewYAMLParser()
	parsed, errs := parser.Parse(context.Background(), dir)

	if len(errs) != 0 {
		t.Fatalf("expected 0 errors, got %d: %v", len(errs), errs)
	}
	if len(parsed) != 4 {
		t.Fatalf("expected 4 rules from 3 files, got %d", len(parsed))
	}

	// Verify we got rules from all subsystems
	subsystems := make(map[rules.Subsystem]int)
	for _, r := range parsed {
		subsystems[r.Subsystem()]++
	}
	if subsystems[rules.SubsystemNetwork] != 2 {
		t.Errorf("expected 2 network rules, got %d", subsystems[rules.SubsystemNetwork])
	}
	if subsystems[rules.SubsystemFilesystem] != 1 {
		t.Errorf("expected 1 filesystem rule, got %d", subsystems[rules.SubsystemFilesystem])
	}
	if subsystems[rules.SubsystemProcess] != 1 {
		t.Errorf("expected 1 process rule, got %d", subsystems[rules.SubsystemProcess])
	}
}

func TestParseDirectoryPartialFailure(t *testing.T) {
	dir := makeTempDir(t)

	// One valid file, one broken file
	writeTempYAML(t, dir, "good.yaml", `
rules:
  - id: good-rule
    type: network_ingress
    action: drop
    prefix: "10.0.0.0/8"
`)

	writeTempYAML(t, dir, "bad.yaml", `
rules:
  - id: bad-rule
    type: [broken yaml
`)

	parser := NewYAMLParser()
	parsed, errs := parser.Parse(context.Background(), dir)

	// We should get the good rule AND an error for the bad file
	if len(parsed) != 1 {
		t.Errorf("expected 1 good rule, got %d", len(parsed))
	}
	if len(errs) != 1 {
		t.Errorf("expected 1 error, got %d", len(errs))
	}
}

func TestParseDirectoryNonExistent(t *testing.T) {
	parser := NewYAMLParser()
	_, errs := parser.Parse(context.Background(), "/nonexistent/directory")

	if len(errs) == 0 {
		t.Fatal("expected error for nonexistent directory")
	}
}

func TestParseDirectoryContextCancelled(t *testing.T) {
	dir := makeTempDir(t)
	writeTempYAML(t, dir, "rule.yaml", `
rules:
  - id: test
    type: network_ingress
    action: drop
    prefix: "10.0.0.0/8"
`)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	parser := NewYAMLParser()
	_, _ = parser.Parse(ctx, dir)
	// Should not hang — the cancelled context causes early exit
}

func TestParseIgnoresNonYAMLFiles(t *testing.T) {
	dir := makeTempDir(t)

	writeTempYAML(t, dir, "rules.yaml", `
rules:
  - id: real-rule
    type: network_ingress
    action: drop
    prefix: "10.0.0.0/8"
`)

	// These should be ignored
	os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("not yaml"), 0644)
	os.WriteFile(filepath.Join(dir, "config.json"), []byte("{}"), 0644)
	os.WriteFile(filepath.Join(dir, "Makefile"), []byte("all:"), 0644)

	parser := NewYAMLParser()
	parsed, errs := parser.Parse(context.Background(), dir)

	if len(errs) != 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}
	if len(parsed) != 1 {
		t.Fatalf("expected 1 rule (ignoring non-YAML), got %d", len(parsed))
	}
}

// ===========================================================================
// Parse: default protocol
// ===========================================================================

func TestParseFileNetworkDefaultProtocol(t *testing.T) {
	dir := makeTempDir(t)
	writeTempYAML(t, dir, "default.yaml", `
rules:
  - id: default-proto
    type: network_ingress
    action: drop
    prefix: "10.0.0.0/8"
`)

	parser := NewYAMLParser()
	parsed, err := parser.ParseFile(context.Background(), filepath.Join(dir, "default.yaml"))

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	nr := parsed[0].(*rules.NetworkRule)
	if nr.Protocol != rules.ProtoAny {
		t.Errorf("expected default protocol 'any', got %q", nr.Protocol)
	}
}

// ===========================================================================
// Parse: .yml extension
// ===========================================================================

func TestParseFileYMLExtension(t *testing.T) {
	dir := makeTempDir(t)
	writeTempYAML(t, dir, "rules.yml", `
rules:
  - id: yml-rule
    type: fs_block
    action: deny
    path: /etc/shadow
`)

	parser := NewYAMLParser()
	parsed, errs := parser.Parse(context.Background(), dir)

	if len(errs) != 0 {
		t.Fatalf("unexpected errors: %v", errs)
	}
	if len(parsed) != 1 {
		t.Fatalf("expected 1 rule from .yml file, got %d", len(parsed))
	}
}

// ===========================================================================
// Watch tests
// ===========================================================================

func TestWatchDetectsFileCreation(t *testing.T) {
	dir := makeTempDir(t)

	parser := NewYAMLParser(WithDebounce(50 * time.Millisecond))

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ch, err := parser.Watch(ctx, dir)
	if err != nil {
		t.Fatalf("Watch failed: %v", err)
	}

	// Small delay to ensure watcher is ready
	time.Sleep(100 * time.Millisecond)

	// Create a file
	writeTempYAML(t, dir, "new-rule.yaml", `
rules:
  - id: new-rule
    type: network_ingress
    action: drop
    prefix: "10.0.0.0/8"
`)

	// Wait for the event
	select {
	case evt := <-ch:
		// On Linux, fsnotify often emits Write (IN_MODIFY) instead of or
		// after Create (IN_CREATE) because the kernel fires both events
		// when a file is created and written to. The debounce timer
		// coalesces them into whichever arrives last — typically Write.
		// Both OpCreate and OpModify are valid here: the point is that
		// the watcher detected new YAML content appeared.
		if evt.Operation != OpCreate && evt.Operation != OpModify {
			t.Errorf("expected create or modify operation, got %q", evt.Operation)
		}
		if !isYAMLFile(evt.Path) {
			t.Errorf("expected YAML file path, got %q", evt.Path)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for watch event")
	}
}

func TestWatchDetectsFileModification(t *testing.T) {
	dir := makeTempDir(t)

	// Create file before starting watch
	path := writeTempYAML(t, dir, "existing.yaml", `
rules:
  - id: original
    type: network_ingress
    action: drop
    prefix: "10.0.0.0/8"
`)

	parser := NewYAMLParser(WithDebounce(50 * time.Millisecond))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	ch, err := parser.Watch(ctx, dir)
	if err != nil {
		t.Fatalf("Watch failed: %v", err)
	}

	time.Sleep(100 * time.Millisecond)

	// Modify the file
	os.WriteFile(path, []byte(`
rules:
  - id: modified
    type: network_ingress
    action: drop
    prefix: "10.0.0.0/8"
`), 0644)

	select {
	case evt := <-ch:
		if evt.Operation != OpModify {
			t.Errorf("expected modify operation, got %q", evt.Operation)
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for modify event")
	}
}

func TestWatchIgnoresNonYAMLFiles(t *testing.T) {
	dir := makeTempDir(t)

	parser := NewYAMLParser(WithDebounce(50 * time.Millisecond))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	ch, err := parser.Watch(ctx, dir)
	if err != nil {
		t.Fatalf("Watch failed: %v", err)
	}

	time.Sleep(100 * time.Millisecond)

	// Create a non-YAML file
	os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("not yaml"), 0644)

	// Should NOT receive an event
	select {
	case evt := <-ch:
		t.Errorf("should not receive event for non-YAML file, got: %+v", evt)
	case <-time.After(300 * time.Millisecond):
		// Good — no event received
	}
}

func TestWatchContextCancellation(t *testing.T) {
	dir := makeTempDir(t)

	parser := NewYAMLParser(WithDebounce(50 * time.Millisecond))
	ctx, cancel := context.WithCancel(context.Background())

	ch, err := parser.Watch(ctx, dir)
	if err != nil {
		t.Fatalf("Watch failed: %v", err)
	}

	// Cancel context
	cancel()

	// Channel should close
	select {
	case _, ok := <-ch:
		if ok {
			// Might get one buffered event, drain it
			select {
			case _, ok2 := <-ch:
				if ok2 {
					t.Error("channel should be closed after context cancellation")
				}
			case <-time.After(time.Second):
				t.Error("timed out waiting for channel to close")
			}
		}
		// Channel closed — good
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for channel to close after cancel")
	}
}

// ===========================================================================
// Helpers test
// ===========================================================================

func TestIsYAMLFile(t *testing.T) {
	tests := []struct {
		path string
		want bool
	}{
		{"rules.yaml", true},
		{"rules.yml", true},
		{"rules.YAML", true},
		{"rules.YML", true},
		{"/path/to/rules.yaml", true},
		{"rules.json", false},
		{"rules.txt", false},
		{"Makefile", false},
		{"", false},
	}

	for _, tt := range tests {
		got := isYAMLFile(tt.path)
		if got != tt.want {
			t.Errorf("isYAMLFile(%q) = %v, want %v", tt.path, got, tt.want)
		}
	}
}
