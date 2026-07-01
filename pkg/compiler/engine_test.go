package compiler

import (
	"context"
	"errors"
	"testing"

	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

// ===========================================================================
// Test Mocks
// ===========================================================================

// mockRule is a controllable Rule implementation for testing engine logic
// in isolation from real rule validation.
type mockRule struct {
	id          string
	ruleType    rules.RuleType
	subsystem   rules.Subsystem
	validateErr error
}

func (m *mockRule) RuleID() string             { return m.id }
func (m *mockRule) Type() rules.RuleType       { return m.ruleType }
func (m *mockRule) Subsystem() rules.Subsystem { return m.subsystem }
func (m *mockRule) Validate() error            { return m.validateErr }

// mockCompiler is a controllable RuleCompiler for testing engine routing.
type mockCompiler struct {
	// targetType is the RuleType this compiler handles.
	targetType rules.RuleType

	// irs is what Compile returns on success.
	irs []rules.IR

	// compileErr is what Compile returns as the error.
	compileErr error

	// compileCalls tracks how many times Compile was called.
	compileCalls int
}

func (m *mockCompiler) CanCompile(rule rules.Rule) bool {
	return rule.Type() == m.targetType
}

func (m *mockCompiler) Compile(_ context.Context, rule rules.Rule) ([]rules.IR, error) {
	m.compileCalls++
	if m.compileErr != nil {
		return nil, m.compileErr
	}
	// Tag each IR with the source rule so tests can verify routing
	result := make([]rules.IR, len(m.irs))
	copy(result, m.irs)
	for i := range result {
		result[i].SourceRuleID = rule.RuleID()
	}
	return result, nil
}

// ===========================================================================
// Tests
// ===========================================================================

func TestNewEngine(t *testing.T) {
	e := NewEngine()
	if e == nil {
		t.Fatal("NewEngine returned nil")
	}
	if e.CompilerCount() != 0 {
		t.Fatalf("expected 0 compilers, got %d", e.CompilerCount())
	}
}

func TestEngineRegisterChaining(t *testing.T) {
	c1 := &mockCompiler{targetType: rules.TypeNetworkIngress}
	c2 := &mockCompiler{targetType: rules.TypeFSBlock}
	c3 := &mockCompiler{targetType: rules.TypeProcessExec}

	e := NewEngine()

	// Register should return the engine for chaining
	result := e.Register(c1).(*DefaultEngine)
	if result != e {
		t.Fatal("Register did not return the same engine instance")
	}

	e.Register(c2).(*DefaultEngine).Register(c3)

	if e.CompilerCount() != 3 {
		t.Fatalf("expected 3 compilers, got %d", e.CompilerCount())
	}
}

func TestEngineProcessEmpty(t *testing.T) {
	e := NewEngine()
	ctx := context.Background()

	irs, errs := e.Process(ctx, nil)

	if len(irs) != 0 {
		t.Errorf("expected 0 IRs, got %d", len(irs))
	}
	if len(errs) != 0 {
		t.Errorf("expected 0 errors, got %d", len(errs))
	}

	// Also test with empty slice (not nil)
	irs, errs = e.Process(ctx, []rules.Rule{})
	if len(irs) != 0 {
		t.Errorf("expected 0 IRs for empty slice, got %d", len(irs))
	}
	if len(errs) != 0 {
		t.Errorf("expected 0 errors for empty slice, got %d", len(errs))
	}
}

func TestEngineProcessSingleValidRule(t *testing.T) {
	netCompiler := &mockCompiler{
		targetType: rules.TypeNetworkIngress,
		irs: []rules.IR{
			{MapName: "net_ingress_blocklist", Key: []byte{10, 0, 0, 1}, Value: []byte{1}},
		},
	}

	e := NewEngine()
	e.Register(netCompiler)

	rule := &mockRule{
		id:        "block-10.0.0.1",
		ruleType:  rules.TypeNetworkIngress,
		subsystem: rules.SubsystemNetwork,
	}

	irs, errs := e.Process(context.Background(), []rules.Rule{rule})

	if len(errs) != 0 {
		t.Fatalf("expected 0 errors, got %v", errs)
	}
	if len(irs) != 1 {
		t.Fatalf("expected 1 IR, got %d", len(irs))
	}
	if irs[0].MapName != "net_ingress_blocklist" {
		t.Errorf("expected map name %q, got %q", "net_ingress_blocklist", irs[0].MapName)
	}
	if irs[0].SourceRuleID != "block-10.0.0.1" {
		t.Errorf("expected source rule ID %q, got %q", "block-10.0.0.1", irs[0].SourceRuleID)
	}
	if netCompiler.compileCalls != 1 {
		t.Errorf("expected compiler called 1 time, got %d", netCompiler.compileCalls)
	}
}

func TestEngineProcessMultipleIRsFromOneRule(t *testing.T) {
	// A single rule can produce multiple IR entries
	// (e.g., a CIDR that expands, or a rule writing to two maps)
	fsCompiler := &mockCompiler{
		targetType: rules.TypeFSBlock,
		irs: []rules.IR{
			{MapName: "fs_inode_policy", Key: []byte{0, 0, 0, 1}, Value: []byte{1}},
			{MapName: "fs_path_index", Key: []byte("/etc/passwd"), Value: []byte{0, 0, 0, 1}},
		},
	}

	e := NewEngine()
	e.Register(fsCompiler)

	rule := &mockRule{
		id:        "block-etc-passwd",
		ruleType:  rules.TypeFSBlock,
		subsystem: rules.SubsystemFilesystem,
	}

	irs, errs := e.Process(context.Background(), []rules.Rule{rule})

	if len(errs) != 0 {
		t.Fatalf("expected 0 errors, got %v", errs)
	}
	if len(irs) != 2 {
		t.Fatalf("expected 2 IRs from one rule, got %d", len(irs))
	}
}

func TestEngineProcessValidationFailure(t *testing.T) {
	netCompiler := &mockCompiler{
		targetType: rules.TypeNetworkIngress,
		irs:        []rules.IR{{MapName: "test", Key: []byte{1}, Value: []byte{1}}},
	}

	e := NewEngine()
	e.Register(netCompiler)

	badRule := &mockRule{
		id:          "bad-rule",
		ruleType:    rules.TypeNetworkIngress,
		subsystem:   rules.SubsystemNetwork,
		validateErr: &rules.ValidationError{RuleID: "bad-rule", Field: "prefix", Reason: "invalid CIDR"},
	}

	irs, errs := e.Process(context.Background(), []rules.Rule{badRule})

	if len(irs) != 0 {
		t.Errorf("expected 0 IRs for invalid rule, got %d", len(irs))
	}
	if len(errs) != 1 {
		t.Fatalf("expected 1 error, got %d", len(errs))
	}

	// Verify the error is a ValidationError
	var valErr *rules.ValidationError
	if !errors.As(errs[0], &valErr) {
		t.Fatalf("expected ValidationError, got %T: %v", errs[0], errs[0])
	}
	if valErr.RuleID != "bad-rule" {
		t.Errorf("expected rule ID %q in error, got %q", "bad-rule", valErr.RuleID)
	}

	// Compiler should never have been called
	if netCompiler.compileCalls != 0 {
		t.Errorf("compiler should not be called for invalid rules, but was called %d times",
			netCompiler.compileCalls)
	}
}

func TestEngineProcessNoCompilerFound(t *testing.T) {
	// Register a compiler for network rules only
	netCompiler := &mockCompiler{
		targetType: rules.TypeNetworkIngress,
		irs:        []rules.IR{{MapName: "test", Key: []byte{1}, Value: []byte{1}}},
	}

	e := NewEngine()
	e.Register(netCompiler)

	// Submit an FS rule — no compiler registered for it
	fsRule := &mockRule{
		id:        "orphan-fs-rule",
		ruleType:  rules.TypeFSBlock,
		subsystem: rules.SubsystemFilesystem,
	}

	irs, errs := e.Process(context.Background(), []rules.Rule{fsRule})

	if len(irs) != 0 {
		t.Errorf("expected 0 IRs, got %d", len(irs))
	}
	if len(errs) != 1 {
		t.Fatalf("expected 1 error, got %d", len(errs))
	}

	var compErr *rules.CompileError
	if !errors.As(errs[0], &compErr) {
		t.Fatalf("expected CompileError, got %T: %v", errs[0], errs[0])
	}
	if compErr.RuleID != "orphan-fs-rule" {
		t.Errorf("expected rule ID %q, got %q", "orphan-fs-rule", compErr.RuleID)
	}
}

func TestEngineProcessCompileFailure(t *testing.T) {
	failingCompiler := &mockCompiler{
		targetType: rules.TypeProcessExec,
		compileErr: &rules.CompileError{RuleID: "bad-binary", Reason: "inode lookup failed: stat /tmp/evil: no such file"},
	}

	e := NewEngine()
	e.Register(failingCompiler)

	rule := &mockRule{
		id:        "bad-binary",
		ruleType:  rules.TypeProcessExec,
		subsystem: rules.SubsystemProcess,
	}

	irs, errs := e.Process(context.Background(), []rules.Rule{rule})

	if len(irs) != 0 {
		t.Errorf("expected 0 IRs on compile failure, got %d", len(irs))
	}
	if len(errs) != 1 {
		t.Fatalf("expected 1 error, got %d", len(errs))
	}

	var compErr *rules.CompileError
	if !errors.As(errs[0], &compErr) {
		t.Fatalf("expected CompileError, got %T: %v", errs[0], errs[0])
	}
}

func TestEngineProcessPartialSuccess(t *testing.T) {
	// This is the critical test: a mix of valid rules, invalid rules,
	// and rules with no compiler. The engine must process everything it
	// can and collect all errors without aborting.

	netCompiler := &mockCompiler{
		targetType: rules.TypeNetworkIngress,
		irs:        []rules.IR{{MapName: "net_blocklist", Key: []byte{1}, Value: []byte{1}}},
	}
	fsCompiler := &mockCompiler{
		targetType: rules.TypeFSBlock,
		irs:        []rules.IR{{MapName: "fs_policy", Key: []byte{2}, Value: []byte{2}}},
	}

	e := NewEngine()
	e.Register(netCompiler)
	e.Register(fsCompiler)

	input := []rules.Rule{
		// 1. Valid network rule — should compile
		&mockRule{id: "net-good", ruleType: rules.TypeNetworkIngress, subsystem: rules.SubsystemNetwork},

		// 2. Invalid rule — validation fails
		&mockRule{
			id: "net-bad", ruleType: rules.TypeNetworkIngress, subsystem: rules.SubsystemNetwork,
			validateErr: &rules.ValidationError{RuleID: "net-bad", Field: "prefix", Reason: "bad"},
		},

		// 3. Valid FS rule — should compile
		&mockRule{id: "fs-good", ruleType: rules.TypeFSBlock, subsystem: rules.SubsystemFilesystem},

		// 4. Process rule — no compiler registered
		&mockRule{id: "proc-orphan", ruleType: rules.TypeProcessExec, subsystem: rules.SubsystemProcess},

		// 5. Another valid network rule — should still compile despite earlier errors
		&mockRule{id: "net-good-2", ruleType: rules.TypeNetworkIngress, subsystem: rules.SubsystemNetwork},
	}

	irs, errs := e.Process(context.Background(), input)

	// We expect 3 successful IRs (rules 1, 3, 5) and 2 errors (rules 2, 4)
	if len(irs) != 3 {
		t.Errorf("expected 3 IRs, got %d", len(irs))
		for i, ir := range irs {
			t.Logf("  IR[%d]: map=%s source=%s", i, ir.MapName, ir.SourceRuleID)
		}
	}
	if len(errs) != 2 {
		t.Errorf("expected 2 errors, got %d", len(errs))
		for i, err := range errs {
			t.Logf("  err[%d]: %v", i, err)
		}
	}

	// Verify the IRs trace back to the correct source rules
	expectedSources := map[string]bool{"net-good": false, "fs-good": false, "net-good-2": false}
	for _, ir := range irs {
		if _, ok := expectedSources[ir.SourceRuleID]; !ok {
			t.Errorf("unexpected IR source rule: %s", ir.SourceRuleID)
		}
		expectedSources[ir.SourceRuleID] = true
	}
	for src, found := range expectedSources {
		if !found {
			t.Errorf("expected IR from rule %q but it was missing", src)
		}
	}
}

func TestEngineProcessRoutesToCorrectCompiler(t *testing.T) {
	netCompiler := &mockCompiler{
		targetType: rules.TypeNetworkIngress,
		irs:        []rules.IR{{MapName: "net_map", Key: []byte{1}, Value: []byte{1}}},
	}
	fsCompiler := &mockCompiler{
		targetType: rules.TypeFSBlock,
		irs:        []rules.IR{{MapName: "fs_map", Key: []byte{2}, Value: []byte{2}}},
	}
	procCompiler := &mockCompiler{
		targetType: rules.TypeProcessExec,
		irs:        []rules.IR{{MapName: "proc_map", Key: []byte{3}, Value: []byte{3}}},
	}

	e := NewEngine()
	e.Register(netCompiler)
	e.Register(fsCompiler)
	e.Register(procCompiler)

	input := []rules.Rule{
		&mockRule{id: "r1", ruleType: rules.TypeProcessExec, subsystem: rules.SubsystemProcess},
		&mockRule{id: "r2", ruleType: rules.TypeNetworkIngress, subsystem: rules.SubsystemNetwork},
		&mockRule{id: "r3", ruleType: rules.TypeFSBlock, subsystem: rules.SubsystemFilesystem},
	}

	irs, errs := e.Process(context.Background(), input)

	if len(errs) != 0 {
		t.Fatalf("expected 0 errors, got %v", errs)
	}
	if len(irs) != 3 {
		t.Fatalf("expected 3 IRs, got %d", len(irs))
	}

	// Each compiler should have been called exactly once
	if netCompiler.compileCalls != 1 {
		t.Errorf("net compiler: expected 1 call, got %d", netCompiler.compileCalls)
	}
	if fsCompiler.compileCalls != 1 {
		t.Errorf("fs compiler: expected 1 call, got %d", fsCompiler.compileCalls)
	}
	if procCompiler.compileCalls != 1 {
		t.Errorf("proc compiler: expected 1 call, got %d", procCompiler.compileCalls)
	}

	// Verify correct routing by map name
	mapNames := make(map[string]bool)
	for _, ir := range irs {
		mapNames[ir.MapName] = true
	}
	for _, expected := range []string{"net_map", "fs_map", "proc_map"} {
		if !mapNames[expected] {
			t.Errorf("expected IR with map name %q, not found", expected)
		}
	}
}

func TestEngineProcessContextCancelled(t *testing.T) {
	slowCompiler := &mockCompiler{
		targetType: rules.TypeNetworkIngress,
		irs:        []rules.IR{{MapName: "net", Key: []byte{1}, Value: []byte{1}}},
	}

	e := NewEngine()
	e.Register(slowCompiler)

	// Create a pre-cancelled context
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Cancel immediately

	// Submit 100 rules — engine should bail on the first iteration
	input := make([]rules.Rule, 100)
	for i := range input {
		input[i] = &mockRule{
			id:        "rule-" + string(rune('a'+i%26)),
			ruleType:  rules.TypeNetworkIngress,
			subsystem: rules.SubsystemNetwork,
		}
	}

	irs, errs := e.Process(ctx, input)

	// Engine should have stopped early
	if len(irs) >= 100 {
		t.Errorf("expected engine to stop early, but it processed all %d rules", len(irs))
	}

	// There should be a context cancellation error
	foundCtxErr := false
	for _, err := range errs {
		if errors.Is(err, context.Canceled) {
			foundCtxErr = true
			break
		}
	}
	if !foundCtxErr {
		t.Error("expected context.Canceled in errors, but not found")
	}

	// Compiler should have been called fewer times than total rules
	if slowCompiler.compileCalls >= 100 {
		t.Errorf("compiler should not process all rules after cancellation, calls: %d",
			slowCompiler.compileCalls)
	}
}

func TestEngineProcessNoCompilersRegistered(t *testing.T) {
	// An engine with no compilers should produce a CompileError for every rule
	e := NewEngine()

	input := []rules.Rule{
		&mockRule{id: "lonely-rule", ruleType: rules.TypeNetworkIngress, subsystem: rules.SubsystemNetwork},
	}

	irs, errs := e.Process(context.Background(), input)

	if len(irs) != 0 {
		t.Errorf("expected 0 IRs, got %d", len(irs))
	}
	if len(errs) != 1 {
		t.Fatalf("expected 1 error, got %d", len(errs))
	}

	var compErr *rules.CompileError
	if !errors.As(errs[0], &compErr) {
		t.Fatalf("expected CompileError, got %T", errs[0])
	}
}
