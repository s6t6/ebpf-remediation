package daemon

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/s6t6/ebpf-remediation/pkg/compiler"
	"github.com/s6t6/ebpf-remediation/pkg/ebpf"
	"github.com/s6t6/ebpf-remediation/pkg/features"
	"github.com/s6t6/ebpf-remediation/pkg/manager"
	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

// ===========================================================================
// Fake implementations for every DaemonDeps interface.
// ===========================================================================

type fakeDetector struct {
	fs      *features.FeatureSet
	err     error
	calls   int
}

func (f *fakeDetector) Detect(context.Context) (*features.FeatureSet, error) {
	f.calls++
	return f.fs, f.err
}
func (f *fakeDetector) Supports(context.Context, features.KernelFeature) (bool, error) {
	return false, nil
}
func (f *fakeDetector) CheckSubsystem(context.Context, rules.Subsystem) (bool, []features.KernelFeature, []features.KernelFeature, error) {
	return true, nil, nil, nil
}

type fakeProgramManager struct {
	reclaimed []ebpf.ProgramInfo
	reclaimErrs []error
	detachErrs []error
}

func (p *fakeProgramManager) Load(context.Context, ebpf.ProgramInfo) error    { return nil }
func (p *fakeProgramManager) Attach(context.Context, string) error           { return nil }
func (p *fakeProgramManager) Detach(context.Context, string) error           { return nil }
func (p *fakeProgramManager) Replace(context.Context, ebpf.ProgramInfo) error { return nil }
func (p *fakeProgramManager) Unload(context.Context, string) error           { return nil }
func (p *fakeProgramManager) LoadAll(context.Context, []ebpf.ProgramInfo) ([]string, error) {
	return nil, nil
}
func (p *fakeProgramManager) AttachAll(context.Context) ([]string, error) { return nil, nil }
func (p *fakeProgramManager) DetachAll(context.Context) []error           { return p.detachErrs }
func (p *fakeProgramManager) Reclaim(context.Context) ([]ebpf.ProgramInfo, []error) {
	return p.reclaimed, p.reclaimErrs
}
func (p *fakeProgramManager) Status(context.Context, string) (ebpf.ProgramStatus, error) {
	return ebpf.ProgramStatus{}, nil
}
func (p *fakeProgramManager) StatusAll(context.Context) ([]ebpf.ProgramStatus, error) {
	return nil, nil
}
func (p *fakeProgramManager) TailCallBudget(context.Context, string) (int, int, error) {
	return 0, 0, nil
}
func (p *fakeProgramManager) RegisterTailCall(context.Context, string, string, uint32) error {
	return nil
}

type fakeInjector struct {
	closeErr   error
	closeCalls int
}

func (i *fakeInjector) ApplyAtomic(context.Context, []rules.IR) error      { return nil }
func (i *fakeInjector) ApplyIncremental(context.Context, []rules.IR) error { return nil }
func (i *fakeInjector) Delete(context.Context, string, [][]byte) error     { return nil }
func (i *fakeInjector) Snapshot(context.Context, string) ([]rules.IR, error) {
	return nil, nil
}
func (i *fakeInjector) MapNames(context.Context) ([]string, error) { return nil, nil }
func (i *fakeInjector) Close() error                               { i.closeCalls++; return i.closeErr }

type fakeStreamer struct {
	closeErr   error
	closeCalls int
}

func (s *fakeStreamer) Subscribe(ctx context.Context, _ rules.Subsystem) (<-chan ebpf.Event, error) {
	ch := make(chan ebpf.Event)
	go func() { <-ctx.Done(); close(ch) }()
	return ch, nil
}
func (s *fakeStreamer) DroppedCount(context.Context, rules.Subsystem) (uint64, error) {
	return 0, nil
}
func (s *fakeStreamer) ActiveSubscribers(context.Context) map[rules.Subsystem]int { return nil }
func (s *fakeStreamer) Close() error                                              { s.closeCalls++; return s.closeErr }

type fakeParser struct{}

func (fakeParser) Parse(context.Context, string) ([]rules.Rule, []error) { return nil, nil }
func (fakeParser) ParseFile(context.Context, string) ([]rules.Rule, error) {
	return nil, nil
}
func (fakeParser) Watch(ctx context.Context, _ string) (<-chan compiler.WatchEvent, error) {
	ch := make(chan compiler.WatchEvent)
	go func() { <-ctx.Done(); close(ch) }()
	return ch, nil
}

type fakeEngine struct{}

func (e *fakeEngine) Register(compiler.RuleCompiler) compiler.Engine { return e }
func (e *fakeEngine) Process(context.Context, []rules.Rule) ([]rules.IR, []error) {
	return nil, nil
}

type fakeReconciler struct {
	startErr, stopErr error
}

func (r *fakeReconciler) Start(ctx context.Context) error { <-ctx.Done(); return r.startErr }
func (r *fakeReconciler) Stop(context.Context) error      { return r.stopErr }
func (r *fakeReconciler) ForceSync(context.Context) (*manager.DriftReport, error) {
	return nil, nil
}
func (r *fakeReconciler) DriftCheck(context.Context) (*manager.DriftReport, error) {
	return nil, nil
}
func (r *fakeReconciler) LastReport() *manager.DriftReport { return nil }
func (r *fakeReconciler) Healthy() bool                    { return true }

type fakeRemediator struct {
	startErr, stopErr error
}

func (r *fakeRemediator) Start(ctx context.Context) error { <-ctx.Done(); return r.startErr }
func (r *fakeRemediator) Stop(context.Context) error      { return r.stopErr }
func (r *fakeRemediator) CircuitBreakerStatus() manager.CircuitBreakerStatus {
	return manager.CircuitBreakerStatus{}
}
func (r *fakeRemediator) RecentResults(int) []manager.RemediationResult { return nil }
func (r *fakeRemediator) PendingConfirmations() []manager.RemediationEvent {
	return nil
}
func (r *fakeRemediator) Confirm(context.Context, string, manager.RemediationAction) (*manager.RemediationResult, error) {
	return nil, nil
}
func (r *fakeRemediator) Reject(context.Context, string, manager.RemediationAction) error {
	return nil
}
func (r *fakeRemediator) Healthy() bool { return true }

func newValidDeps() DaemonDeps {
	return DaemonDeps{
		FeatureDetector: &fakeDetector{fs: &features.FeatureSet{Available: map[features.KernelFeature]bool{}}},
		ProgramManager:  &fakeProgramManager{},
		MapInjector:     &fakeInjector{},
		EventStreamer:   &fakeStreamer{},
		Parser:          fakeParser{},
		Engine:          &fakeEngine{},
		Reconciler:      &fakeReconciler{},
		Remediator:      &fakeRemediator{},
	}
}

func newValidConfig() Config {
	return Config{RuleDirectory: "/x", Interface: "eth0"}
}

// ===========================================================================
// DaemonDeps.Validate
// ===========================================================================

func TestDaemonDepsValidate(t *testing.T) {
	full := newValidDeps()
	if err := full.Validate(); err != nil {
		t.Fatalf("full deps should validate: %v", err)
	}

	// Each field nil → error mentioning that field.
	cases := []struct {
		name string
		mod  func(*DaemonDeps)
		want string
	}{
		{"FeatureDetector", func(d *DaemonDeps) { d.FeatureDetector = nil }, "FeatureDetector"},
		{"ProgramManager", func(d *DaemonDeps) { d.ProgramManager = nil }, "ProgramManager"},
		{"MapInjector", func(d *DaemonDeps) { d.MapInjector = nil }, "MapInjector"},
		{"EventStreamer", func(d *DaemonDeps) { d.EventStreamer = nil }, "EventStreamer"},
		{"Parser", func(d *DaemonDeps) { d.Parser = nil }, "Parser"},
		{"Engine", func(d *DaemonDeps) { d.Engine = nil }, "Engine"},
		{"Reconciler", func(d *DaemonDeps) { d.Reconciler = nil }, "Reconciler"},
		{"Remediator", func(d *DaemonDeps) { d.Remediator = nil }, "Remediator"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := newValidDeps()
			c.mod(&d)
			err := d.Validate()
			if err == nil {
				t.Fatal("expected error")
			}
			if !contains(err.Error(), c.want) {
				t.Errorf("error should mention %q, got %q", c.want, err.Error())
			}
		})
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

// ===========================================================================
// New
// ===========================================================================

func TestNewRejectsBadConfig(t *testing.T) {
	d, err := New(Config{}, newValidDeps())
	if err == nil {
		t.Fatal("expected config validation error")
	}
	if d != nil {
		t.Error("daemon should be nil on error")
	}
}

func TestNewRejectsBadDeps(t *testing.T) {
	cfg := newValidConfig()
	d, err := New(cfg, DaemonDeps{}) // empty deps
	if err == nil {
		t.Fatal("expected deps validation error")
	}
	if d != nil {
		t.Error("daemon should be nil on error")
	}
}

func TestNewHappyPath(t *testing.T) {
	d, err := New(newValidConfig(), newValidDeps())
	if err != nil {
		t.Fatalf("expected success, got: %v", err)
	}
	if d == nil {
		t.Fatal("nil daemon on success")
	}
	// Accessors should work.
	if d.Health() == nil {
		t.Error("Health() returned nil")
	}
	if d.EnabledSubsystems() != nil {
		t.Error("EnabledSubsystems should be nil before Init")
	}
	if d.FeatureSet() != nil {
		t.Error("FeatureSet should be nil before Init")
	}
}

// ===========================================================================
// Init
// ===========================================================================

func TestInitPropagatesFeatureDetectError(t *testing.T) {
	deps := newValidDeps()
	deps.FeatureDetector = &fakeDetector{err: errors.New("probe failed")}
	d, err := New(newValidConfig(), deps)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Init(context.Background()); err == nil {
		t.Error("expected feature-detect error to propagate")
	}
}

func TestInitHappyPathPopulatesState(t *testing.T) {
	// All network requirements satisfied so EnabledSubsystems returns at
	// least one entry; other subsystems intentionally missing features so
	// we exercise the "disabled — missing features" health branch too.
	fs := &features.FeatureSet{
		Available: map[features.KernelFeature]bool{
			features.FeatureXDP:        true,
			features.FeatureTC:         true,
			features.FeatureRingBuf:    true,
			features.FeatureTailCalls:  true,
			features.FeatureHashOfMaps: true,
			features.FeatureBTF:        true,
		},
		MaxTailCalls: 33,
	}
	deps := newValidDeps()
	deps.FeatureDetector = &fakeDetector{fs: fs}
	deps.ProgramManager = &fakeProgramManager{
		reclaimed:   []ebpf.ProgramInfo{{Name: "x"}}, // exercise the log branch
		reclaimErrs: []error{errors.New("partial")},
	}

	d, err := New(newValidConfig(), deps)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Init(context.Background()); err != nil {
		t.Fatalf("Init: %v", err)
	}
	if d.FeatureSet() != fs {
		t.Error("FeatureSet not stored")
	}
	if d.EnabledSubsystems() == nil {
		t.Error("EnabledSubsystems should be populated after Init")
	}
	// Health report should have entries for all 3 known subsystems.
	report := d.Health()
	if got := len(report.Subsystems); got != 3 {
		t.Errorf("Subsystems in health: got %d, want 3", got)
	}
}

// ===========================================================================
// Run + shutdown
// ===========================================================================

func TestRunBeforeInitErrors(t *testing.T) {
	d, err := New(newValidConfig(), newValidDeps())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := d.Run(ctx); err == nil {
		t.Error("Run before Init should error")
	}
}

func TestRunAndCleanShutdown(t *testing.T) {
	deps := newValidDeps()
	d, err := New(newValidConfig(), deps)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Init(context.Background()); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())

	runErr := make(chan error, 1)
	go func() { runErr <- d.Run(ctx) }()
	time.Sleep(40 * time.Millisecond)
	cancel()

	if err := <-runErr; err != nil {
		t.Errorf("Run returned error on clean shutdown: %v", err)
	}

	// Close hooks should have been invoked.
	if deps.EventStreamer.(*fakeStreamer).closeCalls == 0 {
		t.Error("EventStreamer.Close not called during shutdown")
	}
	if deps.MapInjector.(*fakeInjector).closeCalls == 0 {
		t.Error("MapInjector.Close not called during shutdown")
	}
}

func TestShutdownAggregatesErrors(t *testing.T) {
	deps := newValidDeps()
	deps.MapInjector = &fakeInjector{closeErr: errors.New("close failed")}
	deps.EventStreamer = &fakeStreamer{closeErr: errors.New("streamer close failed")}
	deps.Remediator = &fakeRemediator{stopErr: errors.New("rem stop")}
	deps.Reconciler = &fakeReconciler{stopErr: errors.New("rec stop")}
	deps.ProgramManager = &fakeProgramManager{
		detachErrs: []error{errors.New("detach failed")},
	}

	d, err := New(newValidConfig(), deps)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Init(context.Background()); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	runErr := make(chan error, 1)
	go func() { runErr <- d.Run(ctx) }()
	time.Sleep(30 * time.Millisecond)
	cancel()

	err = <-runErr
	if err == nil {
		t.Fatal("expected aggregated shutdown error")
	}
}

func TestShutdownKeepPinsOnShutdown(t *testing.T) {
	deps := newValidDeps()
	cfg := newValidConfig()
	cfg.KeepPinsOnShutdown = true

	d, err := New(cfg, deps)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.Init(context.Background()); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	runErr := make(chan error, 1)
	go func() { runErr <- d.Run(ctx) }()
	time.Sleep(30 * time.Millisecond)
	cancel()
	<-runErr
	// Branch coverage only — verification is structural (no error).
}

// ===========================================================================
// HealthAggregator: SetLastDriftCheck (uncovered setter)
// ===========================================================================

func TestHealthAggregatorSetLastDriftCheck(t *testing.T) {
	h := NewHealthAggregator()
	t1 := time.Now()
	h.SetLastDriftCheck(t1)
	if got := h.Report().LastDriftCheck; !got.Equal(t1) {
		t.Errorf("LastDriftCheck: got %v, want %v", got, t1)
	}
}
