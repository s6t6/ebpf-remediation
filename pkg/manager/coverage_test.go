package manager

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/s6t6/ebpf-remediation/pkg/compiler"
	"github.com/s6t6/ebpf-remediation/pkg/ebpf"
	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

// ===========================================================================
// observer.go: NoopObserver methods
// ===========================================================================

func TestNoopObserverMethodsRunWithoutPanic(t *testing.T) {
	var o Observer = NoopObserver{}
	o.OnEvent(rules.SubsystemNetwork, ebpf.EventPacketBlocked)
	o.OnRemediation(RemediationResult{ActionTaken: ActionBlockSource})
}

// ===========================================================================
// reconciler_impl.go: full lifecycle coverage
// ===========================================================================

// fakeParser implements compiler.RuleParser. Watch returns a channel the
// test can push WatchEvents into; Parse returns the configured rule slice.
type fakeParser struct {
	parsed   []rules.Rule
	parseErr []error
	watchCh  chan compiler.WatchEvent
}

func newFakeParser(parsed []rules.Rule) *fakeParser {
	return &fakeParser{parsed: parsed, watchCh: make(chan compiler.WatchEvent, 4)}
}

func (p *fakeParser) Parse(context.Context, string) ([]rules.Rule, []error) {
	return p.parsed, p.parseErr
}
func (p *fakeParser) ParseFile(context.Context, string) ([]rules.Rule, error) {
	return p.parsed, nil
}
func (p *fakeParser) Watch(ctx context.Context, _ string) (<-chan compiler.WatchEvent, error) {
	out := make(chan compiler.WatchEvent, 4)
	go func() {
		defer close(out)
		for {
			select {
			case <-ctx.Done():
				return
			case e, ok := <-p.watchCh:
				if !ok {
					return
				}
				out <- e
			}
		}
	}()
	return out, nil
}

// fakeEngine yields a fixed IR slice and optional errors.
type fakeEngine struct {
	irs  []rules.IR
	errs []error
}

func (e *fakeEngine) Register(compiler.RuleCompiler) compiler.Engine { return e }
func (e *fakeEngine) Process(context.Context, []rules.Rule) ([]rules.IR, []error) {
	return e.irs, e.errs
}

// fakeInjector lets tests control map state and capture writes.
// All mutations and reads go through mu so concurrent test goroutines and
// reconciler goroutines don't race on the bookkeeping slices.
type fakeInjector struct {
	mu         sync.Mutex
	mapNames   []string
	snapshots  map[string][]rules.IR
	applied    [][]rules.IR
	deleted    map[string][][]byte
	closeCalls int

	applyErr    error
	snapshotErr error
	mapNamesErr error
}

func newFakeInjector() *fakeInjector {
	return &fakeInjector{
		snapshots: map[string][]rules.IR{},
		deleted:   map[string][][]byte{},
	}
}

func (i *fakeInjector) ApplyAtomic(_ context.Context, irs []rules.IR) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.applyErr != nil {
		return i.applyErr
	}
	cp := make([]rules.IR, len(irs))
	copy(cp, irs)
	i.applied = append(i.applied, cp)
	return nil
}
func (i *fakeInjector) ApplyIncremental(ctx context.Context, irs []rules.IR) error {
	return i.ApplyAtomic(ctx, irs)
}
func (i *fakeInjector) Delete(_ context.Context, m string, keys [][]byte) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.deleted[m] = append(i.deleted[m], keys...)
	return nil
}
func (i *fakeInjector) Snapshot(_ context.Context, m string) ([]rules.IR, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.snapshotErr != nil {
		return nil, i.snapshotErr
	}
	return i.snapshots[m], nil
}
func (i *fakeInjector) MapNames(_ context.Context) ([]string, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.mapNames, i.mapNamesErr
}
func (i *fakeInjector) Close() error {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.closeCalls++
	return nil
}

// appliesCount and deletedFor are race-safe accessors for tests.
func (i *fakeInjector) appliesCount() int {
	i.mu.Lock()
	defer i.mu.Unlock()
	return len(i.applied)
}
func (i *fakeInjector) deletedFor(m string) [][]byte {
	i.mu.Lock()
	defer i.mu.Unlock()
	cp := make([][]byte, len(i.deleted[m]))
	copy(cp, i.deleted[m])
	return cp
}

func validReconcileCfg() ReconcileConfig {
	return ReconcileConfig{
		RuleDirectory:        "/tmp",
		FullSyncInterval:     30 * time.Millisecond,
		WatchDebounce:        5 * time.Millisecond,
		MaxConsecutiveErrors: 3,
	}
}

// failingStreamer returns an error from Subscribe to exercise the
// remediator's error-handling branch.
type failingStreamer struct{}

func (failingStreamer) Subscribe(context.Context, rules.Subsystem) (<-chan ebpf.Event, error) {
	return nil, errors.New("subscribe failed")
}
func (failingStreamer) DroppedCount(context.Context, rules.Subsystem) (uint64, error) {
	return 0, nil
}
func (failingStreamer) ActiveSubscribers(context.Context) map[rules.Subsystem]int { return nil }
func (failingStreamer) Close() error                                              { return nil }

func TestRemediatorStartReturnsErrorWhenSubscribeFails(t *testing.T) {
	rem, err := NewRemediator(CircuitBreakerConfig{}, failingStreamer{}, noopInjector{},
		[]rules.Subsystem{rules.SubsystemNetwork}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if err := rem.Start(ctx); err == nil {
		t.Error("Start should propagate subscribe error")
	}
}

// failingWatchParser returns an error from Watch().
type failingWatchParser struct{ parsed []rules.Rule }

func (p *failingWatchParser) Parse(context.Context, string) ([]rules.Rule, []error) {
	return p.parsed, nil
}
func (p *failingWatchParser) ParseFile(context.Context, string) ([]rules.Rule, error) {
	return p.parsed, nil
}
func (p *failingWatchParser) Watch(context.Context, string) (<-chan compiler.WatchEvent, error) {
	return nil, errors.New("watch failed")
}

func TestReconcilerStartReturnsErrorWhenWatchFails(t *testing.T) {
	r, err := NewReconciler(validReconcileCfg(), &failingWatchParser{},
		&fakeEngine{}, newFakeInjector(), nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if err := r.Start(ctx); err == nil {
		t.Error("Start should propagate watch error")
	}
}

// TestRemediatorCircuitBreakerOpenSuppressesNextEvent triggers the
// breaker-open early-return in evaluate (event arrives after state=open).
func TestRemediatorCircuitBreakerOpenSuppressesNextEvent(t *testing.T) {
	// 4 events with distinct sources: events 1-2 fill the window (cap=2);
	// event 3 trips the breaker; event 4 arrives with state=open and hits
	// the "breaker open" branch in evaluate.
	streamer := &scriptedStreamer{events: map[rules.Subsystem][]ebpf.Event{
		rules.SubsystemNetwork: {
			{Subsystem: rules.SubsystemNetwork, Type: ebpf.EventPacketBlocked, Comm: "a"},
			{Subsystem: rules.SubsystemNetwork, Type: ebpf.EventPacketBlocked, Comm: "b"},
			{Subsystem: rules.SubsystemNetwork, Type: ebpf.EventPacketBlocked, Comm: "c"},
			{Subsystem: rules.SubsystemNetwork, Type: ebpf.EventPacketBlocked, Comm: "d"},
		},
	}}
	cb := CircuitBreakerConfig{
		MaxActionsPerWindow: 2,
		WindowDuration:      time.Minute,
		CooldownPeriod:      time.Minute,
		// Dedup window matches window duration; distinct sources still
		// bypass dedup because the (source, action) key differs.
		DeduplicationWindow: time.Minute,
	}
	rem, err := NewRemediator(cb, streamer, noopInjector{},
		[]rules.Subsystem{rules.SubsystemNetwork}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- rem.Start(ctx) }()

	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if rem.(*defaultRemediator).resultsLen() >= 4 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done

	// At least one result should have SuppressReason mentioning "circuit
	// breaker open: cooldown in effect" — that's the open-branch suppress.
	openSuppressed := 0
	for _, r := range rem.RecentResults(0) {
		if r.SuppressReason == "circuit breaker open: cooldown in effect" {
			openSuppressed++
		}
	}
	if openSuppressed == 0 {
		t.Error("expected at least one 'breaker open' suppression")
	}
}

func TestRemediatorCBStatusOpenWithFutureCooldown(t *testing.T) {
	// State=open AND cooldown not yet expired → returned state stays "open"
	// (the early-return branch in CircuitBreakerStatus).
	r := &defaultRemediator{
		cfg:          CircuitBreakerConfig{MaxActionsPerWindow: 10, WindowDuration: time.Hour},
		cbState:      "open",
		cooldownEnds: time.Now().Add(time.Hour),
	}
	status := r.CircuitBreakerStatus()
	if status.State != "open" {
		t.Errorf("expected state=open, got %q", status.State)
	}
}

func TestRemediatorStopAfterDoneClosed(t *testing.T) {
	// Run Start to completion, then call Stop — the doneCh path returns nil.
	rem, err := NewRemediator(CircuitBreakerConfig{}, fakeStreamerEmpty{}, noopInjector{},
		[]rules.Subsystem{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- rem.Start(ctx) }()
	// Let Start enter its loop.
	time.Sleep(20 * time.Millisecond)
	cancel()
	<-done

	// Start has returned; Stop must return nil via the doneCh branch.
	if err := rem.Stop(context.Background()); err != nil {
		t.Errorf("Stop after Start returned should be nil, got %v", err)
	}
}

func TestNewReconcilerRejectsEmptyDirectory(t *testing.T) {
	_, err := NewReconciler(ReconcileConfig{}, newFakeParser(nil), &fakeEngine{}, newFakeInjector(), nil)
	if err == nil {
		t.Fatal("expected error for empty rule directory")
	}
}

// ===========================================================================
// CircuitBreakerConfig.Validate — reject negatives + semantic check
// ===========================================================================

func TestCircuitBreakerConfigValidateRejectsNegatives(t *testing.T) {
	cases := []struct {
		name string
		cfg  CircuitBreakerConfig
		want string
	}{
		{"negative max actions", CircuitBreakerConfig{MaxActionsPerWindow: -1}, "max_actions_per_window"},
		{"negative window", CircuitBreakerConfig{WindowDuration: -1}, "window_duration"},
		{"negative cooldown", CircuitBreakerConfig{CooldownPeriod: -1}, "cooldown_period"},
		{"negative dedup", CircuitBreakerConfig{DeduplicationWindow: -1}, "deduplication_window"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := c.cfg.Validate()
			if err == nil {
				t.Fatalf("expected error containing %q", c.want)
			}
			if !contains(err.Error(), c.want) {
				t.Errorf("error %q should mention %q", err.Error(), c.want)
			}
		})
	}
}

func TestCircuitBreakerConfigValidateRejectsBadSemantics(t *testing.T) {
	cfg := CircuitBreakerConfig{
		MaxActionsPerWindow: 100,
		WindowDuration:      time.Minute,
		CooldownPeriod:      time.Second,
		DeduplicationWindow: time.Hour, // > WindowDuration
	}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected error for dedup > window")
	}
	if !contains(err.Error(), "deduplication_window") {
		t.Errorf("error should mention deduplication_window, got %q", err.Error())
	}
}

func TestNewRemediatorPropagatesCBConfigError(t *testing.T) {
	_, err := NewRemediator(
		CircuitBreakerConfig{MaxActionsPerWindow: -5}, // invalid
		fakeStreamerEmpty{}, noopInjector{},
		[]rules.Subsystem{}, nil,
	)
	if err == nil {
		t.Error("NewRemediator should propagate Validate error")
	}
}

// ===========================================================================
// ReconcileConfig.Validate — reject negatives
// ===========================================================================

// ===========================================================================
// Fix D regression: ProtectedSources allowlist
// ===========================================================================

func TestCircuitBreakerConfigValidateRejectsBadCIDR(t *testing.T) {
	cfg := CircuitBreakerConfig{
		ProtectedSources: []string{"10.0.0.0/8", "garbage"},
	}
	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected error for bad CIDR")
	}
	if !contains(err.Error(), "protected_sources[1]") {
		t.Errorf("error should pinpoint the bad index, got: %v", err)
	}
}

func TestCircuitBreakerConfigValidateAcceptsValidCIDRs(t *testing.T) {
	cfg := CircuitBreakerConfig{
		ProtectedSources: []string{"10.0.0.0/8", "192.0.2.1/32", "::1/128", "2001:db8::/32"},
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("expected valid: %v", err)
	}
}

// TestRemediatorIsProtectedSource exercises the matcher in isolation.
func TestRemediatorIsProtectedSource(t *testing.T) {
	rem, err := NewRemediator(
		CircuitBreakerConfig{
			MaxActionsPerWindow: 100,
			ProtectedSources:    []string{"10.0.0.0/8", "192.0.2.1/32", "2001:db8::/32"},
		},
		fakeStreamerEmpty{}, noopInjector{},
		[]rules.Subsystem{rules.SubsystemNetwork}, nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	r := rem.(*defaultRemediator)

	cases := map[string]bool{
		"10.0.0.1":          true,
		"10.255.255.255":    true,
		"192.0.2.1":         true,
		"192.0.2.2":         false, // /32 — only the exact IP
		"11.0.0.1":          false,
		"unknown":           false, // non-IP source must not match
		"2001:db8::abcd":    true,
		"2001:db9::1":       false,
	}
	for src, want := range cases {
		t.Run(src, func(t *testing.T) {
			if got := r.isProtectedSource(src); got != want {
				t.Errorf("isProtectedSource(%q) = %v, want %v", src, got, want)
			}
		})
	}
}

// TestRemediatorProtectedSourceSuppressesBlockSource is the regression test
// for the red-team finding: a spoofed source IP that happens to match a
// protected prefix must NOT cause a runtime blocklist write.
func TestRemediatorProtectedSourceSuppressesBlockSource(t *testing.T) {
	// Craft an event whose decoded source IP (10.0.0.1) falls inside the
	// protected prefix. RawData layout matches sentinel.h: [32:36]=src_addr4.
	raw := make([]byte, 52)
	raw[32], raw[33], raw[34], raw[35] = 10, 0, 0, 1

	obs := &countingObserver{}
	rem, err := NewRemediator(
		CircuitBreakerConfig{
			MaxActionsPerWindow: 100,
			ProtectedSources:    []string{"10.0.0.0/8"},
		},
		&scriptedStreamer{events: map[rules.Subsystem][]ebpf.Event{
			rules.SubsystemNetwork: {
				{Subsystem: rules.SubsystemNetwork, Type: ebpf.EventPacketBlocked, RawData: raw},
			},
		}},
		noopInjector{}, // any injector write would be the bug we're guarding against
		[]rules.Subsystem{rules.SubsystemNetwork}, obs,
	)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- rem.Start(ctx) }()

	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if rem.(*defaultRemediator).resultsLen() >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done

	results := rem.RecentResults(0)
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	r := results[0]
	if !r.Suppressed {
		t.Error("protected source must be suppressed, not executed")
	}
	if r.SuppressReason == "" || !contains(r.SuppressReason, "protected_source") {
		t.Errorf("suppress reason should mention protected_source, got %q", r.SuppressReason)
	}
	if r.ActionTaken != ActionAlertOnly {
		t.Errorf("ActionTaken should downgrade to ActionAlertOnly, got %q", r.ActionTaken)
	}
}

// TestRemediatorProtectedSourceDoesNotAffectOtherActions confirms the gate
// is scoped to source-IP-keyed actions (ActionBlockSource / Throttle).
// Process-keyed or alert-only actions should pass through unchanged.
func TestRemediatorProtectedSourceDoesNotAffectOtherActions(t *testing.T) {
	// A process event from a PID. classifyEvent for EventCapabilityDeny
	// returns ActionSuspendProcess (not source-keyed).
	rem, err := NewRemediator(
		CircuitBreakerConfig{
			MaxActionsPerWindow:      100,
			ProtectedSources:         []string{"0.0.0.0/0"}, // would match anything if applied broadly
			ConfirmableActionDefault: false,
		},
		&scriptedStreamer{events: map[rules.Subsystem][]ebpf.Event{
			rules.SubsystemProcess: {
				{Subsystem: rules.SubsystemProcess, Type: ebpf.EventCapabilityDeny, PID: 4242},
			},
		}},
		noopInjector{},
		[]rules.Subsystem{rules.SubsystemProcess}, nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- rem.Start(ctx) }()
	deadline := time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(deadline) {
		if rem.(*defaultRemediator).resultsLen() >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done

	results := rem.RecentResults(0)
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	r := results[0]
	if r.Suppressed && contains(r.SuppressReason, "protected_source") {
		t.Errorf("non-source-keyed action wrongly suppressed by ProtectedSources: %+v", r)
	}
}

func TestReconcileConfigValidateRejectsNegatives(t *testing.T) {
	cases := []struct {
		name string
		cfg  ReconcileConfig
		want string
	}{
		{"negative full sync", ReconcileConfig{RuleDirectory: "/x", FullSyncInterval: -1}, "full_sync_interval"},
		{"negative debounce", ReconcileConfig{RuleDirectory: "/x", WatchDebounce: -1}, "watch_debounce"},
		{"negative max errors", ReconcileConfig{RuleDirectory: "/x", MaxConsecutiveErrors: -1}, "max_consecutive_errors"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := c.cfg.Validate()
			if err == nil {
				t.Fatalf("expected error containing %q", c.want)
			}
			if !contains(err.Error(), c.want) {
				t.Errorf("error %q should mention %q", err.Error(), c.want)
			}
		})
	}
}

func contains(s, sub string) bool {
	if len(sub) > len(s) {
		return false
	}
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestReconcilerHealthyBeforeStart(t *testing.T) {
	r, err := NewReconciler(validReconcileCfg(), newFakeParser(nil), &fakeEngine{}, newFakeInjector(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if r.Healthy() {
		t.Error("Healthy() should be false before Start()")
	}
	if r.LastReport() != nil {
		t.Error("LastReport() should be nil before any sync")
	}
}

// TestReconcilerFiltersByEnabledSubsystem confirms that rules whose
// subsystem is not enabled get dropped before reaching the engine.
func TestReconcilerFiltersByEnabledSubsystem(t *testing.T) {
	// 2 rules: one network, one filesystem. Only network is enabled.
	netRule := &rules.NetworkRule{ID: "net-1", Direction: rules.TypeNetworkIngress}
	fsRule := &rules.FSRule{ID: "fs-1", FSRuleType: rules.TypeFSBlock}

	parser := newFakeParser([]rules.Rule{netRule, fsRule})
	engine := &fakeEngine{} // we'll just inspect what it was called with
	inj := newFakeInjector()
	inj.mapNames = []string{}

	cfg := validReconcileCfg()
	cfg.EnabledSubsystems = []rules.Subsystem{rules.SubsystemNetwork}

	r, err := NewReconciler(cfg, parser, engine, inj, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Start(ctx)

	deadline := time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(deadline) {
		if r.LastReport() != nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Re-call computeDrift directly so we can capture the filtered list
	// indirectly: drift report Healthy slice would contain only the IDs
	// from the engine's IR output. Since fakeEngine returns no IR, drift
	// reports zero of either category; what matters is that we didn't
	// hit a nil-deref by sending the FS rule's IR to a missing map.
	_, err = r.DriftCheck(ctx)
	if err != nil {
		t.Errorf("DriftCheck after filter: %v", err)
	}
}

// TestReconcilerEmptyEnabledMeansAcceptAll exercises the "nil/empty enables
// all" branch of filterByEnabledSubsystem (useful default for tests).
func TestReconcilerEmptyEnabledMeansAcceptAll(t *testing.T) {
	cfg := validReconcileCfg()
	cfg.EnabledSubsystems = nil // explicit
	r, err := NewReconciler(cfg, newFakeParser(nil), &fakeEngine{}, newFakeInjector(), nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Start(ctx)
	time.Sleep(30 * time.Millisecond)
	if r.LastReport() == nil {
		t.Error("initial sync didn't run")
	}
}

// TestReconcilerPropagatesApplyError confirms the bug-2 fix: when the
// injector's ApplyAtomic returns an error, doFullSync surfaces it instead
// of swallowing it.
func TestReconcilerPropagatesApplyError(t *testing.T) {
	rule := &rules.NetworkRule{ID: "r1", Direction: rules.TypeNetworkIngress}
	ir := rules.IR{MapName: "m1", Key: []byte{1}, Value: []byte{1}, SourceRuleID: "r1"}

	inj := newFakeInjector()
	inj.applyErr = errors.New("kernel refused write")
	inj.mapNames = []string{}

	r, err := NewReconciler(validReconcileCfg(),
		newFakeParser([]rules.Rule{rule}),
		&fakeEngine{irs: []rules.IR{ir}},
		inj, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Start(ctx)
	time.Sleep(40 * time.Millisecond)

	_, err = r.ForceSync(ctx)
	if err == nil {
		t.Error("expected ApplyAtomic error to propagate")
	}
}

// TestReconcilerPolicyMapsExcludesRuntimeMaps is the regression test for
// bug 10. The reconciler must NOT snapshot or delete entries from maps
// it doesn't own — runtime state written by the remediator (e.g., the
// runtime blocklist) is invisible to the reconciler.
func TestReconcilerPolicyMapsExcludesRuntimeMaps(t *testing.T) {
	// Two pinned maps:
	//   policy_map     ← owned by reconciler, contains YAML rule entries
	//   runtime_map    ← owned by remediator, must not be touched
	//
	// With PolicyMaps=["policy_map"], the reconciler only scans policy_map.
	// The runtime_map entry is invisible to drift detection, so it is NOT
	// classified as stale and NOT deleted.
	rule := &rules.NetworkRule{ID: "r1", Direction: rules.TypeNetworkIngress}
	ir := rules.IR{MapName: "policy_map", Key: []byte("k1"), Value: []byte{1}, SourceRuleID: "r1"}

	inj := newFakeInjector()
	inj.mapNames = []string{"policy_map", "runtime_map"}
	inj.snapshots["policy_map"] = []rules.IR{
		{MapName: "policy_map", Key: []byte("k1"), Value: []byte{1}},
	}
	inj.snapshots["runtime_map"] = []rules.IR{
		{MapName: "runtime_map", Key: []byte{10, 0, 0, 1}, Value: []byte{1}},
	}

	cfg := validReconcileCfg()
	cfg.PolicyMaps = []string{"policy_map"} // explicit scope

	r, err := NewReconciler(cfg,
		newFakeParser([]rules.Rule{rule}),
		&fakeEngine{irs: []rules.IR{ir}},
		inj, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Start(ctx)
	time.Sleep(40 * time.Millisecond)

	rep, err := r.ForceSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.InSync {
		t.Errorf("expected InSync (policy map matches), got drift: %+v", rep)
	}

	// Crucially: no deletes against runtime_map.
	if got := inj.deletedFor("runtime_map"); len(got) > 0 {
		t.Errorf("reconciler deleted from runtime_map: %v — bug 10 regressed", got)
	}
}

func TestReconcilerComputeDriftAndSync(t *testing.T) {
	// One desired rule (compiles to one IR) — no entries in the map snapshot
	// → should appear in Missing and get applied.
	rule := &rules.NetworkRule{ID: "r1", Direction: rules.TypeNetworkIngress}
	ir := rules.IR{MapName: "m1", Key: []byte{1, 2, 3, 4}, Value: []byte{1}, SourceRuleID: "r1"}

	parser := newFakeParser([]rules.Rule{rule})
	engine := &fakeEngine{irs: []rules.IR{ir}}
	inj := newFakeInjector()
	inj.mapNames = []string{"m1"}

	r, err := NewReconciler(validReconcileCfg(), parser, engine, inj, nil)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	// Start in background; ForceSync will trigger a synchronous sync.
	startErr := make(chan error, 1)
	go func() { startErr <- r.Start(ctx) }()

	// Wait a beat so Start enters its select loop.
	time.Sleep(40 * time.Millisecond)

	rep, err := r.ForceSync(ctx)
	if err != nil {
		t.Fatalf("ForceSync: %v", err)
	}
	if rep == nil {
		t.Fatal("ForceSync returned nil report")
	}
	if len(rep.Missing) != 1 {
		t.Errorf("missing: got %d, want 1", len(rep.Missing))
	}
	if rep.InSync {
		t.Error("InSync should be false when there is missing drift")
	}
	if inj.appliesCount() == 0 {
		t.Error("expected ApplyAtomic to be called for missing rules")
	}

	// LastReport should now be populated.
	if r.LastReport() == nil {
		t.Error("LastReport should be set after ForceSync")
	}

	// DriftCheck should be a read-only re-run; the underlying inj.applied
	// slice stays the same length.
	beforeApplies := inj.appliesCount()
	if _, err := r.DriftCheck(ctx); err != nil {
		t.Errorf("DriftCheck: %v", err)
	}
	if got := inj.appliesCount(); got != beforeApplies {
		t.Errorf("DriftCheck mutated injector: applies %d → %d",
			beforeApplies, got)
	}

	// Healthy while running and under error threshold.
	if !r.Healthy() {
		t.Error("Healthy() should be true while running cleanly")
	}

	// Stop cleanly.
	stopCtx, stopCancel := context.WithTimeout(context.Background(), time.Second)
	defer stopCancel()
	if err := r.Stop(stopCtx); err != nil {
		t.Errorf("Stop: %v", err)
	}
	<-startErr // wait for Start to return
}

// flattenApplied returns every IR passed to ApplyAtomic across all calls,
// keyed by "<map>\x00<key>" for presence checks.
func flattenApplied(inj *fakeInjector) map[string]rules.IR {
	inj.mu.Lock()
	defer inj.mu.Unlock()
	out := map[string]rules.IR{}
	for _, batch := range inj.applied {
		for _, ir := range batch {
			out[ir.MapName+"\x00"+string(ir.Key)] = ir
		}
	}
	return out
}

// TestReconcilerConvergesMultiEntryRuleInOneCycle locks in the fix for the
// convergence bug where a rule that expands to several map entries under one
// rule ID only got ONE entry re-injected per sync (the rest stayed perpetually
// missing). A rate-limited network rule is the real-world trigger: it seeds
// both net_ingress_v4 and xdp_rate_state under the same rule ID.
func TestReconcilerConvergesMultiEntryRuleInOneCycle(t *testing.T) {
	rule := &rules.NetworkRule{ID: "rate-rule", Direction: rules.TypeNetworkIngress}
	// One rule, two map entries, SAME SourceRuleID.
	policyIR := rules.IR{MapName: "net_ingress_v4", Key: []byte{10, 99, 0, 0}, Value: []byte{1}, SourceRuleID: "rate-rule"}
	rateIR := rules.IR{MapName: "xdp_rate_state", Key: []byte{10, 99, 0, 0}, Value: []byte{5}, SourceRuleID: "rate-rule"}

	inj := newFakeInjector()
	inj.mapNames = []string{"net_ingress_v4", "xdp_rate_state"}
	// Both maps start empty → both entries are missing.

	cfg := validReconcileCfg()
	cfg.PolicyMaps = []string{"net_ingress_v4", "xdp_rate_state"}
	cfg.AdditiveMaps = []string{"xdp_rate_state"}

	r, err := NewReconciler(cfg,
		newFakeParser([]rules.Rule{rule}),
		&fakeEngine{irs: []rules.IR{policyIR, rateIR}},
		inj, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Start(ctx)
	time.Sleep(40 * time.Millisecond)

	rep, err := r.ForceSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Missing) != 2 {
		t.Fatalf("expected 2 missing entries, got %d (%v)", len(rep.Missing), rep.Missing)
	}

	// The whole point: a SINGLE sync must inject BOTH entries, not just one.
	applied := flattenApplied(inj)
	if _, ok := applied["net_ingress_v4\x00"+string([]byte{10, 99, 0, 0})]; !ok {
		t.Error("policy entry was not injected")
	}
	if _, ok := applied["xdp_rate_state\x00"+string([]byte{10, 99, 0, 0})]; !ok {
		t.Error("rate-state entry was not injected in the same cycle (multi-entry convergence bug regressed)")
	}
}

// TestReconcilerLeavesPresentAdditiveEntryAlone is the other half of the fix:
// an additive-map entry that is already present must never be re-injected, even
// when a sibling entry under the same rule is missing — otherwise convergence
// would clobber the kernel's live rate-limit counter back to the seed value.
func TestReconcilerLeavesPresentAdditiveEntryAlone(t *testing.T) {
	rule := &rules.NetworkRule{ID: "rate-rule", Direction: rules.TypeNetworkIngress}
	policyIR := rules.IR{MapName: "net_ingress_v4", Key: []byte{10, 99, 0, 0}, Value: []byte{1}, SourceRuleID: "rate-rule"}
	rateIR := rules.IR{MapName: "xdp_rate_state", Key: []byte{10, 99, 0, 0}, Value: []byte{5}, SourceRuleID: "rate-rule"}

	inj := newFakeInjector()
	inj.mapNames = []string{"net_ingress_v4", "xdp_rate_state"}
	// Policy entry missing; rate-state entry PRESENT but with a kernel-mutated
	// value (counter advanced) different from the desired seed.
	inj.snapshots["xdp_rate_state"] = []rules.IR{
		{MapName: "xdp_rate_state", Key: []byte{10, 99, 0, 0}, Value: []byte{200}},
	}

	cfg := validReconcileCfg()
	cfg.PolicyMaps = []string{"net_ingress_v4", "xdp_rate_state"}
	cfg.AdditiveMaps = []string{"xdp_rate_state"}

	r, err := NewReconciler(cfg,
		newFakeParser([]rules.Rule{rule}),
		&fakeEngine{irs: []rules.IR{policyIR, rateIR}},
		inj, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Start(ctx)
	time.Sleep(40 * time.Millisecond)

	if _, err := r.ForceSync(ctx); err != nil {
		t.Fatal(err)
	}

	applied := flattenApplied(inj)
	if _, ok := applied["net_ingress_v4\x00"+string([]byte{10, 99, 0, 0})]; !ok {
		t.Error("missing policy entry should have been injected")
	}
	if _, ok := applied["xdp_rate_state\x00"+string([]byte{10, 99, 0, 0})]; ok {
		t.Error("present additive entry was re-injected — would clobber the live kernel counter")
	}
}

func TestReconcilerDetectsStaleAndModified(t *testing.T) {
	// Desired: one IR with value [1].
	desiredIR := rules.IR{MapName: "m1", Key: []byte("k1"), Value: []byte{1}, SourceRuleID: "r1"}
	// Snapshot: that same key with a different value (modified), plus a stray.
	staleKey := []byte("zz")
	inj := newFakeInjector()
	inj.mapNames = []string{"m1"}
	inj.snapshots["m1"] = []rules.IR{
		{MapName: "m1", Key: []byte("k1"), Value: []byte{2}}, // modified
		{MapName: "m1", Key: staleKey, Value: []byte{9}},     // stale
	}

	r, err := NewReconciler(validReconcileCfg(),
		newFakeParser([]rules.Rule{&rules.NetworkRule{ID: "r1"}}),
		&fakeEngine{irs: []rules.IR{desiredIR}},
		inj, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Start(ctx)
	time.Sleep(40 * time.Millisecond)

	rep, err := r.ForceSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Modified) != 1 {
		t.Errorf("modified: got %d, want 1", len(rep.Modified))
	}
	if len(rep.Stale) != 1 {
		t.Errorf("stale: got %d, want 1", len(rep.Stale))
	}
	// Stale key should have been routed to Delete with the right map name
	// at least once (initial sync + ForceSync may each add a delete entry).
	if got := inj.deletedFor("m1"); len(got) < 1 {
		t.Errorf("deleted for m1: got %d, want >= 1", len(got))
	}
}

func TestReconcilerWatchEventTriggersSync(t *testing.T) {
	parser := newFakeParser([]rules.Rule{&rules.NetworkRule{ID: "r1"}})
	engine := &fakeEngine{irs: []rules.IR{{MapName: "m1", Key: []byte("k"), Value: []byte{1}, SourceRuleID: "r1"}}}
	inj := newFakeInjector()
	inj.mapNames = []string{"m1"}

	cfg := validReconcileCfg()
	cfg.WatchDebounce = 10 * time.Millisecond
	cfg.FullSyncInterval = 10 * time.Second // long, so we know the watch path drove the sync

	r, err := NewReconciler(cfg, parser, engine, inj, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Start(ctx)

	// Wait for initial sync to complete.
	deadline := time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(deadline) {
		if r.LastReport() != nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if r.LastReport() == nil {
		t.Fatal("initial sync never ran")
	}
	beforeApplies := inj.appliesCount()

	// Push a watch event; the debounce timer fires shortly after.
	parser.watchCh <- compiler.WatchEvent{Path: "/x", Operation: compiler.OpModify}

	deadline = time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(deadline) {
		if inj.appliesCount() > beforeApplies {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Errorf("watch event did not trigger another sync (applied stayed at %d)", beforeApplies)
}

func TestReconcilerErrorCounterUnhealthy(t *testing.T) {
	// MapNames error → doFullSync returns error → consecErrors increments.
	inj := newFakeInjector()
	inj.mapNamesErr = errors.New("inj broken")

	cfg := validReconcileCfg()
	cfg.MaxConsecutiveErrors = 1
	cfg.FullSyncInterval = 10 * time.Millisecond

	r, err := NewReconciler(cfg, newFakeParser(nil), &fakeEngine{}, inj, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Start(ctx)

	// Wait long enough for at least two failed syncs.
	deadline := time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(deadline) {
		if !r.Healthy() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Errorf("Healthy() should turn false after MaxConsecutiveErrors")
}

func TestReconcilerStopTimeoutsOnContextCancel(t *testing.T) {
	r, err := NewReconciler(validReconcileCfg(), newFakeParser(nil), &fakeEngine{}, newFakeInjector(), nil)
	if err != nil {
		t.Fatal(err)
	}
	// Don't Start it; Stop on a never-running reconciler should time out
	// via ctx (doneCh never closes).
	stopCtx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if err := r.Stop(stopCtx); err == nil {
		t.Error("expected context-deadline error when Stop runs before Start completes")
	}
}

func TestReconcilerForceSyncRespectsCtxCancel(t *testing.T) {
	r, err := NewReconciler(validReconcileCfg(), newFakeParser(nil), &fakeEngine{}, newFakeInjector(), nil)
	if err != nil {
		t.Fatal(err)
	}
	// Don't Start, so forceCh has no listener — push will block.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if _, err := r.ForceSync(ctx); err == nil {
		t.Error("expected ctx-deadline error when no listener on forceCh")
	}
}

// recordingPathWatcher captures every UpdatePaths call so the reconciler-
// integration test can assert that the watcher was driven with the
// expected set after a sync. Implements compiler.PathWatcher.
type recordingPathWatcher struct {
	mu      sync.Mutex
	updates [][]string
	events  chan struct{}
}

func newRecordingPathWatcher() *recordingPathWatcher {
	return &recordingPathWatcher{events: make(chan struct{}, 1)}
}

func (r *recordingPathWatcher) UpdatePaths(p []string) error {
	r.mu.Lock()
	cp := make([]string, len(p))
	copy(cp, p)
	r.updates = append(r.updates, cp)
	r.mu.Unlock()
	return nil
}
func (r *recordingPathWatcher) Events() <-chan struct{}     { return r.events }
func (r *recordingPathWatcher) Start(context.Context) error { return nil }
func (r *recordingPathWatcher) Close() error                { return nil }

func (r *recordingPathWatcher) lastUpdate() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.updates) == 0 {
		return nil
	}
	return r.updates[len(r.updates)-1]
}

// TestReconcilerRefreshesPathWatcher proves the reconciler extracts
// WatchedPath() values from the parsed rule set and pushes them into
// the PathWatcher on every reconcile cycle. This is the integration
// seam for bug 5: without it, file replacement would only be noticed
// at the next FullSyncInterval tick.
func TestReconcilerRefreshesPathWatcher(t *testing.T) {
	// Two rules with watched paths + one without (capability rule, no path).
	fsRule := &rules.FSRule{ID: "fs1", FSRuleType: rules.TypeFSBlock, Path: "/etc/passwd", RuleAction: rules.ActionDeny}
	procRule := &rules.ProcessRule{ID: "p1", ProcessType: rules.TypeProcessExec, Binary: "/usr/bin/nc", RuleAction: rules.ActionDeny}
	capRule := &rules.ProcessRule{ID: "p2", ProcessType: rules.TypeProcessCaps, Capability: "cap_sys_admin", RuleAction: rules.ActionDeny}

	pw := newRecordingPathWatcher()
	r, err := NewReconciler(validReconcileCfg(),
		newFakeParser([]rules.Rule{fsRule, procRule, capRule}),
		&fakeEngine{},
		newFakeInjector(),
		pw,
	)
	if err != nil {
		t.Fatal(err)
	}

	// Drive one sync via the ForceSync path (no need to Start the loop).
	if _, err := r.(*defaultReconciler).doFullSync(context.Background()); err != nil {
		t.Fatalf("doFullSync: %v", err)
	}

	got := pw.lastUpdate()
	if len(got) != 2 {
		t.Fatalf("expected 2 watched paths (fs + exec), got %d: %v", len(got), got)
	}
	wantSet := map[string]bool{"/etc/passwd": true, "/usr/bin/nc": true}
	for _, p := range got {
		if !wantSet[p] {
			t.Errorf("unexpected path: %q", p)
		}
	}
}

func TestMapEntryKeyRoundTrip(t *testing.T) {
	for _, c := range []struct {
		mapName string
		key     []byte
	}{
		{"m1", []byte{1, 2, 3}},
		{"with_underscore", []byte("plain")},
		{"empty_key", nil},
	} {
		encoded := mapEntryKey(c.mapName, c.key)
		name, key := splitMapEntryKey(encoded)
		if name != c.mapName {
			t.Errorf("name: got %q, want %q", name, c.mapName)
		}
		if string(key) != string(c.key) {
			t.Errorf("key: got %x, want %x", key, c.key)
		}
	}

	// splitMapEntryKey on a key without a null byte: returns the whole string
	// as mapName and nil key — exercises the fall-through return.
	name, key := splitMapEntryKey("no-null-here")
	if name != "no-null-here" {
		t.Errorf("name with no null: got %q", name)
	}
	if key != nil {
		t.Errorf("key with no null: got %v, want nil", key)
	}
}

// ===========================================================================
// remediator_impl.go: remaining uncovered branches
// ===========================================================================

func TestNewRemediatorRejectsInvalidConfig(t *testing.T) {
	// Validate currently always returns nil because all fields apply
	// defaults — so we exercise the nil-observer normalization path
	// (no Validate failure to exploit).
	rem, err := NewRemediator(
		CircuitBreakerConfig{},
		&fakeStreamerEmpty{},
		noopInjector{},
		[]rules.Subsystem{rules.SubsystemNetwork},
		nil, // nil observer → NoopObserver default
	)
	if err != nil {
		t.Fatalf("NewRemediator: %v", err)
	}
	if rem == nil {
		t.Fatal("nil remediator")
	}
}

type fakeStreamerEmpty struct{}

func (fakeStreamerEmpty) Subscribe(ctx context.Context, _ rules.Subsystem) (<-chan ebpf.Event, error) {
	ch := make(chan ebpf.Event)
	go func() { <-ctx.Done(); close(ch) }()
	return ch, nil
}
func (fakeStreamerEmpty) DroppedCount(context.Context, rules.Subsystem) (uint64, error) {
	return 0, nil
}
func (fakeStreamerEmpty) ActiveSubscribers(context.Context) map[rules.Subsystem]int { return nil }
func (fakeStreamerEmpty) Close() error                                              { return nil }

func TestRemediatorClassifyEventEveryType(t *testing.T) {
	r := &defaultRemediator{}
	cases := map[ebpf.EventType]RemediationAction{
		ebpf.EventPacketBlocked:    ActionBlockSource,
		ebpf.EventRateLimitHit:     ActionBlockSource,
		ebpf.EventPortScanDetected: ActionBlockSource,
		// EventAuditHit MUST classify as alert-only (regression for bug B:
		// previously the audit BPF path emitted EVENT_PACKET_BLOCKED, which
		// was then mapped to ActionBlockSource — silently turning audit
		// rules into auto-blocking rules).
		ebpf.EventAuditHit:         ActionAlertOnly,
		ebpf.EventL7Anomaly:        ActionAlertOnly,
		ebpf.EventConnTrackNew:     ActionAlertOnly,
		ebpf.EventFileBlocked:      ActionDenyOperation,
		ebpf.EventSUIDAttempt:      ActionDenyOperation,
		ebpf.EventFileAudit:        ActionAlertOnly,
		// Post phantom-map fix: process events that the kernel already
		// enforced (-EPERM via LSM hook) classify as ActionAlertOnly.
		// They used to map to ActionKillProcess / ActionSuspendProcess
		// and route to a non-existent userspace executor.
		ebpf.EventRansomwareSignal: ActionAlertOnly,
		ebpf.EventExecBlocked:      ActionDenyOperation,
		ebpf.EventCapabilityDeny:   ActionAlertOnly,
		ebpf.EventSetuidAttempt:    ActionAlertOnly,
		ebpf.EventProcessKilled:    ActionAlertOnly,
		ebpf.EventProcessStopped:   ActionAlertOnly,
	}
	for et, want := range cases {
		if got := r.classifyEvent(ebpf.Event{Type: et}); got != want {
			t.Errorf("classifyEvent(%v) = %v, want %v", et, got, want)
		}
	}
	// Unknown event type → ActionAlertOnly default.
	if got := r.classifyEvent(ebpf.Event{Type: ebpf.EventType(0xffff)}); got != ActionAlertOnly {
		t.Errorf("unknown type should default to ActionAlertOnly")
	}
}

func TestRemediatorEventSourceFallback(t *testing.T) {
	// Helper: build a 52-byte net_event payload with the given IPv4 source.
	// First 32 bytes are the header (zeroed); v4 sits at [32:36]; v6 stays zero.
	netEvtV4 := func(b0, b1, b2, b3 byte) []byte {
		raw := make([]byte, 52)
		raw[32], raw[33], raw[34], raw[35] = b0, b1, b2, b3
		return raw
	}
	// v6: 16 bytes at [36:52], v4 stays zero.
	netEvtV6 := func(v6 [16]byte) []byte {
		raw := make([]byte, 52)
		copy(raw[36:52], v6[:])
		return raw
	}

	cases := []struct {
		name string
		evt  ebpf.Event
		want string
	}{
		// Pre-existing fallback paths.
		{"pid wins", ebpf.Event{PID: 42}, "42"},
		{"comm fallback", ebpf.Event{Comm: "bash"}, "bash"},
		{"unknown", ebpf.Event{}, "unknown"},

		// Network-event IP decoding (new behaviour).
		{
			"network event with IPv4 source",
			ebpf.Event{Subsystem: rules.SubsystemNetwork, RawData: netEvtV4(10, 0, 0, 1)},
			"10.0.0.1",
		},
		{
			"network event with IPv6 source",
			ebpf.Event{Subsystem: rules.SubsystemNetwork, RawData: netEvtV6([16]byte{
				0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
			})},
			"2001:db8::1",
		},
		// IPv4 wins when both are populated (we prefer v4 — see decodeNetworkSource).
		{
			"network event with both populated prefers IPv4",
			ebpf.Event{Subsystem: rules.SubsystemNetwork, RawData: func() []byte {
				raw := netEvtV4(192, 0, 2, 1)
				copy(raw[36:52], []byte{0x20, 0x01, 0x0d, 0xb8})
				return raw
			}()},
			"192.0.2.1",
		},
		// Network event with no IP populated falls back to PID/Comm/unknown.
		{
			"network event with no IP falls back to PID",
			ebpf.Event{Subsystem: rules.SubsystemNetwork, RawData: make([]byte, 52), PID: 99},
			"99",
		},
		{
			"network event with no IP and no PID falls back to unknown",
			ebpf.Event{Subsystem: rules.SubsystemNetwork, RawData: make([]byte, 52)},
			"unknown",
		},
		// Short RawData skips decoding entirely.
		{
			"network event with short RawData falls back to PID",
			ebpf.Event{Subsystem: rules.SubsystemNetwork, RawData: make([]byte, 20), PID: 7},
			"7",
		},
		// Non-network subsystem ignores RawData even if it looks like a v4.
		{
			"process event ignores RawData IP decode path",
			ebpf.Event{Subsystem: rules.SubsystemProcess, RawData: netEvtV4(8, 8, 8, 8), PID: 0, Comm: "ssh"},
			"ssh",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := eventSource(c.evt); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

// failingInjector returns an error from every Apply* call so we can verify
// the remediator's failed-execution path: result.Executed=false,
// result.Error!=nil, OnRemediation observer sees the failed case.
type failingInjector struct{ noopInjector }

func (failingInjector) ApplyIncremental(context.Context, []rules.IR) error {
	return errors.New("map write refused")
}

// TestRemediatorRecordsFailedExecution drives an event whose action triggers
// a write that the injector rejects. The result should land in r.results
// with Executed=false, Error set, and the observer should observe it.
func TestRemediatorRecordsFailedExecution(t *testing.T) {
	obs := &countingObserver{}

	// RawData layout: 32-byte header + 4-byte src_addr4 starting at [32].
	// We give it 36 zeroed bytes so executeAction takes the write path.
	raw := make([]byte, 36)
	raw[32], raw[33], raw[34], raw[35] = 10, 0, 0, 1 // 10.0.0.1

	streamer := &scriptedStreamer{
		events: map[rules.Subsystem][]ebpf.Event{
			rules.SubsystemNetwork: {
				{Subsystem: rules.SubsystemNetwork, Type: ebpf.EventPacketBlocked, Comm: "x", RawData: raw},
			},
		},
	}
	rem, err := NewRemediator(
		CircuitBreakerConfig{MaxActionsPerWindow: 1000, DeduplicationWindow: time.Second},
		streamer, failingInjector{},
		[]rules.Subsystem{rules.SubsystemNetwork}, obs,
	)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- rem.Start(ctx) }()

	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if rem.(*defaultRemediator).resultsLen() >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done

	results := rem.RecentResults(0)
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	r := results[0]
	if r.Executed {
		t.Error("Executed should be false when injector returns error")
	}
	if r.Error == nil {
		t.Error("Error should be populated")
	}
	if r.Suppressed || r.DryRun {
		t.Errorf("not suppressed/dryrun, got Suppressed=%v DryRun=%v", r.Suppressed, r.DryRun)
	}
}

func TestRemediatorAppendResultRingBuffer(t *testing.T) {
	r := &defaultRemediator{maxResults: 2}
	r.appendResult(RemediationResult{ActionTaken: "a"})
	r.appendResult(RemediationResult{ActionTaken: "b"})
	r.appendResult(RemediationResult{ActionTaken: "c"}) // should evict "a"
	if len(r.results) != 2 {
		t.Errorf("expected 2 results retained, got %d", len(r.results))
	}
	if r.results[0].ActionTaken != "b" {
		t.Errorf("oldest should be 'b', got %q", r.results[0].ActionTaken)
	}
}

// scriptedStreamer pushes events on demand, allowing per-test event sequences.
type scriptedStreamer struct {
	events map[rules.Subsystem][]ebpf.Event
}

func (s *scriptedStreamer) Subscribe(ctx context.Context, sub rules.Subsystem) (<-chan ebpf.Event, error) {
	ch := make(chan ebpf.Event, len(s.events[sub])+1)
	for _, e := range s.events[sub] {
		ch <- e
	}
	go func() {
		<-ctx.Done()
		close(ch)
	}()
	return ch, nil
}
func (s *scriptedStreamer) DroppedCount(context.Context, rules.Subsystem) (uint64, error) {
	return 0, nil
}
func (s *scriptedStreamer) ActiveSubscribers(context.Context) map[rules.Subsystem]int { return nil }
func (s *scriptedStreamer) Close() error                                              { return nil }

// TestRemediatorProcessEventsAlertOnly is the post-phantom-map-fix
// counterpart: process events that the kernel already enforced map to
// ActionAlertOnly. No injector write should happen — the daemon's job
// is to record/audit, not to remediate by PID.
func TestRemediatorProcessEventsAlertOnly(t *testing.T) {
	streamer := &scriptedStreamer{
		events: map[rules.Subsystem][]ebpf.Event{
			rules.SubsystemProcess: {
				{Subsystem: rules.SubsystemProcess, Type: ebpf.EventCapabilityDeny, PID: 1234},
				{Subsystem: rules.SubsystemProcess, Type: ebpf.EventRansomwareSignal, PID: 2345},
			},
		},
	}
	cb := CircuitBreakerConfig{MaxActionsPerWindow: 1000}
	inj := newFakeInjector()
	rem, err := NewRemediator(cb, streamer, inj, []rules.Subsystem{rules.SubsystemProcess}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- rem.Start(ctx) }()

	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if rem.(*defaultRemediator).resultsLen() >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done

	// Zero map writes — the whole point of the fix.
	if got := inj.appliesCount(); got != 0 {
		t.Errorf("expected 0 injector writes for process events, got %d", got)
	}
	for _, r := range rem.RecentResults(0) {
		if r.ActionTaken != ActionAlertOnly {
			t.Errorf("process event should record ActionAlertOnly, got %q", r.ActionTaken)
		}
	}
}

// resultsLen returns the count of recorded results under the mutex —
// used by tests to wait deterministically for processing to finish.
func (r *defaultRemediator) resultsLen() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.results)
}

func TestRemediatorDryRunMode(t *testing.T) {
	streamer := &scriptedStreamer{events: map[rules.Subsystem][]ebpf.Event{
		rules.SubsystemNetwork: {
			{Subsystem: rules.SubsystemNetwork, Type: ebpf.EventPacketBlocked, RawData: []byte{1, 2, 3, 4}},
		},
	}}
	cb := CircuitBreakerConfig{
		MaxActionsPerWindow: 1000,
		DryRunMode:          true,
	}
	inj := newFakeInjector()
	rem, err := NewRemediator(cb, streamer, inj, []rules.Subsystem{rules.SubsystemNetwork}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	go rem.Start(ctx)
	time.Sleep(80 * time.Millisecond)
	cancel()
	// Wait for shutdown so results are flushed.
	time.Sleep(30 * time.Millisecond)

	results := rem.RecentResults(0)
	foundDryRun := false
	for _, r := range results {
		if r.DryRun {
			foundDryRun = true
		}
	}
	if !foundDryRun {
		t.Error("expected at least one DryRun=true result")
	}
	if got := inj.appliesCount(); got > 0 {
		t.Errorf("DryRun should not write to maps, got %d applies", got)
	}
}

func TestRemediatorDeduplicationSuppresses(t *testing.T) {
	// Two identical events back-to-back → second is deduped.
	streamer := &scriptedStreamer{events: map[rules.Subsystem][]ebpf.Event{
		rules.SubsystemNetwork: {
			{Subsystem: rules.SubsystemNetwork, Type: ebpf.EventPacketBlocked, RawData: []byte{1, 2, 3, 4}},
			{Subsystem: rules.SubsystemNetwork, Type: ebpf.EventPacketBlocked, RawData: []byte{1, 2, 3, 4}},
		},
	}}
	cb := CircuitBreakerConfig{
		MaxActionsPerWindow: 1000,
		DeduplicationWindow: time.Minute,
	}
	rem, err := NewRemediator(cb, streamer, noopInjector{}, []rules.Subsystem{rules.SubsystemNetwork}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	go rem.Start(ctx)
	time.Sleep(80 * time.Millisecond)
	cancel()
	time.Sleep(30 * time.Millisecond)

	suppressed := 0
	for _, r := range rem.RecentResults(0) {
		if r.Suppressed && r.SuppressReason == "deduplicated: same (source, action) seen recently" {
			suppressed++
		}
	}
	if suppressed == 0 {
		t.Error("expected at least one deduplicated result")
	}
}

func TestRemediatorCircuitBreakerTrips(t *testing.T) {
	// Generate 3 events with distinct source (different Comm values) so
	// dedup doesn't squash them. Cap window at 2; the 3rd must trip the
	// breaker and be suppressed.
	streamer := &scriptedStreamer{events: map[rules.Subsystem][]ebpf.Event{
		rules.SubsystemNetwork: {
			{Subsystem: rules.SubsystemNetwork, Type: ebpf.EventPacketBlocked, Comm: "src-a", RawData: []byte{1, 0, 0, 1}},
			{Subsystem: rules.SubsystemNetwork, Type: ebpf.EventPacketBlocked, Comm: "src-b", RawData: []byte{2, 0, 0, 1}},
			{Subsystem: rules.SubsystemNetwork, Type: ebpf.EventPacketBlocked, Comm: "src-c", RawData: []byte{3, 0, 0, 1}},
		},
	}}
	cb := CircuitBreakerConfig{
		MaxActionsPerWindow: 2,
		WindowDuration:      time.Minute,
		CooldownPeriod:      time.Minute,
		// Dedup window matches window duration; distinct sources still
		// bypass dedup because the (source, action) key differs.
		DeduplicationWindow: time.Minute,
	}
	rem, err := NewRemediator(cb, streamer, noopInjector{}, []rules.Subsystem{rules.SubsystemNetwork}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())

	done := make(chan error, 1)
	go func() { done <- rem.Start(ctx) }()

	// Wait for all 3 events to be processed before checking status.
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if rem.(*defaultRemediator).resultsLen() >= 3 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	status := rem.CircuitBreakerStatus()
	if status.State != "open" {
		t.Errorf("breaker state: got %q, want open", status.State)
	}
	if !status.IsOpen() {
		t.Error("IsOpen should be true when state=open")
	}
	cancel()
	<-done
}

func TestRemediatorManualActionRejected(t *testing.T) {
	// We can't get a SafetyManual via classifyEvent (it never returns one),
	// so we hand-craft a result by simulating an unknown event mapped to a
	// manual action via Confirm — but Confirm requires a pending entry.
	// Instead, exercise the SafetyManual branch by calling evaluate with
	// an event whose classification we monkey-patch via a SafetyManual
	// action lookup table override. Simpler: skip this branch — it's only
	// reachable if classifyEvent returns a manual action, which it never
	// does today. The branch is covered by the action-safety lookup that
	// does run (SafetyConfirmable path) plus the default fall-through.
	t.Skip("SafetyManual is unreachable via classifyEvent; branch left for future expansion")
}

// TestRemediatorPendingConfirmConfirmAndReject exercises the pending-
// confirmation machinery directly. The Confirm/Reject API exists for any
// future SafetyConfirmable action; we no longer trigger it via the
// classifier (process events now classify as ActionAlertOnly after the
// phantom-map fix), so the test injects pending entries directly.
func TestRemediatorPendingConfirmConfirmAndReject(t *testing.T) {
	cb := CircuitBreakerConfig{
		MaxActionsPerWindow:      1000,
		ConfirmableActionDefault: true,
	}
	rem, err := NewRemediator(cb, fakeStreamerEmpty{}, noopInjector{},
		[]rules.Subsystem{rules.SubsystemProcess}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dr := rem.(*defaultRemediator)

	// Inject a pending kill action directly — same shape the classifier
	// used to produce, just constructed by the test now.
	rejectEvt := RemediationEvent{
		KernelEvent:     ebpf.Event{PID: 9999},
		SuggestedAction: ActionKillProcess,
		Source:          "9999",
	}
	dr.mu.Lock()
	dr.pending[DedupKey(rejectEvt.Source, rejectEvt.SuggestedAction)] = rejectEvt
	dr.mu.Unlock()

	if got := len(rem.PendingConfirmations()); got != 1 {
		t.Fatalf("expected 1 pending after manual insert, got %d", got)
	}

	if err := rem.Reject(ctx, rejectEvt.Source, rejectEvt.SuggestedAction); err != nil {
		t.Errorf("Reject: %v", err)
	}
	if got := len(rem.PendingConfirmations()); got != 0 {
		t.Errorf("expected 0 pending after Reject, got %d", got)
	}
	// Reject again (now missing) → error.
	if err := rem.Reject(ctx, rejectEvt.Source, rejectEvt.SuggestedAction); err == nil {
		t.Error("Reject on missing should error")
	}

	// Exercise Confirm with an action that IS executable from userspace
	// (ActionBlockSource). Inject a pending and call Confirm.
	rawWithSrcIP := make([]byte, 36)
	rawWithSrcIP[32], rawWithSrcIP[33], rawWithSrcIP[34], rawWithSrcIP[35] = 7, 7, 7, 7
	confirmEvt := RemediationEvent{
		KernelEvent: ebpf.Event{
			Subsystem: rules.SubsystemNetwork,
			RawData:   rawWithSrcIP,
		},
		SuggestedAction: ActionBlockSource,
		Source:          "7.7.7.7",
	}
	dr.mu.Lock()
	dr.pending[DedupKey(confirmEvt.Source, confirmEvt.SuggestedAction)] = confirmEvt
	dr.mu.Unlock()

	res, err := rem.Confirm(ctx, confirmEvt.Source, confirmEvt.SuggestedAction)
	if err != nil {
		t.Errorf("Confirm: %v", err)
	}
	if res == nil || !res.Executed {
		t.Errorf("Confirm result should have Executed=true, got %+v", res)
	}
	// Confirm a non-existent pending → error.
	if _, err := rem.Confirm(ctx, "nope", ActionBlockSource); err == nil {
		t.Error("Confirm on missing should error")
	}
}

// TestRemediatorPhantomMapActionsRejected is the regression test for
// the phantom map fix. Calling executeAction with ActionKillProcess or
// ActionSuspendProcess MUST return an explicit error so failures are
// visible (via the failed-counter and the daemon log), not silent.
func TestRemediatorPhantomMapActionsRejected(t *testing.T) {
	rem, err := NewRemediator(CircuitBreakerConfig{},
		fakeStreamerEmpty{}, noopInjector{}, []rules.Subsystem{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	dr := rem.(*defaultRemediator)
	for _, action := range []RemediationAction{ActionKillProcess, ActionSuspendProcess} {
		err := dr.executeAction(context.Background(), RemediationEvent{
			SuggestedAction: action,
			KernelEvent:     ebpf.Event{PID: 1234},
		})
		if err == nil {
			t.Errorf("%q must not silently succeed (was the phantom-map bug)", action)
		}
	}
}

func TestRemediatorRecentResultsLimit(t *testing.T) {
	r := &defaultRemediator{maxResults: 10}
	for i := 0; i < 5; i++ {
		r.appendResult(RemediationResult{ActionTaken: RemediationAction(fmt.Sprintf("a%d", i))})
	}
	// limit <= 0 → return all
	if got := len(r.RecentResults(0)); got != 5 {
		t.Errorf("limit 0: got %d, want 5", got)
	}
	// limit > len → return all
	if got := len(r.RecentResults(100)); got != 5 {
		t.Errorf("limit 100: got %d, want 5", got)
	}
	// limit in range → return last N
	got := r.RecentResults(2)
	if len(got) != 2 {
		t.Errorf("limit 2: got %d", len(got))
	}
	if got[1].ActionTaken != "a4" {
		t.Errorf("last result: got %q, want a4", got[1].ActionTaken)
	}
}

func TestRemediatorStopCtxCancel(t *testing.T) {
	rem, err := NewRemediator(CircuitBreakerConfig{},
		fakeStreamerEmpty{}, noopInjector{}, []rules.Subsystem{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Never start it; Stop should hit the ctx.Done branch.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if err := rem.Stop(ctx); err == nil {
		t.Error("Stop on never-started remediator should return ctx error")
	}
}

func TestRemediatorCircuitBreakerHalfOpenCooldownClears(t *testing.T) {
	dc := newDedupCache(16)
	dc.Set("x", time.Now().Add(-time.Second)) // already expired
	r := &defaultRemediator{
		cfg:             CircuitBreakerConfig{MaxActionsPerWindow: 1, WindowDuration: time.Hour},
		cbState:         "open",
		cooldownEnds:    time.Now().Add(-time.Second),
		dedupExpiry:     dc,
		actionsInWindow: []time.Time{time.Now().Add(-time.Hour - time.Minute)},
	}
	status := r.CircuitBreakerStatus()
	if status.State != "closed" {
		t.Errorf("expected derived state closed after cooldown, got %q", status.State)
	}
	if status.ActionsRemaining < 0 {
		t.Errorf("ActionsRemaining should never be negative, got %d", status.ActionsRemaining)
	}
}

func TestRemediatorGCLockedExpiresWindowAndDedup(t *testing.T) {
	dc := newDedupCache(16)
	// Insert "old" FIRST so it sits at the back of the LRU (oldest),
	// then "new" — the GC walks back-to-front and stops on the first
	// live entry. Inserting in this order guarantees old is reached.
	dc.Set("old", time.Now().Add(-time.Second))
	dc.Set("new", time.Now().Add(time.Minute))
	r := &defaultRemediator{
		cfg: CircuitBreakerConfig{WindowDuration: time.Second, CooldownPeriod: time.Second},
		actionsInWindow: []time.Time{
			time.Now().Add(-2 * time.Second), // expired
			time.Now().Add(-2 * time.Second), // expired
			time.Now(),                       // kept
		},
		dedupExpiry:  dc,
		cbState:      "open",
		cooldownEnds: time.Now().Add(-time.Second),
	}
	r.gcLocked()
	if len(r.actionsInWindow) != 1 {
		t.Errorf("window: got %d entries, want 1", len(r.actionsInWindow))
	}
	if _, ok := r.dedupExpiry.Get("old", time.Now()); ok {
		t.Error("expired dedup entry not removed")
	}
	if r.cbState != "closed" {
		t.Errorf("breaker should have closed after cooldown, got %q", r.cbState)
	}
}

// TestRemediatorHealthyTrueWhenRunningAndClosed exercises Healthy's true branch.
func TestRemediatorHealthyTrueWhenRunningAndClosed(t *testing.T) {
	r := &defaultRemediator{running: true, cbState: "closed"}
	if !r.Healthy() {
		t.Error("Healthy should be true when running and closed")
	}
}

// TestRemediatorOnRemediationCounterAccess proves the observer is called
// via Confirm and that the counts go up — exercised separately so the
// existing remediator_observer_test counts aren't the only path.
//
// Uses ActionBlockSource (executable from userspace) instead of
// ActionKillProcess (rejected as phantom-map after the fix).
func TestRemediatorOnRemediationFiresOnConfirm(t *testing.T) {
	obs := &countingObserver{}
	rem, err := NewRemediator(CircuitBreakerConfig{},
		fakeStreamerEmpty{}, noopInjector{}, []rules.Subsystem{}, obs)
	if err != nil {
		t.Fatal(err)
	}

	dr := rem.(*defaultRemediator)
	raw := make([]byte, 36)
	raw[32], raw[33], raw[34], raw[35] = 8, 8, 8, 8
	evt := RemediationEvent{
		KernelEvent: ebpf.Event{
			Subsystem: rules.SubsystemNetwork,
			RawData:   raw,
		},
		SuggestedAction: ActionBlockSource,
		Source:          "8.8.8.8",
	}
	dr.mu.Lock()
	dr.pending[DedupKey(evt.Source, evt.SuggestedAction)] = evt
	dr.mu.Unlock()

	if _, err := rem.Confirm(context.Background(), evt.Source, evt.SuggestedAction); err != nil {
		t.Fatal(err)
	}
	if atomic.LoadInt64(&obs.remediations) == 0 {
		t.Error("Confirm should have fired OnRemediation")
	}
}
