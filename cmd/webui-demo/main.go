// Command webui-demo serves the Sentinel dashboard backed by synthetic data
// so the UI can be viewed without root, eBPF, or touching the host network.
// It wires webui.Server to in-memory stubs that implement just the slice of
// each daemon interface the dashboard actually calls. NOT part of the daemon.
package main

import (
	"context"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/s6t6/ebpf-remediation/pkg/daemon"
	"github.com/s6t6/ebpf-remediation/pkg/ebpf"
	"github.com/s6t6/ebpf-remediation/pkg/manager"
	"github.com/s6t6/ebpf-remediation/pkg/rules"
	"github.com/s6t6/ebpf-remediation/pkg/webui"
)

const addr = "127.0.0.1:8088"

func main() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ruleDir := mustSeedRules()
	streamer := newDemoStreamer()
	go streamer.generate(ctx)

	deps := webui.Deps{
		Health:     demoHealth,
		Reconciler: &demoReconciler{},
		Remediator: newDemoRemediator(),
		Streamer:   streamer,
		Injector:   newDemoInjector(),
		Validator:  &demoValidator{},
		DryRun:     &demoDryRun{},
		RuleDir:    ruleDir,
		Subsystems: []rules.Subsystem{rules.SubsystemNetwork, rules.SubsystemFilesystem, rules.SubsystemProcess},
	}

	srv, err := webui.NewServer(deps)
	if err != nil {
		fmt.Fprintln(os.Stderr, "demo:", err)
		os.Exit(1)
	}

	fmt.Printf("\n  Sentinel dashboard (DEMO data) → http://%s\n\n", addr)
	if err := srv.Serve(ctx, addr); err != nil {
		fmt.Fprintln(os.Stderr, "demo:", err)
		os.Exit(1)
	}
}

// --- health ---------------------------------------------------------------

func demoHealth() *daemon.HealthReport {
	return &daemon.HealthReport{
		Overall:             true,
		Uptime:              42 * time.Minute,
		StartTime:           time.Now().Add(-42 * time.Minute),
		ReconcilerHealthy:   true,
		CircuitBreakerState: "closed",
		RulesLoaded:         7,
		Subsystems: map[rules.Subsystem]*daemon.SubsystemHealth{
			rules.SubsystemNetwork:    {Name: rules.SubsystemNetwork, Enabled: true, ProgramsHealthy: 3, ProgramsTotal: 3, EventsDropped: 0},
			rules.SubsystemFilesystem: {Name: rules.SubsystemFilesystem, Enabled: true, ProgramsHealthy: 2, ProgramsTotal: 2, EventsDropped: 4},
			rules.SubsystemProcess:    {Name: rules.SubsystemProcess, Enabled: true, ProgramsHealthy: 2, ProgramsTotal: 2, EventsDropped: 0},
		},
	}
}

// --- reconciler -----------------------------------------------------------

type demoReconciler struct {
	manager.Reconciler
	mu   sync.Mutex
	last *manager.DriftReport
}

func (r *demoReconciler) LastReport() *manager.DriftReport {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.last == nil {
		r.last = manager.NewInSyncReport([]string{"block-8080", "kill-curl", "protect-etc"})
	}
	return r.last
}

func (r *demoReconciler) ForceSync(context.Context) (*manager.DriftReport, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.last = manager.NewInSyncReport([]string{"block-8080", "kill-curl", "protect-etc"})
	return r.last, nil
}

// --- remediator -----------------------------------------------------------

type demoRemediator struct {
	manager.Remediator
	mu      sync.Mutex
	pending []manager.RemediationEvent
}

func newDemoRemediator() *demoRemediator {
	return &demoRemediator{
		pending: []manager.RemediationEvent{
			{Source: "4821", SuggestedAction: manager.ActionKillProcess},
		},
	}
}

func (r *demoRemediator) CircuitBreakerStatus() manager.CircuitBreakerStatus {
	return manager.CircuitBreakerStatus{
		State: "closed", ActionsInWindow: 12, ActionsRemaining: 88,
		SuppressedTotal: 3, DeduplicationEntries: 19,
	}
}

func (r *demoRemediator) RecentResults(int) []manager.RemediationResult {
	now := time.Now()
	mk := func(ago time.Duration, action manager.RemediationAction, src string, exec, dry, sup bool, reason string) manager.RemediationResult {
		return manager.RemediationResult{
			Event:          manager.RemediationEvent{Source: src, SuggestedAction: action},
			ActionTaken:    action,
			Executed:       exec,
			DryRun:         dry,
			Suppressed:     sup,
			SuppressReason: reason,
			Timestamp:      now.Add(-ago),
		}
	}
	return []manager.RemediationResult{
		mk(95*time.Second, manager.ActionBlockSource, "10.99.0.2", true, false, false, ""),
		mk(70*time.Second, manager.ActionBlockSource, "203.0.113.9", true, false, false, ""),
		mk(40*time.Second, manager.ActionAlertOnly, "/etc/shadow", false, false, true, "audit-only rule"),
		mk(12*time.Second, manager.ActionBlockSource, "198.51.100.7", false, true, false, ""),
	}
}

func (r *demoRemediator) PendingConfirmations() []manager.RemediationEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]manager.RemediationEvent(nil), r.pending...)
}

func (r *demoRemediator) Confirm(_ context.Context, source string, action manager.RemediationAction) (*manager.RemediationResult, error) {
	r.drop(source)
	return &manager.RemediationResult{Executed: true}, nil
}

func (r *demoRemediator) Reject(_ context.Context, source string, _ manager.RemediationAction) error {
	r.drop(source)
	return nil
}

func (r *demoRemediator) drop(source string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.pending[:0]
	for _, p := range r.pending {
		if p.Source != source {
			out = append(out, p)
		}
	}
	r.pending = out
}

// --- injector (in-memory blocklist) ---------------------------------------

type demoInjector struct {
	ebpf.MapInjector
	mu      sync.Mutex
	blocked map[string][]byte // ip string -> 4-byte key
}

func newDemoInjector() *demoInjector {
	d := &demoInjector{blocked: map[string][]byte{}}
	for _, ip := range []string{"10.99.0.2", "203.0.113.9"} {
		k := ipKey(ip)
		d.blocked[ip] = k
	}
	return d
}

func (d *demoInjector) Snapshot(context.Context, string) ([]rules.IR, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []rules.IR
	for _, k := range d.blocked {
		out = append(out, rules.IR{Key: k, Value: []byte{1}})
	}
	return out, nil
}

func (d *demoInjector) Delete(_ context.Context, _ string, keys [][]byte) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, key := range keys {
		for ip, k := range d.blocked {
			if string(k) == string(key) {
				delete(d.blocked, ip)
			}
		}
	}
	return nil
}

func ipKey(ip string) []byte {
	var b [4]byte
	fmt.Sscanf(ip, "%d.%d.%d.%d", &b[0], &b[1], &b[2], &b[3])
	return b[:]
}

// --- validator / dry-run --------------------------------------------------

type demoValidator struct{}

// ParseFile accepts anything that mentions "rules" so the editor's
// validate-before-save path is exercised without a full compiler.
func (demoValidator) ParseFile(_ context.Context, path string) ([]rules.Rule, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("empty file")
	}
	return nil, nil
}

type demoDryRun struct{ on bool }

func (d *demoDryRun) SetDryRun(b bool) { d.on = b }
func (d *demoDryRun) DryRunMode() bool { return d.on }

// --- streamer (synthetic event feed) --------------------------------------

type demoStreamer struct {
	ebpf.EventStreamer
	mu   sync.Mutex
	subs map[rules.Subsystem][]chan ebpf.Event
}

func newDemoStreamer() *demoStreamer {
	return &demoStreamer{subs: map[rules.Subsystem][]chan ebpf.Event{}}
}

func (s *demoStreamer) Subscribe(ctx context.Context, sub rules.Subsystem) (<-chan ebpf.Event, error) {
	ch := make(chan ebpf.Event, 32)
	s.mu.Lock()
	s.subs[sub] = append(s.subs[sub], ch)
	s.mu.Unlock()
	go func() {
		<-ctx.Done()
		s.mu.Lock()
		defer s.mu.Unlock()
		cur := s.subs[sub]
		for i, c := range cur {
			if c == ch {
				s.subs[sub] = append(cur[:i], cur[i+1:]...)
				break
			}
		}
		close(ch)
	}()
	return ch, nil
}

func (s *demoStreamer) DroppedCount(context.Context, rules.Subsystem) (uint64, error) { return 0, nil }
func (s *demoStreamer) ActiveSubscribers(context.Context) map[rules.Subsystem]int     { return nil }
func (s *demoStreamer) Close() error                                                  { return nil }

// generate emits a believable stream of synthetic events every ~1.2s.
func (s *demoStreamer) generate(ctx context.Context) {
	type spec struct {
		sub rules.Subsystem
		typ ebpf.EventType
		ips []string
	}
	specs := []spec{
		{rules.SubsystemNetwork, ebpf.EventPacketBlocked, []string{"10.99.0.2", "203.0.113.9", "198.51.100.7"}},
		{rules.SubsystemNetwork, ebpf.EventRateLimitHit, []string{"45.33.32.1", "8.8.4.4"}},
		{rules.SubsystemFilesystem, ebpf.EventFileBlocked, nil},
		{rules.SubsystemProcess, ebpf.EventExecBlocked, nil},
		{rules.SubsystemFilesystem, ebpf.EventSUIDAttempt, nil},
	}
	t := time.NewTicker(1200 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			sp := specs[rand.Intn(len(specs))]
			evt := ebpf.Event{Subsystem: sp.sub, Type: sp.typ, Timestamp: uint64(time.Now().UnixNano())}
			if len(sp.ips) > 0 {
				raw := make([]byte, 52)
				copy(raw[32:36], ipKey(sp.ips[rand.Intn(len(sp.ips))]))
				evt.RawData = raw
			} else {
				evt.PID = uint32(1000 + rand.Intn(9000))
				evt.Comm = []string{"curl", "nc", "python3", "bash"}[rand.Intn(4)]
			}
			s.fanOut(sp.sub, evt)
		}
	}
}

func (s *demoStreamer) fanOut(sub rules.Subsystem, evt ebpf.Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, ch := range s.subs[sub] {
		select {
		case ch <- evt:
		default:
		}
	}
}

// --- rule seeding ---------------------------------------------------------

func mustSeedRules() string {
	dir, err := os.MkdirTemp("", "sentinel-demo-rules-")
	if err != nil {
		panic(err)
	}
	_ = os.MkdirAll(filepath.Join(dir, "network"), 0o755)
	_ = os.MkdirAll(filepath.Join(dir, "filesystem"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "network", "block_8080.yaml"),
		[]byte("rules:\n  - id: block-8080\n    type: network_ingress\n    prefix: \"0.0.0.0/0\"\n    port: 8080\n    protocol: tcp\n    action: drop\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "filesystem", "protect_etc.yaml"),
		[]byte("rules:\n  - id: protect-etc\n    type: fs_block\n    path: /etc/shadow\n    action: deny\n"), 0o644)
	return dir
}
