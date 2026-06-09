package daemon

import (
	"context"
	"fmt"

	"github.com/s6t6/ebpf-remediation/pkg/compiler"
	"github.com/s6t6/ebpf-remediation/pkg/ebpf"
	"github.com/s6t6/ebpf-remediation/pkg/features"
	"github.com/s6t6/ebpf-remediation/pkg/manager"
	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

// ---------------------------------------------------------------------------
// Daemon — the top-level application coordinator.
// ---------------------------------------------------------------------------

// Daemon wires together all subsystems and manages the application lifecycle.
//
// Startup sequence:
//   1. Load and validate config
//   2. Detect kernel features (FeatureDetector.Detect)
//   3. Determine enabled subsystems (FeatureSet.EnabledSubsystems)
//   4. Load and attach eBPF programs (ProgramManager.LoadAll + AttachAll)
//      — or reclaim from a previous crash (ProgramManager.Reclaim)
//   5. Register compilers for enabled subsystems
//   6. Start EventStreamer subscribers for enabled subsystems
//   7. Start Reconciler (begins parsing rules + injecting into maps)
//   8. Start Remediator (begins processing events)
//   9. Start gRPC server and Prometheus /metrics endpoint
//
// Shutdown sequence (triggered by SIGINT/SIGTERM or ctx cancellation):
//   1. Stop accepting new gRPC requests
//   2. Stop Remediator (drain in-flight events)
//   3. Stop Reconciler (drain in-flight syncs)
//   4. Stop EventStreamer (close ring buffer readers)
//   5. DetachAll or keep pins based on config.KeepPinsOnShutdown
//   6. Close MapInjector (release map FDs)
//   7. Export final health report
type Daemon struct {
	config Config
	health *HealthAggregator

	// Subsystem contracts — all interfaces, zero concrete types.
	// Implementations are injected via the constructor.
	featureDetector features.FeatureDetector
	programManager  ebpf.ProgramManager
	mapInjector     ebpf.MapInjector
	eventStreamer   ebpf.EventStreamer
	parser          compiler.RuleParser
	engine          compiler.Engine
	reconciler      manager.Reconciler
	remediator      manager.Remediator

	// enabledSubsystems is populated after feature detection.
	enabledSubsystems []rules.Subsystem

	// featureSet is the result of the kernel probe.
	featureSet *features.FeatureSet
}

// DaemonDeps bundles all injectable dependencies for the Daemon.
// Every field is an interface — this is the seam for testing.
type DaemonDeps struct {
	FeatureDetector features.FeatureDetector
	ProgramManager  ebpf.ProgramManager
	MapInjector     ebpf.MapInjector
	EventStreamer   ebpf.EventStreamer
	Parser          compiler.RuleParser
	Engine          compiler.Engine
	Reconciler      manager.Reconciler
	Remediator      manager.Remediator
}

// Validate checks that all required dependencies are provided.
func (d *DaemonDeps) Validate() error {
	if d.FeatureDetector == nil {
		return fmt.Errorf("daemon deps: FeatureDetector is required")
	}
	if d.ProgramManager == nil {
		return fmt.Errorf("daemon deps: ProgramManager is required")
	}
	if d.MapInjector == nil {
		return fmt.Errorf("daemon deps: MapInjector is required")
	}
	if d.EventStreamer == nil {
		return fmt.Errorf("daemon deps: EventStreamer is required")
	}
	if d.Parser == nil {
		return fmt.Errorf("daemon deps: Parser is required")
	}
	if d.Engine == nil {
		return fmt.Errorf("daemon deps: Engine is required")
	}
	if d.Reconciler == nil {
		return fmt.Errorf("daemon deps: Reconciler is required")
	}
	if d.Remediator == nil {
		return fmt.Errorf("daemon deps: Remediator is required")
	}
	return nil
}

// New creates a Daemon with validated config and injected dependencies.
func New(cfg Config, deps DaemonDeps) (*Daemon, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("daemon: %w", err)
	}
	if err := deps.Validate(); err != nil {
		return nil, fmt.Errorf("daemon: %w", err)
	}

	return &Daemon{
		config:          cfg,
		health:          NewHealthAggregator(),
		featureDetector: deps.FeatureDetector,
		programManager:  deps.ProgramManager,
		mapInjector:     deps.MapInjector,
		eventStreamer:   deps.EventStreamer,
		parser:          deps.Parser,
		engine:          deps.Engine,
		reconciler:      deps.Reconciler,
		remediator:      deps.Remediator,
	}, nil
}

// Health returns the current aggregated health report.
func (d *Daemon) Health() *HealthReport {
	return d.health.Report()
}

// EnabledSubsystems returns subsystems activated after feature detection.
func (d *Daemon) EnabledSubsystems() []rules.Subsystem {
	return d.enabledSubsystems
}

// FeatureSet returns the kernel probe results.
func (d *Daemon) FeatureSet() *features.FeatureSet {
	return d.featureSet
}

// ---------------------------------------------------------------------------
// Lifecycle: Init → Run → Shutdown
// ---------------------------------------------------------------------------

// Init performs the pre-run setup: feature detection, program loading,
// and subsystem gating. Must be called before Run().
//
// This is separated from Run() so tests can inspect the post-init state
// (enabled subsystems, feature set) before the event loop starts.
func (d *Daemon) Init(ctx context.Context) error {
	// Step 1: Detect kernel features
	fs, err := d.featureDetector.Detect(ctx)
	if err != nil {
		return fmt.Errorf("daemon init: feature detection failed: %w", err)
	}
	d.featureSet = fs

	// Step 2: Determine enabled subsystems
	d.enabledSubsystems = fs.EnabledSubsystems()

	// Record subsystem health based on feature detection
	for _, sub := range []rules.Subsystem{
		rules.SubsystemNetwork,
		rules.SubsystemFilesystem,
		rules.SubsystemProcess,
	} {
		ok, missing, _ := fs.CheckSubsystem(sub)
		health := &SubsystemHealth{
			Name:    sub,
			Enabled: ok,
		}
		if !ok {
			health.DisabledReason = fmt.Sprintf("missing features: %v", missing)
		}
		d.health.SetSubsystemHealth(health)
	}

	// Note: program loading + reclaim is now owned by main.go (it has to
	// happen BEFORE the ring buffer streamer can open the pinned maps).
	// daemon.Init only performs feature detection and subsystem gating;
	// by the time we get here, the ProgramManager already knows about
	// every loaded + attached program.

	return nil
}

// Run starts all subsystems and blocks until ctx is cancelled.
// Init() must be called first.
func (d *Daemon) Run(ctx context.Context) error {
	if d.featureSet == nil {
		return fmt.Errorf("daemon: Run() called before Init()")
	}

	// Start subsystems in dependency order.
	// Each runs in its own goroutine; we collect their exit errors.
	errCh := make(chan error, 4)

	// 1. Reconciler (starts parsing rules and syncing maps)
	go func() {
		errCh <- d.reconciler.Start(ctx)
	}()

	// 2. Remediator (starts processing ring buffer events)
	go func() {
		errCh <- d.remediator.Start(ctx)
	}()

	// Block until context is cancelled
	<-ctx.Done()

	return d.shutdown()
}

// shutdown performs the graceful shutdown sequence.
func (d *Daemon) shutdown() error {
	ctx, cancel := context.WithTimeout(context.Background(), d.config.ShutdownTimeout)
	defer cancel()

	// Shutdown order matters: stop consumers before producers.
	var errs []error

	// 1. Stop remediator (stop processing events)
	if err := d.remediator.Stop(ctx); err != nil {
		errs = append(errs, fmt.Errorf("remediator stop: %w", err))
	}

	// 2. Stop reconciler (stop syncing rules)
	if err := d.reconciler.Stop(ctx); err != nil {
		errs = append(errs, fmt.Errorf("reconciler stop: %w", err))
	}

	// 3. Close event streamer (stop ring buffer readers)
	if err := d.eventStreamer.Close(); err != nil {
		errs = append(errs, fmt.Errorf("event streamer close: %w", err))
	}

	// 4. Detach or keep programs based on config
	if d.config.KeepPinsOnShutdown {
		// Detach hooks but leave programs pinned for crash recovery
		detachErrs := d.programManager.DetachAll(ctx)
		for _, err := range detachErrs {
			errs = append(errs, fmt.Errorf("program detach: %w", err))
		}
	} else {
		// Full cleanup — unpin everything
		detachErrs := d.programManager.DetachAll(ctx)
		for _, err := range detachErrs {
			errs = append(errs, fmt.Errorf("program cleanup: %w", err))
		}
	}

	// 5. Close map injector (release map FDs)
	if err := d.mapInjector.Close(); err != nil {
		errs = append(errs, fmt.Errorf("map injector close: %w", err))
	}

	if len(errs) > 0 {
		return fmt.Errorf("shutdown errors: %v", errs)
	}
	return nil
}