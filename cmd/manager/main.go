package main

import (
	"context"
	"encoding/binary"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/s6t6/ebpf-remediation/pkg/compiler"
	"github.com/s6t6/ebpf-remediation/pkg/daemon"
	"github.com/s6t6/ebpf-remediation/pkg/ebpf"
	"github.com/s6t6/ebpf-remediation/pkg/features"
	"github.com/s6t6/ebpf-remediation/pkg/manager"
	"github.com/s6t6/ebpf-remediation/pkg/metrics"
	"github.com/s6t6/ebpf-remediation/pkg/rules"
	"github.com/s6t6/ebpf-remediation/pkg/webui"
)

func main() {
	configPath := flag.String("config", "", "path to YAML config file (optional)")
	ruleDir := flag.String("rules", "", "rule directory (overrides config)")
	iface := flag.String("interface", "", "network interface (overrides config)")
	objectDir := flag.String("bpf-object-dir", "", "directory containing compiled BPF .o files (overrides config)")
	pinPath := flag.String("bpf-pin-path", "", "bpffs root for pinned objects (overrides config)")
	metricsAddrFlag := flag.String("metrics-addr", "", "listen address for /metrics (overrides config; default 127.0.0.1:9090 = loopback-only)")
	flag.Parse()

	cfg, err := loadConfig(*configPath, *ruleDir, *iface, *objectDir, *pinPath, *metricsAddrFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "config: %v\n", err)
		os.Exit(1)
	}

	setupLogger(cfg.LogLevel)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		s := <-sigCh
		slog.Info("received signal, shutting down", "signal", s.String())
		cancel()
	}()

	if err := run(ctx, cfg); err != nil {
		slog.Error("daemon exited with error", "err", err)
		os.Exit(1)
	}
	slog.Info("daemon: clean shutdown")
}

// setupLogger configures slog with JSON output and the configured level.
func setupLogger(levelStr string) {
	var level slog.Level
	switch strings.ToLower(levelStr) {
	case "debug":
		level = slog.LevelDebug
	case "warn", "warning":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	default:
		level = slog.LevelInfo
	}
	handler := slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level})
	slog.SetDefault(slog.New(handler))
}

func loadConfig(path, ruleDir, iface, objectDir, pinPath, metricsAddr string) (daemon.Config, error) {
	cfg := daemon.Config{}

	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return cfg, fmt.Errorf("read %q: %w", path, err)
		}
		if err := yaml.Unmarshal(data, &cfg); err != nil {
			return cfg, fmt.Errorf("parse %q: %w", path, err)
		}
	}

	if ruleDir != "" {
		cfg.RuleDirectory = ruleDir
	}
	if iface != "" {
		cfg.Interface = iface
	}
	if objectDir != "" {
		cfg.BPFObjectDir = objectDir
	}
	if pinPath != "" {
		cfg.BPFPinPath = pinPath
	}
	if metricsAddr != "" {
		cfg.MetricsAddr = metricsAddr
	}
	if cfg.ShutdownTimeout == 0 {
		cfg.ShutdownTimeout = 10 * time.Second
	}

	return cfg, nil
}

func run(ctx context.Context, cfg daemon.Config) error {
	// Validate + apply defaults early so all downstream constructors see
	// the canonical config (Reconciler.RuleDirectory propagation, default
	// pin paths, ShutdownTimeout, etc.). daemon.New also calls Validate,
	// but several deps are built before we get there.
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("config: %w", err)
	}

	detector := features.NewLinuxDetector()
	fs, err := detector.Detect(ctx)
	if err != nil {
		return fmt.Errorf("feature detection: %w", err)
	}

	pmCfg := ebpf.ProgramManagerConfig{
		PinPrefix:         cfg.BPFPinPath,
		ObjectDir:         cfg.BPFObjectDir,
		Interface:         cfg.Interface,
		MaxTailCalls:      fs.MaxTailCalls,
		EnabledSubsystems: fs.EnabledSubsystems(),
	}
	// Defaults haven't been applied yet (Config.Validate runs inside daemon.New).
	if pmCfg.PinPrefix == "" {
		pmCfg.PinPrefix = "/sys/fs/bpf/sentinel"
	}
	if pmCfg.ObjectDir == "" {
		pmCfg.ObjectDir = "/opt/sentinel/bpf"
	}

	pm, err := ebpf.NewProgramManager(pmCfg)
	if err != nil {
		return fmt.Errorf("program manager: %w", err)
	}

	// Load + attach BPF programs BEFORE constructing the streamer / injector.
	// Loading is what pins the ring buffer maps (rb_network, rb_filesystem,
	// rb_process) and the policy maps (net_ingress_v4, fs_inode_policy, ...).
	// The streamer and injector then open those already-pinned maps. Without
	// this ordering, NewRingBufStreamer fails on a fresh boot.
	if err := loadAndAttachPrograms(ctx, pm, fs.EnabledSubsystems(), pmCfg.Interface, pmCfg.PinPrefix); err != nil {
		return fmt.Errorf("load BPF programs: %w", err)
	}

	injector, err := ebpf.NewMapInjector(pmCfg.PinPrefix)
	if err != nil {
		return fmt.Errorf("map injector: %w", err)
	}

	// Seed runtime tunables (detection windows) into the kernel's
	// sentinel_config map. Non-fatal: on failure the BPF programs fall back
	// to the 1-second default windows.
	if err := seedRuntimeConfig(ctx, injector, cfg); err != nil {
		slog.Warn("seed runtime config failed; kernel uses default 1s windows", "err", err)
	}

	streamer, err := ebpf.NewRingBufStreamer(pmCfg.PinPrefix, fs.EnabledSubsystems())
	if err != nil {
		return fmt.Errorf("event streamer: %w", err)
	}

	parser := compiler.NewYAMLParser()
	engine := compiler.NewEngine().
		Register(compiler.NewNetworkCompiler()).
		Register(compiler.NewFSCompiler()).
		Register(compiler.NewProcessCompiler())

	// Tell the reconciler which subsystems' maps actually exist. Without
	// this, the engine compiles rules for missing subsystems' maps and
	// ApplyAtomic fails on the first such map, rolling back every write.
	cfg.Reconciler.EnabledSubsystems = fs.EnabledSubsystems()

	// Restrict the reconciler to maps it owns. Runtime state maps (e.g.,
	// net_runtime_blocklist written by the remediator) MUST NOT be in
	// this list — otherwise the reconciler treats them as stale and
	// undoes the remediator's work on every tick.
	cfg.Reconciler.PolicyMaps = compiler.PolicyMapNames()
	cfg.Reconciler.AdditiveMaps = compiler.AdditiveMapNames()

	// PathWatcher fires the reconciler when a protected binary or file
	// gets replaced (apt upgrade, atomic mv-in). Without it, file
	// replacement only gets noticed at the next reconcile tick — up to
	// ~30s of "protection on an unrelated inode" by default. Failure
	// to construct is logged and demoted to a noop watcher so the
	// daemon still starts.
	var pathWatcher compiler.PathWatcher
	if pw, err := compiler.NewFsnotifyPathWatcher(); err != nil {
		slog.Warn("path watcher unavailable; ticker-only detection of file replacement",
			"err", err, "detection_latency", cfg.Reconciler.FullSyncInterval.String())
		pathWatcher = compiler.NewNoopPathWatcher()
	} else {
		pathWatcher = pw
	}
	defer pathWatcher.Close()

	reconciler, err := manager.NewReconciler(cfg.Reconciler, parser, engine, injector, pathWatcher)
	if err != nil {
		return fmt.Errorf("reconciler: %w", err)
	}

	// Metrics is constructed early because the remediator needs it as its
	// inline Observer for push-based event/remediation counters.
	mtr := metrics.New()

	remediator, err := manager.NewRemediator(cfg.CircuitBreaker, streamer, injector, fs.EnabledSubsystems(), mtr)
	if err != nil {
		return fmt.Errorf("remediator: %w", err)
	}

	d, err := daemon.New(cfg, daemon.DaemonDeps{
		FeatureDetector: detector,
		ProgramManager:  pm,
		MapInjector:     injector,
		EventStreamer:   streamer,
		Parser:          parser,
		Engine:          engine,
		Reconciler:      reconciler,
		Remediator:      remediator,
	})
	if err != nil {
		return fmt.Errorf("construct daemon: %w", err)
	}

	if err := d.Init(ctx); err != nil {
		return fmt.Errorf("init: %w", err)
	}

	// Metrics server + poller — runs alongside the daemon. The Metrics
	// instance is already wired as the remediator's Observer for inline
	// counter updates; the poller only refreshes the gauge collectors.
	// cfg.MetricsAddr was already defaulted by cfg.Validate() above; the
	// extra check here is a guard against future refactors that might
	// skip validation.
	metricsAddr := cfg.MetricsAddr
	if metricsAddr == "" {
		metricsAddr = "127.0.0.1:9090"
	}
	go func() {
		if err := mtr.Serve(ctx, metricsAddr); err != nil {
			slog.Error("metrics server exited with error", "err", err)
		}
	}()
	go mtr.RunPoller(ctx, 10*time.Second, metrics.Sources{
		Reconciler: reconciler,
		Remediator: remediator,
		Streamer:   streamer,
		Subsystems: fs.EnabledSubsystems(),
	})

	// Management web dashboard. Loopback-only by default (cfg.WebUIAddr);
	// it can edit rules and toggle enforcement, so exposing it elsewhere
	// requires an authenticating proxy in front. Started in a goroutine so
	// a UI failure never takes down enforcement.
	if cfg.WebUIIsEnabled() {
		webDeps := webui.Deps{
			Health:     d.Health,
			Reconciler: reconciler,
			Remediator: remediator,
			Streamer:   streamer,
			Injector:   injector,
			Validator:  parser,
			RuleDir:    cfg.RuleDirectory,
			Subsystems: fs.EnabledSubsystems(),
		}
		// The concrete remediator supports a runtime dry-run toggle; wire it
		// in if available (it isn't part of the Remediator interface).
		if dr, ok := remediator.(webui.DryRunController); ok {
			webDeps.DryRun = dr
		}
		webSrv, err := webui.NewServer(webDeps)
		if err != nil {
			return fmt.Errorf("web dashboard: %w", err)
		}
		go func() {
			if err := webSrv.Serve(ctx, cfg.WebUIAddr); err != nil {
				slog.Error("web dashboard exited with error", "err", err)
			}
		}()
	}

	slog.Info("daemon: starting",
		"enabled_subsystems", d.EnabledSubsystems(),
		"metrics_addr", metricsAddr,
		"webui_addr", webUIAddrForLog(cfg),
	)
	return d.Run(ctx)
}

// loadAndAttachPrograms reclaims any pinned programs from a previous
// daemon instance, then loads + attaches the rest. Programs whose subsystem
// is not in `enabled` are skipped.
//
// Errors attaching LSM hooks are logged and continue — many distros ship
// kernels with CONFIG_BPF_LSM=y but don't include "bpf" in lsm= at boot,
// in which case attach fails but everything else still works. We don't
// want one disabled subsystem to take down the daemon.
func loadAndAttachPrograms(ctx context.Context, pm ebpf.ProgramManager, enabled []rules.Subsystem, iface, pinPrefix string) error {
	// 1. Reclaim survivors. Pinned ELFs don't carry Hook/AttachTo metadata,
	//    so we cannot re-attach reclaimed programs directly. We unload them
	//    (which also unpins) and load+attach fresh below. This costs a few
	//    milliseconds of unprotected kernel time during crash recovery —
	//    acceptable for now; a future enhancement could enrich reclaimed
	//    programs by matching names against DefaultPrograms.
	reclaimed, reclaimErrs := pm.Reclaim(ctx)
	for _, e := range reclaimErrs {
		slog.Warn("reclaim error", "err", e)
	}
	for _, p := range reclaimed {
		if err := pm.Unload(ctx, p.Name); err != nil {
			slog.Warn("unload reclaimed program failed", "program", p.Name, "err", err)
		}
	}
	if len(reclaimed) > 0 {
		slog.Info("unloaded stale pinned programs from previous instance", "count", len(reclaimed))
	}

	// 2. Load everything fresh.
	sets := ebpf.DefaultPrograms(enabled, iface, pinPrefix)
	for _, set := range sets {
		for _, info := range set.Flatten() {
			if err := pm.Load(ctx, info); err != nil {
				if info.Hook == ebpf.HookLSM {
					slog.Warn("LSM program load failed (BPF LSM may be disabled)", "program", info.Name, "err", err)
					continue
				}
				return fmt.Errorf("load %s: %w", info.Name, err)
			}
		}
	}

	// 3. Populate tail-call PROG_ARRAY maps BEFORE attaching any entry
	//    program. Otherwise the first packet on the NIC can hit an empty
	//    PROG_ARRAY slot and bpf_tail_call falls through, silently bypassing
	//    the rest of the pipeline.
	for _, set := range sets {
		for _, target := range set.TailCallTargets {
			if target.TailCallIndex < 0 {
				continue
			}
			// XDP tail-call dispatch table is hardcoded to "xdp_progs" in
			// xdp_pipeline.c. Other pipelines would extend this switch.
			tailMapName := tailMapForHook(set.Entry.Hook)
			if tailMapName == "" {
				continue
			}
			if err := pm.RegisterTailCall(ctx, tailMapName, target.Name, uint32(target.TailCallIndex)); err != nil {
				return fmt.Errorf("register tail call %s[%d]=%s: %w",
					tailMapName, target.TailCallIndex, target.Name, err)
			}
		}
	}

	// 4. Attach the entry programs. Tail-call targets aren't attached
	//    individually — they're invoked from the entry program via
	//    bpf_tail_call. Secondary LSM hooks DO get their own Attach call
	//    since each LSM section binds to its own hook function name.
	for _, set := range sets {
		toAttach := []ebpf.ProgramInfo{set.Entry}
		toAttach = append(toAttach, set.SecondaryHooks...)
		for _, info := range toAttach {
			if err := pm.Attach(ctx, info.Name); err != nil {
				if info.Hook == ebpf.HookLSM {
					slog.Warn("LSM attach failed (subsystem will run degraded)", "program", info.Name, "err", err)
					continue
				}
				return fmt.Errorf("attach %s: %w", info.Name, err)
			}
		}
	}
	return nil
}

// seedRuntimeConfig writes the daemon's tunable detection windows into the
// kernel's pinned sentinel_config ARRAY map (single entry at index 0). Values
// are host byte order to match how the BPF program reads the __u64 fields.
func seedRuntimeConfig(ctx context.Context, inj ebpf.MapInjector, cfg daemon.Config) error {
	val := make([]byte, 16)
	binary.NativeEndian.PutUint64(val[0:8], uint64(cfg.RateWindow.Nanoseconds()))
	binary.NativeEndian.PutUint64(val[8:16], uint64(cfg.BehaviorWindow.Nanoseconds()))
	return inj.ApplyIncremental(ctx, []rules.IR{{
		MapName: "sentinel_config",
		Key:     []byte{0, 0, 0, 0}, // u32 index 0
		Value:   val,
	}})
}

// webUIAddrForLog returns the dashboard address for startup logging, or
// "disabled" when the web UI is turned off.
func webUIAddrForLog(cfg daemon.Config) string {
	if !cfg.WebUIIsEnabled() {
		return "disabled"
	}
	return cfg.WebUIAddr
}

// tailMapForHook returns the pinned PROG_ARRAY name used by the given hook's
// entry program for tail-call dispatch. Empty string means the hook doesn't
// use tail calls.
func tailMapForHook(h ebpf.HookType) string {
	switch h {
	case ebpf.HookXDP:
		return "xdp_progs"
	default:
		return ""
	}
}
