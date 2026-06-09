//go:build kernel_test
// +build kernel_test

// Kernel integration tests.
//
// These require:
//   - A real Linux kernel (>= 5.11 recommended)
//   - Root (or CAP_BPF + CAP_NET_ADMIN + CAP_PERFMON)
//   - bpffs mounted at /sys/fs/bpf
//   - Compiled BPF objects from `make generate`
//
// Run with:
//
//	sudo go test -tags=kernel_test -v ./pkg/ebpf/...
//
// They are gated behind a build tag so `go test ./...` stays portable.
package ebpf

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"

	ciliumebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/rlimit"

	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

func init() {
	// Older kernels (< 5.11) need RLIMIT_MEMLOCK raised before BPF loads.
	_ = rlimit.RemoveMemlock()
}

// TestKernelLoadsAllCompiledBPFObjects loads every .o produced by
// `go generate` into the running kernel without attaching. This catches
// CO-RE relocation failures, verifier rejections, and map-spec bugs that
// no amount of userspace testing can reveal.
func TestKernelLoadsAllCompiledBPFObjects(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("kernel test needs root")
	}

	repoRoot := findRepoRoot(t)
	pkgDir := filepath.Join(repoRoot, "pkg", "ebpf")

	objects := []string{
		"xdp_bpfel.o",
		"tc_bpfel.o",
		"lsmfs_bpfel.o",
		"lsmproc_bpfel.o",
	}

	for _, name := range objects {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(pkgDir, name)
			if _, err := os.Stat(path); err != nil {
				t.Skipf("object %s missing — run `make generate` first", name)
			}

			spec, err := ciliumebpf.LoadCollectionSpec(path)
			if err != nil {
				t.Fatalf("LoadCollectionSpec(%s): %v", name, err)
			}

			// The .o files use LIBBPF_PIN_BY_NAME on shared maps
			// (rb_network, drops_*, etc.). cilium/ebpf needs a PinPath to
			// resolve those — use a temp bpffs dir scoped to this subtest.
			pinDir, err := os.MkdirTemp("/sys/fs/bpf", "sentinel-load-")
			if err != nil {
				t.Fatalf("mkdir bpffs: %v", err)
			}
			defer os.RemoveAll(pinDir)

			coll, err := ciliumebpf.NewCollectionWithOptions(spec, ciliumebpf.CollectionOptions{
				Maps: ciliumebpf.MapOptions{PinPath: pinDir},
			})
			if err != nil {
				// LSM programs may legitimately fail on kernels without
				// CONFIG_BPF_LSM or without "bpf" in the lsm= boot param.
				if name == "lsmfs_bpfel.o" || name == "lsmproc_bpfel.o" {
					t.Skipf("LSM program load failed (BPF LSM may be disabled): %v", err)
				}
				t.Fatalf("NewCollection(%s): %v", name, err)
			}
			defer coll.Close()

			if len(coll.Programs) == 0 {
				t.Errorf("%s: collection has no programs", name)
			}
			t.Logf("loaded %s: %d programs, %d maps", name, len(coll.Programs), len(coll.Maps))
		})
	}
}

// TestKernelMapInjectorRoundTrip exercises ApplyIncremental, Snapshot, and
// Delete against a real pinned hash map.
func TestKernelMapInjectorRoundTrip(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("kernel test needs root")
	}
	if _, err := os.Stat("/sys/fs/bpf"); err != nil {
		t.Skipf("bpffs not mounted: %v", err)
	}

	pinDir, err := os.MkdirTemp("/sys/fs/bpf", "sentinel-test-")
	if err != nil {
		t.Fatalf("mkdir under bpffs: %v", err)
	}
	defer os.RemoveAll(pinDir)

	mapName := "test_blocklist"
	mapPath := filepath.Join(pinDir, mapName)

	m, err := ciliumebpf.NewMap(&ciliumebpf.MapSpec{
		Name:       mapName,
		Type:       ciliumebpf.Hash,
		KeySize:    4,
		ValueSize:  4,
		MaxEntries: 16,
	})
	if err != nil {
		t.Fatalf("NewMap: %v", err)
	}
	if err := m.Pin(mapPath); err != nil {
		m.Close()
		t.Fatalf("Pin: %v", err)
	}
	m.Close()

	inj, err := NewMapInjector(pinDir)
	if err != nil {
		t.Fatalf("NewMapInjector: %v", err)
	}
	defer inj.Close()

	ctx := context.Background()

	irs := []rules.IR{
		{MapName: mapName, Key: []byte{10, 0, 0, 1}, Value: []byte{1, 0, 0, 0}, SourceRuleID: "r1"},
		{MapName: mapName, Key: []byte{10, 0, 0, 2}, Value: []byte{1, 0, 0, 0}, SourceRuleID: "r2"},
	}
	if err := inj.ApplyIncremental(ctx, irs); err != nil {
		t.Fatalf("ApplyIncremental: %v", err)
	}

	snap, err := inj.Snapshot(ctx, mapName)
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if len(snap) != 2 {
		t.Errorf("Snapshot returned %d entries, want 2", len(snap))
	}

	if err := inj.Delete(ctx, mapName, [][]byte{{10, 0, 0, 1}}); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	snap, err = inj.Snapshot(ctx, mapName)
	if err != nil {
		t.Fatalf("Snapshot after delete: %v", err)
	}
	if len(snap) != 1 {
		t.Errorf("after delete: Snapshot returned %d, want 1", len(snap))
	}

	if err := inj.Delete(ctx, mapName, [][]byte{{99, 99, 99, 99}}); err != nil {
		t.Errorf("Delete missing key should be idempotent, got: %v", err)
	}
}

// TestKernelProgramManagerReclaim pins a real BPF program via cilium/ebpf
// directly, then verifies ProgramManager.Reclaim discovers and adopts it.
// This exercises the crash-recovery path without needing an ELF on disk.
func TestKernelProgramManagerReclaim(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("kernel test needs root")
	}
	if _, err := os.Stat("/sys/fs/bpf"); err != nil {
		t.Skipf("bpffs not mounted: %v", err)
	}

	pinDir, err := os.MkdirTemp("/sys/fs/bpf", "sentinel-reclaim-")
	if err != nil {
		t.Fatalf("mkdir bpffs: %v", err)
	}
	defer os.RemoveAll(pinDir)

	// Pin a minimal tracepoint program — represents a survivor from a
	// previous daemon instance.
	prog, err := ciliumebpf.NewProgram(&ciliumebpf.ProgramSpec{
		Name:    "tp_survivor",
		Type:    ciliumebpf.TracePoint,
		License: "Dual MIT/GPL",
		Instructions: asm.Instructions{
			asm.Mov.Imm(asm.R0, 0),
			asm.Return(),
		},
	})
	if err != nil {
		t.Fatalf("NewProgram: %v", err)
	}
	pinPath := filepath.Join(pinDir, "tp_survivor")
	if err := prog.Pin(pinPath); err != nil {
		prog.Close()
		t.Fatalf("Pin: %v", err)
	}
	prog.Close() // pin keeps it alive

	pm, err := NewProgramManager(ProgramManagerConfig{
		PinPrefix:         pinDir,
		ObjectDir:         t.TempDir(),
		Interface:         "lo",
		MaxTailCalls:      33,
		EnabledSubsystems: []rules.Subsystem{rules.SubsystemProcess},
	})
	if err != nil {
		t.Fatalf("NewProgramManager: %v", err)
	}

	reclaimed, errs := pm.Reclaim(context.Background())
	if len(errs) > 0 {
		t.Errorf("Reclaim returned errors: %v", errs)
	}
	if len(reclaimed) != 1 {
		t.Fatalf("Reclaim returned %d programs, want 1", len(reclaimed))
	}
	if reclaimed[0].Name != "tp_survivor" {
		t.Errorf("reclaimed program name: got %q, want tp_survivor", reclaimed[0].Name)
	}
	t.Logf("reclaimed program: name=%s pin=%s", reclaimed[0].Name, reclaimed[0].PinnedPath)
}

// TestKernelProgramManagerLoadXDPThroughOurWrapper exercises the full
// DefaultProgramManager.Load → Attach → Detach → Unload lifecycle against
// one of the real compiled .o files. This is the path the daemon actually
// uses at startup, so it deserves direct coverage.
func TestKernelProgramManagerLoadXDPThroughOurWrapper(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("kernel test needs root")
	}
	if _, err := os.Stat("/sys/fs/bpf"); err != nil {
		t.Skipf("bpffs not mounted: %v", err)
	}

	repoRoot := findRepoRoot(t)
	pkgDir := filepath.Join(repoRoot, "pkg", "ebpf")
	if _, err := os.Stat(filepath.Join(pkgDir, "xdp_bpfel.o")); err != nil {
		t.Skip("xdp_bpfel.o missing — run `make generate` first")
	}

	pinDir, err := os.MkdirTemp("/sys/fs/bpf", "sentinel-pm-")
	if err != nil {
		t.Fatalf("mkdir bpffs: %v", err)
	}
	defer os.RemoveAll(pinDir)

	pm, err := NewProgramManager(ProgramManagerConfig{
		PinPrefix:         pinDir,
		ObjectDir:         pkgDir,
		Interface:         "lo",
		MaxTailCalls:      33,
		EnabledSubsystems: []rules.Subsystem{rules.SubsystemNetwork},
	})
	if err != nil {
		t.Fatalf("NewProgramManager: %v", err)
	}

	info := ProgramInfo{
		Name:          "xdp_root",
		ObjectPath:    "xdp_bpfel.o",
		Hook:          HookXDP,
		AttachTo:      "lo",
		PinnedPath:    filepath.Join(pinDir, "xdp_root"),
		TailCallIndex: -1,
		Subsystem:     rules.SubsystemNetwork,
	}
	ctx := context.Background()

	if err := pm.Load(ctx, info); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if _, err := os.Stat(info.PinnedPath); err != nil {
		t.Errorf("pin not created: %v", err)
	}
	if err := pm.Attach(ctx, info.Name); err != nil {
		t.Fatalf("Attach: %v", err)
	}

	status, err := pm.Status(ctx, info.Name)
	if err != nil {
		t.Errorf("Status: %v", err)
	}
	if !status.Healthy() {
		t.Errorf("status: %+v (expected Healthy)", status)
	}

	statuses, err := pm.StatusAll(ctx)
	if err != nil {
		t.Errorf("StatusAll: %v", err)
	}
	if len(statuses) == 0 {
		t.Error("StatusAll returned no entries")
	}

	if err := pm.Detach(ctx, info.Name); err != nil {
		t.Errorf("Detach: %v", err)
	}
	if err := pm.Unload(ctx, info.Name); err != nil {
		t.Errorf("Unload: %v", err)
	}
	if _, err := os.Stat(info.PinnedPath); !os.IsNotExist(err) {
		t.Errorf("pin not removed after Unload: %v", err)
	}
}

// TestKernelRingBufStreamerLifecycle creates a real ring buffer map, pins
// it, then exercises NewRingBufStreamer → Subscribe → Close.
func TestKernelRingBufStreamerLifecycle(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("kernel test needs root")
	}
	if _, err := os.Stat("/sys/fs/bpf"); err != nil {
		t.Skipf("bpffs not mounted: %v", err)
	}

	pinDir, err := os.MkdirTemp("/sys/fs/bpf", "sentinel-rb-")
	if err != nil {
		t.Fatalf("mkdir bpffs: %v", err)
	}
	defer os.RemoveAll(pinDir)

	// The streamer expects rb_<subsystem> per enabled subsystem.
	rb, err := ciliumebpf.NewMap(&ciliumebpf.MapSpec{
		Name:       "rb_network",
		Type:       ciliumebpf.RingBuf,
		MaxEntries: 4096,
	})
	if err != nil {
		t.Fatalf("NewMap ringbuf: %v", err)
	}
	if err := rb.Pin(filepath.Join(pinDir, "rb_network")); err != nil {
		rb.Close()
		t.Fatalf("pin ringbuf: %v", err)
	}
	rb.Close()

	streamer, err := NewRingBufStreamer(pinDir, []rules.Subsystem{rules.SubsystemNetwork})
	if err != nil {
		t.Fatalf("NewRingBufStreamer: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	ch, err := streamer.Subscribe(ctx, rules.SubsystemNetwork)
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	if ch == nil {
		t.Fatal("Subscribe returned nil channel")
	}

	// Verify ActiveSubscribers count.
	if got := streamer.ActiveSubscribers(ctx)[rules.SubsystemNetwork]; got != 1 {
		t.Errorf("ActiveSubscribers: got %d, want 1", got)
	}

	// DroppedCount with no drop map present returns 0 + nil.
	if n, err := streamer.DroppedCount(ctx, rules.SubsystemNetwork); err != nil || n != 0 {
		t.Errorf("DroppedCount: got (%d, %v), want (0, nil)", n, err)
	}

	cancel()
	if err := streamer.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
}

// TestKernelRingBufStreamerMissingPin exercises the error path in
// NewRingBufStreamer when no pinned ringbuf exists.
func TestKernelRingBufStreamerMissingPin(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("kernel test needs root")
	}
	if _, err := os.Stat("/sys/fs/bpf"); err != nil {
		t.Skipf("bpffs not mounted: %v", err)
	}

	pinDir, _ := os.MkdirTemp("/sys/fs/bpf", "sentinel-rb-miss-")
	defer os.RemoveAll(pinDir)

	_, err := NewRingBufStreamer(pinDir, []rules.Subsystem{rules.SubsystemNetwork})
	if err == nil {
		t.Error("expected error when ring buffer pin is missing")
	}
}

// TestKernelRegisterTailCall verifies that we can load two BPF programs and
// register one as a tail-call target of the other via a pinned PROG_ARRAY.
// This is the path that was missing in production: without it, xdp_root's
// bpf_tail_call would dispatch to an empty slot and fall through.
func TestKernelRegisterTailCall(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("kernel test needs root")
	}
	if _, err := os.Stat("/sys/fs/bpf"); err != nil {
		t.Skipf("bpffs not mounted: %v", err)
	}

	repoRoot := findRepoRoot(t)
	pkgDir := filepath.Join(repoRoot, "pkg", "ebpf")
	if _, err := os.Stat(filepath.Join(pkgDir, "xdp_bpfel.o")); err != nil {
		t.Skip("xdp_bpfel.o missing — run `make generate` first")
	}

	pinDir, err := os.MkdirTemp("/sys/fs/bpf", "sentinel-tc-")
	if err != nil {
		t.Fatalf("mkdir bpffs: %v", err)
	}
	defer os.RemoveAll(pinDir)

	pm, err := NewProgramManager(ProgramManagerConfig{
		PinPrefix:         pinDir,
		ObjectDir:         pkgDir,
		Interface:         "lo",
		MaxTailCalls:      33,
		EnabledSubsystems: []rules.Subsystem{rules.SubsystemNetwork},
	})
	if err != nil {
		t.Fatalf("NewProgramManager: %v", err)
	}
	ctx := context.Background()

	// Loading xdp_root pins xdp_progs (the PROG_ARRAY) alongside the other
	// maps in xdp_pipeline.c.
	rootInfo := ProgramInfo{
		Name: "xdp_root", ObjectPath: "xdp_bpfel.o", Hook: HookXDP,
		AttachTo: "lo", PinnedPath: filepath.Join(pinDir, "xdp_root"),
		TailCallIndex: -1, Subsystem: rules.SubsystemNetwork,
	}
	if err := pm.Load(ctx, rootInfo); err != nil {
		t.Fatalf("Load xdp_root: %v", err)
	}

	// Load xdp_blocklist so we can register it as a tail target.
	blockInfo := ProgramInfo{
		Name: "xdp_blocklist", ObjectPath: "xdp_bpfel.o", Hook: HookXDP,
		AttachTo: "lo", PinnedPath: filepath.Join(pinDir, "xdp_blocklist"),
		TailCallIndex: 1, Subsystem: rules.SubsystemNetwork,
	}
	if err := pm.Load(ctx, blockInfo); err != nil {
		t.Fatalf("Load xdp_blocklist: %v", err)
	}

	// The actual fix under test: write into xdp_progs[1] = xdp_blocklist FD.
	if err := pm.RegisterTailCall(ctx, "xdp_progs", "xdp_blocklist", 1); err != nil {
		t.Fatalf("RegisterTailCall: %v", err)
	}

	// Verify the entry exists by reading it back via cilium/ebpf.
	progArr, err := ciliumebpf.LoadPinnedMap(filepath.Join(pinDir, "xdp_progs"), nil)
	if err != nil {
		t.Fatalf("open xdp_progs: %v", err)
	}
	defer progArr.Close()

	if progArr.Type() != ciliumebpf.ProgramArray {
		t.Errorf("expected ProgramArray, got %s", progArr.Type())
	}

	// PROG_ARRAY Lookup returns the program ID for the slot — non-zero
	// means populated. (We can't easily cross-check the ID without keeping
	// a reference to the loaded program's ID.)
	var slot uint32
	key := uint32(1)
	if err := progArr.Lookup(&key, &slot); err != nil {
		t.Errorf("lookup xdp_progs[1]: %v", err)
	}
	if slot == 0 {
		t.Errorf("xdp_progs[1] is empty after RegisterTailCall")
	}
}

// TestKernelRegisterTailCallRejectsUnknownProgram covers the error branch.
func TestKernelRegisterTailCallRejectsUnknownProgram(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("kernel test needs root")
	}
	pm, _ := NewProgramManager(ProgramManagerConfig{
		PinPrefix:         t.TempDir(),
		ObjectDir:         t.TempDir(),
		Interface:         "lo",
		MaxTailCalls:      33,
		EnabledSubsystems: []rules.Subsystem{rules.SubsystemNetwork},
	})
	err := pm.RegisterTailCall(context.Background(), "xdp_progs", "no_such_program", 0)
	if err == nil {
		t.Error("expected error for unknown program")
	}
}

// TestKernelRuntimeBlocklistPinnedByXDPLoad confirms that loading
// xdp_pipeline.o pins the net_runtime_blocklist map (declared in
// xdp_pipeline.c with LIBBPF_PIN_BY_NAME). The remediator depends on
// this map existing to enforce ActionBlockSource.
func TestKernelRuntimeBlocklistPinnedByXDPLoad(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("kernel test needs root")
	}
	if _, err := os.Stat("/sys/fs/bpf"); err != nil {
		t.Skipf("bpffs not mounted: %v", err)
	}

	repoRoot := findRepoRoot(t)
	pkgDir := filepath.Join(repoRoot, "pkg", "ebpf")
	if _, err := os.Stat(filepath.Join(pkgDir, "xdp_bpfel.o")); err != nil {
		t.Skip("xdp_bpfel.o missing — run `make generate` first")
	}

	pinDir, err := os.MkdirTemp("/sys/fs/bpf", "sentinel-rtbl-")
	if err != nil {
		t.Fatalf("mkdir bpffs: %v", err)
	}
	defer os.RemoveAll(pinDir)

	spec, err := ciliumebpf.LoadCollectionSpec(filepath.Join(pkgDir, "xdp_bpfel.o"))
	if err != nil {
		t.Fatalf("LoadCollectionSpec: %v", err)
	}
	coll, err := ciliumebpf.NewCollectionWithOptions(spec, ciliumebpf.CollectionOptions{
		Maps: ciliumebpf.MapOptions{PinPath: pinDir},
	})
	if err != nil {
		t.Fatalf("NewCollection: %v", err)
	}
	defer coll.Close()

	// The map MUST exist under the pin dir.
	if _, err := os.Stat(filepath.Join(pinDir, "net_runtime_blocklist")); err != nil {
		t.Fatalf("net_runtime_blocklist not pinned by Load: %v", err)
	}

	// Write a value through the daemon's MapInjector — the same path the
	// remediator takes in production. 10.0.0.1 in network byte order.
	inj, err := NewMapInjector(pinDir)
	if err != nil {
		t.Fatalf("NewMapInjector: %v", err)
	}
	defer inj.Close()

	srcIP := []byte{10, 0, 0, 1}
	if err := inj.ApplyIncremental(context.Background(), []rules.IR{{
		MapName: "net_runtime_blocklist",
		Key:     srcIP,
		Value:   []byte{1},
	}}); err != nil {
		t.Fatalf("ApplyIncremental into runtime blocklist: %v", err)
	}

	// Verify the kernel sees it.
	m, err := ciliumebpf.LoadPinnedMap(filepath.Join(pinDir, "net_runtime_blocklist"), nil)
	if err != nil {
		t.Fatalf("re-open pinned blocklist: %v", err)
	}
	defer m.Close()
	var val uint8
	if err := m.Lookup(srcIP, &val); err != nil {
		t.Fatalf("Lookup 10.0.0.1 in blocklist: %v", err)
	}
	if val != 1 {
		t.Errorf("value: got %d, want 1", val)
	}
}

// TestKernelMapInjectorConcurrentFirstOpen hammers openMap from N
// goroutines simultaneously on a never-before-opened map. Before
// the F-002 fix, two racers could both call LoadPinnedMap, double-
// load the same pinned object, and the older instance's GC finalizer
// would eventually close the kernel FD — invalidating any in-flight
// operation that still held the older *Map pointer.
//
// The fix is double-checked locking: re-check the cache under the
// write lock and skip LoadPinnedMap if another goroutine already
// populated it. This test exercises the path and asserts that
// operations after the storm still succeed (which would not be the
// case if a finalizer closed a live FD).
func TestKernelMapInjectorConcurrentFirstOpen(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("kernel test needs root")
	}
	if _, err := os.Stat("/sys/fs/bpf"); err != nil {
		t.Skipf("bpffs not mounted: %v", err)
	}

	pinDir, err := os.MkdirTemp("/sys/fs/bpf", "sentinel-race-")
	if err != nil {
		t.Fatalf("mkdir bpffs: %v", err)
	}
	defer os.RemoveAll(pinDir)

	mapName := "concurrent_open_test"
	mapPath := filepath.Join(pinDir, mapName)
	m, err := ciliumebpf.NewMap(&ciliumebpf.MapSpec{
		Name: mapName, Type: ciliumebpf.Hash,
		KeySize: 4, ValueSize: 4, MaxEntries: 64,
	})
	if err != nil {
		t.Fatalf("NewMap: %v", err)
	}
	if err := m.Pin(mapPath); err != nil {
		m.Close()
		t.Fatalf("Pin: %v", err)
	}
	m.Close()

	inj, err := NewMapInjector(pinDir)
	if err != nil {
		t.Fatalf("NewMapInjector: %v", err)
	}
	defer inj.Close()

	const N = 32
	ctx := context.Background()
	start := make(chan struct{})
	errs := make(chan error, N)
	var wg sync.WaitGroup
	wg.Add(N)
	for i := 0; i < N; i++ {
		i := i
		go func() {
			defer wg.Done()
			<-start
			ir := rules.IR{
				MapName: mapName,
				Key:     []byte{byte(i), 0, 0, 0},
				Value:   []byte{1, 0, 0, 0},
			}
			if err := inj.ApplyIncremental(ctx, []rules.IR{ir}); err != nil {
				errs <- err
			}
		}()
	}
	close(start)
	wg.Wait()
	close(errs)

	for e := range errs {
		t.Errorf("concurrent ApplyIncremental: %v", e)
	}

	// After the storm: every key should be present, AND a follow-up
	// operation must still succeed (proves the cached FD is still alive
	// rather than orphaned-and-finalized).
	snap, err := inj.Snapshot(ctx, mapName)
	if err != nil {
		t.Fatalf("Snapshot after storm: %v", err)
	}
	if len(snap) != N {
		t.Errorf("entries after storm: got %d, want %d", len(snap), N)
	}
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// findRepoRoot walks up from the test's working directory until go.mod.
func findRepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("repo root (go.mod) not found")
		}
		dir = parent
	}
}
