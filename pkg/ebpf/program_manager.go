package ebpf

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"

	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

// ---------------------------------------------------------------------------
// managedProgram — internal state for a single loaded BPF program.
// ---------------------------------------------------------------------------

// managedProgram tracks the full lifecycle state of one eBPF program.
// The ProgramManager maintains a map of these keyed by program name.
type managedProgram struct {
	// info is the original descriptor from the caller.
	info ProgramInfo

	// prog is the loaded BPF program (kernel FD).
	// nil if not loaded.
	prog *ebpf.Program

	// link is the active attachment (XDP, TC, LSM, etc.).
	// nil if loaded but not attached.
	link link.Link

	// loaded is true if the program is in the kernel.
	loaded bool

	// attached is true if the program is hooked to its target.
	attached bool

	// programID is the kernel-assigned ID (from bpf_prog_info).
	programID uint32

	// runCount is cached from the last Status() call.
	runCount uint64

	// runTimeNs is cached from the last Status() call.
	runTimeNs uint64
}

// ---------------------------------------------------------------------------
// tailCallBudget — tracks tail call depth per pipeline.
// ---------------------------------------------------------------------------

// tailCallBudget tracks how many tail call slots are consumed in
// each pipeline. The kernel enforces a maximum of 33 tail calls
// per execution chain; we enforce this in userspace to produce
// clear error messages rather than cryptic kernel rejections.
type tailCallBudget struct {
	mu   sync.RWMutex
	used map[string]int // pipeline name → slots consumed
	max  int            // kernel maximum (typically 33)
}

// newTailCallBudget creates a budget tracker with the given maximum.
func newTailCallBudget(max int) *tailCallBudget {
	return &tailCallBudget{
		used: make(map[string]int),
		max:  max,
	}
}

// allocate reserves a tail call slot for a pipeline. Returns error
// if the budget would be exceeded.
func (b *tailCallBudget) allocate(pipeline string) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	current := b.used[pipeline]
	if current+1 > b.max {
		return fmt.Errorf("tail call budget exceeded for pipeline %q: %d/%d",
			pipeline, current+1, b.max)
	}
	b.used[pipeline] = current + 1
	return nil
}

// release frees a tail call slot.
func (b *tailCallBudget) release(pipeline string) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.used[pipeline] > 0 {
		b.used[pipeline]--
	}
}

// get returns (used, max) for a pipeline.
func (b *tailCallBudget) get(pipeline string) (int, int) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.used[pipeline], b.max
}

// ---------------------------------------------------------------------------
// DefaultProgramManager — concrete ProgramManager implementation.
// ---------------------------------------------------------------------------

// DefaultProgramManager manages the full lifecycle of eBPF programs.
// Implements the ProgramManager interface.
//
// Thread safety: a RWMutex protects the programs map. Individual
// program operations acquire a write lock; status queries use a
// read lock. This allows concurrent status reads while serialising
// load/attach/detach operations.
type DefaultProgramManager struct {
	mu sync.RWMutex

	// programs maps program name → managed state.
	programs map[string]*managedProgram

	// pinPrefix is the root directory for pinned BPF objects.
	// Example: "/sys/fs/bpf/sentinel"
	pinPrefix string

	// objectDir is where compiled CO-RE .o files live.
	// Example: "/opt/sentinel/bpf"
	objectDir string

	// iface is the network interface for XDP/TC attachment.
	iface string

	// budget tracks tail call depth per pipeline.
	budget *tailCallBudget

	// enabledSubsystems controls which programs can be loaded.
	// Programs for disabled subsystems are silently skipped.
	enabledSubsystems map[rules.Subsystem]bool
}

// ProgramManagerConfig holds construction parameters.
type ProgramManagerConfig struct {
	// PinPrefix is the root bpffs directory.
	PinPrefix string

	// ObjectDir is where .o files live.
	ObjectDir string

	// Interface is the NIC name for XDP/TC.
	Interface string

	// MaxTailCalls is the kernel tail call limit (typically 33).
	MaxTailCalls int

	// EnabledSubsystems lists which subsystems are active.
	// Programs for unlisted subsystems are skipped during LoadAll.
	EnabledSubsystems []rules.Subsystem
}

// Validate checks the configuration.
func (c *ProgramManagerConfig) Validate() error {
	if c.PinPrefix == "" {
		return fmt.Errorf("program manager config: pin_prefix is required")
	}
	if c.ObjectDir == "" {
		return fmt.Errorf("program manager config: object_dir is required")
	}
	if c.Interface == "" {
		return fmt.Errorf("program manager config: interface is required")
	}
	if c.MaxTailCalls <= 0 {
		c.MaxTailCalls = 33
	}
	return nil
}

// NewProgramManager creates a program manager with the given configuration.
func NewProgramManager(cfg ProgramManagerConfig) (*DefaultProgramManager, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	enabled := make(map[rules.Subsystem]bool, len(cfg.EnabledSubsystems))
	for _, sub := range cfg.EnabledSubsystems {
		enabled[sub] = true
	}

	// Ensure the pin prefix directory exists
	if err := os.MkdirAll(cfg.PinPrefix, 0700); err != nil {
		return nil, fmt.Errorf("create pin prefix %q: %w", cfg.PinPrefix, err)
	}

	return &DefaultProgramManager{
		programs:          make(map[string]*managedProgram),
		pinPrefix:         cfg.PinPrefix,
		objectDir:         cfg.ObjectDir,
		iface:             cfg.Interface,
		budget:            newTailCallBudget(cfg.MaxTailCalls),
		enabledSubsystems: enabled,
	}, nil
}

// ---------------------------------------------------------------------------
// Load — load a single BPF program into the kernel.
// ---------------------------------------------------------------------------

func (m *DefaultProgramManager) Load(ctx context.Context, info ProgramInfo) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}

	if err := info.Validate(); err != nil {
		return fmt.Errorf("load %q: %w", info.Name, err)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	// Check if already loaded
	if mp, exists := m.programs[info.Name]; exists && mp.loaded {
		return fmt.Errorf("load %q: already loaded (use Replace for updates)", info.Name)
	}

	// Check subsystem is enabled
	if !m.enabledSubsystems[info.Subsystem] {
		return fmt.Errorf("load %q: subsystem %q is disabled", info.Name, info.Subsystem)
	}

	// Check tail call budget if this is a tail call target
	if info.TailCallIndex >= 0 {
		pipeline := string(info.Hook)
		if err := m.budget.allocate(pipeline); err != nil {
			return fmt.Errorf("load %q: %w", info.Name, err)
		}
	}

	// Load the compiled object file
	objPath := filepath.Join(m.objectDir, info.ObjectPath)
	spec, err := ebpf.LoadCollectionSpec(objPath)
	if err != nil {
		if info.TailCallIndex >= 0 {
			m.budget.release(string(info.Hook))
		}
		return fmt.Errorf("load %q: read object %q: %w", info.Name, objPath, err)
	}

	// Set pin path for all maps so they get pinned on load
	for name, mapSpec := range spec.Maps {
		mapSpec.Pinning = ebpf.PinByName
		_ = name
	}

	// Load the collection (programs + maps)
	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{
		Maps: ebpf.MapOptions{
			PinPath: m.pinPrefix,
		},
	})
	if err != nil {
		if info.TailCallIndex >= 0 {
			m.budget.release(string(info.Hook))
		}
		return fmt.Errorf("load %q: load collection: %w", info.Name, err)
	}

	// Find the program in the collection.
	// Convention: the program section name is the function name.
	// bpf2go generates program names matching the C function names.
	prog := m.findProgram(coll, info)
	if prog == nil {
		coll.Close()
		if info.TailCallIndex >= 0 {
			m.budget.release(string(info.Hook))
		}
		return fmt.Errorf("load %q: program not found in collection", info.Name)
	}

	// Detach the program from the collection so we own its lifecycle.
	// We must not close the collection's copy.
	progClone, err := prog.Clone()
	if err != nil {
		coll.Close()
		if info.TailCallIndex >= 0 {
			m.budget.release(string(info.Hook))
		}
		return fmt.Errorf("load %q: clone program: %w", info.Name, err)
	}

	// Pin the program for crash recovery
	pinPath := info.PinnedPath
	if pinPath == "" {
		pinPath = filepath.Join(m.pinPrefix, info.Name)
	}

	// Remove stale pin if it exists
	os.Remove(pinPath)

	if err := progClone.Pin(pinPath); err != nil {
		progClone.Close()
		coll.Close()
		if info.TailCallIndex >= 0 {
			m.budget.release(string(info.Hook))
		}
		return fmt.Errorf("load %q: pin to %q: %w", info.Name, pinPath, err)
	}

	// Get program ID for status tracking
	progInfo, err := progClone.Info()
	var progID uint32
	if err == nil {
		id, ok := progInfo.ID()
		if ok {
			progID = uint32(id)
		}
	}

	// Close the collection (maps are pinned, program is cloned)
	coll.Close()

	// Track the program
	m.programs[info.Name] = &managedProgram{
		info:      info,
		prog:      progClone,
		loaded:    true,
		attached:  false,
		programID: progID,
	}

	return nil
}

// findProgram locates the BPF program in a loaded collection.
// Tries the program name first, then falls back to section-based lookup.
func (m *DefaultProgramManager) findProgram(coll *ebpf.Collection, info ProgramInfo) *ebpf.Program {
	// Try exact name match first
	if prog, ok := coll.Programs[info.Name]; ok {
		return prog
	}

	// If only one program in the collection, use it
	if len(coll.Programs) == 1 {
		for _, prog := range coll.Programs {
			return prog
		}
	}

	return nil
}

// ---------------------------------------------------------------------------
// Attach — hook a loaded program to its kernel target.
// ---------------------------------------------------------------------------

func (m *DefaultProgramManager) Attach(ctx context.Context, name string) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	mp, exists := m.programs[name]
	if !exists {
		return fmt.Errorf("attach %q: program not loaded", name)
	}
	if !mp.loaded {
		return fmt.Errorf("attach %q: program not loaded", name)
	}
	if mp.attached {
		return fmt.Errorf("attach %q: already attached", name)
	}

	l, err := m.attachProgram(mp)
	if err != nil {
		return fmt.Errorf("attach %q: %w", name, err)
	}

	mp.link = l
	mp.attached = true
	return nil
}

// attachProgram routes to the appropriate attachment method based on
// the program's hook type.
func (m *DefaultProgramManager) attachProgram(mp *managedProgram) (link.Link, error) {
	switch mp.info.Hook {
	case HookXDP:
		return m.attachXDP(mp)
	case HookTCIngress:
		return m.attachTC(mp, true)
	case HookTCEgress:
		return m.attachTC(mp, false)
	case HookLSM:
		return m.attachLSM(mp)
	case HookFentry:
		return m.attachFentry(mp)
	case HookTracepoint:
		return m.attachTracepoint(mp)
	default:
		return nil, fmt.Errorf("unsupported hook type %q", mp.info.Hook)
	}
}

// attachXDP attaches a program to a network interface via XDP.
func (m *DefaultProgramManager) attachXDP(mp *managedProgram) (link.Link, error) {
	iface, err := m.resolveInterface(mp.info.AttachTo)
	if err != nil {
		return nil, err
	}

	l, err := link.AttachXDP(link.XDPOptions{
		Program:   mp.prog,
		Interface: iface,
	})
	if err != nil {
		return nil, fmt.Errorf("xdp attach to %q: %w", mp.info.AttachTo, err)
	}
	return l, nil
}

// attachTC attaches a program to the TC ingress or egress hook.
func (m *DefaultProgramManager) attachTC(mp *managedProgram, ingress bool) (link.Link, error) {
	iface, err := m.resolveInterface(mp.info.AttachTo)
	if err != nil {
		return nil, err
	}

	attachType := ebpf.AttachTCXIngress
	if !ingress {
		attachType = ebpf.AttachTCXEgress
	}

	l, err := link.AttachTCX(link.TCXOptions{
		Program:   mp.prog,
		Attach:    attachType,
		Interface: iface,
	})
	if err != nil {
		return nil, fmt.Errorf("tc attach to %q (ingress=%v): %w",
			mp.info.AttachTo, ingress, err)
	}
	return l, nil
}

// attachLSM attaches a program to an LSM hook point.
func (m *DefaultProgramManager) attachLSM(mp *managedProgram) (link.Link, error) {
	// LSM programs are attached via bpf_link. The attach target
	// is specified in the ELF section name (e.g., "lsm/file_open").
	// cilium/ebpf handles this automatically when the program type
	// is LSM and the section matches.
	l, err := link.AttachLSM(link.LSMOptions{
		Program: mp.prog,
	})
	if err != nil {
		return nil, fmt.Errorf("lsm attach %q: %w", mp.info.AttachTo, err)
	}
	return l, nil
}

// attachFentry attaches a program to a kernel function via fentry.
func (m *DefaultProgramManager) attachFentry(mp *managedProgram) (link.Link, error) {
	l, err := link.AttachTracing(link.TracingOptions{
		Program: mp.prog,
	})
	if err != nil {
		return nil, fmt.Errorf("fentry attach %q: %w", mp.info.AttachTo, err)
	}
	return l, nil
}

// attachTracepoint attaches a program to a kernel tracepoint.
func (m *DefaultProgramManager) attachTracepoint(mp *managedProgram) (link.Link, error) {
	// AttachTo format: "category/name" (e.g., "syscalls/sys_enter_openat")
	parts := splitTracepoint(mp.info.AttachTo)
	if parts == nil {
		return nil, fmt.Errorf("invalid tracepoint format %q (expected category/name)",
			mp.info.AttachTo)
	}

	l, err := link.Tracepoint(parts[0], parts[1], mp.prog, nil)
	if err != nil {
		return nil, fmt.Errorf("tracepoint attach %q: %w", mp.info.AttachTo, err)
	}
	return l, nil
}

// resolveInterface converts an interface name to its index.
func (m *DefaultProgramManager) resolveInterface(name string) (int, error) {
	if name == "" {
		name = m.iface
	}

	iface, err := net_InterfaceByName(name)
	if err != nil {
		return 0, fmt.Errorf("resolve interface %q: %w", name, err)
	}
	return iface.Index, nil
}

// splitTracepoint splits "category/name" into ["category", "name"].
func splitTracepoint(s string) []string {
	for i := 0; i < len(s); i++ {
		if s[i] == '/' {
			if i > 0 && i < len(s)-1 {
				return []string{s[:i], s[i+1:]}
			}
			return nil
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Detach — remove a program's hook, keep it loaded and pinned.
// ---------------------------------------------------------------------------

func (m *DefaultProgramManager) Detach(ctx context.Context, name string) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	mp, exists := m.programs[name]
	if !exists {
		return fmt.Errorf("detach %q: program not found", name)
	}
	if !mp.attached {
		return nil // Already detached, idempotent
	}

	if err := m.detachProgram(mp); err != nil {
		return fmt.Errorf("detach %q: %w", name, err)
	}

	return nil
}

// detachProgram closes the link and updates state.
func (m *DefaultProgramManager) detachProgram(mp *managedProgram) error {
	if mp.link != nil {
		if err := mp.link.Close(); err != nil {
			return err
		}
		mp.link = nil
	}
	mp.attached = false
	return nil
}

// ---------------------------------------------------------------------------
// Replace — atomically swap a running program with a new version.
// ---------------------------------------------------------------------------

func (m *DefaultProgramManager) Replace(ctx context.Context, info ProgramInfo) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}

	if err := info.Validate(); err != nil {
		return fmt.Errorf("replace %q: %w", info.Name, err)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	old, exists := m.programs[info.Name]
	if !exists || !old.loaded {
		return fmt.Errorf("replace %q: program not loaded (use Load first)", info.Name)
	}

	// Load the new version
	objPath := filepath.Join(m.objectDir, info.ObjectPath)
	spec, err := ebpf.LoadCollectionSpec(objPath)
	if err != nil {
		return fmt.Errorf("replace %q: read object %q: %w", info.Name, objPath, err)
	}

	for _, mapSpec := range spec.Maps {
		mapSpec.Pinning = ebpf.PinByName
	}

	coll, err := ebpf.NewCollectionWithOptions(spec, ebpf.CollectionOptions{
		Maps: ebpf.MapOptions{
			PinPath: m.pinPrefix,
		},
	})
	if err != nil {
		return fmt.Errorf("replace %q: load collection: %w", info.Name, err)
	}

	newProg := m.findProgram(coll, info)
	if newProg == nil {
		coll.Close()
		return fmt.Errorf("replace %q: program not found in new collection", info.Name)
	}

	newProgClone, err := newProg.Clone()
	if err != nil {
		coll.Close()
		return fmt.Errorf("replace %q: clone program: %w", info.Name, err)
	}
	coll.Close()

	// Capture the pre-swap info so the rollback path can restore the
	// original ProgramInfo when the new program fails to attach. The
	// previous version overwrote old.info with the new info on the
	// failure path, leaving the manager describing the new program even
	// after rolling the kernel state back to the old one — every later
	// Replace/Snapshot would then disagree with the kernel.
	originalInfo := old.info

	// If attached, try atomic replacement via link.Update
	if old.attached && old.link != nil {
		if err := old.link.Update(newProgClone); err != nil {
			// Link.Update not supported for this hook type.
			// Fall back to detach + re-attach (brief gap).
			if detachErr := m.detachProgram(old); detachErr != nil {
				newProgClone.Close()
				return fmt.Errorf("replace %q: detach old: %w", info.Name, detachErr)
			}

			// Swap program reference
			oldProg := old.prog
			old.prog = newProgClone
			old.info = info

			// Re-attach with new program
			l, attachErr := m.attachProgram(old)
			if attachErr != nil {
				// Restore old program and original info, then re-attach.
				old.prog = oldProg
				old.info = originalInfo
				newProgClone.Close()
				// Best effort: try to re-attach old
				if l2, err2 := m.attachProgram(old); err2 == nil {
					old.link = l2
					old.attached = true
				}
				return fmt.Errorf("replace %q: attach new: %w", info.Name, attachErr)
			}

			old.link = l
			old.attached = true
			oldProg.Close()
		} else {
			// Atomic replacement succeeded via link.Update
			oldProg := old.prog
			old.prog = newProgClone
			old.info = info
			oldProg.Close()
		}
	} else {
		// Not attached — just swap the program reference
		oldProg := old.prog
		old.prog = newProgClone
		old.info = info
		if oldProg != nil {
			oldProg.Close()
		}
	}

	// Update pin
	pinPath := info.PinnedPath
	if pinPath == "" {
		pinPath = filepath.Join(m.pinPrefix, info.Name)
	}
	os.Remove(pinPath)
	if err := old.prog.Pin(pinPath); err != nil {
		// Non-fatal — program is loaded and attached, pin is just for recovery
		_ = err
	}

	// Update program ID
	if progInfo, err := old.prog.Info(); err == nil {
		if id, ok := progInfo.ID(); ok {
			old.programID = uint32(id)
		}
	}

	return nil
}

// ---------------------------------------------------------------------------
// Unload — fully remove a program (detach + unpin + close).
// ---------------------------------------------------------------------------

func (m *DefaultProgramManager) Unload(ctx context.Context, name string) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	mp, exists := m.programs[name]
	if !exists {
		return nil // Idempotent
	}

	// Detach if attached
	if mp.attached {
		if err := m.detachProgram(mp); err != nil {
			// Continue cleanup despite detach error
			_ = err
		}
	}

	// Release tail call budget
	if mp.info.TailCallIndex >= 0 {
		m.budget.release(string(mp.info.Hook))
	}

	// Unpin
	pinPath := mp.info.PinnedPath
	if pinPath == "" {
		pinPath = filepath.Join(m.pinPrefix, mp.info.Name)
	}
	os.Remove(pinPath)

	// Close program FD
	if mp.prog != nil {
		mp.prog.Close()
		mp.prog = nil
	}

	// Remove from tracking
	delete(m.programs, name)

	return nil
}

// ---------------------------------------------------------------------------
// Batch operations
// ---------------------------------------------------------------------------

func (m *DefaultProgramManager) LoadAll(ctx context.Context, programs []ProgramInfo) ([]string, error) {
	var loaded []string
	for _, info := range programs {
		if !m.enabledSubsystems[info.Subsystem] {
			continue
		}
		if err := m.Load(ctx, info); err != nil {
			return loaded, fmt.Errorf("LoadAll: %w", err)
		}
		loaded = append(loaded, info.Name)
	}
	return loaded, nil
}

func (m *DefaultProgramManager) AttachAll(ctx context.Context) ([]string, error) {
	m.mu.RLock()
	var names []string
	for name, mp := range m.programs {
		if mp.loaded && !mp.attached {
			names = append(names, name)
		}
	}
	m.mu.RUnlock()

	var attached []string
	for _, name := range names {
		if err := m.Attach(ctx, name); err != nil {
			return attached, fmt.Errorf("AttachAll: %w", err)
		}
		attached = append(attached, name)
	}
	return attached, nil
}

func (m *DefaultProgramManager) DetachAll(ctx context.Context) []error {
	m.mu.RLock()
	var names []string
	for name, mp := range m.programs {
		if mp.attached {
			names = append(names, name)
		}
	}
	m.mu.RUnlock()

	var errs []error
	for _, name := range names {
		if err := m.Detach(ctx, name); err != nil {
			errs = append(errs, err)
		}
	}
	return errs
}

// ---------------------------------------------------------------------------
// Crash recovery
// ---------------------------------------------------------------------------

func (m *DefaultProgramManager) Reclaim(ctx context.Context) ([]ProgramInfo, []error) {
	entries, err := os.ReadDir(m.pinPrefix)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, []error{fmt.Errorf("reclaim: read pin dir: %w", err)}
	}

	var reclaimed []ProgramInfo
	var errs []error

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		pinPath := filepath.Join(m.pinPrefix, entry.Name())

		prog, err := ebpf.LoadPinnedProgram(pinPath, nil)
		if err != nil {
			// Not a program pin (might be a map pin) — skip silently.
			continue
		}

		var progID uint32
		if info, err := prog.Info(); err == nil {
			if id, ok := info.ID(); ok {
				progID = uint32(id)
			}
		}

		pi := ProgramInfo{
			Name:       entry.Name(),
			PinnedPath: pinPath,
		}

		m.mu.Lock()
		m.programs[entry.Name()] = &managedProgram{
			info:      pi,
			prog:      prog,
			loaded:    true,
			attached:  false,
			programID: progID,
		}
		m.mu.Unlock()

		reclaimed = append(reclaimed, pi)
	}

	return reclaimed, errs
}

// ---------------------------------------------------------------------------
// Observability
// ---------------------------------------------------------------------------

func (m *DefaultProgramManager) Status(ctx context.Context, name string) (ProgramStatus, error) {
	m.mu.RLock()
	mp, exists := m.programs[name]
	m.mu.RUnlock()

	if !exists {
		return ProgramStatus{}, fmt.Errorf("status %q: program not found", name)
	}

	status := ProgramStatus{
		Info:      mp.info,
		Loaded:    mp.loaded,
		Attached:  mp.attached,
		ProgramID: mp.programID,
	}

	if mp.prog != nil {
		if stats, err := mp.prog.Stats(); err == nil {
			status.RunCount = stats.RunCount
			status.RunTimeNs = uint64(stats.Runtime)
		}
	}

	return status, nil
}

func (m *DefaultProgramManager) StatusAll(ctx context.Context) ([]ProgramStatus, error) {
	m.mu.RLock()
	names := make([]string, 0, len(m.programs))
	for name := range m.programs {
		names = append(names, name)
	}
	m.mu.RUnlock()

	statuses := make([]ProgramStatus, 0, len(names))
	for _, name := range names {
		s, err := m.Status(ctx, name)
		if err != nil {
			continue
		}
		statuses = append(statuses, s)
	}
	return statuses, nil
}

func (m *DefaultProgramManager) TailCallBudget(_ context.Context, pipeline string) (int, int, error) {
	used, max := m.budget.get(pipeline)
	return used, max, nil
}

// ---------------------------------------------------------------------------
// RegisterTailCall — populate a pinned PROG_ARRAY slot with a program FD.
// ---------------------------------------------------------------------------

func (m *DefaultProgramManager) RegisterTailCall(ctx context.Context, mapName, programName string, index uint32) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}

	m.mu.RLock()
	mp, exists := m.programs[programName]
	m.mu.RUnlock()
	if !exists || !mp.loaded || mp.prog == nil {
		return fmt.Errorf("register tail call: program %q is not loaded", programName)
	}

	// Open the pinned PROG_ARRAY map.
	mapPath := filepath.Join(m.pinPrefix, mapName)
	pm, err := ebpf.LoadPinnedMap(mapPath, nil)
	if err != nil {
		return fmt.Errorf("register tail call: open pinned map %q: %w", mapPath, err)
	}
	defer pm.Close()

	if pm.Type() != ebpf.ProgramArray {
		return fmt.Errorf("register tail call: map %q is not PROG_ARRAY (got %s)", mapName, pm.Type())
	}

	// PROG_ARRAY.Put takes the program FD as the value. cilium/ebpf accepts
	// a *Program directly and extracts the FD internally.
	if err := pm.Put(index, mp.prog); err != nil {
		return fmt.Errorf("register tail call: write %q[%d]=%q: %w", mapName, index, programName, err)
	}
	return nil
}

// ---------------------------------------------------------------------------
// net_InterfaceByName — thin wrapper to avoid importing "net" at package
// level (which can cause issues in BPF-focused packages on some platforms).
// ---------------------------------------------------------------------------

type netInterface struct {
	Index int
	Name  string
}

func net_InterfaceByName(name string) (*netInterface, error) {
	// Use os to read /sys/class/net/<name>/ifindex
	indexPath := filepath.Join("/sys/class/net", name, "ifindex")
	data, err := os.ReadFile(indexPath)
	if err != nil {
		return nil, fmt.Errorf("interface %q not found: %w", name, err)
	}

	var index int
	if _, err := fmt.Sscanf(string(data), "%d", &index); err != nil {
		return nil, fmt.Errorf("parse ifindex for %q: %w", name, err)
	}

	return &netInterface{Index: index, Name: name}, nil
}
