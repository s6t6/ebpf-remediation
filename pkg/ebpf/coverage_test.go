package ebpf

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"testing"
	"time"

	ciliumebpf "github.com/cilium/ebpf"

	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

// ===========================================================================
// programs.go — DefaultPrograms / ProgramSet.Flatten
// ===========================================================================

func TestDefaultProgramsEmpty(t *testing.T) {
	if got := DefaultPrograms(nil, "eth0", "/sys/fs/bpf/sentinel"); len(got) != 0 {
		t.Errorf("no subsystems → 0 sets, got %d", len(got))
	}
}

func TestDefaultProgramsNetworkOnly(t *testing.T) {
	sets := DefaultPrograms([]rules.Subsystem{rules.SubsystemNetwork}, "eth0", "/p")
	if len(sets) != 2 {
		t.Fatalf("network subsystem → 2 sets (XDP + TC), got %d", len(sets))
	}
	// First set is XDP with 4 tail-call targets:
	// blocklist, rate_limiter, portscan, synflood.
	if sets[0].Entry.Name != "xdp_root" {
		t.Errorf("XDP entry: got %q", sets[0].Entry.Name)
	}
	if len(sets[0].TailCallTargets) != 4 {
		t.Errorf("xdp tail-call targets: got %d, want 4", len(sets[0].TailCallTargets))
	}
	// Second set is TC.
	if sets[1].Entry.Name != "tc_egress" {
		t.Errorf("TC entry: got %q", sets[1].Entry.Name)
	}
}

func TestDefaultProgramsFilesystemOnly(t *testing.T) {
	sets := DefaultPrograms([]rules.Subsystem{rules.SubsystemFilesystem}, "eth0", "/p")
	if len(sets) != 1 {
		t.Fatalf("got %d sets", len(sets))
	}
	if sets[0].Entry.Name != "sentinel_file_open" {
		t.Errorf("FS entry: got %q", sets[0].Entry.Name)
	}
	if len(sets[0].SecondaryHooks) != 1 {
		t.Errorf("FS secondary hooks: got %d, want 1", len(sets[0].SecondaryHooks))
	}
}

func TestDefaultProgramsProcessOnly(t *testing.T) {
	sets := DefaultPrograms([]rules.Subsystem{rules.SubsystemProcess}, "eth0", "/p")
	if len(sets) != 1 {
		t.Fatal("got 0 sets for process")
	}
	if sets[0].Entry.Name != "sentinel_bprm_check" {
		t.Errorf("process entry: got %q", sets[0].Entry.Name)
	}
	if len(sets[0].SecondaryHooks) != 2 {
		t.Errorf("process secondary hooks: got %d, want 2", len(sets[0].SecondaryHooks))
	}
}

func TestDefaultProgramsAllSubsystems(t *testing.T) {
	sets := DefaultPrograms([]rules.Subsystem{
		rules.SubsystemNetwork,
		rules.SubsystemFilesystem,
		rules.SubsystemProcess,
	}, "eth0", "/p")
	if len(sets) != 4 {
		t.Fatalf("got %d sets, want 4", len(sets))
	}
}

func TestProgramSetFlatten(t *testing.T) {
	s := ProgramSet{
		Entry: ProgramInfo{Name: "entry"},
		TailCallTargets: []ProgramInfo{
			{Name: "tc1"},
			{Name: "tc2"},
		},
		SecondaryHooks: []ProgramInfo{
			{Name: "sec1"},
		},
	}
	flat := s.Flatten()
	if len(flat) != 4 {
		t.Fatalf("got %d, want 4", len(flat))
	}
	if flat[0].Name != "entry" {
		t.Error("entry must be first")
	}
	if flat[1].Name != "sec1" {
		t.Error("secondary hooks must follow entry")
	}
}

// ===========================================================================
// program_manager.go: tailCallBudget
// ===========================================================================

func TestTailCallBudgetAllocateAndRelease(t *testing.T) {
	b := newTailCallBudget(3)

	if err := b.allocate("xdp"); err != nil {
		t.Fatalf("allocate 1: %v", err)
	}
	if err := b.allocate("xdp"); err != nil {
		t.Fatalf("allocate 2: %v", err)
	}
	if err := b.allocate("xdp"); err != nil {
		t.Fatalf("allocate 3 (at max): %v", err)
	}
	if err := b.allocate("xdp"); err == nil {
		t.Error("allocate 4: expected budget exceeded error")
	}

	used, max := b.get("xdp")
	if used != 3 || max != 3 {
		t.Errorf("get: got (%d,%d), want (3,3)", used, max)
	}

	b.release("xdp")
	b.release("xdp")
	if used, _ := b.get("xdp"); used != 1 {
		t.Errorf("after 2 releases: used=%d, want 1", used)
	}

	// Releasing past zero should be a no-op (defensive).
	for i := 0; i < 5; i++ {
		b.release("xdp")
	}
	if used, _ := b.get("xdp"); used != 0 {
		t.Errorf("over-release: used=%d, want 0", used)
	}
}

// ===========================================================================
// program_manager.go: splitTracepoint
// ===========================================================================

func TestSplitTracepoint(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"syscalls/sys_enter_openat", []string{"syscalls", "sys_enter_openat"}},
		{"a/b", []string{"a", "b"}},
		{"no-slash", nil},
		{"", nil},
		{"/leading", nil},
		{"trailing/", nil},
	}
	for _, c := range cases {
		got := splitTracepoint(c.in)
		if !sliceEq(got, c.want) {
			t.Errorf("splitTracepoint(%q): got %v, want %v", c.in, got, c.want)
		}
	}
}

func sliceEq(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// ===========================================================================
// injector_impl.go: pure helpers
// ===========================================================================

func TestIsMapKeyNotFound(t *testing.T) {
	if !isMapKeyNotFound(ciliumebpf.ErrKeyNotExist) {
		t.Error("should match ErrKeyNotExist")
	}
	wrapped := fmt.Errorf("write: %w", ciliumebpf.ErrKeyNotExist)
	if !isMapKeyNotFound(wrapped) {
		t.Error("should unwrap to ErrKeyNotExist")
	}
	if isMapKeyNotFound(errors.New("something else")) {
		t.Error("unrelated error should not match")
	}
	if isMapKeyNotFound(nil) {
		t.Error("nil error should not match")
	}
}

func TestMaxHelper(t *testing.T) {
	if max(1, 2) != 2 {
		t.Error("max(1,2)")
	}
	if max(5, 3) != 5 {
		t.Error("max(5,3)")
	}
	if max(0, 0) != 0 {
		t.Error("max(0,0)")
	}
}

// ===========================================================================
// events_impl.go: parseEvent (pure byte parsing)
// ===========================================================================

func TestRingBufStreamerParseEventLayout(t *testing.T) {
	s := &ringBufStreamer{}
	raw := make([]byte, 32)
	binary.NativeEndian.PutUint32(raw[0:4], 0x0100) // EventPacketBlocked
	binary.NativeEndian.PutUint32(raw[4:8], 4242)   // PID
	binary.NativeEndian.PutUint64(raw[8:16], 1234567890)
	copy(raw[16:32], []byte("bash\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"))

	evt := s.parseEvent(rules.SubsystemNetwork, raw)
	if evt.Type != EventPacketBlocked {
		t.Errorf("Type: got %v, want %v", evt.Type, EventPacketBlocked)
	}
	if evt.PID != 4242 {
		t.Errorf("PID: got %d", evt.PID)
	}
	if evt.Timestamp != 1234567890 {
		t.Errorf("Timestamp: got %d", evt.Timestamp)
	}
	if evt.Comm != "bash" {
		t.Errorf("Comm: got %q", evt.Comm)
	}
}

func TestRingBufStreamerParseEventShort(t *testing.T) {
	s := &ringBufStreamer{}
	// < 16 bytes → falls through with only Subsystem + RawData set.
	evt := s.parseEvent(rules.SubsystemNetwork, []byte{1, 2, 3})
	if evt.Type != 0 {
		t.Errorf("short event Type should be 0, got %v", evt.Type)
	}
	if evt.Subsystem != rules.SubsystemNetwork {
		t.Error("Subsystem not preserved on short event")
	}

	// 16 ≤ len < 32 → header parsed, comm stays empty.
	raw := make([]byte, 16)
	binary.NativeEndian.PutUint32(raw[0:4], 0x0200)
	binary.NativeEndian.PutUint32(raw[4:8], 99)
	evt = s.parseEvent(rules.SubsystemFilesystem, raw)
	if evt.PID != 99 {
		t.Errorf("PID at 16-byte boundary: got %d", evt.PID)
	}
	if evt.Comm != "" {
		t.Errorf("Comm should be empty for short event, got %q", evt.Comm)
	}
}

// ===========================================================================
// events_impl.go: fanOut + ActiveSubscribers + DroppedCount (no drop map)
// ===========================================================================

func TestRingBufStreamerFanOutDropsSlowSubscriber(t *testing.T) {
	s := &ringBufStreamer{
		subs: map[rules.Subsystem][]chan Event{},
	}
	ch := make(chan Event) // unbuffered → can't receive without a reader
	s.mu.Lock()
	s.subs[rules.SubsystemNetwork] = []chan Event{ch}
	s.mu.Unlock()

	// fanOut must drop rather than block on the unbuffered channel.
	done := make(chan struct{})
	go func() {
		s.fanOut(rules.SubsystemNetwork, Event{Type: EventPacketBlocked})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(50 * time.Millisecond):
		t.Error("fanOut blocked on slow subscriber")
	}
}

func TestRingBufStreamerActiveSubscribersAndDroppedCount(t *testing.T) {
	s := &ringBufStreamer{
		subs:     map[rules.Subsystem][]chan Event{},
		dropMaps: map[rules.Subsystem]*ciliumebpf.Map{}, // no drop maps registered
	}
	s.subs[rules.SubsystemNetwork] = []chan Event{make(chan Event), make(chan Event)}

	got := s.ActiveSubscribers(context.Background())
	if got[rules.SubsystemNetwork] != 2 {
		t.Errorf("ActiveSubscribers[network]: got %d", got[rules.SubsystemNetwork])
	}

	// DroppedCount without a registered drop map returns (0, nil).
	n, err := s.DroppedCount(context.Background(), rules.SubsystemNetwork)
	if err != nil {
		t.Errorf("DroppedCount: %v", err)
	}
	if n != 0 {
		t.Errorf("DroppedCount: got %d, want 0", n)
	}
}

// ===========================================================================
// events_impl.go: Subscribe context cancellation removes the channel from
// s.subs and closes the returned chan.
// ===========================================================================

func TestRingBufStreamerSubscribeAndUnsubscribeOnCtx(t *testing.T) {
	s := &ringBufStreamer{
		subs:     map[rules.Subsystem][]chan Event{},
		dropMaps: map[rules.Subsystem]*ciliumebpf.Map{},
	}
	ctx, cancel := context.WithCancel(context.Background())
	ch, err := s.Subscribe(ctx, rules.SubsystemNetwork)
	if err != nil {
		t.Fatal(err)
	}
	// Confirm registration.
	s.mu.RLock()
	if got := len(s.subs[rules.SubsystemNetwork]); got != 1 {
		s.mu.RUnlock()
		t.Fatalf("expected 1 subscriber, got %d", got)
	}
	s.mu.RUnlock()

	cancel()

	// Channel should close.
	deadline := time.After(500 * time.Millisecond)
	for {
		select {
		case _, ok := <-ch:
			if !ok {
				goto done
			}
		case <-deadline:
			t.Fatal("channel never closed after ctx cancel")
		}
	}
done:
	s.mu.RLock()
	got := len(s.subs[rules.SubsystemNetwork])
	s.mu.RUnlock()
	if got != 0 {
		t.Errorf("subscriber not removed, %d remain", got)
	}
}

// ===========================================================================
// MapInjector wrappers: behaviour when no maps are open (Close, MapNames).
// ===========================================================================

func TestMapInjectorEmptyMapNamesAndClose(t *testing.T) {
	inj, err := NewMapInjector(t.TempDir())
	if err != nil {
		t.Fatalf("NewMapInjector: %v", err)
	}
	names, err := inj.MapNames(context.Background())
	if err != nil {
		t.Errorf("MapNames: %v", err)
	}
	if len(names) != 0 {
		t.Errorf("expected no maps, got %v", names)
	}
	if err := inj.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
}

func TestMapInjectorOpenMapMissingPathErrors(t *testing.T) {
	inj, _ := NewMapInjector("/nonexistent")
	if _, err := inj.openMap("nope"); err == nil {
		t.Error("expected error opening pinned map under missing prefix")
	}
}

func TestMapInjectorApplyAtomicCtxCancel(t *testing.T) {
	inj, _ := NewMapInjector(t.TempDir())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := inj.ApplyAtomic(ctx, []rules.IR{}); err == nil {
		t.Error("expected ctx error from ApplyAtomic")
	}
	if err := inj.ApplyIncremental(ctx, []rules.IR{}); err == nil {
		t.Error("expected ctx error from ApplyIncremental")
	}
	if err := inj.Delete(ctx, "x", nil); err == nil {
		t.Error("expected ctx error from Delete")
	}
	if _, err := inj.Snapshot(ctx, "x"); err == nil {
		t.Error("expected ctx error from Snapshot")
	}
}

// ===========================================================================
