package ebpf

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	ciliumebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

// subscriberBufferSize is the per-subscriber channel buffer.
// Sized for ~250ms of headroom at 4k events/sec — large enough to
// absorb GC pauses and brief consumer stalls without dropping.
const subscriberBufferSize = 1024

// userspaceDropLogRateLimit caps how often we log slow-subscriber drops,
// so a sustained burst doesn't itself flood the log. Drops still
// increment the userspaceDrops counter on every miss; only the WARN log
// is rate-limited.
const userspaceDropLogRateLimit = 5 * time.Second

// ringBufStreamer implements EventStreamer by reading from pinned ring buffer maps.
// Each subsystem gets its own ring buffer reader so that a flood in one
// subsystem cannot starve events from another.
type ringBufStreamer struct {
	mu        sync.RWMutex
	pinPrefix string

	readers  map[rules.Subsystem]*ringbuf.Reader
	dropMaps map[rules.Subsystem]*ciliumebpf.Map
	subs     map[rules.Subsystem][]chan Event

	// userspaceDrops counts events the fan-out had to discard because a
	// subscriber's channel was full. Kernel-side drops are tracked
	// separately via DroppedCount (the dropMaps PERCPU counter).
	// Atomic so DroppedCountUserspace can read without taking mu.
	userspaceDrops map[rules.Subsystem]*atomic.Uint64

	// lastDropLog tracks the last time we emitted a WARN line per
	// subsystem so a sustained burst doesn't itself flood the log.
	lastDropLogMu sync.Mutex
	lastDropLog   map[rules.Subsystem]time.Time

	stopCh chan struct{}
	wg     sync.WaitGroup
}

// NewRingBufStreamer opens pinned ring buffer maps for each subsystem and
// starts background goroutines that fan events out to subscribers.
//
// Expected pins (relative to pinPrefix):
//
//	rb_network, rb_filesystem, rb_process         — ring buffer maps
//	drops_network, drops_filesystem, drops_process — PERCPU_ARRAY drop counters
func NewRingBufStreamer(pinPrefix string, subsystems []rules.Subsystem) (*ringBufStreamer, error) {
	s := &ringBufStreamer{
		pinPrefix:      pinPrefix,
		readers:        make(map[rules.Subsystem]*ringbuf.Reader),
		dropMaps:       make(map[rules.Subsystem]*ciliumebpf.Map),
		subs:           make(map[rules.Subsystem][]chan Event),
		userspaceDrops: make(map[rules.Subsystem]*atomic.Uint64),
		lastDropLog:    make(map[rules.Subsystem]time.Time),
		stopCh:         make(chan struct{}),
	}
	for _, sub := range subsystems {
		s.userspaceDrops[sub] = &atomic.Uint64{}
	}

	for _, sub := range subsystems {
		rbPath := filepath.Join(pinPrefix, "rb_"+string(sub))
		m, err := ciliumebpf.LoadPinnedMap(rbPath, nil)
		if err != nil {
			s.closeResources()
			return nil, fmt.Errorf("open ring buffer %q: %w", rbPath, err)
		}
		rd, err := ringbuf.NewReader(m)
		m.Close() // reader holds its own reference
		if err != nil {
			s.closeResources()
			return nil, fmt.Errorf("create ring buffer reader for %q: %w", string(sub), err)
		}
		s.readers[sub] = rd

		dropPath := filepath.Join(pinPrefix, "drops_"+string(sub))
		if dm, err := ciliumebpf.LoadPinnedMap(dropPath, nil); err == nil {
			s.dropMaps[sub] = dm
		}
		// Drop map is optional; missing it means DroppedCount always returns 0.
	}

	for sub, rd := range s.readers {
		s.wg.Add(1)
		go s.readLoop(sub, rd)
	}

	return s, nil
}

func (s *ringBufStreamer) readLoop(sub rules.Subsystem, rd *ringbuf.Reader) {
	defer s.wg.Done()
	for {
		rec, err := rd.Read()
		if err != nil {
			return // reader closed
		}
		s.fanOut(sub, s.parseEvent(sub, rec.RawSample))
	}
}

// parseEvent decodes raw ring buffer bytes into an Event.
//
// Wire format (matches the C structs in the BPF programs):
//
//	[0:4]  EventType  (uint32 LE)
//	[4:8]  PID        (uint32 LE)
//	[8:16] timestamp  (uint64 LE, ktime_get_ns)
//	[16:32] comm      (16 bytes, null-terminated)
//	[32:]  subsystem-specific payload
func (s *ringBufStreamer) parseEvent(sub rules.Subsystem, raw []byte) Event {
	evt := Event{Subsystem: sub, RawData: raw}
	if len(raw) < 16 {
		return evt
	}
	evt.Type = EventType(binary.NativeEndian.Uint32(raw[0:4]))
	evt.PID = binary.NativeEndian.Uint32(raw[4:8])
	evt.Timestamp = binary.NativeEndian.Uint64(raw[8:16])
	if len(raw) >= 32 {
		comm := raw[16:32]
		n := 0
		for n < len(comm) && comm[n] != 0 {
			n++
		}
		evt.Comm = string(comm[:n])
	}
	return evt
}

func (s *ringBufStreamer) fanOut(sub rules.Subsystem, evt Event) {
	s.mu.RLock()
	chans := s.subs[sub]
	s.mu.RUnlock()
	for _, ch := range chans {
		select {
		case ch <- evt:
		default:
			// Subscriber is too slow; drop rather than block the reader
			// goroutine. Count + rate-limited WARN so this is no longer
			// silent — previously the daemon was blind to userspace
			// event loss while continuing to report a healthy state.
			if c := s.userspaceDrops[sub]; c != nil {
				c.Add(1)
			}
			s.maybeLogDrop(sub)
		}
	}
}

// maybeLogDrop emits at most one WARN per subsystem per
// userspaceDropLogRateLimit window. Drop COUNTS are still incremented
// on every event via the atomic counter above.
//
// Guards against a nil lastDropLog map so the streamer can be partially
// constructed (e.g. in tests that hand-build &ringBufStreamer{...})
// without panicking on the first fan-out drop.
func (s *ringBufStreamer) maybeLogDrop(sub rules.Subsystem) {
	s.lastDropLogMu.Lock()
	if s.lastDropLog == nil {
		s.lastDropLog = make(map[rules.Subsystem]time.Time)
	}
	now := time.Now()
	if now.Sub(s.lastDropLog[sub]) >= userspaceDropLogRateLimit {
		s.lastDropLog[sub] = now
		count := uint64(0)
		if c := s.userspaceDrops[sub]; c != nil {
			count = c.Load()
		}
		s.lastDropLogMu.Unlock()
		slog.Warn("event streamer: dropping events to slow subscriber",
			"subsystem", sub,
			"userspace_drops_total", count,
			"note", "increase subscriberBufferSize or speed up subscriber",
		)
		return
	}
	s.lastDropLogMu.Unlock()
}

// DroppedCountUserspace returns the cumulative count of events the
// fan-out dropped because subscribers couldn't keep up. Distinct from
// DroppedCount, which reports KERNEL-side ringbuf drops via the PERCPU
// counter the BPF programs increment.
func (s *ringBufStreamer) DroppedCountUserspace(sub rules.Subsystem) uint64 {
	if c := s.userspaceDrops[sub]; c != nil {
		return c.Load()
	}
	return 0
}

func (s *ringBufStreamer) Subscribe(ctx context.Context, sub rules.Subsystem) (<-chan Event, error) {
	ch := make(chan Event, subscriberBufferSize)

	s.mu.Lock()
	s.subs[sub] = append(s.subs[sub], ch)
	s.mu.Unlock()

	go func() {
		<-ctx.Done()
		s.mu.Lock()
		existing := s.subs[sub]
		updated := make([]chan Event, 0, len(existing))
		for _, c := range existing {
			if c != ch {
				updated = append(updated, c)
			}
		}
		s.subs[sub] = updated
		s.mu.Unlock()
		close(ch)
	}()

	return ch, nil
}

func (s *ringBufStreamer) DroppedCount(_ context.Context, sub rules.Subsystem) (uint64, error) {
	s.mu.RLock()
	dm := s.dropMaps[sub]
	s.mu.RUnlock()

	if dm == nil {
		return 0, nil
	}

	var perCPU []uint64
	key := uint32(0)
	if err := dm.Lookup(&key, &perCPU); err != nil {
		return 0, fmt.Errorf("drop count for %q: %w", sub, err)
	}
	var total uint64
	for _, v := range perCPU {
		total += v
	}
	return total, nil
}

func (s *ringBufStreamer) ActiveSubscribers(_ context.Context) map[rules.Subsystem]int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make(map[rules.Subsystem]int, len(s.subs))
	for sub, chans := range s.subs {
		result[sub] = len(chans)
	}
	return result
}

func (s *ringBufStreamer) Close() error {
	close(s.stopCh)
	for _, rd := range s.readers {
		rd.Close()
	}
	s.wg.Wait()
	return s.closeResources()
}

func (s *ringBufStreamer) closeResources() error {
	for _, dm := range s.dropMaps {
		dm.Close()
	}
	return nil
}
