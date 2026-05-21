package ebpf

import (
	"context"

	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

// ---------------------------------------------------------------------------
// EventStreamer — reads from per-subsystem ring buffers.
// ---------------------------------------------------------------------------

// EventStreamer reads kernel events from dedicated per-subsystem ring buffers
// and delivers them to userspace consumers via channels.
//
// Architecture: each subsystem gets its own RINGBUF map so that a flood
// in one subsystem cannot starve events from another. A DDoS generating
// millions of network events per second must NOT prevent filesystem
// integrity alerts from being delivered.
//
//   Ring buffers:
//     /sys/fs/bpf/sentinel/rb_network     ← network events
//     /sys/fs/bpf/sentinel/rb_filesystem   ← filesystem events
//     /sys/fs/bpf/sentinel/rb_process      ← process events
//
//   Drop counters (PERCPU_ARRAY, one per subsystem):
//     /sys/fs/bpf/sentinel/drops_network
//     /sys/fs/bpf/sentinel/drops_filesystem
//     /sys/fs/bpf/sentinel/drops_process
//
// When a ring buffer is full, the kernel-side eBPF program increments
// the corresponding drop counter and discards the event. This is
// preferable to blocking the kernel-side fast path.
type EventStreamer interface {
	// Subscribe opens a reader for the given subsystem's ring buffer.
	// Events are delivered on the returned channel until ctx is cancelled,
	// at which point the channel is closed.
	//
	// The channel is buffered (implementation decides buffer size).
	// If the userspace consumer is too slow, the KERNEL drops events
	// (not userspace) — this preserves kernel-side performance.
	//
	// Multiple subscribers to the same subsystem are allowed. Each
	// subscriber gets its own channel with a copy of every event.
	Subscribe(ctx context.Context, sub rules.Subsystem) (<-chan Event, error)

	// DroppedCount returns the total number of events the kernel dropped
	// for the given subsystem due to ring buffer overflow.
	//
	// Read from a PERCPU_ARRAY map — the implementation sums across all
	// CPUs. This number is monotonically increasing; the caller must
	// diff between reads to get the delta for a time window.
	//
	// Used by:
	//   - Prometheus metrics (sentinel_events_dropped_total)
	//   - Health checks (alert if drops/sec exceeds threshold)
	//   - Auto-scaling ring buffer size in future versions
	DroppedCount(ctx context.Context, sub rules.Subsystem) (uint64, error)

	// ActiveSubscribers returns the number of active subscribers per subsystem.
	// Used for diagnostics and graceful shutdown coordination.
	ActiveSubscribers(ctx context.Context) map[rules.Subsystem]int

	// Close stops all ring buffer readers, closes all subscriber channels,
	// and releases ring buffer file descriptors. Blocks until all readers
	// have drained and stopped.
	Close() error
}