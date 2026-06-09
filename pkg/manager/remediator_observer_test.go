package manager

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/s6t6/ebpf-remediation/pkg/ebpf"
	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

// fakeStreamer feeds a fixed sequence of events into one subscriber channel
// per subsystem, then closes them.
type fakeStreamer struct {
	events map[rules.Subsystem][]ebpf.Event
}

func (f *fakeStreamer) Subscribe(ctx context.Context, sub rules.Subsystem) (<-chan ebpf.Event, error) {
	ch := make(chan ebpf.Event, len(f.events[sub]))
	for _, e := range f.events[sub] {
		ch <- e
	}
	go func() {
		<-ctx.Done()
		close(ch)
	}()
	return ch, nil
}
func (f *fakeStreamer) DroppedCount(context.Context, rules.Subsystem) (uint64, error) {
	return 0, nil
}
func (f *fakeStreamer) ActiveSubscribers(context.Context) map[rules.Subsystem]int { return nil }
func (f *fakeStreamer) Close() error                                              { return nil }

// noopInjector accepts all writes — used so executeAction succeeds without
// touching real eBPF maps.
type noopInjector struct{}

func (noopInjector) ApplyAtomic(context.Context, []rules.IR) error             { return nil }
func (noopInjector) ApplyIncremental(context.Context, []rules.IR) error        { return nil }
func (noopInjector) Delete(context.Context, string, [][]byte) error            { return nil }
func (noopInjector) Snapshot(context.Context, string) ([]rules.IR, error)      { return nil, nil }
func (noopInjector) MapNames(context.Context) ([]string, error)                { return nil, nil }
func (noopInjector) Close() error                                              { return nil }

// countingObserver records every OnEvent / OnRemediation call.
type countingObserver struct {
	mu              sync.Mutex
	events          int64
	remediations    int64
	lastEventType   ebpf.EventType
	lastRemAction   RemediationAction
	lastRemExecuted bool
}

func (c *countingObserver) OnEvent(_ rules.Subsystem, evtType ebpf.EventType) {
	atomic.AddInt64(&c.events, 1)
	c.mu.Lock()
	c.lastEventType = evtType
	c.mu.Unlock()
}

func (c *countingObserver) OnRemediation(r RemediationResult) {
	atomic.AddInt64(&c.remediations, 1)
	c.mu.Lock()
	c.lastRemAction = r.ActionTaken
	c.lastRemExecuted = r.Executed
	c.mu.Unlock()
}

// TestRemediatorFiresObserverPerEvent verifies that the push-based metrics
// path is wired correctly: every event from the streamer drives one
// OnEvent and one OnRemediation, on the remediator's hot path.
func TestRemediatorFiresObserverPerEvent(t *testing.T) {
	obs := &countingObserver{}

	streamer := &fakeStreamer{
		events: map[rules.Subsystem][]ebpf.Event{
			rules.SubsystemNetwork: {
				{Subsystem: rules.SubsystemNetwork, Type: ebpf.EventPacketBlocked, RawData: []byte{1, 2, 3, 4}},
				{Subsystem: rules.SubsystemNetwork, Type: ebpf.EventRateLimitHit, RawData: []byte{5, 6, 7, 8}},
			},
			rules.SubsystemFilesystem: {
				{Subsystem: rules.SubsystemFilesystem, Type: ebpf.EventFileBlocked, PID: 42},
			},
		},
	}

	rem, err := NewRemediator(
		CircuitBreakerConfig{MaxActionsPerWindow: 1000},
		streamer,
		noopInjector{},
		[]rules.Subsystem{rules.SubsystemNetwork, rules.SubsystemFilesystem},
		obs,
	)
	if err != nil {
		t.Fatalf("NewRemediator: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	startErr := make(chan error, 1)
	go func() { startErr <- rem.Start(ctx) }()

	// Wait for the remediator to drain all three events.
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		if atomic.LoadInt64(&obs.events) >= 3 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	cancel()
	<-startErr

	if got := atomic.LoadInt64(&obs.events); got != 3 {
		t.Errorf("OnEvent calls: got %d, want 3", got)
	}
	if got := atomic.LoadInt64(&obs.remediations); got != 3 {
		t.Errorf("OnRemediation calls: got %d, want 3", got)
	}
}

// TestRemediatorAcceptsNilObserver guards the "no metrics wired" case —
// passing nil must not panic; the constructor should substitute NoopObserver.
func TestRemediatorAcceptsNilObserver(t *testing.T) {
	streamer := &fakeStreamer{events: map[rules.Subsystem][]ebpf.Event{
		rules.SubsystemNetwork: {{Subsystem: rules.SubsystemNetwork, Type: ebpf.EventPacketBlocked}},
	}}

	rem, err := NewRemediator(
		CircuitBreakerConfig{},
		streamer,
		noopInjector{},
		[]rules.Subsystem{rules.SubsystemNetwork},
		nil,
	)
	if err != nil {
		t.Fatalf("NewRemediator: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	_ = rem.Start(ctx)
}
