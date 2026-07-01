package manager

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/s6t6/ebpf-remediation/pkg/ebpf"
	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

// defaultRemediator implements Remediator.
// It subscribes to all enabled subsystem ring buffers, classifies events,
// runs them through the circuit breaker, and executes approved actions.
type defaultRemediator struct {
	mu         sync.Mutex
	cfg        CircuitBreakerConfig
	streamer   ebpf.EventStreamer
	injector   ebpf.MapInjector
	subsystems []rules.Subsystem
	observer   Observer // never nil; defaults to NoopObserver

	// protectedNets is the parsed form of cfg.ProtectedSources. Pre-parsed
	// at construction so the hot path doesn't re-parse on every event.
	protectedNets []netip.Prefix

	// dryRun is the runtime-mutable global dry-run flag. Seeded from
	// cfg.DryRunMode at construction. Stored as an atomic so the web UI
	// (or any control surface) can toggle it without contending on r.mu,
	// which is held for the duration of evaluate() — including the map
	// writes in executeAction. evaluate reads it via dryRunEnabled().
	dryRun atomic.Bool

	// circuit breaker
	cbState         string // "closed" or "open"
	actionsInWindow []time.Time
	cooldownEnds    time.Time
	suppressedTotal uint64

	// deduplication: bounded LRU of DedupKey → expiry time.
	// Replaces a plain map that could grow without bound under spoofed-
	// source floods; see dedup_cache.go for the rationale.
	dedupExpiry *dedupCache

	// audit ring buffer (capped at maxResults)
	results    []RemediationResult
	maxResults int

	// pending confirmations keyed by DedupKey
	pending map[string]RemediationEvent

	// lifecycle
	running  bool
	stopOnce sync.Once
	stopCh   chan struct{}
	doneCh   chan struct{}
}

// NewRemediator creates a Remediator that listens to all given subsystems.
// observer may be nil — in that case observations are silently dropped.
func NewRemediator(
	cfg CircuitBreakerConfig,
	streamer ebpf.EventStreamer,
	injector ebpf.MapInjector,
	subsystems []rules.Subsystem,
	observer Observer,
) (Remediator, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if observer == nil {
		observer = NoopObserver{}
	}
	// Pre-parse protected-source CIDRs. cfg.Validate already verified
	// each one parses, so an error here would be a real bug.
	protectedNets := make([]netip.Prefix, 0, len(cfg.ProtectedSources))
	for _, s := range cfg.ProtectedSources {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("NewRemediator: protected_sources %q: %w", s, err)
		}
		protectedNets = append(protectedNets, p)
	}
	r := &defaultRemediator{
		cfg:           cfg,
		streamer:      streamer,
		injector:      injector,
		subsystems:    subsystems,
		observer:      observer,
		protectedNets: protectedNets,
		cbState:       "closed",
		dedupExpiry:   newDedupCache(cfg.MaxDedupEntries),
		pending:       make(map[string]RemediationEvent),
		maxResults:    1000,
		stopCh:        make(chan struct{}),
		doneCh:        make(chan struct{}),
	}
	r.dryRun.Store(cfg.DryRunMode)
	return r, nil
}

// SetDryRun toggles global dry-run mode at runtime. When enabled, the
// remediator computes and records actions but never executes them. Safe to
// call concurrently with event processing. Exposed for control surfaces
// (e.g., the web UI); not part of the Remediator interface so mocks in
// tests don't have to implement it.
func (r *defaultRemediator) SetDryRun(enabled bool) {
	r.dryRun.Store(enabled)
}

// DryRunMode reports whether global dry-run is currently active.
func (r *defaultRemediator) DryRunMode() bool {
	return r.dryRun.Load()
}

// isProtectedSource returns true if source (parsed as a netip.Addr) falls
// inside any configured ProtectedSources prefix. Non-IP sources (e.g.,
// "unknown", a numeric PID) trivially don't match and are not protected.
func (r *defaultRemediator) isProtectedSource(source string) bool {
	if len(r.protectedNets) == 0 {
		return false
	}
	addr, err := netip.ParseAddr(source)
	if err != nil {
		return false
	}
	for _, p := range r.protectedNets {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// Start subscribes to all subsystem channels and processes events until stopped.
func (r *defaultRemediator) Start(ctx context.Context) error {
	r.mu.Lock()
	r.running = true
	r.mu.Unlock()

	defer func() {
		r.mu.Lock()
		r.running = false
		r.mu.Unlock()
		close(r.doneCh)
	}()

	// Fan all subsystem channels into a single merged channel.
	merged := make(chan ebpf.Event, 512)
	var wg sync.WaitGroup

	for _, sub := range r.subsystems {
		ch, err := r.streamer.Subscribe(ctx, sub)
		if err != nil {
			return fmt.Errorf("remediator: subscribe %q: %w", sub, err)
		}
		wg.Add(1)
		go func(in <-chan ebpf.Event) {
			defer wg.Done()
			for evt := range in {
				merged <- evt
			}
		}(ch)
	}

	go func() {
		wg.Wait()
		close(merged)
	}()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-r.stopCh:
			return nil
		case evt, ok := <-merged:
			if !ok {
				return nil
			}
			r.observer.OnEvent(evt.Subsystem, evt.Type)
			result := r.evaluate(ctx, evt)
			r.appendResult(result)
			r.observer.OnRemediation(result)
		}
	}
}

// evaluate runs one event through the full circuit-breaker pipeline.
// Holds the mutex for the duration to ensure consistent CB state.
func (r *defaultRemediator) evaluate(ctx context.Context, evt ebpf.Event) RemediationResult {
	action := r.classifyEvent(evt)
	remEvt := RemediationEvent{
		KernelEvent:     evt,
		SuggestedAction: action,
		Source:          eventSource(evt),
	}

	start := time.Now()
	result := RemediationResult{
		Event:       remEvt,
		ActionTaken: action,
		Timestamp:   start,
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	r.gcLocked()

	// 1. Circuit breaker open?
	if r.cbState == "open" {
		r.suppressedTotal++
		result.Suppressed = true
		result.SuppressReason = "circuit breaker open: cooldown in effect"
		result.ActionTaken = ActionAlertOnly
		result.Duration = time.Since(start)
		return result
	}

	// 1b. Protected source? Defends against an attacker who spoofs the
	//     server's own IP (or another internal address) into the rule's
	//     prefix to get the daemon to blocklist it. Only source-IP-keyed
	//     actions need this gate (ActionBlockSource today; ActionThrottle-
	//     Source if/when it's implemented). Other actions target processes
	//     or operations, not source IPs.
	//
	//     This check runs BEFORE dedup so protected sources don't pollute
	//     the dedup map and so operators see a distinct "protected_source"
	//     reason rather than the noisier "deduplicated" reason.
	if (action == ActionBlockSource || action == ActionThrottleSource) && r.isProtectedSource(remEvt.Source) {
		r.suppressedTotal++
		result.Suppressed = true
		result.SuppressReason = "protected_source: source is in ProtectedSources allowlist"
		result.ActionTaken = ActionAlertOnly
		result.Duration = time.Since(start)
		return result
	}

	// 2. Duplicate within dedup window?
	dedupKey := DedupKey(remEvt.Source, action)
	if _, seen := r.dedupExpiry.Get(dedupKey, time.Now()); seen {
		r.suppressedTotal++
		result.Suppressed = true
		result.SuppressReason = "deduplicated: same (source, action) seen recently"
		result.ActionTaken = ActionAlertOnly
		result.Duration = time.Since(start)
		return result
	}

	// 3. Safety check.
	safety := RemediationActionSafety[action]
	switch safety {
	case rules.SafetyManual:
		result.Suppressed = true
		result.SuppressReason = "action requires manual operator configuration"
		result.ActionTaken = ActionAlertOnly
		result.Duration = time.Since(start)
		return result

	case rules.SafetyConfirmable:
		if r.cfg.ConfirmableActionDefault {
			r.pending[dedupKey] = remEvt
			result.Suppressed = true
			result.SuppressReason = "awaiting operator confirmation"
			result.Duration = time.Since(start)
			return result
		}
	}

	// 4. Global dry-run? Read the runtime-mutable flag, not cfg, so a live
	// toggle from a control surface takes effect immediately.
	if r.dryRun.Load() {
		result.DryRun = true
		result.Duration = time.Since(start)
		return result
	}

	// 5. Rate limit: would this trip the breaker?
	if len(r.actionsInWindow) >= r.cfg.MaxActionsPerWindow {
		r.cbState = "open"
		r.cooldownEnds = time.Now().Add(r.cfg.CooldownPeriod)
		r.suppressedTotal++
		result.Suppressed = true
		result.SuppressReason = "circuit breaker tripped: max actions per window exceeded"
		result.ActionTaken = ActionAlertOnly
		result.Duration = time.Since(start)
		return result
	}

	// 6. Execute.
	execErr := r.executeAction(ctx, remEvt)
	result.Executed = execErr == nil
	result.Error = execErr
	result.Duration = time.Since(start)

	if execErr != nil {
		// Log so operators have the underlying cause — the Prometheus
		// failed-counter only carries the action label (intentionally low
		// cardinality), the log carries the full error.
		slog.Warn("remediator: executeAction failed",
			"action", action,
			"source", remEvt.Source,
			"err", execErr,
		)
	}

	if execErr == nil {
		// Info-level: each successful remediation is operator-relevant
		// (auto-block fired, source X was acted on). High-volume scenarios
		// are bounded by the dedup window + circuit breaker, so this can't
		// realistically flood logs.
		slog.Info("remediator: action executed",
			"action", action,
			"source", remEvt.Source,
			"rule_id", remEvt.MatchedRuleID,
			"event_type", evt.Type.String(),
		)
		r.actionsInWindow = append(r.actionsInWindow, time.Now())
		r.dedupExpiry.Set(dedupKey, time.Now().Add(r.cfg.DeduplicationWindow))
	}

	return result
}

// gcLocked removes expired dedup entries and expired window entries.
// Caller must hold r.mu.
func (r *defaultRemediator) gcLocked() {
	now := time.Now()

	// Expire dedup entries. The LRU's GC walks back-to-front in
	// insertion order and stops as soon as it hits a live entry.
	r.dedupExpiry.GC(now)

	// Slide the action window.
	cutoff := now.Add(-r.cfg.WindowDuration)
	i := 0
	for i < len(r.actionsInWindow) && r.actionsInWindow[i].Before(cutoff) {
		i++
	}
	r.actionsInWindow = r.actionsInWindow[i:]

	// Check cooldown expiry.
	if r.cbState == "open" && now.After(r.cooldownEnds) {
		r.cbState = "closed"
	}
}

// executeAction carries out an approved RemediationAction.
//
// Architectural note: only network-side actions are executed asynchronously
// from userspace. Process-side actions (kill, suspend) MUST be performed
// synchronously inside the LSM/tracing hook that observed the event —
// asynchronous PID-based remediation is unsafe because PIDs are recycled
// rapidly and the kernel can hand the offender's PID to an innocent
// process before the daemon reads the event off the ring buffer.
//
// The lsm_process.c hooks already enforce DENY synchronously (via -EPERM
// from BPF_PROG). Until BPF-side bpf_send_signal() is wired for kill/
// suspend (kernel ≥5.3, feature-detector tracks availability), the
// userspace remediator records process events as ActionAlertOnly only.
func (r *defaultRemediator) executeAction(ctx context.Context, evt RemediationEvent) error {
	switch evt.SuggestedAction {
	case ActionBlockSource:
		// Network event layout (matches struct net_event in sentinel.h):
		//   [0:32]  event_hdr (type, pid, timestamp, comm)
		//   [32:36] src_addr4 — IPv4 source, network byte order
		//   [36:52] src_addr6 — IPv6 source (all-zero for v4 events)
		//
		// We write the 4-byte source IP into net_runtime_blocklist. The
		// XDP entry program (xdp_root) does a lookup on every packet and
		// short-circuits with XDP_DROP when the source matches.
		//
		// Map and key shape must match xdp_pipeline.c's declaration:
		//   key=__be32 (4 bytes NBO), value=__u8 (1 byte marker).
		if len(evt.KernelEvent.RawData) >= 36 {
			srcIP := evt.KernelEvent.RawData[32:36]
			ir := rules.IR{
				MapName: "net_runtime_blocklist",
				Key:     srcIP,
				Value:   []byte{1}, // 1-byte marker
			}
			return r.injector.ApplyIncremental(ctx, []rules.IR{ir})
		}

	case ActionThrottleSource, ActionDenyOperation, ActionAlertOnly:
		// Kernel already enforced the policy; daemon just records the event.

	case ActionSuspendProcess, ActionKillProcess:
		// These actions previously wrote to a "proc_signal_map" map that
		// was never declared in any BPF program (a phantom map). The write
		// would silently fail at the injector layer. Worse, even with a
		// real map the design was TOCTOU-unsafe: by the time the daemon
		// processed the ring-buffer event, the kernel could have reused
		// the offender's PID for an unrelated process and we'd signal
		// the wrong target.
		//
		// Until kill/suspend are implemented synchronously in the LSM
		// hooks via bpf_send_signal(), these actions are not executed
		// asynchronously from userspace. The classifier downgrades the
		// corresponding events to ActionAlertOnly so the operator still
		// gets observability without the silent failure.
		return fmt.Errorf("%q is not executable from userspace: must be handled synchronously in BPF", evt.SuggestedAction)
	}
	return nil
}

// classifyEvent maps an EventType to the appropriate RemediationAction.
//
// Process-side events (CapabilityDeny, SetuidAttempt, RansomwareSignal,
// ExecBlocked) classify as ActionAlertOnly: the kernel already enforced
// the policy synchronously via the LSM hook returning -EPERM, so there
// is nothing for the daemon to do except surface it. Returning
// ActionSuspendProcess or ActionKillProcess here would route the event
// to a non-functional userspace executor (see executeAction).
func (r *defaultRemediator) classifyEvent(evt ebpf.Event) RemediationAction {
	switch evt.Type {
	case ebpf.EventPacketBlocked, ebpf.EventRateLimitHit, ebpf.EventPortScanDetected, ebpf.EventSynFlood:
		return ActionBlockSource
	case ebpf.EventAuditHit:
		// Audit hits are observe-only by operator intent. They MUST NOT
		// be turned into a blocklist write — that would silently convert
		// `action: audit` into `action: drop-and-block-source`.
		return ActionAlertOnly
	case ebpf.EventDryRunDrop:
		// Dry-run drops report what WOULD be blocked. Auto-blocking the
		// source would defeat the point of dry-run (test before enforce).
		return ActionAlertOnly
	case ebpf.EventL7Anomaly:
		return ActionAlertOnly
	case ebpf.EventConnTrackNew:
		return ActionAlertOnly
	case ebpf.EventFileBlocked, ebpf.EventSUIDAttempt:
		return ActionDenyOperation
	case ebpf.EventFileAudit:
		return ActionAlertOnly
	case ebpf.EventRansomwareSignal:
		// Pre-fix: returned ActionKillProcess (which wrote to a phantom
		// map). Until bpf_send_signal() is wired into lsm_fs.c, this stays
		// as an alert — the operator's SIEM should escalate.
		return ActionAlertOnly
	case ebpf.EventExecBlocked:
		return ActionDenyOperation
	case ebpf.EventCapabilityDeny, ebpf.EventSetuidAttempt:
		// Pre-fix: returned ActionSuspendProcess (phantom map + TOCTOU
		// race on PID recycle). Kernel already returned -EPERM via the
		// LSM hook; alerting is the only safe userspace response.
		return ActionAlertOnly
	case ebpf.EventProcessKilled, ebpf.EventProcessStopped:
		return ActionAlertOnly
	default:
		return ActionAlertOnly
	}
}

// eventSource extracts a string identifier for the event's origin —
// the value that appears in metrics labels, audit logs, and as the
// dedup key when paired with an action.
//
// For network events there is NO process context (XDP/TC run in IRQ /
// softirq with no task_struct) so PID is always 0 and Comm is always
// empty. The source IP is what an operator actually wants to see,
// and it sits in the event payload right after the 32-byte header:
//
//	[0:32]   event_hdr
//	[32:36]  src_addr4 (network byte order; zero for v6 events)
//	[36:52]  src_addr6 (zero for v4 events)
//
// For LSM / process events PID is meaningful, so we fall back to it.
func eventSource(evt ebpf.Event) string {
	if evt.Subsystem == rules.SubsystemNetwork && len(evt.RawData) >= 52 {
		if ip, ok := decodeNetworkSource(evt.RawData); ok {
			return ip
		}
	}
	if evt.PID != 0 {
		return fmt.Sprintf("%d", evt.PID)
	}
	if evt.Comm != "" {
		return evt.Comm
	}
	return "unknown"
}

// decodeNetworkSource returns the textual IP of a network event's source
// (e.g., "10.0.0.1" or "2001:db8::1"), preferring IPv4 when present.
// Returns (_, false) if both src_addr4 and src_addr6 are zero.
func decodeNetworkSource(raw []byte) (string, bool) {
	v4 := raw[32:36]
	if v4[0] != 0 || v4[1] != 0 || v4[2] != 0 || v4[3] != 0 {
		return netip.AddrFrom4([4]byte{v4[0], v4[1], v4[2], v4[3]}).String(), true
	}
	v6 := raw[36:52]
	var any6 byte
	for _, b := range v6 {
		any6 |= b
	}
	if any6 != 0 {
		var arr [16]byte
		copy(arr[:], v6)
		return netip.AddrFrom16(arr).String(), true
	}
	return "", false
}

func (r *defaultRemediator) appendResult(res RemediationResult) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.results = append(r.results, res)
	if len(r.results) > r.maxResults {
		r.results = r.results[len(r.results)-r.maxResults:]
	}
}

func (r *defaultRemediator) Stop(ctx context.Context) error {
	r.stopOnce.Do(func() { close(r.stopCh) })
	select {
	case <-r.doneCh:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (r *defaultRemediator) CircuitBreakerStatus() CircuitBreakerStatus {
	r.mu.Lock()
	defer r.mu.Unlock()

	now := time.Now()

	// Compute effective state without mutating (respect read semantics).
	state := r.cbState
	if state == "open" && now.After(r.cooldownEnds) {
		state = "closed"
	}

	cutoff := now.Add(-r.cfg.WindowDuration)
	inWindow := 0
	for _, t := range r.actionsInWindow {
		if t.After(cutoff) {
			inWindow++
		}
	}

	remaining := r.cfg.MaxActionsPerWindow - inWindow
	if remaining < 0 {
		remaining = 0
	}

	return CircuitBreakerStatus{
		State:                state,
		ActionsInWindow:      inWindow,
		ActionsRemaining:     remaining,
		SuppressedTotal:      r.suppressedTotal,
		CooldownEnds:         r.cooldownEnds,
		DeduplicationEntries: r.dedupExpiry.Len(),
	}
}

func (r *defaultRemediator) RecentResults(limit int) []RemediationResult {
	r.mu.Lock()
	defer r.mu.Unlock()
	if limit <= 0 || limit > len(r.results) {
		limit = len(r.results)
	}
	out := make([]RemediationResult, limit)
	copy(out, r.results[len(r.results)-limit:])
	return out
}

func (r *defaultRemediator) PendingConfirmations() []RemediationEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]RemediationEvent, 0, len(r.pending))
	for _, evt := range r.pending {
		out = append(out, evt)
	}
	return out
}

func (r *defaultRemediator) Confirm(ctx context.Context, source string, action RemediationAction) (*RemediationResult, error) {
	key := DedupKey(source, action)

	r.mu.Lock()
	evt, ok := r.pending[key]
	if !ok {
		r.mu.Unlock()
		return nil, fmt.Errorf("confirm: no pending action for source=%q action=%q", source, action)
	}
	delete(r.pending, key)
	r.mu.Unlock()

	start := time.Now()
	execErr := r.executeAction(ctx, evt)
	result := &RemediationResult{
		Event:       evt,
		Executed:    execErr == nil,
		ActionTaken: action,
		Timestamp:   start,
		Duration:    time.Since(start),
		Error:       execErr,
	}
	r.appendResult(*result)
	r.observer.OnRemediation(*result)
	return result, execErr
}

func (r *defaultRemediator) Reject(ctx context.Context, source string, action RemediationAction) error {
	key := DedupKey(source, action)
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.pending[key]; !ok {
		return fmt.Errorf("reject: no pending action for source=%q action=%q", source, action)
	}
	delete(r.pending, key)
	return nil
}

func (r *defaultRemediator) Healthy() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.running && r.cbState != "open"
}
