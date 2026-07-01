package compiler

import (
	"context"
	"fmt"
	"log/slog"
	"path/filepath"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
)

// PathWatcher watches a set of filesystem paths for changes and emits
// a "rescan" signal when ANY of them moves, gets replaced, or has its
// attributes changed. The signal is intentionally coarse — a single
// "something changed, recompile" tick, not a per-event stream — because
// the reconciler already re-resolves every path on every cycle.
//
// Why this exists: rule files specify paths like "/bin/bash". The
// compiler resolves the path to an inode at compile time. If apt
// upgrades the binary, the new file has a fresh inode and the eBPF
// map still references the old, now-unrelated (or freed) inode —
// silently dropping protection until the next reconcile tick (30s by
// default). A PathWatcher closes that gap by triggering reconcile
// within ms of the replacement.
type PathWatcher interface {
	// UpdatePaths replaces the watched set. Paths whose parent directory
	// can't be watched (doesn't exist, EACCES) are logged but don't
	// cause an error — they just won't fire events until the next
	// UpdatePaths call succeeds.
	UpdatePaths(paths []string) error

	// Events returns a channel that emits whenever a watched path
	// changes. The channel is closed when ctx (passed to Start) is
	// cancelled. Events are debounced internally to prevent storms
	// during batch operations like `apt upgrade`.
	Events() <-chan struct{}

	// Start begins the event loop. Must be called before UpdatePaths
	// or Events. Subsequent calls are no-ops.
	Start(ctx context.Context) error

	// Close releases all fsnotify resources.
	Close() error
}

// NoopPathWatcher implements PathWatcher with no-op behavior. Useful as
// a default for tests and for deployments that don't need fast file-
// replacement detection (the reconciler tick will still pick up changes
// eventually).
type NoopPathWatcher struct {
	ch chan struct{}
}

// NewNoopPathWatcher returns a PathWatcher that never fires events.
func NewNoopPathWatcher() *NoopPathWatcher {
	return &NoopPathWatcher{ch: make(chan struct{})}
}

func (n *NoopPathWatcher) UpdatePaths([]string) error  { return nil }
func (n *NoopPathWatcher) Events() <-chan struct{}     { return n.ch }
func (n *NoopPathWatcher) Start(context.Context) error { return nil }
func (n *NoopPathWatcher) Close() error                { return nil }

// fsnotifyPathWatcher watches the PARENT DIRECTORY of each path rather
// than the path itself. This is the standard inotify pattern for
// detecting file replacement: when a package manager renames a new
// file into place, the inotify watch on the old inode is unlinked but
// the watch on the parent directory still receives CREATE / MOVED_TO
// events with the relevant filename.
//
// Watching parent directories has a noise cost — every change to any
// file in /usr/bin fires for our /usr/bin/bash watch. We filter by
// filename on receipt and debounce so the cost is bounded.
type fsnotifyPathWatcher struct {
	watcher *fsnotify.Watcher
	out     chan struct{}

	mu         sync.Mutex
	watchDirs  map[string]int  // directory → refcount (how many watched files in it)
	watchPaths map[string]bool // canonical absolute path → tracked

	debounce time.Duration

	// Lifecycle.
	started  bool
	stopOnce sync.Once
	stopCh   chan struct{}
}

// NewFsnotifyPathWatcher creates a path watcher with a 200ms debounce.
// Use a longer debounce if your filesystem activity is bursty (e.g.,
// monitoring /tmp); a shorter one to reduce the protection gap.
func NewFsnotifyPathWatcher() (*fsnotifyPathWatcher, error) {
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, fmt.Errorf("fsnotify: %w", err)
	}
	return &fsnotifyPathWatcher{
		watcher:    w,
		out:        make(chan struct{}, 1), // buffered so we never block
		watchDirs:  make(map[string]int),
		watchPaths: make(map[string]bool),
		debounce:   200 * time.Millisecond,
		stopCh:     make(chan struct{}),
	}, nil
}

func (p *fsnotifyPathWatcher) Events() <-chan struct{} { return p.out }

func (p *fsnotifyPathWatcher) Start(ctx context.Context) error {
	p.mu.Lock()
	if p.started {
		p.mu.Unlock()
		return nil
	}
	p.started = true
	p.mu.Unlock()

	go p.eventLoop(ctx)
	return nil
}

// UpdatePaths swaps the watched set. We diff the new and old sets:
// add watches for new directories, drop watches for now-unused ones.
// The refcount keeps a single watch live as long as ANY tracked file
// lives in that directory (avoids inotify watch exhaustion on dense
// directories like /usr/bin).
func (p *fsnotifyPathWatcher) UpdatePaths(paths []string) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	newSet := make(map[string]bool, len(paths))
	for _, raw := range paths {
		if raw == "" {
			continue
		}
		abs, err := filepath.Abs(raw)
		if err != nil {
			slog.Warn("pathwatcher: cannot resolve path", "path", raw, "err", err)
			continue
		}
		newSet[abs] = true
	}

	// Drop paths that are no longer watched — decrement parent-dir refcount.
	for abs := range p.watchPaths {
		if newSet[abs] {
			continue
		}
		delete(p.watchPaths, abs)
		dir := filepath.Dir(abs)
		p.watchDirs[dir]--
		if p.watchDirs[dir] <= 0 {
			delete(p.watchDirs, dir)
			if err := p.watcher.Remove(dir); err != nil {
				slog.Debug("pathwatcher: remove watch", "dir", dir, "err", err)
			}
		}
	}

	// Add new paths — increment parent-dir refcount; add fsnotify watch
	// if this is the first file in the directory.
	for abs := range newSet {
		if p.watchPaths[abs] {
			continue
		}
		p.watchPaths[abs] = true
		dir := filepath.Dir(abs)
		if p.watchDirs[dir] == 0 {
			if err := p.watcher.Add(dir); err != nil {
				slog.Warn("pathwatcher: add watch", "dir", dir, "err", err)
				// Don't propagate — a missing dir for /tmp/future_binary
				// is a legitimate operator pattern. The rule still
				// compiles to a key=0 inode entry; the reconciler tick
				// will pick up the file when it appears.
				continue
			}
		}
		p.watchDirs[dir]++
	}
	return nil
}

func (p *fsnotifyPathWatcher) Close() error {
	p.stopOnce.Do(func() { close(p.stopCh) })
	return p.watcher.Close()
}

// eventLoop reads fsnotify events, filters by whether the event's full
// path is in our watchPaths set, debounces, and emits a single signal
// for each debounce window.
//
// We treat CREATE, WRITE, REMOVE, RENAME, and CHMOD on tracked paths as
// "something might have changed, recompile." The debounce coalesces
// the storm produced by tools like dpkg / rpm that perform multiple
// operations per file (unlink old, rename new, chmod, etc.).
func (p *fsnotifyPathWatcher) eventLoop(ctx context.Context) {
	defer close(p.out)

	var debounceTimer *time.Timer
	var debounceCh <-chan time.Time

	fire := func() {
		select {
		case p.out <- struct{}{}:
		default:
			// out is already pending; one signal is enough.
		}
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-p.stopCh:
			return

		case ev, ok := <-p.watcher.Events:
			if !ok {
				return
			}
			// Filter to events on paths we actually track.
			p.mu.Lock()
			tracked := p.watchPaths[ev.Name]
			p.mu.Unlock()
			if !tracked {
				continue
			}
			if debounceTimer != nil {
				debounceTimer.Stop()
			}
			debounceTimer = time.NewTimer(p.debounce)
			debounceCh = debounceTimer.C
			slog.Debug("pathwatcher: tracked-path event",
				"path", ev.Name, "op", ev.Op.String())

		case err, ok := <-p.watcher.Errors:
			if !ok {
				return
			}
			slog.Warn("pathwatcher: fsnotify error", "err", err)

		case <-debounceCh:
			debounceCh = nil
			fire()
		}
	}
}

// PathsFromRules extracts the set of filesystem paths the compiler will
// stat() during IR generation. Used by the reconciler to keep the
// PathWatcher's watch set in sync with the current rule set.
//
// Paths are returned in insertion order with duplicates removed. Rules
// that don't reference a path (caps rules, rules using only Inode) are
// skipped silently — they have nothing to watch.
//
// Accepts []rules.Rule directly; the type assertion below matches any
// rule that satisfies the WatchedPath() string method. Concrete rule
// types declare this in their own packages.
func PathsFromRules(parsed []interface{ WatchedPath() string }) []string {
	seen := make(map[string]bool, len(parsed))
	out := make([]string, 0, len(parsed))
	for _, r := range parsed {
		p := r.WatchedPath()
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}
