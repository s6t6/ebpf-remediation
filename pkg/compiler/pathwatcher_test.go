package compiler

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestNoopPathWatcherEmitsNothing(t *testing.T) {
	w := NewNoopPathWatcher()
	if err := w.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-w.Events():
		t.Error("noop watcher should not emit events")
	case <-time.After(50 * time.Millisecond):
	}
	if err := w.UpdatePaths([]string{"/anywhere"}); err != nil {
		t.Errorf("UpdatePaths should not error: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
}

func TestPathsFromRulesDeduplicatesAndSkipsEmpty(t *testing.T) {
	type fake struct{ p string }
	wp := func(p string) interface{ WatchedPath() string } { return fakePath{p} }
	got := PathsFromRules([]interface{ WatchedPath() string }{
		wp("/bin/bash"),
		wp(""), // skipped
		wp("/bin/bash"),
		wp("/usr/bin/python3"),
	})
	if len(got) != 2 {
		t.Fatalf("expected 2 unique paths, got %d: %v", len(got), got)
	}
	if got[0] != "/bin/bash" || got[1] != "/usr/bin/python3" {
		t.Errorf("order/content: %v", got)
	}
	_ = fake{}
}

type fakePath struct{ p string }

func (f fakePath) WatchedPath() string { return f.p }

// TestFsnotifyPathWatcherDetectsAtomicReplace simulates the apt-upgrade
// pattern: a file is removed and a new file is created at the same path.
// The watcher must emit an event within the debounce window.
func TestFsnotifyPathWatcherDetectsAtomicReplace(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "bash")
	if err := os.WriteFile(target, []byte("old"), 0755); err != nil {
		t.Fatal(err)
	}

	w, err := NewFsnotifyPathWatcher()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	// Shorter debounce for tests so we don't wait the full 200ms default.
	w.debounce = 20 * time.Millisecond

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := w.Start(ctx); err != nil {
		t.Fatal(err)
	}

	if err := w.UpdatePaths([]string{target}); err != nil {
		t.Fatal(err)
	}

	// Atomic replace: write a new file then mv-in. We do this in two
	// steps because os.Rename's atomicity is exactly what triggers
	// CREATE + RENAME events that we want to coalesce.
	tmp := filepath.Join(dir, "bash.new")
	if err := os.WriteFile(tmp, []byte("new contents — different inode"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, target); err != nil {
		t.Fatal(err)
	}

	select {
	case <-w.Events():
		// success
	case <-time.After(500 * time.Millisecond):
		t.Fatal("watcher didn't fire within 500ms of atomic replace")
	}
}

// TestFsnotifyPathWatcherIgnoresUnrelatedFiles guarantees we don't
// flood the reconciler with events from every file in the parent dir.
func TestFsnotifyPathWatcherIgnoresUnrelatedFiles(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "protected")
	other := filepath.Join(dir, "other")

	if err := os.WriteFile(target, []byte("a"), 0644); err != nil {
		t.Fatal(err)
	}

	w, err := NewFsnotifyPathWatcher()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	w.debounce = 20 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := w.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if err := w.UpdatePaths([]string{target}); err != nil {
		t.Fatal(err)
	}

	// Touch the unrelated file in the same directory.
	if err := os.WriteFile(other, []byte("noise"), 0644); err != nil {
		t.Fatal(err)
	}

	select {
	case <-w.Events():
		t.Error("watcher fired for unrelated file in same parent directory")
	case <-time.After(150 * time.Millisecond):
		// expected
	}
}

// TestFsnotifyPathWatcherRefcountReleasesDirectory verifies that removing
// the last watched file in a directory drops the inotify watch — so we
// don't leak inotify fds as the rule set changes.
func TestFsnotifyPathWatcherRefcountReleasesDirectory(t *testing.T) {
	dirA := t.TempDir()
	dirB := t.TempDir()
	a := filepath.Join(dirA, "f")
	b := filepath.Join(dirB, "f")
	for _, p := range []string{a, b} {
		if err := os.WriteFile(p, nil, 0644); err != nil {
			t.Fatal(err)
		}
	}

	w, err := NewFsnotifyPathWatcher()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()

	if err := w.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := w.UpdatePaths([]string{a, b}); err != nil {
		t.Fatal(err)
	}
	if got := len(w.watchDirs); got != 2 {
		t.Errorf("after first UpdatePaths: watchDirs=%d, want 2", got)
	}

	// Shrink the set — only `a` remains; dirB's watch should be released.
	if err := w.UpdatePaths([]string{a}); err != nil {
		t.Fatal(err)
	}
	if got := len(w.watchDirs); got != 1 {
		t.Errorf("after shrink: watchDirs=%d, want 1", got)
	}
	if _, stillWatching := w.watchDirs[dirA]; !stillWatching {
		t.Error("dirA watch should still exist")
	}
	if _, stillWatching := w.watchDirs[dirB]; stillWatching {
		t.Error("dirB watch should have been released")
	}
}
