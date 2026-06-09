package manager

import (
	"fmt"
	"testing"
	"time"
)

func TestDedupCacheSetGetWithinExpiry(t *testing.T) {
	d := newDedupCache(8)
	exp := time.Now().Add(time.Minute)
	d.Set("k", exp)
	got, ok := d.Get("k", time.Now())
	if !ok {
		t.Fatal("expected entry to be present")
	}
	if !got.Equal(exp) {
		t.Errorf("expiry: got %v want %v", got, exp)
	}
}

func TestDedupCacheGetEvictsExpired(t *testing.T) {
	d := newDedupCache(8)
	d.Set("k", time.Now().Add(-time.Second)) // already expired
	if _, ok := d.Get("k", time.Now()); ok {
		t.Error("expired entry should not be reported as present")
	}
	if d.Len() != 0 {
		t.Errorf("expired entry should be evicted on Get, len=%d", d.Len())
	}
}

func TestDedupCacheCapacityEvictsOldest(t *testing.T) {
	d := newDedupCache(3)
	now := time.Now().Add(time.Hour)
	d.Set("a", now)
	d.Set("b", now)
	d.Set("c", now)
	// 4th insert must evict the oldest ("a")
	evicted := d.Set("d", now)
	if evicted != "a" {
		t.Errorf("evicted: got %q, want %q", evicted, "a")
	}
	if _, ok := d.Get("a", time.Now()); ok {
		t.Error("evicted entry should be gone")
	}
	if d.Len() != 3 {
		t.Errorf("len after eviction: got %d, want 3", d.Len())
	}
}

func TestDedupCacheRefreshMovesToFront(t *testing.T) {
	d := newDedupCache(3)
	now := time.Now().Add(time.Hour)
	d.Set("a", now)
	d.Set("b", now)
	d.Set("c", now)
	// Touch "a" — moves it to front (most recent), so "b" becomes oldest
	d.Set("a", now.Add(time.Minute))
	evicted := d.Set("d", now)
	if evicted != "b" {
		t.Errorf("after refresh of a, oldest should be b; got %q", evicted)
	}
}

func TestDedupCacheGCWalksBackToFrontAndStops(t *testing.T) {
	d := newDedupCache(8)
	now := time.Now()
	// Insertion order: oldest -> newest = old1, old2, live
	d.Set("old1", now.Add(-2*time.Second))
	d.Set("old2", now.Add(-time.Second))
	d.Set("live", now.Add(time.Minute))
	d.GC(now)
	if _, ok := d.Get("old1", now); ok {
		t.Error("old1 should be GC'd")
	}
	if _, ok := d.Get("old2", now); ok {
		t.Error("old2 should be GC'd")
	}
	if _, ok := d.Get("live", now); !ok {
		t.Error("live should still be present")
	}
}

func TestDedupCacheBoundedUnderFlood(t *testing.T) {
	// Simulate a spoofed-source flood: insert 100x cap unique entries.
	// Memory bound must hold.
	cap := 64
	d := newDedupCache(cap)
	now := time.Now().Add(time.Hour)
	for i := 0; i < 100*cap; i++ {
		d.Set(fmt.Sprintf("src-%d", i), now)
	}
	if d.Len() != cap {
		t.Errorf("cache exceeded capacity: len=%d cap=%d", d.Len(), cap)
	}
}

func TestDedupCacheNilSafe(t *testing.T) {
	var d *dedupCache // nil
	// All methods must be safe no-ops on nil receiver.
	if got := d.Set("k", time.Now()); got != "" {
		t.Errorf("Set on nil: got %q, want empty", got)
	}
	if _, ok := d.Get("k", time.Now()); ok {
		t.Error("Get on nil: should not find anything")
	}
	d.GC(time.Now()) // must not panic
	if d.Len() != 0 {
		t.Errorf("Len on nil: got %d, want 0", d.Len())
	}
}
