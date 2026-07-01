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
	// The dedupCache intentionally tolerates nil receivers to allow tests
	// that construct partial &defaultRemediator{} literals without having
	// to initialize the cache. This test verifies the contract:
	// nil receiver → all methods are safe no-ops that return zero values.
	var d *dedupCache // nil
	
	// Test Set on nil: must return empty string (no eviction)
	if got := d.Set("k", time.Now()); got != "" {
		t.Errorf("Set on nil: got %q, want empty", got)
	}
	
	// Test Get on nil: must return false (key not found)
	if _, ok := d.Get("k", time.Now()); ok {
		t.Error("Get on nil: should return false (key not found)")
	}
	
	// Test GC on nil: must not panic
	d.GC(time.Now())
	
	// Test Len on nil: must return 0
	if d.Len() != 0 {
		t.Errorf("Len on nil: got %d, want 0", d.Len())
	}
	
	// Verify that nil receiver produces the same results as an empty cache
	empty := newDedupCache(8)
	
	// Empty cache Set returns no eviction
	if got := empty.Set("k", time.Now()); got != "" {
		t.Errorf("Set on empty: got %q, want empty", got)
	}
	// Reset to truly empty for comparison
	empty = newDedupCache(8)
	
	// Empty cache Get returns false
	if _, ok := empty.Get("k", time.Now()); ok {
		t.Error("Get on empty: should return false")
	}
	
	// Empty cache Len returns 0
	if empty.Len() != 0 {
		t.Errorf("Len on empty: got %d, want 0", empty.Len())
	}
}
