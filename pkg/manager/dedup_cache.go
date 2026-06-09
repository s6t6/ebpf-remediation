package manager

import (
	"container/list"
	"time"
)

// dedupCache is a bounded LRU keyed by string with a per-entry expiry.
// Capacity is hard — once full, the next insert evicts the oldest entry
// (which is also the one closest to expiry, since all entries use the
// same dedup window).
//
// This replaces a plain map that could grow without bound under a
// volumetric spoofed-source attack. With 100k spoofed packets/sec and a
// 10s dedup window, a naive map would accumulate 1M entries in 10s and
// either OOM-kill the daemon or trigger heavy GC pauses. The bounded
// cache keeps memory usage strictly proportional to its capacity.
//
// Not goroutine-safe — callers must serialise access externally
// (the remediator holds its own mutex around all dedup operations).
type dedupCache struct {
	cap   int
	items map[string]*list.Element // key → list element
	order *list.List               // *dedupEntry, front = most recent
}

type dedupEntry struct {
	key    string
	expiry time.Time
}

// newDedupCache returns an empty cache with the given capacity. Capacity
// must be > 0; the caller validates this.
func newDedupCache(cap int) *dedupCache {
	return &dedupCache{
		cap:   cap,
		items: make(map[string]*list.Element, cap),
		order: list.New(),
	}
}

// Set inserts or refreshes key with the given expiry. If insertion would
// exceed capacity, the oldest entry is evicted and its key returned —
// callers can use the returned value for observability (e.g. logging the
// fact that an entry was evicted before it would have otherwise expired).
//
// All cache methods tolerate a nil receiver as a no-op so that tests
// constructing partial &defaultRemediator{} literals don't have to
// initialise the cache.
func (d *dedupCache) Set(key string, expiry time.Time) (evicted string) {
	if d == nil {
		return ""
	}
	if el, ok := d.items[key]; ok {
		el.Value.(*dedupEntry).expiry = expiry
		d.order.MoveToFront(el)
		return ""
	}
	el := d.order.PushFront(&dedupEntry{key: key, expiry: expiry})
	d.items[key] = el

	if d.order.Len() > d.cap {
		oldest := d.order.Back()
		if oldest != nil {
			entry := oldest.Value.(*dedupEntry)
			d.order.Remove(oldest)
			delete(d.items, entry.key)
			return entry.key
		}
	}
	return ""
}

// Get returns (expiry, true) if key is present and not yet expired at
// `now`. Expired entries are evicted in place, so a Get-then-Set cycle
// after expiry produces a brand-new entry.
func (d *dedupCache) Get(key string, now time.Time) (time.Time, bool) {
	if d == nil {
		return time.Time{}, false
	}
	el, ok := d.items[key]
	if !ok {
		return time.Time{}, false
	}
	entry := el.Value.(*dedupEntry)
	if now.After(entry.expiry) {
		d.order.Remove(el)
		delete(d.items, key)
		return time.Time{}, false
	}
	return entry.expiry, true
}

// GC removes every entry whose expiry has passed at `now`. Because all
// entries share the same dedup window length, insertion order tracks
// expiry order — so we walk back-to-front and stop as soon as we hit
// an entry that's still live.
//
// Note: this is an optimisation, not a correctness requirement. Get()
// already evicts on demand. GC is useful for keeping the map small
// even when traffic to specific sources stops.
func (d *dedupCache) GC(now time.Time) {
	if d == nil {
		return
	}
	for el := d.order.Back(); el != nil; {
		entry := el.Value.(*dedupEntry)
		if !now.After(entry.expiry) {
			// Front-of-back is live; all entries closer to the front
			// were inserted later so they're also live. Stop.
			return
		}
		prev := el.Prev()
		d.order.Remove(el)
		delete(d.items, entry.key)
		el = prev
	}
}

// Len returns the current number of entries in the cache. Zero on nil.
func (d *dedupCache) Len() int {
	if d == nil {
		return 0
	}
	return d.order.Len()
}
