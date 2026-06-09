package ebpf

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sync"

	ciliumebpf "github.com/cilium/ebpf"
	"github.com/s6t6/ebpf-remediation/pkg/rules"
)

// swapRecord tracks one completed atomic inner-map swap so it can be rolled back
// if a later swap in the same ApplyAtomic call fails.
type swapRecord struct {
	outer    *ciliumebpf.Map
	outerKey []byte
	oldInner *ciliumebpf.Map // may be nil if there was no previous inner map
	newInner *ciliumebpf.Map
}

// DefaultMapInjector implements MapInjector using pinned eBPF maps.
// Maps are opened lazily on first access and cached for the lifetime of the injector.
type DefaultMapInjector struct {
	mu        sync.RWMutex
	pinPrefix string
	maps      map[string]*ciliumebpf.Map
}

// NewMapInjector creates a MapInjector operating on maps pinned under pinPrefix.
func NewMapInjector(pinPrefix string) (*DefaultMapInjector, error) {
	return &DefaultMapInjector{
		pinPrefix: pinPrefix,
		maps:      make(map[string]*ciliumebpf.Map),
	}, nil
}

func (inj *DefaultMapInjector) openMap(name string) (*ciliumebpf.Map, error) {
	// Fast path: read-lock cache lookup.
	inj.mu.RLock()
	m, ok := inj.maps[name]
	inj.mu.RUnlock()
	if ok {
		return m, nil
	}

	// Slow path: acquire write lock and re-check before LoadPinnedMap.
	//
	// The previous version released the read lock, called LoadPinnedMap
	// unguarded, then took the write lock and stored. Two goroutines
	// hitting that simultaneously both opened a fresh kernel FD; the
	// second Put orphaned the first cilium/ebpf.Map. The GC finalizer
	// on the orphaned object eventually called Close(), invalidating
	// the FD — and any caller that captured a pointer to that first
	// instance hit EBADF on the next operation.
	//
	// Double-checked locking under a single write lock is the standard
	// fix. LoadPinnedMap is a syscall, not a network call — holding the
	// write lock during it is short and serialises first-time opens
	// without starving the read-lock fast path on warm cache hits.
	inj.mu.Lock()
	defer inj.mu.Unlock()
	if m, ok = inj.maps[name]; ok {
		return m, nil
	}

	path := filepath.Join(inj.pinPrefix, name)
	loaded, err := ciliumebpf.LoadPinnedMap(path, nil)
	if err != nil {
		return nil, fmt.Errorf("open map %q: %w", name, err)
	}
	inj.maps[name] = loaded
	return loaded, nil
}

// ApplyAtomic performs a transactional policy update.
//
// For maps backed by HASH_OF_MAPS: creates a new inner map, populates it,
// then atomically swaps the inner map FD at key 0 of the outer map.
// If any swap fails, already-completed swaps are rolled back.
//
// For plain HASH/LRU_HASH maps: falls back to a batch write (individually
// atomic per entry, not across the whole set).
func (inj *DefaultMapInjector) ApplyAtomic(ctx context.Context, irs []rules.IR) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}

	batches := GroupIRsByMap(irs)
	var done []swapRecord

	for _, batch := range batches {
		outer, err := inj.openMap(batch.MapName)
		if err != nil {
			inj.rollback(done)
			return fmt.Errorf("apply atomic: %w", err)
		}

		info, err := outer.Info()
		if err != nil {
			inj.rollback(done)
			return fmt.Errorf("apply atomic %q: map info: %w", batch.MapName, err)
		}

		if info.Type == ciliumebpf.HashOfMaps {
			rec, err := inj.atomicSwap(outer, batch.Entries)
			if err != nil {
				inj.rollback(done)
				return fmt.Errorf("apply atomic %q: %w", batch.MapName, err)
			}
			done = append(done, rec)
		} else {
			// Plain map: individual puts. Not a full atomic swap but functionally
			// correct for LRU_HASH state maps that don't require all-or-nothing.
			for _, ir := range batch.Entries {
				if err := outer.Put(ir.Key, ir.Value); err != nil {
					inj.rollback(done)
					return fmt.Errorf("apply atomic %q: write entry: %w", batch.MapName, err)
				}
			}
		}
	}

	// All swaps succeeded — release old inner maps.
	for _, rec := range done {
		if rec.oldInner != nil {
			rec.oldInner.Close()
		}
		rec.newInner.Close()
	}
	return nil
}

// atomicSwap creates a new inner map, populates it, and swaps it atomically
// into the outer HASH_OF_MAPS at key 0.
func (inj *DefaultMapInjector) atomicSwap(outer *ciliumebpf.Map, entries []rules.IR) (swapRecord, error) {
	outerInfo, err := outer.Info()
	if err != nil {
		return swapRecord{}, fmt.Errorf("outer map info: %w", err)
	}

	newInner, err := ciliumebpf.NewMap(&ciliumebpf.MapSpec{
		Type:       ciliumebpf.Hash,
		KeySize:    outerInfo.KeySize,
		ValueSize:  outerInfo.ValueSize,
		MaxEntries: uint32(max(len(entries)*2, 64)),
	})
	if err != nil {
		return swapRecord{}, fmt.Errorf("create inner map: %w", err)
	}

	for _, ir := range entries {
		if err := newInner.Put(ir.Key, ir.Value); err != nil {
			newInner.Close()
			return swapRecord{}, fmt.Errorf("populate inner map: %w", err)
		}
	}

	outerKey := make([]byte, 4) // fixed key 0 for the single inner map slot

	// Read current inner map FD for rollback.
	var oldInnerID ciliumebpf.MapID
	var oldInner *ciliumebpf.Map
	if err := outer.Lookup(&outerKey[0], &oldInnerID); err == nil && oldInnerID != 0 {
		oldInner, _ = ciliumebpf.NewMapFromID(oldInnerID)
	}

	if err := outer.Put(outerKey, newInner); err != nil {
		newInner.Close()
		if oldInner != nil {
			oldInner.Close()
		}
		return swapRecord{}, fmt.Errorf("swap inner map: %w", err)
	}

	return swapRecord{outer: outer, outerKey: outerKey, oldInner: oldInner, newInner: newInner}, nil
}

func (inj *DefaultMapInjector) rollback(done []swapRecord) {
	for _, rec := range done {
		if rec.oldInner != nil {
			_ = rec.outer.Put(rec.outerKey, rec.oldInner)
			rec.oldInner.Close()
		}
		rec.newInner.Close()
	}
}

// ApplyIncremental writes individual IR entries directly into maps without a full swap.
// Safe for runtime state maps (blocklists, rate limit overrides).
func (inj *DefaultMapInjector) ApplyIncremental(ctx context.Context, irs []rules.IR) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}

	for _, ir := range irs {
		m, err := inj.openMap(ir.MapName)
		if err != nil {
			return fmt.Errorf("apply incremental: %w", err)
		}
		if err := m.Put(ir.Key, ir.Value); err != nil {
			return fmt.Errorf("apply incremental %q: %w", ir.MapName, err)
		}
	}
	return nil
}

// Delete removes specific keys from a named map.
func (inj *DefaultMapInjector) Delete(ctx context.Context, mapName string, keys [][]byte) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}

	m, err := inj.openMap(mapName)
	if err != nil {
		return fmt.Errorf("delete from %q: %w", mapName, err)
	}

	for _, key := range keys {
		if err := m.Delete(key); err != nil {
			// Ignore "key does not exist" — idempotent delete.
			if isMapKeyNotFound(err) {
				continue
			}
			return fmt.Errorf("delete from %q: %w", mapName, err)
		}
	}
	return nil
}

// Snapshot reads all current entries from a named map.
// SourceRuleID is left empty — the map itself doesn't store rule IDs.
func (inj *DefaultMapInjector) Snapshot(ctx context.Context, mapName string) ([]rules.IR, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	default:
	}

	m, err := inj.openMap(mapName)
	if err != nil {
		return nil, fmt.Errorf("snapshot %q: %w", mapName, err)
	}

	info, err := m.Info()
	if err != nil {
		return nil, fmt.Errorf("snapshot %q: map info: %w", mapName, err)
	}

	key := make([]byte, info.KeySize)
	value := make([]byte, info.ValueSize)

	var irs []rules.IR
	iter := m.Iterate()
	for iter.Next(&key, &value) {
		irs = append(irs, rules.IR{
			MapName: mapName,
			Key:     append([]byte(nil), key...),
			Value:   append([]byte(nil), value...),
		})
	}
	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("snapshot %q: iterate: %w", mapName, err)
	}
	return irs, nil
}

// MapNames returns the names of all maps currently open in the injector.
func (inj *DefaultMapInjector) MapNames(_ context.Context) ([]string, error) {
	inj.mu.RLock()
	names := make([]string, 0, len(inj.maps))
	for name := range inj.maps {
		names = append(names, name)
	}
	inj.mu.RUnlock()
	return names, nil
}

// Close releases all held map file descriptors.
func (inj *DefaultMapInjector) Close() error {
	inj.mu.Lock()
	defer inj.mu.Unlock()
	for _, m := range inj.maps {
		m.Close()
	}
	inj.maps = make(map[string]*ciliumebpf.Map)
	return nil
}

func isMapKeyNotFound(err error) bool {
	return errors.Is(err, ciliumebpf.ErrKeyNotExist)
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
