package metrics

import (
	"fmt"
	"runtime"
	"sync/atomic"
	"testing"
)

func TestFallbackEventRingOrderAndWrap(t *testing.T) {
	r := NewFallbackEventRing()
	if got := r.Events(); len(got) != 0 {
		t.Fatalf("empty ring returned %d events", len(got))
	}
	for i := 0; i < 5; i++ {
		r.Add(FallbackEvent{Error: fmt.Sprint(i)})
	}
	if got := r.Events(); len(got) != 5 || got[0].Error != "0" || got[4].Error != "4" {
		t.Fatalf("events = %+v", got)
	}
	for i := 5; i < 250; i++ {
		r.Add(FallbackEvent{Error: fmt.Sprint(i)})
	}
	got := r.Events()
	if len(got) != 100 || got[0].Error != "150" || got[99].Error != "249" {
		t.Fatalf("wrapped: len=%d first=%s last=%s", len(got), got[0].Error, got[99].Error)
	}
	m := NewMetrics()
	m.FallbackEventRing().Add(FallbackEvent{Error: "x"})
	if len(m.FallbackEventRing().Events()) != 1 {
		t.Fatal("metrics ring not wired")
	}
}

func TestDropCounters(t *testing.T) {
	m := NewMetrics()
	m.IncUDPWorkerDrops()
	m.IncUDPWorkerDrops()
	m.IncPrefetchDrops()
	if m.UDPWorkerDrops() != 2 || m.PrefetchDrops() != 1 {
		t.Fatalf("udp=%d prefetch=%d", m.UDPWorkerDrops(), m.PrefetchDrops())
	}
}

// TestGetOrCreateRecheckUnderWriteLock drives the double-checked-locking
// branch deterministically: the key appears between the read-locked miss
// and the write lock, and the existing counter must be returned.
func TestGetOrCreateRecheckUnderWriteLock(t *testing.T) {
	if raceEnabled {
		// The test plants the key from outside the lock protocol on
		// purpose (that is the interleaving being simulated), which the
		// race detector rightly flags. The branch is covered in plain runs.
		t.Skip("simulated interleaving is not race-clean by construction")
	}
	m := NewMetrics()
	mp := map[string]*atomic.Int64{}
	m.mu.RLock()
	res := make(chan *atomic.Int64)
	go func() { res <- m.getOrCreate(mp, "k") }()
	// Once the goroutine is queued on Lock, new readers are refused.
	for m.mu.TryRLock() {
		m.mu.RUnlock()
		runtime.Gosched()
	}
	existing := &atomic.Int64{}
	mp["k"] = existing
	m.mu.RUnlock()
	if got := <-res; got != existing {
		t.Fatal("getOrCreate replaced a counter created concurrently")
	}
}
