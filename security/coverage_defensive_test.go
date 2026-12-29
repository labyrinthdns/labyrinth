package security

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestCIDRPanicsOnMalformedEntry(t *testing.T) {
	defer func() {
		r := recover()
		if r == nil || !strings.Contains(r.(string), "malformed reserved CIDR") {
			t.Fatalf("recover = %v", r)
		}
	}()
	cidr("not-a-cidr")
}

func TestRefreshHeapEntryLockedDesyncIsNoop(t *testing.T) {
	rl := NewRateLimiter(10, 10)
	// No heap yet.
	rl.refreshHeapEntryLocked(&tokenBucket{})
	rl.Allow("192.0.2.1")
	tb := rl.clients["192.0.2.1"]
	// Bucket without a heap node.
	rl.refreshHeapEntryLocked(&tokenBucket{lastTime: time.Now()})
	// Heap node whose index no longer points at it.
	stray := &evictHeapEntry{ip: "192.0.2.9", index: 0}
	rl.refreshHeapEntryLocked(&tokenBucket{entry: stray})
	// Index out of range.
	rl.refreshHeapEntryLocked(&tokenBucket{entry: &evictHeapEntry{index: 99}})
	if (*rl.evictHeap)[0] != tb.entry || rl.evictHeap.Len() != 1 {
		t.Fatal("desynchronised refresh must not modify the heap")
	}
}

func TestRateLimiterCleanupRebuildsStaleHeap(t *testing.T) {
	rl := NewRateLimiter(10, 10)
	rl.cleanup = 20 * time.Millisecond
	for _, ip := range []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"} {
		rl.Allow(ip)
	}
	// Age every bucket except one so the cleanup tick drops them from the
	// map, leaving 3 stale heap nodes against 1 live client (> 2*1+1).
	rl.mu.Lock()
	old := time.Now().Add(-time.Hour)
	for ip, tb := range rl.clients {
		if ip != "192.0.2.4" {
			tb.lastTime = old
		}
	}
	rl.mu.Unlock()
	// Keep the survivor fresh while the ticker runs.
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { rl.StartCleanup(ctx); close(done) }()
	deadline := time.Now().Add(2 * time.Second)
	for {
		rl.Allow("192.0.2.4")
		rl.mu.Lock()
		n, hl := len(rl.clients), rl.evictHeap.Len()
		rl.mu.Unlock()
		if n == 1 && hl == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("clients=%d heap=%d after cleanup", n, hl)
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	rl.mu.Lock()
	defer rl.mu.Unlock()
	if (*rl.evictHeap)[0] != rl.clients["192.0.2.4"].entry {
		t.Fatal("rebuilt heap is not linked to the live bucket")
	}
}

func TestRRLEntryCapEvictsOldest(t *testing.T) {
	r := NewRRL(5, 2, 24, 56)
	r.maxEntries = 2
	r.AllowResponse("10.0.0.1", "a.example.", "NOERROR")
	time.Sleep(time.Millisecond)
	r.AllowResponse("10.0.1.1", "b.example.", "NOERROR")
	r.AllowResponse("10.0.2.1", "c.example.", "NOERROR")
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.entries) != 2 {
		t.Fatalf("entries = %d, want 2", len(r.entries))
	}
	for k := range r.entries {
		if k.qname == "a.example." {
			t.Fatal("oldest entry survived the cap")
		}
	}
}

func TestRRLEvictOldestEmptyHeap(t *testing.T) {
	r := NewRRL(5, 2, 24, 56)
	r.mu.Lock()
	r.evictOldestLocked() // must not panic
	r.mu.Unlock()
}
