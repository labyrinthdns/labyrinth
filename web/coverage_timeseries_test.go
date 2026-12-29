package web

import (
	"testing"
	"time"
)

// The aggregator keeps a test-injectable "current" mirror. These tests drive
// the shim paths that handle a mirror injected before any Record.

func TestTimeSeries_InjectedMirrorIsFlushedOnFirstRotate(t *testing.T) {
	ts := NewTimeSeriesAggregator()
	old := time.Now().Add(-10 * time.Second).Truncate(time.Second).UTC()
	ts.current = &activeBucket{ts: old, queries: 4, cacheHits: 3, cacheMisses: 1, totalLatency: 8}

	ts.Record(true, 1, false)

	snap := ts.Snapshot(time.Minute)
	if len(snap) != 2 {
		t.Fatalf("snapshot = %+v", snap)
	}
	if snap[0].Timestamp != old.Format(time.RFC3339) || snap[0].Queries != 4 || snap[0].AvgLatencyMs != 2 {
		t.Fatalf("flushed mirror bucket = %+v", snap[0])
	}
	if snap[1].Queries != 1 || snap[1].CacheHits != 1 {
		t.Fatalf("live bucket = %+v", snap[1])
	}
}

func TestTimeSeries_FlushCurrentLockedStates(t *testing.T) {
	ts := NewTimeSeriesAggregator()
	ts.mu.Lock()
	ts.flushCurrentLocked() // nothing recorded, nothing injected: no-op
	n := len(ts.buckets)
	ts.mu.Unlock()
	if n != 0 {
		t.Fatalf("empty flush produced %d buckets", n)
	}

	// Injected mirror with zero queries seals as an empty bucket.
	stamp := time.Unix(1_700_000_000, 0).UTC()
	ts.mu.Lock()
	ts.current = &activeBucket{ts: stamp, fallbackQueries: 5}
	ts.flushCurrentLocked()
	got := ts.buckets
	cur := ts.current
	ts.flushMirrorLocked() // current already nil: no-op
	ts.mu.Unlock()
	if len(got) != 1 || got[0].Timestamp != stamp.Format(time.RFC3339) || got[0].Queries != 0 || got[0].FallbackQueries != 0 {
		t.Fatalf("zero-query mirror flush = %+v", got)
	}
	if cur != nil {
		t.Fatal("mirror not cleared after flush")
	}
}

func TestTimeSeries_RotateLockedWithInjectedMirror(t *testing.T) {
	ts := NewTimeSeriesAggregator()
	now := time.Now()
	ts.mu.Lock()
	// syncMirrorLocked before any Record leaves state alone.
	ts.syncMirrorLocked()
	if ts.current != nil {
		ts.mu.Unlock()
		t.Fatal("syncMirrorLocked created a mirror without a current second")
	}
	// Mirror already at the current bucket start: kept as-is.
	same := &activeBucket{ts: now.Truncate(bucketInterval), queries: 2}
	ts.current = same
	ts.rotateLocked(now)
	if ts.current != same || len(ts.buckets) != 0 || ts.curSec.Load() != 0 {
		ts.mu.Unlock()
		t.Fatal("mirror at current bucket start was rotated")
	}
	// Stale mirror: sealed, and a fresh second starts.
	ts.current = &activeBucket{ts: now.Add(-5 * time.Second).Truncate(time.Second), queries: 7}
	ts.rotateLocked(now)
	if len(ts.buckets) != 1 || ts.buckets[0].Queries != 7 || ts.curSec.Load() != now.Unix() {
		ts.mu.Unlock()
		t.Fatalf("stale mirror rotate: buckets=%+v cur=%d", ts.buckets, ts.curSec.Load())
	}
	ts.mu.Unlock()

	// No mirror and no current second: rotateLocked just starts one.
	ts2 := NewTimeSeriesAggregator()
	ts2.mu.Lock()
	ts2.rotateLocked(now)
	started := ts2.curSec.Load()
	ts2.mu.Unlock()
	if started != now.Unix() {
		t.Fatalf("curSec = %d, want %d", started, now.Unix())
	}
}

func TestTimeSeries_SnapshotSkipsCorruptTimestampsAndLatestBuckets(t *testing.T) {
	ts := NewTimeSeriesAggregator()
	base := time.Now().Add(-3 * time.Second).Truncate(time.Second).UTC()
	ts.mu.Lock()
	ts.buckets = append(ts.buckets,
		Bucket{Timestamp: "garbage", Queries: 99},
		Bucket{Timestamp: base.Format(time.RFC3339), Queries: 1},
		Bucket{Timestamp: base.Add(time.Second).Format(time.RFC3339), Queries: 2},
		Bucket{Timestamp: base.Add(2 * time.Second).Format(time.RFC3339), Queries: 3},
	)
	ts.mu.Unlock()

	for _, b := range ts.Snapshot(time.Minute) {
		if b.Timestamp == "garbage" {
			t.Fatal("corrupt bucket returned from Snapshot")
		}
	}
	if got := ts.LatestBuckets(0); got != nil {
		t.Fatalf("LatestBuckets(0) = %v", got)
	}
	latest := ts.LatestBuckets(1)
	if len(latest) != 1 || latest[0].Queries != 3 {
		t.Fatalf("LatestBuckets(1) = %+v", latest)
	}
}

func TestTimeSeries_ForceRotateForTestWithoutRecord(t *testing.T) {
	ts := NewTimeSeriesAggregator()
	ts.ForceRotateForTest() // nothing to do
	ts.mu.Lock()
	n := len(ts.buckets)
	ts.current = &activeBucket{ts: time.Unix(1_700_000_100, 0).UTC(), queries: 3, totalLatency: 3}
	ts.mu.Unlock()
	if n != 0 {
		t.Fatalf("no-op ForceRotate produced %d buckets", n)
	}
	ts.ForceRotateForTest()
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if len(ts.buckets) != 1 || ts.buckets[0].Queries != 3 || ts.buckets[0].AvgLatencyMs != 1 || ts.current != nil {
		t.Fatalf("ForceRotate with mirror: %+v current=%v", ts.buckets, ts.current)
	}
}
