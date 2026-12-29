package cache

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/labyrinthdns/labyrinth/dns"
	"github.com/labyrinthdns/labyrinth/metrics"
)

func covA(name string, ttl uint32, last byte) dns.ResourceRecord {
	return dns.ResourceRecord{Name: name, Type: dns.TypeA, Class: dns.ClassIN, TTL: ttl, RDLength: 4, RData: []byte{192, 0, 2, last}}
}

// storeBackdated installs a positive entry as if Store had run `age` ago,
// keeping the eviction-queue metadata consistent with the entry.
func storeBackdated(c *Cache, name string, qtype uint16, ttl uint32, age time.Duration) *Entry {
	key := cacheKey{name: name, qtype: qtype, class: dns.ClassIN}
	e := &Entry{Records: []dns.ResourceRecord{covA(name, ttl, 1)}, InsertedAt: time.Now().Add(-age), OrigTTL: ttl}
	s := &c.shards[c.shardIndex(name)]
	s.mu.Lock()
	s.entries[key] = e
	s.pushEvictionEntry(key, e)
	s.mu.Unlock()
	return e
}

func entryFor(c *Cache, name string, qtype uint16) *Entry {
	s := &c.shards[c.shardIndex(name)]
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.entries[cacheKey{name: name, qtype: qtype, class: dns.ClassIN}]
}

func TestLaunchPrefetch_NoFuncReturnsFalse(t *testing.T) {
	c := NewCache(100, 1, 3600, 60, nil)
	if c.launchPrefetch("a.example.", dns.TypeA, dns.ClassIN, func() { t.Error("after must not run") }) {
		t.Fatal("launchPrefetch without a prefetch func must report not launched")
	}
}

func TestLaunchPrefetch_NilSemaphoreRunsUncapped(t *testing.T) {
	// A Cache literal (no NewCache*) has no semaphore; prefetch still runs
	// and the after hook fires once the callback returns.
	var got atomic.Value
	done := make(chan struct{})
	c := &Cache{prefetchFunc: func(name string, qtype, qclass uint16) { got.Store(name) }}
	if !c.launchPrefetch("lit.example.", dns.TypeAAAA, dns.ClassIN, func() { close(done) }) {
		t.Fatal("uncapped launch must report launched")
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("after hook never ran")
	}
	if got.Load() != "lit.example." {
		t.Fatalf("prefetch ran for %v", got.Load())
	}

	// nil after hook is tolerated.
	ran := make(chan struct{})
	c.prefetchFunc = func(string, uint16, uint16) { close(ran) }
	if !c.launchPrefetch("x.", dns.TypeA, dns.ClassIN, nil) {
		t.Fatal("launch must succeed")
	}
	select {
	case <-ran:
	case <-time.After(2 * time.Second):
		t.Fatal("prefetch never ran")
	}
}

func TestGet_PrefetchSaturatedClearsOneShotBit(t *testing.T) {
	m := metrics.NewMetrics()
	c := NewCache(100, 1, 3600, 60, m)
	c.prefetchSem = make(chan struct{}) // zero capacity: always saturated
	c.SetPrefetchEnabled(true)
	var calls atomic.Int64
	c.SetPrefetchFunc(func(string, uint16, uint16) { calls.Add(1) })

	// 100s TTL, 95s old: 5s remaining < 10% threshold.
	e := storeBackdated(c, "hot.example.com", dns.TypeA, 100, 95*time.Second)
	got, ok := c.Get("hot.example.com", dns.TypeA, dns.ClassIN)
	if !ok || got.Records[0].TTL == 0 || got.Records[0].TTL > 5 {
		t.Fatalf("Get = %v, %v; want decayed hit", got, ok)
	}
	if e.prefetched.Load() != 0 {
		t.Fatal("a dropped prefetch must clear the one-shot bit so a later hit can retry")
	}
	if _, ok := c.Get("hot.example.com", dns.TypeA, dns.ClassIN); !ok {
		t.Fatal("second Get must still hit")
	}
	if d := m.PrefetchDrops(); d != 2 {
		t.Fatalf("prefetch drops = %d, want 2 (each hit retried)", d)
	}
	if calls.Load() != 0 {
		t.Fatal("prefetch must not have run under a saturated cap")
	}
}

func TestGetStale_RefreshTriggerMetricAndSaturation(t *testing.T) {
	m := metrics.NewMetrics()
	c := NewCacheWithStale(100, 1, 3600, 60, true, 30, m)
	c.prefetchSem = make(chan struct{})
	c.SetPrefetchEnabled(true)
	c.SetPrefetchFunc(func(string, uint16, uint16) { t.Error("must not run when saturated") })

	e := storeBackdated(c, "stale.example.com", dns.TypeA, 10, 20*time.Second)
	for i := 0; i < 2; i++ {
		st, ok := c.GetStale("stale.example.com", dns.TypeA, dns.ClassIN)
		if !ok || st.Records[0].TTL != 30 {
			t.Fatalf("GetStale #%d = %v, %v", i, st, ok)
		}
		if e.staleRefreshing.Load() {
			t.Fatal("saturated refresh must clear the in-flight bit")
		}
	}
	snap := m.Snapshot()
	if snap.StaleWhileRefreshTriggers != 2 {
		t.Fatalf("stale-while-refresh triggers = %d, want 2", snap.StaleWhileRefreshTriggers)
	}
	if m.PrefetchDrops() != 2 {
		t.Fatalf("drops = %d, want 2", m.PrefetchDrops())
	}
}

func TestGetStale_RefreshClearsInFlightAfterCallback(t *testing.T) {
	c := NewCacheWithStale(100, 1, 3600, 60, true, 30, nil)
	c.SetPrefetchEnabled(true)
	release := make(chan struct{})
	var runs atomic.Int64
	c.SetPrefetchFunc(func(string, uint16, uint16) { runs.Add(1); <-release })
	e := storeBackdated(c, "swr.example.com", dns.TypeA, 10, 20*time.Second)

	for i := 0; i < 3; i++ {
		if _, ok := c.GetStale("swr.example.com", dns.TypeA, dns.ClassIN); !ok {
			t.Fatal("stale serve expected")
		}
	}
	close(release)
	deadline := time.Now().Add(2 * time.Second)
	for e.staleRefreshing.Load() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if e.staleRefreshing.Load() {
		t.Fatal("in-flight bit not cleared after refresh returned")
	}
	if runs.Load() != 1 {
		t.Fatalf("concurrent stale hits launched %d refreshes, want 1", runs.Load())
	}
}

func TestStoreGlue_TTLZeroNotCached(t *testing.T) {
	c := NewCache(100, 30, 3600, 60, nil)
	c.StoreGlue("ns1.example.com", dns.TypeA, dns.ClassIN, []dns.ResourceRecord{covA("ns1.example.com", 0, 1)})
	if _, ok := c.Lookup("ns1.example.com", dns.TypeA, dns.ClassIN); ok {
		t.Fatal("TTL=0 glue must not be cached (RFC 2181 §8)")
	}
}

func TestStoreWithECSStatus(t *testing.T) {
	c := NewCache(1000, 30, 600, 60, nil)

	t.Run("empty prefix is global", func(t *testing.T) {
		c.StoreWithECSStatus("Global.Example.com", dns.TypeA, dns.ClassIN, "", 24,
			[]dns.ResourceRecord{covA("global.example.com", 300, 1)}, nil, "secure")
		e, ok := c.Get("global.example.com", dns.TypeA, dns.ClassIN)
		if !ok || e.DNSSECStatus != "secure" {
			t.Fatalf("global store not visible to Get: %v %v", e, ok)
		}
		if e.ECSScope != 0 {
			t.Fatalf("global entry must not carry an ECS scope, got %d", e.ECSScope)
		}
	})

	t.Run("ttl zero not cached", func(t *testing.T) {
		c.StoreWithECSStatus("zero.example.com", dns.TypeA, dns.ClassIN, "192.0.2.0/24", 24,
			[]dns.ResourceRecord{covA("zero.example.com", 0, 1)}, nil, "")
		if _, ok := c.GetWithECS("zero.example.com", dns.TypeA, dns.ClassIN, "192.0.2.0/24"); ok {
			t.Fatal("TTL=0 ECS answer must not be cached")
		}
	})

	t.Run("scoped entry isolated and carries scope", func(t *testing.T) {
		answers := []dns.ResourceRecord{covA("cdn.example.com", 9000, 1), covA("cdn.example.com", 120, 2)}
		auth := []dns.ResourceRecord{{Name: "example.com", Type: dns.TypeNS, Class: dns.ClassIN, TTL: 500, RData: []byte{0}}}
		c.StoreWithECSStatus("CDN.example.com", dns.TypeA, dns.ClassIN, "198.51.100.0/24", 20, answers, auth, "insecure")
		answers[0].RData[3] = 99 // caller mutation must not reach the cache

		if _, ok := c.Get("cdn.example.com", dns.TypeA, dns.ClassIN); ok {
			t.Fatal("subnet-scoped answer leaked into the global cache")
		}
		if _, ok := c.GetWithECS("cdn.example.com", dns.TypeA, dns.ClassIN, "203.0.113.0/24"); ok {
			t.Fatal("subnet-scoped answer served to a different subnet")
		}
		e, ok := c.GetWithECS("cdn.example.com", dns.TypeA, dns.ClassIN, "198.51.100.0/24")
		if !ok {
			t.Fatal("scoped entry missing")
		}
		if e.ECSScope != 20 || e.DNSSECStatus != "insecure" {
			t.Fatalf("scope=%d status=%q", e.ECSScope, e.DNSSECStatus)
		}
		// RRset TTL normalised to the minimum (120), not clamped up.
		if e.OrigTTL != 120 {
			t.Fatalf("OrigTTL = %d, want 120 (rrset minimum)", e.OrigTTL)
		}
		if e.Records[0].RData[3] != 1 {
			t.Fatal("cache aliased caller's RDATA")
		}
		if len(e.Authority) != 1 {
			t.Fatalf("authority not stored: %v", e.Authority)
		}
	})

	t.Run("ttl clamped to max", func(t *testing.T) {
		c.StoreWithECSStatus("big.example.com", dns.TypeA, dns.ClassIN, "198.51.100.0/24", 24,
			[]dns.ResourceRecord{covA("big.example.com", 86400, 1)}, nil, "")
		e, ok := c.GetWithECS("big.example.com", dns.TypeA, dns.ClassIN, "198.51.100.0/24")
		if !ok || e.OrigTTL != 600 {
			t.Fatalf("OrigTTL = %v, want 600 max clamp", e)
		}
	})
}

func TestStoreWithECSStatus_RespectsMaxEntries(t *testing.T) {
	// One entry per shard: storing two distinct-scope entries for the same
	// name (same shard) must evict one rather than growing without bound.
	c := NewCache(1, 1, 3600, 60, nil)
	for i, p := range []string{"10.0.0.0/24", "10.0.1.0/24", "10.0.2.0/24"} {
		c.StoreWithECSStatus("e.example.com", dns.TypeA, dns.ClassIN, p, 24,
			[]dns.ResourceRecord{covA("e.example.com", uint32(100+i), byte(i))}, nil, "")
	}
	s := &c.shards[c.shardIndex("e.example.com")]
	if n := len(s.entries); n > 2 {
		t.Fatalf("shard holds %d entries, cap is 2", n)
	}
}

func TestStoreWithECS_TTLZeroNotCached(t *testing.T) {
	// Regression: the legacy StoreWithECS path skipped the RFC 2181 §8
	// TTL=0 check and promoted the answer to minTTL.
	c := NewCache(100, 30, 3600, 60, nil)
	c.StoreWithECS("z.example.com", dns.TypeA, dns.ClassIN, "192.0.2.0/24", []dns.ResourceRecord{covA("z.example.com", 0, 1)}, nil)
	if e, ok := c.GetWithECS("z.example.com", dns.TypeA, dns.ClassIN, "192.0.2.0/24"); ok {
		t.Fatalf("TTL=0 answer cached with TTL %d", e.OrigTTL)
	}
}

func TestStoreNegative_NoDataWithoutSOANotCached(t *testing.T) {
	c := NewCache(100, 1, 3600, 3600, nil)
	c.StoreNegative("nosoa.example.com", dns.TypeAAAA, dns.ClassIN, NegNoData, dns.RCodeNoError,
		[]dns.ResourceRecord{{Name: "example.com", Type: dns.TypeNS, Class: dns.ClassIN, TTL: 300, RData: []byte{0}}})
	if _, ok := c.Get("nosoa.example.com", dns.TypeAAAA, dns.ClassIN); ok {
		t.Fatal("NODATA without SOA has no negative TTL and must not be cached (RFC 2308 §5)")
	}
}

func TestAuthorityCoversName(t *testing.T) {
	ns := dns.ResourceRecord{Name: "evil.test", Type: dns.TypeNS}
	for _, tc := range []struct {
		q     string
		owner string
		want  bool
	}{
		{"www.example.com.", ".", true}, // root SOA covers everything
		{"www.example.com", "example.com.", true},
		{"example.com", "Example.COM", true},
		{"www.example.com", "other.com", false},
		{"badexample.com", "example.com", false},
	} {
		auth := []dns.ResourceRecord{ns, {Name: tc.owner, Type: dns.TypeSOA}}
		if got := authorityCoversName(tc.q, auth); got != tc.want {
			t.Errorf("authorityCoversName(%q, SOA %q) = %v, want %v", tc.q, tc.owner, got, tc.want)
		}
	}
}

func TestNegativeEntries_ReportsServFail(t *testing.T) {
	c := NewCache(100, 1, 3600, 3600, nil)
	c.StoreFailure("broken.example.com", dns.TypeA, dns.ClassIN, 10)
	got := c.NegativeEntries(0)
	if len(got) != 1 || got[0].NegType != "SERVFAIL" || got[0].RCODE != "SERVFAIL" || got[0].QType != "A" {
		t.Fatalf("NegativeEntries = %+v", got)
	}
}

func TestSweep_ServeStaleHonoursStaleMaxAge(t *testing.T) {
	t.Run("no ceiling keeps everything", func(t *testing.T) {
		c := NewCacheWithStale(100, 1, 3600, 60, true, 30, nil)
		storeBackdated(c, "old.example.com", dns.TypeA, 10, 10*24*time.Hour)
		c.sweep()
		if entryFor(c, "old.example.com", dns.TypeA) == nil {
			t.Fatal("staleMaxAge=0 means no ceiling: sweeper must keep expired entries")
		}
	})
	t.Run("ceiling", func(t *testing.T) {
		m := metrics.NewMetrics()
		c := NewCacheWithStale(100, 1, 3600, 60, true, 30, m)
		c.SetStaleMaxAge(60)
		storeBackdated(c, "recent.example.com", dns.TypeA, 10, 30*time.Second) // 20s past expiry
		storeBackdated(c, "ancient.example.com", dns.TypeA, 10, 200*time.Second)
		c.sweep()
		if entryFor(c, "recent.example.com", dns.TypeA) == nil {
			t.Fatal("entry within stale_max_age swept: GetStale could no longer serve it")
		}
		if _, ok := c.GetStale("recent.example.com", dns.TypeA, dns.ClassIN); !ok {
			t.Fatal("recent stale entry must remain servable")
		}
		if entryFor(c, "ancient.example.com", dns.TypeA) != nil {
			t.Fatal("entry beyond stale_max_age must be swept")
		}
		if ev := m.Snapshot().CacheEvictions; ev != 1 {
			t.Fatalf("evictions = %d, want 1", ev)
		}
	})
}

func TestMaybeCompact_EmptyShardKeepsPreallocatedQueue(t *testing.T) {
	// An entry that bypassed queue metadata (compat path) expiring via Get
	// leaves both the map and queue empty; compaction must not replace the
	// preallocated queue with a fresh zero-capacity one.
	c := NewCache(100, 1, 3600, 60, nil)
	name := "nometa.example.com"
	s := &c.shards[c.shardIndex(name)]
	s.entries[cacheKey{name: name, qtype: dns.TypeA, class: dns.ClassIN}] = &Entry{InsertedAt: time.Now().Add(-time.Hour), OrigTTL: 1}
	if _, ok := c.Get(name, dns.TypeA, dns.ClassIN); ok {
		t.Fatal("expired entry served")
	}
	if len(s.entries) != 0 {
		t.Fatal("expired entry not deleted")
	}
	if cap(s.evictQ) != defaultShardMapCapacity {
		t.Fatalf("queue capacity = %d, want preallocated %d", cap(s.evictQ), defaultShardMapCapacity)
	}
}
