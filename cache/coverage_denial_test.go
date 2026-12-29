package cache

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/labyrinthdns/labyrinth/dns"
	"github.com/labyrinthdns/labyrinth/metrics"
)

// ---------- NSEC (RFC 8198 §5.2/§5.4) ----------

func TestRegisterNSECInterval_IgnoresUnusableInput(t *testing.T) {
	good := []dns.ResourceRecord{soaForZone("example.com", 300, 300), proofNSEC("a.example.com", "c.example.com", []uint16{dns.TypeA})}

	// No index at all (Cache literal): neither register nor lookup panics.
	lit := &Cache{}
	lit.RegisterNSECInterval("example.com", 300, good)
	if _, ok := lit.LookupNSECCovers("b.example.com", dns.ClassIN); ok {
		t.Fatal("lookup without an index must miss")
	}

	c := NewCache(100, 1, 3600, 3600, nil)
	c.RegisterNSECInterval("example.com", 0, good)
	c.RegisterNSECInterval("example.com", 300, nil)
	c.RegisterNSECInterval(".", 300, good) // root zone never indexed
	c.RegisterNSECInterval("example.com", 300, []dns.ResourceRecord{
		soaForZone("example.com", 300, 300),
		{Name: "x.example.com", Type: dns.TypeNSEC, Class: dns.ClassIN, TTL: 300, RData: []byte{0xc0}}, // unparsable
		proofNSEC(".", "c.example.com", nil), // root owner
		proofNSEC("y.example.com", ".", nil), // root next
		{Name: "a.example.com", Type: dns.TypeA, Class: dns.ClassIN, TTL: 300, RData: []byte{1, 2, 3, 4}},
	})
	if n := len(c.nsecIdx.byZone); n != 0 {
		t.Fatalf("unusable registrations indexed %d zones", n)
	}
	for _, q := range []string{"", ".", "b.example.com"} {
		if _, ok := c.LookupNSECCoversTyped(q, dns.TypeA, dns.ClassIN); ok {
			t.Fatalf("lookup %q synthesised from nothing", q)
		}
	}
}

func TestRegisterNSECInterval_ZoneCapEvictsOnlyForNewZones(t *testing.T) {
	c := NewCache(100, 1, 3600, 3600, nil)
	old := time.Now().Add(-time.Hour)
	for i := 0; i < MaxNSECZones; i++ {
		c.nsecIdx.byZone[fmt.Sprintf("z%d.test", i)] = []nsecInterval{{expiresAt: time.Now().Add(time.Hour), registeredAt: old.Add(time.Duration(i) * time.Microsecond)}}
	}
	// Updating an existing zone at the cap must not evict anything.
	c.RegisterNSECInterval("z5.test", 300, []dns.ResourceRecord{proofNSEC("a.z5.test", "c.z5.test", nil)})
	if len(c.nsecIdx.byZone) != MaxNSECZones || c.nsecIdx.byZone["z0.test"] == nil {
		t.Fatal("existing-zone update evicted a zone")
	}
	c.RegisterNSECInterval("example.com", 300, []dns.ResourceRecord{soaForZone("example.com", 300, 300), proofNSEC("a.example.com", "c.example.com", nil)})
	if len(c.nsecIdx.byZone) != MaxNSECZones {
		t.Fatalf("zone count %d exceeds cap", len(c.nsecIdx.byZone))
	}
	if c.nsecIdx.byZone["z0.test"] != nil {
		t.Fatal("oldest zone not evicted")
	}
	if c.nsecIdx.byZone["example.com"] == nil {
		t.Fatal("new zone not indexed")
	}
}

func TestRegisterNSECInterval_DedupAndPerZoneCap(t *testing.T) {
	c := NewCache(100, 1, 3600, 3600, nil)
	soa := soaForZone("example.com", 3000, 3000)
	c.RegisterNSECInterval("example.com", 100, []dns.ResourceRecord{soa, proofNSEC("a.example.com", "c.example.com", nil)})
	c.RegisterNSECInterval("example.com", 250, []dns.ResourceRecord{soa, proofNSEC("a.example.com", "c.example.com", nil)})
	ivs := c.nsecIdx.byZone["example.com"]
	if len(ivs) != 1 {
		t.Fatalf("re-registration duplicated the interval: %d", len(ivs))
	}
	if ivs[0].origTTL != 250 {
		t.Fatalf("newer registration must win, origTTL=%d", ivs[0].origTTL)
	}

	auth := []dns.ResourceRecord{soa}
	for i := 0; i < 300; i++ {
		auth = append(auth, proofNSEC(fmt.Sprintf("h%03d.example.com", i), fmt.Sprintf("h%03da.example.com", i), nil))
	}
	c.RegisterNSECInterval("example.com", 300, auth)
	ivs = c.nsecIdx.byZone["example.com"]
	if len(ivs) != 256 {
		t.Fatalf("per-zone intervals = %d, want cap 256", len(ivs))
	}
	if ivs[len(ivs)-1].owner != "h299.example.com" {
		t.Fatalf("cap must keep the newest intervals, last=%q", ivs[len(ivs)-1].owner)
	}
	for _, iv := range ivs {
		if iv.owner == "a.example.com" || iv.owner == "h000.example.com" {
			t.Fatalf("oldest interval %q retained past cap", iv.owner)
		}
	}
}

func TestLookupNSEC_NoDataSkipsExpiredAndCountsMetric(t *testing.T) {
	m := metrics.NewMetrics()
	c := NewCache(100, 1, 3600, 3600, m)
	c.nsecIdx.byZone["example.com"] = []nsecInterval{{
		owner: "host.example.com", next: "z.example.com", typeBitmap: []uint16{dns.TypeA},
		expiresAt: time.Now().Add(-time.Second), origTTL: 300,
	}}
	if _, ok := c.LookupNSECCoversTyped("host.example.com", dns.TypeAAAA, dns.ClassIN); ok {
		t.Fatal("expired NSEC used for NODATA synthesis")
	}

	c.RegisterNSECInterval("example.com", 300, []dns.ResourceRecord{
		soaForZone("example.com", 300, 300),
		proofNSEC("host.example.com", "z.example.com", []uint16{dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC}),
	})
	e, ok := c.LookupNSECCoversTyped("HOST.example.com.", dns.TypeAAAA, dns.ClassIN)
	if !ok || e.NegType != NegNoData || e.RCODE != dns.RCodeNoError || e.DNSSECStatus != "secure" || !e.Synthesized {
		t.Fatalf("NODATA synth = %+v, %v", e, ok)
	}
	if e.SOA == nil || e.SOA.Type != dns.TypeSOA {
		t.Fatal("synthesised NODATA must carry the SOA")
	}
	if got := m.Snapshot().NSECAggressiveSynthNoData; got != 1 {
		t.Fatalf("NODATA synth metric = %d, want 1", got)
	}
}

func TestBuildNSECSynthEntry_SubSecondRemainderNotServed(t *testing.T) {
	// An interval with <1s of life left would synthesise a TTL=0 answer;
	// the lookup must fall through to upstream instead.
	c := NewCache(100, 1, 3600, 3600, nil)
	c.nsecIdx.byZone["example.com"] = []nsecInterval{{
		owner: "host.example.com", next: "z.example.com", typeBitmap: []uint16{dns.TypeA},
		expiresAt: time.Now().Add(400 * time.Millisecond), origTTL: 300,
	}}
	if e, ok := c.LookupNSECCoversTyped("host.example.com", dns.TypeAAAA, dns.ClassIN); ok {
		t.Fatalf("synthesised an entry with no remaining TTL: %+v", e)
	}
}

func TestNSECProof_ClosestEncloserFromNextName(t *testing.T) {
	// owner a.example.com, next b.sub.example.com: for a.sub.example.com
	// the closest encloser is the empty non-terminal sub.example.com
	// (shared with next), so the wildcard to deny is *.sub.example.com —
	// which this same NSEC covers. *.example.com is NOT covered, so
	// picking the owner-side ancestor would wrongly refuse the proof.
	c := NewCache(100, 1, 3600, 3600, nil)
	c.RegisterNSECInterval("example.com", 300, []dns.ResourceRecord{
		soaForZone("example.com", 300, 300),
		proofNSEC("a.example.com", "b.sub.example.com", []uint16{dns.TypeA}),
	})
	e, ok := c.LookupNSECCovers("a.sub.example.com", dns.ClassIN)
	if !ok || e.RCODE != dns.RCodeNXDomain {
		t.Fatalf("a.sub.example.com has a full proof but was not synthesised: %v %v", e, ok)
	}
	if _, ok := c.LookupNSECCovers("aa.example.com", dns.ClassIN); ok {
		t.Fatal("aa.example.com synthesised although *.example.com is not denied")
	}
}

func TestNSECProof_WrapAroundAndForeignInterval(t *testing.T) {
	c := NewCache(100, 1, 3600, 3600, nil)
	c.RegisterNSECInterval("example.com", 300, []dns.ResourceRecord{
		soaForZone("example.com", 300, 300),
		proofNSEC("example.com", "a.example.com", []uint16{dns.TypeSOA, dns.TypeNS}),
		proofNSEC("z.example.com", "example.com", []uint16{dns.TypeA}), // last NSEC wraps to apex
	})
	if e, ok := c.LookupNSECCovers("zz.example.com", dns.ClassIN); !ok || e.RCODE != dns.RCodeNXDomain {
		t.Fatal("name after the last NSEC owner must be covered by the wrap-around interval")
	}

	// An out-of-zone NSEC (injected or misfiled) whose wrap interval
	// "covers" the qname shares no ancestor with it: no closest encloser,
	// no proof.
	c2 := NewCache(100, 1, 3600, 3600, nil)
	c2.RegisterNSECInterval("example.com", 300, []dns.ResourceRecord{
		soaForZone("example.com", 300, 300),
		proofNSEC("zzz.org", "aaa.net", nil),
	})
	if !nsecIntervalCovers("zzz.org", "aaa.net", "x.example.com") {
		t.Fatal("fixture: wrap interval should cover x.example.com canonically")
	}
	if _, ok := c2.LookupNSECCovers("x.example.com", dns.ClassIN); ok {
		t.Fatal("synthesised NXDOMAIN from an interval sharing no ancestor with qname")
	}
}

func TestCanonicalNameCompare_RootSortsFirst(t *testing.T) {
	if got := canonicalNameCompare(".", "com"); got != -1 {
		t.Fatalf("root vs com = %d, want -1 (RFC 4034 §6.1)", got)
	}
	if got := canonicalNameCompare("", "."); got != 0 {
		t.Fatalf("root vs root = %d, want 0", got)
	}
	if got := commonAncestor("", "a.example.com"); got != "" {
		t.Fatalf("commonAncestor(root, x) = %q", got)
	}
}

// ---------- NSEC3 (RFC 8198 §5.3/§5.4, RFC 5155) ----------

type nsec3Params struct {
	alg   uint8
	iters uint16
	salt  []byte
	ttl   uint32
}

var plainNSEC3 = nsec3Params{alg: 1, ttl: 300}

func nsec3HashWith(t *testing.T, name string, p nsec3Params) []byte {
	t.Helper()
	if p.alg != 1 {
		return nsec3Hash(name) // any 20-byte value; unusable for hashing anyway
	}
	h, err := computeNSEC3HashForCache(name, p.alg, p.iters, p.salt)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func nsec3RR(zone string, owner, next []byte, p nsec3Params, types []uint16) dns.ResourceRecord {
	rdata := []byte{p.alg, 0, byte(p.iters >> 8), byte(p.iters), byte(len(p.salt))}
	rdata = append(rdata, p.salt...)
	rdata = append(rdata, byte(len(next)))
	rdata = append(rdata, next...)
	rdata = append(rdata, serialiseTypeBitmap(types)...)
	return dns.ResourceRecord{Name: nsec3Base32.EncodeToString(owner) + "." + zone, Type: dns.TypeNSEC3, Class: dns.ClassIN, TTL: p.ttl, RData: rdata, RDLength: uint16(len(rdata))}
}

// nsec3ChainWith builds a complete chain for names under the given params.
func nsec3ChainWith(t *testing.T, zone string, names []proofNSEC3Name, p nsec3Params) []dns.ResourceRecord {
	t.Helper()
	type link struct {
		hash  []byte
		types []uint16
	}
	var links []link
	for _, n := range names {
		links = append(links, link{nsec3HashWith(t, n.name, p), n.types})
	}
	sort.Slice(links, func(i, j int) bool { return bytes.Compare(links[i].hash, links[j].hash) < 0 })
	out := []dns.ResourceRecord{soaForZone(zone, p.ttl, p.ttl)}
	for i, l := range links {
		out = append(out, nsec3RR(zone, l.hash, links[(i+1)%len(links)].hash, p, l.types))
	}
	return out
}

var apexNSEC3 = proofNSEC3Name{"example.com", []uint16{dns.TypeSOA, dns.TypeNS, dns.TypeRRSIG, dns.TypeNSEC3PARAM}}

func TestComputeNSEC3HashForCache_RFC5155Vectors(t *testing.T) {
	salt := []byte{0xaa, 0xbb, 0xcc, 0xdd}
	for name, want := range map[string]string{
		"example":   "0p9mhaveqvm6t7vbl5lop2u3t2rp3tom",
		"a.example": "35mthgpgcu1qg68fab165klnsnk3dpvl",
	} {
		h, err := computeNSEC3HashForCache(name, 1, 12, salt)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.ToLower(nsec3Base32.EncodeToString(h)); got != want {
			t.Errorf("H(%s) = %s, want %s (RFC 5155 Appendix A)", name, got, want)
		}
	}
	if _, err := computeNSEC3HashForCache("example", 1, 0, make([]byte, 129)); !errors.Is(err, errNSEC3SaltTooLong) {
		t.Fatalf("129-byte salt err = %v, want errNSEC3SaltTooLong", err)
	}
	if _, err := computeNSEC3HashForCache("example", 1, 0, make([]byte, 128)); err != nil {
		t.Fatalf("128-byte salt must be accepted: %v", err)
	}
}

func TestBytesCompareAndEqualBytes_Lengths(t *testing.T) {
	if bytesCompare([]byte{9}, []byte{1, 2}) != -1 || bytesCompare([]byte{1, 2}, []byte{9}) != 1 {
		t.Fatal("shorter hash must sort first")
	}
	if equalBytes([]byte{1}, []byte{1, 0}) {
		t.Fatal("different-length hashes are not equal")
	}
}

func TestRegisterNSEC3Interval_IgnoresUnusableInput(t *testing.T) {
	good := nsec3ChainWith(t, "example.com", []proofNSEC3Name{apexNSEC3}, plainNSEC3)
	lit := &Cache{}
	lit.RegisterNSEC3Interval("example.com", 300, good)
	if _, ok := lit.LookupNSEC3CoversTyped("x.example.com", dns.TypeA, dns.ClassIN); ok {
		t.Fatal("lookup without an index must miss")
	}

	c := NewCache(100, 1, 3600, 3600, nil)
	c.RegisterNSEC3Interval(".", 300, good)
	h := nsec3Hash("example.com")
	noNext := []byte{1, 0, 0, 0, 0, 0} // hash length 0
	c.RegisterNSEC3Interval("example.com", 300, []dns.ResourceRecord{
		soaForZone("example.com", 300, 300),
		{Name: nsec3Base32.EncodeToString(h) + ".example.com", Type: dns.TypeNSEC3, TTL: 300, RData: []byte{1}}, // too short
		{Name: nsec3Base32.EncodeToString(h) + ".example.com", Type: dns.TypeNSEC3, TTL: 300, RData: noNext},    // empty next hash
		nsec3RR("example.com", h, h, plainNSEC3, nil),                                                           // well-formed
	})
	n := len(c.nsec3Idx.byZone["example.com"])
	if n != 1 {
		t.Fatalf("expected only the well-formed NSEC3 indexed, got %d", n)
	}
	c2 := NewCache(100, 1, 3600, 3600, nil)
	bad1 := nsec3RR("example.com", h, h, plainNSEC3, nil)
	bad1.Name = "nodot"
	bad2 := nsec3RR("example.com", h, h, plainNSEC3, nil)
	bad2.Name = "!!notbase32!!.example.com"
	c2.RegisterNSEC3Interval("example.com", 300, []dns.ResourceRecord{bad1, bad2})
	if len(c2.nsec3Idx.byZone) != 0 {
		t.Fatal("NSEC3 with malformed owner hash indexed")
	}
	for _, q := range []string{"", "."} {
		if _, ok := c2.LookupNSEC3Covers(q, dns.ClassIN); ok {
			t.Fatalf("lookup %q synthesised", q)
		}
	}
}

func TestRegisterNSEC3Interval_ZoneCapDedupPerZoneCap(t *testing.T) {
	c := NewCache(100, 1, 3600, 3600, nil)
	old := time.Now().Add(-time.Hour)
	for i := 0; i < MaxNSECZones; i++ {
		c.nsec3Idx.byZone[fmt.Sprintf("z%d.test", i)] = []nsec3Interval{{expiresAt: time.Now().Add(time.Hour), registeredAt: old.Add(time.Duration(i) * time.Microsecond)}}
	}
	chain := nsec3ChainWith(t, "example.com", []proofNSEC3Name{apexNSEC3}, plainNSEC3)
	c.RegisterNSEC3Interval("example.com", 300, chain)
	if len(c.nsec3Idx.byZone) != MaxNSECZones || c.nsec3Idx.byZone["z0.test"] != nil || c.nsec3Idx.byZone["example.com"] == nil {
		t.Fatal("NSEC3 zone cap: oldest zone must make room for the new one")
	}

	// Same (owner, next) again with a shorter TTL replaces, not appends.
	short := plainNSEC3
	short.ttl = 50
	c.RegisterNSEC3Interval("example.com", 300, nsec3ChainWith(t, "example.com", []proofNSEC3Name{apexNSEC3}, short))
	ivs := c.nsec3Idx.byZone["example.com"]
	if len(ivs) != 1 || ivs[0].origTTL != 50 {
		t.Fatalf("dedup failed: %d intervals, ttl %d", len(ivs), ivs[0].origTTL)
	}

	auth := []dns.ResourceRecord{soaForZone("example.com", 300, 300)}
	for i := 0; i < 300; i++ {
		auth = append(auth, nsec3RR("example.com", []byte{0, byte(i >> 8), byte(i)}, []byte{0, byte(i >> 8), byte(i), 1}, plainNSEC3, nil))
	}
	c.RegisterNSEC3Interval("example.com", 300, auth)
	ivs = c.nsec3Idx.byZone["example.com"]
	if len(ivs) != 256 {
		t.Fatalf("per-zone NSEC3 intervals = %d, want 256", len(ivs))
	}
	if last := ivs[len(ivs)-1].ownerHash; !bytes.Equal(last, []byte{0, 1, 43}) { // i=299
		t.Fatalf("cap must keep newest intervals, last owner %x", last)
	}
}

func TestLookupNSEC3_NoDataPathMetricsAndBadParams(t *testing.T) {
	m := metrics.NewMetrics()
	c := NewCache(100, 1, 3600, 3600, m)
	alg2 := nsec3Params{alg: 2, ttl: 300}
	hostHash := nsec3Hash("host.example.com")
	// First an interval with an unsupported hash algorithm (cannot be
	// evaluated, must be skipped), then a usable owner-match.
	c.RegisterNSEC3Interval("example.com", 300, []dns.ResourceRecord{
		soaForZone("example.com", 300, 300),
		nsec3RR("example.com", []byte{1, 2, 3}, []byte{1, 2, 4}, alg2, nil),
		nsec3RR("example.com", hostHash, append(append([]byte(nil), hostHash...), 0), plainNSEC3, []uint16{dns.TypeA, dns.TypeRRSIG}),
	})
	e, ok := c.LookupNSEC3CoversTyped("host.example.com", dns.TypeAAAA, dns.ClassIN)
	if !ok || e.NegType != NegNoData || !e.Synthesized || e.DNSSECStatus != "secure" {
		t.Fatalf("NODATA synth = %+v %v", e, ok)
	}
	if m.Snapshot().NSEC3AggressiveSynthND != 1 {
		t.Fatal("NSEC3 NODATA metric not counted")
	}
	// A qname under the zone whose only interval uses an unusable algorithm
	// yields no NXDOMAIN proof.
	c2 := NewCache(100, 1, 3600, 3600, nil)
	c2.RegisterNSEC3Interval("example.com", 300, []dns.ResourceRecord{nsec3RR("example.com", []byte{0}, []byte{0xff}, alg2, nil)})
	if _, ok := c2.LookupNSEC3Covers("x.example.com", dns.ClassIN); ok {
		t.Fatal("synthesised from an interval whose hash cannot be computed")
	}
}

func TestLookupNSEC3_NoDataHashBudget(t *testing.T) {
	// Two 100-iteration intervals cost 2*101 > 150 units: the lookup must
	// give up rather than hash further, even though the second interval
	// would prove NODATA.
	p := nsec3Params{alg: 1, iters: 100, ttl: 300}
	q := "host.example.com"
	qh := nsec3HashWith(t, q, p)
	c := NewCache(100, 1, 3600, 3600, nil)
	c.RegisterNSEC3Interval("example.com", 300, []dns.ResourceRecord{
		nsec3RR("example.com", []byte{0x01}, []byte{0x02}, p, nil),
		nsec3RR("example.com", qh, append(append([]byte(nil), qh...), 0), p, []uint16{dns.TypeA}),
	})
	if _, ok := c.LookupNSEC3CoversTyped(q, dns.TypeAAAA, dns.ClassIN); ok {
		t.Fatal("hash budget exceeded but NODATA was still synthesised")
	}
	// With only the matching interval (101 units) it is within budget.
	c2 := NewCache(100, 1, 3600, 3600, nil)
	c2.RegisterNSEC3Interval("example.com", 300, []dns.ResourceRecord{
		nsec3RR("example.com", qh, append(append([]byte(nil), qh...), 0), p, []uint16{dns.TypeA}),
	})
	if _, ok := c2.LookupNSEC3CoversTyped(q, dns.TypeAAAA, dns.ClassIN); !ok {
		t.Fatal("single 100-iteration interval is within budget and should synthesise")
	}
}

func TestLookupNSEC3_NXDOMAINTwoLevelsBelowEncloser(t *testing.T) {
	// a.b.example.com where b does not exist: the walk tries ce=b (no
	// match) then ce=example.com, re-using the memoised hash of b as the
	// next-closer name.
	m := metrics.NewMetrics()
	c := NewCache(100, 1, 3600, 3600, m)
	c.RegisterNSEC3Interval("example.com", 300, nsec3ChainWith(t, "example.com", []proofNSEC3Name{
		apexNSEC3, {"www.example.com", []uint16{dns.TypeA}}, {"mail.example.com", []uint16{dns.TypeA}},
	}, plainNSEC3))
	e, ok := c.LookupNSEC3CoversTyped("a.b.example.com", dns.TypeA, dns.ClassIN)
	if !ok || e.RCODE != dns.RCodeNXDomain || e.NegType != NegNXDomain {
		t.Fatalf("NXDOMAIN synth = %+v %v", e, ok)
	}
	if m.Snapshot().NSEC3AggressiveSynthNX != 1 {
		t.Fatal("NSEC3 NX metric not counted")
	}
	// Existing name is not denied.
	if e, ok := c.LookupNSEC3Covers("www.example.com", dns.ClassIN); ok {
		t.Fatalf("existing name synthesised as %v", e.RCODE)
	}
}

func TestLookupNSEC3_ProofHashBudget(t *testing.T) {
	names := []proofNSEC3Name{apexNSEC3, {"www.example.com", []uint16{dns.TypeA}}}
	for _, tc := range []struct {
		name  string
		iters uint16
		q     string
	}{
		// 3 hashes * 51 = 153 > 150: wildcard hash exceeds budget.
		{"wildcard hash", 50, "nx.example.com"},
		// 76 + 76 > 150: next-closer hash exceeds budget.
		{"next closer hash", 75, "nx.example.com"},
		// 101 for ce=b (no match), then 202 for ce=example.com.
		{"closest encloser hash", 100, "a.b.example.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := nsec3Params{alg: 1, iters: tc.iters, ttl: 300}
			c := NewCache(100, 1, 3600, 3600, nil)
			c.RegisterNSEC3Interval("example.com", 300, nsec3ChainWith(t, "example.com", names, p))
			if _, ok := c.LookupNSEC3Covers(tc.q, dns.ClassIN); ok {
				t.Fatal("NXDOMAIN synthesised beyond the aggressive hash budget")
			}
		})
	}
	// Control: 49 iterations = exactly 150 units, allowed.
	p := nsec3Params{alg: 1, iters: 49, ttl: 300}
	c := NewCache(100, 1, 3600, 3600, nil)
	c.RegisterNSEC3Interval("example.com", 300, nsec3ChainWith(t, "example.com", names, p))
	if _, ok := c.LookupNSEC3Covers("nx.example.com", dns.ClassIN); !ok {
		t.Fatal("proof at exactly the budget must synthesise")
	}
}

func TestLookupNSEC3_BudgetExhaustionStopsParentWalk(t *testing.T) {
	// A costly child zone exhausts the budget; the walk must not go on to
	// spend more hashing in the parent zone (which alone would prove it).
	q := "x.sub.example.com"
	parent := nsec3ChainWith(t, "example.com", []proofNSEC3Name{apexNSEC3, {"sub.example.com", []uint16{dns.TypeA}}}, plainNSEC3)

	control := NewCache(100, 1, 3600, 3600, nil)
	control.RegisterNSEC3Interval("example.com", 300, parent)
	if _, ok := control.LookupNSEC3Covers(q, dns.ClassIN); !ok {
		t.Fatal("fixture: parent zone alone should prove x.sub.example.com")
	}

	c := NewCache(100, 1, 3600, 3600, nil)
	c.RegisterNSEC3Interval("example.com", 300, parent)
	p := nsec3Params{alg: 1, iters: 100, ttl: 300}
	subHash := nsec3HashWith(t, "sub.example.com", p)
	c.RegisterNSEC3Interval("sub.example.com", 300, []dns.ResourceRecord{
		nsec3RR("sub.example.com", subHash, append(append([]byte(nil), subHash...), 0), p, []uint16{dns.TypeSOA, dns.TypeNS}),
	})
	if _, ok := c.LookupNSEC3Covers(q, dns.ClassIN); ok {
		t.Fatal("lookup kept hashing in the parent zone after the budget ran out")
	}
}

func TestLookupNSEC3_ProofRequiresMatchingParams(t *testing.T) {
	// The first live interval fixes the hash parameters; intervals with a
	// different salt (e.g. mid-rollover) are not mixed into the proof.
	chain := nsec3ChainWith(t, "example.com", []proofNSEC3Name{apexNSEC3, {"www.example.com", []uint16{dns.TypeA}}}, plainNSEC3)
	salted := nsec3Params{alg: 1, salt: []byte{0xab}, ttl: 300}
	c := NewCache(100, 1, 3600, 3600, nil)
	c.RegisterNSEC3Interval("example.com", 300, []dns.ResourceRecord{nsec3RR("example.com", []byte{0x00, 0x01}, []byte{0x00, 0x02}, salted, nil)})
	c.RegisterNSEC3Interval("example.com", 300, chain)
	if _, ok := c.LookupNSEC3Covers("nx.example.com", dns.ClassIN); ok {
		t.Fatal("proof assembled from intervals with mismatched NSEC3 parameters")
	}
}

func TestLookupNSEC3_ProofNeedsNextCloserCover(t *testing.T) {
	// Only the apex NSEC3 with a minimal interval: the closest encloser
	// matches but nothing covers the next closer name.
	h := nsec3Hash("example.com")
	next := append(append([]byte(nil), h...), 0)
	c := NewCache(100, 1, 3600, 3600, nil)
	c.RegisterNSEC3Interval("example.com", 300, []dns.ResourceRecord{nsec3RR("example.com", h, next, plainNSEC3, apexNSEC3.types)})
	if _, ok := c.LookupNSEC3Covers("nx.example.com", dns.ClassIN); ok {
		t.Fatal("NXDOMAIN without a next-closer cover")
	}
}

func TestLookupNSEC3_MergedProofUsesEarliestExpiry(t *testing.T) {
	names := []proofNSEC3Name{apexNSEC3, {"a.example.com", nil}, {"m.example.com", nil}, {"z.example.com", nil}}
	chain := nsec3ChainWith(t, "example.com", names, plainNSEC3)
	apexHash := nsec3Hash("example.com")
	var apexRR dns.ResourceRecord
	for _, rr := range chain {
		if rr.Type == dns.TypeNSEC3 && strings.HasPrefix(rr.Name, nsec3Base32.EncodeToString(apexHash)) {
			apexRR = rr
		}
	}
	// Pick a qname whose next-closer cover is NOT the apex interval, so the
	// apex (closest-encloser match) part is a different, shorter-lived one.
	nsec, _ := dns.ParseNSEC3(apexRR.RData)
	var q string
	for i := 0; i < 100; i++ {
		cand := fmt.Sprintf("nx%d.example.com", i)
		if !nsec3HashCovers(apexHash, nsec.NextHash, nsec3Hash(cand)) {
			q = cand
			break
		}
	}
	if q == "" {
		t.Fatal("fixture: no candidate qname")
	}
	c := NewCache(100, 1, 3600, 3600, nil)
	c.RegisterNSEC3Interval("example.com", 300, chain)
	apexRR.TTL = 40
	c.RegisterNSEC3Interval("example.com", 300, []dns.ResourceRecord{apexRR})
	e, ok := c.LookupNSEC3Covers(q, dns.ClassIN)
	if !ok {
		t.Fatal("expected NXDOMAIN synthesis")
	}
	if e.OrigTTL != 40 {
		t.Fatalf("merged proof OrigTTL = %d, want 40 (earliest-expiring part)", e.OrigTTL)
	}
	for _, rr := range e.Authority {
		if rr.TTL > 40 {
			t.Fatalf("authority %s TTL %d outlives the shortest proof part", rr.Name, rr.TTL)
		}
	}
}

func TestBuildNSEC3SynthEntry_SubSecondRemainderNotServed(t *testing.T) {
	q := "host.example.com"
	qh := nsec3Hash(q)
	c := NewCache(100, 1, 3600, 3600, nil)
	c.nsec3Idx.byZone["example.com"] = []nsec3Interval{{
		ownerHash: qh, nextHash: append(append([]byte(nil), qh...), 0), hashAlg: 1,
		typeBitmap: []uint16{dns.TypeA}, expiresAt: time.Now().Add(400 * time.Millisecond), origTTL: 300,
	}}
	if e, ok := c.LookupNSEC3CoversTyped(q, dns.TypeAAAA, dns.ClassIN); ok {
		t.Fatalf("synthesised an entry with no remaining TTL: %+v", e)
	}
}
