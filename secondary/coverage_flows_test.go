package secondary

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/labyrinthdns/labyrinth/dns"
	"github.com/labyrinthdns/labyrinth/xfr"
)

// fakePrimary is a TCP zone-transfer server whose answers are set per zone
// and per query type. Each answer is a list of messages (each a list of
// answer records); a nil entry closes the connection without a reply.
type fakePrimary struct {
	ln      net.Listener
	mu      sync.Mutex
	answers map[string][][]dns.ResourceRecord // key: zone|qtype
	queries []string
}

func startFakePrimary(t *testing.T) *fakePrimary {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &fakePrimary{ln: ln, answers: map[string][][]dns.ResourceRecord{}}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go p.serve(c)
		}
	}()
	return p
}

func (p *fakePrimary) set(zone string, qtype uint16, msgs ...[]dns.ResourceRecord) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.answers[zone+"|"+dns.TypeName(qtype)] = msgs
}

func (p *fakePrimary) seen() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.queries...)
}

func (p *fakePrimary) serve(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	var n uint16
	if binary.Read(c, binary.BigEndian, &n) != nil {
		return
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(c, buf); err != nil {
		return
	}
	q, err := dns.Unpack(buf)
	if err != nil || len(q.Questions) != 1 {
		return
	}
	key := strings.ToLower(q.Questions[0].Name) + "|" + dns.TypeName(q.Questions[0].Type)
	p.mu.Lock()
	p.queries = append(p.queries, key)
	msgs, ok := p.answers[key]
	p.mu.Unlock()
	if !ok {
		msgs = [][]dns.ResourceRecord{nil}
	}
	for i, answers := range msgs {
		if answers == nil {
			if i == 0 {
				// REFUSED for unknown zones.
				resp := &dns.Message{Header: dns.Header{ID: q.Header.ID, Flags: dns.NewFlagBuilder().SetQR(true).SetRCODE(dns.RCodeRefused).Build()}, Questions: q.Questions}
				writeMsg(c, resp)
			}
			return
		}
		resp := &dns.Message{Header: dns.Header{ID: q.Header.ID, Flags: dns.NewFlagBuilder().SetQR(true).SetAA(true).Build()}, Answers: answers}
		if i == 0 {
			resp.Questions = q.Questions
		}
		writeMsg(c, resp)
	}
}

func writeMsg(c net.Conn, m *dns.Message) {
	wire, err := dns.Pack(m, make([]byte, 16384))
	if err != nil {
		return
	}
	binary.Write(c, binary.BigEndian, uint16(len(wire)))
	c.Write(wire)
}

func aRR(name string, last byte) dns.ResourceRecord {
	return dns.ResourceRecord{Name: name, Type: dns.TypeA, Class: dns.ClassIN, TTL: 60, RData: []byte{192, 0, 2, last}, RDLength: 4}
}

func soaWithTimers(zone string, serial, refresh, retry, expire uint32) dns.ResourceRecord {
	rdata := buildSOARDATA("ns1."+zone, "admin."+zone, serial, refresh, retry, expire, 60)
	return dns.ResourceRecord{Name: zone, Type: dns.TypeSOA, Class: dns.ClassIN, TTL: 60, RData: rdata, RDLength: uint16(len(rdata))}
}

func lookupA(m *Manager, name string) []byte {
	lz := m.res.LocalZones()
	if lz == nil {
		return nil
	}
	res := lz.Lookup(name, dns.TypeA, dns.ClassIN)
	if res == nil || len(res.Answers) == 0 {
		return nil
	}
	return res.Answers[0].RData
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestRunTransfersZonesAndCatalogMembers is the end-to-end flow: a static
// secondary zone and a catalog with one member are transferred by Run and
// served from the resolver's local zone table; cancelling ctx stops Run.
func TestRunTransfersZonesAndCatalogMembers(t *testing.T) {
	p := startFakePrimary(t)
	addr := p.ln.Addr().String()
	soa := testSOA(t, "static.example", 1)
	p.set("static.example", dns.TypeAXFR, []dns.ResourceRecord{soa, aRR("www.static.example", 1)}, []dns.ResourceRecord{soa})
	cat := wellFormedCatalog(t)[:3] // SOA, version, one.example member
	p.set("catalog.example", dns.TypeAXFR, append(append([]dns.ResourceRecord{}, cat...), cat[0]))
	one := testSOA(t, "one.example", 4)
	p.set("one.example", dns.TypeAXFR, []dns.ResourceRecord{one, aRR("host.one.example", 9), one})

	m := NewManager(testResolver(t), nil,
		[]ZoneConfig{{Name: "Static.Example.", PrimaryAddr: addr}},
		[]CatalogConfig{{Name: "catalog.example", PrimaryAddr: addr}}, discardLogger())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { m.Run(ctx); close(done) }()

	waitFor(t, "static zone served", func() bool { return lookupA(m, "www.static.example") != nil })
	waitFor(t, "catalog member served", func() bool { return lookupA(m, "host.one.example") != nil })
	// Starting an already-running zone is a no-op.
	m.mu.Lock()
	z := m.zones["static.example"]
	m.mu.Unlock()
	m.startZone(ctx, z)

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
}

func TestRefreshCatalogOutcomes(t *testing.T) {
	p := startFakePrimary(t)
	addr := p.ln.Addr().String()
	c := CatalogConfig{Name: "catalog.example", PrimaryAddr: addr}
	m := NewManager(testResolver(t), nil, nil, nil, discardLogger())

	// Transfer refused.
	if got := m.refreshCatalog(cancelledContext(), c); got != catalogRetry {
		t.Errorf("refused transfer wait = %v", got)
	}
	// No version record: provisioning untouched.
	soa := soaWithTimers("catalog.example", 1, 7200, 60, 600)
	p.set("catalog.example", dns.TypeAXFR, []dns.ResourceRecord{soa, catalogPTR(t, "a.zones.catalog.example", "m.example"), soa})
	if got := m.refreshCatalog(context.Background(), c); got != catalogRetry {
		t.Errorf("versionless catalog wait = %v", got)
	}
	if len(m.zones) != 0 {
		t.Errorf("versionless catalog provisioned %d zones", len(m.zones))
	}
	// Duplicate member is advisory; refresh follows the catalog SOA.
	recs := []dns.ResourceRecord{soa, catalogTXT(t, "version.catalog.example", "2"),
		catalogPTR(t, "a.zones.catalog.example", "m.example"), catalogPTR(t, "b.zones.catalog.example", "m.example"), soa}
	p.set("catalog.example", dns.TypeAXFR, recs)
	ctx, cancel := context.WithCancel(context.Background())
	got := m.refreshCatalog(ctx, c)
	cancel() // stop the member loop the reconcile started
	if got != 2*time.Hour {
		t.Errorf("catalog refresh = %v, want SOA REFRESH 2h", got)
	}
	m.mu.Lock()
	_, ok := m.zones["m.example"]
	m.mu.Unlock()
	if !ok {
		t.Error("member behind a duplicate warning was not provisioned")
	}
	m.wg.Wait()
}

func TestCatalogRefreshFromSOA(t *testing.T) {
	if got := catalogRefreshFrom(nil); got != minRefresh {
		t.Errorf("no SOA: %v", got)
	}
	bad := dns.ResourceRecord{Type: dns.TypeSOA, RData: []byte{0x3f}}
	if got := catalogRefreshFrom([]dns.ResourceRecord{bad}); got != minRefresh {
		t.Errorf("bad SOA: %v", got)
	}
	if got := catalogRefreshFrom([]dns.ResourceRecord{soaWithTimers("c.example", 1, 90, 1, 1)}); got != 90*time.Second {
		t.Errorf("refresh: %v", got)
	}
}

// TestTransferOnceIncremental drives the loaded-zone path: an IXFR delta is
// applied, an up-to-date reply only reschedules, and a failure keeps serving.
func TestTransferOnceIncremental(t *testing.T) {
	p := startFakePrimary(t)
	addr := p.ln.Addr().String()
	v1 := soaWithTimers("inc.example", 1, 120, 60, 3600)
	p.set("inc.example", dns.TypeAXFR, []dns.ResourceRecord{v1, aRR("www.inc.example", 1), v1})
	m := NewManager(testResolver(t), nil, []ZoneConfig{{Name: "inc.example", PrimaryAddr: addr}}, nil, discardLogger())
	z := m.zones["inc.example"]

	if wait := m.transferOnce(context.Background(), z); wait != 120*time.Second {
		t.Fatalf("AXFR wait = %v", wait)
	}
	if got := lookupA(m, "www.inc.example"); len(got) != 4 || got[3] != 1 {
		t.Fatalf("after AXFR: %v", got)
	}

	// Incremental v1 -> v2 replacing the A record, with new timers.
	v2 := soaWithTimers("inc.example", 2, 300, 90, 7200)
	p.set("inc.example", dns.TypeIXFR, []dns.ResourceRecord{v2, v1, aRR("www.inc.example", 1), v2, aRR("www.inc.example", 2), v2})
	if wait := m.transferOnce(context.Background(), z); wait != 300*time.Second {
		t.Fatalf("IXFR wait = %v", wait)
	}
	if got := lookupA(m, "www.inc.example"); len(got) != 4 || got[3] != 2 {
		t.Fatalf("after IXFR: %v", got)
	}
	if z.serial != 2 || z.retry != 90*time.Second || z.expire != 7200*time.Second {
		t.Fatalf("state after IXFR: serial=%d retry=%v expire=%v", z.serial, z.retry, z.expire)
	}

	// Up to date: single SOA with our serial.
	p.set("inc.example", dns.TypeIXFR, []dns.ResourceRecord{v2})
	if wait := m.transferOnce(context.Background(), z); wait != 300*time.Second {
		t.Fatalf("up-to-date wait = %v", wait)
	}

	// Full fallback over IXFR.
	v3 := soaWithTimers("inc.example", 3, 600, 90, 7200)
	p.set("inc.example", dns.TypeIXFR, []dns.ResourceRecord{v3, aRR("www.inc.example", 3), v3})
	m.transferOnce(context.Background(), z)
	if got := lookupA(m, "www.inc.example"); len(got) != 4 || got[3] != 3 || z.serial != 3 {
		t.Fatalf("after IXFR full fallback: %v serial=%d", got, z.serial)
	}

	// Primary refuses: copy is kept (not expired), retry interval returned.
	p.set("inc.example", dns.TypeIXFR, nil)
	if wait := m.transferOnce(context.Background(), z); wait != 90*time.Second {
		t.Fatalf("failure wait = %v", wait)
	}
	if lookupA(m, "www.inc.example") == nil {
		t.Fatal("unexpired copy must keep being served after a failed refresh")
	}
}

func TestOnFailureWithdrawsExpiredZone(t *testing.T) {
	m, z := newApplyManager(t)
	m.applyFull(z, []dns.ResourceRecord{soaWithTimers("example.com", 1, 60, 60, 1), aRR("www.example.com", 1)})
	if lookupA(m, "www.example.com") == nil {
		t.Fatal("zone not served after transfer")
	}
	m.mu.Lock()
	z.lastSuccess = time.Now().Add(-time.Hour) // well past EXPIRE=1s
	m.mu.Unlock()
	m.onFailure(z, errNoSOA{zone: "example.com"})
	if z.loaded || lookupA(m, "www.example.com") != nil {
		t.Fatal("expired zone must be withdrawn from the served table")
	}
}

func TestApplyRejectsUnusableSOA(t *testing.T) {
	bad := dns.ResourceRecord{Name: "example.com", Type: dns.TypeSOA, RData: []byte{0x3f}}
	m, z := newApplyManager(t)
	m.applyFull(z, []dns.ResourceRecord{aRR("www.example.com", 1)}) // no SOA
	m.applyFull(z, []dns.ResourceRecord{bad, aRR("www.example.com", 1)})
	if z.loaded {
		t.Fatal("transfer without a usable SOA must not load the zone")
	}

	// Incremental with no held SOA.
	m.applyIXFR(z, &xfr.Result{Incremental: true, Serial: 2})
	if z.serial != 0 {
		t.Fatal("delta applied without a held SOA")
	}
	// Held copy present; new SOA in the result is unparsable.
	m.applyFull(z, []dns.ResourceRecord{testSOA(t, "example.com", 1), aRR("www.example.com", 1)})
	m.applyIXFR(z, &xfr.Result{Incremental: true, Serial: 2, SOA: &bad})
	if z.serial != 1 {
		t.Fatalf("delta with bad SOA applied, serial=%d", z.serial)
	}
	// Held SOA itself is truncated and the result brings none.
	m.mu.Lock()
	z.records[0].RData = z.records[0].RData[:5]
	m.mu.Unlock()
	m.applyIXFR(z, &xfr.Result{Incremental: true, Serial: 2})
	if z.serial != 1 {
		t.Fatalf("delta on a truncated held SOA applied, serial=%d", z.serial)
	}
	if got := (errNoSOA{zone: "example.com"}).Error(); !strings.Contains(got, "example.com") {
		t.Errorf("error text %q", got)
	}
}

func TestReconcileReportsCollisionSource(t *testing.T) {
	m := NewManager(testResolver(t), nil, nil, nil, discardLogger())
	m.zones["x.example"] = &zoneState{cfg: ZoneConfig{Name: "x.example"}, source: "other.catalog"}
	m.reconcile(cancelledContext(), CatalogConfig{Name: "c.example"}, []MemberZone{{Name: "x.example"}})
	if m.zones["x.example"].source != "other.catalog" {
		t.Fatal("member owned by another catalog was retargeted")
	}
	if sourceLabel("other.catalog") != "catalog other.catalog" || sourceLabel("") != "static configuration" {
		t.Fatal("sourceLabel")
	}
}

func TestClampAndRDataHelpers(t *testing.T) {
	if clampRefresh(48*time.Hour) != maxRefresh || clampRetry(48*time.Hour) != maxRefresh {
		t.Fatal("upper clamp")
	}
	if equalRData([]byte{1}, []byte{1, 2}) || !equalRData([]byte{1, 2}, []byte{1, 2}) {
		t.Fatal("equalRData")
	}
}

func TestParseCatalogSkipsMalformedEntries(t *testing.T) {
	if _, err := ParseCatalog(" . ", nil); err == nil {
		t.Fatal("empty catalog name must be an error")
	}
	recs := append(wellFormedCatalog(t),
		dns.ResourceRecord{Name: "version.catalog.example", Type: dns.TypeTXT, RData: nil}, // empty TXT, ignored
		dns.ResourceRecord{Name: ".zones.catalog.example", Type: dns.TypePTR, RData: dns.BuildPlainName("e.example")},
		dns.ResourceRecord{Name: "bad.zones.catalog.example", Type: dns.TypePTR, RData: []byte{0x3f}},
		catalogPTR(t, "root.zones.catalog.example", "."),
		dns.ResourceRecord{Name: "group.abc123.zones.catalog.example", Type: dns.TypeTXT, RData: []byte{5, 'x'}},
	)
	members, err := ParseCatalog("catalog.example", recs)
	if err != nil {
		t.Fatal(err)
	}
	if len(members) != 2 {
		t.Fatalf("members = %+v", members)
	}
	for _, mz := range members {
		if mz.Name == "one.example" && mz.Group != "" {
			t.Errorf("malformed group TXT was applied: %+v", mz)
		}
	}
}

// TestLoopsRescheduleAfterWait runs the zone and catalog loops through at
// least two iterations with the timer substituted, so the "wait elapsed"
// branch of each loop is exercised without waiting out a real SOA timer.
func TestLoopsRescheduleAfterWait(t *testing.T) {
	p := startFakePrimary(t)
	addr := p.ln.Addr().String()
	m := NewManager(testResolver(t), nil, []ZoneConfig{{Name: "gone.example", PrimaryAddr: addr}},
		[]CatalogConfig{{Name: "gonecat.example", PrimaryAddr: addr}}, discardLogger())
	m.after = func(time.Duration) <-chan time.Time {
		ch := make(chan time.Time, 1)
		ch <- time.Now()
		return ch
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { m.Run(ctx); close(done) }()
	count := func(key string) int {
		n := 0
		for _, q := range p.seen() {
			if q == key {
				n++
			}
		}
		return n
	}
	waitFor(t, "zone loop retried", func() bool { return count("gone.example|AXFR") >= 2 })
	waitFor(t, "catalog loop retried", func() bool { return count("gonecat.example|AXFR") >= 2 })
	cancel()
	<-done
}
