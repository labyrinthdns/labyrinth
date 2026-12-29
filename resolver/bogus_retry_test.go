package resolver

import (
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/labyrinthdns/labyrinth/dns"
	"github.com/labyrinthdns/labyrinth/dnssec"
)

// twoServerFixture is a root delegating example.com to two servers. For
// stale.example.com the server that is asked first keeps serving expired
// signatures (both do when allStale), whichever one the resolver picks.
func twoServerFixture(t *testing.T, allStale bool) (r *Resolver, asked func() int) {
	t.Helper()
	s := newSignedRoot(t)
	base := signedZoneResponder(s)
	addrs := map[string]dns.ResourceRecord{
		"ns1.example.com": rrA("ns1.example.com", 127, 0, 0, 2),
		"ns2.example.com": rrA("ns2.example.com", 127, 0, 0, 3),
	}
	root := startMockDNS(t, func(q *dns.Message) *dns.Message {
		qn := strings.ToLower(q.Questions[0].Name)
		if !strings.HasSuffix(qn, "example.com") {
			return base(q)
		}
		m := answerMsg(q, dns.RCodeNoError, nil, []dns.ResourceRecord{rrNS("example.com", "ns1.example.com"), rrNS("example.com", "ns2.example.com")})
		m.Additional = []dns.ResourceRecord{addrs["ns1.example.com"], addrs["ns2.example.com"]}
		return m
	})
	t.Cleanup(root.close)

	var mu sync.Mutex
	stale, count := "", 0
	for _, ip := range []string{"127.0.0.2", "127.0.0.3"} {
		m := startMockDNSAt(t, ip, root.port, func(q *dns.Message) *dns.Message {
			qn, qt := strings.ToLower(q.Questions[0].Name), q.Questions[0].Type
			if a, ok := addrs[qn]; ok {
				if qt != dns.TypeA {
					return answerMsg(q, dns.RCodeNoError, nil, []dns.ResourceRecord{rrSOA("example.com")})
				}
				return answerMsg(q, dns.RCodeNoError, []dns.ResourceRecord{a}, nil)
			}
			if qn != "stale.example.com" || qt != dns.TypeA {
				return base(q)
			}
			mu.Lock()
			defer mu.Unlock()
			count++
			if stale == "" {
				stale = ip
			}
			a := rrA(qn, 192, 0, 2, 7)
			sig := s.sign(a)
			if allStale || stale == ip {
				sig = s.expiredSig(a)
			}
			return answerMsg(q, dns.RCodeNoError, []dns.ResourceRecord{a, sig}, nil)
		})
		t.Cleanup(m.close)
	}
	r = testResolver(t, root)
	s.enable(r)
	return r, func() int { mu.Lock(); defer mu.Unlock(); return count }
}

func TestBogusRetry_OtherServerIsFine(t *testing.T) {
	r, asked := twoServerFixture(t, false)
	res, err := r.Resolve("stale.example.com", dns.TypeA, dns.ClassIN)
	if err != nil || res.RCODE != dns.RCodeNoError || res.DNSSECStatus != "secure" {
		t.Fatalf("one stale server of two: %+v %v", res, err)
	}
	if asked() != 2 {
		t.Errorf("asked %d times, want 2", asked())
	}
}

func TestBogusRetry_BrokenZoneStaysBogus(t *testing.T) {
	r, asked := twoServerFixture(t, true)
	for i := 0; i < 3; i++ {
		res, err := r.Resolve("stale.example.com", dns.TypeA, dns.ClassIN)
		if err != nil || res.RCODE != dns.RCodeServFail || res.DNSSECReason != "signature-expired" {
			t.Fatalf("all servers stale: %+v %v", res, err)
		}
	}
	// Both servers once and one of them again, then one query per lookup while
	// retries are paused.
	if asked() != 5 {
		t.Errorf("asked %d times, want 5", asked())
	}
}

func TestBogusRetry_Limit(t *testing.T) {
	r, asked := twoServerFixture(t, true)
	bogus := &ResolveResult{RCODE: dns.RCodeServFail, DNSSECStatus: "bogus"}
	res := r.retryBogus("stale.example.com", dns.TypeA, dns.ClassIN, nil, r.newRequestVisited(), bogus)
	if res != bogus || asked() != maxBogusRetries {
		t.Errorf("%+v after %d queries, want the original verdict after %d", res, asked(), maxBogusRetries)
	}
}

// chainFixture is a signed root delegating example.com to three servers. They
// also deny the DS of island.example.com, which is unsigned; the servers in
// stale do so with an expired signature. asked lists who got that DS query. If
// answering is given, the other servers refuse to answer for the island itself.
func chainFixture(t *testing.T, stale func(ip string, nth int) bool, answering ...string) (r *Resolver, asked func() []string) {
	t.Helper()
	s := newSignedRoot(t)
	com, zone := s.as("com"), s.as("example.com")
	base := signedZoneResponder(s)
	ips := []string{"127.0.0.2", "127.0.0.3", "127.0.0.4"}
	var ns, glue []dns.ResourceRecord
	for i, ip := range ips {
		host := "ns" + string(rune('1'+i)) + ".example.com"
		ns = append(ns, rrNS("example.com", host))
		glue = append(glue, rrA(host, net.ParseIP(ip).To4()...))
	}
	root := startMockDNS(t, func(q *dns.Message) *dns.Message {
		qn, qt := strings.ToLower(q.Questions[0].Name), q.Questions[0].Type
		switch {
		case qn == "com" && qt == dns.TypeDS:
			return answerMsg(q, dns.RCodeNoError, s.dsRRset(qn), nil)
		case qn == "com" && qt == dns.TypeDNSKEY:
			return answerMsg(q, dns.RCodeNoError, com.dnskeyRRset(), nil)
		case qn == "example.com" && qt == dns.TypeDS:
			return answerMsg(q, dns.RCodeNoError, com.dsRRset(qn), nil)
		case !strings.HasSuffix(qn, "example.com"):
			return base(q)
		}
		m := answerMsg(q, dns.RCodeNoError, nil, ns)
		m.Additional = glue
		return m
	})
	t.Cleanup(root.close)

	var mu sync.Mutex
	var log []string
	hosts := make(map[string]dns.ResourceRecord)
	for _, a := range glue {
		hosts[a.Name] = a
	}
	for _, ip := range ips {
		m := startMockDNSAt(t, ip, root.port, func(q *dns.Message) *dns.Message {
			qn, qt := strings.ToLower(q.Questions[0].Name), q.Questions[0].Type
			if a, ok := hosts[qn]; ok {
				if qt != dns.TypeA {
					return answerMsg(q, dns.RCodeNoError, nil, []dns.ResourceRecord{rrSOA("example.com")})
				}
				return answerMsg(q, dns.RCodeNoError, []dns.ResourceRecord{a}, nil)
			}
			switch {
			case qn == "example.com" && qt == dns.TypeDNSKEY:
				return answerMsg(q, dns.RCodeNoError, zone.dnskeyRRset(), nil)
			case qn == "island.example.com" && qt == dns.TypeDS:
				mu.Lock()
				defer mu.Unlock()
				log = append(log, ip)
				soa := rrSOA("example.com")
				nsec := rrNSEC(qn, "zzz.example.com", dns.TypeNS)
				sig := zone.sign(nsec)
				if stale(ip, len(log)) {
					sig = zone.expiredSig(nsec)
				}
				return answerMsg(q, dns.RCodeNoError, nil, []dns.ResourceRecord{soa, zone.sign(soa), nsec, sig})
			case strings.HasSuffix(qn, "island.example.com") && qt == dns.TypeA:
				if len(answering) > 0 && !slices.Contains(answering, ip) {
					return answerMsg(q, dns.RCodeRefused, nil, nil)
				}
				return answerMsg(q, dns.RCodeNoError, []dns.ResourceRecord{rrA(qn, 192, 0, 2, 9)}, nil)
			}
			return base(q)
		})
		t.Cleanup(m.close)
	}
	r = testResolver(t, root)
	s.enable(r)
	return r, func() []string { mu.Lock(); defer mu.Unlock(); return slices.Clone(log) }
}

// The server behind a bad DS denial need not be the one that gave the answer.
func TestBogusRetry_StaleDSServer(t *testing.T) {
	bad := ""
	r, asked := chainFixture(t, func(ip string, nth int) bool {
		if nth == 1 {
			bad = ip
		}
		return ip == bad
	})
	res, err := r.Resolve("www.island.example.com", dns.TypeA, dns.ClassIN)
	if err != nil || res.RCODE != dns.RCodeNoError || res.DNSSECStatus != "insecure" {
		t.Fatalf("%+v %v, DS asked at %v", res, err, asked())
	}
	if got := asked(); len(got) < 2 || slices.Contains(got[1:], bad) {
		t.Errorf("DS asked at %v; the stale server must not be asked twice", got)
	}
}

// All servers of the name were asked, but the fault was in the DS denial.
func TestBogusRetry_OnlyServerOfTheNameIsFine(t *testing.T) {
	r, asked := chainFixture(t, func(_ string, nth int) bool { return nth == 1 }, "127.0.0.4")
	res, err := r.Resolve("www.island.example.com", dns.TypeA, dns.ClassIN)
	if err != nil || res.RCODE != dns.RCodeNoError || res.DNSSECStatus != "insecure" {
		t.Fatalf("%+v %v, DS asked at %v", res, err, asked())
	}
}

func TestAvoidingQuerier(t *testing.T) {
	r, asked := chainFixture(t, func(string, int) bool { return false })
	query := func(q dnssec.Querier) {
		t.Helper()
		if resp, err := q.QueryDNSSEC("Island.Example.com.", dns.TypeDS, dns.ClassIN); err != nil || resp.Header.RCODE() != dns.RCodeNoError {
			t.Fatalf("%+v %v", resp, err)
		}
	}
	query(r)
	tried := make(map[chainQuery]map[string]struct{})
	attempt := func() *avoidingQuerier {
		return &avoidingQuerier{r: r, avoid: map[string]struct{}{}, tried: tried, seen: make(map[chainQuery]bool)}
	}
	second := attempt()
	query(second)
	query(second) // within one attempt a good server stays usable
	query(attempt())
	got := asked()
	if got[1] == got[0] || got[2] == got[0] || got[3] == got[0] || got[3] == got[2] {
		t.Errorf("servers asked: %v", got)
	}
	for range 3 { // all tried by now: ask again rather than fail
		query(attempt())
	}
}

func TestChainSources_Bounded(t *testing.T) {
	r := &Resolver{}
	for i := range maxChainSources + 1 {
		r.noteChainSource(newChainQuery(strconv.Itoa(i), dns.TypeDS), "192.0.2.1")
	}
	if n := len(r.chainSources); n != 1 {
		t.Errorf("%d entries", n)
	}
}

func TestBogusRetry_NobodyLeftToAsk(t *testing.T) {
	r, _ := chainFixture(t, func(string, int) bool { return false }, "none")
	bogus := &ResolveResult{RCODE: dns.RCodeServFail, DNSSECStatus: "bogus"}
	if res := r.retryBogus("www.island.example.com", dns.TypeA, dns.ClassIN, nil, r.newRequestVisited(), bogus); res != bogus {
		t.Errorf("%+v, want the original verdict", res)
	}
}
