package resolver

import (
	"strings"
	"sync"
	"testing"

	"github.com/labyrinthdns/labyrinth/dns"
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
	// Both servers once, then one query per lookup while retries are paused.
	if asked() != 4 {
		t.Errorf("asked %d times, want 4", asked())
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
