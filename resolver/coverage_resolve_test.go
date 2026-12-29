package resolver

import (
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/labyrinthdns/labyrinth/cache"
	"github.com/labyrinthdns/labyrinth/dns"
)

func servFailMsg(q *dns.Message) *dns.Message {
	return &dns.Message{Header: dns.Header{Flags: dns.NewFlagBuilder().SetQR(true).SetRCODE(dns.RCodeServFail).Build()}, Questions: q.Questions}
}

// TestResolve_FailureCacheShortCircuits pins RFC 9520 §3.2 end to end: the
// second identical query inside the backoff window is answered from the
// failure cache without touching the network.
func TestResolve_FailureCacheShortCircuits(t *testing.T) {
	var queries atomic.Int32
	mock := startMockDNS(t, func(q *dns.Message) *dns.Message {
		queries.Add(1)
		return servFailMsg(q)
	})
	defer mock.close()
	r := testResolver(t, mock)

	first, err := r.Resolve("broken.example.com", dns.TypeA, dns.ClassIN)
	if err != nil || first.RCODE != dns.RCodeServFail || first.FromFailureCache {
		t.Fatalf("first: %+v %v", first, err)
	}
	before := queries.Load()
	second, err := r.Resolve("broken.example.com", dns.TypeA, dns.ClassIN)
	if err != nil || second.RCODE != dns.RCodeServFail || !second.FromFailureCache {
		t.Fatalf("second: %+v %v, want failure-cache hit", second, err)
	}
	if second.FailureReason != first.FailureReason {
		t.Errorf("failure reason %q not preserved (first %q)", second.FailureReason, first.FailureReason)
	}
	if queries.Load() != before {
		t.Error("failure-cache hit still queried upstream")
	}
	// ECS queries bypass the failure cache (failures are subnet-specific).
	ecs := &dns.ECSOption{Family: 1, SourcePrefixLen: 24, Address: net.IP{198, 51, 100, 0}}
	third, err := r.ResolveWithECS("broken.example.com", dns.TypeA, dns.ClassIN, ecs)
	if err != nil || third.FromFailureCache {
		t.Errorf("ECS query served from the global failure cache: %+v", third)
	}
}

func TestResolve_RFC6303PrivateReverseNeverLeaves(t *testing.T) {
	var queries atomic.Int32
	mock := startMockDNS(t, func(q *dns.Message) *dns.Message { queries.Add(1); return aAnswer(q) })
	defer mock.close()
	r := testResolver(t, mock)
	res, err := r.Resolve("1.0.168.192.in-addr.arpa.", dns.TypePTR, dns.ClassIN)
	if err != nil || res.RCODE != dns.RCodeNXDomain {
		t.Fatalf("%+v %v", res, err)
	}
	if queries.Load() != 0 {
		t.Error("RFC 1918 reverse query left the resolver")
	}
}

func TestResolve_StubZoneWithECS(t *testing.T) {
	var sawECS atomic.Bool
	mock := startMockDNS(t, func(q *dns.Message) *dns.Message {
		if q.EDNS0 != nil {
			for _, o := range q.EDNS0.Options {
				sawECS.Store(sawECS.Load() || o.Code == dns.EDNSOptionCodeECS)
			}
		}
		return aAnswer(q)
	})
	defer mock.close()
	r := testResolverWithStub(t, mock)
	r.config.ECSEnabled = true
	ecs := &dns.ECSOption{Family: 1, SourcePrefixLen: 24, Address: net.IP{198, 51, 100, 0}}
	res, err := r.ResolveWithECS("host.internal.corp", dns.TypeA, dns.ClassIN, ecs)
	if err != nil || len(res.Answers) != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	if !sawECS.Load() {
		t.Error("client subnet not forwarded to the stub servers")
	}
}

func TestResolve_ForwardADSecure(t *testing.T) {
	mock := startMockDNS(t, func(q *dns.Message) *dns.Message {
		m := aAnswer(q)
		m.Header.Flags |= 1 << 5 // AD
		return m
	})
	defer mock.close()
	r := testResolverWithForward(t, mock)
	r.config.DNSSECEnabled = true
	res, err := r.Resolve("www.example.com", dns.TypeA, dns.ClassIN)
	if err != nil || res.DNSSECStatus != "secure" {
		t.Fatalf("forwarder AD with DNSSEC on: %+v %v", res, err)
	}
	r.config.DNSSECEnabled = false
	r.cache.Flush()
	res, _ = r.Resolve("www2.example.com", dns.TypeA, dns.ClassIN)
	if res.DNSSECStatus != "" {
		t.Errorf("AD must be ignored with DNSSEC off: %q", res.DNSSECStatus)
	}
}

func TestQueryDNSSEC_CacheAndErrors(t *testing.T) {
	var queries atomic.Int32
	mock := startMockDNS(t, func(q *dns.Message) *dns.Message {
		queries.Add(1)
		qn := q.Questions[0].Name
		if qn == "alias.example.com" {
			return answerMsg(q, dns.RCodeNoError, []dns.ResourceRecord{rrCNAME(qn, "target.example.com")}, nil)
		}
		return answerMsg(q, dns.RCodeNoError, nil, []dns.ResourceRecord{rrSOA("example.com")})
	})
	defer mock.close()
	r := testResolver(t, mock)

	// Cached DNSKEY: served without a query.
	key := dns.ResourceRecord{Name: "example.com", Type: dns.TypeDNSKEY, Class: dns.ClassIN, TTL: 300, RData: []byte{1, 1, 3, 15, 0xaa}}
	r.cache.Store("example.com", dns.TypeDNSKEY, dns.ClassIN, []dns.ResourceRecord{key}, nil)
	msg, err := r.QueryDNSSEC("Example.COM.", dns.TypeDNSKEY, dns.ClassIN)
	if err != nil || len(msg.Answers) != 1 || queries.Load() != 0 {
		t.Fatalf("cached DNSKEY: %+v %v queries=%d", msg, err, queries.Load())
	}

	// A cached DS denial signed by the child itself is poison: refetch.
	r.cache.StoreNegative("child.example.com", dns.TypeDS, dns.ClassIN, cache.NegNoData, dns.RCodeNoError, []dns.ResourceRecord{
		rrSOA("child.example.com"),
		{Name: "child.example.com", Type: dns.TypeRRSIG, Class: dns.ClassIN, TTL: 300, RData: rrsigRDataWithSigner(dns.TypeSOA, "child.example.com")},
	})
	if _, err := r.QueryDNSSEC("child.example.com", dns.TypeDS, dns.ClassIN); err != nil {
		t.Fatal(err)
	}
	if queries.Load() == 0 {
		t.Error("child-signed DS denial in cache was trusted instead of refetched")
	}

	// A CNAME hop past the depth limit surfaces as an error.
	r.config.MaxCNAMEDepth = 0
	if _, err := r.QueryDNSSEC("alias.example.com", dns.TypeDNSKEY, dns.ClassIN); err == nil {
		t.Error("CNAME chain past MaxCNAMEDepth must be an error")
	}
}

func TestResolve_QMinReaskFailures(t *testing.T) {
	t.Run("budget-exhausted", func(t *testing.T) {
		mock := startMockDNS(t, func(q *dns.Message) *dns.Message {
			return answerMsg(q, dns.RCodeNoError, nil, []dns.ResourceRecord{rrSOA("com")})
		})
		defer mock.close()
		r := testResolver(t, mock)
		r.config.QMinEnabled = true
		r.config.MaxQueriesPerRequest = 1
		res, err := r.Resolve("www.example.com", dns.TypeA, dns.ClassIN)
		if err != nil || res.RCODE != dns.RCodeServFail || res.FailureReason != "query-budget-exceeded" {
			t.Fatalf("%+v %v", res, err)
		}
	})
	t.Run("reask-times-out-then-sibling-answers", func(t *testing.T) {
		// Primary root answers the minimised NS query with NODATA but drops
		// the full question; a second root at 127.0.0.2 answers normally.
		primary := startMockDNS(t, func(q *dns.Message) *dns.Message {
			if q.Questions[0].Type == dns.TypeNS {
				return answerMsg(q, dns.RCodeNoError, nil, []dns.ResourceRecord{rrSOA("com")})
			}
			return nil
		})
		defer primary.close()
		second := startMockDNSAt(t, "127.0.0.2", primary.port, aAnswer)
		defer second.close()
		r := testResolver(t, primary)
		r.config.QMinEnabled = true
		r.config.UpstreamRetries = 1
		r.config.UpstreamTimeout = 200 * time.Millisecond
		r.rootServers = []NameServer{{Name: "a.root", IPv4: "127.0.0.1"}, {Name: "b.root", IPv4: "127.0.0.2"}}
		r.infraCache.RecordRTT("127.0.0.1", time.Millisecond) // try the flaky one first
		r.infraCache.RecordRTT("127.0.0.2", time.Second)
		res, err := r.Resolve("www.example.com", dns.TypeA, dns.ClassIN)
		if err != nil || res.RCODE != dns.RCodeNoError || len(res.Answers) != 1 {
			t.Fatalf("%+v %v", res, err)
		}
	})
	t.Run("reask-times-out-no-sibling", func(t *testing.T) {
		mock := startMockDNS(t, func(q *dns.Message) *dns.Message {
			if q.Questions[0].Type == dns.TypeNS {
				return answerMsg(q, dns.RCodeNoError, nil, []dns.ResourceRecord{rrSOA("com")})
			}
			return nil
		})
		defer mock.close()
		r := testResolver(t, mock)
		r.config.QMinEnabled = true
		r.config.UpstreamRetries = 1
		r.config.UpstreamTimeout = 150 * time.Millisecond
		r.rootServers = []NameServer{{IPv4: mock.ip}}
		res, err := r.Resolve("www.example.com", dns.TypeA, dns.ClassIN)
		if err != nil || res.RCODE != dns.RCodeServFail || res.Error == nil {
			t.Fatalf("%+v %v", res, err)
		}
	})
}

func TestResolve_OnlyRootUnreachable(t *testing.T) {
	mock := startMockDNS(t, aAnswer)
	defer mock.close()
	r := testResolver(t, mock)
	r.config.UpstreamRetries = 1
	r.config.UpstreamTimeout = 200 * time.Millisecond
	// A nameless hint: once its address fails nothing is left to re-resolve.
	r.rootServers = []NameServer{{IPv4: deadIP}}
	res, err := r.Resolve("www.example.com", dns.TypeA, dns.ClassIN)
	if err != nil || res.RCODE != dns.RCodeServFail || res.Error == nil {
		t.Fatalf("%+v %v", res, err)
	}
	if len(res.Attempts) == 0 {
		t.Error("failed exchange not recorded in the attempt log")
	}
}

func TestResolve_CNAMEBackToStartIsLoop(t *testing.T) {
	mock := startMockDNS(t, func(q *dns.Message) *dns.Message {
		qn := q.Questions[0].Name
		switch qn {
		case "ping.example.com":
			return answerMsg(q, dns.RCodeNoError, []dns.ResourceRecord{rrCNAME(qn, "pong.example.com")}, nil)
		case "pong.example.com":
			return answerMsg(q, dns.RCodeNoError, []dns.ResourceRecord{rrCNAME(qn, "ping.example.com")}, nil)
		}
		return aAnswer(q)
	})
	defer mock.close()
	r := testResolver(t, mock)
	// The loop marks the root address failed; the resolver then tries to
	// re-resolve the root hint name, which the mock points at TEST-NET.
	r.config.UpstreamRetries = 1
	r.config.UpstreamTimeout = 100 * time.Millisecond
	res, err := r.Resolve("ping.example.com", dns.TypeA, dns.ClassIN)
	if err != nil || res.RCODE != dns.RCodeServFail {
		t.Fatalf("%+v %v", res, err)
	}

	// With a nameless root hint the revisit leaves no candidate at all and
	// the loop is reported as such.
	r.rootServers = []NameServer{{IPv4: mock.ip}}
	r.cache.Flush()
	r.failureCache.Forget("ping.example.com", dns.TypeA, dns.ClassIN)
	res, err = r.Resolve("ping.example.com", dns.TypeA, dns.ClassIN)
	if err != nil || res.RCODE != dns.RCodeServFail || res.Error == nil || !strings.Contains(res.Error.Error(), "loop detected") {
		t.Fatalf("nameless root: %+v %v", res, err)
	}
}

func TestResolve_DNAMELoopAndDepth(t *testing.T) {
	mock := startMockDNS(t, func(q *dns.Message) *dns.Message {
		qn := q.Questions[0].Name
		switch {
		case strings.HasSuffix(qn, ".loopa.com"):
			return answerMsg(q, dns.RCodeNoError, []dns.ResourceRecord{rrDNAME("loopa.com", "loopb.com")}, nil)
		case strings.HasSuffix(qn, ".loopb.com"):
			return answerMsg(q, dns.RCodeNoError, []dns.ResourceRecord{rrDNAME("loopb.com", "loopa.com")}, nil)
		}
		return aAnswer(q)
	})
	defer mock.close()
	r := testResolver(t, mock)
	// The loop marks the root address failed; the resolver then tries to
	// re-resolve the root hint name, which the mock points at TEST-NET.
	r.config.UpstreamRetries = 1
	r.config.UpstreamTimeout = 100 * time.Millisecond
	res, err := r.Resolve("x.loopa.com", dns.TypeA, dns.ClassIN)
	if err != nil || res.RCODE != dns.RCodeServFail {
		t.Fatalf("DNAME loop: %+v %v", res, err)
	}

	r.config.MaxCNAMEDepth = 0
	r.cache.Flush()
	r.failureCache.Forget("y.loopa.com", dns.TypeA, dns.ClassIN)
	if _, err := r.Resolve("y.loopa.com", dns.TypeA, dns.ClassIN); err == nil {
		t.Error("DNAME hop past MaxCNAMEDepth must return an error")
	}
}

func TestResolve_DNAMEChainRevisitsTarget(t *testing.T) {
	// x.l1 -> x.l2 -> x.l3 -> x.l2: the third hop names a target already
	// on the chain.
	mock := startMockDNS(t, func(q *dns.Message) *dns.Message {
		qn := q.Questions[0].Name
		switch {
		case strings.HasSuffix(qn, ".l1.com"):
			return answerMsg(q, dns.RCodeNoError, []dns.ResourceRecord{rrDNAME("l1.com", "l2.com")}, nil)
		case strings.HasSuffix(qn, ".l2.com"):
			return answerMsg(q, dns.RCodeNoError, []dns.ResourceRecord{rrDNAME("l2.com", "l3.com")}, nil)
		case strings.HasSuffix(qn, ".l3.com"):
			return answerMsg(q, dns.RCodeNoError, []dns.ResourceRecord{rrDNAME("l3.com", "l2.com")}, nil)
		}
		return aAnswer(q)
	})
	defer mock.close()
	r := testResolver(t, mock)
	res, err := r.Resolve("x.l1.com", dns.TypeA, dns.ClassIN)
	if err != nil || res.RCODE != dns.RCodeServFail {
		t.Fatalf("%+v %v", res, err)
	}
}

// TestResolve_CNAMELoopAfterEmptyNoData: on the second visit of ping the
// fast server (which already answered ping) is a loop and the other one
// answers empty NOERROR; with every candidate gone that empty answer is the
// NODATA result instead of SERVFAIL.
func TestResolve_CNAMELoopAfterEmptyNoData(t *testing.T) {
	primary := startMockDNS(t, func(q *dns.Message) *dns.Message {
		qn := q.Questions[0].Name
		switch qn {
		case "ping.example.com":
			return answerMsg(q, dns.RCodeNoError, []dns.ResourceRecord{rrCNAME(qn, "pong.example.com")}, nil)
		case "pong.example.com":
			time.Sleep(100 * time.Millisecond) // makes 127.0.0.1 the slower server
			return answerMsg(q, dns.RCodeNoError, []dns.ResourceRecord{rrCNAME(qn, "ping.example.com")}, nil)
		}
		return aAnswer(q)
	})
	defer primary.close()
	other := startMockDNSAt(t, "127.0.0.2", primary.port, func(q *dns.Message) *dns.Message {
		return &dns.Message{Header: dns.Header{Flags: dns.NewFlagBuilder().SetQR(true).Build()}, Questions: q.Questions}
	})
	defer other.close()
	r := testResolver(t, primary)
	r.rootServers = []NameServer{{IPv4: "127.0.0.1"}, {IPv4: "127.0.0.2"}}
	r.infraCache.RecordRTT("127.0.0.1", time.Millisecond)
	r.infraCache.RecordRTT("127.0.0.2", 10*time.Millisecond)
	res, err := r.Resolve("ping.example.com", dns.TypeA, dns.ClassIN)
	if err != nil || res.RCODE != dns.RCodeNoError {
		t.Fatalf("%+v %v", res, err)
	}
	for _, rr := range res.Answers {
		if rr.Type == dns.TypeA {
			t.Fatalf("loop produced an address: %+v", res.Answers)
		}
	}
}

func TestResolveNSHappyEyeballs_SecondFamilyCancelled(t *testing.T) {
	var aaaa atomic.Int32
	mock := startMockDNS(t, func(q *dns.Message) *dns.Message {
		if q.Questions[0].Type == dns.TypeAAAA {
			aaaa.Add(1)
		}
		return aAnswer(q)
	})
	defer mock.close()
	r := testResolver(t, mock) // PreferIPv4: A first
	host, ip, err := r.resolveNSHappyEyeballs("ns.example.com", time.Hour, r.newRequestVisited())
	if err != nil || host != "ns.example.com" || ip != "192.0.2.50" {
		t.Fatalf("host=%q ip=%q err=%v", host, ip, err)
	}
	if aaaa.Load() != 0 {
		t.Error("delayed AAAA branch ran although A succeeded first")
	}
}

func TestResolve_TooManyNSEC3IsBogusWithoutInsecureProof(t *testing.T) {
	mock := startMockDNS(t, func(q *dns.Message) *dns.Message {
		auth := []dns.ResourceRecord{rrSOA("example.com")}
		for i := 0; i < 17; i++ {
			rd := []byte{1, 0, 0, 0, 0, 20}
			rd = append(rd, make([]byte, 20)...)
			rd = append(rd, 0, 1, 0x40)
			auth = append(auth, dns.ResourceRecord{
				Name: fmt.Sprintf("%032d.example.com", i), Type: dns.TypeNSEC3, Class: dns.ClassIN,
				TTL: 300, RDLength: uint16(len(rd)), RData: rd,
			})
		}
		return answerMsg(q, dns.RCodeNXDomain, nil, auth)
	})
	defer mock.close()
	r := testResolver(t, mock)
	newSignedRoot(t).enable(r)
	res, err := r.Resolve("nx.example.com", dns.TypeA, dns.ClassIN)
	// An oversized NSEC3 proof is refused, and nothing shows that the zone
	// may answer without a valid one.
	if err != nil || res.RCODE != dns.RCodeServFail || res.DNSSECStatus != "bogus" {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestDNS64_FallbackPaths(t *testing.T) {
	mock := startMockDNS(t, func(q *dns.Message) *dns.Message {
		qn := q.Questions[0].Name
		if qn == "alias.example.com" && q.Questions[0].Type == dns.TypeA {
			return answerMsg(q, dns.RCodeNoError, []dns.ResourceRecord{rrCNAME(qn, "v4.example.com")}, nil)
		}
		if q.Questions[0].Type == dns.TypeA {
			return aAnswer(q)
		}
		return answerMsg(q, dns.RCodeNoError, nil, []dns.ResourceRecord{rrSOA("example.com")})
	})
	defer mock.close()
	r := testResolver(t, mock)
	original := &ResolveResult{RCODE: dns.RCodeNoError}

	// Not a /96 prefix: nothing can be synthesised, the NODATA stands.
	_, bad, _ := net.ParseCIDR("64:ff9b::/64")
	got, err := r.dns64Synthesize("v4.example.com", dns.ClassIN, original, *bad)
	if err != nil || got != original {
		t.Errorf("bad prefix: %+v %v", got, err)
	}
	// The A lookup fails (CNAME past depth): the NODATA stands.
	r.config.MaxCNAMEDepth = 0
	_, good, _ := net.ParseCIDR("64:ff9b::/96")
	got, err = r.dns64Synthesize("alias.example.com", dns.ClassIN, original, *good)
	if err != nil || got != original {
		t.Errorf("A lookup error: %+v %v", got, err)
	}
}

func TestFallback_MetricsCallbackAndADSecure(t *testing.T) {
	primary := startMockDNS(t, servFailMsg)
	defer primary.close()
	fb := startMockDNSAt(t, "127.0.0.2", primary.port, func(q *dns.Message) *dns.Message {
		return &dns.Message{
			Header:    dns.Header{Flags: dns.NewFlagBuilder().SetQR(true).SetRA(true).SetAD(true).Build()},
			Questions: q.Questions,
			Answers:   []dns.ResourceRecord{rrA(q.Questions[0].Name, 198, 51, 100, 9)},
		}
	})
	defer fb.close()
	r := testResolver(t, primary)
	r.config.DNSSECEnabled = true
	r.config.FallbackResolvers = []string{"127.0.0.2"}
	var queries, recoveries atomic.Int64
	r.metrics.RecordFallbackFunc = func(q, rec int64) { queries.Add(q); recoveries.Add(rec) }

	res, err := r.Resolve("www.example.com", dns.TypeA, dns.ClassIN)
	if err != nil || len(res.Answers) != 1 || res.DNSSECStatus != "secure" {
		t.Fatalf("%+v %v", res, err)
	}
	if queries.Load() != 1 || recoveries.Load() != 1 {
		t.Errorf("fallback callback: queries=%d recoveries=%d, want 1/1", queries.Load(), recoveries.Load())
	}
}

func TestChaseLocalCNAME_OutsideTargetFails(t *testing.T) {
	mock := startMockDNS(t, func(q *dns.Message) *dns.Message {
		qn := q.Questions[0].Name
		return answerMsg(q, dns.RCodeNoError, []dns.ResourceRecord{rrCNAME(qn, "next."+qn)}, nil)
	})
	defer mock.close()
	r := testResolver(t, mock)
	r.config.MaxCNAMEDepth = 0
	r.SetLocalZones(NewLocalZoneTable([]LocalZone{{
		Name: "corp.internal", Type: LocalStatic,
		Records: []LocalRecord{{Name: "web.corp.internal", Type: dns.TypeCNAME, TTL: 60, RData: dns.BuildPlainName("cdn.example.com")}},
	}}))
	res, err := r.Resolve("web.corp.internal", dns.TypeA, dns.ClassIN)
	if err != nil || len(res.Answers) != 1 || res.Answers[0].Type != dns.TypeCNAME {
		t.Fatalf("outside resolution failed: want the partial local CNAME answer, got %+v %v", res, err)
	}
}

func TestForward_UnpackableQuestionName(t *testing.T) {
	mock := startMockDNS(t, aAnswer)
	defer mock.close()
	r := testResolver(t, mock)
	if _, err := r.sendForwardQueryOnceECSCD(mock.ip, strings.Repeat("a", 64)+".example.com", dns.TypeA, dns.ClassIN, nil, false, nil); err == nil {
		t.Fatal("a 64-octet label cannot be packed and must be an error")
	}
}

// TestPrimeZoneNS_UpwardReferral: a root that answers "com NS" with its own
// NS RRset (an upward referral) must not leave root NS records cached as
// com's delegation.
func TestPrimeZoneNS_UpwardReferral(t *testing.T) {
	mock := startMockDNS(t, func(q *dns.Message) *dns.Message {
		return &dns.Message{
			Header:     dns.Header{Flags: dns.NewFlagBuilder().SetQR(true).Build()},
			Questions:  q.Questions,
			Authority:  []dns.ResourceRecord{rrNS(".", "a.root-servers.net")},
			Additional: []dns.ResourceRecord{rrA("a.root-servers.net", 127, 0, 0, 1)},
		}
	})
	defer mock.close()
	r := testResolver(t, mock)
	_ = r.primeZoneNS("com")
	if _, ok := r.cache.Get("com", dns.TypeNS, dns.ClassIN); ok {
		t.Error("root NS cached as the com delegation")
	}
}
