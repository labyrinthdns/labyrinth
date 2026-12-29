package resolver

import (
	"net"
	"strings"
	"testing"

	"github.com/labyrinthdns/labyrinth/dns"
)

// TestPrimeCommonTLDs drives each primeZoneNS outcome against a mock root:
// a normal referral with out-of-bailiwick glue (com), an NS RRset returned
// as an answer (net), a reply with no delegation (org) and a dropped query
// (arpa). Only the successful ones may land in the cache.
func TestPrimeCommonTLDs(t *testing.T) {
	mock := startMockDNS(t, func(q *dns.Message) *dns.Message {
		qn := strings.ToLower(q.Questions[0].Name)
		switch qn {
		case "com":
			return &dns.Message{
				Header:    dns.Header{Flags: dns.NewFlagBuilder().SetQR(true).Build()},
				Questions: q.Questions,
				Authority: []dns.ResourceRecord{rrNS("com", "a.gtld-servers.net"), rrNS("com", "b.gtld-servers.net")},
				Additional: []dns.ResourceRecord{
					{Name: "a.gtld-servers.net", Type: dns.TypeA, Class: dns.ClassIN, TTL: 0, RDLength: 4, RData: []byte{192, 0, 2, 30}},
					{Name: "a.gtld-servers.net", Type: dns.TypeAAAA, Class: dns.ClassIN, TTL: 600, RDLength: 16, RData: net.ParseIP("2001:db8::30")},
					{Name: "a.gtld-servers.net", Type: dns.TypeA, Class: 3 /* CH */, TTL: 600, RDLength: 4, RData: []byte{192, 0, 2, 31}},
					{Name: "a.gtld-servers.net", Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 600, RDLength: 2, RData: []byte{1, 'x'}},
					{Name: "unrelated.example", Type: dns.TypeA, Class: dns.ClassIN, TTL: 600, RDLength: 4, RData: []byte{192, 0, 2, 32}},
				},
			}
		case "net":
			return &dns.Message{
				Header:     dns.Header{Flags: dns.NewFlagBuilder().SetQR(true).SetAA(true).Build()},
				Questions:  q.Questions,
				Answers:    []dns.ResourceRecord{rrNS("net", "ns.nic.net")},
				Additional: []dns.ResourceRecord{rrA("ns.nic.net", 192, 0, 2, 40)},
			}
		case "org":
			return answerMsg(q, dns.RCodeNoError, nil, []dns.ResourceRecord{rrSOA("org")})
		}
		return nil // arpa: dropped
	})
	defer mock.close()
	r := testResolver(t, mock)
	r.config.UpstreamRetries = 1
	r.config.UpstreamTimeout = 100 * 1e6 // 100ms
	// A root hint without IPv4 is skipped by the primer.
	r.rootServers = append([]NameServer{{Name: "v6only.root", IPv6: "2001:db8::53"}}, r.rootServers...)

	r.PrimeCommonTLDs()

	if e, ok := r.cache.Get("com", dns.TypeNS, dns.ClassIN); !ok || len(e.Records) != 2 {
		t.Fatalf("com NS not primed: %+v %v", e, ok)
	}
	a, ok := r.cache.Get("a.gtld-servers.net", dns.TypeA, dns.ClassIN)
	if !ok || len(a.Records) != 1 || a.Records[0].RData[3] != 30 {
		t.Fatalf("out-of-bailiwick A glue not primed (CHAOS / unrelated must be ignored): %+v", a)
	}
	if _, ok := r.cache.Get("a.gtld-servers.net", dns.TypeAAAA, dns.ClassIN); !ok {
		t.Error("AAAA glue not primed")
	}
	if _, ok := r.cache.Get("unrelated.example", dns.TypeA, dns.ClassIN); ok {
		t.Error("glue for a name outside the NS set was cached")
	}
	if _, ok := r.cache.Get("net", dns.TypeNS, dns.ClassIN); !ok {
		t.Error("NS RRset returned as answer was not primed")
	}
	if _, ok := r.cache.Get("org", dns.TypeNS, dns.ClassIN); ok {
		t.Error("org has no delegation and must not be cached")
	}
	if _, ok := r.cache.Get("arpa", dns.TypeNS, dns.ClassIN); ok {
		t.Error("arpa timed out and must not be cached")
	}

	// The primed com delegation (with AAAA glue) becomes the iterative seed.
	nss, zone := r.closestCachedDelegation("www.example.com.")
	if zone != "com" {
		t.Fatalf("closest zone = %q, want com", zone)
	}
	var v6 bool
	for _, ns := range nss {
		v6 = v6 || ns.ipv6 == "2001:db8::30"
	}
	if !v6 {
		t.Errorf("cached AAAA glue not used: %+v", nss)
	}
	if _, zone := r.closestCachedDelegation("."); zone != "" {
		t.Errorf("root name must seed at the roots, got %q", zone)
	}

	if err := r.primeZoneNS("."); err != nil {
		t.Errorf("primeZoneNS(root) = %v, want nil", err)
	}
	// Every root hint lacks IPv4: no query is possible.
	r.rootServers = []NameServer{{Name: "v6only.root", IPv6: "2001:db8::53"}}
	if err := r.primeZoneNS("com"); err != errNoDelegation {
		t.Errorf("no usable root: err = %v, want errNoDelegation", err)
	}
}

func TestClosestCachedDelegationSkipsUnusableNS(t *testing.T) {
	mock := startMockDNS(t, func(q *dns.Message) *dns.Message { return nil })
	defer mock.close()
	r := testResolver(t, mock)

	// An NS entry holding only an RRSIG and an undecodable NS: no usable
	// nameserver, so the walk continues to the roots.
	r.cache.Store("bad.example.com", dns.TypeNS, dns.ClassIN, []dns.ResourceRecord{
		{Name: "bad.example.com", Type: dns.TypeRRSIG, Class: dns.ClassIN, TTL: 300, RData: rrsigRDataWithSigner(dns.TypeNS, "example.com")},
		{Name: "bad.example.com", Type: dns.TypeNS, Class: dns.ClassIN, TTL: 300, RData: []byte{0x05, 'a'}},
	}, nil)
	if _, zone := r.closestCachedDelegation("www.bad.example.com"); zone != "" {
		t.Errorf("unusable NS set chosen as seed: zone=%q", zone)
	}
}

func TestCacheDelegationGlueSingleAddressFields(t *testing.T) {
	mock := startMockDNS(t, func(q *dns.Message) *dns.Message { return nil })
	defer mock.close()
	r := testResolver(t, mock)
	r.cacheDelegationGlue([]DelegationNS{{Hostname: "ns.single.example", IPv4: "192.0.2.5", IPv6: "2001:db8::5"}})
	a, ok := r.cache.Get("ns.single.example", dns.TypeA, dns.ClassIN)
	if !ok || len(a.Records) != 1 {
		t.Errorf("IPv4-only field not cached: %+v", a)
	}
	if _, ok := r.cache.Get("ns.single.example", dns.TypeAAAA, dns.ClassIN); !ok {
		t.Error("IPv6-only field not cached")
	}
	r.cacheOutOfBailiwickNSGlue(nil, []DelegationNS{{Hostname: "x"}})
	r.cacheOutOfBailiwickNSGlue(&dns.Message{}, nil)
}

func TestDSDenialSignedByChildEdgeCases(t *testing.T) {
	if dsDenialSignedByChild(".", []dns.ResourceRecord{{Type: dns.TypeRRSIG}}) {
		t.Error("root qname")
	}
	auth := []dns.ResourceRecord{
		{Name: "child.example", Type: dns.TypeNSEC, RData: []byte{0}},
		{Name: "child.example", Type: dns.TypeRRSIG, RData: []byte{1, 2}}, // unparseable
		{Name: "child.example", Type: dns.TypeRRSIG, RData: rrsigRDataWithSigner(dns.TypeNSEC, "example")},
	}
	if dsDenialSignedByChild("child.example", auth) {
		t.Error("parent-signed denial reported as child-signed")
	}
	auth = append(auth, dns.ResourceRecord{Name: "child.example", Type: dns.TypeRRSIG, RData: rrsigRDataWithSigner(dns.TypeNSEC, "child.example")})
	if !dsDenialSignedByChild("Child.Example.", auth) {
		t.Error("child-signed denial not detected")
	}
}

func TestExtractDelegationCapsNSNames(t *testing.T) {
	msg := &dns.Message{Authority: []dns.ResourceRecord{
		rrNS("capped.com", "ns1.capped.com"),
		rrNS("capped.com", "ns2.capped.com"),
		rrNS("capped.com", "ns1.capped.com"), // duplicate never counts twice
		rrNS("capped.com", "ns3.capped.com"),
	}}
	del, zone := extractDelegationForQName(msg, "www.capped.com", "", 2)
	if zone != "capped.com" || len(del) != 2 {
		t.Fatalf("cap 2: zone=%q del=%+v", zone, del)
	}
}
