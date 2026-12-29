package dnssec

import (
	"strings"
	"testing"
	"time"

	"github.com/labyrinthdns/labyrinth/dns"
)

type countingQuerier struct {
	Querier
	ds int
}

func (c *countingQuerier) QueryDNSSEC(name string, qtype, qclass uint16) (*dns.Message, error) {
	if qtype == dns.TypeDS {
		c.ds++
	}
	return c.Querier.QueryDNSSEC(name, qtype, qclass)
}

// strippedPKI is a signed "example." with an unsigned delegation
// "open.example." and the ordinary signed name "www.example.".
func strippedPKI(t *testing.T) (*pki, *pkiZone) {
	p := newPKI(t)
	ex := p.secureChild("example.", p.root)
	p.mq.responses["open.example.|43"] = &dns.Message{Authority: signedEach(ex,
		[]dns.ResourceRecord{nsecRR("open.example.", "p.example.", dns.TypeNS, dns.TypeNSEC, dns.TypeRRSIG)})}
	p.mq.responses["www.example.|43"] = &dns.Message{Authority: signedEach(ex,
		[]dns.ResourceRecord{nsecRR("www.example.", "z.example.", dns.TypeA, dns.TypeNSEC, dns.TypeRRSIG)})}
	return p, ex
}

func aRR(name string) dns.ResourceRecord {
	return dns.ResourceRecord{Name: name, Type: dns.TypeA, Class: dns.ClassIN, TTL: 300, RData: []byte{192, 0, 2, 66}}
}

// Everything an attacker can do to a signed answer short of forging a
// signature must be Bogus in a signed zone and harmless in an unsigned one.
func TestStrippedSignatures(t *testing.T) {
	p, ex := strippedPKI(t)
	soa := dns.ResourceRecord{Name: "example.", Type: dns.TypeSOA, Class: dns.ClassIN, TTL: 300, RData: []byte{0}}
	var flood []dns.ResourceRecord
	for i := 0; i <= MaxNSEC3RecordsPerProof; i++ {
		flood = append(flood, nsec3RR(t, "n"+itoa(i)+".example.", "example.", 0, 0, make([]byte, 20)))
	}
	shapes := map[string]struct {
		msg    func(qname string) *dns.Message
		reason FailureReason
	}{
		"answer without RRSIG": {func(q string) *dns.Message {
			return &dns.Message{Answers: []dns.ResourceRecord{aRR(q)}}
		}, ReasonRRSIGsMissing},
		"unsupported algorithm only": {func(q string) *dns.Message {
			a := []dns.ResourceRecord{aRR(q)}
			return &dns.Message{Answers: append(a, ex.sign(a, sigAlg(16)))}
		}, ReasonUnsupportedDNSKEYAlgo},
		"unknown key tag": {func(q string) *dns.Message {
			a := []dns.ResourceRecord{aRR(q)}
			return &dns.Message{Answers: append(a, ex.sign(a, sigKeyTag(ex.key.KeyTag()+1)))}
		}, ReasonNoMatchingDNSKEY},
		"signature over another type": {func(q string) *dns.Message {
			a := []dns.ResourceRecord{aRR(q)}
			return &dns.Message{Answers: append(a, ex.sign(a, sigCovers(dns.TypeTXT)))}
		}, ReasonRRSIGsMissing},
		"NODATA without RRSIG":   {func(string) *dns.Message { return covNoData(soa) }, ReasonRRSIGsMissing},
		"NXDOMAIN without RRSIG": {func(string) *dns.Message { return covNX(soa) }, ReasonRRSIGsMissing},
		"NXDOMAIN NSEC3 flood":   {func(string) *dns.Message { return covNX(flood...) }, ReasonRRSIGsMissing},
		"NXDOMAIN unsupported algorithm only": {func(string) *dns.Message {
			return covNX(signedEach(ex, []dns.ResourceRecord{soa}, sigAlg(16))...)
		}, ReasonOther},
		"NXDOMAIN unknown key tag": {func(string) *dns.Message {
			return covNX(signedEach(ex, []dns.ResourceRecord{soa}, sigKeyTag(ex.key.KeyTag()+1))...)
		}, ReasonOther},
	}
	for name, s := range shapes {
		if res, reason := p.v.ValidateResponseWithReason(s.msg("www.example."), "www.example.", dns.TypeA); res != Bogus || reason != s.reason {
			t.Errorf("%s in signed zone: %v/%v, want Bogus/%v", name, res, reason, s.reason)
		}
		if res := p.v.ValidateResponse(s.msg("a.open.example."), "a.open.example.", dns.TypeA); res != Insecure {
			t.Errorf("%s in unsigned zone: %v, want Insecure", name, res)
		}
	}
	if _, steps := p.v.ValidateResponseDetailed(shapes["answer without RRSIG"].msg("www.example."), "www.example.", dns.TypeA); len(steps) != 1 || steps[0].Outcome != "bogus" {
		t.Errorf("trace steps: %+v", steps)
	}
}

func TestStrippedSignatures_Exemptions(t *testing.T) {
	p, ex := strippedPKI(t)
	unsigned := func(q string) *dns.Message { return &dns.Message{Answers: []dns.ResourceRecord{aRR(q)}} }

	// An RRSIG query is answered by signatures, which are never signed.
	a := []dns.ResourceRecord{aRR("www.example.")}
	if res := p.v.ValidateResponse(&dns.Message{Answers: []dns.ResourceRecord{ex.sign(a)}}, "www.example.", dns.TypeRRSIG); res == Bogus {
		t.Error("RRSIG query judged Bogus")
	}

	// The DS lookup fails: dropping it must not be a way around validation.
	if res, reason := p.v.ValidateResponseWithReason(unsigned("lost.example."), "lost.example.", dns.TypeA); res != Bogus || reason != ReasonChainUnavailable {
		t.Errorf("unreachable DS: %v/%v, want Bogus/ReasonChainUnavailable", res, reason)
	}

	// Names beyond the depth cap are judged by their ancestors.
	deep := strings.Repeat("a.", maxTrustChainDepth)
	if res := p.v.ValidateResponse(unsigned(deep+"open.example."), deep+"open.example.", dns.TypeA); res != Insecure {
		t.Errorf("deep name in unsigned zone: %v, want Insecure", res)
	}
	if res := p.v.ValidateResponse(unsigned(deep+"www.example."), deep+"www.example.", dns.TypeA); res != Bogus {
		t.Errorf("deep name in signed zone: %v, want Bogus", res)
	}

	// The parent's signed denial needs more NSEC3 iterations than we compute.
	// Unsigned, the same record excuses nothing.
	over := []dns.ResourceRecord{nsec3RR(t, "iter.example.", "example.", 0, MaxNSEC3Iterations+1, make([]byte, 20), dns.TypeNS)}
	p.mq.responses["iter.example.|43"] = &dns.Message{Authority: signedEach(ex, over)}
	if res := p.v.ValidateResponse(unsigned("iter.example."), "iter.example.", dns.TypeA); res != Insecure {
		t.Errorf("signed over-iterated denial: %v, want Insecure", res)
	}
	p.mq.responses["iter.example.|43"] = &dns.Message{Authority: over}
	if res := p.v.ValidateResponse(unsigned("iter.example."), "iter.example.", dns.TypeA); res != Bogus {
		t.Errorf("unsigned over-iterated denial: %v, want Bogus", res)
	}

	// Zones the operator pointed at specific servers.
	p.v.SetOperatorZones(func(name string) bool { return name == "www.example." })
	if res := p.v.ValidateResponse(unsigned("www.example."), "www.example.", dns.TypeA); res != Insecure {
		t.Errorf("operator zone: %v, want Insecure", res)
	}
}

func TestInsecureZoneCache(t *testing.T) {
	p, _ := strippedPKI(t)
	q := &countingQuerier{Querier: p.mq}
	p.v.querier = q
	ask := func(name string) {
		t.Helper()
		if res := p.v.ValidateResponse(&dns.Message{Answers: []dns.ResourceRecord{aRR(name)}}, name, dns.TypeA); res != Insecure {
			t.Fatalf("%s: %v, want Insecure", name, res)
		}
	}
	ask("a.open.example.")
	first := q.ds
	ask("B.Open.example.")
	if first == 0 || q.ds != first {
		t.Errorf("DS lookups: %d then %d, want the proof reused", first, q.ds)
	}
	if left := time.Until(p.v.insecureZones["open.example."]); left > 300*time.Second {
		t.Errorf("proof kept %v, longer than its TTL", left)
	}

	// Expired: the zone may be signed by now, so ask again.
	p.v.insecureZones["open.example."] = time.Now().Add(-time.Second)
	ask("c.open.example.")
	if q.ds == first {
		t.Error("expired proof reused")
	}

	for i := 0; len(p.v.insecureZones) < maxInsecureZones; i++ {
		p.v.insecureZones[itoa(i)+"."] = time.Now()
	}
	p.v.storeInsecureZone("new.example", nil)
	if len(p.v.insecureZones) != 1 || !p.v.underInsecureZone("x.new.example.") {
		t.Errorf("cache at capacity: %d entries", len(p.v.insecureZones))
	}
}

func TestChainReasonTokens(t *testing.T) {
	for _, r := range []FailureReason{ReasonNSEC3Iterations, ReasonChainUnavailable} {
		if FailureReasonFromString(r.String()) != r {
			t.Errorf("token of %d does not round-trip", r)
		}
	}
}

func TestForRetryAndForgetKeys(t *testing.T) {
	p, _ := strippedPKI(t)
	p.v.AllowSHA1(true)
	p.v.GetOrCreateNTAStore()
	unsigned := &dns.Message{Answers: []dns.ResourceRecord{aRR("www.example.")}}
	p.v.ValidateResponse(unsigned, "www.example.", dns.TypeA) // fills the key cache
	if len(p.v.keyCache) != 2 {
		t.Fatalf("cached zones: %d, want . and example.", len(p.v.keyCache))
	}
	q := &countingQuerier{Querier: p.mq}
	n := p.v.ForRetry(q)
	if !n.SHA1Allowed() || n.NTAStore() != p.v.NTAStore() || len(n.keyCache) != 0 {
		t.Error("ForRetry must keep the policy and drop the keys")
	}
	if res := n.ValidateResponse(unsigned, "www.example.", dns.TypeA); res != Bogus || q.ds == 0 {
		t.Errorf("retry validator: %v after %d DS lookups through its querier", res, q.ds)
	}
	p.v.ForgetKeys("www.example.")
	if len(p.v.keyCache) != 0 {
		t.Errorf("%d zones still cached", len(p.v.keyCache))
	}
}
