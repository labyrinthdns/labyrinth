package dnssec

import (
	"testing"

	"github.com/labyrinthdns/labyrinth/dns"
)

func covNX(auth ...dns.ResourceRecord) *dns.Message {
	return &dns.Message{Header: dns.Header{Flags: uint16(dns.RCodeNXDomain)}, Authority: auth}
}

func covNoData(auth ...dns.ResourceRecord) *dns.Message {
	return &dns.Message{Authority: auth}
}

// nsecNXProof is a single NSEC "example. -> z.example." which, in canonical
// order, covers both q.example. and *.example.: a complete NXDOMAIN proof.
func nsecNXProof() dns.ResourceRecord {
	return nsecRR("example.", "z.example.", dns.TypeSOA, dns.TypeNS, dns.TypeNSEC, dns.TypeRRSIG, dns.TypeDNSKEY)
}

func TestDenialCov_NSECProofs(t *testing.T) {
	p := newPKI(t)
	ex := p.secureChild("example.", p.root)

	junk := []dns.ResourceRecord{
		{Name: "q.example.", Type: dns.TypeRRSIG, Class: dns.ClassIN, RData: []byte{1}},
		{Name: "x.example.", Type: dns.TypeNSEC, Class: dns.ClassIN, RData: []byte{9, 'x'}},
		{Name: "not-base32!.example.", Type: dns.TypeNSEC3, Class: dns.ClassIN, RData: buildNSEC3RData(1, 0, 0, nil, make([]byte, 20), nil)},
		{Name: "q.example.", Type: dns.TypeNSEC3, Class: dns.ClassIN, RData: []byte{1}},
	}
	resp := covNX(append(junk, signedEach(ex, []dns.ResourceRecord{nsecNXProof()})...)...)
	if res := p.v.ValidateResponse(resp, "q.example.", dns.TypeA); res != Secure {
		t.Fatalf("NSEC NXDOMAIN proof with junk records: got %v, want Secure", res)
	}

	// A signed NSEC that does not cover qname proves nothing: Bogus.
	resp = covNX(signedEach(ex, []dns.ResourceRecord{nsecRR("r.example.", "s.example.", dns.TypeA, dns.TypeNSEC)})...)
	if res := p.v.ValidateResponse(resp, "q.example.", dns.TypeA); res != Bogus {
		t.Fatalf("non-covering NSEC: got %v, want Bogus", res)
	}

	// DS NODATA at an unsigned delegation (NSEC with NS, no DS): the generic
	// NODATA proof refuses a parent-side delegation NSEC, the DS fallback
	// turns it into an authenticated insecure delegation.
	resp = covNoData(signedEach(ex, []dns.ResourceRecord{nsecRR("c.example.", "d.example.", dns.TypeNS, dns.TypeNSEC, dns.TypeRRSIG)})...)
	if res := p.v.ValidateResponse(resp, "c.example.", dns.TypeDS); res != Insecure {
		t.Fatalf("DS NODATA at unsigned delegation: got %v, want Insecure", res)
	}
}

func TestDenialCov_AlgorithmPolicyAndBailiwick(t *testing.T) {
	p := newPKI(t)
	ex := p.secureChild("example.", p.root)
	proof := []dns.ResourceRecord{nsecNXProof()}

	for name, alg := range map[string]uint8{"weak": dns.AlgRSASHA1, "unsupported": 16} {
		resp := covNX(signedEach(ex, proof, sigAlg(alg))...)
		if res := p.v.ValidateResponse(resp, "q.example.", dns.TypeA); res != Bogus {
			t.Errorf("%s-only denial signatures in a signed zone: got %v, want Bogus", name, res)
		}
	}

	// Signed by a zone that is not an ancestor of qname.
	foreign := p.secureChild("other.", p.root)
	resp := covNX(signedEach(foreign, []dns.ResourceRecord{nsecRR("other.", "z.other.", dns.TypeSOA, dns.TypeNSEC)})...)
	if res := p.v.ValidateResponse(resp, "q.example.", dns.TypeA); res != Bogus {
		t.Fatalf("out-of-bailiwick denial signer: got %v, want Bogus", res)
	}
	_ = ex
}

func TestDenialCov_SignerChainVerdicts(t *testing.T) {
	p := newPKI(t)
	ex := p.secureChild("example.", p.root)

	// island.example. is an authenticated insecure delegation that signs
	// its own zone anyway (island of security).
	island := newPKIZone(t, "island.example.")
	p.publishKeys(island)
	p.mq.responses["island.example.|43"] = &dns.Message{Authority: signedEach(ex,
		[]dns.ResourceRecord{nsecRR("island.example.", "j.example.", dns.TypeNS, dns.TypeNSEC, dns.TypeRRSIG)})}
	islandProof := []dns.ResourceRecord{nsecRR("island.example.", "z.island.example.", dns.TypeSOA, dns.TypeNS, dns.TypeNSEC)}

	if res := p.v.ValidateResponse(covNX(signedEach(island, islandProof)...), "q.island.example.", dns.TypeA); res != Insecure {
		t.Fatalf("valid island denial: got %v, want Insecure", res)
	}
	// Even with only broken (expired) local signatures, an island under an
	// authenticated insecure delegation is Insecure, not Bogus.
	if res := p.v.ValidateResponse(covNX(signedEach(island, islandProof, sigExpired)...), "q.island.example.", dns.TypeA); res != Insecure {
		t.Fatalf("expired island denial: got %v, want Insecure", res)
	}

	// limbo.example.: keys published, but the parent DS lookup fails, so the
	// signer's chain cannot be established.
	limbo := newPKIZone(t, "limbo.example.")
	p.publishKeys(limbo)
	limboProof := []dns.ResourceRecord{nsecRR("limbo.example.", "z.limbo.example.", dns.TypeSOA, dns.TypeNSEC)}
	if res := p.v.ValidateResponse(covNX(signedEach(limbo, limboProof)...), "q.limbo.example.", dns.TypeA); res != Bogus {
		t.Fatalf("signer with unreachable DS: got %v, want Bogus", res)
	}
}

func TestDenialCov_CapsAndBudget(t *testing.T) {
	p := newPKI(t)
	ex := p.secureChild("example.", p.root)

	var flood []dns.ResourceRecord
	for i := 0; i <= MaxNSEC3RecordsPerProof; i++ {
		flood = append(flood, nsec3RR(t, "n"+itoa(i)+".example.", "example.", 0, 0, make([]byte, 20)))
	}
	if res := p.v.ValidateResponse(covNX(signedEach(ex, flood)...), "q.example.", dns.TypeA); res != Bogus {
		t.Fatalf("NSEC3 flood: got %v, want Bogus", res)
	}

	resp := covNX(signedEach(ex, []dns.ResourceRecord{nsecNXProof()})...)
	// Warm the key cache so only the crypto budget decides.
	if res := p.v.ValidateResponse(resp, "q.example.", dns.TypeA); res != Secure {
		t.Fatalf("control: %v", res)
	}
	spent := &cryptoBudget{max: 1, used: 1}
	if res := p.v.validateDenialResponseN(resp, "q.example.", dns.TypeA, []*cryptoBudget{spent}, nil); res != Bogus {
		t.Fatalf("exhausted crypto budget: got %v, want Bogus", res)
	}
}

func TestAnswerCov_UnsupportedAlgorithmAndIsland(t *testing.T) {
	p := newPKI(t)
	ex := p.secureChild("example.", p.root)
	rrset := []dns.ResourceRecord{{Name: "www.example.", Type: dns.TypeA, Class: dns.ClassIN, TTL: 300, RData: []byte{192, 0, 2, 1}}}

	resp := &dns.Message{Answers: append(append([]dns.ResourceRecord{}, rrset...), ex.sign(rrset, sigAlg(16)))}
	res, reason := p.v.ValidateResponseWithReason(resp, "www.example.", dns.TypeA)
	if res != Bogus || reason != ReasonChainUnavailable { // www.example. DS is not served
		t.Fatalf("unsupported-only answer signature: got %v/%v, want Bogus/ReasonChainUnavailable", res, reason)
	}

	island := newPKIZone(t, "island.example.")
	p.publishKeys(island)
	p.mq.responses["island.example.|43"] = &dns.Message{Authority: signedEach(ex,
		[]dns.ResourceRecord{nsecRR("island.example.", "j.example.", dns.TypeNS, dns.TypeNSEC, dns.TypeRRSIG)})}
	irr := []dns.ResourceRecord{{Name: "www.island.example.", Type: dns.TypeA, Class: dns.ClassIN, TTL: 300, RData: []byte{192, 0, 2, 2}}}
	resp = &dns.Message{Answers: append(append([]dns.ResourceRecord{}, irr...), island.sign(irr))}
	if res := p.v.ValidateResponse(resp, "www.island.example.", dns.TypeA); res != Insecure {
		t.Fatalf("validly signed island answer: got %v, want Insecure", res)
	}
}
