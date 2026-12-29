package dnssec

import (
	"testing"

	"github.com/labyrinthdns/labyrinth/dns"
)

// The three parent-signed authority proofs used by the trust-chain walker
// (empty non-terminal, covered intermediate, DS denial) share one
// authentication loop. Every flaw in the signature must make each of them
// refuse the proof; the unflawed control must be accepted.
func TestProofCov_ParentSignedProofsRejectFlawedSignatures(t *testing.T) {
	p := newPKI(t)
	ex := newPKIZone(t, "example.")
	other := newPKIZone(t, "other.")
	parentKeys := []dns.ResourceRecord{ex.rr}
	v := p.v

	proofs := []struct {
		name string
		base dns.ResourceRecord
		fn   func(auth []dns.ResourceRecord, b *cryptoBudget) bool
	}{
		{"empty non-terminal", nsecRR("c.example.", "d.example.", dns.TypeNSEC, dns.TypeRRSIG),
			func(a []dns.ResourceRecord, b *cryptoBudget) bool {
				return v.isAuthenticatedEmptyNonTerminal("c.example.", "example.", parentKeys, a, b)
			}},
		{"covered name", nsecRR("b.example.", "d.example.", dns.TypeA, dns.TypeNSEC, dns.TypeRRSIG),
			func(a []dns.ResourceRecord, b *cryptoBudget) bool {
				return v.isAuthenticatedCoveredName("c.example.", "example.", parentKeys, a, b)
			}},
		{"DS denial", nsecRR("c.example.", "d.example.", dns.TypeNS, dns.TypeNSEC, dns.TypeRRSIG),
			func(a []dns.ResourceRecord, b *cryptoBudget) bool {
				return v.verifyDSDenial("c.example.", "example.", parentKeys, a, b)
			}},
	}
	junk := []dns.ResourceRecord{
		{Name: "c.example.", Type: dns.TypeRRSIG, Class: dns.ClassIN, RData: []byte{1}},
		{Name: "x.example.", Type: dns.TypeNSEC, Class: dns.ClassIN, RData: []byte{9, 'x'}},
		{Name: "not-base32!.example.", Type: dns.TypeNSEC3, Class: dns.ClassIN, RData: buildNSEC3RData(1, 0, 0, nil, make([]byte, 20), nil)},
		{Name: "c.example.", Type: dns.TypeNSEC3, Class: dns.ClassIN, RData: []byte{1}},
	}

	for _, pr := range proofs {
		t.Run(pr.name, func(t *testing.T) {
			base := []dns.ResourceRecord{pr.base}
			renamed := ex.sign(base)
			renamed.Name = "zz.example."
			flawed := map[string][]dns.ResourceRecord{
				"unsigned":          base,
				"junk only":         append(append([]dns.ResourceRecord{}, junk...), base...),
				"covers other type": {pr.base, ex.sign(base, sigCovers(dns.TypeA))},
				"weak algorithm":    {pr.base, ex.sign(base, sigAlg(dns.AlgRSASHA1))},
				"unsupported alg":   {pr.base, ex.sign(base, sigAlg(16))},
				"wrong signer":      {pr.base, other.sign(base)},
				"owner mismatch":    {pr.base, renamed},
				// With two NSEC owners present the lenient single-owner
				// fallback does not apply: the RRSIG covers nothing.
				"owner mismatch, ambiguous": {pr.base, nsecRR("y.example.", "yy.example.", dns.TypeA), renamed},
				"expired":                   {pr.base, ex.sign(base, sigExpired)},
				"unknown key":               {pr.base, ex.sign(base, sigKeyTag(ex.key.KeyTag()+1))},
				"forged":                    {pr.base, corruptSig(ex.sign(base))},
			}
			for flaw, auth := range flawed {
				if pr.fn(auth, nil) {
					t.Errorf("%s: proof accepted", flaw)
				}
			}
			good := append(append([]dns.ResourceRecord{}, junk...), pr.base, ex.sign(base))
			if pr.fn(good, &cryptoBudget{max: 1, used: 1}) {
				t.Error("exhausted crypto budget: proof accepted")
			}
			if !pr.fn(good, nil) {
				t.Error("control: valid parent-signed proof rejected")
			}
			if pr.fn(nil, nil) {
				t.Error("empty authority accepted")
			}
		})
	}

	// No parent keys at all: always refused.
	if v.isAuthenticatedEmptyNonTerminal("c.example.", "example.", nil, []dns.ResourceRecord{proofs[0].base}) ||
		v.isAuthenticatedCoveredName("c.example.", "example.", nil, []dns.ResourceRecord{proofs[1].base}) ||
		v.verifyDSDenial("c.example.", "example.", nil, []dns.ResourceRecord{proofs[2].base}) {
		t.Fatal("proof accepted without parent keys")
	}
}

func TestProofCov_NSECBitmapSemantics(t *testing.T) {
	p := newPKI(t)
	ex := newPKIZone(t, "example.")
	keys := []dns.ResourceRecord{ex.rr}
	v := p.v
	signed := func(rr dns.ResourceRecord) []dns.ResourceRecord { return signedEach(ex, []dns.ResourceRecord{rr}) }

	// An ENT must own neither NS, DS, CNAME nor SOA.
	for _, typ := range []uint16{dns.TypeNS, dns.TypeDS, dns.TypeCNAME, dns.TypeSOA} {
		if v.isAuthenticatedEmptyNonTerminal("c.example.", "example.", keys, signed(nsecRR("c.example.", "d.example.", typ, dns.TypeNSEC))) {
			t.Errorf("ENT with type %d accepted", typ)
		}
	}
	// An NSEC at another owner is not an ENT proof.
	if v.isAuthenticatedEmptyNonTerminal("c.example.", "example.", keys, signed(nsecRR("b.example.", "d.example.", dns.TypeNSEC))) {
		t.Error("ENT proof from a different owner accepted")
	}
	// DS denial: DS or CNAME present, or no NS (not a delegation), is refused.
	for name, types := range map[string][]uint16{
		"DS present":    {dns.TypeNS, dns.TypeDS, dns.TypeNSEC},
		"CNAME":         {dns.TypeCNAME, dns.TypeNSEC},
		"no delegation": {dns.TypeA, dns.TypeNSEC},
	} {
		if v.verifyDSDenial("c.example.", "example.", keys, signed(nsecRR("c.example.", "d.example.", types...))) {
			t.Errorf("DS denial with %s accepted", name)
		}
	}
	// A covered-name proof needs an NSEC that actually covers the name.
	if v.isAuthenticatedCoveredName("c.example.", "example.", keys, signed(nsecRR("d.example.", "e.example.", dns.TypeA))) {
		t.Error("non-covering NSEC accepted")
	}
}

func TestProofCov_NSEC3Forms(t *testing.T) {
	p := newPKI(t)
	ex := newPKIZone(t, "example.")
	keys := []dns.ResourceRecord{ex.rr}
	v := p.v
	selfHash := func(name string) []byte {
		h, _ := ComputeNSEC3Hash(name, 1, 0, nil)
		return h
	}
	signed := func(rrs ...dns.ResourceRecord) []dns.ResourceRecord { return signedEach(ex, rrs) }
	// A one-record chain: owner H(x) and next H(x) covers every other hash.
	wrap := nsec3RR(t, "x.example.", "example.", 0, 0, selfHash("x.example."), dns.TypeA)
	match := func(flags uint8, iter uint16, types ...uint16) dns.ResourceRecord {
		return nsec3RR(t, "c.example.", "example.", flags, iter, selfHash("zzz.example."), types...)
	}

	// Empty non-terminal via NSEC3: matching record with an empty bitmap.
	if !v.isAuthenticatedEmptyNonTerminal("c.example.", "example.", keys, signed(match(0, 0))) {
		t.Error("NSEC3 ENT rejected")
	}
	if v.isAuthenticatedEmptyNonTerminal("c.example.", "example.", keys, signed(match(0, 0, dns.TypeNS))) {
		t.Error("NSEC3 delegation accepted as ENT")
	}
	if v.isAuthenticatedEmptyNonTerminal("c.example.", "example.", keys, signed(wrap)) {
		t.Error("covering (not matching) NSEC3 accepted as ENT")
	}
	if v.isAuthenticatedEmptyNonTerminal("c.example.", "example.", keys, append([]dns.ResourceRecord{match(0, 0)}, signed(nsecRR("q.example.", "r.example.", dns.TypeA))...)) {
		t.Error("unauthenticated NSEC3 accepted as ENT")
	}
	if v.isAuthenticatedEmptyNonTerminal("c.example.", "example.", keys, signed(match(0, MaxNSEC3Iterations+1))) {
		t.Error("over-iterated NSEC3 accepted as ENT")
	}

	// Covered intermediate via NSEC3.
	if !v.isAuthenticatedCoveredName("c.example.", "example.", keys, signed(wrap)) {
		t.Error("NSEC3 cover rejected")
	}
	if v.isAuthenticatedCoveredName("c.example.", "example.", keys, signed(match(0, 0))) {
		t.Error("matching NSEC3 is not a cover")
	}
	if v.isAuthenticatedCoveredName("c.example.", "example.", keys, append([]dns.ResourceRecord{wrap}, signed(nsecRR("q.example.", "r.example.", dns.TypeA))...)) {
		t.Error("unauthenticated NSEC3 accepted as cover")
	}
	overIter := nsec3RR(t, "x.example.", "example.", 0, MaxNSEC3Iterations+1, selfHash("x.example."), dns.TypeA)
	if v.isAuthenticatedCoveredName("c.example.", "example.", keys, signed(overIter)) {
		t.Error("over-iterated NSEC3 accepted as cover")
	}

	// DS denial via NSEC3.
	if !v.verifyDSDenial("c.example.", "example.", keys, signed(match(0, 0, dns.TypeNS))) {
		t.Error("NSEC3 DS denial rejected")
	}
	if v.verifyDSDenial("c.example.", "example.", keys, signed(match(0, MaxNSEC3Iterations+1, dns.TypeNS))) {
		t.Error("over-iterated NSEC3 DS denial accepted")
	}
	if v.verifyDSDenial("c.example.", "example.", keys, append([]dns.ResourceRecord{match(0, 0, dns.TypeNS)}, signed(nsecRR("q.example.", "r.example.", dns.TypeA))...)) {
		t.Error("unauthenticated NSEC3 DS denial accepted")
	}

	if _, err := nsec3OwnerHashFromName("."); err == nil {
		t.Error("root is not an NSEC3 owner")
	}
	if h, err := nsec3OwnerHashFromName(NSEC3HashToString(selfHash("a."))); err != nil || len(h) != 20 {
		t.Errorf("single-label owner: %v %v", h, err)
	}
}
