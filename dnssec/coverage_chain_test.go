package dnssec

import (
	"testing"

	"github.com/labyrinthdns/labyrinth/dns"
)

func TestChainCov_SignerZoneIsEmptyNonTerminal(t *testing.T) {
	p := newPKI(t)
	ex := p.secureChild("example.", p.root)
	// ent.example. exists inside example. (NSEC with only NSEC/RRSIG): it
	// is not a zone cut, so it cannot be the signer of anything.
	p.mq.responses["ent.example.|43"] = &dns.Message{Authority: signedEach(ex,
		[]dns.ResourceRecord{nsecRR("ent.example.", "a.ent.example.", dns.TypeNSEC, dns.TypeRRSIG)})}
	res, reason := p.v.validateTrustChainForKeyReason("ent.example.", nil, nil, nil)
	if res != Bogus || reason != ReasonOther {
		t.Fatalf("got %v/%v, want Bogus/Other", res, reason)
	}
}

func TestChainCov_PositiveDSButDNSKEYUnreachable(t *testing.T) {
	p := newPKI(t)
	ex := p.secureChild("example.", p.root)
	lost := newPKIZone(t, "lost.example.")
	p.publishDS(lost, ex) // DS exists, DNSKEY query has no answer
	if res := p.v.validateTrustChain("lost.example.", nil); res != Indeterminate {
		t.Fatalf("got %v, want Indeterminate", res)
	}
}

func TestChainCov_OnlyUnusableDSDigests(t *testing.T) {
	for _, tc := range []struct {
		name string
		ds   func(z *pkiZone) dns.ResourceRecord
	}{
		{"GOST", func(z *pkiZone) dns.ResourceRecord {
			return dns.ResourceRecord{Name: z.name, Type: dns.TypeDS, Class: dns.ClassIN, TTL: 3600,
				RData: encodeDSRData(z.key.KeyTag(), z.key.Algorithm, 3, make([]byte, 32))}
		}},
		{"SHA-1 with allow_sha1=false", func(z *pkiZone) dns.ResourceRecord { return dsFor(z, dns.DigestSHA1) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newPKI(t)
			ex := p.secureChild("example.", p.root)
			c := newPKIZone(t, "c.example.")
			p.publishKeys(c)
			p.publishDS(c, ex, tc.ds(c))
			if res := p.v.validateTrustChain("c.example.", nil); res != Insecure {
				t.Fatalf("got %v, want Insecure (RFC 6840 §5.2: unusable digests = unsigned)", res)
			}
		})
	}
}

func TestChainCov_OrphanStrongDSPlusWeakLiveDS(t *testing.T) {
	build := func(t *testing.T) *pki {
		p := newPKI(t)
		ex := p.secureChild("example.", p.root)
		c := newPKIZone(t, "c.example.")
		p.publishKeys(c)
		orphan := dns.ResourceRecord{Name: c.name, Type: dns.TypeDS, Class: dns.ClassIN, TTL: 3600,
			RData: encodeDSRData(c.key.KeyTag()+1, c.key.Algorithm, dns.DigestSHA256, make([]byte, 32))}
		p.publishDS(c, ex, orphan, dsFor(c, dns.DigestSHA1))
		return p
	}
	if res := build(t).v.validateTrustChain("c.example.", nil); res != Insecure {
		t.Fatalf("SHA-1-only live key with allow_sha1=false: got %v, want Insecure", res)
	}
	p := build(t)
	p.v.AllowSHA1(true)
	if res := p.v.validateTrustChain("c.example.", nil); res != Secure {
		t.Fatalf("with allow_sha1=true: got %v, want Secure", res)
	}
}

func TestChainCov_DSMatchesNoKey(t *testing.T) {
	p := newPKI(t)
	ex := p.secureChild("example.", p.root)
	c := newPKIZone(t, "c.example.")
	p.publishKeys(c)
	other := newPKIZone(t, "c.example.")
	p.publishDS(c, ex, dsFor(other, dns.DigestSHA256))
	res, reason := p.v.validateTrustChainForKeyReason("c.example.", nil, nil, nil)
	if res != Bogus || reason != ReasonNoMatchingDNSKEY {
		t.Fatalf("got %v/%v, want Bogus/NoMatchingDNSKEY", res, reason)
	}
}

func TestChainCov_ForgedDNSKEYRRSIG(t *testing.T) {
	p := newPKI(t)
	ex := p.secureChild("example.", p.root)
	c := newPKIZone(t, "c.example.")
	set := []dns.ResourceRecord{c.rr}
	p.mq.responses["c.example.|48"] = &dns.Message{Answers: append(set, corruptSig(c.sign(set)))}
	p.publishDS(c, ex)
	res, reason := p.v.validateTrustChainForKeyReason("c.example.", nil, nil, nil)
	if res != Bogus || reason != ReasonOther {
		t.Fatalf("got %v/%v, want Bogus/Other", res, reason)
	}
}

func TestChainCov_RolloverCounter(t *testing.T) {
	p := newPKI(t)
	ex := p.secureChild("example.", p.root)
	rrset := []dns.ResourceRecord{{Name: "www.example.", Type: dns.TypeA, Class: dns.ClassIN, TTL: 300, RData: []byte{192, 0, 2, 1}}}
	resp := &dns.Message{Answers: append(append([]dns.ResourceRecord{}, rrset...),
		corruptSig(ex.sign(rrset)), ex.sign(rrset))}
	if res := p.v.ValidateResponse(resp, "www.example.", dns.TypeA); res != Secure {
		t.Fatalf("got %v, want Secure", res)
	}
	if p.v.RolloverValidates() != 1 {
		t.Fatalf("RolloverValidates=%d, want 1 (first RRSIG failed, second verified)", p.v.RolloverValidates())
	}
}

func TestChainCov_FetchRCodesAndSingleflight(t *testing.T) {
	p := newPKI(t)
	servfail := &dns.Message{Header: dns.Header{Flags: uint16(dns.RCodeServFail)}}
	refused := &dns.Message{Header: dns.Header{Flags: uint16(dns.RCodeRefused)}}
	p.mq.responses["sf.example.|48"] = servfail
	p.mq.responses["sf.example.|43"] = refused
	if _, _, err := p.v.fetchDNSKEYRRSet("sf.example."); err == nil {
		t.Fatal("SERVFAIL DNSKEY must be an error, not an empty key set")
	}
	if _, ok := p.v.keyCache["sf.example."]; ok {
		t.Fatal("transient SERVFAIL must not be cached")
	}
	if _, _, _, err := p.v.fetchDSRRSet("sf.example.", "example."); err == nil {
		t.Fatal("REFUSED DS must be an error, not an insecure delegation")
	}

	// Singleflight followers return the leader's result without querying.
	done := make(chan struct{})
	close(done)
	leaderKeys := []dns.ResourceRecord{p.root.rr}
	p.v.inflightMu.Lock()
	p.v.inflightDNSKEY["follow.example."] = &inflightFetch{done: done, keys: leaderKeys}
	p.v.inflightDS["follow.example."] = &inflightFetch{done: done, dss: []*dns.DSRecord{{KeyTag: 7}}}
	p.v.inflightMu.Unlock()
	keys, _, err := p.v.fetchDNSKEYRRSet("follow.example")
	if err != nil || len(keys) != 1 {
		t.Fatalf("follower DNSKEY: %v %v", keys, err)
	}
	dss, _, _, err := p.v.fetchDSRRSet("follow.example", "example.")
	if err != nil || len(dss) != 1 || dss[0].KeyTag != 7 {
		t.Fatalf("follower DS: %v %v", dss, err)
	}
}

func TestChainCov_KeyMatchingHelpers(t *testing.T) {
	p := newPKI(t)
	v := p.v
	z := newPKIZone(t, "z.example.")
	sha256DS, _ := dns.ParseDS(dsFor(z, dns.DigestSHA256).RData)

	// Non-zone keys and revoked keys never match a DS.
	nonZone := z.rr
	nonZone.RData = encodeDNSKEYRData(1, 3, dns.AlgED25519, z.key.PublicKey)
	revoked := z.rr
	revoked.RData = encodeDNSKEYRData(257|0x0080, 3, dns.AlgED25519, z.key.PublicKey)
	if got := v.dnskeysMatchingDS([]dns.ResourceRecord{nonZone, revoked}, []*dns.DSRecord{sha256DS}, z.name); len(got) != 0 {
		t.Fatalf("non-zone/revoked keys matched: %d", len(got))
	}
	// RFC 4509 §3: with a SHA-384 DS for the same key present, a SHA-256 DS
	// for it is ignored — here the SHA-384 one is bogus, so nothing matches.
	bogus384 := &dns.DSRecord{KeyTag: z.key.KeyTag(), Algorithm: z.key.Algorithm, DigestType: dns.DigestSHA384, Digest: make([]byte, 48)}
	if got := v.dnskeysMatchingDS([]dns.ResourceRecord{z.rr}, []*dns.DSRecord{sha256DS, bogus384}, z.name); len(got) != 0 {
		t.Fatal("weaker sibling digest was used although a stronger one exists")
	}
	if got := v.dnskeysMatchingDS([]dns.ResourceRecord{z.rr}, []*dns.DSRecord{sha256DS}, z.name); len(got) != 1 {
		t.Fatal("control: matching SHA-256 DS not used")
	}
	if got := strongestDSDigestForKey([]*dns.DSRecord{nil, sha256DS, {KeyTag: z.key.KeyTag(), Algorithm: z.key.Algorithm, DigestType: 3}}, z.key.KeyTag(), z.key.Algorithm, v); got != dns.DigestSHA256 {
		t.Fatalf("strongest supported digest = %d, want SHA-256 (nil skipped, GOST unsupported)", got)
	}
	if v.dsDigestAccepted(3, true) || !v.dsDigestAccepted(dns.DigestSHA1, true) || v.dsDigestAccepted(dns.DigestSHA1, false) {
		t.Fatal("dsDigestAccepted policy")
	}

	// Trust anchors: an unsupported-digest anchor is ignored, and a weaker
	// anchor for the same key is ignored in favour of the strongest.
	h := v.trustAnchors[0]
	v.trustAnchors = []dns.DSRecord{
		{KeyTag: h.KeyTag, Algorithm: h.Algorithm, DigestType: dns.DigestSHA1, Digest: make([]byte, 20)},
		h,
		{KeyTag: h.KeyTag, Algorithm: h.Algorithm, DigestType: dns.DigestSHA384, Digest: make([]byte, 48)},
	}
	if got := v.dnskeysMatchingTrustAnchors(".", []dns.ResourceRecord{p.root.rr}); len(got) != 0 {
		t.Fatal("SHA-256 anchor used although a (bogus) SHA-384 anchor for the same key exists")
	}
	v.trustAnchors = []dns.DSRecord{{KeyTag: h.KeyTag, Algorithm: h.Algorithm, DigestType: dns.DigestSHA1, Digest: make([]byte, 20)}, h}
	if got := v.dnskeysMatchingTrustAnchors(".", []dns.ResourceRecord{p.root.rr}); len(got) != 1 {
		t.Fatal("SHA-256 anchor not used next to an ignored SHA-1 anchor")
	}

	if containsDNSKEY([]dns.ResourceRecord{z.rr}, nil) {
		t.Fatal("nil target never contained")
	}
}

func TestChainCov_VerifyRRSetWithKeysRejections(t *testing.T) {
	p := newPKI(t)
	z := newPKIZone(t, "z.example.")
	rrset := []dns.ResourceRecord{{Name: "a.z.example.", Type: dns.TypeA, Class: dns.ClassIN, TTL: 60, RData: []byte{1, 2, 3, 4}}}
	keys := []dns.ResourceRecord{z.rr}
	try := func(sigs []dns.ResourceRecord, budget *cryptoBudget) bool {
		return p.v.verifyRRSetWithKeys(rrset, sigs, keys, z.name, dns.TypeA, budget)
	}
	if !try([]dns.ResourceRecord{z.sign(rrset)}, nil) {
		t.Fatal("control: valid signature rejected")
	}
	garbage := dns.ResourceRecord{Name: "a.z.example.", Type: dns.TypeRRSIG, RData: []byte{1, 2}}
	cases := map[string]dns.ResourceRecord{
		"unparseable":    garbage,
		"wrong type":     z.sign(rrset, sigCovers(dns.TypeAAAA)),
		"wrong signer":   z.sign(rrset, sigSigner("example.")),
		"weak algorithm": z.sign(rrset, sigAlg(dns.AlgRSASHA1)),
		"expired":        z.sign(rrset, sigExpired),
		"unknown key":    z.sign(rrset, sigKeyTag(z.key.KeyTag()+1)),
		"forged":         corruptSig(z.sign(rrset)),
	}
	for name, sig := range cases {
		if try([]dns.ResourceRecord{sig}, nil) {
			t.Errorf("%s: accepted", name)
		}
	}
	if try([]dns.ResourceRecord{z.sign(rrset)}, &cryptoBudget{max: 1, used: 1}) {
		t.Fatal("exhausted crypto budget must stop verification")
	}
	many := make([]dns.ResourceRecord, 0, maxRRSIGVerifyAttempts+1)
	for i := 0; i < maxRRSIGVerifyAttempts; i++ {
		many = append(many, corruptSig(z.sign(rrset)))
	}
	many = append(many, z.sign(rrset))
	if try(many, nil) {
		t.Fatal("the per-RRset verify-attempt cap must stop before the 17th signature")
	}
}

func TestChainCov_TrustedKeySignaturesUnusable(t *testing.T) {
	p := newPKI(t)
	z := newPKIZone(t, "z.example.")
	set := []dns.ResourceRecord{z.rr}
	trusted := []dns.ResourceRecord{z.rr}
	garbage := dns.ResourceRecord{Name: z.name, Type: dns.TypeRRSIG, RData: []byte{0}}
	// Only junk / foreign / untrusted signatures: no trusted signature seen.
	if p.v.trustedKeySignaturesUnusable([]dns.ResourceRecord{garbage, z.sign(set, sigCovers(dns.TypeA)),
		z.sign(set, sigSigner("other.")), z.sign(set, sigKeyTag(1))}, trusted, z.name, dns.TypeDNSKEY) {
		t.Fatal("no trusted-key signature: must be false (missing signature is Bogus)")
	}
	// A trusted signature in a weak algorithm only: unusable -> true.
	// findMatchingDNSKEY matches tag+algorithm, so the trusted key must
	// carry the same algorithm number for the weak signature to count.
	weakKey := z.rr
	weakKey.RData = encodeDNSKEYRData(257, 3, dns.AlgRSASHA1, z.key.PublicKey)
	wk, _ := dns.ParseDNSKEY(weakKey.RData)
	weak := z.sign(set, sigAlg(dns.AlgRSASHA1), sigKeyTag(wk.KeyTag()))
	if !p.v.trustedKeySignaturesUnusable([]dns.ResourceRecord{weak}, []dns.ResourceRecord{weakKey}, z.name, dns.TypeDNSKEY) {
		t.Fatal("trusted key signed only with a weak algorithm: must be unusable")
	}
	// Any supported-algorithm trusted signature makes it usable (-> Bogus).
	if p.v.trustedKeySignaturesUnusable([]dns.ResourceRecord{z.sign(set)}, trusted, z.name, dns.TypeDNSKEY) {
		t.Fatal("supported trusted signature reported unusable")
	}
}

func TestChainCov_SignersAuthenticatedInsecure(t *testing.T) {
	p := newPKI(t)
	v := p.v
	rs := func(signer string) rrsigWithOwner {
		return rrsigWithOwner{rrsig: &dns.RRSIGRecord{SignerName: signer}, owner: "a." + signer}
	}
	if v.signersAuthenticatedInsecure("a.example.", nil, nil) {
		t.Fatal("no signatures")
	}
	if v.signersAuthenticatedInsecure("a.example.", []rrsigWithOwner{{rrsig: nil}}, nil) {
		t.Fatal("only nil RRSIGs: qname chain decides, and it is not insecure here")
	}
	if v.signersAuthenticatedInsecure("a.example.", []rrsigWithOwner{rs(".")}, nil) {
		t.Fatal("root signer is never an insecure island")
	}
	if v.signersAuthenticatedInsecure(".", []rrsigWithOwner{{rrsig: nil}}, nil) {
		t.Fatal("root qname with no signer")
	}

	// island.example. has an authenticated insecure delegation (NSEC with NS,
	// no DS, signed by example.); duplicate signers are walked once.
	ex := p.secureChild("example.", p.root)
	p.mq.responses["island.example.|43"] = &dns.Message{Authority: signedEach(ex,
		[]dns.ResourceRecord{nsecRR("island.example.", "j.example.", dns.TypeNS, dns.TypeNSEC, dns.TypeRRSIG)})}
	if !v.signersAuthenticatedInsecure("www.island.example.", []rrsigWithOwner{rs("island.example."), rs("island.example."), rs("unrelated.test.")}, nil) {
		t.Fatal("signer under an authenticated insecure delegation must be Insecure")
	}
}
