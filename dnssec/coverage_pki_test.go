package dnssec

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"testing"

	"github.com/labyrinthdns/labyrinth/dns"
)

// A small signed-hierarchy harness: every zone gets one Ed25519 key (flags
// 257, used as CSK), the root key is the trust anchor, and helpers publish
// DNSKEY / DS / denial responses into a mockQuerier. Tests mutate individual
// signatures or records to hit one rejection branch at a time.

type pkiZone struct {
	name string
	priv ed25519.PrivateKey
	key  *dns.DNSKEYRecord
	rr   dns.ResourceRecord
}

func newPKIZone(t *testing.T, name string) *pkiZone {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rd := encodeDNSKEYRData(257, 3, dns.AlgED25519, pub)
	k, err := dns.ParseDNSKEY(rd)
	if err != nil {
		t.Fatal(err)
	}
	return &pkiZone{name: name, priv: priv, key: k,
		rr: dns.ResourceRecord{Name: name, Type: dns.TypeDNSKEY, Class: dns.ClassIN, TTL: 3600, RData: rd}}
}

type sigOpt func(*dns.RRSIGRecord)

func sigExpired(r *dns.RRSIGRecord) { r.Inception, r.Expiration = 1, 2 }
func sigAlg(a uint8) sigOpt         { return func(r *dns.RRSIGRecord) { r.Algorithm = a } }
func sigSigner(s string) sigOpt     { return func(r *dns.RRSIGRecord) { r.SignerName = s } }
func sigKeyTag(k uint16) sigOpt     { return func(r *dns.RRSIGRecord) { r.KeyTag = k } }
func sigCovers(typ uint16) sigOpt   { return func(r *dns.RRSIGRecord) { r.TypeCovered = typ } }
func corruptSig(rr dns.ResourceRecord) dns.ResourceRecord {
	rd := append([]byte(nil), rr.RData...)
	rd[len(rd)-1] ^= 0xff
	rr.RData = rd
	return rr
}

// sign returns an RRSIG RR over rrset made with z's key.
func (z *pkiZone) sign(rrset []dns.ResourceRecord, opts ...sigOpt) dns.ResourceRecord {
	rrsig := &dns.RRSIGRecord{
		TypeCovered: rrset[0].Type,
		Algorithm:   dns.AlgED25519,
		Labels:      uint8(labelCountExcludingRoot(rrset[0].Name)),
		OrigTTL:     rrset[0].TTL,
		Expiration:  0xFFFFFFFF,
		Inception:   0,
		KeyTag:      z.key.KeyTag(),
		SignerName:  z.name,
	}
	for _, o := range opts {
		o(rrsig)
	}
	rrsig.Signature = ed25519.Sign(z.priv, buildSignedData(rrset, rrsig))
	return dns.ResourceRecord{Name: rrset[0].Name, Type: dns.TypeRRSIG, Class: dns.ClassIN, TTL: rrset[0].TTL, RData: buildRRSIGRData(rrsig)}
}

type pki struct {
	t    *testing.T
	mq   *mockQuerier
	v    *Validator
	root *pkiZone
}

func newPKI(t *testing.T) *pki {
	t.Helper()
	root := newPKIZone(t, ".")
	mq := &mockQuerier{responses: map[string]*dns.Message{}}
	v := NewValidator(mq, nil)
	h := sha256.Sum256(buildDSDigestInput(".", root.key))
	v.trustAnchors = []dns.DSRecord{{KeyTag: root.key.KeyTag(), Algorithm: dns.AlgED25519, DigestType: dns.DigestSHA256, Digest: h[:]}}
	p := &pki{t: t, mq: mq, v: v, root: root}
	p.publishKeys(root)
	return p
}

// publishKeys serves z's DNSKEY RRset (z's key plus extra) self-signed by z.
func (p *pki) publishKeys(z *pkiZone, extra ...dns.ResourceRecord) {
	set := append([]dns.ResourceRecord{z.rr}, extra...)
	p.mq.responses[z.name+"|48"] = &dns.Message{Answers: append(set, z.sign(set))}
}

func dsFor(z *pkiZone, digestType uint8) dns.ResourceRecord {
	in := buildDSDigestInput(z.name, z.key)
	var digest []byte
	switch digestType {
	case dns.DigestSHA1:
		h := sha1.Sum(in)
		digest = h[:]
	default:
		h := sha256.Sum256(in)
		digest = h[:]
	}
	return dns.ResourceRecord{Name: z.name, Type: dns.TypeDS, Class: dns.ClassIN, TTL: 3600,
		RData: encodeDSRData(z.key.KeyTag(), z.key.Algorithm, digestType, digest)}
}

// publishDS serves a parent-signed DS RRset for child (default: one SHA-256
// DS matching child's key).
func (p *pki) publishDS(child, parent *pkiZone, ds ...dns.ResourceRecord) {
	if len(ds) == 0 {
		ds = []dns.ResourceRecord{dsFor(child, dns.DigestSHA256)}
	}
	p.mq.responses[child.name+"|43"] = &dns.Message{Answers: append(ds, parent.sign(ds))}
}

func (p *pki) secureChild(name string, parent *pkiZone) *pkiZone {
	z := newPKIZone(p.t, name)
	p.publishKeys(z)
	p.publishDS(z, parent)
	return z
}

func nsecRR(owner, next string, types ...uint16) dns.ResourceRecord {
	return dns.ResourceRecord{Name: owner, Type: dns.TypeNSEC, Class: dns.ClassIN, TTL: 300, RData: buildNSECRData(next, types)}
}

// nsec3RR builds an NSEC3 RR (SHA-1, no salt) whose owner is H(name).zone.
func nsec3RR(t *testing.T, name, zone string, flags uint8, iterations uint16, next []byte, types ...uint16) dns.ResourceRecord {
	t.Helper()
	h, err := ComputeNSEC3Hash(name, 1, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	return dns.ResourceRecord{Name: NSEC3HashToString(h) + "." + zone, Type: dns.TypeNSEC3, Class: dns.ClassIN, TTL: 300,
		RData: buildNSEC3RData(1, flags, iterations, nil, next, types)}
}

// signedEach returns rrs followed by one RRSIG per RR made by z.
func signedEach(z *pkiZone, rrs []dns.ResourceRecord, opts ...sigOpt) []dns.ResourceRecord {
	out := append([]dns.ResourceRecord(nil), rrs...)
	for _, rr := range rrs {
		out = append(out, z.sign([]dns.ResourceRecord{rr}, opts...))
	}
	return out
}
