package resolver

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/labyrinthdns/labyrinth/dns"
	"github.com/labyrinthdns/labyrinth/dnssec"
)

// signedRoot is a minimal DNSSEC fixture: one Ed25519 key that acts as the
// root KSK/ZSK. Every RRset served by the test mocks is signed directly by
// "." (the validator accepts the root as signer for any owner), so a single
// trust anchor makes answers, CNAME hops and denials genuinely Secure without
// a multi-level DS chain.
type signedRoot struct {
	priv     ed25519.PrivateKey
	keyRData []byte
	key      *dns.DNSKEYRecord
	ds       dns.DSRecord
	zone     string // signer name, "" for the root
}

// as returns the same key signing in the name of zone.
func (s *signedRoot) as(zone string) *signedRoot {
	z := *s
	z.zone = zone
	return &z
}

// dsRRset is zone's DS RRset with its signature by s.
func (s *signedRoot) dsRRset(zone string) []dns.ResourceRecord {
	digest := sha256.Sum256(append(fixtureNameWire(zone), s.keyRData...))
	rd := append(binary.BigEndian.AppendUint16(nil, s.key.KeyTag()), dns.AlgED25519, dns.DigestSHA256)
	rd = append(rd, digest[:]...)
	ds := dns.ResourceRecord{Name: zone, Type: dns.TypeDS, Class: dns.ClassIN, TTL: 3600, RDLength: uint16(len(rd)), RData: rd}
	return []dns.ResourceRecord{ds, s.sign(ds)}
}

func newSignedRoot(t *testing.T) *signedRoot {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rdata := make([]byte, 4+len(pub))
	binary.BigEndian.PutUint16(rdata[0:2], 257)
	rdata[2] = 3
	rdata[3] = dns.AlgED25519
	copy(rdata[4:], pub)
	key, err := dns.ParseDNSKEY(rdata)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(append([]byte{0x00}, rdata...)) // owner "." wire + RDATA
	return &signedRoot{
		priv:     priv,
		keyRData: rdata,
		key:      key,
		ds:       dns.DSRecord{KeyTag: key.KeyTag(), Algorithm: dns.AlgED25519, DigestType: dns.DigestSHA256, Digest: digest[:]},
	}
}

// rootDSMu serialises the swap of the package-level trust anchor while a
// validator is constructed.
var rootDSMu sync.Mutex

// enable installs a validator on r whose only trust anchor is this key.
func (s *signedRoot) enable(r *Resolver) {
	rootDSMu.Lock()
	defer rootDSMu.Unlock()
	saved := dnssec.RootDSRecords
	dnssec.RootDSRecords = []dns.DSRecord{s.ds}
	r.EnableDNSSEC(slog.New(slog.NewTextHandler(io.Discard, nil)))
	dnssec.RootDSRecords = saved
}

func fixtureLabels(name string) uint8 {
	name = strings.TrimSuffix(name, ".")
	if name == "" {
		return 0
	}
	return uint8(strings.Count(name, ".") + 1)
}

func fixtureNameWire(name string) []byte {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	if name == "" {
		return []byte{0}
	}
	var out []byte
	for _, l := range strings.Split(name, ".") {
		out = append(out, byte(len(l)))
		out = append(out, l...)
	}
	return append(out, 0)
}

// signWith builds an RRSIG over rrset with an explicit validity window.
func (s *signedRoot) signWith(rrset []dns.ResourceRecord, inception, expiration uint32) dns.ResourceRecord {
	owner := rrset[0].Name
	fixed := make([]byte, 18)
	binary.BigEndian.PutUint16(fixed[0:2], rrset[0].Type)
	fixed[2] = dns.AlgED25519
	fixed[3] = fixtureLabels(owner)
	binary.BigEndian.PutUint32(fixed[4:8], rrset[0].TTL)
	binary.BigEndian.PutUint32(fixed[8:12], expiration)
	binary.BigEndian.PutUint32(fixed[12:16], inception)
	binary.BigEndian.PutUint16(fixed[16:18], s.key.KeyTag())
	header := append(append([]byte(nil), fixed...), fixtureNameWire(s.zone)...)

	rdatas := make([][]byte, 0, len(rrset))
	for _, rr := range rrset {
		rdatas = append(rdatas, rr.RData)
	}
	sort.Slice(rdatas, func(i, j int) bool { return bytes.Compare(rdatas[i], rdatas[j]) < 0 })
	signed := append([]byte(nil), header...)
	for _, rd := range rdatas {
		signed = append(signed, fixtureNameWire(owner)...)
		hdr := make([]byte, 10)
		binary.BigEndian.PutUint16(hdr[0:2], rrset[0].Type)
		binary.BigEndian.PutUint16(hdr[2:4], rrset[0].Class)
		binary.BigEndian.PutUint32(hdr[4:8], rrset[0].TTL)
		binary.BigEndian.PutUint16(hdr[8:10], uint16(len(rd)))
		signed = append(signed, hdr...)
		signed = append(signed, rd...)
	}
	sig := ed25519.Sign(s.priv, signed)
	rdata := append(header, sig...)
	return dns.ResourceRecord{Name: owner, Type: dns.TypeRRSIG, Class: rrset[0].Class, TTL: rrset[0].TTL, RDLength: uint16(len(rdata)), RData: rdata}
}

func (s *signedRoot) sign(rrset ...dns.ResourceRecord) dns.ResourceRecord {
	now := uint32(time.Now().Unix())
	return s.signWith(rrset, now-3600, now+86400)
}

// expiredSig is a correctly signed RRSIG whose validity window has passed.
func (s *signedRoot) expiredSig(rrset ...dns.ResourceRecord) dns.ResourceRecord {
	now := uint32(time.Now().Unix())
	return s.signWith(rrset, now-7200, now-3600)
}

func (s *signedRoot) dnskeyRRset() []dns.ResourceRecord {
	owner := "."
	if s.zone != "" {
		owner = s.zone
	}
	k := dns.ResourceRecord{Name: owner, Type: dns.TypeDNSKEY, Class: dns.ClassIN, TTL: 3600, RDLength: uint16(len(s.keyRData)), RData: s.keyRData}
	return []dns.ResourceRecord{k, s.sign(k)}
}

// Record builders shared by the DNSSEC coverage tests.

func rrA(name string, ip ...byte) dns.ResourceRecord {
	return dns.ResourceRecord{Name: name, Type: dns.TypeA, Class: dns.ClassIN, TTL: 300, RDLength: 4, RData: ip}
}

func rrCNAME(name, target string) dns.ResourceRecord {
	rd := dns.BuildPlainName(target)
	return dns.ResourceRecord{Name: name, Type: dns.TypeCNAME, Class: dns.ClassIN, TTL: 300, RDLength: uint16(len(rd)), RData: rd}
}

func rrDNAME(name, target string) dns.ResourceRecord {
	rd := dns.BuildPlainName(target)
	return dns.ResourceRecord{Name: name, Type: dns.TypeDNAME, Class: dns.ClassIN, TTL: 300, RDLength: uint16(len(rd)), RData: rd}
}

func rrNS(zone, host string) dns.ResourceRecord {
	rd := dns.BuildPlainName(host)
	return dns.ResourceRecord{Name: zone, Type: dns.TypeNS, Class: dns.ClassIN, TTL: 3600, RDLength: uint16(len(rd)), RData: rd}
}

func rrSOA(zone string) dns.ResourceRecord {
	rd := buildSOARData()
	return dns.ResourceRecord{Name: zone, Type: dns.TypeSOA, Class: dns.ClassIN, TTL: 300, RDLength: uint16(len(rd)), RData: rd}
}

// rrNSEC builds an NSEC record whose type bitmap lists types (all < 256).
func rrNSEC(owner, next string, types ...uint16) dns.ResourceRecord {
	var bitmap [32]byte
	maxByte := 0
	for _, ty := range types {
		bitmap[ty/8] |= 0x80 >> (ty % 8)
		if int(ty/8) > maxByte {
			maxByte = int(ty / 8)
		}
	}
	rd := fixtureNameWire(next)
	rd = append(rd, 0x00, byte(maxByte+1))
	rd = append(rd, bitmap[:maxByte+1]...)
	return dns.ResourceRecord{Name: owner, Type: dns.TypeNSEC, Class: dns.ClassIN, TTL: 300, RDLength: uint16(len(rd)), RData: rd}
}

func answerMsg(q *dns.Message, rcode uint8, answers, authority []dns.ResourceRecord) *dns.Message {
	return &dns.Message{
		Header:    dns.Header{Flags: dns.NewFlagBuilder().SetQR(true).SetAA(true).SetRCODE(rcode).Build()},
		Questions: q.Questions,
		Answers:   answers,
		Authority: authority,
	}
}
