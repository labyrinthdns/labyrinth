package dnssec

import (
	"bytes"
	"errors"
	"sort"
	"strings"
	"testing"

	"github.com/labyrinthdns/labyrinth/dns"
)

// Regression: for an NXDOMAIN response, an NSEC whose owner is the qname and
// whose bitmap carries DNAME proves the name EXISTS. The step-1 NODATA loop
// used to run for NXDOMAIN too and accepted it before the compact-denial
// step could apply its DNAME exclusion. The RCODE is not covered by any
// signature, so this let a replayed DNAME-owner NSEC forge a Secure NXDOMAIN.
func TestVerifyNSECDenial_NXDOMAINRejectsDNAMEOwnerNSEC(t *testing.T) {
	recs := []NSECRecordWithOwner{nsecRec("redir.example.", "s.example.", dns.TypeDNAME, dns.TypeRRSIG, dns.TypeNSEC)}
	ok, err := VerifyNSECDenial("redir.example.", dns.TypeA, dns.RCodeNXDomain, recs)
	if err != nil || ok {
		t.Fatalf("DNAME-owner NSEC accepted as NXDOMAIN proof: ok=%v err=%v", ok, err)
	}
	// The same NSEC still proves NODATA for A under NOERROR: the name exists
	// and has no A.
	ok, err = VerifyNSECDenial("redir.example.", dns.TypeA, dns.RCodeNoError, recs)
	if err != nil || !ok {
		t.Fatalf("NODATA: ok=%v err=%v", ok, err)
	}
	// Compact denial (black lies) without DNAME is still accepted.
	compact := []NSECRecordWithOwner{nsecRec("nx.example.", "\\000.nx.example.", dns.TypeRRSIG, dns.TypeNSEC)}
	if ok, _ := VerifyNSECDenial("nx.example.", dns.TypeA, dns.RCodeNXDomain, compact); !ok {
		t.Fatal("compact NXDOMAIN denial must still be accepted")
	}
}

func TestVerifyNSECDenial_CompactNXDOMAINRejections(t *testing.T) {
	cases := map[string][]uint16{
		"qtype present":       {dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC},
		"delegation":          {dns.TypeNS, dns.TypeRRSIG, dns.TypeNSEC},
		"cname":               {dns.TypeCNAME, dns.TypeRRSIG, dns.TypeNSEC},
		"dname + qtype bits":  {dns.TypeDNAME, dns.TypeA, dns.TypeNSEC},
		"delegation + others": {dns.TypeNS, dns.TypeDS, dns.TypeNSEC},
	}
	for name, types := range cases {
		recs := []NSECRecordWithOwner{nsecRec("q.example.", "r.example.", types...)}
		if ok, err := VerifyNSECDenial("q.example.", dns.TypeA, dns.RCodeNXDomain, recs); ok || err != nil {
			t.Errorf("%s: ok=%v err=%v", name, ok, err)
		}
	}
}

func TestVerifyNSECDenial_OtherRCODEAndRootWildcard(t *testing.T) {
	recs := []NSECRecordWithOwner{nsecRec("a.", "c.", dns.TypeNS)}
	if ok, err := VerifyNSECDenial("b.", dns.TypeA, dns.RCodeServFail, recs); ok || err != nil {
		t.Fatalf("SERVFAIL rcode can never be a denial: ok=%v err=%v", ok, err)
	}

	// NXDOMAIN for a TLD: the closest encloser is the root, so the wildcard
	// to deny is "*". "a." < "b." < "c." covers b; "*" sorts before "a"
	// so the apex NSEC ". -> a." covers it.
	full := []NSECRecordWithOwner{
		nsecRec("a.", "c.", dns.TypeNS, dns.TypeDS, dns.TypeRRSIG, dns.TypeNSEC),
		nsecRec(".", "a.", dns.TypeSOA, dns.TypeNS, dns.TypeRRSIG, dns.TypeNSEC, dns.TypeDNSKEY),
	}
	if ok, err := VerifyNSECDenial("b.", dns.TypeA, dns.RCodeNXDomain, full); !ok || err != nil {
		t.Fatalf("root-level NXDOMAIN: ok=%v err=%v", ok, err)
	}
	// Without the wildcard cover the proof is incomplete.
	if ok, _ := VerifyNSECDenial("b.", dns.TypeA, dns.RCodeNXDomain, full[:1]); ok {
		t.Fatal("NXDOMAIN without wildcard denial accepted")
	}
}

func TestVerifyNSECDenialDSAbsentCov(t *testing.T) {
	if _, err := VerifyNSECDenialDSAbsent("x.", nil); !errors.Is(err, errNoNSECRecords) {
		t.Fatalf("empty: %v", err)
	}
	// Owner-match with CNAME is not a DS denial (and nothing covers it).
	recs := []NSECRecordWithOwner{nsecRec("c.example.", "d.example.", dns.TypeCNAME, dns.TypeRRSIG, dns.TypeNSEC)}
	if ok, _ := VerifyNSECDenialDSAbsent("c.example.", recs); ok {
		t.Fatal("CNAME owner accepted as DS denial")
	}
	// Owner-match with DS present is not a denial either.
	recs = []NSECRecordWithOwner{nsecRec("c.example.", "d.example.", dns.TypeNS, dns.TypeDS, dns.TypeNSEC)}
	if ok, _ := VerifyNSECDenialDSAbsent("c.example.", recs); ok {
		t.Fatal("DS-present NSEC accepted as DS denial")
	}
}

func TestVerifyNSECWildcardNODATA_CNAMEWildcardRejected(t *testing.T) {
	// q.example. is covered by *.example. -> z.example.; the wildcard itself
	// owns a CNAME, so it would have been synthesised, not denied.
	recs := []NSECRecordWithOwner{nsecRec("*.example.", "z.example.", dns.TypeCNAME, dns.TypeRRSIG, dns.TypeNSEC)}
	if verifyNSECWildcardNODATA("q.example", dns.TypeA, recs) {
		t.Fatal("CNAME wildcard must not prove NODATA")
	}
}

func TestNSECNameHelpers(t *testing.T) {
	if commonAncestor("a.example", "b.test") != "" {
		t.Fatal("disjoint names have no common ancestor")
	}
	if labelCount("") != 0 || labelCount("a.b") != 2 {
		t.Fatal("labelCount")
	}
	if canonicalLabels(".") != nil {
		t.Fatal("root has no labels")
	}
	// RFC 4034 §6.1: a shorter label sorts first when it is a prefix.
	if compareLabelBytes("ab", "abc") != -1 || compareLabelBytes("abc", "ab") != 1 || compareLabelBytes("ab", "ab") != 0 {
		t.Fatal("compareLabelBytes prefix ordering")
	}
	if canonicalCompareName("example.", "a.example.") != -1 || canonicalCompareName("z.a.example.", "a.example.") != 1 {
		t.Fatal("canonicalCompareName ancestor ordering")
	}
}

// nsec3Chain builds a complete NSEC3 chain (no salt, 0 iterations) for the
// given owners and type maps: every hash is either an owner or falls in
// exactly one interval. optOut marks every record with the opt-out flag.
func nsec3Chain(t *testing.T, owners map[string][]uint16, optOut bool) []NSEC3RecordWithOwner {
	t.Helper()
	type ent struct {
		hash  []byte
		types []uint16
	}
	var ents []ent
	for name, types := range owners {
		h, err := ComputeNSEC3Hash(name, 1, 0, nil)
		if err != nil {
			t.Fatal(err)
		}
		ents = append(ents, ent{h, types})
	}
	sort.Slice(ents, func(i, j int) bool { return bytes.Compare(ents[i].hash, ents[j].hash) < 0 })
	var flags uint8
	if optOut {
		flags = 1
	}
	out := make([]NSEC3RecordWithOwner, len(ents))
	for i, e := range ents {
		out[i] = NSEC3RecordWithOwner{
			NSEC3Record: dns.NSEC3Record{HashAlgorithm: 1, Flags: flags, NextHash: ents[(i+1)%len(ents)].hash, TypeBitMaps: e.types},
			OwnerHash:   e.hash,
		}
	}
	return out
}

func nsec3Without(recs []NSEC3RecordWithOwner, name string) []NSEC3RecordWithOwner {
	h, _ := ComputeNSEC3Hash(name, 1, 0, nil)
	var out []NSEC3RecordWithOwner
	for _, r := range recs {
		if findNSEC3Cover([]NSEC3RecordWithOwner{r}, h) != nil || bytes.Equal(r.OwnerHash, h) {
			continue
		}
		out = append(out, r)
	}
	return out
}

func TestVerifyNSEC3Denial5155Cov(t *testing.T) {
	apex := []uint16{dns.TypeSOA, dns.TypeNS, dns.TypeDNSKEY, dns.TypeNSEC3PARAM, dns.TypeRRSIG}
	zone := map[string][]uint16{
		"example.":     apex,
		"www.example.": {dns.TypeA, dns.TypeRRSIG},
		"*.example.":   {dns.TypeTXT, dns.TypeRRSIG},
	}
	chain := nsec3Chain(t, zone, false)

	// NODATA via wildcard: qname does not exist, *.example has TXT but not A.
	if ok, err := VerifyNSEC3Denial5155("nope.example.", dns.TypeA, dns.RCodeNoError, chain); !ok || err != nil {
		t.Fatalf("wildcard NODATA: ok=%v err=%v", ok, err)
	}
	// The wildcard has TXT, so a TXT query must not be denied.
	if ok, _ := VerifyNSEC3Denial5155("nope.example.", dns.TypeTXT, dns.RCodeNoError, chain); ok {
		t.Fatal("wildcard owning qtype accepted as NODATA")
	}
	// NXDOMAIN with an existing wildcard is not a name error (the wildcard
	// would have matched).
	if ok, _ := VerifyNSEC3Denial5155("nope.example.", dns.TypeA, dns.RCodeNXDomain, chain); ok {
		t.Fatal("NXDOMAIN accepted although *.example exists")
	}

	// Zone without a wildcard: NOERROR with the full name-error proof is
	// accepted as NODATA (nothing exists, so no data).
	noWild := nsec3Chain(t, map[string][]uint16{"example.": apex, "www.example.": {dns.TypeA}}, false)
	if ok, err := VerifyNSEC3Denial5155("nope.example.", dns.TypeA, dns.RCodeNoError, noWild); !ok || err != nil {
		t.Fatalf("NODATA via covered wildcard: ok=%v err=%v", ok, err)
	}
	// Proof missing the next-closer cover (but keeping the CE match): pick
	// a qname whose covering record is not the apex record itself.
	apexHash, _ := ComputeNSEC3Hash("example.", 1, 0, nil)
	picked := ""
	for i := 0; i < 64 && picked == ""; i++ {
		name := "nope" + itoa(i) + ".example."
		h, _ := ComputeNSEC3Hash(name, 1, 0, nil)
		if c := findNSEC3Cover(noWild, h); c != nil && !bytes.Equal(c.OwnerHash, apexHash) {
			picked = name
		}
	}
	if picked == "" {
		t.Fatal("fixture: no suitable qname")
	}
	if ok, err := VerifyNSEC3Denial5155(picked, dns.TypeA, dns.RCodeNXDomain, nsec3Without(noWild, picked)); ok || err != nil {
		t.Fatalf("missing NC cover: ok=%v err=%v", ok, err)
	}
	if ok, err := VerifyNSEC3Denial5155(picked, dns.TypeA, dns.RCodeNXDomain, noWild); !ok || err != nil {
		t.Fatalf("control, full NXDOMAIN proof: ok=%v err=%v", ok, err)
	}

	// Budget exhaustion on the very first hash is reported as an error.
	tiny := &nsec3HashBudget{max: 1, used: 1}
	if _, err := VerifyNSEC3Denial5155("nope.example.", dns.TypeA, dns.RCodeNoError, chain, tiny); err == nil || !strings.Contains(err.Error(), "budget") {
		t.Fatalf("budget: %v", err)
	}

	// Per-record caps.
	bad := append([]NSEC3RecordWithOwner(nil), chain...)
	bad[len(bad)-1].Salt = make([]byte, MaxNSEC3SaltLength+1)
	if _, err := VerifyNSEC3Denial5155("nope.example.", dns.TypeA, dns.RCodeNoError, bad); err == nil || !strings.Contains(err.Error(), "salt") {
		t.Fatalf("salt cap: %v", err)
	}
	if _, err := VerifyNSEC3Denial5155("x.", dns.TypeA, dns.RCodeNoError, nil); !errors.Is(err, errNoNSEC3Records) {
		t.Fatalf("empty: %v", err)
	}
}

func TestVerifyNSEC3DenialDSAbsentCov(t *testing.T) {
	if _, err := VerifyNSEC3DenialDSAbsent("c.example.", nil); !errors.Is(err, errNoNSEC3Records) {
		t.Fatalf("empty: %v", err)
	}
	chain := nsec3Chain(t, map[string][]uint16{"example.": {dns.TypeSOA}, "c.example.": {dns.TypeNS}}, false)
	if ok, err := VerifyNSEC3DenialDSAbsent("c.example.", chain); !ok || err != nil {
		t.Fatalf("control: ok=%v err=%v", ok, err)
	}
	iter := append([]NSEC3RecordWithOwner(nil), chain...)
	iter[1].Iterations = MaxNSEC3Iterations + 1
	if _, err := VerifyNSEC3DenialDSAbsent("c.example.", iter); !errors.Is(err, errTooManyIterations) {
		t.Fatalf("iterations: %v", err)
	}
	salt := append([]NSEC3RecordWithOwner(nil), chain...)
	salt[1].Salt = make([]byte, MaxNSEC3SaltLength+1)
	if _, err := VerifyNSEC3DenialDSAbsent("c.example.", salt); err == nil {
		t.Fatal("salt cap not enforced")
	}
	spent := &nsec3HashBudget{max: 1, used: 1}
	if _, err := VerifyNSEC3DenialDSAbsent("c.example.", chain, spent); err == nil {
		t.Fatal("exhausted budget not reported")
	}
}

func TestComputeNSEC3HashSaltCap(t *testing.T) {
	if _, err := ComputeNSEC3Hash("example.", 1, 0, make([]byte, MaxNSEC3SaltLength+1)); err == nil {
		t.Fatal("over-long salt accepted")
	}
	if _, err := ComputeNSEC3Hash("example.", 1, 0, make([]byte, MaxNSEC3SaltLength)); err != nil {
		t.Fatalf("max salt rejected: %v", err)
	}
	if ancestorsOf(".") != nil {
		t.Fatal("root has no ancestors")
	}
	if findNSEC3Cover(nil, []byte{1}) != nil {
		t.Fatal("empty set covers nothing")
	}
}

// Regression: an NXDOMAIN "proof" whose wildcard NSEC shows *.<ce> EXISTS
// (merely lacking qtype) must be rejected — the wildcard would have matched
// qname, so the correct answer is NODATA. The NSEC path used to accept it,
// letting a forged RCODE turn a wildcard NODATA into a Secure NXDOMAIN.
func TestVerifyNSECDenial_NXDOMAINRejectsExistingWildcard(t *testing.T) {
	recs := []NSECRecordWithOwner{
		// Covers q.example. (between *.example and z.example) and is itself
		// the wildcard owner.
		nsecRec("*.example.", "z.example.", dns.TypeTXT, dns.TypeRRSIG, dns.TypeNSEC),
	}
	if ok, err := VerifyNSECDenial("q.example.", dns.TypeA, dns.RCodeNXDomain, recs); ok || err != nil {
		t.Fatalf("NXDOMAIN accepted despite existing wildcard: ok=%v err=%v", ok, err)
	}
	// The same records are a valid wildcard NODATA proof under NOERROR.
	if ok, err := VerifyNSECDenial("q.example.", dns.TypeA, dns.RCodeNoError, recs); !ok || err != nil {
		t.Fatalf("wildcard NODATA: ok=%v err=%v", ok, err)
	}
}
