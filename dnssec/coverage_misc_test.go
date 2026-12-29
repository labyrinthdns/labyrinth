package dnssec

import (
	"crypto"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/labyrinthdns/labyrinth/dns"
)

func TestCDSCov_MalformedAndMatching(t *testing.T) {
	if _, err := ParseCDSRRset([]dns.ResourceRecord{{Type: dns.TypeCDS, RData: []byte{0, 1}}}); !errors.Is(err, ErrCDSMalformed) {
		t.Fatalf("short CDS: %v", err)
	}
	if _, _, err := ParseCDNSKEYRRset(nil); !errors.Is(err, ErrCDSEmpty) {
		t.Fatalf("empty CDNSKEY: %v", err)
	}
	if _, _, err := ParseCDNSKEYRRset([]dns.ResourceRecord{{Type: dns.TypeDNSKEY, RData: make([]byte, 8)}}); !errors.Is(err, ErrCDSMalformed) {
		t.Fatalf("DNSKEY in CDNSKEY set: %v", err)
	}
	if _, _, err := ParseCDNSKEYRRset([]dns.ResourceRecord{{Type: dns.TypeCDNSKEY, RData: []byte{1, 1}}}); !errors.Is(err, ErrCDSMalformed) {
		t.Fatalf("short CDNSKEY: %v", err)
	}

	digest := make([]byte, 32)
	upd, err := ParseCDSRRset([]dns.ResourceRecord{{Type: dns.TypeCDS, RData: buildCDSWire(100, dns.AlgED25519, dns.DigestSHA256, digest)}})
	if err != nil || upd.Action != CDSActionPublish {
		t.Fatalf("publish CDS: %+v %v", upd, err)
	}
	if upd.CDSMatchesParentDS(nil) {
		t.Fatal("empty parent DS set can never be matched")
	}
	if upd.CDSMatchesParentDS([]*dns.DSRecord{nil}) {
		t.Fatal("nil parent DS must not match")
	}
	if !upd.CDSMatchesParentDS([]*dns.DSRecord{{KeyTag: 100, Algorithm: dns.AlgED25519, DigestType: dns.DigestSHA256, Digest: digest}}) {
		t.Fatal("identical DS must match")
	}
	other := append([]byte(nil), digest...)
	other[0] = 1
	if upd.CDSMatchesParentDS([]*dns.DSRecord{{KeyTag: 100, Algorithm: dns.AlgED25519, DigestType: dns.DigestSHA256, Digest: other}}) {
		t.Fatal("different digest bytes must not match")
	}
}

func TestNTACov_RemoveListNormalize(t *testing.T) {
	s := NewNTAStore()
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return now })

	if err := s.Add("  ", now.Add(time.Hour), "blank"); err != nil || len(s.List()) != 0 {
		t.Fatalf("blank zone must be a silent no-op: %v", err)
	}
	if err := s.Add("Broken.Example", now.Add(time.Hour), "outage"); err != nil {
		t.Fatal(err)
	}
	list := s.List()
	if len(list) != 1 || list[0].Zone != "broken.example." || list[0].Reason != "outage" {
		t.Fatalf("List: %+v", list)
	}
	if _, ok := s.Match(""); ok {
		t.Fatal("empty qname must not match")
	}
	if nta, ok := s.Match("WWW.broken.example."); !ok || nta.Zone != "broken.example." {
		t.Fatal("subdomain must match NTA")
	}
	if s.Remove("other.example") {
		t.Fatal("removing an absent NTA must report false")
	}
	if !s.Remove("BROKEN.example.") {
		t.Fatal("Remove must normalise its argument")
	}
	if _, ok := s.Match("www.broken.example"); ok {
		t.Fatal("removed NTA still matches")
	}
	if normalizeNTAName("") != "" || normalizeNTAName("A.b") != "a.b." {
		t.Fatal("normalizeNTAName")
	}
}

func TestNTACov_LoadFromStrings(t *testing.T) {
	future := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	past := time.Now().Add(-24 * time.Hour).UTC().Format(time.RFC3339)
	store, failed := LoadNTAStoreFromStrings([]string{
		"",
		"   ",
		"good.example|" + future + "|vendor outage | ticket 42",
		"noreason.example | " + future,
		"missingexpiry.example",
		"badtime.example|tomorrow",
		"expired.example|" + past + "|old",
	})
	if len(failed) != 3 {
		t.Fatalf("failed=%q", failed)
	}
	for i, want := range []string{"need at least", "bad expiry", "already past"} {
		if !strings.Contains(failed[i], want) {
			t.Errorf("failed[%d]=%q, want %q", i, failed[i], want)
		}
	}
	nta, ok := store.Match("a.good.example.")
	if !ok || nta.Reason != "vendor outage | ticket 42" {
		t.Fatalf("good entry: %+v %v (reason keeps embedded pipes)", nta, ok)
	}
	if nta, ok := store.Match("noreason.example"); !ok || nta.Reason != "" {
		t.Fatalf("two-field entry: %+v %v", nta, ok)
	}
	if _, ok := store.Match("expired.example"); ok {
		t.Fatal("past-expiry entry must not be loaded")
	}
}

func TestNTACov_LoadFromStringsStoreFull(t *testing.T) {
	future := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	lines := make([]string, 0, MaxNTAEntries+1)
	for i := 0; i <= MaxNTAEntries; i++ {
		lines = append(lines, "z"+itoa(i)+".example|"+future)
	}
	store, failed := LoadNTAStoreFromStrings(lines)
	if len(store.List()) != MaxNTAEntries || len(failed) != 1 || !strings.Contains(failed[0], ErrNTAStoreFull.Error()) {
		t.Fatalf("entries=%d failed=%q", len(store.List()), failed)
	}
}

func TestRFC5011Cov_StateString(t *testing.T) {
	if TrustAnchorState(99).String() != "unknown" {
		t.Fatal("out-of-range state must stringify as unknown")
	}
}

// collidingKSKs returns two distinct KSKs with the same key tag: the key tag
// is a 16-bit ones'-complement-style sum, so swapping two bytes that both sit
// at even RDATA offsets leaves it unchanged.
func collidingKSKs(t *testing.T) (*dns.DNSKEYRecord, *dns.DNSKEYRecord) {
	a := makeKSK(t, []byte{1, 0, 2, 0, 9, 9, 9, 9}, false)
	b := makeKSK(t, []byte{2, 0, 1, 0, 9, 9, 9, 9}, false)
	if anchorKeyTag(a) != anchorKeyTag(b) {
		t.Fatalf("fixture: tags differ %d %d", anchorKeyTag(a), anchorKeyTag(b))
	}
	return a, b
}

func TestRFC5011Cov_Lifecycle(t *testing.T) {
	store := NewTrustAnchorStore()
	day := 24 * time.Hour
	store.SetHoldDowns(30*day, 30*day)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store.SetClock(func() time.Time { return now })
	state := func(k *dns.DNSKEYRecord) TrustAnchorState {
		for _, c := range store.All() {
			if c.KeyTag == anchorKeyTag(k) && c.Algorithm == k.Algorithm {
				return c.State
			}
		}
		return TrustAnchorState(-1)
	}

	ksk, substitute := collidingKSKs(t)
	zsk := &dns.DNSKEYRecord{Flags: 0x0100, Protocol: 3, Algorithm: dns.AlgED25519, PublicKey: []byte("zsk")}

	// ZSKs are ignored entirely.
	store.TrackRefresh(".", []*dns.DNSKEYRecord{zsk})
	if len(store.All()) != 0 {
		t.Fatal("ZSK must not become a trust-anchor candidate")
	}

	// A pending candidate that disappears before its hold-down is dropped.
	store.TrackRefresh(".", []*dns.DNSKEYRecord{ksk})
	if state(ksk) != TAStateAddPending {
		t.Fatalf("state=%v", state(ksk))
	}
	store.TrackRefresh(".", nil)
	if len(store.All()) != 0 {
		t.Fatal("vanished AddPending candidate must be forgotten")
	}

	// Add -> Valid after hold-down; a steady-state refresh keeps it Valid.
	store.TrackRefresh(".", []*dns.DNSKEYRecord{ksk})
	now = now.Add(31 * day)
	store.TrackRefresh(".", []*dns.DNSKEYRecord{ksk})
	store.TrackRefresh(".", []*dns.DNSKEYRecord{ksk})
	if state(ksk) != TAStateValid {
		t.Fatalf("state=%v, want valid", state(ksk))
	}

	// Substitution at the same (tag, algorithm) restarts the hold-down.
	store.TrackRefresh(".", []*dns.DNSKEYRecord{substitute})
	if state(ksk) != TAStateAddPending || len(store.ValidAnchors()) != 0 {
		t.Fatalf("substitution: state=%v valid=%d", state(ksk), len(store.ValidAnchors()))
	}

	// Valid -> Missing -> Removed; reappearance after removal restarts at
	// AddPending rather than being trusted again immediately.
	now = now.Add(31 * day)
	store.TrackRefresh(".", []*dns.DNSKEYRecord{substitute})
	store.TrackRefresh(".", nil)
	if state(substitute) != TAStateMissing {
		t.Fatalf("state=%v, want missing", state(substitute))
	}
	now = now.Add(31 * day)
	store.TrackRefresh(".", nil)
	if state(substitute) != TAStateRemoved {
		t.Fatalf("state=%v, want removed", state(substitute))
	}
	store.TrackRefresh(".", []*dns.DNSKEYRecord{substitute})
	if state(substitute) != TAStateAddPending {
		t.Fatalf("reappearance after removal: state=%v, want add-pending", state(substitute))
	}

	// A key first seen already revoked is recorded as Revoked, never usable.
	revoked := makeKSK(t, []byte("fresh-but-revoked"), true)
	store.TrackRefresh("example.", []*dns.DNSKEYRecord{revoked})
	if state(revoked) != TAStateRevoked {
		t.Fatalf("state=%v, want revoked", state(revoked))
	}
	for _, c := range store.ValidAnchors() {
		if c.Owner == "example." {
			t.Fatal("revoked key reported as valid anchor")
		}
	}
}

func TestVerifyCov_CanonicalRDataNameTypes(t *testing.T) {
	name := func(s string) []byte { return encodeNameWire(s) }
	cat := func(parts ...[]byte) []byte {
		var out []byte
		for _, p := range parts {
			out = append(out, p...)
		}
		return out
	}

	cases := []struct {
		label string
		typ   uint16
		in    []byte
		want  []byte
	}{
		{"RP", typeRP, cat(name("Mbox.EX."), name("Txt.EX.")), cat(name("mbox.ex."), name("txt.ex."))},
		{"MINFO second name malformed", typeMINFO, cat(name("A.EX."), []byte{5, 'B'}), cat(name("A.EX."), []byte{5, 'B'})},
		{"PX", typePX, cat([]byte{0, 10}, name("Map.EX."), name("X400.EX.")), cat([]byte{0, 10}, name("map.ex."), name("x400.ex."))},
		{"PX short", typePX, []byte{0, 1}, []byte{0, 1}},
		{"NAPTR", dns.TypeNAPTR, cat([]byte{0, 1, 0, 2}, []byte{1, 'U'}, []byte{2, 'E', '2'}, []byte{0}, name("Repl.EX.")),
			cat([]byte{0, 1, 0, 2}, []byte{1, 'U'}, []byte{2, 'E', '2'}, []byte{0}, name("repl.ex."))},
		{"NAPTR truncated strings", dns.TypeNAPTR, []byte{0, 1, 0, 2, 1, 'U'}, []byte{0, 1, 0, 2, 1, 'U'}},
		{"NAPTR string overruns", dns.TypeNAPTR, []byte{0, 1, 0, 2, 0, 0, 9}, []byte{0, 1, 0, 2, 0, 0, 9}},
		{"SRV", dns.TypeSRV, cat([]byte{0, 1, 0, 2, 0, 3}, name("Target.EX.")), cat([]byte{0, 1, 0, 2, 0, 3}, name("target.ex."))},
		{"SRV bad target", dns.TypeSRV, []byte{0, 1, 0, 2, 0, 3, 9, 'X'}, []byte{0, 1, 0, 2, 0, 3, 9, 'X'}},
		{"MX", dns.TypeMX, cat([]byte{0, 5}, name("Mail.EX.")), cat([]byte{0, 5}, name("mail.ex."))},
		{"SOA bad rname keeps lowered mname", dns.TypeSOA, cat(name("NS.EX."), []byte{7, 'H'}), cat(name("ns.ex."), []byte{7, 'H'})},
		{"SOA", dns.TypeSOA, cat(name("NS.EX."), name("Host.EX."), make([]byte, 20)), cat(name("ns.ex."), name("host.ex."), make([]byte, 20))},
	}
	for _, tc := range cases {
		got := canonicalRData(tc.in, tc.typ)
		if string(got) != string(tc.want) {
			t.Errorf("%s: got %q want %q", tc.label, got, tc.want)
		}
	}
	// The input is never modified in place.
	in := cat(name("Mbox.EX."), name("Txt.EX."))
	_ = canonicalRData(in, typeRP)
	if string(in) != string(cat(name("Mbox.EX."), name("Txt.EX."))) {
		t.Fatal("canonicalRData mutated its input")
	}
}

func TestVerifyCov_ScanWireNameEnd(t *testing.T) {
	cases := []struct {
		in   []byte
		end  int
		okay bool
	}{
		{[]byte{0}, 1, true},
		{[]byte{1, 'a', 0, 9}, 3, true},
		{[]byte{1, 'a'}, 0, false},
		{[]byte{0xC0, 0}, 0, false},
		{[]byte{64}, 0, false},
		{[]byte{5, 'a', 'b'}, 0, false},
	}
	for _, tc := range cases {
		end, ok := scanWireNameEnd(tc.in, 0)
		if ok != tc.okay || (ok && end != tc.end) {
			t.Errorf("scanWireNameEnd(%v)=(%d,%v), want (%d,%v)", tc.in, end, ok, tc.end, tc.okay)
		}
	}
	if _, ok := lowercaseWireName([]byte{0}, 2); ok {
		t.Fatal("start beyond rdata must fail")
	}
	if _, ok := lowercaseWireName([]byte{0}, -1); ok {
		t.Fatal("negative start must fail")
	}
}

func TestVerifyCov_RSABigExponentRejections(t *testing.T) {
	e := new(big.Int).Lsh(big.NewInt(1), 32)
	e.Add(e, big.NewInt(1))
	n, d := genRSAKeyWithExponent(t, e)
	data := []byte("signed data")
	sig := signPKCS1v15Raw(n, d, crypto.SHA256, data)
	h := crypto.SHA256.New()
	h.Write(data)
	hashed := h.Sum(nil)

	if err := verifyRSABigExponent(n, e, crypto.SHA256, hashed, sig); err != nil {
		t.Fatalf("control: valid signature rejected: %v", err)
	}
	if err := verifyRSABigExponent(n, e, crypto.SHA384, hashed, sig); !errors.Is(err, errUnsupportedAlg) {
		t.Fatalf("hash without DigestInfo prefix: %v", err)
	}
	even := new(big.Int).Lsh(n, 1)
	if err := verifyRSABigExponent(even, e, crypto.SHA256, hashed, sig); !errors.Is(err, errInvalidRSAKey) {
		t.Fatalf("even modulus: %v", err)
	}
	if err := verifyRSABigExponent(big.NewInt(0), e, crypto.SHA256, hashed, sig); !errors.Is(err, errInvalidRSAKey) {
		t.Fatalf("zero modulus: %v", err)
	}
	// A signature representative >= n is outside [0, n-1] (RFC 8017 §5.2.2).
	tooBig := new(big.Int).Add(n, big.NewInt(1)).FillBytes(make([]byte, len(sig)))
	if err := verifyRSABigExponent(n, e, crypto.SHA256, hashed, tooBig); !errors.Is(err, errVerifyFailed) {
		t.Fatalf("s >= n: %v", err)
	}
}

func TestValidatorCov_Accessors(t *testing.T) {
	if MaxRRSIGVerifyAttempts() != 16 || MaxCryptoVerifyPerResponse() != 64 || MaxTrustChainDepth() != 40 {
		t.Fatal("exported limits changed")
	}
	v := NewValidator(&mockQuerier{responses: map[string]*dns.Message{}}, nil)
	if v.RolloverValidates() != 0 {
		t.Fatal("fresh validator has rollover count")
	}
	s1 := v.GetOrCreateNTAStore()
	if s1 == nil || v.GetOrCreateNTAStore() != s1 {
		t.Fatal("GetOrCreateNTAStore must be idempotent")
	}
}
