package dnssec

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	_ "crypto/sha256" // registers SHA-1 and SHA-256 with the crypto package
	_ "crypto/sha512" // registers SHA-384 and SHA-512 (RFC 6605 §2.1 needs SHA-384 for ECDSAP384)
	"encoding/binary"
	"errors"
	"math/big"
	"sort"
	"strings"

	"github.com/labyrinthdns/labyrinth/dns"
)

var (
	errInvalidRSAKey    = errors.New("dnssec: invalid RSA public key data")
	errInvalidECDSAKey  = errors.New("dnssec: invalid ECDSA public key data")
	errUnsupportedAlg   = errors.New("dnssec: unsupported algorithm")
	errVerifyFailed     = errors.New("dnssec: signature verification failed")
	errEmptyRRSet       = errors.New("dnssec: empty RRset")
	errNoSignature      = errors.New("dnssec: RRSIG has no signature data")
	errInvalidKeyLength = errors.New("dnssec: invalid key length")
	errMalformedLabels  = errors.New("dnssec: RRSIG Labels field exceeds owner label count (RFC 4034 §3.1.3)")
	errZoneKeyBitClear  = errors.New("dnssec: DNSKEY Zone Key bit (flag 0x0100) is clear — MUST NOT verify RRSIGs (RFC 4034 §2.1.1)")
)

// labelCountExcludingRoot returns the number of labels in name, excluding
// the implicit empty root label. Matches the semantics of RRSIG.Labels per
// RFC 4034 §3.1.3 ("the number of labels in the original RRSIG RR owner
// name, not counting the null label").
func labelCountExcludingRoot(name string) int {
	name = strings.TrimSuffix(name, ".")
	if name == "" {
		return 0
	}
	return strings.Count(name, ".") + 1
}

// VerifyRRSIG verifies an RRSIG signature over an RRset using a DNSKEY.
// It builds the signed data (RRSIG RDATA without signature + canonical RRset)
// and verifies the cryptographic signature according to the algorithm.
func VerifyRRSIG(rrset []dns.ResourceRecord, rrsig *dns.RRSIGRecord, dnskey *dns.DNSKEYRecord) error {
	if len(rrset) == 0 {
		return errEmptyRRSet
	}
	if len(rrsig.Signature) == 0 {
		return errNoSignature
	}

	// RFC 4034 §2.1.1 / RFC 6840 §5.6: a DNSKEY whose Zone Key flag (bit 7,
	// value 0x0100) is clear is not a zone-signing key and MUST NOT be used
	// to verify RRSIGs over RRsets. Such keys exist for SIG(0) and other
	// non-zone purposes; accepting one as a validator would let an attacker
	// who has a host's SIG(0) key forge zone signatures. Reject before any
	// crypto work — cheap gate that survives algorithm switches.
	if dnskey == nil || !dnskey.IsZoneKey() {
		return errZoneKeyBitClear
	}

	// RFC 4034 §3.1.3: "The value of the Labels field MUST be less than or
	// equal to the number of labels in the RRSIG owner name." A larger
	// Labels value is structurally malformed — there is no plausible
	// owner-name canonicalisation that would have produced it during
	// signing. Accepting it would also let an attacker probe the verifier
	// with crafted Labels values that drive `canonicalWildcardOwner` into
	// unexpected fallbacks. Reject the RRSIG outright; the validator's
	// outer loop will treat this as one signature failure and try the next
	// RRSIG (rollover-safe).
	for _, rr := range rrset {
		ownerLabels := uint8(labelCountExcludingRoot(rr.Name))
		if rrsig.Labels > ownerLabels {
			return errMalformedLabels
		}
	}

	// Build the signature input: RRSIG RDATA (without signature) + canonical RRset wire form.
	signedData := buildSignedData(rrset, rrsig)

	// Verify based on algorithm.
	switch rrsig.Algorithm {
	case dns.AlgRSASHA1, dns.AlgRSASHA256, dns.AlgRSASHA512:
		return verifyRSA(signedData, rrsig.Signature, dnskey.PublicKey, rrsig.Algorithm)
	case dns.AlgECDSAP256, dns.AlgECDSAP384:
		return verifyECDSA(signedData, rrsig.Signature, dnskey.PublicKey, rrsig.Algorithm)
	case dns.AlgED25519:
		return verifyED25519(signedData, rrsig.Signature, dnskey.PublicKey)
	default:
		// Ed448 (algorithm 16) lands here on purpose — see the AlgED448
		// comment in dns/dnssec_algorithms.go. RFC 6840 §5.2: a zone signed
		// only with algorithms the validator does not implement is
		// Insecure, not Bogus, and the caller maps errUnsupportedAlg to
		// exactly that.
		return errUnsupportedAlg
	}
}

// buildSignedData constructs the data that is signed by an RRSIG:
// RRSIG RDATA fields (without the signature) followed by the canonical RRset wire form.
func buildSignedData(rrset []dns.ResourceRecord, rrsig *dns.RRSIGRecord) []byte {
	var buf []byte

	// RRSIG fixed fields: type_covered(2) + algorithm(1) + labels(1) + orig_ttl(4) +
	// expiration(4) + inception(4) + key_tag(2) = 18 bytes
	fixed := make([]byte, 18)
	binary.BigEndian.PutUint16(fixed[0:2], rrsig.TypeCovered)
	fixed[2] = rrsig.Algorithm
	fixed[3] = rrsig.Labels
	binary.BigEndian.PutUint32(fixed[4:8], rrsig.OrigTTL)
	binary.BigEndian.PutUint32(fixed[8:12], rrsig.Expiration)
	binary.BigEndian.PutUint32(fixed[12:16], rrsig.Inception)
	binary.BigEndian.PutUint16(fixed[16:18], rrsig.KeyTag)
	buf = append(buf, fixed...)

	// Signer name in canonical (lowercase) wire format.
	buf = append(buf, canonicalNameWire(rrsig.SignerName)...)

	// Canonical RRset wire form.
	buf = append(buf, canonicalRRSetWire(rrset, rrsig)...)

	return buf
}

// canonicalRRSetWire builds the canonical wire form of an RRset for RRSIG verification.
// Each RR is encoded as: name(wire, lowercase) + type(2) + class(2) + origTTL(4) + rdlength(2) + rdata.
// RRs are sorted by their RDATA in canonical order.
func canonicalRRSetWire(rrset []dns.ResourceRecord, rrsig *dns.RRSIGRecord) []byte {
	type rrWire struct {
		data    []byte // full canonical RR wire form (owner+type+class+ttl+rdlen+rdata)
		sortKey []byte // canonical RDATA only — the RFC 4034 §6.3 ordering key
	}

	wires := make([]rrWire, 0, len(rrset))

	for _, rr := range rrset {
		// Skip records that do not match the type covered by the RRSIG.
		if rr.Type != rrsig.TypeCovered {
			continue
		}

		var buf []byte

		// Owner name in canonical (lowercase) wire format.
		//
		// RFC 4035 §5.3.2 wildcard reconstruction: if the RR was synthesized
		// from a wildcard, the RDATA was signed under the wildcard owner
		// "*.<closest_encloser>", not the queried name appearing in `rr.Name`.
		// We detect this by comparing the number of labels in rr.Name (root
		// excluded) against rrsig.Labels — the count of labels that were in
		// the originally-signed owner. A larger rr.Name means wildcard
		// expansion; we must reconstruct "*." + (the last rrsig.Labels labels)
		// before encoding, or every wildcard-served answer comes out Bogus.
		ownerForCanonical := canonicalWildcardOwner(rr.Name, rrsig.Labels)
		buf = append(buf, canonicalNameWire(ownerForCanonical)...)

		// RDATA in canonical form. For the RR types listed in RFC 4034 §6.2
		// item 3 as corrected by RFC 6840 §5.1 (CNAME, NS, PTR, DNAME, MX,
		// SOA, SRV — but NOT RRSIG/NSEC), any embedded domain names in RDATA
		// must be lowercased before signing/verifying. Auth servers that emit
		// uppercase in wire responses (or upstreams that don't normalize)
		// would otherwise turn every CNAME hop into a false Bogus. ASCII
		// lowercasing preserves byte length, so the signed RDLENGTH does not
		// change.
		canonRData := canonicalRData(rr.RData, rrsig.TypeCovered)

		// Type, class, original TTL (from RRSIG, not the RR), and RDATA length.
		header := make([]byte, 10)
		binary.BigEndian.PutUint16(header[0:2], rr.Type)
		binary.BigEndian.PutUint16(header[2:4], rr.Class)
		binary.BigEndian.PutUint32(header[4:8], rrsig.OrigTTL)
		binary.BigEndian.PutUint16(header[8:10], uint16(len(canonRData)))
		buf = append(buf, header...)

		buf = append(buf, canonRData...)

		wires = append(wires, rrWire{data: buf, sortKey: canonRData})
	}

	// RFC 4034 §6.3 "Canonical RR Ordering within an RRset": RRs sharing owner
	// name, class, and type are sorted "by treating the RDATA portion of the
	// canonical form of each RR as a left-justified unsigned octet sequence in
	// which the absence of an octet sorts before a zero octet." The sort key is
	// therefore the canonical RDATA ALONE — not the full RR wire form. Owner,
	// type, and class are constant across the RRset (harmless if included), but
	// the 2-byte RDLENGTH is NOT part of RDATA: prefixing it makes every shorter
	// RDATA sort before a longer one regardless of content, which reorders sets
	// such as CAA or MX and yields a false Bogus. bytes.Compare already gives
	// the "absence sorts before a zero octet" semantics (a prefix sorts before
	// the longer sequence).
	sort.Slice(wires, func(i, j int) bool {
		return bytes.Compare(wires[i].sortKey, wires[j].sortKey) < 0
	})

	var result []byte
	for _, w := range wires {
		result = append(result, w.data...)
	}
	return result
}

// canonicalRData returns the RDATA bytes a signer would have used as input
// to the signature, applying RFC 4034 §6.2 item 3 as corrected by RFC 6840
// §5.1: domain names embedded in the RDATA of certain RR types are lowercased.
// RRSIG and NSEC are explicitly excluded (RFC 6840 §5.1) — their RDATA names
// are used in original case. For types not in the list the RDATA is returned
// unchanged.
//
// The transformation only touches the bytes that constitute label payload —
// label length octets, numeric fields, signatures, and bitmaps are left
// alone. Length is preserved so the surrounding RDLENGTH stays correct.
func canonicalRData(rdata []byte, rrtype uint16) []byte {
	switch rrtype {
	case dns.TypeCNAME, dns.TypeNS, dns.TypePTR, dns.TypeDNAME,
		typeMD, typeMF, typeMB, typeMG, typeMR:
		out, ok := lowercaseWireName(rdata, 0)
		if !ok {
			return rdata
		}
		return out
	case typeRP, typeMINFO:
		// Two consecutive names (RP: mbox, txt; MINFO: rmailbx, emailbx).
		return lowercaseWireNames(rdata, 0, 2)
	case typePX:
		// 2-byte preference then MAP822 and MAPX400.
		if len(rdata) < 3 {
			return rdata
		}
		return lowercaseWireNames(rdata, 2, 2)
	case dns.TypeNAPTR:
		// Order(2) + preference(2) + flags, services, regexp character-strings,
		// then the replacement name.
		i := 4
		for n := 0; n < 3; n++ {
			if i >= len(rdata) {
				return rdata
			}
			i += 1 + int(rdata[i])
		}
		if i > len(rdata) {
			return rdata
		}
		return lowercaseWireNames(rdata, i, 1)
	case dns.TypeMX, typeAFSDB, typeRT, typeKX:
		// 2-byte preference (AFSDB: subtype) then a name.
		if len(rdata) < 3 {
			return rdata
		}
		out, ok := lowercaseWireName(rdata, 2)
		if !ok {
			return rdata
		}
		return out
	case dns.TypeSRV:
		// 6-byte fixed header (priority, weight, port) then target name.
		if len(rdata) < 7 {
			return rdata
		}
		out, ok := lowercaseWireName(rdata, 6)
		if !ok {
			return rdata
		}
		return out
	case dns.TypeSOA:
		// MNAME then RNAME then 20 bytes of serial/refresh/retry/expire/minimum.
		out, ok := lowercaseWireName(rdata, 0)
		if !ok {
			return rdata
		}
		// Find the end of MNAME to know where RNAME starts.
		// out was just validated by lowercaseWireName.
		mnameEnd, _ := scanWireNameEnd(out, 0)
		out2, ok := lowercaseWireName(out, mnameEnd)
		if !ok {
			return out
		}
		return out2
	}
	// RFC 6840 §5.1 "Errors in Canonical Form Type Code List": RFC 4034 §6.2
	// erroneously included RRSIG and NSEC among the types whose embedded RDATA
	// names are downcased for canonical form. They MUST NOT be. The NSEC Next
	// Domain Name is a copy of the next owner name and is used on the wire in
	// its ORIGINAL case; downcasing it (e.g. turning a real
	// "_DMARC.example.org." next-domain into "_dmarc.example.org.") corrupts
	// the canonical form and makes the RRSIG over the NSEC fail to verify —
	// a false Bogus for every signed NSEC zone whose chain contains a
	// mixed-case owner name (the very common `_DMARC` TXT-policy label, mixed-
	// case service labels, etc.). The RRSIG Signer Name is likewise left
	// untouched (RRSIG RRsets are not themselves validated, but the rule is
	// the same). Both fall through here and return their RDATA unchanged.
	return rdata
}

// RFC 4034 §6.2 item 3 types without a constant in package dns.
const (
	typeMD    uint16 = 3
	typeMF    uint16 = 4
	typeMB    uint16 = 7
	typeMG    uint16 = 8
	typeMR    uint16 = 9
	typeMINFO uint16 = 14
	typeRP    uint16 = 17
	typeAFSDB uint16 = 18
	typeRT    uint16 = 21
	typePX    uint16 = 26
	typeKX    uint16 = 36
)

// lowercaseWireNames lowercases `count` consecutive wire names starting at
// `start`, returning rdata unchanged if any of them is malformed.
func lowercaseWireNames(rdata []byte, start, count int) []byte {
	out := rdata
	for n := 0; n < count; n++ {
		lowered, ok := lowercaseWireName(out, start)
		if !ok {
			return rdata
		}
		end, _ := scanWireNameEnd(lowered, start) // validated just above
		out, start = lowered, end
	}
	return out
}

// lowercaseWireName returns a copy of rdata in which the wire-format domain
// name starting at `start` has its label payload bytes lowercased. Length
// octets, root terminator, and all bytes outside the name are left untouched.
// Returns (out, false) if the bytes do not look like a valid wire name —
// the caller falls back to the original RDATA in that case rather than
// risking a corrupt canonical form.
func lowercaseWireName(rdata []byte, start int) ([]byte, bool) {
	if start < 0 || start > len(rdata) {
		return nil, false
	}
	out := make([]byte, len(rdata))
	copy(out, rdata)

	i := start
	for {
		if i >= len(out) {
			return nil, false
		}
		l := int(out[i])
		// Compression pointers must not appear in canonical (uncompressed)
		// form. If we see one, refuse — the caller falls back.
		if l&0xC0 != 0 {
			return nil, false
		}
		if l == 0 {
			return out, true
		}
		if l > 63 || i+1+l > len(out) {
			return nil, false
		}
		for j := i + 1; j < i+1+l; j++ {
			c := out[j]
			if c >= 'A' && c <= 'Z' {
				out[j] = c + ('a' - 'A')
			}
		}
		i += 1 + l
	}
}

// scanWireNameEnd returns the byte offset immediately after the root
// terminator of the wire name that starts at `start`. (out, false) on
// malformed input.
func scanWireNameEnd(rdata []byte, start int) (int, bool) {
	i := start
	for {
		if i >= len(rdata) {
			return 0, false
		}
		l := int(rdata[i])
		if l&0xC0 != 0 {
			return 0, false
		}
		if l == 0 {
			return i + 1, true
		}
		if l > 63 || i+1+l > len(rdata) {
			return 0, false
		}
		i += 1 + l
	}
}

// canonicalWildcardOwner returns the owner name to use when canonicalising
// an RRset for RRSIG verification. Per RFC 4035 §5.3.2, when an answer was
// synthesised from a wildcard the signed owner is "*.<closest_encloser>",
// not the queried name. The RRSIG's Labels field records how many labels
// the originally-signed owner contained (root excluded, wildcard label not
// counted). If the RR's owner has strictly more labels than that, the RR
// is a wildcard expansion and must be canonicalised under "*." + last
// signedLabels labels of the owner. Otherwise the RR's owner is used as-is.
func canonicalWildcardOwner(rrName string, signedLabels uint8) string {
	// Labels == 0 means the RRSIG was made over the root zone apex; the
	// concept of "wildcard expansion" does not apply and the RR is used
	// verbatim. This also keeps tests that leave RRSIG.Labels zero-valued
	// behaving as before the fix.
	if signedLabels == 0 {
		return rrName
	}
	trimmed := strings.TrimSuffix(rrName, ".")
	if trimmed == "" {
		return rrName
	}
	labels := strings.Split(trimmed, ".")
	// labels excludes the empty root label, matching RRSIG.Labels semantics.
	if uint8(len(labels)) <= signedLabels {
		return rrName
	}
	tail := labels[len(labels)-int(signedLabels):]
	return "*." + strings.Join(tail, ".")
}

// canonicalNameWire encodes a domain name as lowercase uncompressed DNS wire format.
// For example, "Example.COM." becomes [7]example[3]com[0].
func canonicalNameWire(name string) []byte {
	// Normalize: remove trailing dot, lowercase.
	name = strings.TrimSuffix(name, ".")
	name = strings.ToLower(name)

	if name == "" {
		return []byte{0x00}
	}

	labels := strings.Split(name, ".")
	var buf []byte
	for _, label := range labels {
		buf = append(buf, byte(len(label)))
		buf = append(buf, []byte(label)...)
	}
	buf = append(buf, 0x00)
	return buf
}

// hashForAlgorithm returns the crypto.Hash to use for a given DNSSEC algorithm.
//
// RFC 6605 §2 fixes the algorithm/hash pairing strictly:
//   - Algorithm 13 (ECDSA P-256) MUST use SHA-256.
//   - Algorithm 14 (ECDSA P-384) MUST use SHA-384 — NOT SHA-512.
//
// Previously this function grouped ECDSAP384 with RSASHA512 under SHA-512,
// which made every signed zone published with algorithm 14 (e.g. fedoraproject.org)
// fail crypto verification and come back Bogus. The fix gives ECDSAP384 its
// own case mapped to SHA-384.
func hashForAlgorithm(algorithm uint8) (crypto.Hash, error) {
	switch algorithm {
	case dns.AlgRSASHA1:
		return crypto.SHA1, nil
	case dns.AlgRSASHA256, dns.AlgECDSAP256:
		return crypto.SHA256, nil
	case dns.AlgECDSAP384:
		return crypto.SHA384, nil
	case dns.AlgRSASHA512:
		return crypto.SHA512, nil
	case dns.AlgED25519:
		// ED25519 does its own hashing internally.
		return 0, nil
	default:
		return 0, errUnsupportedAlg
	}
}

// maxRSAExponentBits caps the public exponent accepted from a DNSKEY.
// RFC 3110 allows up to 4096 bits, but a huge exponent turns every verify
// into a private-key-cost modexp. 64 bits matches OpenSSL's
// OPENSSL_RSA_MAX_PUBEXP_BITS, so anything Unbound/BIND validate passes.
const maxRSAExponentBits = 64

// parseRSAKeyParts parses an RSA public key from DNSKEY wire format (RFC 3110).
// Format: exponent length (1 or 3 bytes) + exponent + modulus.
func parseRSAKeyParts(keyData []byte) (n, e *big.Int, err error) {
	if len(keyData) < 3 {
		return nil, nil, errInvalidRSAKey
	}

	var expLen int
	var offset int

	// If the first byte is zero, the next two bytes contain the exponent length.
	if keyData[0] == 0 {
		if len(keyData) < 4 {
			return nil, nil, errInvalidRSAKey
		}
		expLen = int(binary.BigEndian.Uint16(keyData[1:3]))
		offset = 3
	} else {
		expLen = int(keyData[0])
		offset = 1
	}

	if offset+expLen >= len(keyData) {
		return nil, nil, errInvalidRSAKey
	}

	expBytes := keyData[offset : offset+expLen]
	modBytes := keyData[offset+expLen:] // guaranteed non-empty by check above

	// Parse exponent as big-endian integer.
	e = new(big.Int).SetBytes(expBytes)
	if e.Cmp(big.NewInt(2)) < 0 || e.BitLen() > maxRSAExponentBits {
		return nil, nil, errInvalidRSAKey
	}

	return new(big.Int).SetBytes(modBytes), e, nil
}

// parseECDSAPublicKey parses an ECDSA public key from DNSKEY wire format.
// The key data contains raw x and y coordinates concatenated (no 0x04 prefix).
//
// ecdsa.ParseUncompressedPublicKey is used rather than building the
// ecdsa.PublicKey by hand: it performs the on-curve validation that the
// explicit elliptic.Curve.IsOnCurve call used to do, without reading the
// deprecated ecdsa.PublicKey.X/Y fields. The coordinate length is checked
// against the algorithm first, so the curve ParseUncompressedPublicKey infers
// from the point size is necessarily the one this algorithm mandates.
func parseECDSAPublicKey(keyData []byte, algorithm uint8) (*ecdsa.PublicKey, error) {
	var curve elliptic.Curve
	var coordLen int

	switch algorithm {
	case dns.AlgECDSAP256:
		curve = elliptic.P256()
		coordLen = 32
	case dns.AlgECDSAP384:
		curve = elliptic.P384()
		coordLen = 48
	default:
		return nil, errUnsupportedAlg
	}

	if len(keyData) != coordLen*2 {
		return nil, errInvalidECDSAKey
	}

	// SEC1 uncompressed form: a 0x04 tag followed by the same x||y bytes the
	// DNSKEY carries. ParseUncompressedPublicKey performs the on-curve check
	// the explicit IsOnCurve call used to do.
	uncompressed := make([]byte, 0, 1+len(keyData))
	uncompressed = append(uncompressed, 4)
	uncompressed = append(uncompressed, keyData...)

	key, err := ecdsa.ParseUncompressedPublicKey(curve, uncompressed)
	if err != nil {
		return nil, errInvalidECDSAKey
	}
	return key, nil
}

// verifyRSA verifies an RSA-based DNSSEC signature (algorithms 5, 8, 10).
func verifyRSA(signedData, signature, keyData []byte, algorithm uint8) error {
	n, e, err := parseRSAKeyParts(keyData)
	if err != nil {
		return err
	}

	hashAlg, err := hashForAlgorithm(algorithm)
	if err != nil {
		return err
	}

	hasher := hashAlg.New()
	hasher.Write(signedData)
	hashed := hasher.Sum(nil)

	// Go's crypto/rsa refuses E > 2^31-1. Live zones publish such keys
	// (nic.istanbul / cdns.net ZSKs use E = 2^32+1); rejecting them made
	// whole zones Bogus and engaged public-resolver fallback.
	if e.BitLen() > 31 {
		return verifyRSABigExponent(n, e, hashAlg, hashed, signature)
	}

	pubKey := &rsa.PublicKey{N: n, E: int(e.Int64())}
	if err := rsa.VerifyPKCS1v15(pubKey, hashAlg, hashed, signature); err != nil {
		return errVerifyFailed
	}
	return nil
}

// rsaDigestInfoPrefix holds the DER DigestInfo prefixes (RFC 8017 §9.2)
// for the hashes used by DNSSEC RSA algorithms.
var rsaDigestInfoPrefix = map[crypto.Hash][]byte{
	crypto.SHA1:   {0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14},
	crypto.SHA256: {0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20},
	crypto.SHA512: {0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40},
}

// verifyRSABigExponent performs RSASSA-PKCS1-v1_5 verification (RFC 8017
// §8.2.2) with math/big for exponents crypto/rsa will not accept. All
// inputs are public, so constant-time arithmetic is not required.
func verifyRSABigExponent(n, e *big.Int, hashAlg crypto.Hash, hashed, signature []byte) error {
	prefix, ok := rsaDigestInfoPrefix[hashAlg]
	if !ok {
		return errUnsupportedAlg
	}
	if n.Sign() <= 0 || n.Bit(0) == 0 {
		return errInvalidRSAKey
	}
	k := (n.BitLen() + 7) / 8
	tLen := len(prefix) + len(hashed)
	if len(signature) != k || k < tLen+11 {
		return errVerifyFailed
	}

	s := new(big.Int).SetBytes(signature)
	if s.Cmp(n) >= 0 {
		return errVerifyFailed
	}
	em := new(big.Int).Exp(s, e, n).FillBytes(make([]byte, k))

	// EM = 0x00 || 0x01 || PS (0xff...) || 0x00 || DigestInfo || H
	want := make([]byte, k)
	want[1] = 0x01
	for i := 2; i < k-tLen-1; i++ {
		want[i] = 0xff
	}
	copy(want[k-tLen:], prefix)
	copy(want[k-len(hashed):], hashed)
	if !bytes.Equal(em, want) {
		return errVerifyFailed
	}
	return nil
}

// verifyECDSA verifies an ECDSA-based DNSSEC signature (algorithms 13, 14).
// The signature format is r || s, each encoded as a fixed-size big-endian integer.
func verifyECDSA(signedData, signature, keyData []byte, algorithm uint8) error {
	pubKey, err := parseECDSAPublicKey(keyData, algorithm)
	if err != nil {
		return err
	}

	// hashForAlgorithm is guaranteed to succeed here because
	// parseECDSAPublicKey already rejected unsupported algorithms.
	hashAlg, _ := hashForAlgorithm(algorithm)

	var coordLen int
	if algorithm == dns.AlgECDSAP384 {
		coordLen = 48
	} else {
		coordLen = 32 // AlgECDSAP256
	}

	if len(signature) != coordLen*2 {
		return errVerifyFailed
	}

	r := new(big.Int).SetBytes(signature[:coordLen])
	s := new(big.Int).SetBytes(signature[coordLen:])

	hasher := hashAlg.New()
	hasher.Write(signedData)
	hashed := hasher.Sum(nil)

	if !ecdsa.Verify(pubKey, hashed, r, s) {
		return errVerifyFailed
	}
	return nil
}

// verifyED25519 verifies an Ed25519 DNSSEC signature (algorithm 15).
// The public key is the raw 32-byte key; the signature is 64 bytes.
func verifyED25519(signedData, signature, keyData []byte) error {
	if len(keyData) != ed25519.PublicKeySize {
		return errInvalidKeyLength
	}
	if len(signature) != ed25519.SignatureSize {
		return errVerifyFailed
	}

	pubKey := ed25519.PublicKey(keyData)
	if !ed25519.Verify(pubKey, signedData, signature) {
		return errVerifyFailed
	}
	return nil
}
