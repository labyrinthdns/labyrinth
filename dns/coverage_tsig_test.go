package dns

import (
	"encoding/binary"
	"errors"
	"testing"
	"time"
)

// Edge cases of the TSIG implementation not pinned by rfc8945_tsig_test.go:
// defaults, malformed TSIG RDATA and message framing, and the stream API's
// error paths.

func TestTSIGCov_DefaultAlgorithmAndFudge(t *testing.T) {
	key := TSIGKey{Name: "k.example", Secret: []byte("secret-secret")}
	if got := key.algorithm(); got != DefaultTSIGAlgorithm {
		t.Fatalf("algorithm()=%q, want default %q", got, DefaultTSIGAlgorithm)
	}
	now := time.Unix(1_700_000_000, 0)
	signed, mac, err := TSIGSign(tsigTestMessage(t), key, now, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(mac) != 32 {
		t.Fatalf("default algorithm should be HMAC-SHA256 (32-byte MAC), got %d", len(mac))
	}
	// Verifying with the algorithm spelled differently (case, trailing dot)
	// must still succeed: algorithm names are domain names.
	vkey := key
	vkey.Algorithm = "HMAC-SHA256."
	rec, _, err := TSIGVerify(signed, tsigKeyring(vkey), nil, now)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if rec.Fudge != DefaultTSIGFudge {
		t.Fatalf("fudge 0 should become default %d, got %d", DefaultTSIGFudge, rec.Fudge)
	}
}

func TestTSIGCov_SignRejectsShortAndUnknownAlgorithm(t *testing.T) {
	key := tsigTestKey()
	now := time.Unix(1_700_000_000, 0)
	if _, _, err := TSIGSign(make([]byte, 11), key, now, 0, nil); !errors.Is(err, ErrTSIGMalformed) {
		t.Fatalf("short msg: err=%v", err)
	}
	if _, _, err := TSIGSignStream(make([]byte, 11), key, now, 0, nil); !errors.Is(err, ErrTSIGMalformed) {
		t.Fatalf("stream short msg: err=%v", err)
	}
	bad := key
	bad.Algorithm = "hmac-md5.sig-alg.reg.int"
	if _, _, err := TSIGSign(tsigTestMessage(t), bad, now, 0, nil); !errors.Is(err, ErrTSIGBadAlgorithm) {
		t.Fatalf("md5 sign: err=%v", err)
	}
	if _, _, err := TSIGSignStream(tsigTestMessage(t), bad, now, 0, nil); !errors.Is(err, ErrTSIGBadAlgorithm) {
		t.Fatalf("md5 stream sign: err=%v", err)
	}
}

func TestTSIGCov_StreamDefaultFudgeAndErrors(t *testing.T) {
	key := tsigTestKey()
	now := time.Unix(1_700_000_000, 0)
	prior := []byte("0123456789abcdef0123456789abcdef")
	signed, mac, err := TSIGSignStream(tsigTestMessage(t), key, now, 0, prior)
	if err != nil {
		t.Fatal(err)
	}
	rec, got, err := TSIGVerifyStream(signed, key, prior, now)
	if err != nil {
		t.Fatalf("verify stream: %v", err)
	}
	if rec.Fudge != DefaultTSIGFudge || string(got) != string(mac) {
		t.Fatalf("fudge=%d mac match=%v", rec.Fudge, string(got) == string(mac))
	}
	// Valid MAC but outside the fudge window.
	if _, _, err := TSIGVerifyStream(signed, key, prior, now.Add(time.Hour)); !errors.Is(err, ErrTSIGBadTime) {
		t.Fatalf("late stream verify: err=%v", err)
	}
	// Unsigned message.
	if _, _, err := TSIGVerifyStream(tsigTestMessage(t), key, prior, now); !errors.Is(err, ErrTSIGNotSigned) {
		t.Fatalf("unsigned stream verify: err=%v", err)
	}
	// Record algorithm unknown to us is rejected before MAC computation.
	forged := tsigForgeStream(tsigTestMessage(t), TSIGKey{Name: key.Name, Algorithm: "hmac-md5"}, now, make([]byte, 16))
	if _, _, err := TSIGVerifyStream(forged, key, prior, now); !errors.Is(err, ErrTSIGBadAlgorithm) {
		t.Fatalf("md5 stream verify: err=%v", err)
	}
}

func TestTSIGCov_MACLongerThanDigestIsMalformed(t *testing.T) {
	key := tsigTestKey()
	now := time.Unix(1_700_000_000, 0)
	forged := tsigForgeStream(tsigTestMessage(t), key, now, make([]byte, 33))
	if _, _, err := TSIGVerify(forged, tsigKeyring(key), nil, now); !errors.Is(err, ErrTSIGMalformed) {
		t.Fatalf("33-byte MAC on SHA-256: err=%v, want ErrTSIGMalformed", err)
	}
}

func TestTSIGCov_SHA1TruncationFloorIsTenOctets(t *testing.T) {
	// For HMAC-SHA1 half the digest (10) equals the absolute floor (10), so
	// the reported minimum is 10 either way; a 9-octet MAC must be BADTRUNC.
	key := TSIGKey{Name: "k.example", Algorithm: TSIGHMACSHA1, Secret: []byte("s")}
	now := time.Unix(1_700_000_000, 0)
	forged := tsigForgeStream(tsigTestMessage(t), key, now, make([]byte, 9))
	_, _, err := TSIGVerify(forged, tsigKeyring(key), nil, now)
	if !errors.Is(err, ErrTSIGBadTrunc) {
		t.Fatalf("err=%v, want BADTRUNC", err)
	}
	if maxInt(10, 10) != 10 || maxInt(3, 10) != 10 || maxInt(16, 10) != 16 {
		t.Fatal("maxInt wrong")
	}
}

func TestTSIGCov_WithinFudgePreEpochClock(t *testing.T) {
	if withinFudge(0, 300, time.Unix(-1, 0)) {
		t.Fatal("a clock before the epoch must never be within the fudge window")
	}
	if !withinFudge(100, 300, time.Unix(0, 0)) {
		t.Fatal("future signature within fudge must pass")
	}
	if withinFudge(1000, 300, time.Unix(0, 0)) {
		t.Fatal("future signature beyond fudge must fail")
	}
}

// rawMsg builds a header with the given section counts followed by body.
func tsigRawMsg(qd, an, ns, ar uint16, body []byte) []byte {
	h := make([]byte, 12)
	binary.BigEndian.PutUint16(h[0:2], 0x1234)
	binary.BigEndian.PutUint16(h[4:6], qd)
	binary.BigEndian.PutUint16(h[6:8], an)
	binary.BigEndian.PutUint16(h[8:10], ns)
	binary.BigEndian.PutUint16(h[10:12], ar)
	return append(h, body...)
}

func TestTSIGCov_ExtractFramingErrors(t *testing.T) {
	keyring := tsigKeyring(tsigTestKey())
	now := time.Unix(1_700_000_000, 0)

	rrHdr := func(typ, class uint16, ttl uint32, rdlen uint16) []byte {
		b := make([]byte, 10)
		binary.BigEndian.PutUint16(b[0:2], typ)
		binary.BigEndian.PutUint16(b[2:4], class)
		binary.BigEndian.PutUint32(b[4:8], ttl)
		binary.BigEndian.PutUint16(b[8:10], rdlen)
		return b
	}

	cases := []struct {
		name string
		msg  []byte
		want error
	}{
		{"short header", make([]byte, 5), ErrTSIGMalformed},
		{"arcount zero", tsigRawMsg(0, 0, 0, 0, nil), ErrTSIGNotSigned},
		{"question name truncated", tsigRawMsg(1, 0, 0, 1, []byte{3, 'a'}), ErrTSIGMalformed},
		{"question fixed fields truncated", tsigRawMsg(1, 0, 0, 1, []byte{0, 0, 1}), ErrTSIGMalformed},
		{"rr name truncated", tsigRawMsg(0, 0, 0, 1, []byte{5, 'a'}), ErrTSIGMalformed},
		{"rr header truncated", tsigRawMsg(0, 0, 0, 1, []byte{0, 0, 250, 0}), ErrTSIGMalformed},
		{"rdata past end", tsigRawMsg(0, 0, 0, 1, append([]byte{0}, rrHdr(TypeTSIG, 255, 0, 40)...)), ErrTSIGMalformed},
		{"additional without TSIG", tsigRawMsg(0, 0, 0, 1, append([]byte{0}, rrHdr(TypeOPT, 1232, 0, 0)...)), ErrTSIGNotSigned},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := TSIGVerify(tc.msg, keyring, nil, now); !errors.Is(err, tc.want) {
				t.Fatalf("err=%v, want %v", err, tc.want)
			}
		})
	}
}

func TestTSIGCov_MalformedRData(t *testing.T) {
	key := tsigTestKey()
	keyring := tsigKeyring(key)
	now := time.Unix(1_700_000_000, 0)
	base := tsigTestMessage(t)

	alg := BuildPlainName(TSIGHMACSHA256)
	fixed := func(macSize uint16) []byte {
		b := make([]byte, 10)
		binary.BigEndian.PutUint16(b[6:8], 300)
		binary.BigEndian.PutUint16(b[8:10], macSize)
		return b
	}
	cat := func(parts ...[]byte) []byte {
		var out []byte
		for _, p := range parts {
			out = append(out, p...)
		}
		return out
	}

	cases := []struct {
		name  string
		rdata []byte
	}{
		{"algorithm name truncated", []byte{9, 'h', 'm'}},
		{"fixed fields truncated", cat(alg, []byte{0, 0, 0})},
		{"MAC size beyond rdata", cat(alg, fixed(32), make([]byte, 10))},
		{"other data beyond rdata", cat(alg, fixed(0), []byte{0, 0, 0, 0, 0, 9})},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			msg := appendTSIGRR(base, key.Name, tc.rdata)
			if _, _, err := TSIGVerify(msg, keyring, nil, now); !errors.Is(err, ErrTSIGMalformed) {
				t.Fatalf("err=%v, want ErrTSIGMalformed", err)
			}
		})
	}

	// Direct check of the defensive bound in parseTSIGRData.
	if _, err := parseTSIGRData([]byte{0, 0}, 0, 10); !errors.Is(err, ErrTSIGMalformed) {
		t.Fatalf("rdata end beyond message: err=%v", err)
	}
}

func TestTSIGKeyValidate(t *testing.T) {
	for _, alg := range []string{"", TSIGHMACSHA256, "HMAC-SHA512.", TSIGHMACSHA1} {
		if err := (TSIGKey{Algorithm: alg}).Validate(); err != nil {
			t.Errorf("%q rejected: %v", alg, err)
		}
	}
	if err := (TSIGKey{Algorithm: "hmac-md5"}).Validate(); !errors.Is(err, ErrTSIGBadAlgorithm) {
		t.Errorf("hmac-md5: %v", err)
	}
}
