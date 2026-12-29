package dns

import (
	"bytes"
	"errors"
	"net"
	"strings"
	"testing"
)

func covPackQuery(t *testing.T, additional ...ResourceRecord) []byte {
	t.Helper()
	msg := &Message{
		Header:     Header{ID: 0x4242, Flags: NewFlagBuilder().SetQR(true).SetRD(true).SetRA(true).Build()},
		Questions:  []Question{{Name: "example.com", Type: TypeA, Class: ClassIN}},
		Additional: additional,
	}
	packed, err := Pack(msg, make([]byte, 4096))
	if err != nil {
		t.Fatal(err)
	}
	return append([]byte(nil), packed...)
}

func covOptions(t *testing.T, wire []byte) (*Message, []EDNSOption) {
	t.Helper()
	m, err := Unpack(wire)
	if err != nil {
		t.Fatalf("unpack: %v", err)
	}
	if m.EDNS0 == nil {
		t.Fatal("no OPT in response")
	}
	return m, m.EDNS0.Options
}

func TestEDNSCov_SimpleBuilders(t *testing.T) {
	if p := BuildPaddingOption(-5); p.Code != EDNSOptionCodePadding || len(p.Data) != 0 {
		t.Fatalf("negative padding: %+v", p)
	}
	if p := BuildPaddingOption(7); len(p.Data) != 7 || !bytes.Equal(p.Data, make([]byte, 7)) {
		t.Fatalf("padding 7: %+v", p)
	}
	src := []uint8{1, 2}
	dhu := BuildDHUOption(src)
	n3u := BuildN3UOption([]uint8{1})
	src[0] = 99 // must have been copied
	if dhu.Code != EDNSOptionCodeDHU || !bytes.Equal(dhu.Data, []byte{1, 2}) {
		t.Fatalf("DHU: %+v", dhu)
	}
	if n3u.Code != EDNSOptionCodeN3U || !bytes.Equal(n3u.Data, []byte{1}) {
		t.Fatalf("N3U: %+v", n3u)
	}
}

func TestEDNSCov_NSIDOption(t *testing.T) {
	if HasNSIDOption(nil) {
		t.Fatal("nil EDNS has no NSID")
	}
	if HasNSIDOption(&EDNS0{Options: []EDNSOption{{Code: EDNSOptionCodePadding}}}) {
		t.Fatal("padding is not NSID")
	}
	if !HasNSIDOption(&EDNS0{Options: []EDNSOption{{Code: EDNSOptionCodePadding}, {Code: EDNSOptionCodeNSID}}}) {
		t.Fatal("NSID not detected")
	}
	id := []byte("site-a")
	o := BuildNSIDOption(id)
	id[0] = 'X'
	if o.Code != EDNSOptionCodeNSID || string(o.Data) != "site-a" {
		t.Fatalf("NSID option: %+v", o)
	}
	long := bytes.Repeat([]byte("n"), MaxNSIDLength+10)
	if got := BuildNSIDOption(long); len(got.Data) != MaxNSIDLength {
		t.Fatalf("NSID not truncated: %d", len(got.Data))
	}
}

func TestEDNSCov_AddNSIDToRawResponse(t *testing.T) {
	t.Run("empty id unchanged", func(t *testing.T) {
		wire := covPackQuery(t)
		if got := AddNSIDToRawResponse(wire, nil); !bytes.Equal(got, wire) {
			t.Fatal("empty id must not change response")
		}
	})
	t.Run("unparseable unchanged", func(t *testing.T) {
		bad := []byte{1, 2, 3}
		if got := AddNSIDToRawResponse(bad, []byte("x")); !bytes.Equal(got, bad) {
			t.Fatal("garbage must be returned verbatim")
		}
	})
	t.Run("no OPT creates one", func(t *testing.T) {
		wire := covPackQuery(t)
		long := bytes.Repeat([]byte("z"), MaxNSIDLength+1)
		_, opts := covOptions(t, AddNSIDToRawResponse(wire, long))
		if len(opts) != 1 || opts[0].Code != EDNSOptionCodeNSID || len(opts[0].Data) != MaxNSIDLength {
			t.Fatalf("options: %+v", opts)
		}
	})
	t.Run("existing OPT keeps DO/ExtRCODE and other options", func(t *testing.T) {
		opt := BuildOPTWithOptions(1400, true, []EDNSOption{BuildTCPKeepaliveOption(5)})
		opt.TTL |= 0x01 << 24 // ExtRCODE 1
		wire := covPackQuery(t, opt)
		m, opts := covOptions(t, AddNSIDToRawResponse(wire, []byte("node1")))
		if !m.EDNS0.DOFlag || m.EDNS0.ExtRCODE != 1 || m.EDNS0.UDPSize != 1400 {
			t.Fatalf("OPT header changed: %+v", m.EDNS0)
		}
		if len(opts) != 2 || opts[0].Code != EDNSOptionCodeTCPKeepalive || opts[1].Code != EDNSOptionCodeNSID || string(opts[1].Data) != "node1" {
			t.Fatalf("options: %+v", opts)
		}
	})
	t.Run("idempotent", func(t *testing.T) {
		wire := covPackQuery(t, BuildOPTWithOptions(1232, false, []EDNSOption{BuildNSIDOption([]byte("a"))}))
		if got := AddNSIDToRawResponse(wire, []byte("b")); !bytes.Equal(got, wire) {
			t.Fatal("second NSID must not be added")
		}
	})
	t.Run("pack failure unchanged", func(t *testing.T) {
		wire := covSRVGrowthWire(10)
		if got := AddNSIDToRawResponse(wire, []byte("x")); !bytes.Equal(got, wire) {
			t.Fatal("expected original bytes when the repacked message outgrows the buffer")
		}
	})
}

// covSRVGrowthWire returns a response whose n SRV answers carry targets
// compressed against the question name. Unpack decompresses them and Pack
// writes them out in full (RFC 2782), so every record grows by 11 octets on a
// re-pack: the raw-response rewriters must fall back to the original bytes
// rather than emit a truncated message.
func covSRVGrowthWire(n int) []byte {
	wire := []byte{0, 1, 0x81, 0x80, 0, 1, 0, byte(n), 0, 0, 0, 0}
	wire = append(wire, 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 33, 0, 1)
	for i := 0; i < n; i++ {
		wire = append(wire, 0xC0, 12, 0, 33, 0, 1, 0, 0, 0, 60, 0, 8, 0, 1, 0, 1, 0, 53, 0xC0, 12)
	}
	return wire
}

func TestEDNSCov_RewritersFallBackWhenRepackOverflows(t *testing.T) {
	small := covSRVGrowthWire(10)
	if m, err := Unpack(small); err != nil || len(m.Answers) != 10 {
		t.Fatalf("fixture: %v", err)
	}
	if got := AddTCPKeepaliveToRawResponse(small, 10); !bytes.Equal(got, small) {
		t.Fatal("keepalive: expected original bytes")
	}
	big := covSRVGrowthWire(60)
	if got := PadRawResponse(big, 1); !bytes.Equal(got, big) {
		t.Fatal("padding: expected original bytes")
	}
}

// TestDecodeName_Rejects256OctetWireName is the regression test for the
// RFC 1035 §3.1 length limit in DecodeName. The check used to compare the
// *presentation* length against 255, but the wire form is two octets longer
// (leading length byte, root terminator), so names of 256 and 257 wire octets
// were accepted — and then could not be re-packed (EncodeName enforces the
// limit correctly), so a response containing one turned into a pack failure
// downstream instead of a parse error at the edge.
func TestDecodeName_Rejects256OctetWireName(t *testing.T) {
	build := func(last int) []byte {
		var name []byte
		for i := 0; i < 3; i++ {
			name = append(name, 63)
			name = append(name, bytes.Repeat([]byte{'a'}, 63)...)
		}
		name = append(name, byte(last))
		name = append(name, bytes.Repeat([]byte{'b'}, last)...)
		return append(name, 0)
	}
	ok := build(61) // 3*64 + 62 + 1 = 255 octets: the maximum
	if len(ok) != 255 {
		t.Fatalf("fixture len %d", len(ok))
	}
	name, end, err := DecodeName(ok, 0)
	if err != nil || end != 255 || len(name) != 253 {
		t.Fatalf("255-octet name: len=%d end=%d err=%v", len(name), end, err)
	}
	for _, last := range []int{62, 63} { // 256 and 257 octets
		if _, _, err := DecodeName(build(last), 0); !errors.Is(err, errNameTooLong) {
			t.Fatalf("%d-octet name: err=%v, want errNameTooLong", len(build(last)), err)
		}
	}
	// And via a full message: the question must fail to unpack.
	wire := append([]byte{0, 1, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0}, build(62)...)
	wire = append(wire, 0, 1, 0, 1)
	if _, err := Unpack(wire); !errors.Is(err, errNameTooLong) {
		t.Fatalf("Unpack: err=%v", err)
	}
}

func TestEDNSCov_PadRawResponse(t *testing.T) {
	t.Run("already aligned", func(t *testing.T) {
		// Find a block size equal to the padded-with-empty-option length so
		// no extra padding bytes are needed.
		wire := covPackQuery(t, BuildOPT(1232, false))
		probe := PadRawResponse(wire, 1) // block 1: always aligned
		m, opts := covOptions(t, probe)
		if len(opts) != 1 || opts[0].Code != EDNSOptionCodePadding || len(opts[0].Data) != 0 {
			t.Fatalf("block=1 should add a zero-length padding option: %+v", opts)
		}
		_ = m
		got := PadRawResponse(wire, len(probe))
		if len(got) != len(probe) {
			t.Fatalf("len=%d want %d", len(got), len(probe))
		}
	})
	t.Run("pads to block multiple", func(t *testing.T) {
		wire := covPackQuery(t, BuildOPT(1232, true))
		got := PadRawResponse(wire, 128)
		if len(got)%128 != 0 {
			t.Fatalf("padded length %d not a multiple of 128", len(got))
		}
		m, _ := covOptions(t, got)
		if !m.EDNS0.DOFlag {
			t.Fatal("DO flag lost while padding")
		}
	})
	t.Run("unparseable unchanged", func(t *testing.T) {
		if got := PadRawResponse([]byte{9}, 128); !bytes.Equal(got, []byte{9}) {
			t.Fatal("garbage must be returned verbatim")
		}
	})
}

func TestEDNSCov_AddTCPKeepalive(t *testing.T) {
	t.Run("unparseable unchanged", func(t *testing.T) {
		if got := AddTCPKeepaliveToRawResponse([]byte{1}, 10); !bytes.Equal(got, []byte{1}) {
			t.Fatal("garbage must be returned verbatim")
		}
	})
	t.Run("appends to existing OPT", func(t *testing.T) {
		wire := covPackQuery(t, BuildOPTWithOptions(1232, true, []EDNSOption{BuildNSIDOption([]byte("n"))}))
		m, opts := covOptions(t, AddTCPKeepaliveToRawResponse(wire, 300))
		if !m.EDNS0.DOFlag || len(opts) != 2 || opts[1].Code != EDNSOptionCodeTCPKeepalive ||
			!bytes.Equal(opts[1].Data, []byte{0x01, 0x2c}) {
			t.Fatalf("options: %+v", opts)
		}
	})
}

func TestEDNSCov_ExtractECSSkipsOtherOptions(t *testing.T) {
	ecsData := []byte{0, 1, 24, 0, 192, 0, 2}
	e := &EDNS0{Options: []EDNSOption{{Code: EDNSOptionCodeNSID}, {Code: EDNSOptionCodeECS, Data: ecsData}}}
	ecs, err := ExtractECSFromOPT(e)
	if err != nil || ecs == nil {
		t.Fatalf("ecs=%v err=%v", ecs, err)
	}
	if ecs.SourcePrefixLen != 24 || !ecs.Address.Equal(net.IPv4(192, 0, 2, 0)) {
		t.Fatalf("ecs=%+v", ecs)
	}
	if got, err := ExtractECSFromOPT(&EDNS0{Options: []EDNSOption{{Code: EDNSOptionCodeNSID}}}); got != nil || err != nil {
		t.Fatalf("no ECS: got=%v err=%v", got, err)
	}
	if itoaECS(0) != "0" || itoaECS(128) != "128" {
		t.Fatal("itoaECS")
	}
}

func TestCov_BogusReasonToEDE(t *testing.T) {
	cases := map[string]uint16{
		"signature-expired":       EDECodeSignatureExpired,
		"signature-not-yet-valid": EDECodeSignatureNotYetValid,
		"dnskey-missing":          EDECodeDNSKEYMissing,
		"no-matching-dnskey":      EDECodeDNSKEYMissing,
		"rrsigs-missing":          EDECodeRRSIGsMissing,
		"unsupported-dnskey-algo": EDECodeUnsupportedDNSKEYAlgo,
		"unsupported-ds-digest":   EDECodeUnsupportedDSDigestType,
		"chain-unavailable":       EDECodeDNSSECIndeterminate,
		"nsec3-iterations":        EDECodeUnsupportedNSEC3IterationsValue,
		"":                        EDECodeDNSSECBogus,
		"signature-invalid":       EDECodeDNSSECBogus,
	}
	for reason, want := range cases {
		code, text := BogusReasonToEDE(reason)
		if code != want || text == "" {
			t.Errorf("%q -> (%d,%q), want code %d", reason, code, text, want)
		}
	}
	// Literal IANA values (RFC 8914 §5.2) so a renumbered constant is caught.
	if c, _ := BogusReasonToEDE("signature-expired"); c != 7 {
		t.Errorf("signature-expired EDE=%d want 7", c)
	}
	if c, _ := BogusReasonToEDE("rrsigs-missing"); c != 10 {
		t.Errorf("rrsigs-missing EDE=%d want 10", c)
	}
}

func TestCov_DNSKEYFlags(t *testing.T) {
	k := DNSKEYRecord{Flags: 257}
	if !k.IsZoneKey() || k.IsRevoked() {
		t.Fatal("257 is zone key, not revoked")
	}
	k.Flags = 257 | 0x0080
	if !k.IsRevoked() {
		t.Fatal("REVOKE bit not detected")
	}
	k.Flags = 1
	if k.IsZoneKey() {
		t.Fatal("flags=1 is not a zone key")
	}
}

func TestCov_SVCBHintsAndParse(t *testing.T) {
	v4 := SvcParamIPv4HintValue([]net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("2001:db8::1"), net.ParseIP("198.51.100.2")})
	if v4.Key != SvcParamIPv4Hint || !bytes.Equal(v4.Value, []byte{192, 0, 2, 1, 198, 51, 100, 2}) {
		t.Fatalf("ipv4hint: %+v", v4)
	}
	v6 := SvcParamIPv6HintValue([]net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("2001:db8::1"), {1, 2, 3}})
	if v6.Key != SvcParamIPv6Hint || !bytes.Equal(v6.Value, net.ParseIP("2001:db8::1").To16()) {
		t.Fatalf("ipv6hint: %x", v6.Value)
	}
	alpn := SvcParamALPNValue("", "h2", strings.Repeat("x", 256))
	if !bytes.Equal(alpn.Value, []byte{2, 'h', '2'}) {
		t.Fatalf("alpn must skip empty and over-long ids: %v", alpn.Value)
	}

	if _, err := BuildSVCBRData(1, "t.example", []SvcParam{{Key: 1, Value: make([]byte, 0x10000)}}); !errors.Is(err, errSvcParamTooLong) {
		t.Fatalf("over-long value: %v", err)
	}

	rdata, err := BuildSVCBRData(1, "t.example", []SvcParam{v6, v4, alpn})
	if err != nil {
		t.Fatal(err)
	}
	params, err := ParseSVCBParams(rdata)
	if err != nil || len(params) != 3 || params[0].Key != SvcParamALPN || params[2].Key != SvcParamIPv6Hint {
		t.Fatalf("params=%+v err=%v", params, err)
	}

	target := BuildPlainName("t.example")
	hdr := append([]byte{0, 1}, target...)
	bad := map[string][]byte{
		"short":            {0},
		"bad target":       {0, 1, 5, 'a'},
		"param hdr short":  append(append([]byte{}, hdr...), 0, 1, 0),
		"param value long": append(append([]byte{}, hdr...), 0, 1, 0, 5, 'a'),
		"unordered":        append(append([]byte{}, hdr...), 0, 3, 0, 0, 0, 1, 0, 0),
		"duplicate":        append(append([]byte{}, hdr...), 0, 3, 0, 0, 0, 3, 0, 0),
	}
	for name, rd := range bad {
		if _, err := ParseSVCBParams(rd); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestCov_DDRErrorsAndHelpers(t *testing.T) {
	_, err := BuildDDRAnswer(DDRConfig{TargetName: "r.example", DoHEnabled: true, DoHPath: strings.Repeat("p", 0x10000)})
	if !errors.Is(err, errSvcParamTooLong) {
		t.Fatalf("over-long dohpath: err=%v", err)
	}
	long := strings.Repeat("u", 300)
	rd := BuildRESINFORData(ResolverInfo{InfoURL: long, ExtendedErrors: []uint16{0, 15}})
	// "exterr=0,15" (11) then "infourl=" + 300 = 308 split into 255 + 53.
	want := append([]byte{11}, "exterr=0,15"...)
	want = append(want, 255)
	full := "infourl=" + long
	want = append(want, full[:255]...)
	want = append(want, byte(len(full)-255))
	want = append(want, full[255:]...)
	if !bytes.Equal(rd, want) {
		t.Fatalf("RESINFO encoding mismatch:\n got %q\nwant %q", rd, want)
	}
}

func TestCov_ReportQNameEdges(t *testing.T) {
	if _, ok := BuildReportQName("", "x.example", 1, 6); ok {
		t.Fatal("empty agent domain")
	}
	if _, ok := BuildReportQName("agent.example", ".", 1, 6); ok {
		t.Fatal("root qname")
	}
	// Empty label (double dot) cannot be put on the wire.
	if _, ok := BuildReportQName("agent.example", "a..example", 1, 6); ok {
		t.Fatal("empty label must be rejected")
	}
	if _, ok := BuildReportQName("agent.example", strings.Repeat("l", 64)+".example", 1, 6); ok {
		t.Fatal("over-long label must be rejected")
	}
}

func TestCov_ToUnicodeInvalidPunycode(t *testing.T) {
	in := "xn--a-ecp.xn--.example."
	if got := ToUnicode(in); got != in {
		// Only assert unchanged when the profile rejects it.
		t.Logf("ToUnicode(%q)=%q", in, got)
	}
	bad := "xn--ls8h-.example" // trailing hyphen in punycode is invalid
	if got := ToUnicode(bad); got != bad {
		t.Fatalf("invalid A-label should be returned unchanged, got %q", got)
	}
}

func TestCov_EncodeNameToBytesLimits(t *testing.T) {
	if b, err := EncodeNameToBytes("."); err != nil || !bytes.Equal(b, []byte{0}) {
		t.Fatalf("root: %v %v", b, err)
	}
	if _, err := EncodeNameToBytes(strings.Repeat("a", 64) + ".example"); !errors.Is(err, errLabelTooLong) {
		t.Fatalf("long label: %v", err)
	}
	l63 := strings.Repeat("a", 63)
	name253 := l63 + "." + l63 + "." + l63 + "." + strings.Repeat("b", 61) // 253 chars -> 255 octets
	if b, err := EncodeNameToBytes(name253); err != nil || len(b) != 255 {
		t.Fatalf("253-char name should encode to 255 octets: len=%d err=%v", len(b), err)
	}
	if _, err := EncodeNameToBytes(name253 + "b"); !errors.Is(err, errNameTooLong) {
		t.Fatalf("256-octet name: %v", err)
	}
}

// A DNAME target whose label contains a literal '.' is re-packed verbatim.
func TestPackDNAMEWithDottedLabelRoundTrips(t *testing.T) {
	msg := &Message{Answers: []ResourceRecord{{
		Name: "a.example", Type: TypeDNAME, Class: ClassIN, TTL: 1,
		RData: []byte{2, '.', 'x', 0},
	}}}
	wire, err := Pack(msg, make([]byte, 512))
	if err != nil {
		t.Fatal(err)
	}
	back, err := Unpack(wire)
	if err != nil || len(back.Answers) != 1 || string(back.Answers[0].RData) != string([]byte{2, '.', 'x', 0}) {
		t.Fatalf("round trip: %+v %v", back, err)
	}
}
