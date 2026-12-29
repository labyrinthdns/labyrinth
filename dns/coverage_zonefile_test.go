package dns

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

const covZoneHdr = "$ORIGIN example.com.\n$TTL 300\n@ IN SOA ns1.example.com. hostmaster.example.com. ( 1 3600 600 86400 300 )\n"

func covParse(t *testing.T, body string) []ResourceRecord {
	t.Helper()
	recs, err := ParseZone("example.com.", []byte(covZoneHdr+body))
	if err != nil {
		t.Fatalf("ParseZone: %v", err)
	}
	return recs
}

func covParseErr(t *testing.T, body, wantSubstr string) {
	t.Helper()
	_, err := ParseZone("example.com.", []byte(covZoneHdr+body))
	if err == nil {
		t.Fatalf("expected error containing %q for %q", wantSubstr, body)
	}
	if !strings.Contains(err.Error(), wantSubstr) {
		t.Fatalf("error %q does not contain %q", err, wantSubstr)
	}
}

func covFind(recs []ResourceRecord, typ uint16) []ResourceRecord {
	var out []ResourceRecord
	for _, r := range recs {
		if r.Type == typ {
			out = append(out, r)
		}
	}
	return out
}

// Regression: RFC 1035 §5.1 says a record line beginning with whitespace has
// a blank owner and inherits the previous record's owner. The parser used to
// resolve the blank owner to $ORIGIN, silently moving such records to the
// apex.
func TestZoneParse_BlankOwnerInheritsPreviousOwner(t *testing.T) {
	recs := covParse(t, "www IN A 192.0.2.1\n\tIN AAAA 2001:db8::1\n  600 IN TXT \"x\"\n")
	for _, typ := range []uint16{TypeA, TypeAAAA, TypeTXT} {
		got := covFind(recs, typ)
		if len(got) != 1 || got[0].Name != "www.example.com." {
			t.Fatalf("type %d: owner=%v, want www.example.com.", typ, got)
		}
	}
	if txt := covFind(recs, TypeTXT)[0]; txt.TTL != 600 {
		t.Fatalf("explicit TTL on inherited-owner line: %d", txt.TTL)
	}
	// The AAAA inherits the A's TTL (the last explicit TTL), per BIND.
	if aaaa := covFind(recs, TypeAAAA)[0]; aaaa.TTL != 300 {
		t.Fatalf("inherited TTL: %d", aaaa.TTL)
	}
}

// Regression: a whitespace-only line containing a tab is blank, not an
// empty record.
func TestZoneParse_TabOnlyLineIsBlank(t *testing.T) {
	recs := covParse(t, "a IN A 192.0.2.1\n\t\n \t \nb IN A 192.0.2.2\n")
	if len(covFind(recs, TypeA)) != 2 {
		t.Fatalf("records: %+v", recs)
	}
}

// Regression: an over-long label in RDATA used to panic in appendName.
func TestZoneParse_OverlongNameIsErrorNotPanic(t *testing.T) {
	long := strings.Repeat("x", 64)
	l63 := strings.Repeat("a", 63)
	tooLongName := l63 + "." + l63 + "." + l63 + "." + l63 + "."
	for _, body := range []string{
		"c IN CNAME " + long + ".example.\n",
		"m IN MX 10 " + long + ".example.\n",
		"s IN SRV 1 2 3 " + long + ".example.\n",
		"n IN NS " + tooLongName + "\n",
		"sub IN SOA " + long + ". h.example. ( 1 2 3 4 5 )\n",
		"sub IN SOA ns.example. " + long + ". ( 1 2 3 4 5 )\n",
	} {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("panic for %q: %v", body, r)
				}
			}()
			covParseErr(t, body, "exceeds")
		}()
	}
}

func TestZoneParse_DirectivesAndFields(t *testing.T) {
	recs := covParse(t, "$TTL 2h\nm IN A 192.0.2.1\nn 1w CH TXT \"c\"\no 3d HS TXT \"h\"\np 5m NONE TXT \"n\"\nq 0 ANY TXT \"a\"\nr 10 CLASS3 TXT \"c3\"\n")
	want := map[string]struct {
		ttl   uint32
		class uint16
	}{
		"m.example.com.": {7200, ClassIN},
		"n.example.com.": {604800, 3},
		"o.example.com.": {259200, 4},
		"p.example.com.": {300, 254},
		"q.example.com.": {0, 255},
		"r.example.com.": {10, 3},
	}
	for _, r := range recs {
		w, ok := want[r.Name]
		if !ok {
			continue
		}
		if r.TTL != w.ttl || r.Class != w.class {
			t.Errorf("%s: ttl=%d class=%d, want %d/%d", r.Name, r.TTL, r.Class, w.ttl, w.class)
		}
		delete(want, r.Name)
	}
	if len(want) != 0 {
		t.Fatalf("missing records: %v", want)
	}

	// Generic TYPE<n> with RFC 3597 data, and a mnemonic type in generic form.
	recs = covParse(t, "g IN TYPE65280 \\# 3 0a0b0c\nh IN TLSA \\# 2 ab cd\n")
	if g := covFind(recs, 65280); len(g) != 1 || !bytes.Equal(g[0].RData, []byte{0x0a, 0x0b, 0x0c}) {
		t.Fatalf("TYPE65280: %+v", g)
	}
	if h := covFind(recs, TypeTLSA); len(h) != 1 || !bytes.Equal(h[0].RData, []byte{0xab, 0xcd}) {
		t.Fatalf("TLSA: %+v", h)
	}
}

func TestZoneParse_Errors(t *testing.T) {
	cases := []struct{ body, want string }{
		{"$TTL\n", "$TTL requires a value"},
		{"$TTL abc\n", "$TTL"},
		{"$ORIGIN\n", "$ORIGIN requires a name"},
		{"$INCLUDE other.zone\n", "not supported"},
		{"$FOO bar\n", "unknown directive"},
		{"x\n", "empty record"},
		{"x 300\n", "missing TYPE"},
		{"x 300 IN A\n", "missing RDATA"},
		{"x -5 IN A 192.0.2.1\n", "TTL"},
		{"x 99999999999 IN A 192.0.2.1\n", "TTL"},
		{"x IN TYPEzz \\# 0\n", "bad TYPE<n>"},
		{"x IN BOGUS foo\n", "unknown type"},
		{"x IN SOA ns.example.\n", "SOA requires mname and rname"},
		{"x IN SOA ns. h. ( 1 2 3 )\n", "SOA requires 5 timers"},
		{"x IN SOA ns. h. ( 1 2 x 4 5 )\n", "SOA timer 2"},
		{"x IN NS a. b.\n", "exactly 1 field"},
		{"x IN A 300.1.1.1\n", "bad IPv4"},
		{"x IN MX 10\n", "MX requires"},
		{"x IN MX pref mx.example.\n", "MX preference"},
		{"x IN SRV 1 2 3\n", "SRV requires"},
		{"x IN SRV a 2 3 t.\n", "SRV priority"},
		{"x IN SRV 1 b 3 t.\n", "SRV weight"},
		{"x IN SRV 1 2 c t.\n", "SRV port"},
		{"x IN TXT \"open\n", "unterminated quoted string"},
		{"x IN TXT \"" + strings.Repeat("t", 256) + "\"\n", "TXT string too long"},
		{"x IN TXT bare\n", "at least one quoted string"},
		{"x IN CAA 0 issue\n", "CAA requires"},
		{"x IN CAA 256 issue \"ca\"\n", "CAA flags"},
		{"x IN CAA 0 " + strings.Repeat("t", 256) + " \"ca\"\n", "CAA tag length"},
		{"x IN TYPE99 0a 0b\n", "generic form requires"},
		{"x IN TYPE99 0a 0b 0c\n", "must start with"},
		{"x IN TYPE99 \\# x 00\n", "generic RDATA length"},
		{"x IN TYPE99 \\# 1 zz\n", "generic RDATA hex"},
		{"x IN TYPE99 \\# 2 00\n", "length mismatch"},
	}
	for _, tc := range cases {
		covParseErr(t, tc.body, tc.want)
	}
	if _, ok := parseClass("CLASSX"); ok {
		t.Fatal("bad class accepted")
	}
	for in, want := range map[string]uint16{"IN": ClassIN, "CH": 3, "HS": 4, "NONE": 254, "ANY": 255, "CLASS7": 7} {
		if c, ok := parseClass(in); !ok || c != want {
			t.Fatalf("parseClass(%q) = %d %v", in, c, ok)
		}
	}
	if _, err := parseTTLField(""); err == nil {
		t.Fatal("empty TTL accepted")
	}
}

func TestZoneParse_ScannerErrorAndReadZone(t *testing.T) {
	huge := "x IN TXT \"" + strings.Repeat("a", 1100*1024) + "\"\n"
	if _, err := ParseZone("example.com.", []byte(covZoneHdr+huge)); err == nil || !strings.Contains(err.Error(), "read") {
		t.Fatalf("over-long line: err=%v", err)
	}

	recs, err := ReadZone("example.com", strings.NewReader(covZoneHdr+"www IN A 192.0.2.9\n"))
	if err != nil || len(recs) != 2 || recs[1].Name != "www.example.com." {
		t.Fatalf("ReadZone: %v %+v", err, recs)
	}
	if _, err := ReadZone("z", errReader{}); err == nil || !strings.Contains(err.Error(), "read zone") {
		t.Fatalf("reader error: %v", err)
	}
	if ensureDot("") != "." || ensureDot("a.") != "a." || ensureDot("a") != "a." {
		t.Fatal("ensureDot")
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("boom") }

func TestZoneParse_LexicalHelpers(t *testing.T) {
	numbers := map[string]bool{"": false, "-1": true, "10m": true, "1h": true, "2d": true, "3w": true, "1x": false, "m1": false, "12": true}
	for s, want := range numbers {
		if isNumber(s) != want {
			t.Errorf("isNumber(%q) != %v", s, want)
		}
	}
	isClass := func(s string) bool { _, ok := parseClass(s); return ok }
	if !isClass("CLASS4") || !isClass("CLASS65535") || isClass("in") || isClass("CLASS") || isClass("CLASS65536") || isClass("CLASSx") || isClass("7") {
		t.Fatal("parseClass")
	}
	if _, ok := nameToType("NOPE"); ok {
		t.Fatal("unknown mnemonic accepted")
	}
	if v, ok := nameToType("https"); !ok || v != TypeHTTPS {
		t.Fatal("mnemonic lookup is case-insensitive")
	}
	for _, s := range []string{"1.2.3.4.5", "1.2.3", "1.2.a.4", "1.2.3.256", ""} {
		if parseIPv4(s) != nil {
			t.Errorf("parseIPv4(%q) accepted", s)
		}
	}
	if !bytes.Equal(parseIPv4("10.0.0.255"), []byte{10, 0, 0, 255}) {
		t.Fatal("parseIPv4")
	}
	for _, s := range []string{"", "1::2::3", "1:2:3:4:5:6:7:8:9", "1:2:3", "1:2:3:4::5:6:7:8", "1:2:3:4:5:6:7::8", "::ffff:1.2.3"} {
		if parseIPv6(s) != nil {
			t.Errorf("parseIPv6(%q) accepted", s)
		}
	}
	if got := parseIPv6("1:2:3:4:5:6:7:8"); got == nil || got[15] != 8 {
		t.Fatal("full-form IPv6")
	}
	if got := parseIPv6("::"); got == nil || !bytes.Equal(got, make([]byte, 16)) {
		t.Fatal("::")
	}
}

func TestZoneFormat_RDataErrorsAndForms(t *testing.T) {
	soa := []byte{}
	soa = append(soa, BuildPlainName("ns.example")...)
	soa = append(soa, BuildPlainName("host.example")...)
	soa = append(soa, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5)

	got, err := FormatRData(ResourceRecord{Type: TypeSOA, RData: soa})
	if err != nil || !strings.HasPrefix(got, "ns.example. host.example. (\n") || !strings.Contains(got, "5\t; minimum") {
		t.Fatalf("SOA: %q %v", got, err)
	}
	rec, _ := ParseSOA(soa, 0)
	if FormatSOARecord(rec) != got {
		t.Fatal("FormatSOARecord must match formatSOA")
	}
	if got, err := FormatRData(ResourceRecord{Type: TypeDNAME, RData: BuildPlainName("target.example")}); err != nil || got != "target.example." {
		t.Fatalf("DNAME: %q %v", got, err)
	}
	if got := FormatRDataBase64(ResourceRecord{Type: 300, RData: []byte{0xff, 0x00}}); got != `TYPE300 \# 2 /wA=` {
		t.Fatalf("base64 form: %q", got)
	}

	bad := []ResourceRecord{
		{Type: TypeSOA, RData: []byte{3, 'a'}},
		{Type: TypeNS, RData: []byte{4, 'a'}},
		{Type: TypeA, RData: []byte{1, 2, 3}},
		{Type: TypeMX, RData: []byte{0, 1}},
		{Type: TypeMX, RData: []byte{0, 1, 5, 'x'}},
		{Type: TypeSRV, RData: []byte{0, 1, 0, 2, 0, 3}},
		{Type: TypeSRV, RData: []byte{0, 1, 0, 2, 0, 3, 5}},
		{Type: TypeTXT, RData: []byte{5, 'a'}},
		{Type: TypeCAA, RData: []byte{0}},
		{Type: TypeCAA, RData: []byte{0, 5, 'i'}},
	}
	for _, r := range bad {
		if s, err := FormatRData(r); err == nil {
			t.Errorf("type %d rdata %v: expected error, got %q", r.Type, r.RData, s)
		}
	}
}

func covSOARR(owner string) ResourceRecord {
	rd := append(BuildPlainName("ns."+owner), BuildPlainName("host."+owner)...)
	rd = append(rd, 0, 0, 0, 7, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 5)
	return ResourceRecord{Name: owner, Type: TypeSOA, Class: ClassIN, TTL: 3600, RData: rd}
}

// Regression: an SOA not at the apex (or with no apex given) used to be
// written as just its five timers and ")", which the parser cannot read.
func TestZoneFormat_NonApexSOARoundTrips(t *testing.T) {
	recs := []ResourceRecord{
		covSOARR("example.com."),
		{Name: "a.example.com.", Type: TypeA, Class: ClassIN, TTL: 60, RData: []byte{192, 0, 2, 1}},
		covSOARR("sub.example.com."),
	}
	out, err := FormatZone("example.com", recs)
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseZone("example.com.", out)
	if err != nil {
		t.Fatalf("re-parse:\n%s\nerr=%v", out, err)
	}
	soas := covFind(back, TypeSOA)
	if len(soas) != 2 {
		t.Fatalf("want 2 SOA, got %d:\n%s", len(soas), out)
	}
	var sub *ResourceRecord
	for i := range soas {
		if soas[i].Name == "sub.example.com." {
			sub = &soas[i]
		}
	}
	if sub == nil || !bytes.Equal(sub.RData, recs[2].RData) {
		t.Fatalf("sub SOA did not round-trip:\n%s", out)
	}

	// No apex at all: every record, the SOA included, goes through emitOwner.
	out, err = FormatZone("", []ResourceRecord{covSOARR("example.com.")})
	if err != nil {
		t.Fatal(err)
	}
	back, err = ParseZone("example.com.", out)
	if err != nil || len(back) != 1 || !bytes.Equal(back[0].RData, covSOARR("example.com.").RData) {
		t.Fatalf("apex-less export:\n%s\nerr=%v", out, err)
	}
}

func TestZoneFormat_OrderingClassesAndErrors(t *testing.T) {
	dnskey := ResourceRecord{Name: "example.com.", Type: TypeDNSKEY, Class: ClassIN, TTL: 60, RData: []byte{1, 1, 3, 13, 0xaa}}
	recs := []ResourceRecord{
		{Name: "deep.sub.example.com.", Type: TypeA, Class: 3, TTL: 60, RData: []byte{192, 0, 2, 3}},
		{Name: "x.example.com.", Type: TypeTXT, Class: 42, TTL: 60, RData: []byte{1, 'x'}},
		{Name: "example.com.", Type: TypeA, Class: ClassIN, TTL: 60, RData: []byte{192, 0, 2, 1}},
		dnskey,
		covSOARR("example.com."),
		{Name: "outside.test.", Type: TypeA, Class: 4, TTL: 60, RData: []byte{192, 0, 2, 4}},
	}
	out, err := FormatZone("example.com.", recs)
	if err != nil {
		t.Fatal(err)
	}
	text := string(out)
	for _, needle := range []string{"\tCH\tA\t", "\tCLASS42\tTXT\t", "\tHS\tA\t", "outside.test.\t", "deep.sub\t", "@\t60\tIN\tDNSKEY\t"} {
		if !strings.Contains(text, needle) {
			t.Errorf("missing %q in\n%s", needle, text)
		}
	}
	// Apex block first, then longer owners before shorter ones; DNSSEC
	// records precede other types in the apex block.
	iKey, iA := strings.Index(text, "DNSKEY"), strings.Index(text, "@\t60\tIN\tA\t")
	iDeep, iX := strings.Index(text, "deep.sub\t"), strings.Index(text, "\nx\t")
	if !(iKey < iA && iA < iDeep && iDeep < iX) {
		t.Fatalf("ordering wrong (%d %d %d %d):\n%s", iKey, iA, iDeep, iX, text)
	}

	// Regression: the generic CLASS<n> form FormatZone writes for classes
	// without a mnemonic must be readable by ParseZone.
	back, err := ParseZone("example.com.", out)
	if err != nil {
		t.Fatalf("re-parse:\n%s\nerr=%v", text, err)
	}
	classes := map[string]uint16{}
	for _, r := range back {
		classes[r.Name] = r.Class
	}
	if classes["x.example.com."] != 42 || classes["deep.sub.example.com."] != 3 || classes["outside.test."] != 4 {
		t.Fatalf("classes after round trip: %v", classes)
	}

	// Errors: broken apex SOA, broken apex record, broken non-apex record.
	brokenSOA := covSOARR("example.com.")
	brokenSOA.RData = brokenSOA.RData[:len(brokenSOA.RData)-3]
	if _, err := FormatZone("example.com.", []ResourceRecord{brokenSOA}); err == nil {
		t.Fatal("truncated apex SOA accepted")
	}
	badA := ResourceRecord{Name: "example.com.", Type: TypeA, RData: []byte{1}}
	if _, err := FormatZone("example.com.", []ResourceRecord{covSOARR("example.com."), badA}); err == nil {
		t.Fatal("bad apex A accepted")
	}
	badA.Name = "w.example.com."
	if _, err := FormatZone("example.com.", []ResourceRecord{covSOARR("example.com."), badA}); err == nil || !strings.Contains(err.Error(), "w.example.com.") {
		t.Fatalf("bad non-apex A: %v", err)
	}
}

func TestZoneFormat_Helpers(t *testing.T) {
	if ownerRelative("example.com", "example.com") != "@" {
		t.Fatal("apex owner must be @")
	}
	// nameLen stops at a compression pointer rather than looping.
	if adv, _ := nameLen([]byte{1, 'a', 0xC0, 0x00}, 0); adv != 2 {
		t.Fatalf("nameLen with pointer: %d", adv)
	}
	// parseSOANames tolerates a compressed mname by returning what it can.
	m, r := parseSOANames([]byte{1, 'a', 0})
	if m != "a" || r != "" {
		t.Fatalf("parseSOANames: %q %q", m, r)
	}
}

// Regression: a $TTL directive after the first record used to have no effect,
// because TTL-less records kept inheriting the previous record's TTL.
func TestZoneParse_MidFileTTLDirectiveApplies(t *testing.T) {
	recs := covParse(t, "a IN A 192.0.2.1\n$TTL 7200\nb IN A 192.0.2.2\nc 60 IN A 192.0.2.3\nd IN A 192.0.2.4\n")
	want := map[string]uint32{"a.example.com.": 300, "b.example.com.": 7200, "c.example.com.": 60, "d.example.com.": 60}
	for _, r := range recs {
		if w, ok := want[r.Name]; ok && r.TTL != w {
			t.Errorf("%s TTL=%d want %d", r.Name, r.TTL, w)
		}
	}
}

func TestZoneParse_ParenBlocksAndRootZone(t *testing.T) {
	// A blank line inside an open paren block is part of the block.
	recs := covParse(t, "s IN SOA ns. h. (\n\n\t1 2 3\n\t4 5 )\n")
	if soa := covFind(recs, TypeSOA); len(soa) != 2 {
		t.Fatalf("SOA with blank line in parens: %+v", soa)
	}
	// Regression: an error in a record that is flushed by the following
	// line is reported against the record's own line, not the next one.
	covParseErr(t, "x IN A 1.2.3\ny IN A 192.0.2.1\n", "line 4:")
	covParseErr(t, "x IN SOA ns. h. (\n\t1 2 x\n\t4 5 )\ny IN A 192.0.2.1\n", "line 4:")

	// An indented first record in a zone named "" belongs to the root.
	recs, err := ParseZone("", []byte("\tIN SOA a. b. 1 2 3 4 5\n"))
	if err != nil || len(recs) != 1 || recs[0].Name != "." {
		t.Fatalf("root zone: %+v %v", recs, err)
	}
}

func TestPackRData_UndecodableSingleNameWrittenRaw(t *testing.T) {
	for _, typ := range []uint16{TypeCNAME, TypeDNAME} {
		msg := &Message{Answers: []ResourceRecord{{Name: "a.example", Type: typ, Class: ClassIN, RData: []byte{5, 'a'}}}}
		out, err := Pack(msg, make([]byte, 512))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.HasSuffix(out, []byte{0, 2, 5, 'a'}) {
			t.Fatalf("type %d: raw RDATA not preserved: %x", typ, out)
		}
	}
}
