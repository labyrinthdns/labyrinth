package resolver

import (
	"net"
	"testing"

	"github.com/labyrinthdns/labyrinth/dns"
)

func mustLocalRecord(t *testing.T, s string) LocalRecord {
	t.Helper()
	rec, err := ParseLocalRecord(s)
	if err != nil {
		t.Fatalf("ParseLocalRecord(%q): %v", s, err)
	}
	return *rec
}

func TestParseLocalRecord_OptionalTTLAndClass(t *testing.T) {
	cases := []struct {
		in      string
		wantTTL uint32
	}{
		{"www.example. A 192.0.2.1", 3600},
		{"www.example. 300 A 192.0.2.1", 300},
		{"www.example. IN A 192.0.2.1", 3600},
		{"www.example. 60 IN A 192.0.2.1", 60},
		{"www.example. in 60 A 192.0.2.1", 60},
	}
	for _, tc := range cases {
		rec := mustLocalRecord(t, tc.in)
		if rec.Type != dns.TypeA || rec.TTL != tc.wantTTL || !net.IP(rec.RData).Equal(net.IPv4(192, 0, 2, 1)) {
			t.Errorf("%q: got type=%d ttl=%d rdata=%v", tc.in, rec.Type, rec.TTL, rec.RData)
		}
	}
	// An MX preference must not be mistaken for a TTL.
	mx := mustLocalRecord(t, "example. MX 10 mail.example.")
	if mx.Type != dns.TypeMX || mx.TTL != 3600 {
		t.Errorf("MX: type=%d ttl=%d", mx.Type, mx.TTL)
	}
	// TTL + class with nothing after the type is still too short.
	if _, err := ParseLocalRecord("x. 60 IN A"); err == nil {
		t.Error("expected error for record with no rdata")
	}
	if _, err := ParseLocalRecord("x. 60 IN BOGUS 1"); err == nil {
		t.Error("expected unsupported type error")
	}
}

func cnameTable(t *testing.T) *LocalZoneTable {
	t.Helper()
	return NewLocalZoneTable([]LocalZone{
		{Name: "a.test", Type: LocalStatic, Records: []LocalRecord{
			mustLocalRecord(t, "host.a.test. 60 A 10.0.0.1"),
			mustLocalRecord(t, "alias.a.test. CNAME host.a.test."),
			mustLocalRecord(t, "hop.a.test. CNAME alias.a.test."),
			mustLocalRecord(t, "cross.a.test. CNAME host.b.test."),
			mustLocalRecord(t, "out.a.test. CNAME www.outside.example."),
			mustLocalRecord(t, "loop1.a.test. CNAME loop2.a.test."),
			mustLocalRecord(t, "loop2.a.test. CNAME loop1.a.test."),
			mustLocalRecord(t, "dangling.a.test. CNAME missing.a.test."),
		}},
		{Name: "b.test", Type: LocalTransparent, Records: []LocalRecord{
			mustLocalRecord(t, "host.b.test. A 10.0.0.2"),
			mustLocalRecord(t, "back.b.test. CNAME host.a.test."),
		}},
		{Name: "r.test", Type: LocalRefuse},
		{Name: "c.test", Type: LocalStatic, Records: []LocalRecord{
			mustLocalRecord(t, "to-refuse.c.test. CNAME x.r.test."),
		}},
	})
}

func answerTypes(res *ResolveResult) []uint16 {
	var out []uint16
	for _, a := range res.Answers {
		out = append(out, a.Type)
	}
	return out
}

func TestLocalZoneCNAME(t *testing.T) {
	lz := cnameTable(t)
	cases := []struct {
		name  string
		qtype uint16
		want  []uint16
	}{
		{"alias.a.test", dns.TypeA, []uint16{dns.TypeCNAME, dns.TypeA}},
		{"hop.a.test", dns.TypeA, []uint16{dns.TypeCNAME, dns.TypeCNAME, dns.TypeA}},
		{"cross.a.test", dns.TypeA, []uint16{dns.TypeCNAME, dns.TypeA}},
		{"back.b.test", dns.TypeA, []uint16{dns.TypeCNAME, dns.TypeA}}, // transparent zone
		{"out.a.test", dns.TypeA, []uint16{dns.TypeCNAME}},             // left for resolver
		{"dangling.a.test", dns.TypeA, []uint16{dns.TypeCNAME}},
		{"to-refuse.c.test", dns.TypeA, []uint16{dns.TypeCNAME}}, // target zone not data-bearing
		{"alias.a.test", dns.TypeCNAME, []uint16{dns.TypeCNAME}}, // exact CNAME query
		{"alias.a.test", dns.TypeAAAA, []uint16{dns.TypeCNAME}},  // target has no AAAA
	}
	for _, tc := range cases {
		res := lz.Lookup(tc.name, tc.qtype, dns.ClassIN)
		if res == nil || res.RCODE != dns.RCodeNoError {
			t.Fatalf("%s/%d: res=%+v", tc.name, tc.qtype, res)
		}
		got := answerTypes(res)
		if len(got) != len(tc.want) {
			t.Errorf("%s/%d: answer types %v, want %v", tc.name, tc.qtype, got, tc.want)
			continue
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Errorf("%s/%d: answer types %v, want %v", tc.name, tc.qtype, got, tc.want)
				break
			}
		}
	}

	// A loop terminates at the chain cap instead of recursing forever.
	res := lz.Lookup("loop1.a.test", dns.TypeA, dns.ClassIN)
	if res == nil || len(res.Answers) == 0 || len(res.Answers) > maxLocalCNAMEChain+1 {
		t.Fatalf("loop: %d answers", len(res.Answers))
	}
	// ANY is answered from the records at the name, not by chasing.
	if res := lz.Lookup("alias.a.test", dns.TypeANY, dns.ClassIN); res == nil || len(res.Answers) != 0 {
		t.Errorf("ANY: got %+v", res)
	}
	// A transparent zone with no CNAME still falls through.
	if res := lz.Lookup("other.b.test", dns.TypeA, dns.ClassIN); res != nil {
		t.Errorf("transparent miss should fall through, got %+v", res)
	}
	// A malformed CNAME RDATA is returned as-is without chasing.
	bad := NewLocalZoneTable([]LocalZone{{Name: "m.test", Type: LocalStatic, Records: []LocalRecord{
		{Name: "x.m.test", Type: dns.TypeCNAME, TTL: 1, RData: []byte{0x3f}},
	}}})
	if res := bad.Lookup("x.m.test", dns.TypeA, dns.ClassIN); res == nil || len(res.Answers) != 1 {
		t.Errorf("malformed CNAME: %+v", res)
	}
}

func TestResolverChasesLocalCNAMEOutside(t *testing.T) {
	mock := startMockDNS(t, func(q *dns.Message) *dns.Message {
		if len(q.Questions) == 0 {
			return nil
		}
		if q.Questions[0].Name != "www.example.com" {
			return &dns.Message{
				Header:    dns.Header{Flags: dns.NewFlagBuilder().SetQR(true).SetRA(true).SetRD(true).SetRCODE(dns.RCodeServFail).Build()},
				Questions: q.Questions,
			}
		}
		return &dns.Message{
			Header:    dns.Header{Flags: dns.NewFlagBuilder().SetQR(true).SetRA(true).SetRD(true).Build(), ANCount: 1},
			Questions: q.Questions,
			Answers: []dns.ResourceRecord{{
				Name: "www.example.com", Type: dns.TypeA, Class: dns.ClassIN,
				TTL: 300, RDLength: 4, RData: []byte{192, 0, 2, 7},
			}},
		}
	})
	defer mock.close()
	r := testResolverWithForward(t, mock)
	r.SetLocalZones(NewLocalZoneTable([]LocalZone{{Name: "corp.test", Type: LocalStatic, Records: []LocalRecord{
		mustLocalRecord(t, "web.corp.test. CNAME www.example.com."),
		mustLocalRecord(t, "broken.corp.test. CNAME fail.example.com."),
		mustLocalRecord(t, "self.corp.test. CNAME nowhere.corp.test."),
		{Name: "junk.corp.test", Type: dns.TypeCNAME, TTL: 1, RData: []byte{0x3f}},
	}}}))

	res, err := r.Resolve("web.corp.test", dns.TypeA, dns.ClassIN)
	if err != nil {
		t.Fatal(err)
	}
	if got := answerTypes(res); len(got) != 2 || got[0] != dns.TypeCNAME || got[1] != dns.TypeA {
		t.Fatalf("answer types %v", got)
	}
	if !net.IP(res.Answers[1].RData).Equal(net.IPv4(192, 0, 2, 7)) {
		t.Errorf("chased A = %v", res.Answers[1].RData)
	}

	// Outside failure keeps the partial CNAME answer.
	res, err = r.Resolve("broken.corp.test", dns.TypeA, dns.ClassIN)
	if err != nil || len(res.Answers) < 1 || res.Answers[0].Type != dns.TypeCNAME {
		t.Fatalf("broken: res=%+v err=%v", res, err)
	}
	// Target inside a local zone is not re-resolved.
	res, _ = r.Resolve("self.corp.test", dns.TypeA, dns.ClassIN)
	if len(res.Answers) != 1 {
		t.Errorf("self: %d answers", len(res.Answers))
	}
	// Malformed RDATA and qtype CNAME return the local answer untouched.
	if res, _ = r.Resolve("junk.corp.test", dns.TypeA, dns.ClassIN); len(res.Answers) != 1 {
		t.Errorf("junk: %d answers", len(res.Answers))
	}
	if res, _ = r.Resolve("web.corp.test", dns.TypeCNAME, dns.ClassIN); len(res.Answers) != 1 {
		t.Errorf("CNAME qtype: %d answers", len(res.Answers))
	}
}
