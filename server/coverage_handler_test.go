package server

import (
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/labyrinthdns/labyrinth/cache"
	"github.com/labyrinthdns/labyrinth/dns"
	"github.com/labyrinthdns/labyrinth/dnssec"
	"github.com/labyrinthdns/labyrinth/metrics"
	"github.com/labyrinthdns/labyrinth/resolver"
	"github.com/labyrinthdns/labyrinth/security"
)

// fakeResolver returns a canned result, so each response path of Handle can be
// driven without an upstream.
type fakeResolver struct {
	result *resolver.ResolveResult
	err    error
	dns64  *net.IPNet
	calls  int
}

func (f *fakeResolver) ResolveWithECSAndCD(string, uint16, uint16, *dns.ECSOption, bool) (*resolver.ResolveResult, error) {
	f.calls++
	return f.result, f.err
}
func (f *fakeResolver) DNSSECValidator() *dnssec.Validator { return nil }
func (f *fakeResolver) DNS64Prefix() (net.IPNet, bool) {
	if f.dns64 == nil {
		return net.IPNet{}, false
	}
	return *f.dns64, true
}

func fakeHandler(f *fakeResolver) *MainHandler {
	m := metrics.NewMetrics()
	h := NewMainHandler(nil, cache.NewCache(1000, 1, 86400, 3600, m), nil, nil, nil, m, discardLogger())
	h.resolver = f
	return h
}

var (
	udpClient = &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 4242}
	tcpClient = &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 4242}
)

func aRecord(name string, ip ...byte) dns.ResourceRecord {
	return dns.ResourceRecord{Name: name, Type: dns.TypeA, Class: dns.ClassIN, TTL: 300, RDLength: uint16(len(ip)), RData: ip}
}

func okResult(rrs ...dns.ResourceRecord) *resolver.ResolveResult {
	return &resolver.ResolveResult{Answers: rrs}
}

// ednsQuery packs a query whose OPT carries opts.
func ednsQuery(t *testing.T, name string, qtype uint16, opts ...dns.EDNSOption) []byte {
	t.Helper()
	return packMsg(t, &dns.Message{
		Header:     dns.Header{ID: 7, Flags: dns.NewFlagBuilder().SetRD(true).Build()},
		Questions:  []dns.Question{{Name: name, Type: qtype, Class: dns.ClassIN}},
		Additional: []dns.ResourceRecord{dns.BuildOPTWithOptions(1232, false, opts)},
	})
}

func packMsg(t *testing.T, m *dns.Message) []byte {
	t.Helper()
	b, err := dns.Pack(m, make([]byte, maxDNSMessageSize))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func handle(t *testing.T, h *MainHandler, query []byte, addr net.Addr) *dns.Message {
	t.Helper()
	resp, err := h.Handle(query, addr)
	if err != nil {
		t.Fatalf("Handle: %v", err)
	}
	m, err := dns.Unpack(resp)
	if err != nil {
		t.Fatalf("response does not parse: %v (%x)", err, resp)
	}
	return m
}

func hasEDE(m *dns.Message, code uint16) bool {
	if m.EDNS0 == nil {
		return false
	}
	for _, o := range m.EDNS0.Options {
		if o.Code == dns.EDNSOptionCodeEDE && len(o.Data) >= 2 && binary.BigEndian.Uint16(o.Data) == code {
			return true
		}
	}
	return false
}

func wantReply(t *testing.T, m *dns.Message, rcode uint8, answers int) {
	t.Helper()
	if m.Header.RCODE() != rcode || len(m.Answers) != answers {
		t.Fatalf("rcode=%d answers=%d, want rcode=%d answers=%d", m.Header.RCODE(), len(m.Answers), rcode, answers)
	}
}

func TestHandle_BogusVerdict(t *testing.T) {
	for _, edns := range []bool{true, false} {
		h := fakeHandler(&fakeResolver{result: &resolver.ResolveResult{
			RCODE: dns.RCodeServFail, DNSSECStatus: "bogus", DNSSECReason: dnssec.ReasonDNSKEYMissing.String(),
			Answers: []dns.ResourceRecord{aRecord("bogus.test", 1, 2, 3, 4)},
		}})
		q := buildTestQuery("bogus.test", dns.TypeA)
		if edns {
			q = ednsQuery(t, "bogus.test", dns.TypeA)
		}
		m := handle(t, h, q, udpClient)
		wantReply(t, m, dns.RCodeServFail, 0)
		if (m.EDNS0 != nil) != edns {
			t.Errorf("edns query=%v, response OPT=%v", edns, m.EDNS0 != nil)
		}
		code, _ := dns.BogusReasonToEDE(dnssec.ReasonDNSKEYMissing.String())
		if edns && !hasEDE(m, code) {
			t.Errorf("missing EDE %d", code)
		}
	}
}

func TestHandle_UnknownRCODE(t *testing.T) {
	h := fakeHandler(&fakeResolver{result: &resolver.ResolveResult{RCODE: 13}})
	var got string
	h.OnQuery = func(_, _, _, rcode string, _ bool, _ float64) { got = rcode }
	wantReply(t, handle(t, h, buildTestQuery("odd.test", dns.TypeA), udpClient), 13, 0)
	if got != "UNKNOWN" {
		t.Errorf("rcode label = %q", got)
	}
}

func TestHandle_PrivateFilterKeepsCacheClean(t *testing.T) {
	f := &fakeResolver{result: okResult(aRecord("rebind.test", 10, 0, 0, 1), aRecord("rebind.test", 8, 8, 8, 8))}
	h := fakeHandler(f)
	h.SetPrivateFilter(true)
	m := handle(t, h, ednsQuery(t, "rebind.test", dns.TypeA), udpClient)
	wantReply(t, m, dns.RCodeNoError, 1)
	if !hasEDE(m, dns.EDECodeForgedAnswer) {
		t.Error("filtered answer must carry EDE Forged Answer")
	}
	h.SetPrivateFilter(false)
	wantReply(t, handle(t, h, buildTestQuery("rebind.test", dns.TypeA), udpClient), dns.RCodeNoError, 1)
	if f.calls != 1 {
		t.Errorf("second query was not served from cache (%d resolutions)", f.calls)
	}
}

func TestFilterPrivateAddresses_DNS64(t *testing.T) {
	_, prefix, _ := net.ParseCIDR("64:ff9b::/96")
	h := fakeHandler(&fakeResolver{dns64: prefix})
	aaaa := func(ip string) dns.ResourceRecord {
		return dns.ResourceRecord{Name: "x", Type: dns.TypeAAAA, RData: net.ParseIP(ip).To16()}
	}
	got := h.filterPrivateAddresses([]dns.ResourceRecord{
		aaaa("64:ff9b::808:808"), // embeds 8.8.8.8
		aaaa("64:ff9b::a00:1"),   // embeds 10.0.0.1
		aaaa("2606:4700::1111"),  // outside the prefix, public
		aaaa("fd00::1"),          // outside the prefix, private
	})
	if len(got) != 2 || !net.IP(got[0].RData).Equal(net.ParseIP("64:ff9b::808:808")) || !net.IP(got[1].RData).Equal(net.ParseIP("2606:4700::1111")) {
		t.Fatalf("kept %d records: %v", len(got), got)
	}
}

func TestHandle_ScopedECSAnswerIsPerSubnet(t *testing.T) {
	f := &fakeResolver{result: okResult(aRecord("geo.test", 9, 9, 9, 9))}
	f.result.UpstreamECS = &dns.ECSOption{Family: 1, SourcePrefixLen: 24, ScopePrefixLen: 20, Address: net.IPv4(8, 8, 8, 0)}
	h := fakeHandler(f)
	h.SetECS(true, 24)
	query := func(ip net.IP) []byte {
		return ednsQuery(t, "geo.test", dns.TypeA, dns.BuildECS(&dns.ECSOption{Family: 1, SourcePrefixLen: 24, Address: ip}))
	}
	for i, want := range []int{1, 1, 2} { // same subnet hits, another subnet misses
		ip := net.IPv4(8, 8, 8, 0)
		if i == 2 {
			ip = net.IPv4(9, 9, 9, 0)
		}
		m := handle(t, h, query(ip), udpClient)
		wantReply(t, m, dns.RCodeNoError, 1)
		if f.calls != want {
			t.Fatalf("query %d: %d resolutions, want %d", i, f.calls, want)
		}
		if e, err := dns.ExtractECSFromOPT(m.EDNS0); err != nil || e == nil || e.ScopePrefixLen != 20 {
			t.Fatalf("query %d: echoed ECS = %+v, %v", i, e, err)
		}
	}
}

func TestHandle_FailureEDECodes(t *testing.T) {
	h := fakeHandler(&fakeResolver{result: &resolver.ResolveResult{RCODE: dns.RCodeServFail, FromFailureCache: true}})
	m := handle(t, h, ednsQuery(t, "dead.test", dns.TypeA), udpClient)
	if !hasEDE(m, dns.EDECodeNoReachableAuthority) || !hasEDE(m, dns.EDECodeCachedError) {
		t.Fatalf("EDE options: %+v", m.EDNS0)
	}
}

func TestHandle_ResolverErrorEDNSAndPlain(t *testing.T) {
	h := fakeHandler(&fakeResolver{err: errors.New("boom")})
	m := handle(t, h, ednsQuery(t, "err1.test", dns.TypeA), udpClient)
	wantReply(t, m, dns.RCodeServFail, 0)
	if !hasEDE(m, dns.EDECodeNetworkError) {
		t.Error("missing EDE Network Error")
	}
	wantReply(t, handle(t, h, buildTestQuery("err2.test", dns.TypeA), udpClient), dns.RCodeServFail, 0)
}

func TestHandle_SynthesizedAnswerEDE(t *testing.T) {
	f := okResult(aRecord("synth.test", 1, 1, 1, 1))
	f.Synthesized = true
	if m := handle(t, fakeHandler(&fakeResolver{result: f}), ednsQuery(t, "synth.test", dns.TypeA), udpClient); !hasEDE(m, dns.EDECodeSynthesized) {
		t.Error("missing EDE Synthesized")
	}
}

// An answer that cannot be encoded in 64 KiB must produce SERVFAIL, not
// silence: every transport drops the query when Handle returns an error.
func TestHandle_UnencodableAnswerIsServfail(t *testing.T) {
	big := dns.ResourceRecord{Name: "big.test", Type: dns.TypeTXT, Class: dns.ClassIN, TTL: 1, RDLength: 40000, RData: make([]byte, 40000)}
	h := fakeHandler(&fakeResolver{result: okResult(big, big)})
	wantReply(t, handle(t, h, buildTestQuery("big.test", dns.TypeTXT), tcpClient), dns.RCodeServFail, 0)
}

func TestHandle_UnencodableLocalAnswerIsServfail(t *testing.T) {
	h := fakeHandler(&fakeResolver{})
	if h.isOwnDesignatedName("dns.test") {
		t.Error("no DDR config: nothing is our own name")
	}
	h.SetDDR(dns.DDRConfig{TargetName: "dns.test.", DoTEnabled: true})
	h.SetResolverInfo(dns.ResolverInfo{InfoURL: strings.Repeat("u", 70000)})
	wantReply(t, handle(t, h, buildTestQuery("dns.test", dns.TypeRESINFO), tcpClient), dns.RCodeServFail, 0)

	h.SetResolverInfo(dns.ResolverInfo{QnameMinimisation: true})
	wantReply(t, handle(t, h, buildTestQuery("dns.test", dns.TypeRESINFO), udpClient), dns.RCodeNoError, 1)
}

func TestHandle_DDRMalformedDesignationIsNodata(t *testing.T) {
	h := fakeHandler(&fakeResolver{})
	h.SetDDR(dns.DDRConfig{TargetName: "dns.test", DoHEnabled: true, DoHPath: strings.Repeat("p", 70000)})
	wantReply(t, handle(t, h, buildTestQuery(dns.DDRQueryName, dns.TypeSVCB), udpClient), dns.RCodeNoError, 0)
}

func TestHandle_BlockedWithEDNSCarriesEDE(t *testing.T) {
	h := fakeHandler(&fakeResolver{})
	h.SetBlocklist(&mockBlocklist{blocked: map[string]bool{"ads.test": true}, blockingMode: "nxdomain"})
	m := handle(t, h, ednsQuery(t, "ads.test", dns.TypeA), udpClient)
	wantReply(t, m, dns.RCodeNXDomain, 0)
	if !hasEDE(m, dns.EDECodeBlocked) {
		t.Error("missing EDE Blocked")
	}
}

func TestHandle_RefusalsCarryEDEOnlyForEDNS(t *testing.T) {
	limited := fakeHandler(&fakeResolver{result: okResult()})
	limited.limiter = security.NewRateLimiter(0.0001, 1)
	limited.limiter.Allow("192.0.2.1") // use up the burst
	m := handle(t, limited, ednsQuery(t, "x.test", dns.TypeA), udpClient)
	wantReply(t, m, dns.RCodeRefused, 0)
	if !hasEDE(m, dns.EDECodeFiltered) {
		t.Error("rate limit: missing EDE Filtered")
	}

	acl, err := security.NewACL(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := acl.AddZoneACL(security.ZoneACLConfig{Zone: "secret.test", Deny: []string{"192.0.2.0/24"}}); err != nil {
		t.Fatal(err)
	}
	zoned := fakeHandler(&fakeResolver{result: okResult()})
	zoned.acl = acl
	m = handle(t, zoned, ednsQuery(t, "a.secret.test", dns.TypeA), udpClient)
	wantReply(t, m, dns.RCodeRefused, 0)
	if !hasEDE(m, dns.EDECodeProhibited) {
		t.Error("zone ACL: missing EDE Prohibited")
	}

	chaos := packMsg(t, &dns.Message{Questions: []dns.Question{{Name: "version.bind", Type: dns.TypeTXT, Class: 3}}})
	wantReply(t, handle(t, fakeHandler(&fakeResolver{}), chaos, udpClient), dns.RCodeRefused, 0)
}

func TestHandle_NonOPTAdditionalIsIgnored(t *testing.T) {
	h := fakeHandler(&fakeResolver{result: okResult(aRecord("add.test", 1, 1, 1, 1))})
	q := packMsg(t, &dns.Message{
		Questions:  []dns.Question{{Name: "add.test", Type: dns.TypeA, Class: dns.ClassIN}},
		Additional: []dns.ResourceRecord{aRecord("glue.test", 1, 2, 3, 4), dns.BuildOPT(1232, false)},
	})
	wantReply(t, handle(t, h, q, udpClient), dns.RCodeNoError, 1)
}

func TestHandle_AggressiveNSEC3FromCache(t *testing.T) {
	f := &fakeResolver{result: okResult()}
	h := fakeHandler(f)
	owner := sha1.Sum([]byte("\x04host\x07example\x03com\x00"))
	next := append([]byte(nil), owner[:]...)
	next[19]++
	rdata := append([]byte{1, 0, 0, 0, 0, 20}, next...)
	rdata = append(rdata, 0, 1, 0x40) // type bitmap: A
	h.cache.RegisterNSEC3Interval("example.com", 300, []dns.ResourceRecord{
		{Name: "example.com", Type: dns.TypeSOA, Class: dns.ClassIN, TTL: 300, RDLength: 22, RData: make([]byte, 22)},
		{Name: base32.HexEncoding.WithPadding(base32.NoPadding).EncodeToString(owner[:]) + ".example.com",
			Type: dns.TypeNSEC3, Class: dns.ClassIN, TTL: 300, RDLength: uint16(len(rdata)), RData: rdata},
	})
	m := handle(t, h, ednsQuery(t, "host.example.com", dns.TypeAAAA), udpClient)
	wantReply(t, m, dns.RCodeNoError, 0)
	if f.calls != 0 || !hasEDE(m, dns.EDECodeSynthesized) {
		t.Errorf("resolutions=%d, edns=%+v", f.calls, m.EDNS0)
	}
}

func TestHandle_RRLOnFreshAnswers(t *testing.T) {
	name := "rrl.test"
	q := buildTestQuery(name, dns.TypeA)
	run := func(slip int, addr net.Addr) ([]byte, error) {
		h := fakeHandler(&fakeResolver{result: okResult(aRecord(name, 1, 1, 1, 1))})
		h.rrl = security.NewRRL(1, slip, 24, 56)
		for h.rrl.AllowResponse("192.0.2.1", name, "NOERROR") == security.RRLAllow {
		}
		return h.Handle(q, addr)
	}
	if resp, err := run(0, udpClient); err != nil || resp != nil {
		t.Errorf("drop: resp=%x err=%v", resp, err)
	}
	resp, err := run(1, udpClient)
	if err != nil || len(resp) < 12 || resp[2]&0x02 == 0 {
		t.Errorf("slip over UDP must set TC: %x %v", resp, err)
	}
	resp, err = run(1, tcpClient)
	if err != nil || len(resp) < 12 || resp[2]&0x02 != 0 || resp[7] != 1 {
		t.Errorf("slip over TCP must deliver the answer: %x %v", resp, err)
	}
}

func TestHandle_RRLOnStaleAnswers(t *testing.T) {
	h := fakeHandler(&fakeResolver{err: errors.New("upstream down")})
	h.cache = cache.NewCacheWithStale(100, 1, 3600, 3600, true, 30, metrics.NewMetrics())
	soa := dns.ResourceRecord{Name: "stale.test", Type: dns.TypeSOA, Class: dns.ClassIN, TTL: 1, RData: buildSOAForStaleTest(t)}
	soa.RDLength = uint16(len(soa.RData))
	h.cache.StoreNegative("stale.test", dns.TypeA, dns.ClassIN, cache.NegNXDomain, 13, []dns.ResourceRecord{soa})
	time.Sleep(1100 * time.Millisecond) // let the 1 s negative TTL pass

	var got string
	h.OnQuery = func(_, _, _, rcode string, _ bool, _ float64) { got = rcode }
	wantReply(t, handle(t, h, buildTestQuery("stale.test", dns.TypeA), udpClient), 13, 0)
	if got != "NOERROR" {
		t.Errorf("unnamed stale rcode label = %q", got)
	}
	h.rrl = security.NewRRL(1, 0, 24, 56)
	for h.rrl.AllowResponse("192.0.2.1", "stale.test", "NOERROR") == security.RRLAllow {
	}
	if resp, err := h.Handle(buildTestQuery("stale.test", dns.TypeA), udpClient); err != nil || resp != nil {
		t.Errorf("stale RRL drop: %x %v", resp, err)
	}
}

func TestBuildOutboundECS_Policy(t *testing.T) {
	h := testHandler()
	if h.buildOutboundECS(&dns.EDNS0{}) != nil {
		t.Error("ECS unset: must not forward")
	}
	h.SetECS(true, 0) // 0 = RFC defaults, /24 and /56
	build := func(e dns.ECSOption) *dns.ECSOption {
		return h.buildOutboundECS(&dns.EDNS0{Options: []dns.EDNSOption{dns.BuildECS(&e)}})
	}
	if h.buildOutboundECS(&dns.EDNS0{}) != nil {
		t.Error("client sent no ECS: must not synthesise one")
	}
	if e := build(dns.ECSOption{Family: 1, Address: net.IPv4zero}); e == nil || e.SourcePrefixLen != 0 {
		t.Errorf("/0 opt-out not preserved: %+v", e)
	}
	if e := build(dns.ECSOption{Family: 1, SourcePrefixLen: 32, Address: net.IPv4(8, 8, 8, 8)}); e == nil || e.SourcePrefixLen != 24 || !e.Address.Equal(net.IPv4(8, 8, 8, 0)) {
		t.Errorf("IPv4 not capped to /24: %+v", e)
	}
	if e := build(dns.ECSOption{Family: 2, SourcePrefixLen: 128, Address: net.ParseIP("2606:4700::1111")}); e == nil || e.SourcePrefixLen != 56 {
		t.Errorf("IPv6 not capped to /56: %+v", e)
	}
	if e := build(dns.ECSOption{Family: 1, SourcePrefixLen: 24, Address: net.IPv4(10, 0, 0, 0)}); e != nil {
		t.Errorf("private source forwarded: %+v", e)
	}
}

func TestHandlerAccessors(t *testing.T) {
	h := testHandler()
	if h.Metrics() == nil || h.CookiesEnforce() {
		t.Error("unexpected defaults")
	}
	h.SetCookiesEnforce(true)
	if !h.CookiesEnforce() {
		t.Error("SetCookiesEnforce not reflected")
	}
	if got := h.filterPrivateAddresses([]dns.ResourceRecord{aRecord("x", 10, 0, 0, 1)}); len(got) != 0 {
		t.Error("nil resolver: private address kept")
	}
}

// nearlyFullResponse is within a few octets of the 64 KiB ceiling, so
// appending any option no longer fits.
func nearlyFullResponse(t *testing.T) []byte {
	t.Helper()
	const rdlen = maxDNSMessageSize - 12 - 1 - 10 - 11 // header, owner, RR header, OPT
	return packMsg(t, &dns.Message{
		Answers:    []dns.ResourceRecord{{Type: dns.TypeTXT, Class: dns.ClassIN, RDLength: rdlen, RData: make([]byte, rdlen)}},
		Additional: []dns.ResourceRecord{dns.BuildOPT(1232, false)},
	})
}

// Every raw-response decorator must return its input untouched when it cannot
// parse it or the result would not fit.
func TestRawResponseDecorators_LeaveInputOnFailure(t *testing.T) {
	h := testHandler()
	h.EnableCookiesWithSecret(make([]byte, 16))
	ecs := &dns.ECSOption{Family: 1, SourcePrefixLen: 24, Address: net.IPv4(8, 8, 8, 0)}
	cookie := &dns.EDNS0{Options: []dns.EDNSOption{{Code: dns.EDNSOptionCodeCookie, Data: make([]byte, 8)}}}
	full := nearlyFullResponse(t)
	for name, in := range map[string][]byte{"garbage": {1, 2, 3}, "full": full} {
		for fn, out := range map[string][]byte{
			"appendECS": appendECSToResponse(in, ecs),
			"addEDE":    h.addEDEToRawResponse(in, dns.EDECodeBlocked, "blocked"),
			"addCookie": h.addCookieToResponse(in, cookie, "192.0.2.1"),
		} {
			if string(out) != string(in) {
				t.Errorf("%s on %s input changed the response", fn, name)
			}
		}
	}
	if out := appendECSToResponse(full, nil); len(out) != len(full) {
		t.Error("nil ECS must be a no-op")
	}
	if out := h.addCookieToResponse(full, nil, "192.0.2.1"); len(out) != len(full) {
		t.Error("nil EDNS must be a no-op")
	}
}

func TestAppendECS_CreatesOPTAndSkipsOtherAdditional(t *testing.T) {
	ecs := &dns.ECSOption{Family: 1, SourcePrefixLen: 24, Address: net.IPv4(8, 8, 8, 0)}
	in := packMsg(t, &dns.Message{Additional: []dns.ResourceRecord{aRecord("glue.test", 1, 2, 3, 4)}})
	m, err := dns.Unpack(appendECSToResponse(in, ecs))
	if err != nil || m.EDNS0 == nil || len(m.Additional) != 2 {
		t.Fatalf("OPT not created: %+v %v", m, err)
	}
}

func TestResponseHasEDNSOption_Edges(t *testing.T) {
	in := packMsg(t, &dns.Message{Additional: []dns.ResourceRecord{aRecord("glue.test", 1, 2, 3, 4)}})
	if responseHasEDNSOption(in, dns.EDNSOptionCodeCookie) {
		t.Error("no OPT present")
	}
	bad := dns.BuildOPT(1232, false)
	bad.RData, bad.RDLength = []byte{0, 10, 0, 200}, 4 // option length runs past RDATA
	if responseHasEDNSOption(packMsg(t, &dns.Message{Additional: []dns.ResourceRecord{bad}}), dns.EDNSOptionCodeCookie) {
		t.Error("malformed OPT")
	}
}

// Builders must report, not hide, a message that cannot be encoded.
func TestBuilders_UnencodableQuestion(t *testing.T) {
	h := fakeHandler(&fakeResolver{})
	q := dns.Question{Name: strings.Repeat("a", 64) + ".test", Type: dns.TypeA, Class: dns.ClassIN}
	msg := &dns.Message{Questions: []dns.Question{q}}
	entry := &cache.Entry{}
	_, errANY := h.buildMinimalANYResponse(msg, q)
	_, errDDR := h.buildDDRResponse(msg, q)
	_, errInfo := h.buildRESINFOResponse(msg, q)
	_, errCache := h.buildCacheResponseECS(msg, entry, nil)
	_, errResp := h.buildResponse(msg, okResult())
	for name, err := range map[string]error{"ANY": errANY, "DDR": errDDR, "RESINFO": errInfo, "cache": errCache, "response": errResp} {
		if err == nil {
			t.Errorf("%s: no error for an unencodable question", name)
		}
	}
}

func TestMaybeTruncateUDP_OversizedOrBrokenQuestion(t *testing.T) {
	h := testHandler()
	long := oversizedQuestionQuery()
	if out := h.maybeTruncateUDP(append([]byte(nil), long...), &dns.Message{}); len(out) != 12 || out[4] != 0 || out[5] != 0 {
		t.Errorf("oversized question: %d octets, qdcount %x", len(out), out[4:6])
	}
	broken := make([]byte, 2000)
	broken[5] = 1
	broken[12] = 0x40 // invalid label type
	if out := h.maybeTruncateUDP(broken, &dns.Message{}); len(out) != 12 {
		t.Errorf("broken question: %d octets", len(out))
	}
}

// A question name that is a compression pointer into the header flags decodes
// in the query but not in the reply, whose flags differ. The error builders
// then fall back to the plain error.
func TestErrorBuilders_QuestionPointsIntoHeader(t *testing.T) {
	h := testHandler()
	q := []byte{0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 2, 0, 1, 0, 1}
	if _, err := dns.Unpack(q); err != nil {
		t.Fatalf("query must parse for this case: %v", err)
	}
	bv, _ := h.buildBadVersResponse(q)
	bc, _ := h.buildBadCookieResponse(q, nil, "192.0.2.1")
	ede, _ := h.buildErrorWithEDE(q, dns.RCodeRefused, dns.EDECodeProhibited, "x")
	for name, resp := range map[string][]byte{"badvers": bv, "badcookie": bc, "ede": ede} {
		if len(resp) != len(q) || resp[2]&0x80 == 0 {
			t.Errorf("%s: %x", name, resp)
		}
	}
}

func TestBuildErrorWithEDE_TooLargeFallsBack(t *testing.T) {
	const n = (maxDNSMessageSize - 12) / 5
	q := make([]byte, 12, 12+n*5)
	binary.BigEndian.PutUint16(q[4:6], n)
	for i := 0; i < n; i++ {
		q = append(q, 0, 0, 1, 0, 1)
	}
	resp, err := testHandler().buildErrorWithEDE(q, dns.RCodeRefused, dns.EDECodeProhibited, "does not fit")
	if err != nil || len(resp) != len(q) {
		t.Fatalf("len=%d err=%v", len(resp), err)
	}
}

func TestDecorateResponse_UnparsedQuery(t *testing.T) {
	h := testHandler()
	h.SetNSID("node-1")
	resp := packMsg(t, &dns.Message{Header: dns.Header{Flags: 0x8000}, Additional: []dns.ResourceRecord{dns.BuildOPT(1232, false)}})

	if out := h.decorateResponse([]byte{1}, resp, nil, udpClient); string(out) != string(resp) {
		t.Error("malformed query must not be decorated")
	}
	q := ednsQuery(t, "x.test", dns.TypeA, dns.EDNSOption{Code: dns.EDNSOptionCodeNSID})
	m, err := dns.Unpack(h.decorateResponse(q, resp, nil, udpClient))
	if err != nil || m.EDNS0 == nil || len(m.EDNS0.Options) != 1 || string(m.EDNS0.Options[0].Data) != "node-1" {
		t.Errorf("NSID missing on a refusal before parsing: %+v %v", m, err)
	}
}

func TestHandle_PanicIsLogged(t *testing.T) {
	h := fakeHandler(nil)
	h.resolver = nil // resolving dereferences it
	wantReply(t, handle(t, h, buildTestQuery("panic.test", dns.TypeA), udpClient), dns.RCodeServFail, 0)
}
