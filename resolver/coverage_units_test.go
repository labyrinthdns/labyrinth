package resolver

import (
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/labyrinthdns/labyrinth/dns"
	"github.com/labyrinthdns/labyrinth/dnssec"
)

// Unit tests for small helpers whose edge branches (nil receivers, disabled
// caches, malformed inputs) are not reached by the end-to-end suites.

func TestUnit_ServFailOutcome(t *testing.T) {
	if got := servFailOutcome(nil); got != "no response" {
		t.Errorf("nil msg: got %q", got)
	}
	refused := &dns.Message{Header: dns.Header{Flags: dns.NewFlagBuilder().SetQR(true).SetRCODE(dns.RCodeRefused).Build()}}
	if got := servFailOutcome(refused); got != "REFUSED" {
		t.Errorf("REFUSED: got %q", got)
	}
	// NOERROR with an answer that is not for the question: neither empty
	// nor an rcode failure.
	bad := &dns.Message{
		Header:  dns.Header{Flags: dns.NewFlagBuilder().SetQR(true).Build()},
		Answers: []dns.ResourceRecord{{Name: "x.example", Type: dns.TypeA, Class: dns.ClassIN, RData: []byte{1, 2, 3, 4}}},
	}
	if got := servFailOutcome(bad); got != "unusable answer" {
		t.Errorf("unusable answer: got %q", got)
	}
}

func TestUnit_NoEDNSCache(t *testing.T) {
	var nilCache *noEDNSCache
	if nilCache.Has("192.0.2.1") {
		t.Error("nil cache must report false")
	}
	nilCache.Put("192.0.2.1") // must not panic

	disabled := newNoEDNSCache(0, time.Minute)
	disabled.Put("192.0.2.1")
	if disabled.Has("192.0.2.1") {
		t.Error("capacity-0 cache must not store")
	}

	c := newNoEDNSCache(2, time.Hour)
	c.Put("192.0.2.1")
	c.mu.Lock()
	c.entries["192.0.2.1"] = time.Now().Add(-2 * time.Minute) // make it the oldest
	c.mu.Unlock()
	c.Put("192.0.2.2")
	c.Put("192.0.2.2") // re-put of an existing key at capacity: no eviction
	c.Put("192.0.2.3") // full: evicts the oldest (192.0.2.1)
	if c.Has("192.0.2.1") {
		t.Error("oldest entry should have been evicted")
	}
	if !c.Has("192.0.2.2") || !c.Has("192.0.2.3") {
		t.Error("newer entries must survive eviction")
	}

	short := newNoEDNSCache(4, time.Millisecond)
	short.Put("192.0.2.9")
	short.mu.Lock()
	short.entries["192.0.2.9"] = time.Now().Add(-time.Second)
	short.mu.Unlock()
	if short.Has("192.0.2.9") {
		t.Error("expired entry must not be reported")
	}
	short.mu.Lock()
	_, still := short.entries["192.0.2.9"]
	short.mu.Unlock()
	if still {
		t.Error("expired entry should be deleted on lookup")
	}
}

func TestUnit_FailureCacheDefaultsAndForget(t *testing.T) {
	c := newFailureCacheBackoff(10, 0, 0)
	if c.minTTL != 5*time.Second {
		t.Errorf("minTTL default = %v, want 5s", c.minTTL)
	}
	if c.maxTTL < c.minTTL {
		t.Errorf("maxTTL %v below minTTL %v", c.maxTTL, c.minTTL)
	}
	var nilCache *failureCache
	nilCache.Forget("a.example", dns.TypeA, dns.ClassIN) // no panic
	disabled := newFailureCache(0, time.Second)
	disabled.Forget("a.example", dns.TypeA, dns.ClassIN)

	c.Put("a.example", dns.TypeA, dns.ClassIN, dns.RCodeServFail, "x")
	if _, _, hit := c.Get("a.example", dns.TypeA, dns.ClassIN); !hit {
		t.Fatal("expected hit after Put")
	}
	c.Forget("a.example", dns.TypeA, dns.ClassIN)
	if _, _, hit := c.Get("a.example", dns.TypeA, dns.ClassIN); hit {
		t.Fatal("Forget did not drop the entry")
	}
}

func TestUnit_ServerCookieCacheDefaults(t *testing.T) {
	c := newServerCookieCache(4, 0)
	if c.ttl != time.Hour {
		t.Errorf("ttl default = %v, want 1h", c.ttl)
	}
	var nilCache *serverCookieCache
	if nilCache.Len() != 0 {
		t.Error("nil cache Len must be 0")
	}
}

func TestUnit_NSECZoneAndMinNegativeTTL(t *testing.T) {
	if z := nsecZoneFromAuthority(nil); z != "" {
		t.Errorf("empty authority zone = %q", z)
	}
	auth := []dns.ResourceRecord{
		{Name: "a.example.com", Type: dns.TypeNSEC},
		{Name: "Example.COM.", Type: dns.TypeSOA, TTL: 300, RData: buildSOARData()},
	}
	if z := nsecZoneFromAuthority(auth); z != "example.com" {
		t.Errorf("zone = %q, want example.com", z)
	}
	// Malformed SOA RDATA: fall back to the RR TTL.
	bad := []dns.ResourceRecord{{Name: "example.com", Type: dns.TypeSOA, TTL: 120, RData: []byte{0xff}}}
	if got := minNegativeTTL(bad); got != 120 {
		t.Errorf("minNegativeTTL(malformed SOA) = %d, want 120", got)
	}
}

func TestUnit_RFC6303EmptyName(t *testing.T) {
	if rfc6303LocallyServed(".", dns.TypePTR, dns.ClassIN) != nil {
		t.Error("root name must not be short-circuited")
	}
}

func TestUnit_LocalZoneTableZones(t *testing.T) {
	var nilTable *LocalZoneTable
	if nilTable.Zones() != nil {
		t.Error("nil table Zones() must be nil")
	}
	lz := NewLocalZoneTable([]LocalZone{{Name: "corp.internal", Type: LocalStatic}})
	zs := lz.Zones()
	if len(zs) != 1 || zs[0].Name != "corp.internal" {
		t.Fatalf("Zones() = %+v", zs)
	}
	zs[0].Name = "mutated"
	if lz.Zones()[0].Name != "corp.internal" {
		t.Error("Zones() must return a copy")
	}
}

func TestUnit_EncodeRDataErrors(t *testing.T) {
	long := make([]byte, 256)
	for i := range long {
		long[i] = 'a'
	}
	if _, err := encodeRData(dns.TypeCAA, "0 "+string(long)+" value"); err == nil {
		t.Error("CAA tag longer than 255 octets must be rejected")
	}
	if _, err := encodeRData(dns.TypeAAAA, "not-an-ip"); err == nil {
		t.Error("invalid AAAA must be rejected")
	}
}

func TestUnit_ExtractResponseECS(t *testing.T) {
	if extractResponseECS(nil) != nil {
		t.Error("nil msg")
	}
	// Additional with a non-OPT record first, then an OPT with a broken
	// ECS payload.
	badECS := dns.BuildOPTWithOptions(1232, false, []dns.EDNSOption{{Code: dns.EDNSOptionCodeECS, Data: []byte{0x00}}})
	msg := &dns.Message{Additional: []dns.ResourceRecord{
		{Name: "ns.example", Type: dns.TypeA, Class: dns.ClassIN, RData: []byte{1, 2, 3, 4}},
		badECS,
	}}
	if extractResponseECS(msg) != nil {
		t.Error("malformed ECS must yield nil")
	}
	// Unparseable OPT (truncated option header).
	broken := dns.BuildOPT(1232, false)
	broken.RData = []byte{0x00, 0x08, 0x00}
	if extractResponseECS(&dns.Message{Additional: []dns.ResourceRecord{broken}}) != nil {
		t.Error("broken OPT must yield nil")
	}
}

func TestUnit_FormErrResult(t *testing.T) {
	if _, err := formErrResult(&dns.Message{}); err == nil {
		t.Error("question-less FORMERR must be an error")
	}
	m := &dns.Message{Questions: []dns.Question{{Name: "a.example", Type: dns.TypeA, Class: dns.ClassIN}}}
	if got, err := formErrResult(m); err != nil || got != m {
		t.Errorf("formErrResult = %v, %v", got, err)
	}
}

func TestUnit_TCPPoolNilAndClosed(t *testing.T) {
	var p *tcpConnPool
	p.sweep()
	p.Close()
	if p.idleLen() != 0 {
		t.Error("nil pool idleLen")
	}

	pool := newTCPConnPool()
	a1, b1 := net.Pipe()
	a2, b2 := net.Pipe()
	defer b1.Close()
	defer b2.Close()
	pool.put("192.0.2.1:53", a1)
	pool.put("192.0.2.1:53", a2)
	// get leaves one behind for the address.
	if c := pool.get("192.0.2.1:53"); c != a2 {
		t.Fatalf("get returned %v, want most recent conn", c)
	}
	if pool.idleLen() != 1 {
		t.Fatalf("idleLen = %d, want 1", pool.idleLen())
	}
	// sweep keeps the fresh connection.
	pool.sweep()
	if pool.idleLen() != 1 {
		t.Fatalf("sweep dropped a fresh connection")
	}
	a2.Close()

	pool.Close()
	if c := pool.get("192.0.2.1:53"); c != nil {
		t.Error("closed pool must not hand out connections")
	}
}

func TestUnit_StartTCPPoolCleanup(t *testing.T) {
	(&Resolver{}).StartTCPPoolCleanup(context.Background()) // nil pool: returns at once

	r := &Resolver{tcpPool: newTCPConnPool()}
	a, b := net.Pipe()
	defer b.Close()
	r.tcpPool.put("192.0.2.1:53", a)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		r.StartTCPPoolCleanup(ctx)
		close(done)
	}()
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("StartTCPPoolCleanup did not return on cancel")
	}
	if r.tcpPool.idleLen() != 0 {
		t.Error("pool must be closed when the cleanup loop exits")
	}
}

func TestUnit_VisitedSetNilReceivers(t *testing.T) {
	var v *visitedSet
	v.MarkFailedIP("192.0.2.1")
	v.MarkTriedNS("ns.example")
	v.MarkDeadNS("ns.example")
	if v.IsFailedIP("192.0.2.1") {
		t.Error("nil set IsFailedIP")
	}

	// Lazily allocated maps.
	w := &visitedSet{budget: &reqBudget{}}
	w.MarkFailedIP("192.0.2.1")
	w.MarkTriedNS("NS.Example.")
	w.MarkDeadNS("Dead.Example.")
	if !w.IsFailedIP("192.0.2.1") || !w.IsTriedNS("ns.example") || !w.IsDeadNS("dead.example") {
		t.Error("lazily allocated maps did not record entries")
	}
	if (&visitedSet{budget: &reqBudget{}}).IsFailedIP("192.0.2.1") {
		t.Error("empty set IsFailedIP")
	}

	var b *reqBudget
	b.noteAttempt("", "192.0.2.1", "timeout")
	if b.attempts() != nil {
		t.Error("nil budget attempts")
	}
	if b.isUnreachable("192.0.2.1") {
		t.Error("nil budget isUnreachable")
	}

	parent := newVisitedSet()
	parent.nsAddrName = "ns1.example"
	child := newVisitedSetForNSAddr(parent, "")
	if child.nsAddrName != "ns1.example" || child.budget != parent.budget {
		t.Errorf("child inherits nsAddrName/budget: %+v", child)
	}
}

func TestUnit_NSListHasAlternateAddress(t *testing.T) {
	mock := startMockDNS(t, func(q *dns.Message) *dns.Message { return nil })
	defer mock.close()
	r := testResolver(t, mock)

	v := newVisitedSet()
	v.MarkTriedNS("ns.example")
	// IPv6-only alternate.
	if !nsListHasAlternateAddress([]nsEntry{{hostname: "x", ipv6: "2001:db8::1"}}, v, r) {
		t.Error("unfailed IPv6 glue is an alternate")
	}
	// No resolver: hostname-only entry is not an alternate.
	if nsListHasAlternateAddress([]nsEntry{{hostname: "ns.example"}}, v, nil) {
		t.Error("hostname-only with nil resolver")
	}
	// Tried hostname whose cached A/AAAA are failed: not an alternate.
	r.cache.StoreGlue("ns.example", dns.TypeA, dns.ClassIN, []dns.ResourceRecord{{Name: "ns.example", Type: dns.TypeA, Class: dns.ClassIN, TTL: 300, RData: []byte{192, 0, 2, 7}}})
	r.cache.StoreGlue("ns.example", dns.TypeAAAA, dns.ClassIN, []dns.ResourceRecord{{Name: "ns.example", Type: dns.TypeAAAA, Class: dns.ClassIN, TTL: 300, RData: net.ParseIP("2001:db8::7")}})
	v.MarkFailedIP("192.0.2.7")
	if !nsListHasAlternateAddress([]nsEntry{{hostname: "ns.example"}}, v, r) {
		t.Error("cached AAAA not yet failed is an alternate")
	}
	v.MarkFailedIP("2001:db8::7")
	if nsListHasAlternateAddress([]nsEntry{{hostname: "ns.example"}}, v, r) {
		t.Error("every cached address failed: no alternate")
	}
	// Cached address not failed.
	v2 := newVisitedSet()
	v2.MarkTriedNS("ns.example")
	if !nsListHasAlternateAddress([]nsEntry{{hostname: "ns.example"}}, v2, r) {
		t.Error("cached A not failed is an alternate")
	}
}

func TestUnit_ExcludeNSIPEmpty(t *testing.T) {
	in := []nsEntry{{hostname: "a", ipv4: "192.0.2.1"}}
	if got := excludeNSIP(in, ""); len(got) != 1 {
		t.Error("empty ip must be a no-op")
	}
	if got := excludeNSIP([]nsEntry{{ipv6: "2001:db8::1"}}, "2001:db8::1"); len(got) != 0 {
		t.Errorf("hostless entry whose only address is excluded must be dropped: %+v", got)
	}
}

func TestUnit_DelegationToNSListMultiAddr(t *testing.T) {
	got := delegationToNSList([]DelegationNS{{
		Hostname: "ns.example", IPv4: "192.0.2.1", IPv4s: []string{"192.0.2.1", "192.0.2.2"},
		IPv6: "2001:db8::1", IPv6s: []string{"2001:db8::1", "2001:db8::2"},
	}})
	if len(got) != 3 {
		t.Fatalf("want primary + one extra v4 + one extra v6, got %+v", got)
	}
	if got[2].ipv6 != "2001:db8::2" {
		t.Errorf("extra IPv6 candidate missing: %+v", got)
	}
}

func TestUnit_CacheDelegationIgnoresStrayRRSIG(t *testing.T) {
	mock := startMockDNS(t, func(q *dns.Message) *dns.Message { return nil })
	defer mock.close()
	r := testResolver(t, mock)
	resp := &dns.Message{Authority: []dns.ResourceRecord{
		{Name: "other.example", Type: dns.TypeNS, Class: dns.ClassIN, TTL: 300, RData: dns.BuildPlainName("ns.other.example")},
		{Name: "zone.example", Type: dns.TypeRRSIG, Class: dns.ClassIN, TTL: 300, RData: rrsigRDataWithSigner(dns.TypeNS, "example")},
		{Name: "zone.example", Type: dns.TypeRRSIG, Class: dns.ClassIN, TTL: 300, RData: rrsigRDataWithSigner(dns.TypeA, "example")},
	}}
	r.cacheDelegation(resp, "zone.example")
	if _, ok := r.cache.Get("zone.example", dns.TypeNS, dns.ClassIN); ok {
		t.Error("RRSIGs without the NS RRset must not be cached")
	}
}

func TestUnit_ResolverAccessorsWithoutValidator(t *testing.T) {
	mock := startMockDNS(t, func(q *dns.Message) *dns.Message { return nil })
	defer mock.close()
	r := testResolver(t, mock)

	r.SetDNSSECAllowSHA1(true) // no validator: no-op
	if failed := r.SetDNSSECNegativeTrustAnchors([]string{"x"}); failed != nil {
		t.Errorf("no validator must return nil, got %v", failed)
	}
	if _, on := r.DNS64Prefix(); on {
		t.Error("DNS64 must be off by default")
	}

	r.EnableDNSSEC(slog.New(slog.NewTextHandler(io.Discard, nil)))
	r.SetDNSSECAllowSHA1(true)
	if !r.DNSSECValidator().SHA1Allowed() {
		t.Error("AllowSHA1 not propagated to validator")
	}
	exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	failed := r.SetDNSSECNegativeTrustAnchors([]string{"broken.example|" + exp + "|ops", "garbage"})
	if len(failed) != 1 || !strings.HasPrefix(failed[0], "garbage") {
		t.Errorf("failed entries = %v, want [garbage]", failed)
	}
	if _, ok := r.DNSSECValidator().NTAStore().Match("www.broken.example"); !ok {
		t.Error("NTA not installed")
	}

	_, prefix, _ := net.ParseCIDR("64:ff9b::/96")
	r.config.DNS64Enabled = true
	r.config.DNS64Prefix = *prefix
	got, on := r.DNS64Prefix()
	if !on || got.String() != "64:ff9b::/96" {
		t.Errorf("DNS64Prefix = %v,%v", got, on)
	}
}

func TestUnit_ValidateDenialDisabledAndIndeterminate(t *testing.T) {
	mock := startMockDNS(t, func(q *dns.Message) *dns.Message { return nil })
	defer mock.close()
	r := testResolver(t, mock)
	if got := r.validateDenialIfEnabled(r.dnssecValidator.Load(), &dns.Message{}, "a.example", dns.TypeA); got != "" {
		t.Errorf("no validator: %q", got)
	}
	// Signed denial while no DNSKEY can be fetched.
	down := startMockDNS(t, func(q *dns.Message) *dns.Message { return answerMsg(q, dns.RCodeServFail, nil, nil) })
	defer down.close()
	r2 := testResolver(t, down)
	s := newSignedRoot(t)
	s.enable(r2)
	soa := rrSOA("a.example")
	if got := r2.validateDenialIfEnabled(r2.dnssecValidator.Load(), &dns.Message{Authority: []dns.ResourceRecord{soa, s.sign(soa)}}, "a.example", dns.TypeA); got != "bogus" {
		t.Errorf("denial without keys: %q, want bogus", got)
	}

	// A signed proof with more NSEC3 iterations than we compute (RFC 9276
	// §3.2) stays usable, without AD.
	r3, s3, _ := newSignedTestResolver(t)
	rd := append([]byte{1, 0, 1, 0, 0, 20}, make([]byte, 20)...) // 256 iterations
	rd = append(rd, 0, 1, 0x40)
	n3 := dns.ResourceRecord{Name: strings.Repeat("0", 32), Type: dns.TypeNSEC3, Class: dns.ClassIN, TTL: 300, RDLength: uint16(len(rd)), RData: rd}
	nx := &dns.Message{Header: dns.Header{Flags: uint16(dns.RCodeNXDomain)}, Authority: []dns.ResourceRecord{n3, s3.sign(n3)}}
	if got := r3.validateDenialIfEnabled(r3.dnssecValidator.Load(), nx, "a.example", dns.TypeA); got != "insecure" {
		t.Errorf("over-iterated denial: %q, want insecure", got)
	}
}

func TestUnit_InfraCacheRefreshDesyncedEntry(t *testing.T) {
	ic := NewInfraCache()
	// An entry written to the map without going through getOrCreate has no
	// heap slot; refreshing it must be a no-op, not a heap.Fix panic.
	ic.mu.Lock()
	ic.entries["192.0.2.1"] = &NSInfo{heapIndex: -1}
	ic.mu.Unlock()
	ic.RecordRTT("192.0.2.1", 10*time.Millisecond)
	if ic.GetRTT("192.0.2.1") == 0 {
		t.Error("RTT not recorded for desynced entry")
	}
}

func TestUnit_FallbackFileLogOpenErrors(t *testing.T) {
	dir := t.TempDir()
	// Parent "directory" is a regular file: MkdirAll fails.
	blocker := filepath.Join(dir, "file")
	if err := os.WriteFile(blocker, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	l := newFallbackFileLog(filepath.Join(blocker, "sub", "fallback.jsonl"))
	l.write(fallbackLogRecord{Name: "a.example"})
	if l.f != nil {
		t.Error("log opened under a regular file")
	}
	// Path is a directory: OpenFile fails.
	l2 := newFallbackFileLog(dir)
	l2.write(fallbackLogRecord{Name: "a.example"})
	if l2.f != nil {
		t.Error("log opened on a directory")
	}
	if qtypeName(65000) != "" {
		t.Error("unknown qtype must map to empty name")
	}
	if qtypeName(dns.TypeA) != "A" {
		t.Error("qtypeName(A)")
	}
}

func TestUnit_TraceNameHelpers(t *testing.T) {
	if verdictStatus(dnssec.Secure) != TraceStatusOK || verdictStatus(dnssec.Bogus) != TraceStatusError || verdictStatus(dnssec.Insecure) != TraceStatusInfo {
		t.Error("verdictStatus mapping")
	}
	if denialStatus("secure") != TraceStatusOK || denialStatus("bogus") != TraceStatusError || denialStatus("insecure") != TraceStatusInfo {
		t.Error("denialStatus mapping")
	}
	if nzs("") != "n/a" || nzs("x") != "x" {
		t.Error("nzs")
	}
	cases := map[[2]bool]string{
		{true, true}:   "no validator and skip requested",
		{true, false}:  "no validator configured",
		{false, true}:  "trace requested skip",
		{false, false}: "",
	}
	for in, want := range cases {
		if got := dnssecSkipReason(in[0], in[1]); got != want {
			t.Errorf("dnssecSkipReason(%v) = %q, want %q", in, got, want)
		}
	}
	rc := map[uint8]string{
		dns.RCodeNoError: "NOERROR", dns.RCodeFormErr: "FORMERR", dns.RCodeServFail: "SERVFAIL",
		dns.RCodeNXDomain: "NXDOMAIN", dns.RCodeNotImp: "NOTIMP", dns.RCodeRefused: "REFUSED", 9: "RCODE9",
	}
	for code, want := range rc {
		if got := rcodeName(code); got != want {
			t.Errorf("rcodeName(%d) = %q, want %q", code, got, want)
		}
	}
	cl := map[responseType]string{
		responseAnswer: "answer", responseCNAME: "cname", responseDNAME: "dname", responseReferral: "referral",
		responseNXDomain: "nxdomain", responseNoData: "nodata", responseServFail: "servfail", responseType(99): "unknown",
	}
	for rt, want := range cl {
		if got := classifyName(rt); got != want {
			t.Errorf("classifyName(%d) = %q, want %q", rt, got, want)
		}
	}
}

func TestUnit_EDECodeNames(t *testing.T) {
	codes := map[uint16]string{
		dns.EDECodeOtherError:              "Other",
		dns.EDECodeUnsupportedDNSKEYAlgo:   "Unsupported DNSKEY Algorithm",
		dns.EDECodeUnsupportedDSDigestType: "Unsupported DS Digest Type",
		dns.EDECodeForgedAnswer:            "Forged Answer",
		dns.EDECodeDNSSECIndeterminate:     "DNSSEC Indeterminate",
		dns.EDECodeSignatureExpired:        "Signature Expired",
		dns.EDECodeSignatureNotYetValid:    "Signature Not Yet Valid",
		dns.EDECodeDNSKEYMissing:           "DNSKEY Missing",
		dns.EDECodeRRSIGsMissing:           "RRSIGs Missing",
		dns.EDECodeNoZoneKeyBitSet:         "No Zone Key Bit Set",
		dns.EDECodeNSECMissing:             "NSEC Missing",
		dns.EDECodeCachedError:             "Cached Error",
		dns.EDECodeNotReady:                "Not Ready",
		dns.EDECodeCensored:                "Censored",
		dns.EDECodeStaleNXDOMAINAnswer:     "Stale NXDOMAIN Answer",
		dns.EDECodeNotAuthoritative:        "Not Authoritative",
		dns.EDECodeNotSupported:            "Not Supported",
		dns.EDECodeNetworkError:            "Network Error",
	}
	for code, want := range codes {
		if got := edeCodeName(code); got != want {
			t.Errorf("edeCodeName(%d) = %q, want %q", code, got, want)
		}
	}
}

func TestUnit_ExtractTraceEDEMalformed(t *testing.T) {
	broken := dns.BuildOPT(1232, false)
	broken.RData = []byte{0x00, 0x0f, 0x00} // truncated option header
	opts := dns.BuildOPTWithOptions(1232, false, []dns.EDNSOption{
		{Code: dns.EDNSOptionCodeCookie, Data: make([]byte, 8)}, // not EDE
		{Code: dns.EDNSOptionCodeEDE, Data: []byte{0x00}},       // too short
		dns.BuildEDEOption(dns.EDECodeNetworkError, "x"),
	})
	msg := &dns.Message{
		Header:     dns.Header{Flags: dns.NewFlagBuilder().SetQR(true).SetCD(true).Build()},
		Additional: []dns.ResourceRecord{broken, opts},
	}
	ede, cd := extractTraceEDE(msg)
	if !cd {
		t.Error("CD bit not reported")
	}
	if len(ede) != 1 || ede[0]["name"] != "Network Error" {
		t.Errorf("ede = %+v, want only the well-formed option", ede)
	}
}

func TestUnit_ErrorReporterBounds(t *testing.T) {
	var nilER *errorReporter
	if nilER.shouldSend("k", time.Now()) {
		t.Error("nil reporter must not send")
	}
	r := &Resolver{}
	r.SetErrorReporting(true)
	er := r.errorReporter.Load()
	resp := &dns.Message{EDNS0: &dns.EDNS0{Options: []dns.EDNSOption{
		{Code: dns.EDNSOptionCodeReportChannel, Data: dns.BuildPlainName("agent.example.net")},
	}}}
	// RFC 9567 §6.3: no report about a report.
	r.reportError(resp, "_er.1.broken.example.6._er.agent.example.net", dns.TypeTXT, dns.EDECodeDNSSECBogus)
	// Inflight cap reached: dropped before touching the dedup table.
	er.inflight.Store(maxInflightReports)
	r.reportError(resp, "broken.example", dns.TypeA, dns.EDECodeDNSSECBogus)
	if got := er.inflight.Load(); got != maxInflightReports {
		t.Errorf("inflight = %d, want the cap restored to %d", got, maxInflightReports)
	}
	er.mu.Lock()
	n := len(er.recent)
	er.mu.Unlock()
	if n != 0 {
		t.Errorf("dedup table has %d entries; neither report should have been sent", n)
	}
}

func TestUnit_TCPExchangeWriteFails(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			defer c.Close()
			time.Sleep(200 * time.Millisecond)
		}
	}()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.(*net.TCPConn).CloseWrite() // deadline still settable, writes fail
	r := &Resolver{config: ResolverConfig{UpstreamTimeout: time.Second}}
	if _, err := r.tcpExchange(c, []byte{1, 2, 3, 4}); err == nil {
		t.Fatal("write after CloseWrite must fail")
	}
}
