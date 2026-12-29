package resolver

import (
	"context"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/labyrinthdns/labyrinth/dns"
)

// deadIP is a loopback address with nothing listening on the mock port, so
// queries to it fail fast with ICMP port-unreachable.
const deadIP = "127.0.0.9"

type traceRun struct {
	res    *ResolveResult
	err    error
	events []TraceEvent
}

func runTrace(t *testing.T, r *Resolver, name string, qtype uint16, opts TraceOptions) traceRun {
	t.Helper()
	ch := make(chan TraceEvent)
	var out traceRun
	done := make(chan struct{})
	go func() {
		for ev := range ch {
			out.events = append(out.events, ev)
		}
		close(done)
	}()
	out.res, out.err = r.Trace(context.Background(), name, qtype, dns.ClassIN, opts, ch)
	<-done
	for i, ev := range out.events {
		if ev.Seq != uint64(i+1) {
			t.Fatalf("event %d has seq %d", i, ev.Seq)
		}
	}
	return out
}

// has reports whether an event with stage and a message containing sub was
// emitted (status "" matches any).
func (tr traceRun) has(stage string, status TraceStatus, sub string) bool {
	for _, ev := range tr.events {
		if ev.Stage == stage && (status == "" || ev.Status == status) && strings.Contains(ev.Message, sub) {
			return true
		}
	}
	return false
}

func (tr traceRun) dump() string {
	var b strings.Builder
	for _, ev := range tr.events {
		b.WriteString(ev.Stage + "/" + string(ev.Status) + ": " + ev.Message + "\n")
	}
	return b.String()
}

func (tr traceRun) last() TraceEvent {
	return tr.events[len(tr.events)-1]
}

func TestTraceCov_LocalZoneAndSpecialUseAndCache(t *testing.T) {
	mock := startMockDNS(t, func(q *dns.Message) *dns.Message {
		return answerMsg(q, dns.RCodeNoError, []dns.ResourceRecord{rrA(q.Questions[0].Name, 192, 0, 2, 1)}, nil)
	})
	defer mock.close()
	r := testResolver(t, mock)

	// No local zones configured.
	tr := runTrace(t, r, "www.example.com", dns.TypeA, TraceOptions{})
	if !tr.has("local-zones", TraceStatusInfo, "local zones disabled") || !tr.has("cache", TraceStatusInfo, "answer cache miss") {
		t.Fatalf("missing stages:\n%s", tr.dump())
	}
	if tr.res == nil || tr.res.RCODE != dns.RCodeNoError || len(tr.res.Answers) != 1 {
		t.Fatalf("result %+v err %v", tr.res, tr.err)
	}
	if !tr.has("dnssec", TraceStatusInfo, "DNSSEC validation skipped") {
		t.Errorf("no dnssec skip event:\n%s", tr.dump())
	}
	if tr.last().Stage != "finish" || tr.last().Status != TraceStatusOK {
		t.Errorf("last event %+v", tr.last())
	}

	// Cache hit.
	r.cache.Store("cached.example.com", dns.TypeA, dns.ClassIN, []dns.ResourceRecord{rrA("cached.example.com", 192, 0, 2, 2)}, nil)
	tr = runTrace(t, r, "Cached.Example.com.", dns.TypeA, TraceOptions{})
	if !tr.has("cache", TraceStatusOK, "answer cache hit") || !tr.has("finish", TraceStatusOK, "cache hit") {
		t.Fatalf("cache hit not traced:\n%s", tr.dump())
	}

	// Local zone answer, and a miss falling through.
	r.SetLocalZones(NewLocalZoneTable([]LocalZone{{
		Name: "corp.internal", Type: LocalStatic,
		Records: []LocalRecord{{Name: "host.corp.internal", Type: dns.TypeA, TTL: 60, RData: []byte{10, 0, 0, 5}}},
	}}))
	tr = runTrace(t, r, "host.corp.internal", dns.TypeA, TraceOptions{})
	if !tr.has("local-zones", TraceStatusOK, "answered from local zone") || tr.res == nil || len(tr.res.Answers) != 1 {
		t.Fatalf("local zone not traced:\n%s", tr.dump())
	}
	tr = runTrace(t, r, "foo.onion", dns.TypeA, TraceOptions{})
	if !tr.has("local-zones", TraceStatusInfo, "no local zone match") || !tr.has("local-zones", TraceStatusOK, "special-use") {
		t.Fatalf("special-use not traced:\n%s", tr.dump())
	}
	if tr.res == nil || tr.res.RCODE != dns.RCodeNXDomain {
		t.Errorf(".onion result %+v", tr.res)
	}
}

func TestTraceCov_ForwardZone(t *testing.T) {
	mock := startMockDNS(t, func(q *dns.Message) *dns.Message {
		m := answerMsg(q, dns.RCodeNoError, []dns.ResourceRecord{rrA(q.Questions[0].Name, 192, 0, 2, 3)}, nil)
		m.Header.Flags |= 1 << 5 // AD
		return m
	})
	defer mock.close()
	r := testResolverWithForward(t, mock)
	r.config.DNSSECEnabled = true

	tr := runTrace(t, r, "www.example.com", dns.TypeA, TraceOptions{BypassCache: true})
	if !tr.has("cache", TraceStatusInfo, "cache bypassed") || !tr.has("forward-zones", "", "matched (stub=false)") {
		t.Fatalf("forward not traced:\n%s", tr.dump())
	}
	if !tr.has("upstream", TraceStatusOK, "forward "+mock.ip+" answered") {
		t.Fatalf("no forward upstream event:\n%s", tr.dump())
	}
	if tr.res == nil || tr.res.DNSSECStatus != "secure" {
		t.Errorf("AD from forwarder must map to secure with DNSSEC on: %+v", tr.res)
	}

	// Every forwarder down, no fallback configured: the error is surfaced.
	r.SetForwardTable(NewForwardTable([]ForwardZone{{Name: "example.com", Addrs: []string{deadIP}}}))
	tr = runTrace(t, r, "www.example.com", dns.TypeA, TraceOptions{BypassCache: true})
	if tr.err == nil || !tr.has("upstream", TraceStatusWarn, "forward query to "+deadIP+" failed") {
		t.Fatalf("dead forwarder: err=%v\n%s", tr.err, tr.dump())
	}
	if !tr.has("finish", TraceStatusError, "resolution failed") {
		t.Errorf("no failure finish:\n%s", tr.dump())
	}

	// No addresses at all: generic error.
	res, err := r.traceForward(newTracer(context.Background(), discardEvents(t)), nil, "www.example.com", dns.TypeA, dns.ClassIN)
	if err == nil || res.RCODE != dns.RCodeServFail || !strings.Contains(err.Error(), "all upstreams unreachable") {
		t.Errorf("empty forward list: %+v %v", res, err)
	}
}

// discardEvents returns a channel whose events are drained until the test ends.
func discardEvents(t *testing.T) chan TraceEvent {
	ch := make(chan TraceEvent)
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	go func() {
		for {
			select {
			case <-ch:
			case <-stop:
				return
			}
		}
	}()
	return ch
}

func TestTraceCov_StubZoneReferralAndQMin(t *testing.T) {
	// Root refers "corp" to ns.corp (glue 127.0.0.1); ns.corp answers.
	mock := startMockDNS(t, func(q *dns.Message) *dns.Message {
		qn := strings.ToLower(q.Questions[0].Name)
		qt := q.Questions[0].Type
		if qt == dns.TypeA {
			return answerMsg(q, dns.RCodeNoError, []dns.ResourceRecord{rrA(qn, 10, 1, 1, 1)}, nil)
		}
		return answerMsg(q, dns.RCodeNoError, nil, []dns.ResourceRecord{rrSOA("corp")})
	})
	defer mock.close()
	r := testResolverWithStub(t, mock)
	r.config.QMinEnabled = true
	tr := runTrace(t, r, "a.host.internal.corp", dns.TypeA, TraceOptions{SkipDNSSEC: true})
	if !tr.has("forward-zones", "", "stub=true") {
		t.Fatalf("stub not traced:\n%s", tr.dump())
	}
	if !tr.has("classify", TraceStatusInfo, "qmin: minimised query did not yield a referral") {
		t.Fatalf("qmin re-ask not traced:\n%s", tr.dump())
	}
	if tr.res == nil || len(tr.res.Answers) != 1 {
		t.Fatalf("stub result %+v err %v\n%s", tr.res, tr.err, tr.dump())
	}
}

// delegResponder refers deleg.com to the given NS set the first time the
// root sees qname; every later query for qname is answered by answer().
// Hostnames under glueless.net resolve via addrs (A) / addrs6 (AAAA).
type delegMock struct {
	ns      []string           // NS hostnames for deleg.com
	glue    map[string][4]byte // in-bailiwick glue
	addrs   map[string][4]byte // glueless.net A answers
	addrs6  map[string]string  // glueless.net AAAA answers
	answer  func(q *dns.Message) *dns.Message
	referNx atomic.Int32
}

func (d *delegMock) respond(q *dns.Message) *dns.Message {
	qn := strings.ToLower(q.Questions[0].Name)
	qt := q.Questions[0].Type
	if strings.HasSuffix(qn, ".glueless.net") {
		if ip, ok := d.addrs[qn]; ok && qt == dns.TypeA {
			return answerMsg(q, dns.RCodeNoError, []dns.ResourceRecord{rrA(qn, ip[:]...)}, nil)
		}
		if ip6, ok := d.addrs6[qn]; ok && qt == dns.TypeAAAA {
			rd := parseIP16(ip6)
			return answerMsg(q, dns.RCodeNoError, []dns.ResourceRecord{{Name: qn, Type: dns.TypeAAAA, Class: dns.ClassIN, TTL: 300, RDLength: 16, RData: rd}}, nil)
		}
		return answerMsg(q, dns.RCodeNoError, nil, []dns.ResourceRecord{rrSOA("glueless.net")})
	}
	if d.referNx.Add(1) == 1 {
		m := &dns.Message{
			Header:    dns.Header{Flags: dns.NewFlagBuilder().SetQR(true).Build()},
			Questions: q.Questions,
		}
		for _, h := range d.ns {
			m.Authority = append(m.Authority, rrNS("deleg.com", h))
			if ip, ok := d.glue[h]; ok {
				m.Additional = append(m.Additional, rrA(h, ip[:]...))
			}
		}
		return m
	}
	return d.answer(q)
}

func parseIP16(s string) []byte {
	return []byte(net.ParseIP(s).To16())
}

func aAnswer(q *dns.Message) *dns.Message {
	return answerMsg(q, dns.RCodeNoError, []dns.ResourceRecord{rrA(q.Questions[0].Name, 192, 0, 2, 50)}, nil)
}

func TestTraceCov_PendingGluelessNSAfterGlueFails(t *testing.T) {
	d := &delegMock{
		ns:     []string{"ns1.deleg.com", "ns2.glueless.net"},
		glue:   map[string][4]byte{"ns1.deleg.com": {127, 0, 0, 9}},
		addrs:  map[string][4]byte{"ns2.glueless.net": {127, 0, 0, 1}},
		answer: aAnswer,
	}
	mock := startMockDNS(t, d.respond)
	defer mock.close()
	r := testResolver(t, mock)
	r.config.UpstreamRetries = 1
	r.config.UpstreamTimeout = 500 * time.Millisecond

	tr := runTrace(t, r, "www.deleg.com", dns.TypeA, TraceOptions{BypassCache: true})
	if !tr.has("delegation", TraceStatusOK, "referred to zone \"deleg.com\" with 2 NS (1 glue)") {
		t.Fatalf("delegation not traced:\n%s", tr.dump())
	}
	if !tr.has("upstream", TraceStatusWarn, "ns "+deadIP) {
		t.Fatalf("dead glue not traced:\n%s", tr.dump())
	}
	if !tr.has("ns-resolve", TraceStatusInfo, "ns2.glueless.net") {
		t.Fatalf("pending hostname not resolved:\n%s", tr.dump())
	}
	if tr.res == nil || tr.res.RCODE != dns.RCodeNoError || len(tr.res.Answers) != 1 {
		t.Fatalf("result %+v err %v\n%s", tr.res, tr.err, tr.dump())
	}
}

func TestTraceCov_AllGluelessReferral(t *testing.T) {
	d := &delegMock{
		ns:     []string{"nsa.glueless.net"},
		addrs:  map[string][4]byte{"nsa.glueless.net": {127, 0, 0, 1}},
		answer: aAnswer,
	}
	mock := startMockDNS(t, d.respond)
	defer mock.close()
	r := testResolver(t, mock)
	tr := runTrace(t, r, "www.deleg.com", dns.TypeA, TraceOptions{BypassCache: true})
	if !tr.has("delegation", TraceStatusOK, "with 1 NS (1 glue)") {
		t.Fatalf("glueless NS not resolved inline:\n%s", tr.dump())
	}
	if tr.res == nil || len(tr.res.Answers) != 1 {
		t.Fatalf("result %+v err %v\n%s", tr.res, tr.err, tr.dump())
	}
}

func TestTraceCov_PendingAAAAOnlyUnreachable(t *testing.T) {
	d := &delegMock{
		ns:     []string{"ns1.deleg.com", "ns6.glueless.net"},
		glue:   map[string][4]byte{"ns1.deleg.com": {127, 0, 0, 9}},
		addrs6: map[string]string{"ns6.glueless.net": "::1"},
		answer: aAnswer,
	}
	mock := startMockDNS(t, d.respond)
	defer mock.close()
	r := testResolver(t, mock)
	r.config.UpstreamRetries = 1
	r.config.UpstreamTimeout = 300 * time.Millisecond
	tr := runTrace(t, r, "www.deleg.com", dns.TypeA, TraceOptions{BypassCache: true})
	if !tr.has("ns-resolve", "", "ns6.glueless.net") {
		t.Fatalf("AAAA-only NS not tried:\n%s", tr.dump())
	}
	if !tr.has("iterative-step", TraceStatusError, "no reachable nameserver") {
		t.Fatalf("exhaustion not traced:\n%s", tr.dump())
	}
	if !tr.has("fallback", TraceStatusError, "did not produce an answer") {
		t.Fatalf("fallback attempt not traced:\n%s", tr.dump())
	}
	if tr.res == nil || tr.res.RCODE != dns.RCodeServFail || tr.res.FailureReason != "no-reachable-authority" {
		t.Fatalf("result %+v", tr.res)
	}
	if tr.last().Status != TraceStatusError {
		t.Errorf("SERVFAIL finish must be an error event: %+v", tr.last())
	}
}

func TestTraceCov_ReferralWithoutUsableNS(t *testing.T) {
	d := &delegMock{
		ns:     []string{"nsx.glueless.net"}, // resolves to nothing
		answer: aAnswer,
	}
	mock := startMockDNS(t, d.respond)
	defer mock.close()
	r := testResolver(t, mock)
	tr := runTrace(t, r, "www.deleg.com", dns.TypeA, TraceOptions{BypassCache: true})
	if !tr.has("iterative-step", TraceStatusError, "no reachable nameserver") {
		t.Fatalf("unresolvable glueless NS:\n%s", tr.dump())
	}
}

func TestTraceCov_EmptyNoErrorBecomesNODATA(t *testing.T) {
	mock := startMockDNS(t, func(q *dns.Message) *dns.Message {
		// NOERROR, no records, no AA: Unbound's empty_nodata shape.
		return &dns.Message{Header: dns.Header{Flags: dns.NewFlagBuilder().SetQR(true).Build()}, Questions: q.Questions}
	})
	defer mock.close()
	r := testResolver(t, mock)
	tr := runTrace(t, r, "gslb.example.com", dns.TypeAAAA, TraceOptions{BypassCache: true})
	if !tr.has("classify", TraceStatusInfo, "treating as NODATA") {
		t.Fatalf("empty NOERROR not treated as NODATA:\n%s", tr.dump())
	}
	if tr.res == nil || tr.res.RCODE != dns.RCodeNoError || len(tr.res.Answers) != 0 {
		t.Fatalf("result %+v", tr.res)
	}
}

func TestTraceCov_EmptyNoErrorWithValidator(t *testing.T) {
	s := newSignedRoot(t)
	base := signedZoneResponder(s)
	mock := startMockDNS(t, func(q *dns.Message) *dns.Message {
		if q.Questions[0].Name == "gslb.example.com" {
			return &dns.Message{Header: dns.Header{Flags: dns.NewFlagBuilder().SetQR(true).Build()}, Questions: q.Questions}
		}
		return base(q)
	})
	defer mock.close()
	r := testResolver(t, mock)
	s.enable(r)
	tr := runTrace(t, r, "gslb.example.com", dns.TypeAAAA, TraceOptions{BypassCache: true})
	// An empty NOERROR carries no RRSIG, which is fine in an unsigned zone.
	if tr.res == nil || tr.res.RCODE != dns.RCodeNoError || tr.res.DNSSECStatus != "insecure" {
		t.Fatalf("result %+v\n%s", tr.res, tr.dump())
	}
}

func TestTraceCov_LameSelfReferral(t *testing.T) {
	// deep.com answers with an AA referral back to its own zone. It does not
	// descend, so it is not followed; an authoritative reply carrying the
	// zone's own NS RRset is NODATA (nonDescendingReferralType).
	mock := startMockDNS(t, func(q *dns.Message) *dns.Message {
		return &dns.Message{
			Header:     dns.Header{Flags: dns.NewFlagBuilder().SetQR(true).Build()},
			Questions:  q.Questions,
			Authority:  []dns.ResourceRecord{rrNS("deep.com", "ns.deep.com")},
			Additional: []dns.ResourceRecord{rrA("ns.deep.com", 127, 0, 0, 1)},
		}
	})
	defer mock.close()
	r := testResolver(t, mock)
	tr := runTrace(t, r, "a.b.c.deep.com", dns.TypeA, TraceOptions{BypassCache: true})
	if tr.res == nil || tr.res.RCODE != dns.RCodeNoError || len(tr.res.Answers) != 0 {
		t.Fatalf("result %+v\n%s", tr.res, tr.dump())
	}
	if !tr.has("classify", TraceStatusInfo, "classified as nodata") {
		t.Fatalf("no classify event:\n%s", tr.dump())
	}
}

func TestTraceCov_MaxDepthReached(t *testing.T) {
	const qname = "q.l5.l4.l3.l2.l1.chain.com"
	labels := strings.Split(qname, ".")
	var n atomic.Int32
	mock := startMockDNS(t, func(q *dns.Message) *dns.Message {
		// Each answer refers one label deeper toward qname.
		i := int(n.Add(1))
		if i > 5 {
			i = 5
		}
		zone := strings.Join(labels[len(labels)-2-i:], ".")
		return &dns.Message{
			Header:     dns.Header{Flags: dns.NewFlagBuilder().SetQR(true).Build()},
			Questions:  q.Questions,
			Authority:  []dns.ResourceRecord{rrNS(zone, "ns."+zone)},
			Additional: []dns.ResourceRecord{rrA("ns."+zone, 127, 0, 0, 1)},
		}
	})
	defer mock.close()
	r := testResolver(t, mock)
	tr := runTrace(t, r, qname, dns.TypeA, TraceOptions{BypassCache: true, MaxDepth: 2})
	if !tr.has("iterative-step", TraceStatusError, "max iterative depth reached") {
		t.Fatalf("max depth not traced:\n%s", tr.dump())
	}
	if tr.res == nil || tr.res.RCODE != dns.RCodeServFail {
		t.Fatalf("result %+v", tr.res)
	}
}

func TestTraceCov_NXDOMAINAndNODATAUnsigned(t *testing.T) {
	mock := startMockDNS(t, func(q *dns.Message) *dns.Message {
		if strings.HasPrefix(q.Questions[0].Name, "nx.") {
			return answerMsg(q, dns.RCodeNXDomain, nil, []dns.ResourceRecord{rrSOA("example.com")})
		}
		return answerMsg(q, dns.RCodeNoError, nil, []dns.ResourceRecord{rrSOA("example.com")})
	})
	defer mock.close()
	r := testResolver(t, mock)
	tr := runTrace(t, r, "nx.example.com", dns.TypeA, TraceOptions{BypassCache: true})
	if tr.res == nil || tr.res.RCODE != dns.RCodeNXDomain || tr.last().Status != TraceStatusWarn {
		t.Fatalf("NXDOMAIN: %+v last=%+v", tr.res, tr.last())
	}
	if _, ok := r.cache.Get("nx.example.com", dns.TypeA, dns.ClassIN); !ok {
		t.Error("trace NXDOMAIN not negatively cached")
	}
	tr = runTrace(t, r, "nodata.example.com", dns.TypeAAAA, TraceOptions{BypassCache: true})
	if tr.res == nil || tr.res.RCODE != dns.RCodeNoError || len(tr.res.Answers) != 0 {
		t.Fatalf("NODATA: %+v", tr.res)
	}
}

func TestTraceCov_CNAMEEdgeCases(t *testing.T) {
	mock := startMockDNS(t, func(q *dns.Message) *dns.Message {
		qn := strings.ToLower(q.Questions[0].Name)
		switch qn {
		case "root-target.example.com":
			return answerMsg(q, dns.RCodeNoError, []dns.ResourceRecord{rrCNAME(qn, ".")}, nil)
		case "loop-a.example.com":
			return answerMsg(q, dns.RCodeNoError, []dns.ResourceRecord{rrCNAME(qn, "loop-b.example.com")}, nil)
		case "loop-b.example.com":
			return answerMsg(q, dns.RCodeNoError, []dns.ResourceRecord{rrCNAME(qn, "loop-a.example.com")}, nil)
		case "c1.example.com":
			return answerMsg(q, dns.RCodeNoError, []dns.ResourceRecord{rrCNAME(qn, "c2.example.com")}, nil)
		case "c2.example.com":
			return answerMsg(q, dns.RCodeNoError, []dns.ResourceRecord{rrCNAME(qn, "c3.example.com")}, nil)
		case "x.rootdn.example.com":
			return answerMsg(q, dns.RCodeNoError, []dns.ResourceRecord{rrDNAME("rootdn.example.com", ".")}, nil)
		case "x.dn.example.com":
			return answerMsg(q, dns.RCodeNoError, []dns.ResourceRecord{rrDNAME("dn.example.com", "target.example.net")}, nil)
		}
		return aAnswer(q)
	})
	defer mock.close()
	r := testResolver(t, mock)
	opts := TraceOptions{BypassCache: true}

	tr := runTrace(t, r, "root-target.example.com", dns.TypeA, opts)
	if !tr.has("cname", TraceStatusError, "no target") || tr.res.RCODE != dns.RCodeServFail {
		t.Errorf("CNAME to root:\n%s", tr.dump())
	}
	tr = runTrace(t, r, "loop-a.example.com", dns.TypeA, opts)
	if !tr.has("cname", TraceStatusError, "CNAME loop detected") || tr.res.RCODE != dns.RCodeServFail {
		t.Errorf("CNAME loop:\n%s", tr.dump())
	}
	tr = runTrace(t, r, "c1.example.com", dns.TypeA, TraceOptions{BypassCache: true, MaxCNAMEDepth: 1})
	if !tr.has("cname", TraceStatusError, "CNAME chain longer than 1") || tr.err == nil {
		t.Errorf("CNAME too long: err=%v\n%s", tr.err, tr.dump())
	}
	tr = runTrace(t, r, "x.rootdn.example.com", dns.TypeA, opts)
	if !tr.has("dname", TraceStatusError, "no usable target") {
		t.Errorf("DNAME to root:\n%s", tr.dump())
	}
	tr = runTrace(t, r, "x.dn.example.com", dns.TypeA, opts)
	if !tr.has("dname", TraceStatusInfo, "x.dn.example.com → x.target.example.net") || tr.res == nil || len(tr.res.Answers) != 1 {
		t.Errorf("DNAME substitution:\n%s", tr.dump())
	}
}

func TestTraceCov_QMinFallbackQueryFails(t *testing.T) {
	// The minimised NS query gets an answer-shaped reply (no referral), and
	// the full re-ask times out: the trace must move on and report it.
	var full atomic.Int32
	mock := startMockDNS(t, func(q *dns.Message) *dns.Message {
		if q.Questions[0].Type == dns.TypeNS {
			return answerMsg(q, dns.RCodeNoError, nil, []dns.ResourceRecord{rrSOA("com")})
		}
		full.Add(1)
		return nil // drop: timeout
	})
	defer mock.close()
	r := testResolver(t, mock)
	r.config.QMinEnabled = true
	r.config.UpstreamRetries = 1
	r.config.UpstreamTimeout = 150 * time.Millisecond
	tr := runTrace(t, r, "www.example.com", dns.TypeA, TraceOptions{BypassCache: true})
	if !tr.has("upstream", TraceStatusWarn, "qmin fallback to "+mock.ip+" failed") {
		t.Fatalf("qmin fallback failure not traced:\n%s", tr.dump())
	}
	if full.Load() == 0 {
		t.Error("full question never asked")
	}
}

func TestTraceCov_ContextCancelled(t *testing.T) {
	mock := startMockDNS(t, aAnswer)
	defer mock.close()
	r := testResolver(t, mock)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	ch := make(chan TraceEvent) // never read: every emit sees ctx.Done
	res, err := r.Trace(ctx, "www.example.com", dns.TypeA, dns.ClassIN, TraceOptions{BypassCache: true}, ch)
	if err == nil || res != nil {
		t.Fatalf("cancelled trace: res=%+v err=%v", res, err)
	}
	if _, open := <-ch; open {
		t.Error("events channel must be closed")
	}
}

func TestTraceCov_FallbackRecovers(t *testing.T) {
	primary := startMockDNS(t, func(q *dns.Message) *dns.Message {
		return &dns.Message{Header: dns.Header{Flags: dns.NewFlagBuilder().SetQR(true).SetRCODE(dns.RCodeServFail).Build()}, Questions: q.Questions}
	})
	defer primary.close()
	r := testResolver(t, primary)
	// Fallback "public resolver" on another loopback address, same port.
	fb := startMockDNSAt(t, "127.0.0.2", primary.port, func(q *dns.Message) *dns.Message {
		m := &dns.Message{
			Header:    dns.Header{Flags: dns.NewFlagBuilder().SetQR(true).SetRD(true).SetRA(true).Build()},
			Questions: q.Questions,
			Answers:   []dns.ResourceRecord{rrA(q.Questions[0].Name, 198, 51, 100, 7)},
		}
		return m
	})
	defer fb.close()
	r.config.FallbackResolvers = []string{"127.0.0.2"}
	tr := runTrace(t, r, "www.example.com", dns.TypeA, TraceOptions{BypassCache: true})
	if !tr.has("fallback", TraceStatusWarn, "trying fallback resolvers") || !tr.has("fallback", TraceStatusOK, "fallback resolvers answered") {
		t.Fatalf("fallback not traced:\n%s", tr.dump())
	}
	if tr.res == nil || len(tr.res.Answers) != 1 || !tr.has("finish", TraceStatusOK, "done (fallback)") {
		t.Fatalf("result %+v\n%s", tr.res, tr.dump())
	}
}

func TestTraceCov_FinishNilResult(t *testing.T) {
	mock := startMockDNS(t, aAnswer)
	defer mock.close()
	r := testResolver(t, mock)
	tracer := newTracer(context.Background(), discardEvents(t))
	res, err := r.traceFinishWithFallback(tracer, nil, nil, "www.example.com", dns.TypeA, dns.ClassIN, TraceOptions{}, false)
	if res != nil || err == nil || !strings.Contains(err.Error(), "empty result") {
		t.Fatalf("nil result: %+v %v", res, err)
	}
}

// startMockDNSAt is startMockDNS bound to an explicit loopback address and
// port, so a test can run a second "server" reachable on the shared
// UpstreamPort (e.g. a public fallback resolver at 127.0.0.2).
func startMockDNSAt(t *testing.T, ip, port string, responder func(q *dns.Message) *dns.Message) *mockDNSServer {
	t.Helper()
	udp, err := net.ListenPacket("udp", net.JoinHostPort(ip, port))
	if err != nil {
		t.Skipf("cannot bind %s:%s: %v", ip, port, err)
	}
	tcp, err := net.Listen("tcp", net.JoinHostPort(ip, port))
	if err != nil {
		udp.Close()
		t.Skipf("cannot bind tcp %s:%s: %v", ip, port, err)
	}
	m := &mockDNSServer{udpConn: udp, tcpLn: tcp, port: port, ip: ip, responds: responder}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			query, err := dns.Unpack(buf[:n])
			if err != nil {
				continue
			}
			resp := m.responds(query)
			if resp == nil {
				continue
			}
			resp.Header.ID = query.Header.ID
			ensureAAOnAuthoritativeReply(resp)
			out := make([]byte, 4096)
			packed, err := dns.Pack(resp, out)
			if err != nil {
				continue
			}
			udp.WriteTo(packed, addr)
		}
	}()
	go func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	return m
}

func TestTraceCov_ReferralWithEmptyNSTarget(t *testing.T) {
	mock := startMockDNS(t, func(q *dns.Message) *dns.Message {
		return &dns.Message{
			Header:    dns.Header{Flags: dns.NewFlagBuilder().SetQR(true).Build()},
			Questions: q.Questions,
			Authority: []dns.ResourceRecord{rrNS("deleg.com", ".")},
		}
	})
	defer mock.close()
	r := testResolver(t, mock)
	tr := runTrace(t, r, "www.deleg.com", dns.TypeA, TraceOptions{BypassCache: true})
	if !tr.has("delegation", TraceStatusError, "referral has no usable NS records") || tr.res == nil || tr.res.RCODE != dns.RCodeServFail {
		t.Fatalf("%+v\n%s", tr.res, tr.dump())
	}
}
