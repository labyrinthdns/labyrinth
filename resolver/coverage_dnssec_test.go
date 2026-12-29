package resolver

import (
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/labyrinthdns/labyrinth/dns"
)

// signedZoneResponder serves a small zone whose every RRset is signed by the
// fixture root key, plus a few deliberately broken (expired-signature) names.
// Names outside the table get an unsigned A answer (Insecure).
func signedZoneResponder(s *signedRoot) func(q *dns.Message) *dns.Message {
	return func(q *dns.Message) *dns.Message {
		if len(q.Questions) == 0 {
			return nil
		}
		qn := strings.ToLower(q.Questions[0].Name)
		qt := q.Questions[0].Type
		switch {
		case qt == dns.TypeDNSKEY && (qn == "" || qn == "."):
			return answerMsg(q, dns.RCodeNoError, s.dnskeyRRset(), nil)
		case qt == dns.TypeDS && qn != "" && !strings.Contains(qn, "."):
			// TLDs are unsigned delegations, so unsigned answers are Insecure.
			nsec := rrNSEC(qn, qn+"0", dns.TypeNS, dns.TypeRRSIG, dns.TypeNSEC)
			return answerMsg(q, dns.RCodeNoError, nil, []dns.ResourceRecord{rrSOA(""), nsec, s.sign(nsec)})
		case qt == dns.TypeDS || qt == dns.TypeDNSKEY:
			// No intermediate zone cuts in this fixture.
			soa := rrSOA("example.com")
			return answerMsg(q, dns.RCodeNoError, nil, []dns.ResourceRecord{soa})
		case qn == "secure.example.com":
			a := rrA(qn, 192, 0, 2, 10)
			return answerMsg(q, dns.RCodeNoError, []dns.ResourceRecord{a, s.sign(a)}, nil)
		case qn == "alias.example.com":
			c := rrCNAME(qn, "secure.example.com")
			return answerMsg(q, dns.RCodeNoError, []dns.ResourceRecord{c, s.sign(c)}, nil)
		case qn == "badalias.example.com":
			c := rrCNAME(qn, "secure.example.com")
			return answerMsg(q, dns.RCodeNoError, []dns.ResourceRecord{c, s.expiredSig(c)}, nil)
		case qn == "bad.example.com":
			a := rrA(qn, 192, 0, 2, 66)
			return answerMsg(q, dns.RCodeNoError, []dns.ResourceRecord{a, s.expiredSig(a)}, nil)
		case strings.HasSuffix(qn, ".dn.example.com"):
			d := rrDNAME("dn.example.com", "target.example.net")
			other := rrCNAME("unrelated.example.org", "elsewhere.example.org")
			return answerMsg(q, dns.RCodeNoError, []dns.ResourceRecord{d, s.sign(d), other}, nil)
		case strings.HasSuffix(qn, ".baddn.example.com"):
			d := rrDNAME("baddn.example.com", "target.example.net")
			return answerMsg(q, dns.RCodeNoError, []dns.ResourceRecord{d, s.expiredSig(d)}, nil)
		case qn == "nx.example.com" || qn == "nx2.example.com":
			soa := rrSOA("example.com")
			nsec := rrNSEC("example.com", "secure.example.com", dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeNSEC, dns.TypeDNSKEY)
			return answerMsg(q, dns.RCodeNXDomain, nil, []dns.ResourceRecord{soa, s.sign(soa), nsec, s.sign(nsec)})
		case qn == "badnx.example.com":
			soa := rrSOA("example.com")
			nsec := rrNSEC("example.com", "secure.example.com", dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeNSEC)
			return answerMsg(q, dns.RCodeNXDomain, nil, []dns.ResourceRecord{soa, s.expiredSig(soa), nsec, s.expiredSig(nsec)})
		case qn == "nodata.example.com" && qt != dns.TypeA:
			soa := rrSOA("example.com")
			nsec := rrNSEC("nodata.example.com", "secure.example.com", dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC)
			return answerMsg(q, dns.RCodeNoError, nil, []dns.ResourceRecord{soa, s.sign(soa), nsec, s.sign(nsec)})
		case qn == "badnodata.example.com":
			soa := rrSOA("example.com")
			nsec := rrNSEC("badnodata.example.com", "secure.example.com", dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC)
			return answerMsg(q, dns.RCodeNoError, nil, []dns.ResourceRecord{soa, s.expiredSig(soa), nsec, s.expiredSig(nsec)})
		}
		return answerMsg(q, dns.RCodeNoError, []dns.ResourceRecord{rrA(qn, 192, 0, 2, 99)}, nil)
	}
}

func newSignedTestResolver(t *testing.T) (*Resolver, *signedRoot, *mockDNSServer) {
	t.Helper()
	s := newSignedRoot(t)
	mock := startMockDNS(t, signedZoneResponder(s))
	t.Cleanup(mock.close)
	r := testResolver(t, mock)
	r.config.DNSSECEnabled = true
	s.enable(r)
	return r, s, mock
}

func TestDNSSECFixture_SecureAnswer(t *testing.T) {
	r, _, _ := newSignedTestResolver(t)
	res, err := r.Resolve("secure.example.com", dns.TypeA, dns.ClassIN)
	if err != nil {
		t.Fatal(err)
	}
	if res.RCODE != dns.RCodeNoError || res.DNSSECStatus != "secure" {
		t.Fatalf("rcode=%d status=%q, want NOERROR/secure", res.RCODE, res.DNSSECStatus)
	}
}

func TestDNSSECFixture_SecureCNAMEChain(t *testing.T) {
	r, _, _ := newSignedTestResolver(t)
	res, err := r.Resolve("alias.example.com", dns.TypeA, dns.ClassIN)
	if err != nil {
		t.Fatal(err)
	}
	if res.DNSSECStatus != "secure" {
		t.Fatalf("status=%q, want secure for a fully signed chain", res.DNSSECStatus)
	}
	var sawCNAME, sawA bool
	for _, rr := range res.Answers {
		sawCNAME = sawCNAME || rr.Type == dns.TypeCNAME
		sawA = sawA || rr.Type == dns.TypeA
	}
	if !sawCNAME || !sawA {
		t.Fatalf("answers lack CNAME+A: %+v", res.Answers)
	}
}

func TestDNSSECFixture_BogusCNAMEHop(t *testing.T) {
	r, _, _ := newSignedTestResolver(t)
	res, err := r.Resolve("badalias.example.com", dns.TypeA, dns.ClassIN)
	if err != nil {
		t.Fatal(err)
	}
	if res.RCODE != dns.RCodeServFail || res.DNSSECStatus != "bogus" {
		t.Fatalf("rcode=%d status=%q, want SERVFAIL/bogus", res.RCODE, res.DNSSECStatus)
	}
	if res.DNSSECReason != "signature-expired" {
		t.Errorf("reason=%q, want signature-expired", res.DNSSECReason)
	}
}

func TestDNSSECFixture_DNAMEWithSignedRecordAndForeignCNAME(t *testing.T) {
	r, _, _ := newSignedTestResolver(t)
	res, err := r.Resolve("x.dn.example.com", dns.TypeA, dns.ClassIN)
	if err != nil {
		t.Fatal(err)
	}
	if res.RCODE != dns.RCodeNoError {
		t.Fatalf("rcode=%d", res.RCODE)
	}
	// DNAME hop Secure, target answer unsigned: the chain is Insecure.
	if res.DNSSECStatus != "insecure" {
		t.Errorf("status=%q, want insecure", res.DNSSECStatus)
	}
	var dname, dnameSig, synth, foreign bool
	for _, rr := range res.Answers {
		switch rr.Type {
		case dns.TypeDNAME:
			dname = true
		case dns.TypeRRSIG:
			if p, err := dns.ParseRRSIG(rr.RData, 0); err == nil && p.TypeCovered == dns.TypeDNAME {
				dnameSig = true
			}
		case dns.TypeCNAME:
			if rr.Name == "x.dn.example.com" {
				synth = true
			} else {
				foreign = true
			}
		}
	}
	if !dname || !dnameSig || !synth || !foreign {
		t.Errorf("dname=%v sig=%v synth=%v foreign=%v answers=%+v", dname, dnameSig, synth, foreign, res.Answers)
	}
}

func TestDNSSECFixture_BogusDNAME(t *testing.T) {
	r, _, _ := newSignedTestResolver(t)
	res, err := r.Resolve("x.baddn.example.com", dns.TypeA, dns.ClassIN)
	if err != nil {
		t.Fatal(err)
	}
	if res.RCODE != dns.RCodeServFail || res.DNSSECStatus != "bogus" {
		t.Fatalf("rcode=%d status=%q, want SERVFAIL/bogus", res.RCODE, res.DNSSECStatus)
	}
}

func TestDNSSECFixture_SecureNXDOMAINRegistersAggressiveNSEC(t *testing.T) {
	r, _, _ := newSignedTestResolver(t)
	res, err := r.Resolve("nx.example.com", dns.TypeA, dns.ClassIN)
	if err != nil {
		t.Fatal(err)
	}
	if res.RCODE != dns.RCodeNXDomain || res.DNSSECStatus != "secure" {
		t.Fatalf("rcode=%d status=%q, want NXDOMAIN/secure", res.RCODE, res.DNSSECStatus)
	}
	// RFC 8198: another name inside the authenticated NSEC gap is now
	// answerable from cache.
	if _, ok := r.cache.LookupNSECCovers("other.example.com", dns.ClassIN); !ok {
		t.Error("secure NXDOMAIN did not register its NSEC interval")
	}
}

func TestDNSSECFixture_BogusDenials(t *testing.T) {
	r, _, _ := newSignedTestResolver(t)
	for _, tc := range []struct {
		name  string
		qtype uint16
	}{
		{"badnx.example.com", dns.TypeA},
		{"badnodata.example.com", dns.TypeAAAA},
	} {
		res, err := r.Resolve(tc.name, tc.qtype, dns.ClassIN)
		if err != nil {
			t.Fatal(err)
		}
		if res.RCODE != dns.RCodeServFail || res.DNSSECStatus != "bogus" {
			t.Errorf("%s: rcode=%d status=%q, want SERVFAIL/bogus", tc.name, res.RCODE, res.DNSSECStatus)
		}
	}
}

func TestDNSSECFixture_SecureNODATA(t *testing.T) {
	r, _, _ := newSignedTestResolver(t)
	res, err := r.Resolve("nodata.example.com", dns.TypeAAAA, dns.ClassIN)
	if err != nil {
		t.Fatal(err)
	}
	if res.RCODE != dns.RCodeNoError || len(res.Answers) != 0 || res.DNSSECStatus != "secure" {
		t.Fatalf("rcode=%d answers=%d status=%q, want NODATA/secure", res.RCODE, len(res.Answers), res.DNSSECStatus)
	}
}

// TestDNSSECFixture_BogusReportsToAgentDomain drives RFC 9567 end to end: a
// bogus answer whose server advertises a Report-Channel makes the resolver
// send one TXT report query for the agent domain, and only one per window.
func TestDNSSECFixture_BogusReportsToAgentDomain(t *testing.T) {
	s := newSignedRoot(t)
	base := signedZoneResponder(s)
	var reports atomic.Int32
	reported := make(chan string, 4)
	mock := startMockDNS(t, func(q *dns.Message) *dns.Message {
		if len(q.Questions) == 0 {
			return nil
		}
		qn := strings.ToLower(q.Questions[0].Name)
		if strings.HasPrefix(qn, "_er.") {
			reports.Add(1)
			reported <- qn
			return answerMsg(q, dns.RCodeNoError, nil, []dns.ResourceRecord{rrSOA("agent.example.net")})
		}
		resp := base(q)
		if qn == "bad.example.com" {
			rc := dns.BuildPlainName("agent.example.net")
			resp.Additional = append(resp.Additional, dns.BuildOPTWithOptions(1232, true, []dns.EDNSOption{
				{Code: dns.EDNSOptionCodeReportChannel, Data: rc},
			}))
		}
		return resp
	})
	defer mock.close()
	r := testResolver(t, mock)
	r.config.DNSSECEnabled = true
	s.enable(r)
	r.SetErrorReporting(true)

	res, err := r.Resolve("bad.example.com", dns.TypeA, dns.ClassIN)
	if err != nil {
		t.Fatal(err)
	}
	if res.RCODE != dns.RCodeServFail || res.DNSSECStatus != "bogus" {
		t.Fatalf("rcode=%d status=%q", res.RCODE, res.DNSSECStatus)
	}
	select {
	case qn := <-reported:
		if !strings.HasSuffix(qn, "._er.agent.example.net") || !strings.Contains(qn, "bad.example.com") {
			t.Errorf("report qname %q", qn)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no RFC 9567 report was sent")
	}

	// Same failure again inside the dedup window: no second report. The
	// failure cache must not short-circuit (bogus is not failure-cached), so
	// this really re-validates.
	r.failureCache.Forget("bad.example.com", dns.TypeA, dns.ClassIN)
	r.cache.Flush()
	if _, err := r.Resolve("bad.example.com", dns.TypeA, dns.ClassIN); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(deadline) {
		if r.errorReporter.Load().inflight.Load() == 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if n := reports.Load(); n != 1 {
		t.Errorf("report queries = %d, want exactly 1 (dedup)", n)
	}
}

func TestDNSSECFixture_TraceVerdicts(t *testing.T) {
	r, _, _ := newSignedTestResolver(t)
	opts := TraceOptions{BypassCache: true}

	cases := []struct {
		name   string
		qtype  uint16
		rcode  uint8
		status string
		event  string // expected dnssec-stage message fragment
	}{
		{"secure.example.com", dns.TypeA, dns.RCodeNoError, "secure", "validator verdict: Secure"},
		{"bad.example.com", dns.TypeA, dns.RCodeServFail, "bogus", "validator verdict: Bogus"},
		{"www.unsigned.example.net", dns.TypeA, dns.RCodeNoError, "insecure", "validator verdict: Insecure"},
		{"alias.example.com", dns.TypeA, dns.RCodeNoError, "secure", "CNAME hop alias.example.com → secure.example.com: Secure"},
		{"badalias.example.com", dns.TypeA, dns.RCodeServFail, "bogus", "CNAME hop badalias.example.com → secure.example.com: Bogus"},
		{"nx.example.com", dns.TypeA, dns.RCodeNXDomain, "secure", "NXDOMAIN denial proof: secure"},
		{"badnx.example.com", dns.TypeA, dns.RCodeServFail, "bogus", "NXDOMAIN denial proof: bogus"},
		{"nodata.example.com", dns.TypeAAAA, dns.RCodeNoError, "secure", "NODATA denial proof: secure"},
		{"badnodata.example.com", dns.TypeAAAA, dns.RCodeServFail, "bogus", "NODATA denial proof: bogus"},
	}
	for _, tc := range cases {
		tr := runTrace(t, r, tc.name, tc.qtype, opts)
		if tr.res == nil || tr.res.RCODE != tc.rcode || tr.res.DNSSECStatus != tc.status {
			t.Errorf("%s: result %+v, want rcode=%d status=%q\n%s", tc.name, tr.res, tc.rcode, tc.status, tr.dump())
			continue
		}
		if !tr.has("dnssec", "", tc.event) {
			t.Errorf("%s: missing dnssec event %q\n%s", tc.name, tc.event, tr.dump())
		}
	}

	// Per-RRSIG steps are surfaced: a good signature yields an "ok" step,
	// an expired one an error step naming the stage.
	tr := runTrace(t, r, "secure.example.com", dns.TypeA, opts)
	if !tr.has("dnssec", TraceStatusOK, "[verify-ok] ok (A) signer=.") {
		t.Errorf("verify-ok step missing:\n%s", tr.dump())
	}
	tr = runTrace(t, r, "bad.example.com", dns.TypeA, opts)
	if !tr.has("dnssec", TraceStatusError, "[expired] bogus (A)") {
		t.Errorf("expired step missing:\n%s", tr.dump())
	}

	// SkipDNSSEC with a validator present.
	tr = runTrace(t, r, "bad.example.com", dns.TypeA, TraceOptions{BypassCache: true, SkipDNSSEC: true})
	if tr.res == nil || tr.res.RCODE != dns.RCodeNoError || !tr.has("dnssec", TraceStatusInfo, "skipped") {
		t.Errorf("SkipDNSSEC: %+v\n%s", tr.res, tr.dump())
	}
	for _, ev := range tr.events {
		if ev.Stage == "dnssec" && ev.Details["reason"] != "trace requested skip" {
			t.Errorf("skip reason = %v", ev.Details["reason"])
		}
	}
}

func TestDNSSECFixture_TraceStepOutcomes(t *testing.T) {
	r, s, _ := newSignedTestResolver(t)
	opts := TraceOptions{BypassCache: true}

	// NTA override: an "insecure" step.
	exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	if failed := r.SetDNSSECNegativeTrustAnchors([]string{"bad.example.com|" + exp + "|test"}); len(failed) != 0 {
		t.Fatalf("NTA parse: %v", failed)
	}
	tr := runTrace(t, r, "bad.example.com", dns.TypeA, opts)
	if tr.res == nil || tr.res.DNSSECStatus != "insecure" || !tr.has("dnssec", TraceStatusInfo, "[nta-override] insecure") {
		t.Errorf("NTA: %+v\n%s", tr.res, tr.dump())
	}

	// Unparseable RRSIG: "skipped" step; and an RRSIG whose key cannot be
	// fetched: "indeterminate" step.
	mock2 := startMockDNS(t, func(q *dns.Message) *dns.Message {
		qn := strings.ToLower(q.Questions[0].Name)
		if q.Questions[0].Type == dns.TypeDNSKEY {
			// The root publishes no DNSKEY: the signing key cannot be found.
			return answerMsg(q, dns.RCodeNoError, nil, []dns.ResourceRecord{rrSOA(".")})
		}
		a := rrA(qn, 192, 0, 2, 1)
		garbage := dns.ResourceRecord{Name: qn, Type: dns.TypeRRSIG, Class: dns.ClassIN, TTL: 300, RDLength: 3, RData: []byte{0, 1, 2}}
		return answerMsg(q, dns.RCodeNoError, []dns.ResourceRecord{a, garbage, s.sign(a)}, nil)
	})
	defer mock2.close()
	r2 := testResolver(t, mock2)
	s.enable(r2)
	tr = runTrace(t, r2, "keyless.example.com", dns.TypeA, opts)
	if !tr.has("dnssec", TraceStatusInfo, "[parse-rrsig] skipped") {
		t.Errorf("parse-rrsig skipped step missing:\n%s", tr.dump())
	}
	if !tr.has("dnssec", TraceStatusWarn, "[no-matching-key] indeterminate") {
		t.Errorf("indeterminate step missing:\n%s", tr.dump())
	}
	// Indeterminate is not Secure: the trace keeps the answer unvalidated.
	if tr.res == nil || tr.res.DNSSECStatus == "secure" {
		t.Errorf("result %+v", tr.res)
	}

	// Same shape through Resolve: the root serves no key matching the trust
	// anchor, so nothing excuses the unverifiable answer.
	res, err := r2.Resolve("keyless.example.com", dns.TypeA, dns.ClassIN)
	if err != nil || res.RCODE != dns.RCodeServFail || res.DNSSECStatus != "bogus" || res.DNSSECReason != "no-matching-dnskey" {
		t.Errorf("Resolve keyless: %+v %v", res, err)
	}
}

// TestDNSSECFixture_ReportResolutionErrorIsSwallowed: the report query
// itself failing (here: a CNAME past MaxCNAMEDepth) never reaches the
// client's result.
func TestDNSSECFixture_ReportResolutionErrorIsSwallowed(t *testing.T) {
	s := newSignedRoot(t)
	base := signedZoneResponder(s)
	var reportQueries atomic.Int32
	mock := startMockDNS(t, func(q *dns.Message) *dns.Message {
		qn := strings.ToLower(q.Questions[0].Name)
		if strings.HasPrefix(qn, "_er.") {
			reportQueries.Add(1)
			return answerMsg(q, dns.RCodeNoError, []dns.ResourceRecord{rrCNAME(qn, "sink.example.net")}, nil)
		}
		resp := base(q)
		if qn == "bad.example.com" {
			resp.Additional = append(resp.Additional, dns.BuildOPTWithOptions(1232, true, []dns.EDNSOption{
				{Code: dns.EDNSOptionCodeReportChannel, Data: dns.BuildPlainName("agent.example.net")},
			}))
		}
		return resp
	})
	defer mock.close()
	r := testResolver(t, mock)
	r.config.MaxCNAMEDepth = 0
	s.enable(r)
	r.SetErrorReporting(true)
	res, err := r.Resolve("bad.example.com", dns.TypeA, dns.ClassIN)
	if err != nil || res.DNSSECStatus != "bogus" {
		t.Fatalf("%+v %v", res, err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && (reportQueries.Load() == 0 || r.errorReporter.Load().inflight.Load() != 0) {
		time.Sleep(5 * time.Millisecond)
	}
	if reportQueries.Load() == 0 || r.errorReporter.Load().inflight.Load() != 0 {
		t.Fatalf("report not attempted / still in flight: queries=%d", reportQueries.Load())
	}
}

// A stub zone is served by servers the operator chose, often for an internal
// name the public tree denies, so unsigned answers stay acceptable there. The
// same answers from the public tree are not.
func TestDNSSECFixture_UnsignedStubZone(t *testing.T) {
	s := newSignedRoot(t)
	mock := startMockDNS(t, func(q *dns.Message) *dns.Message {
		qn := strings.ToLower(q.Questions[0].Name)
		switch q.Questions[0].Type {
		case dns.TypeDNSKEY:
			return answerMsg(q, dns.RCodeNoError, s.dnskeyRRset(), nil)
		case dns.TypeDS:
			nsec := rrNSEC("", "zz", dns.TypeNS, dns.TypeSOA, dns.TypeRRSIG, dns.TypeNSEC)
			soa := rrSOA("")
			return answerMsg(q, dns.RCodeNXDomain, nil, []dns.ResourceRecord{soa, s.sign(soa), nsec, s.sign(nsec)})
		}
		if q.Questions[0].Type == dns.TypeRRSIG {
			return answerMsg(q, dns.RCodeNoError, []dns.ResourceRecord{s.sign(rrA(qn, 192, 0, 2, 5))}, nil)
		}
		return answerMsg(q, dns.RCodeNoError, []dns.ResourceRecord{rrA(qn, 192, 0, 2, 5)}, nil)
	})
	defer mock.close()
	r := testResolver(t, mock)
	s.enable(r)
	// Signatures are never signed themselves: nothing to authenticate.
	if res, err := r.Resolve("host.corp", dns.TypeRRSIG, dns.ClassIN); err != nil || res.RCODE != dns.RCodeNoError || res.DNSSECStatus != "insecure" {
		t.Fatalf("RRSIG query: %+v %v", res, err)
	}
	res, err := r.Resolve("host.corp", dns.TypeA, dns.ClassIN)
	if err != nil || res.RCODE != dns.RCodeServFail || res.DNSSECReason != "rrsigs-missing" {
		t.Fatalf("public tree: %+v %v", res, err)
	}
	r.SetForwardTable(NewForwardTable([]ForwardZone{{Name: "corp", Addrs: []string{"127.0.0.1"}, IsStub: true}}))
	res, err = r.Resolve("host.corp", dns.TypeA, dns.ClassIN)
	if err != nil || res.RCODE != dns.RCodeNoError || res.DNSSECStatus != "insecure" {
		t.Fatalf("stub zone: %+v %v", res, err)
	}
}
