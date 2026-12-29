package web

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/labyrinthdns/labyrinth/cache"
	"github.com/labyrinthdns/labyrinth/config"
	"github.com/labyrinthdns/labyrinth/dns"
	"github.com/labyrinthdns/labyrinth/metrics"
	"github.com/labyrinthdns/labyrinth/resolver"
)

// ---------------------------------------------------------------------------
// Pure helpers
// ---------------------------------------------------------------------------

func TestTraceParseQType(t *testing.T) {
	cases := []struct {
		in   string
		want uint16
		ok   bool
	}{
		{"", dns.TypeA, true},
		{"   ", dns.TypeA, true},
		{"AAAA", dns.TypeAAAA, true},
		{"mx", dns.TypeMX, true},
		{"SVCB", dns.TypeSVCB, true},
		{"TYPE65000", 65000, true},
		{"NOPE", 0, false},
	}
	for _, c := range cases {
		got, ok := parseQType(c.in)
		if ok != c.ok || (ok && got != c.want) {
			t.Errorf("parseQType(%q) = %d,%v; want %d,%v", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestTraceRCodeAndQTypeStrings(t *testing.T) {
	if got := rcodeString(dns.RCodeNoError); got != "NOERROR" {
		t.Errorf("rcodeString(0) = %q", got)
	}
	if got := rcodeString(dns.RCodeNXDomain); got != "NXDOMAIN" {
		t.Errorf("rcodeString(3) = %q", got)
	}
	if got := rcodeString(200); got != "RCODE200" {
		t.Errorf("rcodeString(200) = %q, want RCODE200", got)
	}
	if got := qtypeString(dns.TypeAAAA); got != "AAAA" {
		t.Errorf("qtypeString(AAAA) = %q", got)
	}
}

func TestTraceValidateTraceName(t *testing.T) {
	good := []string{"example.org", "a-b_c.EXAMPLE.org.", "  padded.org  ", "0.in-addr.arpa"}
	for _, n := range good {
		if err := validateTraceName(n); err != nil {
			t.Errorf("validateTraceName(%q) unexpected error: %v", n, err)
		}
	}
	bad := map[string]string{
		"":                       "required",
		"   ":                    "required",
		strings.Repeat("a", 254): "253",
		"exa mple.org":           "invalid character",
		"evil;rm.org":            "invalid character",
		"bücher.example.org":     "invalid character",
	}
	for n, want := range bad {
		err := validateTraceName(n)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("validateTraceName(%q) = %v; want error containing %q", n, err, want)
		}
	}
}

func txtRData(parts ...string) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, byte(len(p)))
		out = append(out, p...)
	}
	return out
}

func TestTraceFormatRR(t *testing.T) {
	cases := []struct {
		name string
		rr   dns.ResourceRecord
		want string
	}{
		{"A", dns.ResourceRecord{Name: "a.org", Type: dns.TypeA, Class: dns.ClassIN, TTL: 60, RData: []byte{192, 0, 2, 1}}, "192.0.2.1"},
		{"A malformed", dns.ResourceRecord{Name: "a.org", Type: dns.TypeA, RData: []byte{1, 2}}, "(2-byte RDATA)"},
		{"AAAA", dns.ResourceRecord{Name: "a.org", Type: dns.TypeAAAA, RData: net.ParseIP("2001:db8::1").To16()}, "2001:db8::1"},
		{"AAAA malformed", dns.ResourceRecord{Name: "a.org", Type: dns.TypeAAAA, RData: []byte{1}}, "(1-byte RDATA)"},
		{"CNAME", dns.ResourceRecord{Name: "a.org", Type: dns.TypeCNAME, RData: dns.BuildPlainName("target.org")}, "target.org"},
		{"CNAME malformed", dns.ResourceRecord{Name: "a.org", Type: dns.TypeCNAME, RData: []byte{63}}, "(1-byte RDATA)"},
		{"NS", dns.ResourceRecord{Name: "a.org", Type: dns.TypeNS, RData: dns.BuildPlainName("ns1.a.org")}, "ns1.a.org"},
		{"NS malformed", dns.ResourceRecord{Name: "a.org", Type: dns.TypeNS, RData: []byte{63}}, "(1-byte RDATA)"},
		{"TXT", dns.ResourceRecord{Name: "a.org", Type: dns.TypeTXT, RData: txtRData("hello", "world")}, "hello world"},
		{"TXT malformed", dns.ResourceRecord{Name: "a.org", Type: dns.TypeTXT, RData: []byte{9, 'x'}}, "(2-byte RDATA)"},
		{"MX not pretty-printed", dns.ResourceRecord{Name: "a.org", Type: dns.TypeMX, RData: []byte{0, 10, 0}}, "(3-byte RDATA)"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := formatRR(c.rr)
			if got.Data != c.want {
				t.Errorf("Data = %q, want %q", got.Data, c.want)
			}
			if got.Name != c.rr.Name || got.TTL != c.rr.TTL || got.Class != c.rr.Class {
				t.Errorf("header fields not copied: %+v", got)
			}
			if got.Type != dns.TypeName(c.rr.Type) {
				t.Errorf("Type = %q, want %q", got.Type, dns.TypeName(c.rr.Type))
			}
		})
	}
}

func TestTraceBuildResultPayload(t *testing.T) {
	// No result and no error: SERVFAIL with a synthetic error.
	p := buildResultPayload("x.org", dns.TypeA, nil, nil, 7)
	if p.RCode != "SERVFAIL" || p.Error != "no result" || p.ElapsedMs != 7 || p.Type != "A" || p.Name != "x.org" {
		t.Errorf("nil/nil payload = %+v", p)
	}
	// No result with an error keeps the resolver's error text.
	p = buildResultPayload("x.org", dns.TypeA, nil, errors.New("upstream timeout"), 1)
	if p.RCode != "SERVFAIL" || p.Error != "upstream timeout" {
		t.Errorf("nil/err payload = %+v", p)
	}
	// A result carries rcode, DNSSEC status and formatted sections.
	res := &resolver.ResolveResult{
		RCODE:        dns.RCodeNoError,
		DNSSECStatus: "secure",
		Answers:      []dns.ResourceRecord{{Name: "x.org", Type: dns.TypeA, RData: []byte{10, 0, 0, 1}}},
		Authority:    []dns.ResourceRecord{{Name: "org", Type: dns.TypeNS, RData: dns.BuildPlainName("ns.org")}},
	}
	p = buildResultPayload("x.org", dns.TypeA, res, nil, 2)
	if p.RCode != "NOERROR" || p.DNSSECStatus != "secure" || p.Error != "" {
		t.Errorf("result payload header = %+v", p)
	}
	if len(p.Answers) != 1 || p.Answers[0].Data != "10.0.0.1" {
		t.Errorf("answers = %+v", p.Answers)
	}
	if len(p.Authority) != 1 || p.Authority[0].Data != "ns.org" {
		t.Errorf("authority = %+v", p.Authority)
	}
	// Result plus error: both are surfaced.
	p = buildResultPayload("x.org", dns.TypeA, &resolver.ResolveResult{RCODE: dns.RCodeServFail}, errors.New("boom"), 0)
	if p.RCode != "SERVFAIL" || p.Error != "boom" {
		t.Errorf("result+err payload = %+v", p)
	}
}

func TestNewDiagnosticTraceLimiterClampsToOne(t *testing.T) {
	for _, n := range []int{0, -5} {
		l := newDiagnosticTraceLimiter(n)
		if !l.tryAcquire() {
			t.Fatalf("limit %d: first acquire failed", n)
		}
		if l.tryAcquire() {
			t.Fatalf("limit %d: clamped limiter admitted a second trace", n)
		}
		l.release()
	}
}

// ---------------------------------------------------------------------------
// WebSocket flow
// ---------------------------------------------------------------------------

// traceMockUpstream is a loopback UDP DNS server answering every query with a
// single A record (192.0.2.53) after an optional delay.
func startTraceMockUpstream(t *testing.T, delay time.Duration) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_, port, _ := net.SplitHostPort(conn.LocalAddr().String())
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			q, err := dns.Unpack(append([]byte(nil), buf[:n]...))
			if err != nil || len(q.Questions) == 0 {
				continue
			}
			go func(q *dns.Message, addr net.Addr) {
				time.Sleep(delay)
				resp := &dns.Message{
					Header: dns.Header{
						ID:      q.Header.ID,
						Flags:   dns.NewFlagBuilder().SetQR(true).SetRD(true).SetRA(true).Build(),
						QDCount: 1, ANCount: 1,
					},
					Questions: q.Questions,
					Answers: []dns.ResourceRecord{{
						Name: q.Questions[0].Name, Type: dns.TypeA, Class: dns.ClassIN,
						TTL: 30, RDLength: 4, RData: []byte{192, 0, 2, 53},
					}},
				}
				out := make([]byte, 4096)
				packed, err := dns.Pack(resp, out)
				if err != nil {
					return
				}
				_, _ = conn.WriteTo(packed, addr)
			}(q, addr)
		}
	}()
	return port
}

// traceTestServer builds an AdminServer whose resolver answers
// "lab.coverage.internal" from a local zone and forwards
// "fwd.coverage.internal" to a loopback mock upstream.
func traceTestServer(t *testing.T, upstreamDelay time.Duration) *AdminServer {
	t.Helper()
	port := startTraceMockUpstream(t, upstreamDelay)
	m := metrics.NewMetrics()
	c := cache.NewCache(1000, 5, 86400, 3600, m)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	res := resolver.NewResolver(c, resolver.ResolverConfig{
		MaxDepth:        10,
		MaxCNAMEDepth:   5,
		UpstreamTimeout: 3 * time.Second,
		UpstreamRetries: 1,
		UpstreamPort:    port,
	}, m, logger)
	res.SetLocalZones(resolver.NewLocalZoneTable([]resolver.LocalZone{{
		Name: "lab.coverage.internal",
		Type: resolver.LocalStatic,
		Records: []resolver.LocalRecord{
			{Name: "lab.coverage.internal", Type: dns.TypeA, TTL: 300, RData: []byte{10, 1, 2, 3}},
		},
	}}))
	res.SetForwardTable(resolver.NewForwardTable([]resolver.ForwardZone{{
		Name: "fwd.coverage.internal", Addrs: []string{"127.0.0.1"},
	}}))
	cfg := &config.Config{Web: config.WebConfig{Enabled: true, Addr: "127.0.0.1:0", QueryLogBuffer: 100}}
	srv := NewAdminServer(cfg, c, m, res, logger, nil)
	return srv
}

// dialRoutedWS serves srv's full route table and dials path as a WebSocket.
func dialRoutedWS(t *testing.T, srv *AdminServer, path string) (*websocket.Conn, context.Context) {
	t.Helper()
	mux := http.NewServeMux()
	srv.registerRoutes(mux)
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)
	conn, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(ts.URL, "http")+path, nil)
	if err != nil {
		t.Fatalf("dial %s: %v", path, err)
	}
	t.Cleanup(func() { _ = conn.Close(websocket.StatusNormalClosure, "") })
	return conn, ctx
}

func traceSend(t *testing.T, ctx context.Context, conn *websocket.Conn, v any) {
	t.Helper()
	var data []byte
	switch x := v.(type) {
	case string:
		data = []byte(x)
	default:
		var err error
		if data, err = json.Marshal(v); err != nil {
			t.Fatal(err)
		}
	}
	if err := conn.Write(ctx, websocket.MessageText, data); err != nil {
		t.Fatalf("write: %v", err)
	}
}

func traceRecv(t *testing.T, ctx context.Context, conn *websocket.Conn) traceServerMsg {
	t.Helper()
	_, data, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	var m traceServerMsg
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatalf("decode %q: %v", data, err)
	}
	return m
}

// traceRecvUntilResult reads frames until a "result" arrives, returning it
// and the events seen before it.
func traceRecvUntilResult(t *testing.T, ctx context.Context, conn *websocket.Conn) (*traceResultPayload, []resolver.TraceEvent) {
	t.Helper()
	var events []resolver.TraceEvent
	for {
		m := traceRecv(t, ctx, conn)
		switch m.Kind {
		case "event":
			events = append(events, *m.Event)
		case "result":
			return m.Result, events
		default:
			t.Fatalf("unexpected frame while waiting for result: %+v", m)
		}
	}
}

func TestDiagnosticsTraceWS_ProtocolErrors(t *testing.T) {
	srv := traceTestServer(t, 0)
	conn, ctx := dialRoutedWS(t, srv, "/api/diagnostics/trace")

	cases := []struct {
		send any
		want string
	}{
		{"{not json", "invalid client message"},
		{traceClientMsg{Action: "launch"}, "unknown action"},
		{traceClientMsg{Action: "start", Name: ""}, "name is required"},
		{traceClientMsg{Action: "start", Name: "bad name.org"}, "name contains invalid character"},
		{traceClientMsg{Action: "start", Name: "ok.org", Type: "NOTATYPE"}, "unsupported query type"},
	}
	for _, c := range cases {
		traceSend(t, ctx, conn, c.send)
		m := traceRecv(t, ctx, conn)
		if m.Kind != "error" || m.Error != c.want {
			t.Errorf("send %v: got %+v, want error %q", c.send, m, c.want)
		}
	}

	// Cancel with nothing running is a silent no-op; the socket stays usable.
	traceSend(t, ctx, conn, traceClientMsg{Action: "cancel"})
	traceSend(t, ctx, conn, traceClientMsg{Action: "nope"})
	if m := traceRecv(t, ctx, conn); m.Error != "unknown action" {
		t.Errorf("after idle cancel got %+v", m)
	}
}

func TestDiagnosticsTraceWS_NilResolver(t *testing.T) {
	srv := testAdminServer(t)
	conn, ctx := dialRoutedWS(t, srv, "/api/diagnostics/trace")
	traceSend(t, ctx, conn, traceClientMsg{Action: "start", Name: "example.org"})
	m := traceRecv(t, ctx, conn)
	if m.Kind != "error" || m.Error != "resolver not initialised" {
		t.Fatalf("got %+v", m)
	}
}

func TestDiagnosticsTraceWS_LocalZoneTrace(t *testing.T) {
	srv := traceTestServer(t, 0)
	conn, ctx := dialRoutedWS(t, srv, "/api/diagnostics/trace")

	// Upper case + trailing dot are normalised before resolving.
	traceSend(t, ctx, conn, traceClientMsg{Action: "start", Name: " LAB.Coverage.Internal. ", Type: "a"})
	res, events := traceRecvUntilResult(t, ctx, conn)
	if res.Name != "lab.coverage.internal" || res.Type != "A" || res.RCode != "NOERROR" || res.Error != "" {
		t.Fatalf("result = %+v", res)
	}
	if len(res.Answers) != 1 || res.Answers[0].Data != "10.1.2.3" {
		t.Fatalf("answers = %+v", res.Answers)
	}
	if len(events) == 0 || events[0].Stage != "start" {
		t.Fatalf("expected a start event first, got %+v", events)
	}
	sawLocal := false
	for _, ev := range events {
		if ev.Stage == "local-zones" && ev.Status == resolver.TraceStatusOK {
			sawLocal = true
		}
	}
	if !sawLocal {
		t.Errorf("no local-zones OK event in %+v", events)
	}

	// The socket accepts a second trace after the first completes; a
	// special-use name short-circuits to NXDOMAIN.
	traceSend(t, ctx, conn, traceClientMsg{Action: "start", Name: "nothing.invalid", Type: "AAAA"})
	res, _ = traceRecvUntilResult(t, ctx, conn)
	if res.RCode != "NXDOMAIN" || res.Type != "AAAA" {
		t.Fatalf("special-use result = %+v", res)
	}
}

func TestDiagnosticsTraceWS_ForwardTraceAnswers(t *testing.T) {
	srv := traceTestServer(t, 0)
	conn, ctx := dialRoutedWS(t, srv, "/api/diagnostics/trace")
	traceSend(t, ctx, conn, traceClientMsg{Action: "start", Name: "host.fwd.coverage.internal", BypassCache: true, SkipDNSSEC: true})
	res, events := traceRecvUntilResult(t, ctx, conn)
	if res.RCode != "NOERROR" || len(res.Answers) != 1 || res.Answers[0].Data != "192.0.2.53" {
		t.Fatalf("forward result = %+v", res)
	}
	sawUpstream := false
	for _, ev := range events {
		if ev.Stage == "upstream" {
			sawUpstream = true
		}
	}
	if !sawUpstream {
		t.Errorf("no upstream event in %+v", events)
	}
}

// A cancel frame arriving while the upstream is still answering must stop the
// trace and report it as cancelled, joining the resolver before replying.
func TestDiagnosticsTraceWS_CancelInFlight(t *testing.T) {
	srv := traceTestServer(t, 600*time.Millisecond)
	conn, ctx := dialRoutedWS(t, srv, "/api/diagnostics/trace")
	traceSend(t, ctx, conn, traceClientMsg{Action: "start", Name: "slow.fwd.coverage.internal", BypassCache: true})
	if m := traceRecv(t, ctx, conn); m.Kind != "event" || m.Event.Stage != "start" {
		t.Fatalf("first frame = %+v", m)
	}
	traceSend(t, ctx, conn, traceClientMsg{Action: "cancel"})
	res, _ := traceRecvUntilResult(t, ctx, conn)
	if res.Error != "cancelled" {
		t.Fatalf("cancelled trace result = %+v, want error \"cancelled\"", res)
	}

	// The global slot was released: a fresh local trace still runs.
	traceSend(t, ctx, conn, traceClientMsg{Action: "start", Name: "lab.coverage.internal"})
	if res, _ := traceRecvUntilResult(t, ctx, conn); res.RCode != "NOERROR" {
		t.Fatalf("follow-up trace = %+v", res)
	}
}

// Starting a new trace while one is running cancels and joins the old one
// first, so at most one trace per socket is ever in flight.
func TestDiagnosticsTraceWS_RestartReplacesRunningTrace(t *testing.T) {
	srv := traceTestServer(t, 600*time.Millisecond)
	conn, ctx := dialRoutedWS(t, srv, "/api/diagnostics/trace")
	traceSend(t, ctx, conn, traceClientMsg{Action: "start", Name: "slow.fwd.coverage.internal", BypassCache: true})
	if m := traceRecv(t, ctx, conn); m.Kind != "event" {
		t.Fatalf("first frame = %+v", m)
	}
	traceSend(t, ctx, conn, traceClientMsg{Action: "start", Name: "lab.coverage.internal"})
	first, _ := traceRecvUntilResult(t, ctx, conn)
	if first.Name != "slow.fwd.coverage.internal" || first.Error != "cancelled" {
		t.Fatalf("replaced trace result = %+v", first)
	}
	second, _ := traceRecvUntilResult(t, ctx, conn)
	if second.Name != "lab.coverage.internal" || second.RCode != "NOERROR" {
		t.Fatalf("replacement trace result = %+v", second)
	}
}

func TestDiagnosticsTraceWS_BusyWhenGlobalSlotsExhausted(t *testing.T) {
	srv := traceTestServer(t, 0)
	held := 0
	for globalDiagnosticTraceLimiter.tryAcquire() {
		held++
	}
	var once sync.Once
	releaseAll := func() {
		once.Do(func() {
			for i := 0; i < held; i++ {
				globalDiagnosticTraceLimiter.release()
			}
		})
	}
	t.Cleanup(releaseAll)

	conn, ctx := dialRoutedWS(t, srv, "/api/diagnostics/trace")
	traceSend(t, ctx, conn, traceClientMsg{Action: "start", Name: "lab.coverage.internal"})
	m := traceRecv(t, ctx, conn)
	if m.Kind != "busy" || !strings.Contains(m.Error, "too many") {
		t.Fatalf("got %+v, want busy", m)
	}

	releaseAll()
	traceSend(t, ctx, conn, traceClientMsg{Action: "start", Name: "lab.coverage.internal"})
	if res, _ := traceRecvUntilResult(t, ctx, conn); res.RCode != "NOERROR" {
		t.Fatalf("after release: %+v", res)
	}
}

func TestDiagnosticsTraceWS_NonWebSocketRequestRejected(t *testing.T) {
	srv := traceTestServer(t, 0)
	w := httptest.NewRecorder()
	srv.handleDiagnosticsTrace(w, httptest.NewRequest(http.MethodGet, "/api/diagnostics/trace", nil))
	if w.Code < 400 {
		t.Fatalf("plain GET got %d, want a 4xx upgrade failure", w.Code)
	}
}
