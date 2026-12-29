package resolver

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/labyrinthdns/labyrinth/dns"
)

// rawMock is a UDP+TCP server on one loopback port whose handlers see and
// return raw wire bytes, so tests can send malformed or mismatched replies.
type rawMock struct {
	udp  net.PacketConn
	tcp  net.Listener
	port string
}

func startRawMock(t *testing.T, onUDP func(q []byte) []byte, onTCP func(q []byte) []byte) *rawMock {
	t.Helper()
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(udp.LocalAddr().String())
	tcp, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		udp.Close()
		t.Skipf("tcp bind on udp port %s: %v", port, err)
	}
	m := &rawMock{udp: udp, tcp: tcp, port: port}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			if out := onUDP(append([]byte(nil), buf[:n]...)); out != nil {
				udp.WriteTo(out, addr)
			}
		}
	}()
	go func() {
		for {
			c, err := tcp.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				lenBuf := make([]byte, 2)
				if _, err := io.ReadFull(c, lenBuf); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(lenBuf))
				if _, err := io.ReadFull(c, q); err != nil {
					return
				}
				out := onTCP(q)
				if out == nil {
					return
				}
				binary.BigEndian.PutUint16(lenBuf, uint16(len(out)))
				c.Write(append(lenBuf, out...))
			}(c)
		}
	}()
	t.Cleanup(func() { udp.Close(); tcp.Close() })
	return m
}

// wireReply unpacks q, lets edit shape the reply (question echoed, ID
// copied) and returns it packed.
func wireReply(q []byte, edit func(query, resp *dns.Message)) []byte {
	query, err := dns.Unpack(q)
	if err != nil {
		return nil
	}
	resp := &dns.Message{
		Header:    dns.Header{ID: query.Header.ID, Flags: dns.NewFlagBuilder().SetQR(true).SetAA(true).Build()},
		Questions: query.Questions,
	}
	edit(query, resp)
	out, err := dns.Pack(resp, make([]byte, 4096))
	if err != nil {
		return nil
	}
	return append([]byte(nil), out...)
}

func withAnswer(query, resp *dns.Message) {
	resp.Answers = []dns.ResourceRecord{rrA(query.Questions[0].Name, 192, 0, 2, 77)}
}

func withTC(query, resp *dns.Message) {
	resp.Header.Flags = dns.NewFlagBuilder().SetQR(true).SetAA(true).SetTC(true).Build()
}

func rawResolver(t *testing.T, port string) *Resolver {
	t.Helper()
	r := testResolver(t, &mockDNSServer{port: port, ip: "127.0.0.1"})
	r.config.UpstreamRetries = 1
	r.config.UpstreamTimeout = 300 * time.Millisecond
	t.Cleanup(func() { r.tcpPool.Close() })
	return r
}

func TestTransport_UDPCookieMismatchRejected(t *testing.T) {
	m := startRawMock(t, func(q []byte) []byte {
		return wireReply(q, func(query, resp *dns.Message) {
			withAnswer(query, resp)
			// Echo a client cookie we never sent: off-path forgery signal.
			resp.Additional = []dns.ResourceRecord{dns.BuildOPTWithOptions(1232, false, []dns.EDNSOption{
				{Code: dns.EDNSOptionCodeCookie, Data: []byte{9, 9, 9, 9, 9, 9, 9, 9}},
			})}
		})
	}, func(q []byte) []byte { return nil })
	r := rawResolver(t, m.port)
	_, err := r.queryUpstreamOnceECS("127.0.0.1", "www.example.com", dns.TypeA, dns.ClassIN, nil)
	if err == nil || !strings.Contains(err.Error(), "response cookie mismatch") {
		t.Fatalf("err = %v, want cookie mismatch", err)
	}
}

func TestTransport_TCPFallbackFailures(t *testing.T) {
	cases := []struct {
		name  string
		onTCP func(q []byte) []byte
		want  string
	}{
		{"garbage", func(q []byte) []byte { return append([]byte(nil), q[0], q[1], 0xff) }, ""},
		{"cookie-mismatch", func(q []byte) []byte {
			return wireReply(q, func(query, resp *dns.Message) {
				withAnswer(query, resp)
				resp.Additional = []dns.ResourceRecord{dns.BuildOPTWithOptions(1232, false, []dns.EDNSOption{
					{Code: dns.EDNSOptionCodeCookie, Data: []byte{7, 7, 7, 7, 7, 7, 7, 7}},
				})}
			})
		}, "TCP response cookie mismatch"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := startRawMock(t, func(q []byte) []byte { return wireReply(q, withTC) }, tc.onTCP)
			r := rawResolver(t, m.port)
			_, err := r.queryUpstreamOnceECS("127.0.0.1", "www.example.com", dns.TypeA, dns.ClassIN, nil)
			if err == nil || (tc.want != "" && !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestTransport_ForwardWireFailures(t *testing.T) {
	cases := []struct {
		name  string
		onUDP func(q []byte) []byte
		onTCP func(q []byte) []byte
		want  string
	}{
		{"udp-garbage", func(q []byte) []byte { return []byte{q[0], q[1], 0x81} }, nil, ""},
		{"formerr-then-silence", func() func(q []byte) []byte {
			var n atomic.Int32
			return func(q []byte) []byte {
				if n.Add(1) > 1 {
					return nil
				}
				return wireReply(q, func(_, resp *dns.Message) {
					resp.Header.Flags = dns.NewFlagBuilder().SetQR(true).SetRCODE(dns.RCodeFormErr).Build()
				})
			}
		}(), nil, "timeout"},
		{"tcp-garbage", func(q []byte) []byte { return wireReply(q, withTC) }, func(q []byte) []byte { return []byte{q[0], q[1], 0xff} }, ""},
		{"tcp-wrong-question", func(q []byte) []byte { return wireReply(q, withTC) }, func(q []byte) []byte {
			return wireReply(q, func(query, resp *dns.Message) {
				resp.Questions = []dns.Question{{Name: "other.example.com", Type: dns.TypeA, Class: dns.ClassIN}}
				withAnswer(query, resp)
			})
		}, "question"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			onTCP := tc.onTCP
			if onTCP == nil {
				onTCP = func([]byte) []byte { return nil }
			}
			m := startRawMock(t, tc.onUDP, onTCP)
			r := rawResolver(t, m.port)
			_, err := r.sendForwardQueryOnceECSCD("127.0.0.1", "www.example.com", dns.TypeA, dns.ClassIN, nil, false, nil)
			if err == nil || (tc.want != "" && !strings.Contains(strings.ToLower(err.Error()), tc.want)) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestTransport_EDNSFormErrConfirmationFailures(t *testing.T) {
	formErr := func(q []byte) []byte {
		return wireReply(q, func(_, resp *dns.Message) {
			resp.Header.Flags = dns.NewFlagBuilder().SetQR(true).SetRCODE(dns.RCodeFormErr).Build()
		})
	}
	t.Run("confirmation-times-out", func(t *testing.T) {
		var n atomic.Int32
		m := startRawMock(t, func(q []byte) []byte {
			if n.Add(1) == 1 {
				return formErr(q)
			}
			return nil
		}, func([]byte) []byte { return nil })
		r := rawResolver(t, m.port)
		msg, err := r.queryUpstreamOnceECS("127.0.0.1", "www.example.com", dns.TypeA, dns.ClassIN, nil)
		// The first FORMERR stands (classified as a server failure upstream).
		if err != nil || msg.Header.RCODE() != dns.RCodeFormErr {
			t.Fatalf("msg=%v err=%v, want the original FORMERR", msg, err)
		}
		if r.noEDNSServers.Has("127.0.0.1") {
			t.Error("an unconfirmed FORMERR must not disable EDNS")
		}
	})
	t.Run("plain-query-times-out", func(t *testing.T) {
		var n atomic.Int32
		m := startRawMock(t, func(q []byte) []byte {
			if n.Add(1) <= 2 {
				return formErr(q)
			}
			return nil
		}, func([]byte) []byte { return nil })
		r := rawResolver(t, m.port)
		msg, err := r.queryUpstreamOnceECS("127.0.0.1", "www.example.com", dns.TypeA, dns.ClassIN, nil)
		if err != nil || msg.Header.RCODE() != dns.RCodeFormErr {
			t.Fatalf("msg=%v err=%v, want the confirming FORMERR", msg, err)
		}
		if r.noEDNSServers.Has("127.0.0.1") {
			t.Error("EDNS disabled although the plain query never succeeded")
		}
	})
	t.Run("question-less-formerr", func(t *testing.T) {
		m := startRawMock(t, func(q []byte) []byte {
			query, err := dns.Unpack(q)
			if err != nil {
				return nil
			}
			// FORMERR without a question section, and silence afterwards.
			if query.EDNS0 == nil {
				return nil
			}
			out, _ := dns.Pack(&dns.Message{Header: dns.Header{ID: query.Header.ID, Flags: dns.NewFlagBuilder().SetQR(true).SetRCODE(dns.RCodeFormErr).Build()}}, make([]byte, 512))
			return append([]byte(nil), out...)
		}, func([]byte) []byte { return nil })
		r := rawResolver(t, m.port)
		if _, err := r.queryUpstreamOnceECS("127.0.0.1", "www.example.com", dns.TypeA, dns.ClassIN, nil); err == nil {
			t.Fatal("question-less FORMERR must surface as an error")
		}
	})
}

func TestTransport_IsCookieFormErrKnownIntolerant(t *testing.T) {
	mock := startMockDNS(t, func(q *dns.Message) *dns.Message { return nil })
	defer mock.close()
	r := testResolver(t, mock)
	msg := &dns.Message{
		Header: dns.Header{Flags: dns.NewFlagBuilder().SetQR(true).SetRCODE(dns.RCodeFormErr).Build()},
		EDNS0:  &dns.EDNS0{},
	}
	if !r.isCookieFormErr("192.0.2.1", msg) {
		t.Fatal("FORMERR with OPT and no server cookie is a cookie rejection")
	}
	r.noCookieServers.Put("192.0.2.1")
	if r.isCookieFormErr("192.0.2.1", msg) {
		t.Error("a server already known cookie-intolerant must not be retried again")
	}
}

func TestTransport_BadCookieRetryCachesServerCookie(t *testing.T) {
	serverCookie := []byte{0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4}
	var queries atomic.Int32
	mock := startMockDNS(t, func(q *dns.Message) *dns.Message {
		queries.Add(1)
		cc := clientCookieOf(q)
		cookie := append(append([]byte(nil), cc...), serverCookie...)
		opt := dns.BuildOPTWithOptions(1232, false, []dns.EDNSOption{{Code: dns.EDNSOptionCodeCookie, Data: cookie}})
		resp := &dns.Message{Header: dns.Header{Flags: dns.NewFlagBuilder().SetQR(true).SetAA(true).Build()}, Questions: q.Questions}
		hasSC := false
		for _, o := range q.EDNS0.Options {
			hasSC = hasSC || (o.Code == dns.EDNSOptionCodeCookie && len(o.Data) > 8)
		}
		if !hasSC {
			resp.Header.Flags = dns.NewFlagBuilder().SetQR(true).SetRCODE(dns.RCodeBadCookie & 0x0f).Build()
			opt.TTL |= uint32(dns.RCodeBadCookie>>4) << 24
		} else {
			resp.Answers = []dns.ResourceRecord{rrA(q.Questions[0].Name, 192, 0, 2, 1)}
		}
		resp.Additional = []dns.ResourceRecord{opt}
		return resp
	})
	defer mock.close()
	r := testResolver(t, mock)
	msg, err := r.queryUpstreamOnceECS(mock.ip, "cookie.example.com", dns.TypeA, dns.ClassIN, nil)
	if err != nil || len(msg.Answers) != 1 {
		t.Fatalf("msg=%v err=%v", msg, err)
	}
	if got := r.serverCookieCache.Get(mock.ip); string(got) != string(serverCookie) {
		t.Fatalf("server cookie negotiated via BADCOOKIE not cached: %x", got)
	}
	// Warm cache: the next query carries the cookie and needs one exchange.
	before := queries.Load()
	if _, err := r.queryUpstreamOnceECS(mock.ip, "cookie.example.com", dns.TypeA, dns.ClassIN, nil); err != nil {
		t.Fatal(err)
	}
	if n := queries.Load() - before; n != 1 {
		t.Errorf("warm-cache query took %d exchanges, want 1", n)
	}
}

func TestTransport_TCPExchangeErrors(t *testing.T) {
	r := &Resolver{config: ResolverConfig{UpstreamTimeout: time.Second}}
	query := []byte{0x12, 0x34, 0, 0}

	closed, peer := net.Pipe()
	peer.Close()
	closed.Close()
	if _, err := r.tcpExchange(closed, query); err == nil {
		t.Error("closed conn: SetDeadline must fail")
	}

	a, b := net.Pipe()
	b.Close() // writes fail, deadline still settable
	if _, err := r.tcpExchange(a, query); err == nil {
		t.Error("write to a closed peer must fail")
	}
	a.Close()

	// Runt (1-byte) response.
	c, d := net.Pipe()
	go func() {
		buf := make([]byte, 6)
		io.ReadFull(d, buf)
		d.Write([]byte{0, 1, 0x12})
		d.Close()
	}()
	if _, err := r.tcpExchange(c, query); !errors.Is(err, errTXIDMismatch) {
		t.Errorf("runt response: err = %v, want errTXIDMismatch", err)
	}
	c.Close()
}

// dotFlakyServer answers exactly one query per TLS connection and then
// closes it (closeAfter=true), or closes without answering (silent=true).
func startDoTFlakyServer(t *testing.T, cert tls.Certificate, silent bool) (string, *atomic.Int32) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	var handshakes atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			handshakes.Add(1)
			go func(conn net.Conn) {
				defer conn.Close()
				lenBuf := make([]byte, 2)
				if _, err := io.ReadFull(conn, lenBuf); err != nil {
					return
				}
				q := make([]byte, binary.BigEndian.Uint16(lenBuf))
				if _, err := io.ReadFull(conn, q); err != nil || silent {
					return
				}
				resp := buildTCPTestResponse(q, false)
				out := make([]byte, 2+len(resp))
				binary.BigEndian.PutUint16(out, uint16(len(resp)))
				copy(out[2:], resp)
				conn.Write(out)
			}(conn)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String(), &handshakes
}

func TestTransport_DoTForwardZoneEndToEnd(t *testing.T) {
	ca := newTestCA(t)
	cert, pin := ca.issue(t, "dns.internal.example")
	addr, handshakes := startDoTFlakyServer(t, cert, false)

	mock := startMockDNS(t, func(q *dns.Message) *dns.Message { return nil })
	defer mock.close()
	r := testResolver(t, mock)
	defer r.tcpPool.Close()
	r.SetForwardTable(NewForwardTable([]ForwardZone{{
		Name: "secret.corp", Addrs: []string{addr}, TLS: true, DoT: DoTPolicy{Pins: []string{pin}},
	}}))

	for i := 0; i < 2; i++ {
		res, err := r.Resolve("host.secret.corp", dns.TypeA, dns.ClassIN)
		if err != nil || res.RCODE != dns.RCodeNoError || len(res.Answers) != 1 {
			t.Fatalf("query %d over DoT: %+v %v", i, res, err)
		}
		r.cache.Flush()
	}
	// The server drops every session after one answer: the pooled session is
	// found dead on the second query, closed, and a fresh one is dialled.
	if got := handshakes.Load(); got != 2 {
		t.Errorf("handshakes = %d, want 2 (stale pooled session replaced)", got)
	}

	if (&ForwardZone{TLS: false}).dotOrNil() != nil {
		t.Error("TLS off must not select DoT")
	}
}

func TestTransport_DoTServerClosesWithoutAnswer(t *testing.T) {
	ca := newTestCA(t)
	cert, pin := ca.issue(t, "dns.internal.example")
	addr, _ := startDoTFlakyServer(t, cert, true)
	r := dotTestResolver(t)
	_, err := r.queryDoT(addr, DoTPolicy{Pins: []string{pin}}, buildTCPQuery(t, 0x1111, "x.example.com"))
	if err == nil {
		t.Fatal("a session closed before the answer must fail the exchange")
	}
	if r.tcpPool.idleLen() != 0 {
		t.Error("failed session was pooled")
	}
}
