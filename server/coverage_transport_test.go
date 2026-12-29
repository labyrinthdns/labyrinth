package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/labyrinthdns/labyrinth/dns"
	"github.com/quic-go/quic-go"
)

type panicHandler struct{}

func (panicHandler) Handle([]byte, net.Addr) ([]byte, error) { panic("handler bug") }

// scriptConn feeds in to the server and fails every Write after okWrites.
type scriptConn struct {
	net.Conn // unused methods
	in       io.Reader
	out      bytes.Buffer
	okWrites int
	closed   bool
	addr     net.Addr
}

func (c *scriptConn) Read(p []byte) (int, error) { return c.in.Read(p) }
func (c *scriptConn) Write(p []byte) (int, error) {
	if c.okWrites == 0 {
		return 0, errors.New("write failed")
	}
	c.okWrites--
	return c.out.Write(p)
}
func (c *scriptConn) Close() error                { c.closed = true; return nil }
func (c *scriptConn) SetDeadline(time.Time) error { return nil }
func (c *scriptConn) RemoteAddr() net.Addr        { return c.addr }

// scriptListener returns one transient error, then behaves as closed.
type scriptListener struct {
	net.Listener
	mu     sync.Mutex
	failed bool
}

func (l *scriptListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.failed {
		l.failed = true
		return nil, errors.New("too many open files")
	}
	return nil, net.ErrClosed
}
func (l *scriptListener) Close() error { return nil }

func framedQuery() []byte {
	q := buildTestQuery("x.test", dns.TypeA)
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)
}

func newTestTCP(h Handler, opts ...TCPOption) *TCPServer {
	s, err := NewTCPServer("127.0.0.1:0", h, time.Second, 4, discardLogger(), opts...)
	if err != nil {
		panic(err)
	}
	return s
}

func newTestDoT(ln net.Listener, h Handler, perClient int) *DoTServer {
	return NewDoTServerWithListener(ln, h, time.Second, 4, perClient, discardLogger())
}

func TestStreamHandlers_PanicAndWriteFailures(t *testing.T) {
	tcp := newTestTCP(panicHandler{})
	defer tcp.Close()
	dot := newTestDoT(nil, panicHandler{}, 0)
	for name, serve := range map[string]func(net.Conn){"tcp": tcp.handleTCP, "dot": dot.handleDoT} {
		// Must return instead of letting the panic escape the goroutine.
		serve(&scriptConn{in: bytes.NewReader(framedQuery()), addr: tcpClient})
		_ = name
	}

	tcp.handler, dot.handler = &EchoHandler{}, &EchoHandler{}
	for name, serve := range map[string]func(net.Conn){"tcp": tcp.handleTCP, "dot": dot.handleDoT} {
		// The length prefix goes out, the body does not: no second query is read.
		c := &scriptConn{in: bytes.NewReader(append(framedQuery(), framedQuery()...)), okWrites: 1, addr: tcpClient}
		serve(c)
		if c.out.Len() != 2 {
			t.Errorf("%s: wrote %d octets after the connection failed", name, c.out.Len())
		}
		c = &scriptConn{in: bytes.NewReader(framedQuery()), addr: tcpClient}
		serve(c) // even the length prefix fails
		if c.out.Len() != 0 {
			t.Errorf("%s: wrote %d octets on a dead connection", name, c.out.Len())
		}
	}
}

func TestStreamServe_AcceptErrorsAndCancelledContext(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for name, ctx := range map[string]context.Context{"transient error": context.Background(), "cancelled": cancelled} {
		tcp := newTestTCP(&EchoHandler{}) // one per Serve: its goroutine still reads the listener
		tcp.listener.Close()
		tcp.listener = &scriptListener{}
		if err := tcp.Serve(ctx); err != nil {
			t.Errorf("tcp %s: %v", name, err)
		}
		if err := newTestDoT(&scriptListener{}, &EchoHandler{}, 0).Serve(ctx); err != nil {
			t.Errorf("dot %s: %v", name, err)
		}
	}
}

func TestStreamServe_PerClientLimit(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tcp := newTestTCP(&EchoHandler{}, WithMaxConnsPerClient(1))
	dot := newTestDoT(ln, &EchoHandler{}, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go tcp.Serve(ctx)
	go dot.Serve(ctx)
	for name, addr := range map[string]string{"tcp": tcp.listener.Addr().String(), "dot": ln.Addr().String()} {
		first, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer first.Close()
		if _, err := first.Write(framedQuery()); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(first, make([]byte, len(framedQuery()))); err != nil {
			t.Fatalf("%s: first connection not served: %v", name, err)
		}
		second, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer second.Close()
		second.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := second.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("%s: connection over the limit was not closed: %v", name, err)
		}
	}
}

func TestReleaseClientConn_NoLimitConfigured(t *testing.T) {
	(&TCPServer{}).releaseClientConn("x") // nil map: must not be touched
	(&DoTServer{}).releaseClientConn("x")
}

func TestDoTServe_CancelWhileSaturated(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := NewDoTServerWithListener(ln, &EchoHandler{}, time.Second, 1, 5, discardLogger())
	s.sem <- struct{}{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	waitFor(t, "connection to be counted", func() bool {
		s.clientMu.Lock()
		defer s.clientMu.Unlock()
		return len(s.clientConns) == 1
	})
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !cond(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

type stringAddr string

func (a stringAddr) Network() string { return "test" }
func (a stringAddr) String() string  { return string(a) }

func TestSourceIP(t *testing.T) {
	for in, want := range map[net.Addr]string{
		tcpClient:                     "192.0.2.1",
		stringAddr("198.51.100.7:53"): "198.51.100.7",
		stringAddr("@unix"):           "@unix",
	} {
		if got := sourceIP(in); got != want {
			t.Errorf("sourceIP(%v) = %q, want %q", in, got, want)
		}
	}
}

func TestTransportPolicies_KeepaliveNeverZero(t *testing.T) {
	q := ednsQuery(t, "x.test", dns.TypeA, dns.EDNSOption{Code: dns.EDNSOptionCodeTCPKeepalive})
	resp := packMsg(t, &dns.Message{Additional: []dns.ResourceRecord{dns.BuildOPT(1232, false)}})
	m, err := dns.Unpack(applyTCPTransportPolicies(q, resp, time.Millisecond, false))
	if err != nil || m.EDNS0 == nil || len(m.EDNS0.Options) != 1 || !bytes.Equal(m.EDNS0.Options[0].Data, []byte{0, 1}) {
		t.Fatalf("keepalive = %+v, %v", m, err)
	}
}

// --- UDP

// scriptPacketConn delivers one read error, one datagram, then net.ErrClosed.
type scriptPacketConn struct {
	net.PacketConn
	reads int
}

func (c *scriptPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.reads++
	switch c.reads {
	case 1:
		return 0, nil, errors.New("connection refused")
	case 2:
		return copy(p, "hello"), udpClient, nil
	}
	return 0, nil, net.ErrClosed
}
func (c *scriptPacketConn) WriteTo([]byte, net.Addr) (int, error) {
	return 0, errors.New("no route to host")
}
func (c *scriptPacketConn) SetReadDeadline(time.Time) error { return nil }
func (c *scriptPacketConn) Close() error                    { return nil }

func TestUDPServer_ErrorsDoNotStopServing(t *testing.T) {
	s := &UDPServer{conn: &scriptPacketConn{}, handler: &EchoHandler{}, sem: make(chan struct{}, 1), logger: discardLogger()}
	if err := s.Serve(context.Background()); err != nil {
		t.Fatal(err)
	}
	s.handleUDP([]byte("q"), udpClient) // failing write is only logged
	(&UDPServer{conn: &scriptPacketConn{}, handler: panicHandler{}, logger: discardLogger()}).handleUDP([]byte("q"), udpClient)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	conn := &scriptPacketConn{}
	s = &UDPServer{conn: conn, handler: &EchoHandler{}, sem: make(chan struct{}, 1), logger: discardLogger()}
	if err := s.Serve(ctx); err != nil || conn.reads != 0 {
		t.Fatalf("cancelled Serve: err=%v reads=%d", err, conn.reads)
	}
}

func TestNewUDPServer_WorkerFloorAndClosedSocket(t *testing.T) {
	s, err := NewUDPServer("127.0.0.1:0", &EchoHandler{}, 0, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	if s.maxWorkers != 1 {
		t.Errorf("maxWorkers = %d, want 1", s.maxWorkers)
	}
	uc := s.conn.(*net.UDPConn)
	uc.Close()
	var log strings.Builder
	growSocketBuffers(uc, newTextLogger(&log))
	if !strings.Contains(log.String(), "SetReadBuffer failed") || !strings.Contains(log.String(), "SetWriteBuffer failed") {
		t.Errorf("failures not logged: %s", log.String())
	}
}

// --- DoT / DoQ constructors

func TestTLSConfigConstructors(t *testing.T) {
	cert, _, err := generateSelfSignedCert()
	if err != nil {
		t.Fatal(err)
	}
	shared := &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"}}
	dot, err := NewDoTServerWithTLSConfig("127.0.0.1:0", &EchoHandler{}, shared, time.Second, 4, 2, discardLogger())
	if err != nil {
		t.Fatal(err)
	}
	dot.Close()
	if _, err := NewDoTServerWithTLSConfig("bad", &EchoHandler{}, shared, time.Second, 4, 2, discardLogger()); err == nil {
		t.Error("DoT: bad address accepted")
	}

	doq, err := NewDoQServerWithTLSConfig("127.0.0.1:0", &EchoHandler{}, shared, time.Second, 0, discardLogger(),
		WithDoQIdleTimeout(7*time.Second), WithDoQPipelineMax(3), WithDoQIdleTimeout(0), WithDoQPipelineMax(0))
	if err != nil {
		t.Fatal(err)
	}
	doq.Close()
	if doq.idleTimeout != 7*time.Second || doq.pipelineMax != 3 || doq.maxConns != 256 {
		t.Errorf("options: %+v", doq)
	}
	if p := doq.tlsCfg.NextProtos; len(p) != 2 || p[1] != doqALPN || doq.tlsCfg.MinVersion != tls.VersionTLS13 {
		t.Errorf("TLS config not adapted for QUIC: %v %x", p, doq.tlsCfg.MinVersion)
	}
	if len(shared.NextProtos) != 1 {
		t.Error("shared TLS config was modified")
	}
	shared.NextProtos = []string{doqALPN}
	if doq, err = NewDoQServerWithTLSConfig("127.0.0.1:0", &EchoHandler{}, shared, time.Second, 4, discardLogger()); err != nil {
		t.Fatal(err)
	}
	doq.Close()
	if len(doq.tlsCfg.NextProtos) != 1 {
		t.Errorf("ALPN duplicated: %v", doq.tlsCfg.NextProtos)
	}
	if _, err := NewDoQServerWithTLSConfig("bad", &EchoHandler{}, shared, time.Second, 4, discardLogger()); err == nil {
		t.Error("DoQ: bad address accepted")
	}

	certFile, keyFile := writeTempCertKey(t)
	if doq, err = NewDoQServer("127.0.0.1:0", &EchoHandler{}, certFile, keyFile, time.Second, 4, discardLogger()); err != nil {
		t.Fatal(err)
	}
	doq.Close()
	if _, err := NewDoQServer("127.0.0.1:0", &EchoHandler{}, filepath.Join(t.TempDir(), "none"), keyFile, time.Second, 4, discardLogger()); err == nil {
		t.Error("DoQ: missing certificate accepted")
	}
}

// --- DoQ behaviour

func dialDoQ(t *testing.T, srv *DoQServer, cfg *tls.Config) *quic.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := quic.DialAddr(ctx, srv.Addr().String(), cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.CloseWithError(0, "") })
	return conn
}

// doqExchange sends raw on a new stream, half-closes it, and returns all the
// server sends back.
func doqExchange(t *testing.T, conn *quic.Conn, raw []byte) ([]byte, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	str, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	str.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := str.Write(raw); err != nil {
		return nil, err
	}
	str.Close()
	return io.ReadAll(str)
}

func TestDoQ_BadStreamsGetNoAnswer(t *testing.T) {
	srv, cfg, _, _ := startTestDoQServer(t, &nilHandler{})
	conn := dialDoQ(t, srv, cfg)
	for name, raw := range map[string][]byte{
		"empty":        nil,
		"short length": {0, 5, 1, 2, 3, 4, 5},
		"short body":   {0, 40, 1, 2, 3},
		"nil response": framedQuery(),
	} {
		if out, err := doqExchange(t, conn, raw); err != nil || len(out) != 0 {
			t.Errorf("%s: got %x, %v", name, out, err)
		}
	}
}

// One bad query must not take the process, or even the connection, down.
func TestDoQ_PanicIsContained(t *testing.T) {
	srv, cfg, _, _ := startTestDoQServer(t, panicHandler{})
	conn := dialDoQ(t, srv, cfg)
	for i := 0; i < 2; i++ {
		if out, err := doqExchange(t, conn, framedQuery()); err != nil || len(out) != 0 {
			t.Fatalf("query %d: %x, %v", i, out, err)
		}
	}
}

// Reaching the stream budget used to close the connection at once, discarding
// answers still being computed.
func TestDoQ_StreamBudgetStillDeliversAnswers(t *testing.T) {
	srv, cfg, _, _ := startTestDoQServer(t, &slowHandler{delay: 150 * time.Millisecond}, func(s *DoQServer) {
		s.pipelineMax, s.timeout = 3, 500*time.Millisecond
	})
	conn := dialDoQ(t, srv, cfg)
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if out, err := doqExchange(t, conn, framedQuery()); err != nil || !bytes.Equal(out, framedQuery()) {
				t.Errorf("answer lost: %x, %v", out, err)
			}
		}()
	}
	wg.Wait()
	select {
	case <-conn.Context().Done(): // the server hangs up after the grace period
	case <-time.After(5 * time.Second):
		t.Error("connection not closed after the stream budget")
	}
}

func TestDoQServe_CancelWhileSaturated(t *testing.T) {
	srv, cfg, cancel, done := startTestDoQServer(t, &EchoHandler{})
	for i := 0; i < cap(srv.sem); i++ {
		srv.sem <- struct{}{}
	}
	conn := dialDoQ(t, srv, cfg)
	time.Sleep(100 * time.Millisecond) // let Serve accept it and block on the semaphore
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	<-conn.Context().Done()
}

// A dead socket makes every Accept fail; Serve must report it, not spin.
func TestDoQServe_DeadSocketReturnsError(t *testing.T) {
	cert, _, err := generateSelfSignedCert()
	if err != nil {
		t.Fatal(err)
	}
	uc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tr := &quic.Transport{Conn: uc}
	ln, err := tr.Listen(&tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{doqALPN}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s := &DoQServer{listener: ln, logger: discardLogger(), sem: make(chan struct{}, 1)}
	done := make(chan error, 1)
	go func() { done <- s.Serve(context.Background()) }()
	uc.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Error("Serve hid the dead socket")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return")
	}
}

// Shutdown must close established connections, including one the server is
// only waiting on.
func TestDoQ_ShutdownClosesIdleConnection(t *testing.T) {
	srv, cfg, _, _ := startTestDoQServer(t, &EchoHandler{})
	conn := dialDoQ(t, srv, cfg)
	srvCtx, cancel := context.WithCancel(context.Background())
	cancel()
	srv.closeOnShutdown(srvCtx, srvCtx, conn)
	<-conn.Context().Done()
}
