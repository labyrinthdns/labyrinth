package web

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/labyrinthdns/labyrinth/certmanager"
	"github.com/quic-go/quic-go/http3"

	"github.com/labyrinthdns/labyrinth/resolver"
)

// autoTLSServer is an admin server with DoH3 whose certificate is already in
// the ACME cache, so nothing is requested from a CA.
func autoTLSServer(t *testing.T) (*AdminServer, string) {
	t.Helper()
	const domain = "dns.example.test"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: domain}, DNSNames: []string{domain},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(400 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	entry := append(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	if err := os.WriteFile(filepath.Join(dir, domain), entry, 0o600); err != nil {
		t.Fatal(err)
	}

	// autocert looks for ECDSA support in the TLS 1.2 cipher suites, which a
	// QUIC client does not offer, and serves it an RSA certificate instead.
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &rsaKey.PublicKey, rsaKey)
	if err != nil {
		t.Fatal(err)
	}
	entry = append(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	if err := os.WriteFile(filepath.Join(dir, domain+"+rsa"), entry, 0o600); err != nil {
		t.Fatal(err)
	}

	srv := testAdminServer(t)
	cfg := *srv.config.Load()
	cfg.Web.Addr = freeLoopbackPort(t)
	cfg.Web.DoH3Enabled = true
	srv.config.Store(&cfg)
	srv.SetCertManager(certmanager.New(domain, "", dir, false, slog.New(slog.NewTextHandler(io.Discard, nil))))
	return srv, cfg.Web.Addr
}

func withACMEAddr(t *testing.T, addr string) {
	t.Helper()
	saved := acmeHTTPAddr
	acmeHTTPAddr = addr
	t.Cleanup(func() { acmeHTTPAddr = saved })
}

func TestAdminServerStart_AutoTLSServesHTTPSAndHTTP3(t *testing.T) {
	acme := freeLoopbackPort(t)
	withACMEAddr(t, acme)
	srv, addr := autoTLSServer(t)
	stop := startServer(t, srv)

	tlsConf := &tls.Config{ServerName: "dns.example.test", InsecureSkipVerify: true} // self-signed test cert
	h2 := &http.Transport{TLSClientConfig: tlsConf.Clone()}
	h3 := &http3.Transport{TLSClientConfig: tlsConf.Clone()}
	defer h2.CloseIdleConnections()
	defer h3.Close()
	for name, rt := range map[string]http.RoundTripper{"HTTPS": h2, "HTTP/3": h3} {
		client := &http.Client{Transport: rt, Timeout: 2 * time.Second}
		waitFor(t, 15*time.Second, name, func() bool {
			resp, err := client.Get("https://" + addr + "/api/system/livez")
			if err != nil {
				return false
			}
			defer resp.Body.Close()
			return resp.StatusCode == http.StatusOK
		})
	}
	waitFor(t, 5*time.Second, "ACME listener", func() bool {
		c, err := net.Dial("tcp", acme)
		if err == nil {
			c.Close()
		}
		return err == nil
	})

	if err := stop(); err != nil {
		t.Fatalf("Start returned %v after cancel", err)
	}
	waitFor(t, 5*time.Second, "ACME listener to close with the server", func() bool {
		c, err := net.Dial("tcp", acme)
		if err == nil {
			c.Close()
		}
		return err != nil
	})
}

// A taken port 80 is survivable; a taken UDP port for a configured DoH3 is not.
func TestAdminServerStart_AutoTLSPortConflicts(t *testing.T) {
	busyTCP, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busyTCP.Close()
	withACMEAddr(t, busyTCP.Addr().String())
	srv, addr := autoTLSServer(t)
	var log syncBuffer
	srv.logger = slog.New(slog.NewTextHandler(&log, nil))
	busyUDP, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer busyUDP.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := srv.Start(ctx); err == nil || !strings.Contains(err.Error(), "HTTP/3") {
		t.Fatalf("Start with a busy UDP port: %v", err)
	}
	waitFor(t, 5*time.Second, "HTTP-01 warning", func() bool {
		return strings.Contains(log.String(), "HTTP-01 listener failed")
	})
}

func TestReadyz_AfterPriming(t *testing.T) {
	saved := resolver.RootServers
	resolver.RootServers = []resolver.NameServer{{Name: "a.test", IPv4: "127.0.0.1"}}
	defer func() { resolver.RootServers = saved }()
	srv := traceTestServer(t, 0)
	if w := routedRequest(t, srv, http.MethodGet, "/api/system/readyz", ""); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("before priming: %d", w.Code)
	}
	if err := srv.resolver.PrimeRootHints(); err != nil {
		t.Fatal(err)
	}
	if w := routedRequest(t, srv, http.MethodGet, "/api/system/readyz", ""); w.Code != http.StatusOK || w.Body.Len() != 0 {
		t.Fatalf("after priming: %d %q", w.Code, w.Body)
	}
}

func TestSetupComplete_RejectsUnusableConfigBeforeWriting(t *testing.T) {
	srv := testAdminServer(t)
	path := filepath.Join(t.TempDir(), "labyrinth.yaml")
	srv.SetConfigPath(path)
	const good = `{"username":"admin","password":"validpwd123"}`
	for name, body := range map[string]string{
		"ignored log level": `{"username":"admin","password":"validpwd123","log_level":"chatty"}`,
		"unusable address":  `{"username":"admin","password":"validpwd123","listen_addr":"nowhere"}`,
		"injected line":     `{"username":"admin","password":"validpwd123","web_addr":"127.0.0.1:1\nserver:"}`,
		"quote in username": `{"username":"ad\"min","password":"validpwd123"}`,
	} {
		w := routedRequest(t, srv, http.MethodPost, "/api/setup/complete", body)
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("%s: rejected setup left a file behind: %v", name, err)
		}
	}

	if err := os.WriteFile(path, []byte("web:\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if w := routedRequest(t, srv, http.MethodPost, "/api/setup/complete", good); w.Code != http.StatusConflict {
		t.Fatalf("existing config: %d", w.Code)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if w := routedRequest(t, srv, http.MethodPost, "/api/setup/complete", good); w.Code != http.StatusOK {
		t.Fatalf("setup after a rejected attempt: %d %s", w.Code, w.Body)
	}
}

func TestDashboardLayout_BlankIDsAndUnterminatedHeader(t *testing.T) {
	if got := normalizeDashboardPanelIDs([]string{"", "  "}); len(got) != 0 {
		t.Errorf("blank IDs kept: %v", got)
	}
	got := upsertDashboardLayoutBlock("web:", nil, nil)
	if !strings.HasPrefix(got, "web:\n") || strings.Count(got, "web:") != 1 {
		t.Errorf("header without newline: %q", got)
	}
	got = upsertDashboardLayoutBlock("web:\n  enabled: true", nil, nil)
	if !strings.HasSuffix(got, "  enabled: true\n") {
		t.Errorf("last line not terminated: %q", got)
	}
}

func TestQueryLog_SubscribeWithRecentHasNoGap(t *testing.T) {
	const total = 5000
	ql := NewQueryLog(total)
	go func() {
		for i := range total {
			ql.Record(QueryEntry{ID: uint64(i)})
			if i%64 == 0 {
				time.Sleep(time.Microsecond)
			}
		}
	}()
	for {
		id, ch, recent := ql.SubscribeWithRecent(1)
		if len(recent) == 0 {
			ql.Unsubscribe(id)
			continue
		}
		if recent[0].ID == total-1 {
			return
		}
		if next := <-ch; next.ID != recent[0].ID+1 {
			t.Fatalf("entry %d followed by %d", recent[0].ID, next.ID)
		}
		ql.Unsubscribe(id)
	}
}

// Clients that stop reading or answering must not hold a stream.
func TestWSStreams_EndWhenClientStalls(t *testing.T) {
	type handler = func(http.ResponseWriter, *http.Request)
	run := func(name string, h handler, during func()) {
		t.Helper()
		done := make(chan struct{})
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer close(done)
			h(w, r)
		}))
		defer ts.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second) // Close waits for the peer
		defer cancel()
		// Never read from: no pong is sent either.
		conn, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(ts.URL, "http"), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.CloseNow()
		during()
		select {
		case <-done:
		case <-ctx.Done():
			t.Errorf("%s: handler still running", name)
		}
	}
	savedWrite, savedPing := wsWriteTimeout, wsPingTimeout
	defer func() { wsWriteTimeout, wsPingTimeout = savedWrite, savedPing }()
	srv := testAdminServer(t)

	wsWriteTimeout = 0 // every write has already timed out
	run("live entry", srv.handleQueryStreamWS, func() {
		waitFor(t, 5*time.Second, "subscriber", func() bool { return querySubscriberCount(srv) == 1 })
		srv.queryLog.Record(QueryEntry{})
	})
	run("backfill", srv.handleQueryStreamWS, func() {})
	run("time series snapshot", srv.handleTimeSeriesWS, func() {})
	wsWriteTimeout = savedWrite

	withPingInterval(t, 10*time.Millisecond)
	wsPingTimeout = 20 * time.Millisecond
	run("query ping", srv.handleQueryStreamWS, func() {})
	run("time series ping", srv.handleTimeSeriesWS, func() {})
}

func TestReleaseAssetName(t *testing.T) {
	if got := releaseAssetName("windows", "arm64"); got != "labyrinth-windows-arm64.exe" {
		t.Error(got)
	}
	if got := releaseAssetName("linux", "amd64"); got != "labyrinth-linux-amd64" {
		t.Error(got)
	}
}

type failingListener struct{ err func() error }

func (l failingListener) Accept() (net.Conn, error) { return nil, l.err() }
func (failingListener) Close() error                { return nil }
func (failingListener) Addr() net.Addr              { return &net.TCPAddr{} }

func TestZabbixAgent_AcceptErrorIsRetriedWithoutSpinning(t *testing.T) {
	srv := testAdminServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	start := time.Now()
	ln := failingListener{func() error {
		if calls++; calls == 3 {
			cancel()
		}
		return errors.New("too many open files")
	}}
	if err := serveZabbixAgent(ctx, ln, srv.metrics, srv.cache, srv.logger); err != nil {
		t.Fatal(err)
	}
	if calls != 3 || time.Since(start) < 2*zabbixAcceptRetryDelay {
		t.Fatalf("%d attempts in %v", calls, time.Since(start))
	}
}

func TestLoginLimiter_CleanupEvictsIdle(t *testing.T) {
	saved := loginCleanupTick
	loginCleanupTick = time.Millisecond
	defer func() { loginCleanupTick = saved }()
	l := newLoginLimiter()
	l.recordFailure("192.0.2.1")
	base := time.Now()
	l.mu.Lock()
	l.now = func() time.Time { return base.Add(24 * time.Hour) }
	l.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); l.startCleanup(ctx) }()
	waitFor(t, 5*time.Second, "eviction", func() bool {
		l.mu.Lock()
		defer l.mu.Unlock()
		return len(l.entries) == 0
	})
	cancel()
	<-done
}

func TestFallbackEventsReachTheTimeSeries(t *testing.T) {
	srv := testAdminServer(t)
	srv.metrics.RecordFallbackFunc(2, 1)
	var q, rec int64
	for _, b := range srv.timeSeries.Snapshot(time.Minute) {
		q, rec = q+b.FallbackQueries, rec+b.FallbackRecoveries
	}
	if q != 2 || rec != 1 {
		t.Fatalf("queries %d, recoveries %d", q, rec)
	}
}

// A browser sends an origin-form request line, so the scheme is implied.
func TestCookieMutation_SameOriginPlainHTTP(t *testing.T) {
	srv := testAdminServer(t)
	cfg := *srv.config.Load()
	cfg.Web.Auth.Username = "admin"
	srv.config.Store(&cfg)
	h := srv.rejectCrossOriginCookieMutations(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	for origin, want := range map[string]int{"http://dns.test": 200, "https://dns.test": 403, "http://evil.test": 403} {
		r := httptest.NewRequest(http.MethodPost, "/api/cache/flush", nil)
		r.Host = "dns.test"
		r.Header.Set("Origin", origin)
		r.AddCookie(&http.Cookie{Name: authCookieName, Value: "x"})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("origin %s: %d, want %d", origin, w.Code, want)
		}
	}
}

func TestTimeSeries_RotationEdges(t *testing.T) {
	ts := NewTimeSeriesAggregator()
	now := time.Now().Unix()
	ts.rotateTo(now)
	ts.RecordFallback(1, 0)
	ts.rotateTo(now) // lost the race to another recorder: nothing to seal
	if len(ts.buckets) != 0 {
		t.Fatalf("sealed %d buckets in the same second", len(ts.buckets))
	}
	ts.mu.Lock()
	ts.flushCurrentLocked()
	ts.mu.Unlock()
	if len(ts.buckets) != 1 || ts.curSec.Load() != now {
		t.Fatalf("explicit flush: %d buckets", len(ts.buckets))
	}
	ts = NewTimeSeriesAggregator()
	for i := int64(-4); i <= 0; i++ {
		ts.rotateTo(time.Now().Unix() + i)
		ts.mu.Lock()
		ts.flushCurrentLocked()
		ts.mu.Unlock()
	}
	got := ts.LatestBuckets(2)
	if len(got) != 2 || !slices.IsSortedFunc(got, func(a, b Bucket) int { return strings.Compare(a.Timestamp, b.Timestamp) }) {
		t.Fatalf("latest buckets: %+v", got)
	}
}

// The next push is 10 s away and the ping 30 s: only the reader can tell.
func TestTimeSeriesWS_NoticesDisconnectAtOnce(t *testing.T) {
	srv := testAdminServer(t)
	done := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(done)
		srv.handleTimeSeriesWS(w, r)
	}))
	defer ts.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(ts.URL, "http")+"/?mode=history&window=15m", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := conn.Read(ctx); err != nil { // the snapshot: the loop is running
		t.Fatal(err)
	}
	conn.CloseNow()
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("handler still running after the client left")
	}
}
