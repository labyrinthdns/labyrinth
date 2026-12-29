package web

import (
	"bytes"
	"context"
	"crypto/tls"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// freeLoopbackPort reserves and releases a loopback TCP port. The tiny reuse
// race is acceptable for tests that bind it straight away.
func freeLoopbackPort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	return addr
}

// startServer runs srv.Start in the background. stop cancels it and returns
// Start's result (or fails the test if Start does not return).
func startServer(t *testing.T, srv *AdminServer) (stop func() error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Start(ctx) }()
	var once sync.Once
	var result error
	stop = func() error {
		once.Do(func() {
			cancel()
			select {
			case result = <-done:
			case <-time.After(10 * time.Second):
				t.Error("Start did not return after cancel")
			}
		})
		return result
	}
	t.Cleanup(func() { _ = stop() })
	return stop
}

func waitHTTPS(t *testing.T, url string) *http.Response {
	t.Helper()
	client := &http.Client{
		Timeout:   2 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, // self-signed test cert
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp, err := client.Get(url)
		if err == nil {
			return resp
		}
		if time.Now().After(deadline) {
			t.Fatalf("GET %s: %v", url, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func tlsTestServer(t *testing.T, doh3 bool) (*AdminServer, string) {
	t.Helper()
	srv := testAdminServer(t)
	certPath, keyPath := writeSelfSignedPair(t, t.TempDir(), "localhost")
	addr := freeLoopbackPort(t)
	cfg := *srv.config.Load()
	cfg.Web.Addr = addr
	cfg.Web.TLSEnabled = true
	cfg.Web.TLSCertFile = certPath
	cfg.Web.TLSKeyFile = keyPath
	cfg.Web.DoH3Enabled = doh3
	srv.config.Store(&cfg)
	return srv, addr
}

// With static TLS the server speaks HTTPS, sends HSTS, and shuts down cleanly
// on context cancellation.
func TestAdminServerStart_StaticTLSServesHTTPSWithHSTS(t *testing.T) {
	srv, addr := tlsTestServer(t, false)
	stop := startServer(t, srv)

	resp := waitHTTPS(t, "https://"+addr+"/api/system/livez")
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("livez over TLS = %d", resp.StatusCode)
	}
	if hsts := resp.Header.Get("Strict-Transport-Security"); !strings.Contains(hsts, "max-age=") {
		t.Fatalf("HSTS missing on TLS response: %q", hsts)
	}
	if resp.Header.Get("Alt-Svc") != "" {
		t.Fatalf("Alt-Svc advertised without HTTP/3: %q", resp.Header.Get("Alt-Svc"))
	}

	if err := stop(); err != nil {
		t.Fatalf("Start returned %v after cancel", err)
	}
}

// With DoH3 the TCP listener advertises HTTP/3 and both listeners shut down.
func TestAdminServerStart_DoH3StaticTLS(t *testing.T) {
	srv, addr := tlsTestServer(t, true)
	stop := startServer(t, srv)

	resp := waitHTTPS(t, "https://"+addr+"/api/system/livez")
	resp.Body.Close()
	_, port, _ := net.SplitHostPort(addr)
	if alt := resp.Header.Get("Alt-Svc"); !strings.Contains(alt, `h3=":`+port+`"`) {
		t.Fatalf("Alt-Svc = %q, want h3 on port %s", alt, port)
	}

	if err := stop(); err != nil {
		t.Fatalf("Start returned %v after cancel", err)
	}
}

// A non-IP, non-"localhost" bind host with auth disabled triggers the
// unauthenticated-exposure warning. The host comes from /etc/hosts so no DNS
// query leaves the machine; whether the bind then succeeds does not matter.
func TestAdminServerStart_WarnsWhenUnauthenticatedNonLoopback(t *testing.T) {
	srv := testAdminServer(t)
	var logs syncBuffer
	srv.logger = slog.New(slog.NewTextHandler(&logs, nil))
	cfg := *srv.config.Load()
	cfg.Web.Addr = "ip6-localhost:0"
	srv.config.Store(&cfg)

	stop := startServer(t, srv)
	waitFor(t, 5*time.Second, "startup log", func() bool {
		return strings.Contains(logs.String(), "admin dashboard starting") || strings.Contains(logs.String(), "non-loopback")
	})
	_ = stop()
	if !strings.Contains(logs.String(), "bound to non-loopback without auth") {
		t.Fatalf("warning not logged:\n%s", logs.String())
	}
}

func TestRecordQuery_SamplingSkipsOnlyCachedSuccesses(t *testing.T) {
	srv := testAdminServer(t)
	srv.SetQuerySampleEvery(4)
	for i := 0; i < 8; i++ {
		srv.RecordQuery("192.0.2.1", "cached.org", "A", "NOERROR", true, 0.1)
	}
	srv.RecordQuery("192.0.2.1", "err.org", "A", "SERVFAIL", true, 0.1)
	srv.RecordQuery("192.0.2.1", "blk.org", "A", "BLOCKED", true, 0.1)
	srv.RecordQuery("192.0.2.1", "miss.org", "A", "NOERROR", false, 3)

	counts := map[string]int{}
	for _, e := range srv.queryLog.Recent(100) {
		counts[e.QName]++
	}
	if counts["cached.org"] != 2 {
		t.Errorf("cached successes recorded %d times, want 2 of 8 (1 in 4)", counts["cached.org"])
	}
	if counts["err.org"] != 1 || counts["blk.org"] != 1 || counts["miss.org"] != 1 {
		t.Errorf("non-sampled classes dropped: %v", counts)
	}
	// The time series still saw every query.
	var total int64
	for _, b := range srv.timeSeries.Snapshot(time.Minute) {
		total += b.Queries
	}
	if total != 11 {
		t.Errorf("timeseries queries = %d, want 11", total)
	}
}

func TestRefreshClientNumHeapLocked_IgnoresDesyncedEntry(t *testing.T) {
	srv := testAdminServer(t)
	srv.RecordQuery("192.0.2.1", "a.org", "A", "NOERROR", false, 1)
	srv.clientNumMu.Lock()
	defer srv.clientNumMu.Unlock()
	stray := &clientQueryEntry{heapIndex: 0, key: "stray"}
	before := srv.clientNumHeap[0]
	srv.refreshClientNumHeapLocked(stray) // index 0 holds another entry
	srv.refreshClientNumHeapLocked(&clientQueryEntry{heapIndex: -1})
	srv.refreshClientNumHeapLocked(&clientQueryEntry{heapIndex: 99})
	if srv.clientNumHeap.Len() != 1 || srv.clientNumHeap[0] != before {
		t.Fatal("desynchronised entry modified the heap")
	}
}
