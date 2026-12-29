package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/labyrinthdns/labyrinth/dns"
)

func TestHandleReportEdgeCases(t *testing.T) {
	c := NewCoordinator()
	if snap := c.buildAggregatedSnapshotLocked(); snap.TotalQPS != 0 || snap.RunnerCount != 0 {
		t.Fatalf("empty coordinator snapshot = %+v", snap)
	}

	rec := httptest.NewRecorder()
	c.handleReport(rec, httptest.NewRequest(http.MethodPost, "/api/report", iotest.ErrReader(errors.New("boom"))))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("body read error: %d", rec.Code)
	}

	// Anonymous runner is keyed by its remote address; history and
	// per-runner snapshots are capped.
	body, _ := json.Marshal(RunResult{TotalQueries: 1})
	var out []byte
	captureStdout(t, func() {
		for i := 0; i < 650; i++ {
			req := httptest.NewRequest(http.MethodPost, "/api/report", bytes.NewReader(body))
			req.RemoteAddr = "192.0.2.10:5555"
			rec := httptest.NewRecorder()
			c.handleReport(rec, req)
			out = rec.Body.Bytes()
		}
	})
	if string(out) != `{"ok":true}` {
		t.Fatalf("response %q", out)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	st, ok := c.runners["192.0.2.10:5555"]
	if !ok || len(st.Snapshots) != 300 || len(c.history) != 600 {
		t.Fatalf("runner=%v snapshots=%d history=%d", ok, len(st.Snapshots), len(c.history))
	}
}

func TestBuildRunConfigErrorsAndHostnameFallback(t *testing.T) {
	if _, err := buildRunConfig("127.0.0.1:53", 10, "1s", 1, filepath.Join(t.TempDir(), "none"), "A", "", "n"); err == nil {
		t.Fatal("missing domains file must fail")
	}
	orig := osHostname
	defer func() { osHostname = orig }()
	osHostname = func() (string, error) { return "", errors.New("no hostname") }
	cfg, err := buildRunConfig("127.0.0.1:53", 10, "1s", 1, "builtin", "A", "", "")
	if err != nil || cfg.Name != "runner" {
		t.Fatalf("cfg.Name=%q err=%v", cfg.Name, err)
	}
	if err := cmdRun([]string{"-workers", "0"}); err == nil {
		t.Fatal("cmdRun must surface config errors")
	}
	if err := cmdQuick([]string{"-workers", "0"}); err == nil {
		t.Fatal("cmdQuick must surface config errors")
	}
}

func TestLoadDomainsLineTooLong(t *testing.T) {
	p := filepath.Join(t.TempDir(), "d.txt")
	os.WriteFile(p, []byte(strings.Repeat("a", 70*1024)+"\n"), 0o600)
	if _, err := loadDomains(p); err == nil {
		t.Fatal("oversized line must surface the scanner error")
	}
}

func TestWorkerStopsAtDeadline(t *testing.T) {
	past := time.Now().Add(-time.Second)
	tokens := make(chan struct{}, 1)
	tokens <- struct{}{}
	close(tokens)
	var stats liveStats
	// Dial failure path with an expired deadline: nothing counted.
	worker(0, RunConfig{Target: "127.0.0.1", Domains: []string{"x."}, Types: []uint16{dns.TypeA}}, past, tokens, &stats, make(chan queryLatency, 1))
	// Connected path with an expired deadline.
	tokens2 := make(chan struct{}, 1)
	tokens2 <- struct{}{}
	close(tokens2)
	worker(0, RunConfig{Target: "127.0.0.1:9", Domains: []string{"x."}, Types: []uint16{dns.TypeA}}, past, tokens2, &stats, make(chan queryLatency, 1))
	if stats.totalQueries.Load() != 0 {
		t.Fatalf("queries counted after deadline: %d", stats.totalQueries.Load())
	}
}

type failWriteConn struct{ net.Conn }

func (failWriteConn) Write([]byte) (int, error)   { return 0, errors.New("write failed") }
func (failWriteConn) SetDeadline(time.Time) error { return nil }
func (failWriteConn) Close() error                { return nil }

func TestWorkerPackAndWriteErrors(t *testing.T) {
	one := func() chan struct{} { c := make(chan struct{}, 1); c <- struct{}{}; close(c); return c }
	var stats liveStats
	long := strings.Repeat("a", 64) + ".example"
	addr, stop := startUDPResponder(t, func(m *dns.Message) []byte { return nil })
	defer stop()
	worker(0, RunConfig{Target: addr, Domains: []string{long}, Types: []uint16{dns.TypeA}}, time.Now().Add(time.Second), one(), &stats, make(chan queryLatency, 1))
	if stats.errorCount.Load() != 1 {
		t.Fatalf("pack error not counted: %+v", stats.errorCount.Load())
	}

	orig := dialQuery
	defer func() { dialQuery = orig }()
	dialQuery = func(string, string, time.Duration) (net.Conn, error) { return failWriteConn{}, nil }
	worker(0, RunConfig{Target: "x", Domains: []string{"example.com"}, Types: []uint16{dns.TypeA}}, time.Now().Add(time.Second), one(), &stats, make(chan queryLatency, 1))
	if stats.errorCount.Load() != 2 {
		t.Fatalf("write error not counted: %d", stats.errorCount.Load())
	}
}

func TestWorkerSkipsMismatchedIDAndCountsOtherRcodes(t *testing.T) {
	// Responder that first sends a stale-ID reply, then the real one.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 4096)
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		q, _ := dns.Unpack(buf[:n])
		stale := *q
		stale.Header.ID ^= 0xffff
		pc.WriteTo(buildDNSResponse(t, &stale, dns.RCodeNoError), from)
		pc.WriteTo(buildDNSResponse(t, q, dns.RCodeFormErr), from)
	}()
	stats := runWorkerOnce(pc.LocalAddr().String())
	if stats.totalQueries.Load() != 1 || stats.errorCount.Load() != 1 || stats.successCount.Load() != 0 {
		t.Fatalf("total=%d err=%d ok=%d", stats.totalQueries.Load(), stats.errorCount.Load(), stats.successCount.Load())
	}
}

func TestWorkerConnectionRefusedIsNotTimeout(t *testing.T) {
	// A closed localhost UDP port answers with ICMP port-unreachable, which
	// surfaces on Read as ECONNREFUSED rather than a timeout.
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	addr := pc.LocalAddr().String()
	pc.Close()
	stats := runWorkerOnce(addr)
	if stats.errorCount.Load() != 1 || stats.timeoutCount.Load() != 0 {
		t.Skipf("platform did not report ECONNREFUSED (err=%d timeouts=%d)", stats.errorCount.Load(), stats.timeoutCount.Load())
	}
}

func TestRunBenchmarkReportsSnapshotsToCoordinator(t *testing.T) {
	var reports atomic.Int64
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reports.Add(1) }))
	defer ts.Close()
	addr, stop := startUDPResponder(t, func(m *dns.Message) []byte { return buildDNSResponse(t, m, 0) })
	defer stop()
	RunBenchmark(RunConfig{Target: addr, QPS: 20, Duration: 1200 * time.Millisecond, Workers: 1,
		Domains: []string{"example.com"}, Types: []uint16{dns.TypeA}, Name: "r", ReportURL: ts.URL}, nil)
	if reports.Load() < 2 { // >=1 periodic snapshot + the final report
		t.Fatalf("reports = %d", reports.Load())
	}
}

func TestBuildRunConfigUnknownType(t *testing.T) {
	if _, err := buildRunConfig("127.0.0.1:53", 10, "1s", 1, "builtin", "BOGUS", "", "n"); err == nil {
		t.Fatal("unknown query type must fail")
	}
}

func TestReportToCoordinatorSkipsUnencodableResult(t *testing.T) {
	var hits atomic.Int64
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer ts.Close()
	reportToCoordinator(ts.URL, RunResult{QPS: math.NaN()}) // NaN is not valid JSON
	if hits.Load() != 0 {
		t.Fatal("an unencodable result must not be posted")
	}
}

// TestRunBenchmarkDropsTokensWhenWorkersBusy: one worker stuck on a slow
// upstream cannot drain a high token rate, so surplus tokens are dropped
// instead of queuing unboundedly.
func TestRunBenchmarkDropsTokensWhenWorkersBusy(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q, err := dns.Unpack(buf[:n])
			if err != nil {
				continue
			}
			time.Sleep(150 * time.Millisecond)
			pc.WriteTo(buildDNSResponse(t, q, 0), from)
		}
	}()
	res := RunBenchmark(RunConfig{Target: pc.LocalAddr().String(), QPS: 2000, Duration: 300 * time.Millisecond, Workers: 1,
		Domains: []string{"example.com"}, Types: []uint16{dns.TypeA}, Name: "busy"}, nil)
	// ~600 tokens offered in 300ms; a single worker at 150ms/query can
	// send only a handful.
	if res.TotalQueries == 0 || res.TotalQueries > 10 {
		t.Fatalf("total queries = %d", res.TotalQueries)
	}
}
