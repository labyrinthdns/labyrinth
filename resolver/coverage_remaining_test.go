package resolver

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/labyrinthdns/labyrinth/dns"
)

func TestValidateReferralNS_EmptyParentLabelIsNotAParent(t *testing.T) {
	var log strings.Builder
	validateReferralNS([]DelegationNS{{Hostname: "ns.other.net"}}, "com..", slog.New(slog.NewTextHandler(&log, nil)))
	if !strings.Contains(log.String(), "suspicious NS") {
		t.Error("the empty parent must not make every nameserver look related")
	}
}

func TestFallbackLog_RotatesAndSurvivesUnwritablePath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fallback.jsonl")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	l := newFallbackFileLog(path)
	l.write(fallbackLogRecord{Name: "first.test"})
	if err := os.Truncate(path, fallbackLogMaxBytes); err != nil {
		t.Fatal(err)
	}
	l.write(fallbackLogRecord{Name: "second.test"})
	got, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(got), "second.test") || strings.Contains(string(got), "first.test") {
		t.Fatalf("not rotated: %d octets, %v", len(got), err)
	}
	if st, err := os.Stat(path + ".1"); err != nil || st.Size() != fallbackLogMaxBytes {
		t.Fatalf("rotated file: %v %v", st, err)
	}
	newFallbackFileLog(filepath.Join(path, "below-a-file", "x")).write(fallbackLogRecord{}) // must not panic
}

func TestParseLocalRecord_AAAARejectsIPv4(t *testing.T) {
	if _, err := ParseLocalRecord("host.test. AAAA 192.0.2.1"); err == nil {
		t.Error("IPv4 address accepted as AAAA")
	}
	if rec, err := ParseLocalRecord("host.test. AAAA 2001:db8::1"); err != nil || len(rec.RData) != 16 {
		t.Errorf("valid AAAA: %+v %v", rec, err)
	}
}

func TestBackgroundLoops_TickAndStop(t *testing.T) {
	savedFloor, savedSweep := rootRefreshFloor, tcpPoolSweepInterval
	rootRefreshFloor, tcpPoolSweepInterval = 5*time.Millisecond, 5*time.Millisecond
	defer func() { rootRefreshFloor, tcpPoolSweepInterval = savedFloor, savedSweep }()

	mock := startMockDNS(t, func(q *dns.Message) *dns.Message {
		return answerMsg(q, dns.RCodeNoError, []dns.ResourceRecord{rrNS("", "a.root-servers.net")},
			nil)
	})
	defer mock.close()
	run := func(loop func(context.Context), until string, log *syncBuffer) {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); loop(ctx) }()
		for deadline := time.Now().Add(20 * time.Second); !strings.Contains(log.String(), until); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				cancel()
				t.Fatalf("no %q logged: %s", until, log.String())
			}
		}
		cancel()
		<-done
	}

	var okLog, failLog syncBuffer
	r := testResolver(t, mock)
	r.logger = slog.New(slog.NewTextHandler(&okLog, &slog.HandlerOptions{Level: slog.LevelDebug}))
	run(func(ctx context.Context) { r.StartRootRefresh(ctx, 0) }, "root hints refreshed", &okLog)

	dead := testResolver(t, &mockDNSServer{port: "1", ip: "127.0.0.1"})
	dead.config.UpstreamTimeout = 50 * time.Millisecond
	dead.logger = slog.New(slog.NewTextHandler(&failLog, nil))
	run(func(ctx context.Context) { dead.StartRootRefresh(ctx, 0) }, "root hints refresh failed", &failLog)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	r.StartTCPPoolCleanup(ctx) // sweeps on each tick, returns when ctx ends
}

// The local CNAME is unsigned, so an answer that contains it is never
// authenticated as a whole, however Secure the outside part is.
func TestLocalCNAMEToSecureTargetIsNotSecure(t *testing.T) {
	r, _, _ := newSignedTestResolver(t)
	r.logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	r.SetLocalZones(NewLocalZoneTable([]LocalZone{
		{Name: "corp.test", Type: LocalStatic, Records: []LocalRecord{
			mustLocalRecord(t, "web.corp.test. CNAME secure.example.com."),
			mustLocalRecord(t, "thru.corp.test. CNAME nolocal.example.com."),
		}},
		// Transparent: names without local data resolve normally.
		{Name: "example.com", Type: LocalTransparent, Records: []LocalRecord{
			mustLocalRecord(t, "pinned.example.com. A 10.0.0.1"),
		}},
	}))
	for _, name := range []string{"web.corp.test", "thru.corp.test"} {
		res, err := r.Resolve(name, dns.TypeA, dns.ClassIN)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Answers) < 2 || res.Answers[0].Type != dns.TypeCNAME {
			t.Errorf("%s: target in a transparent zone was not chased: %+v", name, res.Answers)
		}
		if res.DNSSECStatus == "secure" {
			t.Errorf("%s: unsigned CNAME reported as secure", name)
		}
	}
}

// syncBuffer is a bytes buffer safe for a logger and a polling test.
type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}
