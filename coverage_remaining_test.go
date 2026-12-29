package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/labyrinthdns/labyrinth/blocklist"
	"github.com/labyrinthdns/labyrinth/cache"
	"github.com/labyrinthdns/labyrinth/config"
	"github.com/labyrinthdns/labyrinth/dns"
	"github.com/labyrinthdns/labyrinth/metrics"
	"github.com/labyrinthdns/labyrinth/resolver"
	"github.com/labyrinthdns/labyrinth/server"
)

type syncLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *syncLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *syncLog) has(s string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Contains(l.b.String(), s)
}

func (l *syncLog) logger() *slog.Logger { return slog.New(slog.NewTextHandler(l, nil)) }

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); !cond(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

type runtimeParts struct {
	m       *metrics.Metrics
	c       *cache.Cache
	res     *resolver.Resolver
	handler *server.MainHandler
	log     *syncLog
}

func newRuntimeParts() runtimeParts {
	p := runtimeParts{m: metrics.NewMetrics(), log: &syncLog{}}
	p.c = cache.NewCache(100, 1, 3600, 300, p.m)
	p.res = resolver.NewResolver(p.c, resolver.ResolverConfig{
		MaxDepth: 5, UpstreamTimeout: 50 * time.Millisecond, UpstreamPort: "1",
	}, p.m, p.log.logger())
	p.handler = server.NewMainHandler(p.res, p.c, nil, nil, nil, p.m, p.log.logger())
	return p
}

func (p runtimeParts) startHTTP(t *testing.T, ctx context.Context, cfg *config.Config, path string) *tls.Config {
	t.Helper()
	tlsConf, err := startHTTPServices(ctx, cfg, p.c, p.m, p.res, p.handler, p.log.logger(), nil, path)
	if err != nil {
		t.Fatal(err)
	}
	return tlsConf
}

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// withDeadRoots keeps a full startup off the network.
func withDeadRoots(t *testing.T) {
	t.Helper()
	saved := resolver.RootServers
	resolver.RootServers = []resolver.NameServer{{Name: "a.test", IPv4: "127.0.0.254"}}
	t.Cleanup(func() { resolver.RootServers = saved })
}

// Every optional subsystem on at once: startup, one stale-cache refresh, and a
// clean stop.
func TestRun_EveryOptionalSubsystem(t *testing.T) {
	withMainHooksReset(t)
	withDeadRoots(t)
	savedTick := ntaCleanupInterval
	ntaCleanupInterval = 10 * time.Millisecond
	defer func() { ntaCleanupInterval = savedTick }()

	path := filepath.Join(t.TempDir(), "labyrinth.yaml")
	if err := os.WriteFile(path, []byte(`
server:
  listen_addr: "127.0.0.1:0"
  graceful_shutdown: 1ms
  max_udp_workers: lots
web:
  enabled: false
resolver:
  dnssec_enabled: true
  dnssec_negative_trust_anchors: "broken entry with spaces"
  root_hints_refresh: 1h
  upstream_timeout: 50ms
  fallback_resolvers: "127.0.0.1:1"
cache:
  min_ttl: 1
  prefetch: true
  serve_stale: true
  serve_stale_ttl: 30
security:
  dns_cookies: true
logging:
  fallback_debug: true
  fallback_log: "`+filepath.Join(t.TempDir(), "fallback.jsonl")+`"
blocklist:
  enabled: true
secondary_zones:
  corp.test:
    primary: "127.0.0.1:1"
`), 0o600); err != nil {
		t.Fatal(err)
	}

	stop := make(chan os.Signal, 1)
	savedNotify, savedStop := waitSignalNotify, waitSignalStop
	defer func() { waitSignalNotify, waitSignalStop = savedNotify, savedStop }()
	waitSignalNotify = func(ch chan<- os.Signal, _ ...os.Signal) { go func() { ch <- <-stop }() }
	waitSignalStop = func(chan<- os.Signal) {}

	startHTTPServicesFn = func(_ context.Context, _ *config.Config, c *cache.Cache, m *metrics.Metrics, res *resolver.Resolver,
		_ *server.MainHandler, _ *slog.Logger, bl *blocklist.Manager, _ string) (*tls.Config, error) {
		if bl == nil {
			t.Error("blocklist enabled but not built")
		}
		go func() {
			defer func() { stop <- syscall.SIGTERM }()
			c.Store("old.test", dns.TypeA, dns.ClassIN, []dns.ResourceRecord{
				{Name: "old.test", Type: dns.TypeA, Class: dns.ClassIN, TTL: 1, RDLength: 4, RData: []byte{192, 0, 2, 1}},
			}, nil)
			time.Sleep(1100 * time.Millisecond)
			if _, ok := c.GetStale("old.test", dns.TypeA, dns.ClassIN); !ok {
				t.Error("expired entry not served stale")
			}
			if m.Snapshot().StaleWhileRefreshTriggers != 1 {
				t.Error("serving a stale entry did not refresh it")
			}
			for deadline := time.Now().Add(20 * time.Second); res.DNSSECValidator() == nil; time.Sleep(5 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Error("DNSSEC never enabled")
					return
				}
			}
			time.Sleep(200 * time.Millisecond) // a few cleanup ticks with the validator up
		}()
		return nil, nil
	}
	if got := runWithArgs([]string{"labyrinth", "-config", path}); got != 0 {
		t.Fatalf("exit code %d", got)
	}
}

// The background process of "daemon start" has to go on and serve; it used to
// exit right after writing its PID file. A failing server also has to end the
// process, with the PID file removed.
func TestRun_DaemonStartServesUntilServerFailure(t *testing.T) {
	withMainHooksReset(t)
	withDeadRoots(t)
	dir := t.TempDir()
	path, pid := filepath.Join(dir, "labyrinth.yaml"), filepath.Join(dir, "labyrinth.pid")
	if err := os.WriteFile(path, []byte("server:\n  listen_addr: \"127.0.0.1:0\"\nweb:\n  enabled: false\ndaemon:\n  pid_file: \""+pid+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	daemonizeProcess = func(p string) (bool, error) {
		return true, os.WriteFile(p, []byte(strconv.Itoa(os.Getpid())), 0o600)
	}
	startDNSServersFn = func(context.Context, *config.Config, *server.MainHandler, *slog.Logger, ...*tls.Config) (chan error, error) {
		ch := make(chan error, 1)
		ch <- errors.New("socket gone")
		return ch, nil
	}
	if got := runWithArgs([]string{"labyrinth", "-config", path, "daemon", "start"}); got != 1 {
		t.Fatalf("exit code %d, want 1", got)
	}
	if _, err := os.Stat(pid); !os.IsNotExist(err) {
		t.Error("PID file left behind")
	}
}

func TestStartHTTPServices_ConfigSaveIsAppliedLive(t *testing.T) {
	p := newRuntimeParts()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	path := filepath.Join(t.TempDir(), "labyrinth.yaml")
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	cfg := &config.Config{
		Web:    config.WebConfig{Enabled: true, Addr: freeAddr(t), QueryLogBuffer: 10, DoHEnabled: true, TLSEnabled: true},
		Zabbix: config.ZabbixConfig{Enabled: true, Addr: busy.Addr().String()},
	}
	p.startHTTP(t, ctx, cfg, path)
	p.startHTTP(t, ctx, &config.Config{Web: config.WebConfig{Enabled: true, Addr: "127.0.0.1:bad"}}, "")
	eventually(t, "dashboard failure in the log", func() bool { return p.log.has("web dashboard error") })
	base := "http://" + cfg.Web.Addr
	waitHTTPReady(t, base+"/api/system/livez")

	req, err := http.NewRequest(http.MethodPut, base+"/api/config/raw", strings.NewReader(`{"content":"server:\n  nsid: \"live-node\"\n"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !p.log.has("config hot-applied") || !p.log.has("live-node") {
		t.Errorf("config save: status %d, applied %v", resp.StatusCode, p.log.has("config hot-applied"))
	}
	eventually(t, "zabbix bind failure in the log", func() bool { return p.log.has("zabbix agent error") })
}

func TestStartHTTPServices_AutoTLSIsShared(t *testing.T) {
	p := newRuntimeParts()
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // the listeners themselves are covered in package web
	got := p.startHTTP(t, ctx, &config.Config{Web: config.WebConfig{
		Enabled: true, Addr: "127.0.0.1:bad", QueryLogBuffer: 10,
		AutoTLS: true, AutoTLSDomain: "dns.test", AutoTLSCacheDir: t.TempDir(), TLSEnabled: true,
	}}, "")
	if got == nil || got.GetCertificate == nil {
		t.Fatalf("no shared TLS config: %+v", got)
	}
}

func TestStartHTTPServices_MetricsServer(t *testing.T) {
	withDeadRoots(t)
	p := newRuntimeParts()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := freeAddr(t)
	p.startHTTP(t, ctx, &config.Config{Server: config.ServerConfig{MetricsAddr: addr}}, "")
	waitHTTPReady(t, "http://"+addr+"/health")
	for _, path := range []string{"/health", "/ready"} {
		resp, err := http.Post("http://"+addr+path, "text/plain", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != "GET, HEAD" {
			t.Errorf("POST %s: %d, Allow %q", path, resp.StatusCode, resp.Header.Get("Allow"))
		}
	}
	_ = p.res.PrimeRootHints() // ready afterwards even when it fails
	resp, err := http.Get("http://" + addr + "/ready")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("/ready after priming: %d", resp.StatusCode)
	}
	cancel()
	eventually(t, "metrics server to stop", func() bool {
		c, err := net.Dial("tcp", addr)
		if err == nil {
			c.Close()
		}
		return err != nil
	})
}

func TestStartDNSServers_EncryptedTransports(t *testing.T) {
	p := newRuntimeParts()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cert, key := writeTestCertPair(t, t.TempDir())
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	shared := &tls.Config{Certificates: []tls.Certificate{pair}}
	base := config.ServerConfig{
		ListenAddr: "127.0.0.1:0", MaxUDPWorkers: 1, TCPTimeout: time.Second, MaxTCPConns: 10,
		DoTListenAddr: "127.0.0.1:0", DoQListenAddr: "127.0.0.1:0",
	}
	start := func(mut func(*config.ServerConfig), tlsConf ...*tls.Config) error {
		cfg := &config.Config{Server: base}
		mut(&cfg.Server)
		_, err := startDNSServers(ctx, cfg, p.handler, p.log.logger(), tlsConf...)
		return err
	}
	files := func(s *config.ServerConfig) { s.TLSCertFile, s.TLSKeyFile = cert, key }

	for name, tc := range map[string]struct {
		mut    func(*config.ServerConfig)
		shared []*tls.Config
		fails  bool
	}{
		"auto-TLS":            {mut: func(s *config.ServerConfig) { s.DoTEnabled, s.DoQEnabled = true, true }, shared: []*tls.Config{shared}},
		"certificate files":   {mut: func(s *config.ServerConfig) { s.DoTEnabled, s.DoQEnabled = true, true; files(s) }},
		"DoQ without cert":    {mut: func(s *config.ServerConfig) { s.DoQEnabled = true }},
		"DoT auto-TLS bind":   {mut: func(s *config.ServerConfig) { s.DoTEnabled, s.DoTListenAddr = true, "bad" }, shared: []*tls.Config{shared}, fails: true},
		"DoT files bind":      {mut: func(s *config.ServerConfig) { s.DoTEnabled, s.DoTListenAddr = true, "bad"; files(s) }, fails: true},
		"DoQ auto-TLS bind":   {mut: func(s *config.ServerConfig) { s.DoQEnabled, s.DoQListenAddr = true, "bad" }, shared: []*tls.Config{shared}, fails: true},
		"DoQ files bind":      {mut: func(s *config.ServerConfig) { s.DoQEnabled, s.DoQListenAddr = true, "bad"; files(s) }, fails: true},
		"TCP port taken only": {mut: func(s *config.ServerConfig) { s.ListenAddr = busyTCP(t) }, fails: true},
	} {
		if err := start(tc.mut, tc.shared...); (err != nil) != tc.fails {
			t.Errorf("%s: %v", name, err)
		}
	}
	if !p.log.has("DoQ enabled but no TLS certificate") {
		t.Error("DoQ without a certificate must be logged")
	}
}

func busyTCP(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l.Addr().String()
}

func TestWaitForShutdown_RemovesPIDFile(t *testing.T) {
	p := newRuntimeParts()
	savedNotify, savedStop := waitSignalNotify, waitSignalStop
	defer func() { waitSignalNotify, waitSignalStop = savedNotify, savedStop }()
	waitSignalStop = func(chan<- os.Signal) {}
	for name, bySignal := range map[string]bool{"signal": true, "server error": false} {
		pid := filepath.Join(t.TempDir(), "labyrinth.pid")
		if err := os.WriteFile(pid, []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg := &config.Config{Daemon: config.DaemonConfig{PIDFile: pid}}
		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error)
		waitSignalNotify = func(chan<- os.Signal, ...os.Signal) { go func() { errCh <- errors.New("boom") }() }
		want := 1
		if bySignal {
			want = 0
			cancel() // errors of servers that are already stopping are not failures
			waitSignalNotify = func(ch chan<- os.Signal, _ ...os.Signal) {
				go func() { errCh <- errors.New("closing"); ch <- syscall.SIGTERM }()
			}
		}
		if got := waitForShutdown(ctx, cancel, cfg, p.c, true, errCh, p.log.logger()); got != want {
			t.Errorf("%s: exit code %d, want %d", name, got, want)
		}
		cancel()
		if _, err := os.Stat(pid); !os.IsNotExist(err) {
			t.Errorf("%s: PID file left behind", name)
		}
	}
}

func TestZoneBuilders_RejectAndConvert(t *testing.T) {
	var log syncLog
	logger := log.logger()
	secret := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	zones := []config.SecondaryZoneConfig{
		{Name: "noprimary.test"},
		{Name: "badsecret.test", Primary: "192.0.2.1", TSIGKeyName: "k", TSIGAlgorithm: "hmac-sha256", TSIGSecret: "%%%"},
		{Name: "badalg.test", Primary: "192.0.2.1", TSIGKeyName: "k", TSIGAlgorithm: "hmac-nope", TSIGSecret: secret},
		{Name: "plain.test", Primary: "192.0.2.1"},
		{Name: "signed.test", Primary: "192.0.2.1", TSIGKeyName: "k", TSIGAlgorithm: "hmac-sha256", TSIGSecret: secret},
	}
	cfg := &config.Config{SecondaryZones: zones}
	for _, z := range zones {
		cfg.CatalogZones = append(cfg.CatalogZones, config.CatalogZoneConfig(z))
	}
	sec, cat := buildSecondaryZones(cfg, logger), buildCatalogZones(cfg, logger)
	if len(sec) != 2 || len(cat) != 2 || sec[1].TSIGKey.Name != "k" || len(cat[1].TSIGKey.Secret) != 32 {
		t.Errorf("secondary %+v\ncatalog %+v", sec, cat)
	}
	if !log.has("secondary zone configured without TSIG") || !log.has("catalog zone configured without TSIG") {
		t.Error("unauthenticated transfers must be logged")
	}

	empty := filepath.Join(t.TempDir(), "empty.zone")
	if err := os.WriteFile(empty, []byte("; nothing here\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg = &config.Config{
		LocalZones: []config.LocalZoneConfig{
			{Name: "empty.test", Type: "static", ZoneFile: empty},
			{Name: "inline.test", Type: "static", Data: []string{"not a record", "ok.inline.test. A 192.0.2.1"}},
		},
		ForwardZones: []config.ForwardZoneConfig{
			{Name: "unverifiable.test", Addrs: []string{"192.0.2.1"}, TLS: true}, {Name: "ok.test", Addrs: []string{"192.0.2.1"}},
		},
	}
	local := buildStaticLocalZones(cfg, logger)
	if len(local) != 2 || len(local[1].Records) != 1 {
		t.Errorf("local zones: %+v", local)
	}
	forward := buildForwardTable(cfg, logger)
	if forward.Match("a.unverifiable.test") != nil || forward.Match("a.ok.test") == nil {
		t.Error("a TLS zone that cannot authenticate its upstream must be dropped, and only that")
	}
}

func TestSelfDescriptionFollowsConfig(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.DDRDoHPort = 8443
	cfg.Server.DoTListenAddr = "127.0.0.1:8853"
	cfg.Server.DoQListenAddr = "127.0.0.1:quic"
	if ddr := buildDDRConfig(cfg); ddr.DoHPort != 8443 || ddr.DoTPort != 8853 || ddr.DoQPort != 853 {
		t.Errorf("DDR: %+v", ddr)
	}
	if got := portFromListenAddr("no-port", 853); got != 853 {
		t.Errorf("address without port: %d", got)
	}
	cfg.Blocklist.Enabled = true
	cfg.Security.RateLimit.Enabled = true
	cfg.ACL.Allow = []string{"127.0.0.1/32"}
	if info := buildResolverInfo(cfg); len(info.ExtendedErrors) != 3 {
		t.Errorf("RESINFO errors: %v", info.ExtendedErrors)
	}
}
