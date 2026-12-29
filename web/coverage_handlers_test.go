package web

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/labyrinthdns/labyrinth/certmanager"
	"github.com/labyrinthdns/labyrinth/config"
)

// ---------------------------------------------------------------------------
// Setup validation
// ---------------------------------------------------------------------------

func TestValidateSetupRequest_Caps(t *testing.T) {
	long := strings.Repeat("x", setupMaxStringLen+1)
	base := func() SetupRequest { return SetupRequest{Username: "admin", Password: "longenough1"} }
	cases := []struct {
		name string
		mut  func(*SetupRequest)
		want string
	}{
		{"ok", func(*SetupRequest) {}, ""},
		{"blank user", func(r *SetupRequest) { r.Username = "  " }, "username is required"},
		{"listen addr", func(r *SetupRequest) { r.ListenAddr = long }, "listen_addr exceeds"},
		{"web addr", func(r *SetupRequest) { r.WebAddr = long }, "web_addr exceeds"},
		{"username len", func(r *SetupRequest) { r.Username = long }, "username exceeds"},
		{"username ctl", func(r *SetupRequest) { r.Username = "ad\nmin" }, "control characters"},
		{"username nul", func(r *SetupRequest) { r.Username = "ad\x00min" }, "control characters"},
		{"log level", func(r *SetupRequest) { r.LogLevel = long }, "log_level exceeds"},
		{"log format", func(r *SetupRequest) { r.LogFormat = long }, "log_format exceeds"},
		{"cache size", func(r *SetupRequest) { r.MaxCacheSize = setupMaxCacheEntries + 1 }, "max_cache_size exceeds"},
		{"depth", func(r *SetupRequest) { r.MaxDepth = setupMaxResolverDepth + 1 }, "max_depth exceeds"},
		{"rate negative", func(r *SetupRequest) { r.RateLimitRate = -1 }, "rate_limit_rate out of range"},
		{"rate high", func(r *SetupRequest) { r.RateLimitRate = setupMaxRateLimitRate + 1 }, "rate_limit_rate out of range"},
		{"burst negative", func(r *SetupRequest) { r.RateLimitBurst = -1 }, "rate_limit_burst out of range"},
		{"burst high", func(r *SetupRequest) { r.RateLimitBurst = setupMaxRateBurst + 1 }, "rate_limit_burst out of range"},
	}
	for _, c := range cases {
		req := base()
		c.mut(&req)
		err := validateSetupRequest(&req)
		if c.want == "" {
			if err != nil {
				t.Errorf("%s: unexpected %v", c.name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", c.name, err, c.want)
		}
	}
	// Username is trimmed in place.
	req := SetupRequest{Username: "  root  ", Password: "longenough1"}
	if err := validateSetupRequest(&req); err != nil || req.Username != "root" {
		t.Fatalf("trim: %v %q", err, req.Username)
	}
}

// The full setup flow with a rate limit writes a config that re-parses with
// the requested security settings, and the published config enables auth.
func TestSetupComplete_WithRateLimitPublishesParsedConfig(t *testing.T) {
	srv := testAdminServer(t)
	path := filepath.Join(t.TempDir(), "labyrinth.yaml")
	srv.SetConfigPath(path)
	body := `{"username":"ops","password":"correct-horse","rate_limit_rate":25.5,"rate_limit_burst":50,"web_addr":"127.0.0.1:9999","log_level":"debug"}`
	w := routedRequest(t, srv, http.MethodPost, "/api/setup/complete", body)
	if w.Code != 200 {
		t.Fatalf("setup = %d %s", w.Code, w.Body.String())
	}
	cfg := srv.config.Load()
	if cfg.Web.Auth.Username != "ops" || !checkPassword("correct-horse", cfg.Web.Auth.PasswordHash) {
		t.Fatalf("auth not published: %+v", cfg.Web.Auth)
	}
	if !cfg.Security.RateLimit.Enabled || cfg.Security.RateLimit.Rate != 25.5 || cfg.Security.RateLimit.Burst != 50 {
		t.Fatalf("rate limit = %+v", cfg.Security.RateLimit)
	}
	if cfg.Web.Addr != "127.0.0.1:9999" || cfg.Logging.Level != "debug" {
		t.Fatalf("web/logging = %q %q", cfg.Web.Addr, cfg.Logging.Level)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("config perms = %v %v", info, err)
	}
	// Protected routes now require a token.
	if w := routedRequest(t, srv, http.MethodGet, "/api/stats", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("protected route after setup = %d", w.Code)
	}
}

// ---------------------------------------------------------------------------
// TLS status / renew
// ---------------------------------------------------------------------------

func writeSelfSignedPair(t *testing.T, dir, cn string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: cn},
		Issuer:       pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{cn},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

type tlsStatusBody struct {
	Enabled bool                  `json:"enabled"`
	AutoTLS bool                  `json:"auto_tls"`
	Cert    *certmanager.CertInfo `json:"cert"`
}

func getTLSStatus(t *testing.T, srv *AdminServer) tlsStatusBody {
	t.Helper()
	w := routedRequest(t, srv, http.MethodGet, "/api/system/tls", "")
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("tls status = %d cc=%q", w.Code, w.Header().Get("Cache-Control"))
	}
	var b tlsStatusBody
	if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil {
		t.Fatal(err)
	}
	return b
}

func TestHandleTLSStatus_StaticCertificate(t *testing.T) {
	srv := testAdminServer(t)
	certPath, keyPath := writeSelfSignedPair(t, t.TempDir(), "admin.lab.internal")
	cfg := *srv.config.Load()
	cfg.Web.TLSEnabled = true
	cfg.Web.TLSCertFile = certPath
	cfg.Web.TLSKeyFile = keyPath
	srv.config.Store(&cfg)

	b := getTLSStatus(t, srv)
	if !b.Enabled || b.AutoTLS || b.Cert == nil || b.Cert.Subject != "admin.lab.internal" || b.Cert.ACME {
		t.Fatalf("static cert status = %+v %+v", b, b.Cert)
	}

	// Unreadable key material: status still answers, without cert details.
	cfg2 := cfg
	cfg2.Web.TLSKeyFile = filepath.Join(t.TempDir(), "missing.pem")
	srv.config.Store(&cfg2)
	if b := getTLSStatus(t, srv); !b.Enabled || b.Cert != nil {
		t.Fatalf("broken static cert status = %+v", b)
	}
}

func TestHandleTLSStatusAndRenew_AutoTLS(t *testing.T) {
	srv := testAdminServer(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	cm := certmanager.New("auto.lab.internal", "ops@lab.internal", t.TempDir(), true, logger)
	srv.SetCertManager(cm)
	if srv.CertManager() != cm {
		t.Fatal("CertManager accessor does not return the configured manager")
	}
	b := getTLSStatus(t, srv)
	if b.Cert == nil || b.Cert.Domain != "auto.lab.internal" || !b.Cert.ACME || !b.Cert.AutoTLS {
		t.Fatalf("auto-tls status = %+v", b.Cert)
	}

	w := routedRequest(t, srv, http.MethodPost, "/api/system/tls/renew", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "certificate cache cleared") || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("renew = %d %q", w.Code, w.Body.String())
	}
}

// Regression: the renew error body was assembled by string concatenation, so
// an error message containing quotes (every certmanager error quotes the cache
// key) produced invalid JSON for the UI to parse.
func TestHandleTLSRenew_ErrorBodyIsValidJSON(t *testing.T) {
	srv := testAdminServer(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	// A cache "directory" that is a regular file makes every Delete fail
	// with ENOTDIR.
	notDir := filepath.Join(t.TempDir(), "cache-file")
	if err := os.WriteFile(notDir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv.SetCertManager(certmanager.New("err.lab.internal", "", notDir, false, logger))

	w := routedRequest(t, srv, http.MethodPost, "/api/system/tls/renew", "")
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("renew = %d %q", w.Code, w.Body.String())
	}
	var body map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("error body is not valid JSON: %v\n%s", err, w.Body.String())
	}
	if !strings.Contains(body["error"], `"err.lab.internal"`) {
		t.Fatalf("error = %q", body["error"])
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("error path lost no-store")
	}
}

func TestHandleDNSGuide_AutoTLSAndPlainHTTP(t *testing.T) {
	srv := testAdminServer(t)
	cfg := *srv.config.Load()
	cfg.Server.ListenAddr = ":53"
	cfg.Server.DoTEnabled = true
	cfg.Server.DoTListenAddr = ":853"
	cfg.Web.DoHEnabled = true
	cfg.Web.Addr = "10.0.0.1:8443"
	srv.config.Store(&cfg)

	decode := func() map[string]interface{} {
		return decodeJSON(t, routedRequest(t, srv, http.MethodGet, "/api/dns-guide", ""))
	}
	g := decode()
	if g["doh_url"] != "http://10.0.0.1:8443/dns-query" || g["dot_host"] != ":853" || g["tls_enabled"] != false {
		t.Fatalf("plain guide = %v", g)
	}

	cfg.Web.TLSEnabled = true
	cfg.Web.AutoTLS = true
	cfg.Web.AutoTLSDomain = "dns.lab.internal"
	srv.config.Store(&cfg)
	g = decode()
	if g["doh_url"] != "https://dns.lab.internal/dns-query" || g["dot_host"] != "dns.lab.internal" {
		t.Fatalf("auto-tls guide = %v", g)
	}

	cfg.Web.DoHEnabled = false
	cfg.Server.DoTEnabled = false
	srv.config.Store(&cfg)
	g = decode()
	if _, ok := g["doh_url"]; ok {
		t.Fatalf("doh_url present while DoH disabled: %v", g)
	}
	if _, ok := g["dot_host"]; ok {
		t.Fatalf("dot_host present while DoT disabled: %v", g)
	}
}

// ---------------------------------------------------------------------------
// Config GET / raw PUT
// ---------------------------------------------------------------------------

func TestHandleGetConfig_ListsZonesAndACLs(t *testing.T) {
	srv := testAdminServer(t)
	cfg := *srv.config.Load()
	cfg.ACL.Zones = []config.ACLZoneConfig{{Zone: "corp.internal", Allow: []string{"10.0.0.0/8"}, Deny: []string{"10.9.0.0/16"}}}
	cfg.LocalZones = []config.LocalZoneConfig{{Name: "lan", Type: "static", Data: []string{"nas.lan A 10.0.0.2"}}}
	cfg.ForwardZones = []config.ForwardZoneConfig{{Name: "corp.internal", Addrs: []string{"10.0.0.53"}}}
	cfg.StubZones = []config.StubZoneConfig{{Name: "stub.internal", Addrs: []string{"10.0.0.54"}}}
	srv.config.Store(&cfg)

	body := decodeJSON(t, routedRequest(t, srv, http.MethodGet, "/api/config", ""))
	aclZones := body["acl"].(map[string]interface{})["zones"].([]interface{})
	if len(aclZones) != 1 || aclZones[0].(map[string]interface{})["zone"] != "corp.internal" {
		t.Fatalf("acl zones = %v", aclZones)
	}
	lz := body["local_zones"].([]interface{})
	if len(lz) != 1 || lz[0].(map[string]interface{})["type"] != "static" {
		t.Fatalf("local zones = %v", lz)
	}
	fz := body["forward_zones"].([]interface{})
	if len(fz) != 1 || fz[0].(map[string]interface{})["name"] != "corp.internal" {
		t.Fatalf("forward zones = %v", fz)
	}
	sz := body["stub_zones"].([]interface{})
	if len(sz) != 1 || sz[0].(map[string]interface{})["addrs"].([]interface{})[0] != "10.0.0.54" {
		t.Fatalf("stub zones = %v", sz)
	}
}

func TestRejectDuplicateYAMLKeys_ListsAndScalars(t *testing.T) {
	ok := "acl:\n  allow:\n    - 10.0.0.0/8\n    - 192.168.0.0/16\n  deny:\n    - 0.0.0.0/0\nplain line without colon\n"
	if err := rejectDuplicateYAMLKeys(ok); err != nil {
		t.Fatalf("list content flagged: %v", err)
	}
	dup := "acl:\n  allow:\n    - 10.0.0.0/8\n  allow:\n    - 1.1.1.1/32\n"
	if err := rejectDuplicateYAMLKeys(dup); err == nil || !strings.Contains(err.Error(), `"acl.allow"`) {
		t.Fatalf("duplicate list key = %v", err)
	}
}

func TestHandleConfigRaw_PutInvokesRuntimeApplier(t *testing.T) {
	srv := testAdminServer(t)
	path := filepath.Join(t.TempDir(), "labyrinth.yaml")
	if err := os.WriteFile(path, []byte("cache:\n  max_entries: 10\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv.SetConfigPath(path)
	var applied *config.Config
	srv.SetRuntimeApplier(func(c *config.Config) { applied = c })

	payload, _ := json.Marshal(map[string]string{"content": "cache:\n  max_entries: 4242\nsecurity:\n  private_address_filter: true\n"})
	w := routedRequest(t, srv, http.MethodPut, "/api/config/raw", string(payload))
	if w.Code != 200 {
		t.Fatalf("PUT = %d %s", w.Code, w.Body.String())
	}
	resp := decodeJSON(t, w)
	if resp["live_applied"] != true {
		t.Fatalf("live_applied = %v (%v)", resp["live_applied"], resp)
	}
	if applied == nil || applied.Cache.MaxEntries != 4242 || !applied.Security.PrivateAddressFilter {
		t.Fatalf("applier got %+v", applied)
	}
	if srv.config.Load() != applied {
		t.Fatal("applier did not receive the published config")
	}
}

// ---------------------------------------------------------------------------
// Login limiter / top tracker
// ---------------------------------------------------------------------------

func TestLoginLimiter_LockedIPDoesNotExtendLockout(t *testing.T) {
	l := newLoginLimiter()
	now := time.Unix(1_700_000_000, 0)
	l.now = func() time.Time { return now }
	for i := 0; i < loginMaxFailures; i++ {
		l.recordFailure("192.0.2.7")
	}
	lockedUntil := l.entries["192.0.2.7"].lockedUntil
	if lockedUntil.IsZero() {
		t.Fatal("not locked after max failures")
	}
	now = now.Add(30 * time.Second)
	l.recordFailure("192.0.2.7")
	if got := l.entries["192.0.2.7"].lockedUntil; !got.Equal(lockedUntil) {
		t.Fatalf("lockout extended from %v to %v", lockedUntil, got)
	}
	if n := len(l.entries["192.0.2.7"].failures); n != loginMaxFailures {
		t.Fatalf("failure recorded during lockout: %d", n)
	}
}

func TestLoginClientIP_Forms(t *testing.T) {
	cases := map[string]string{
		"":                    "unknown",
		"192.0.2.1:443":       "192.0.2.1",
		"[fe80::1%eth0]:8080": "fe80::1",
		"[2001:DB8::1]:1":     "2001:db8::1",
		"%eth0":               "unknown",
		"not-an-ip":           "not-an-ip",
		"[%zone]:1":           "unknown",
		"  198.51.100.9  ":    "198.51.100.9",
		"198.51.100.10":       "198.51.100.10",
	}
	for addr, want := range cases {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = addr
		if got := loginClientIP(r); got != want {
			t.Errorf("loginClientIP(%q) = %q, want %q", addr, got, want)
		}
	}
}

func TestRetryAfterDuration_Rounding(t *testing.T) {
	cases := map[time.Duration]time.Duration{
		-time.Second:            time.Second,
		0:                       time.Second,
		time.Millisecond:        time.Second,
		time.Second:             time.Second,
		1500 * time.Millisecond: 2 * time.Second,
		59 * time.Second:        59 * time.Second,
	}
	for in, want := range cases {
		if got := retryAfterDuration(in); got != want {
			t.Errorf("retryAfterDuration(%v) = %v, want %v", in, got, want)
		}
	}
}

func TestTopTracker_PruneKeepsHeaviestAndPagination(t *testing.T) {
	tr := NewTopTracker(1)
	if tr.limit != 1 {
		t.Fatalf("limit = %d", tr.limit)
	}
	if NewTopTracker(0).limit != 20 {
		t.Fatal("non-positive limit not defaulted")
	}
	// Two heavy keys with equal counts, then enough singletons to trigger a
	// prune (more than limit*10 distinct keys).
	for i := 0; i < 5; i++ {
		tr.Inc("heavy-b")
		tr.Inc("heavy-a")
	}
	for _, k := range []string{"k1", "k2", "k3", "k4", "k5", "k6", "k7", "k8", "k9"} {
		tr.Inc(k)
	}
	tr.mu.RLock()
	n := len(tr.counts)
	_, hasA := tr.counts["heavy-a"]
	_, hasB := tr.counts["heavy-b"]
	tr.mu.RUnlock()
	if n > 10 || !hasA || !hasB {
		t.Fatalf("after prune: %d keys, heavy-a=%v heavy-b=%v", n, hasA, hasB)
	}

	// Ties sort by key; default limit applies for limit<=0; negative offset
	// clamps to 0; offset past the end yields an empty page.
	page, total := tr.TopPage(0, -3)
	if len(page) != 1 || page[0].Key != "heavy-a" || total != n {
		t.Fatalf("TopPage(0,-3) = %v %d", page, total)
	}
	if page, total := tr.TopPage(5, total); len(page) != 0 || total != n {
		t.Fatalf("TopPage past end = %v %d", page, total)
	}

	// Pruning with fewer entries than limit*2 keeps everything.
	small := NewTopTracker(50)
	small.Inc("x")
	small.mu.Lock()
	small.prune()
	small.mu.Unlock()
	if len(small.counts) != 1 {
		t.Fatalf("small prune dropped entries: %v", small.counts)
	}
}
