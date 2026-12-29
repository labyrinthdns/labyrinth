package web

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/labyrinthdns/labyrinth/blocklist"
	"github.com/labyrinthdns/labyrinth/cache"
	"github.com/labyrinthdns/labyrinth/config"
	"github.com/labyrinthdns/labyrinth/dns"
	"github.com/labyrinthdns/labyrinth/dnssec"
	"github.com/labyrinthdns/labyrinth/metrics"
	"github.com/labyrinthdns/labyrinth/resolver"
)

// routedRequest drives a request through srv's complete route table, so the
// auth middleware and method routing are part of every assertion.
func routedRequest(t *testing.T, srv *AdminServer, method, target, body string) *httptest.ResponseRecorder {
	t.Helper()
	mux := http.NewServeMux()
	srv.registerRoutes(mux)
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, rdr)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	return w
}

// dnssecTestServer returns an AdminServer whose resolver has the DNSSEC
// validator enabled. No network I/O is performed by enabling it.
func dnssecTestServer(t *testing.T) *AdminServer {
	t.Helper()
	srv := testAdminServerWithResolver(t)
	srv.resolver.EnableDNSSEC(srv.logger)
	return srv
}

func TestHandleDNSSEC_States(t *testing.T) {
	// Method guard.
	if w := routedRequest(t, testAdminServer(t), http.MethodPost, "/api/dnssec", ""); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /api/dnssec = %d", w.Code)
	}

	checkSafetyNet := func(t *testing.T, body map[string]interface{}) {
		t.Helper()
		sn, ok := body["safety_net"].(map[string]interface{})
		if !ok {
			t.Fatalf("safety_net missing: %v", body)
		}
		if int(sn["max_rrsig_verify_attempts"].(float64)) != dnssec.MaxRRSIGVerifyAttempts() ||
			int(sn["max_trust_chain_depth"].(float64)) != dnssec.MaxTrustChainDepth() ||
			int(sn["max_crypto_verify_per_response"].(float64)) != dnssec.MaxCryptoVerifyPerResponse() {
			t.Errorf("safety_net does not mirror validator constants: %v", sn)
		}
	}

	t.Run("no resolver", func(t *testing.T) {
		w := routedRequest(t, testAdminServer(t), http.MethodGet, "/api/dnssec", "")
		body := decodeJSON(t, w)
		if w.Code != 200 || body["enabled"] != false || body["nta_count"].(float64) != 0 {
			t.Fatalf("got %d %v", w.Code, body)
		}
		checkSafetyNet(t, body)
	})

	t.Run("resolver without validator", func(t *testing.T) {
		w := routedRequest(t, testAdminServerWithResolver(t), http.MethodGet, "/api/dnssec", "")
		if body := decodeJSON(t, w); body["enabled"] != false {
			t.Fatalf("got %v", body)
		}
	})

	t.Run("validator without NTA store", func(t *testing.T) {
		srv := dnssecTestServer(t)
		srv.resolver.SetDNSSECAllowSHA1(true)
		body := decodeJSON(t, routedRequest(t, srv, http.MethodGet, "/api/dnssec", ""))
		if body["enabled"] != true || body["allow_sha1"] != true || body["nta_count"].(float64) != 0 {
			t.Fatalf("got %v", body)
		}
		checkSafetyNet(t, body)
	})

	t.Run("active and expired NTAs", func(t *testing.T) {
		srv := dnssecTestServer(t)
		store := srv.resolver.DNSSECValidator().GetOrCreateNTAStore()
		if err := store.Add("active.org", time.Now().Add(2*time.Hour), "incident 42"); err != nil {
			t.Fatal(err)
		}
		// Install an entry that is already past real time by moving the
		// store's clock back; List() keeps it until Cleanup sweeps it.
		store.SetClock(func() time.Time { return time.Now().Add(-48 * time.Hour) })
		if err := store.Add("stale.org", time.Now().Add(-24*time.Hour), "old"); err != nil {
			t.Fatal(err)
		}
		store.SetClock(nil)

		body := decodeJSON(t, routedRequest(t, srv, http.MethodGet, "/api/dnssec", ""))
		if body["nta_count"].(float64) != 2 {
			t.Fatalf("nta_count = %v (%v)", body["nta_count"], body)
		}
		states := map[string]string{}
		for _, raw := range body["ntas"].([]interface{}) {
			e := raw.(map[string]interface{})
			states[e["zone"].(string)] = e["state"].(string)
			if e["zone"] == "active.org." {
				if e["reason"] != "incident 42" || e["expires_in_seconds"].(float64) <= 0 {
					t.Errorf("active entry = %v", e)
				}
				if _, err := time.Parse(time.RFC3339, e["expires_at"].(string)); err != nil {
					t.Errorf("expires_at not RFC3339: %v", e["expires_at"])
				}
			}
		}
		if states["active.org."] != "active" || states["stale.org."] != "expired" {
			t.Fatalf("states = %v", states)
		}
	})
}

func TestHandleNTAAdd_Flow(t *testing.T) {
	post := func(srv *AdminServer, body string) *httptest.ResponseRecorder {
		return routedRequest(t, srv, http.MethodPost, "/api/dnssec/nta", body)
	}

	if w := routedRequest(t, dnssecTestServer(t), http.MethodPut, "/api/dnssec/nta", "{}"); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("PUT via route = %d", w.Code)
	}
	w := httptest.NewRecorder()
	dnssecTestServer(t).handleNTAAdd(w, httptest.NewRequest(http.MethodGet, "/api/dnssec/nta", nil))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET direct = %d", w.Code)
	}

	// Validation runs before the validator check.
	noValidator := testAdminServerWithResolver(t)
	for body, want := range map[string]int{
		"{bad":          http.StatusBadRequest,
		`{"zone":"  "}`: http.StatusBadRequest,
		`{"zone":"` + strings.Repeat("a", 256) + `"}`: http.StatusBadRequest,
		`{"zone":"x.org","duration_hours":1}`:         http.StatusServiceUnavailable,
	} {
		if w := post(noValidator, body); w.Code != want {
			t.Errorf("no-validator POST %.40q = %d, want %d", body, w.Code, want)
		}
	}

	srv := dnssecTestServer(t)
	store := func() *dnssec.NTAStore { return srv.resolver.DNSSECValidator().NTAStore() }

	// Bad expiry inputs.
	past := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	for body, wantErr := range map[string]string{
		`{"zone":"x.org"}`:                             "expires_at or duration_hours required",
		`{"zone":"x.org","expires_at":"tomorrow"}`:     "expires_at:",
		`{"zone":"x.org","expires_at":"` + past + `"}`: "already in the past",
		`{"zone":"x.org","duration_hours":-3}`:         "expires_at or duration_hours required",
	} {
		w := post(srv, body)
		if w.Code != http.StatusBadRequest || !strings.Contains(decodeJSON(t, w)["error"].(string), wantErr) {
			t.Errorf("POST %s = %d %s; want 400 containing %q", body, w.Code, w.Body.String(), wantErr)
		}
	}

	// duration_hours installs an entry; huge values clamp to 30 days.
	w = post(srv, `{"zone":" Clamp.ORG ","duration_hours":100000,"reason":"typo"}`)
	if w.Code != 200 {
		t.Fatalf("duration POST = %d %s", w.Code, w.Body.String())
	}
	resp := decodeJSON(t, w)
	exp, err := time.Parse(time.RFC3339, resp["expires_at"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if exp.After(time.Now().Add(30*24*time.Hour+time.Minute)) || exp.Before(time.Now().Add(29*24*time.Hour)) {
		t.Errorf("duration clamp: expiry %v not ~30 days out", exp)
	}
	if resp["zone"] != "Clamp.ORG" {
		t.Errorf("zone echoed as %v", resp["zone"])
	}
	if _, ok := store().Match("www.clamp.org"); !ok {
		t.Error("installed NTA does not cover subtree")
	}

	// An explicit far-future expires_at also clamps to the ceiling.
	far := time.Now().Add(365 * 24 * time.Hour).UTC().Format(time.RFC3339)
	w = post(srv, `{"zone":"far.org","expires_at":"`+far+`"}`)
	if w.Code != 200 {
		t.Fatalf("expires_at POST = %d %s", w.Code, w.Body.String())
	}
	exp, _ = time.Parse(time.RFC3339, decodeJSON(t, w)["expires_at"].(string))
	if exp.After(time.Now().Add(30*24*time.Hour + time.Minute)) {
		t.Errorf("expires_at not clamped: %v", exp)
	}
	// A near-future expires_at is kept as-is.
	near := time.Now().Add(3 * time.Hour).UTC().Truncate(time.Second)
	w = post(srv, `{"zone":"near.org","expires_at":"`+near.Format(time.RFC3339)+`"}`)
	if w.Code != 200 || decodeJSON(t, w)["expires_at"] != near.Format(time.RFC3339) {
		t.Fatalf("near POST = %d %s", w.Code, w.Body.String())
	}

	// The GET view lists all three.
	if got := decodeJSON(t, routedRequest(t, srv, http.MethodGet, "/api/dnssec", ""))["nta_count"].(float64); got != 3 {
		t.Errorf("nta_count after adds = %v", got)
	}
}

func TestHandleNTAAdd_StoreFullReturns507(t *testing.T) {
	srv := dnssecTestServer(t)
	st := srv.resolver.DNSSECValidator().GetOrCreateNTAStore()
	exp := time.Now().Add(time.Hour)
	for i := 0; i < dnssec.MaxNTAEntries; i++ {
		if err := st.Add(fmt.Sprintf("z%d.org", i), exp, ""); err != nil {
			t.Fatalf("prefill %d: %v", i, err)
		}
	}
	w := routedRequest(t, srv, http.MethodPost, "/api/dnssec/nta", `{"zone":"one-more.org","duration_hours":1}`)
	if w.Code != http.StatusInsufficientStorage {
		t.Fatalf("over-cap add = %d %s", w.Code, w.Body.String())
	}
	// Replacing an existing zone at the cap still succeeds.
	w = routedRequest(t, srv, http.MethodPost, "/api/dnssec/nta", `{"zone":"z1.org","duration_hours":2}`)
	if w.Code != 200 {
		t.Fatalf("replace at cap = %d %s", w.Code, w.Body.String())
	}
}

func TestHandleNTARemove_Flow(t *testing.T) {
	del := func(srv *AdminServer, q string) *httptest.ResponseRecorder {
		return routedRequest(t, srv, http.MethodDelete, "/api/dnssec/nta"+q, "")
	}

	w := httptest.NewRecorder()
	dnssecTestServer(t).handleNTARemove(w, httptest.NewRequest(http.MethodPost, "/api/dnssec/nta", nil))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST direct = %d", w.Code)
	}
	if w := del(testAdminServer(t), "?zone=x.org"); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil resolver = %d", w.Code)
	}
	if w := del(testAdminServerWithResolver(t), "?zone=x.org"); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("no validator = %d", w.Code)
	}

	srv := dnssecTestServer(t)
	if w := del(srv, "?zone=x.org"); w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "no NTA store") {
		t.Fatalf("no store = %d %s", w.Code, w.Body.String())
	}

	if w := routedRequest(t, srv, http.MethodPost, "/api/dnssec/nta", `{"zone":"gone.org","duration_hours":1}`); w.Code != 200 {
		t.Fatalf("add = %d", w.Code)
	}
	if w := del(srv, ""); w.Code != http.StatusBadRequest {
		t.Fatalf("missing zone = %d", w.Code)
	}
	if w := del(srv, "?zone="+strings.Repeat("a", 256)); w.Code != http.StatusBadRequest {
		t.Fatalf("long zone = %d", w.Code)
	}
	if w := del(srv, "?zone=other.org"); w.Code != http.StatusNotFound {
		t.Fatalf("unknown zone = %d", w.Code)
	}
	w = del(srv, "?zone=GONE.org")
	if w.Code != 200 || decodeJSON(t, w)["zone"] != "GONE.org" {
		t.Fatalf("remove = %d %s", w.Code, w.Body.String())
	}
	if _, ok := srv.resolver.DNSSECValidator().NTAStore().Match("gone.org"); ok {
		t.Fatal("NTA still matches after removal")
	}
	if w := del(srv, "?zone=gone.org"); w.Code != http.StatusNotFound {
		t.Fatalf("second remove = %d", w.Code)
	}
}

// ---------------------------------------------------------------------------
// Trust chain
// ---------------------------------------------------------------------------

func dnskeyRData(flags uint16, alg uint8, key []byte) []byte {
	return append([]byte{byte(flags >> 8), byte(flags), 3, alg}, key...)
}

func dsRData(tag uint16, alg, digestType uint8, digest []byte) []byte {
	return append([]byte{byte(tag >> 8), byte(tag), alg, digestType}, digest...)
}

func TestHandleTrustChain_Guards(t *testing.T) {
	srv := testAdminServer(t)
	if w := routedRequest(t, srv, http.MethodPost, "/api/dnssec/trustchain?name=a.org", ""); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST = %d", w.Code)
	}
	if w := routedRequest(t, srv, http.MethodGet, "/api/dnssec/trustchain?name=%20", ""); w.Code != http.StatusBadRequest {
		t.Fatalf("blank name = %d", w.Code)
	}
	w := routedRequest(t, srv, http.MethodGet, "/api/dnssec/trustchain?name=a.org", "")
	body := decodeJSON(t, w)
	if w.Code != 200 || body["name"] != "a.org" || len(body["levels"].([]interface{})) != 0 {
		t.Fatalf("nil resolver = %d %v", w.Code, body)
	}
	// buildTrustChain on the root name has nothing to walk.
	if got := testAdminServerWithResolver(t).buildTrustChain("."); got != nil {
		t.Fatalf("buildTrustChain(.) = %v", got)
	}
}

// The trust chain is assembled from cached DNSKEY/DS sets; the uncached leaf
// falls through to the (loopback) mock root, which answers NXDOMAIN, so it has
// neither keys nor an error and is reported insecure.
func TestHandleTrustChain_LevelsFromCache(t *testing.T) {
	mock := startCountingMockRoot(t)
	srv := trustChainServer(t, mock)

	rootKSK := dnskeyRData(257, 8, []byte{1, 2, 3, 4})
	orgZSK := dnskeyRData(256, 13, []byte{9, 9})
	orgDS := dsRData(12345, 13, 2, []byte{0xab, 0xcd})
	rrs := func(name string, typ uint16, rdatas ...[]byte) []dns.ResourceRecord {
		out := make([]dns.ResourceRecord, 0, len(rdatas))
		for _, rd := range rdatas {
			out = append(out, dns.ResourceRecord{Name: name, Type: typ, Class: dns.ClassIN, TTL: 3600, RDLength: uint16(len(rd)), RData: rd})
		}
		return out
	}
	// Root: one KSK plus noise (an RRSIG-typed record and a truncated key).
	rootSet := append(rrs(".", dns.TypeDNSKEY, rootKSK, []byte{1}), rrs(".", dns.TypeRRSIG, []byte{0})...)
	// QueryDNSSEC normalises "." to the empty owner name.
	srv.cache.Store("", dns.TypeDNSKEY, dns.ClassIN, rootSet, nil)
	// org: ZSK + DS (with a malformed DS and an unrelated record) -> secure.
	srv.cache.Store("org", dns.TypeDNSKEY, dns.ClassIN, rrs("org", dns.TypeDNSKEY, orgZSK), nil)
	dsSet := append(rrs("org", dns.TypeDS, orgDS, []byte{1, 2}), rrs("org", dns.TypeRRSIG, []byte{0})...)
	srv.cache.Store("org", dns.TypeDS, dns.ClassIN, dsSet, nil)
	// island.org: DNSKEY but no DS at the parent -> insecure.
	srv.cache.Store("island.org", dns.TypeDNSKEY, dns.ClassIN, rrs("island.org", dns.TypeDNSKEY, orgZSK), nil)
	srv.cache.Store("island.org", dns.TypeDS, dns.ClassIN, rrs("island.org", dns.TypeA, []byte{1, 2, 3, 4}), nil)

	w := routedRequest(t, srv, http.MethodGet, "/api/dnssec/trustchain?name=leaf.island.org.", "")
	if w.Code != 200 {
		t.Fatalf("status %d %s", w.Code, w.Body.String())
	}
	var resp struct {
		Name   string            `json:"name"`
		Levels []trustChainLevel `json:"levels"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Levels) != 4 || resp.Name != "leaf.island.org." {
		t.Fatalf("resp = %+v", resp)
	}
	root, org, island, leaf := resp.Levels[0], resp.Levels[1], resp.Levels[2], resp.Levels[3]
	if root.Zone != "." || root.Status != "secure" || len(root.DNSKEYs) != 1 || !root.DNSKEYs[0].ZoneKey ||
		root.DNSKEYs[0].Algorithm != 8 || root.DNSKEYs[0].KeyData != "AQIDBA==" || len(root.DS) != 0 {
		t.Errorf("root level = %+v", root)
	}
	if org.Zone != "org" || org.Status != "secure" || len(org.DNSKEYs) != 1 || org.DNSKEYs[0].ZoneKey {
		t.Errorf("org level = %+v", org)
	}
	if len(org.DS) != 1 || org.DS[0].KeyTag != 12345 || org.DS[0].DigestType != 2 || org.DS[0].Digest != "abcd" {
		t.Errorf("org DS = %+v", org.DS)
	}
	if island.Zone != "island.org" || island.Status != "insecure" || len(island.DS) != 0 {
		t.Errorf("island level = %+v", island)
	}
	if leaf.Zone != "leaf.island.org" || leaf.Status != "insecure" || leaf.Error != "" || len(leaf.DNSKEYs) != 0 {
		t.Errorf("leaf level = %+v", leaf)
	}
	// Only the uncached leaf (DNSKEY + DS) may reach the upstream.
	if n := mock.queries.Load(); n == 0 || n > 4 {
		t.Errorf("upstream queries = %d, want 1..4 (leaf only)", n)
	}
}

// A level whose DNSKEY fetch fails is reported as unreachable, while a
// cached level of the same chain is still reported from its keys.
func TestHandleTrustChain_UnreachableLevel(t *testing.T) {
	m := metrics.NewMetrics()
	c := cache.NewCache(1000, 5, 86400, 3600, m)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	// A negative CNAME budget makes every uncached QueryDNSSEC fail
	// immediately ("CNAME chain too long") without any network I/O.
	res := resolver.NewResolver(c, resolver.ResolverConfig{MaxDepth: 5, MaxCNAMEDepth: -1}, m, logger)
	srv := NewAdminServer(&config.Config{Web: config.WebConfig{QueryLogBuffer: 10}}, c, m, res, logger, nil)
	c.Store("", dns.TypeDNSKEY, dns.ClassIN, []dns.ResourceRecord{{
		Name: "", Type: dns.TypeDNSKEY, Class: dns.ClassIN, TTL: 3600, RData: dnskeyRData(257, 8, []byte{7}),
	}}, nil)

	levels := srv.buildTrustChain("dark")
	if len(levels) != 2 {
		t.Fatalf("levels = %+v", levels)
	}
	if levels[0].Status != "secure" || len(levels[0].DNSKEYs) != 1 {
		t.Errorf("root level = %+v", levels[0])
	}
	if levels[1].Zone != "dark" || levels[1].Status != "unreachable" || !strings.Contains(levels[1].Error, "CNAME chain too long") {
		t.Errorf("dark level = %+v", levels[1])
	}
}

// ---------------------------------------------------------------------------
// Security posture, fallback events, blocklist domains
// ---------------------------------------------------------------------------

func TestHandleSecurity_ReflectsConfigAndMetrics(t *testing.T) {
	srv := testAdminServer(t)
	if w := routedRequest(t, srv, http.MethodPost, "/api/security", ""); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST = %d", w.Code)
	}

	// Zero state: counters zero, EDE map empty.
	body := decodeJSON(t, routedRequest(t, srv, http.MethodGet, "/api/security", ""))
	if body["acl_refused_total"].(float64) != 0 || len(body["ede_counts"].(map[string]interface{})) != 0 {
		t.Fatalf("zero state = %v", body)
	}
	if body["cookies"].(map[string]interface{})["badcookie_responses"].(float64) != 0 {
		t.Fatalf("zero badcookie = %v", body)
	}

	cfg := *srv.config.Load()
	cfg.Security = config.SecurityConfig{
		DNSCookies:        true,
		DNSCookiesEnforce: true,
		RateLimit:         config.RateLimitConfig{Enabled: true, Rate: 50, Burst: 100},
		RRL:               config.RRLConfig{Enabled: true, ResponsesPerSecond: 5, SlipRatio: 2, IPv4Prefix: 24, IPv6Prefix: 56},
	}
	srv.config.Store(&cfg)
	srv.metrics.IncResponses("BADCOOKIE")
	srv.metrics.IncResponses("BADCOOKIE")
	srv.metrics.IncResponses("REFUSED")
	srv.metrics.IncRateLimited()
	srv.metrics.IncBlockedQueries()
	srv.metrics.IncBlockedQueries()
	srv.metrics.IncBlockedQueries()
	srv.metrics.IncEDE(18)
	srv.metrics.IncEDE(18)
	srv.metrics.IncEDE(6)

	body = decodeJSON(t, routedRequest(t, srv, http.MethodGet, "/api/security", ""))
	cookies := body["cookies"].(map[string]interface{})
	if cookies["enabled"] != true || cookies["enforce_strict_udp"] != true || cookies["badcookie_responses"].(float64) != 2 {
		t.Errorf("cookies = %v", cookies)
	}
	rl := body["rate_limit"].(map[string]interface{})
	if rl["enabled"] != true || rl["rate_per_second"].(float64) != 50 || rl["burst"].(float64) != 100 || rl["rate_limited_total"].(float64) != 1 {
		t.Errorf("rate_limit = %v", rl)
	}
	rrl := body["rrl"].(map[string]interface{})
	if rrl["enabled"] != true || rrl["responses_per_second"].(float64) != 5 || rrl["slip_ratio"].(float64) != 2 ||
		rrl["ipv4_prefix"].(float64) != 24 || rrl["ipv6_prefix"].(float64) != 56 {
		t.Errorf("rrl = %v", rrl)
	}
	if body["acl_refused_total"].(float64) != 1 || body["blocklist_blocked_total"].(float64) != 3 {
		t.Errorf("totals = %v", body)
	}
	ede := body["ede_counts"].(map[string]interface{})
	if ede["18"].(float64) != 2 || ede["6"].(float64) != 1 || len(ede) != 2 {
		t.Errorf("ede_counts = %v", ede)
	}
}

func TestHandleSecurity_NilMetrics(t *testing.T) {
	srv := testAdminServer(t)
	srv.metrics = nil
	w := httptest.NewRecorder()
	srv.handleSecurity(w, httptest.NewRequest(http.MethodGet, "/api/security", nil))
	body := decodeJSON(t, w)
	if w.Code != 200 || body["blocklist_blocked_total"].(float64) != 0 {
		t.Fatalf("nil metrics = %d %v", w.Code, body)
	}
}

func TestHandleFallbackEvents(t *testing.T) {
	srv := testAdminServer(t)
	if w := routedRequest(t, srv, http.MethodDelete, "/api/fallback-events", ""); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("DELETE = %d", w.Code)
	}
	body := decodeJSON(t, routedRequest(t, srv, http.MethodGet, "/api/fallback-events", ""))
	if body["count"].(float64) != 0 || len(body["events"].([]interface{})) != 0 {
		t.Fatalf("empty ring = %v", body)
	}

	ts := time.Date(2026, 3, 4, 5, 6, 7, 0, time.FixedZone("x", 3600))
	srv.metrics.FallbackEventRing().Add(metrics.FallbackEvent{
		Timestamp: ts, QueryName: "a.org", QType: dns.TypeA, QClass: dns.ClassIN,
		PrimaryFailureReason: "servfail", ResolverAddr: "192.0.2.1:53", Recovered: true, RCODE: 0,
	})
	srv.metrics.FallbackEventRing().Add(metrics.FallbackEvent{
		Timestamp: ts.Add(time.Second), QueryName: "b.org", QType: dns.TypeAAAA, QClass: dns.ClassIN,
		PrimaryFailureReason: "timeout", RCODE: 2, Error: "all fallbacks failed",
	})
	w := routedRequest(t, srv, http.MethodGet, "/api/fallback-events", "")
	var resp struct {
		Count  int `json:"count"`
		Events []map[string]interface{}
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Count != 2 || len(resp.Events) != 2 {
		t.Fatalf("resp = %+v", resp)
	}
	first, second := resp.Events[0], resp.Events[1]
	if first["timestamp"] != "2026-03-04T04:06:07Z" || first["query_name"] != "a.org" || first["recovered"] != true ||
		first["resolver_addr"] != "192.0.2.1:53" || first["primary_failure_reason"] != "servfail" {
		t.Errorf("first event = %v", first)
	}
	if _, has := first["error"]; has {
		t.Errorf("empty error should be omitted: %v", first)
	}
	if second["error"] != "all fallbacks failed" || second["rcode"].(float64) != 2 || second["qtype"].(float64) != float64(dns.TypeAAAA) {
		t.Errorf("second event = %v", second)
	}
}

func TestHandleBlocklistDomains(t *testing.T) {
	if w := routedRequest(t, testAdminServer(t), http.MethodPost, "/api/blocklist/domains", ""); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST = %d", w.Code)
	}
	body := decodeJSON(t, routedRequest(t, testAdminServer(t), http.MethodGet, "/api/blocklist/domains", ""))
	if len(body["blocked_domains"].([]interface{})) != 0 || len(body["allowed_domains"].([]interface{})) != 0 {
		t.Fatalf("nil blocklist = %v", body)
	}

	srv := testAdminServerWithBlocklist(t)
	if w := routedRequest(t, srv, http.MethodPost, "/api/blocklist/block", `{"domain":"ads.org"}`); w.Code != 200 {
		t.Fatalf("block = %d", w.Code)
	}
	if w := routedRequest(t, srv, http.MethodPost, "/api/blocklist/unblock", `{"domain":"good.org"}`); w.Code != 200 {
		t.Fatalf("unblock = %d", w.Code)
	}
	body = decodeJSON(t, routedRequest(t, srv, http.MethodGet, "/api/blocklist/domains", ""))
	blocked := fmt.Sprint(body["blocked_domains"])
	allowed := fmt.Sprint(body["allowed_domains"])
	if !strings.Contains(blocked, "ads.org") || !strings.Contains(allowed, "good.org") {
		t.Fatalf("domains = %v", body)
	}
}

func TestHandleBlocklistBlockUnblock_CapacityExhausted(t *testing.T) {
	srv := testAdminServerWithBlocklist(t)
	// Fill both custom maps to the cap through the manager API.
	var buf bytes.Buffer
	for i := 0; i < blocklist.MaxCustomBlocklistEntries; i++ {
		buf.Reset()
		fmt.Fprintf(&buf, "d%d.org", i)
		if err := srv.blocklist.BlockDomain(buf.String()); err != nil {
			t.Fatalf("prefill block %d: %v", i, err)
		}
		fmt.Fprintf(&buf, ".allow")
		if err := srv.blocklist.UnblockDomain(buf.String()); err != nil {
			t.Fatalf("prefill unblock %d: %v", i, err)
		}
	}
	w := routedRequest(t, srv, http.MethodPost, "/api/blocklist/block", `{"domain":"overflow.org"}`)
	if w.Code != http.StatusInsufficientStorage || !strings.Contains(w.Body.String(), "full") {
		t.Fatalf("block over cap = %d %s", w.Code, w.Body.String())
	}
	w = routedRequest(t, srv, http.MethodPost, "/api/blocklist/unblock", `{"domain":"overflow-allow.org"}`)
	if w.Code != http.StatusInsufficientStorage || !strings.Contains(w.Body.String(), "full") {
		t.Fatalf("unblock over cap = %d %s", w.Code, w.Body.String())
	}
}
