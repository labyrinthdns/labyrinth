package web

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/labyrinthdns/labyrinth/dns"
)

func TestResolveListenIPs_EdgeForms(t *testing.T) {
	// ":::53" is not splittable but starts with ':' — treated as wildcard.
	got := resolveListenIPs(":::53", []string{"10.0.0.2", " ", "[2001:db8::2]", "10.0.0.2"})
	if want := []string{"10.0.0.2", "2001:db8::2"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("wildcard = %v, want %v", got, want)
	}
	// A bare hostname without a port is preserved verbatim.
	if got := resolveListenIPs("dns.lab.internal", nil); !reflect.DeepEqual(got, []string{"dns.lab.internal"}) {
		t.Fatalf("hostname = %v", got)
	}
}

func TestReadDiskUsageBytes_DefaultsAndErrors(t *testing.T) {
	total, _, target, err := readDiskUsageBytes("")
	if err != nil || target != "/" || total == 0 {
		t.Fatalf("root = %d %q %v", total, target, err)
	}
	missing := t.TempDir() + "/does/not/exist"
	if _, _, target, err := readDiskUsageBytes(missing + "/"); err == nil || target != missing {
		t.Fatalf("missing path = %q %v", target, err)
	}
}

// Cookie-based auth is the primary browser mechanism.
func TestRequireAuth_CookieTokenAccepted(t *testing.T) {
	srv, password := testAdminServerWithAuth(t)
	mux := http.NewServeMux()
	srv.registerRoutes(mux)

	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/auth/login",
		strings.NewReader(`{"username":"admin","password":"`+password+`"}`)))
	var cookie *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == authCookieName {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("login set no cookie")
	}

	req := httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	req.AddCookie(cookie)
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != 200 || decodeJSON(t, w)["username"] != "admin" {
		t.Fatalf("cookie auth = %d %s", w.Code, w.Body.String())
	}
	// An empty cookie does not count as a credential.
	req = httptest.NewRequest(http.MethodGet, "/api/auth/me", nil)
	req.AddCookie(&http.Cookie{Name: authCookieName, Value: ""})
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("empty cookie = %d", w.Code)
	}
}

func TestIsWebSocketUpgrade_ConnectionHeaderRequired(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("Upgrade", "websocket")
	r.Header.Set("Connection", "keep-alive")
	if isWebSocketUpgrade(r) {
		t.Fatal("Upgrade without Connection: Upgrade accepted")
	}
	r.Header.Set("Connection", "keep-alive, Upgrade")
	if !isWebSocketUpgrade(r) {
		t.Fatal("multi-token Connection header not recognised")
	}
}

// A ?token= query parameter is honoured only on WebSocket upgrades.
func TestRequireAuth_QueryTokenOnlyForNonUpgradeRejected(t *testing.T) {
	srv, password := testAdminServerWithAuth(t)
	tok := loginToken(t, srv, password)
	w := routedRequest(t, srv, http.MethodGet, "/api/auth/me?token="+tok, "")
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("query token on plain GET = %d", w.Code)
	}
}

// ---------------------------------------------------------------------------
// DoH
// ---------------------------------------------------------------------------

// buildPaddedQuery appends an OPT RR carrying an empty PADDING option.
func buildPaddedQuery(id uint16) []byte {
	q := buildDNSQuery(id)
	binary.BigEndian.PutUint16(q[10:12], 1) // ARCOUNT=1
	opt := []byte{0, 0, 41, 0x10, 0x00, 0, 0, 0, 0, 0, 4, 0, 12, 0, 0}
	return append(q, opt...)
}

func TestDoH_PaddedQueryGetsPaddedResponse(t *testing.T) {
	srv := testDoHServer(t)
	q := buildPaddedQuery(0x4242)
	if m, err := dns.Unpack(q); err != nil || !dns.HasPaddingOption(m.EDNS0) {
		t.Fatalf("test query not recognised as padded: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/dns-query?dns="+base64.RawURLEncoding.EncodeToString(q), nil)
	w := httptest.NewRecorder()
	srv.handleDoH(w, req)
	if w.Code != 200 {
		t.Fatalf("status %d %s", w.Code, w.Body.String())
	}
	if n := w.Body.Len(); n%dns.PaddingBlockSize != 0 {
		t.Fatalf("response length %d is not a multiple of %d", n, dns.PaddingBlockSize)
	}

	// Unpadded queries are returned at their natural size.
	plain := buildDNSQuery(0x4243)
	w = httptest.NewRecorder()
	srv.handleDoH(w, httptest.NewRequest(http.MethodGet, "/dns-query?dns="+base64.RawURLEncoding.EncodeToString(plain), nil))
	if w.Code != 200 || w.Body.Len() != len(plain) {
		t.Fatalf("plain = %d len %d", w.Code, w.Body.Len())
	}
}

type failingBody struct{}

func (failingBody) Read([]byte) (int, error) { return 0, errors.New("client went away") }
func (failingBody) Close() error             { return nil }

func TestDoH_PostBodyReadErrorIsClientError(t *testing.T) {
	srv := testDoHServer(t)
	req := httptest.NewRequest(http.MethodPost, "/dns-query", nil)
	req.Body = failingBody{}
	req.ContentLength = -1
	req.Header.Set("Content-Type", "application/dns-message")
	w := httptest.NewRecorder()
	srv.handleDoH(w, req)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "failed to read request body") {
		t.Fatalf("status %d %q", w.Code, w.Body.String())
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("error response cacheable: %q", w.Header().Get("Cache-Control"))
	}
}

func TestDohMinTTL_TruncatedAnswerSection(t *testing.T) {
	resp := buildDNSResponseWithTTL(1, 300)
	if got := dohMinTTL(resp); got != 300 {
		t.Fatalf("full = %d", got)
	}
	// Claim two answers but carry only one: the parse stops at the
	// truncation and keeps the TTL it saw.
	two := append([]byte(nil), resp...)
	binary.BigEndian.PutUint16(two[6:8], 2)
	if got := dohMinTTL(two); got != 300 {
		t.Fatalf("truncated second answer = %d", got)
	}
	// Answer header cut short: no TTL could be read.
	if got := dohMinTTL(resp[:35]); got != 0 {
		t.Fatalf("truncated first answer = %d", got)
	}
}

// ---------------------------------------------------------------------------
// SPA
// ---------------------------------------------------------------------------

func TestSPAHandler_StaticAndFallback(t *testing.T) {
	h := SPAHandler()
	get := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		return w
	}
	index, err := os.ReadFile("ui/dist/index.html")
	if err != nil {
		t.Skipf("no built UI: %v", err)
	}
	if w := get("/"); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), index) {
		t.Fatalf("/ = %d", w.Code)
	}
	if w := get("/some/client/route"); w.Code != 200 || !bytes.Equal(w.Body.Bytes(), index) {
		t.Fatalf("SPA fallback = %d", w.Code)
	}
	if w := get("/api/unknown"); w.Code != http.StatusNotFound {
		t.Fatalf("/api/unknown = %d", w.Code)
	}
	if w := get("/metrics"); w.Code != http.StatusNotFound {
		t.Fatalf("/metrics = %d", w.Code)
	}
}
