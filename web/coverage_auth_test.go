package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func craftJWT(t *testing.T, header, payload string, secret []byte) string {
	t.Helper()
	h := encodeSegment([]byte(header))
	p := encodeSegment([]byte(payload))
	return h + "." + p + "." + signHS256(h+"."+p, secret)
}

func TestValidateJWTPayload_HeaderAndRevocation(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	exp := time.Now().Add(time.Hour).Unix()
	payload := `{"sub":"admin","iat":1,"exp":` + jsonInt(exp) + `,"jti":"j1"}`

	cases := map[string]struct {
		token string
		want  string
	}{
		"bad header b64":  {"!!!." + encodeSegment([]byte(payload)) + ".sig", "invalid header encoding"},
		"bad header json": {craftJWT(t, `not-json`, payload, secret), "invalid header JSON"},
		"alg none":        {craftJWT(t, `{"alg":"none","typ":"JWT"}`, payload, secret), "unsupported algorithm"},
		"alg RS256":       {craftJWT(t, `{"alg":"RS256"}`, payload, secret), "unsupported algorithm"},
		"typ JWS":         {craftJWT(t, `{"alg":"HS256","typ":"JWS"}`, payload, secret), "unsupported token type"},
	}
	for name, c := range cases {
		if _, err := validateJWTPayload(c.token, secret, nil); err == nil || err.Error() != c.want {
			t.Errorf("%s: err = %v, want %q", name, err, c.want)
		}
	}

	// A header without typ is accepted.
	tok := craftJWT(t, `{"alg":"HS256"}`, payload, secret)
	if p, err := validateJWTPayload(tok, secret, nil); err != nil || p.Sub != "admin" {
		t.Fatalf("typ-less header: %+v %v", p, err)
	}
	// The same token is refused once its jti is revoked.
	var revoked sync.Map
	revoked.Store("j1", true)
	if _, err := validateJWTPayload(tok, secret, &revoked); err == nil || err.Error() != "token has been revoked" {
		t.Fatalf("revoked: %v", err)
	}
}

func jsonInt(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func loginToken(t *testing.T, srv *AdminServer, password string) string {
	t.Helper()
	w := routedRequest(t, srv, http.MethodPost, "/api/auth/login", `{"username":"admin","password":"`+password+`"}`)
	if w.Code != 200 {
		t.Fatalf("login = %d %s", w.Code, w.Body.String())
	}
	return decodeJSON(t, w)["token"].(string)
}

func authedRequest(t *testing.T, srv *AdminServer, method, target, body, token string) *httptest.ResponseRecorder {
	t.Helper()
	mux := http.NewServeMux()
	srv.registerRoutes(mux)
	var req *http.Request
	if body != "" {
		req = httptest.NewRequest(method, target, strings.NewReader(body))
	} else {
		req = httptest.NewRequest(method, target, nil)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	return w
}

func TestHandleLogout_MethodAndRevocationFlow(t *testing.T) {
	srv, password := testAdminServerWithAuth(t)
	if w := routedRequest(t, srv, http.MethodGet, "/api/auth/logout", ""); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET logout = %d", w.Code)
	}

	tok := loginToken(t, srv, password)
	if w := authedRequest(t, srv, http.MethodGet, "/api/auth/me", "", tok); w.Code != 200 {
		t.Fatalf("me before logout = %d", w.Code)
	}
	if w := authedRequest(t, srv, http.MethodPost, "/api/auth/logout", "", tok); w.Code != 200 {
		t.Fatalf("logout = %d", w.Code)
	}
	if w := authedRequest(t, srv, http.MethodGet, "/api/auth/me", "", tok); w.Code != http.StatusUnauthorized {
		t.Fatalf("me after logout = %d", w.Code)
	}
}

// A successful password change rotates the JWT secret, so the revocation
// list for the old secret is cleared and all old tokens stop working.
func TestHandleChangePassword_ClearsRevocationsAndInvalidatesTokens(t *testing.T) {
	srv, password := testAdminServerWithAuth(t)
	path := filepath.Join(t.TempDir(), "labyrinth.yaml")
	if err := os.WriteFile(path, []byte("web:\n  auth:\n    username: admin\n    password_hash: "+srv.config.Load().Web.Auth.PasswordHash), 0o600); err != nil {
		t.Fatal(err)
	}
	srv.SetConfigPath(path)

	revokedTok := loginToken(t, srv, password)
	if w := authedRequest(t, srv, http.MethodPost, "/api/auth/logout", "", revokedTok); w.Code != 200 {
		t.Fatalf("logout = %d", w.Code)
	}
	liveTok := loginToken(t, srv, password)

	w := authedRequest(t, srv, http.MethodPost, "/api/auth/change-password",
		`{"current_password":"`+password+`","new_password":"an0ther-Secret"}`, liveTok)
	if w.Code != 200 || decodeJSON(t, w)["status"] != "ok" {
		t.Fatalf("change = %d %s", w.Code, w.Body.String())
	}
	n := 0
	srv.revokedTokens.Range(func(_, _ any) bool { n++; return true })
	if n != 0 {
		t.Fatalf("revocation list not cleared: %d entries", n)
	}
	if w := authedRequest(t, srv, http.MethodGet, "/api/auth/me", "", liveTok); w.Code != http.StatusUnauthorized {
		t.Fatalf("pre-change token still valid: %d", w.Code)
	}
	// The file had no trailing newline; the rewrite adds one and keeps the
	// indentation of the replaced line.
	raw, _ := os.ReadFile(path)
	if !strings.HasSuffix(string(raw), "\n") || !strings.Contains(string(raw), "\n    password_hash: $2") {
		t.Fatalf("config after change:\n%s", raw)
	}
	if !checkPassword("an0ther-Secret", srv.config.Load().Web.Auth.PasswordHash) {
		t.Fatal("in-memory hash not updated")
	}
}

func TestUpdatePasswordInConfigAtPath_ReadAndWriteErrors(t *testing.T) {
	// Path is a directory: read error other than not-exist.
	if err := updatePasswordInConfigAtPath(t.TempDir(), "h"); err == nil || !strings.Contains(err.Error(), "read config file") {
		t.Fatalf("dir path err = %v", err)
	}

	withConfigFileHooksReset(t)
	path := filepath.Join(t.TempDir(), "cfg.yaml")
	if err := os.WriteFile(path, []byte("password_hash: old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	configCreateTemp = func(string, string) (atomicTempFile, error) { return nil, errors.New("disk full") }
	err := updatePasswordInConfigAtPath(path, "new")
	if err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("write err = %v", err)
	}
	if raw, _ := os.ReadFile(path); string(raw) != "password_hash: old\n" {
		t.Fatalf("file changed despite failed write: %q", raw)
	}
}
