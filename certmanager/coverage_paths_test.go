package certmanager

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestGetCertificateRejectsForeignHost(t *testing.T) {
	m := New("example.com", "", t.TempDir(), false, slog.New(slog.NewTextHandler(io.Discard, nil)))
	cfg := m.TLSConfig()
	if cfg.MinVersion != tls.VersionTLS12 {
		t.Errorf("MinVersion = %x", cfg.MinVersion)
	}
	cert, err := cfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "evil.example.net"})
	if err == nil || cert != nil {
		t.Fatalf("foreign SNI must be rejected by the host policy, got cert=%v err=%v", cert, err)
	}
	if m.Info().Issuer != "" {
		t.Error("a failed handshake must not publish a certificate")
	}
}

func TestHTTPHandlerFallsBackForNonChallenge(t *testing.T) {
	m := New("example.com", "", t.TempDir(), false, slog.New(slog.NewTextHandler(io.Discard, nil)))
	called := false
	h := m.HTTPHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusTeapot)
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.com/other", nil))
	if !called || rec.Code != http.StatusTeapot {
		t.Fatalf("fallback not used: called=%v code=%d", called, rec.Code)
	}
	// An unknown ACME token is a 404 from autocert, not the fallback.
	called = false
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://example.com/.well-known/acme-challenge/nope", nil))
	if called || rec.Code != http.StatusNotFound {
		t.Fatalf("challenge path: called=%v code=%d", called, rec.Code)
	}
}

func TestForceRenewKeepsStagingDirectory(t *testing.T) {
	m := New("example.com", "", t.TempDir(), true, slog.New(slog.NewTextHandler(io.Discard, nil)))
	want := m.acm.Client.DirectoryURL
	old := m.acm
	if err := m.ForceRenew(context.Background()); err != nil {
		t.Fatal(err)
	}
	if m.acm == old || m.acm.Client == nil || m.acm.Client == old.Client || m.acm.Client.DirectoryURL != want {
		t.Fatalf("renewed manager must get a fresh client on the same directory, got %+v", m.acm.Client)
	}
}

func TestInfoFromStaticWithoutKeypairLeaf(t *testing.T) {
	// With x509keypairleaf=0, LoadX509KeyPair leaves Leaf nil and
	// InfoFromStatic must parse the certificate itself.
	t.Setenv("GODEBUG", "x509keypairleaf=0")
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "leafless.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	keyDER, _ := x509.MarshalECPrivateKey(key)
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600)
	if c, err := tls.LoadX509KeyPair(certFile, keyFile); err != nil || c.Leaf != nil {
		t.Skipf("GODEBUG x509keypairleaf not honoured at runtime (leaf=%v err=%v)", c.Leaf != nil, err)
	}
	info, err := InfoFromStatic(certFile, keyFile)
	if err != nil || info.Subject != "leafless.example" {
		t.Fatalf("info=%+v err=%v", info, err)
	}
}
