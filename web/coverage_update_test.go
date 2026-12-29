package web

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func updateAssetName() string {
	name := "labyrinth-" + runtime.GOOS + "-" + runtime.GOARCH
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return name
}

type updateScenario struct {
	// releaseCalls counts release JSON fetches; failReleaseAt makes the
	// N-th fetch (1-based) fail at the transport.
	releaseCalls  atomic.Int32
	failReleaseAt int32
	checksums     func() (*http.Response, error)
	asset         func() (*http.Response, error)
}

func (sc *updateScenario) install(t *testing.T) {
	t.Helper()
	withMockTransport(t, func(r *http.Request) (*http.Response, error) {
		switch classifyUpdateURL(r.URL.String()) {
		case "release":
			n := sc.releaseCalls.Add(1)
			if n == sc.failReleaseAt {
				return nil, errors.New("github unreachable")
			}
			return jsonHTTP(http.StatusOK, releaseJSON(updateAssetName())), nil
		case "checksums":
			return sc.checksums()
		default:
			return sc.asset()
		}
	})
}

func runApply(t *testing.T, srv *AdminServer) (*httptest.ResponseRecorder, map[string]interface{}) {
	t.Helper()
	rec := httptest.NewRecorder()
	srv.handleApplyUpdate(rec, httptest.NewRequest(http.MethodPost, "/api/system/update/apply", nil))
	return rec, decodeJSON(t, rec)
}

func setupApplyEnv(t *testing.T) (*AdminServer, string) {
	t.Helper()
	srv := testAdminServer(t)
	withUpdateHooksReset(t)
	prev := Version
	Version = "v0.4.1"
	t.Cleanup(func() { Version = prev })
	exePath := filepath.Join(t.TempDir(), "labyrinth")
	if err := os.WriteFile(exePath, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	updateExecutable = func() (string, error) { return exePath, nil }
	updateEvalSymlinks = func(p string) (string, error) { return p, nil }
	updateSleep = func(time.Duration) {}
	updateRestartSelf = func() error { return nil }
	return srv, exePath
}

func assertExeUnchanged(t *testing.T, exePath string) {
	t.Helper()
	got, err := os.ReadFile(exePath)
	if err != nil || string(got) != "old-binary" {
		t.Fatalf("running executable modified: %q %v", got, err)
	}
	// No temp files left behind next to the executable.
	matches, _ := filepath.Glob(filepath.Join(filepath.Dir(exePath), "labyrinth-update-*"))
	if len(matches) != 0 {
		t.Fatalf("temp files left behind: %v", matches)
	}
}

func TestHandleApplyUpdate_FailClosedPaths(t *testing.T) {
	binary := "new-binary"
	goodSums := func() (*http.Response, error) {
		return stringHTTP(http.StatusOK, checksumsBody(updateAssetName(), []byte(binary))), nil
	}
	goodAsset := func() (*http.Response, error) { return stringHTTP(http.StatusOK, binary), nil }

	cases := []struct {
		name      string
		sc        *updateScenario
		wantCode  int
		wantError string
	}{
		{
			name:      "release refetch fails",
			sc:        &updateScenario{failReleaseAt: 2, checksums: goodSums, asset: goodAsset},
			wantCode:  http.StatusBadGateway,
			wantError: "failed to find asset",
		},
		{
			name: "checksums unavailable",
			sc: &updateScenario{checksums: func() (*http.Response, error) {
				return stringHTTP(http.StatusNotFound, "nope"), nil
			}, asset: goodAsset},
			wantCode:  http.StatusBadGateway,
			wantError: "checksum lookup failed",
		},
		{
			name: "download transport error",
			sc: &updateScenario{checksums: goodSums, asset: func() (*http.Response, error) {
				return nil, errors.New("cdn reset")
			}},
			wantCode:  http.StatusBadGateway,
			wantError: "download failed",
		},
		{
			name: "download non-200",
			sc: &updateScenario{checksums: goodSums, asset: func() (*http.Response, error) {
				return stringHTTP(http.StatusForbidden, "denied"), nil
			}},
			wantCode:  http.StatusBadGateway,
			wantError: "download returned status 403",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv, exePath := setupApplyEnv(t)
			c.sc.install(t)
			rec, body := runApply(t, srv)
			if rec.Code != c.wantCode || !strings.Contains(body["error"].(string), c.wantError) {
				t.Fatalf("got %d %v, want %d containing %q", rec.Code, body, c.wantCode, c.wantError)
			}
			assertExeUnchanged(t, exePath)
			// The singleflight gate is released after a failed apply.
			if srv.updateApplyRunning.Load() {
				t.Fatal("apply gate still held after failure")
			}
		})
	}
}

func TestHandleApplyUpdate_ChmodFailureRemovesTemp(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("chmod step is unix-only")
	}
	srv, exePath := setupApplyEnv(t)
	binary := "new-binary"
	(&updateScenario{
		checksums: func() (*http.Response, error) {
			return stringHTTP(http.StatusOK, checksumsBody(updateAssetName(), []byte(binary))), nil
		},
		asset: func() (*http.Response, error) { return stringHTTP(http.StatusOK, binary), nil },
	}).install(t)
	updateChmod = func(string, os.FileMode) error { return errors.New("chmod denied") }

	rec, body := runApply(t, srv)
	if rec.Code != http.StatusInternalServerError || !strings.Contains(body["error"].(string), "failed to set permissions") {
		t.Fatalf("got %d %v", rec.Code, body)
	}
	assertExeUnchanged(t, exePath)
}

func TestFetchExpectedSHA256_Parsing(t *testing.T) {
	const asset = "labyrinth-linux-amd64"
	good := strings.Repeat("ab", 32)
	serve := func(status int, body string, err error) {
		withMockTransport(t, func(*http.Request) (*http.Response, error) {
			if err != nil {
				return nil, err
			}
			return stringHTTP(status, body), nil
		})
	}

	// Comments, blank lines, single-field lines and other assets are
	// skipped; sha256sum binary-mode "*name" matches; digest is lowercased.
	serve(200, "# header\n\nlonelyfield\n"+strings.Repeat("cd", 32)+"  other-asset\n"+strings.ToUpper(good)+" *"+asset+"\n", nil)
	if sha, err := fetchExpectedSHA256("https://example/checksums.txt", asset); err != nil || sha != good {
		t.Fatalf("parse = %q %v", sha, err)
	}

	for name, tc := range map[string]struct {
		status int
		body   string
		err    error
		want   string
	}{
		"transport": {err: errors.New("dial fail"), want: "fetch checksums.txt"},
		"status":    {status: 500, want: "returned status 500"},
		"short sha": {status: 200, body: "abcd  " + asset + "\n", want: "malformed sha256 entry"},
		"bad hex":   {status: 200, body: strings.Repeat("zz", 32) + "  " + asset + "\n", want: "malformed sha256 entry"},
		"missing":   {status: 200, body: good + "  other\n", want: "no checksum entry"},
		"too long":  {status: 200, body: strings.Repeat("x", 70*1024) + "\n", want: "read checksums.txt"},
	} {
		serve(tc.status, tc.body, tc.err)
		_, err := fetchExpectedSHA256("https://example/checksums.txt", asset)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
}

func TestUpdateHelpers_EdgeCases(t *testing.T) {
	if secureCompareHex("abcd", "abc") {
		t.Error("length mismatch compared equal")
	}
	if !secureCompareHex(" ABCD ", "abcd") {
		t.Error("case/space-insensitive compare failed")
	}
	if isReadOnlyFS(nil) {
		t.Error("nil error reported as read-only")
	}
	if !isReadOnlyFS(&os.PathError{Op: "open", Path: "/x", Err: syscall.EROFS}) {
		t.Error("wrapped EROFS not detected")
	}

	// The default ticker factory yields a working ticker.
	tk := updateTickerFactory(time.Hour)
	if tk == nil {
		t.Fatal("nil ticker")
	}
	tk.Stop()

	// Transport errors surface from both release fetchers.
	withMockTransport(t, func(*http.Request) (*http.Response, error) { return nil, errors.New("offline") })
	if _, err := checkForUpdate(); err == nil || !strings.Contains(err.Error(), "failed to fetch release info") {
		t.Errorf("checkForUpdate err = %v", err)
	}
	if _, _, err := findAssetURLWithChecksums("x"); err == nil || !strings.Contains(err.Error(), "failed to fetch release info") {
		t.Errorf("findAssetURLWithChecksums err = %v", err)
	}
}

// replaceExecutable's backup flow (used on Windows) is platform-independent
// logic and is exercised here directly.
func TestReplaceExecutable_BackupFlow(t *testing.T) {
	withUpdateHooksReset(t)
	dir := t.TempDir()
	exe := filepath.Join(dir, "lab")
	tmp := filepath.Join(dir, "lab.new")
	if err := os.WriteFile(exe, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(tmp, []byte("new"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := replaceExecutable(tmp, exe, true); err != nil {
		t.Fatalf("backup replace: %v", err)
	}
	if b, _ := os.ReadFile(exe); string(b) != "new" {
		t.Fatalf("exe = %q", b)
	}
	if b, _ := os.ReadFile(exe + ".old"); string(b) != "old" {
		t.Fatalf("backup = %q", b)
	}

	// Moving the running executable aside fails: nothing is touched.
	updateRename = func(from, to string) error { return errors.New("locked") }
	err := replaceExecutable(tmp, exe, true)
	if err == nil || !strings.Contains(err.Error(), "move current executable to backup") {
		t.Fatalf("err = %v", err)
	}
}
