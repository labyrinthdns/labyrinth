package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func writeCfg(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "labyrinth.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLintCleanConfig(t *testing.T) {
	p := writeCfg(t, "server:\n  listen_addr: \"127.0.0.1:53\"\n  dot_enabled: true\n  dot_listen_addr: \":853\"\n  tls_cert_file: a\n  tls_key_file: b\n  doq_enabled: true\n  doq_listen_addr: \":853\"\nweb:\n  enabled: true\n  addr: \"127.0.0.1:9153\"\nblocklist:\n  blocking_mode: custom_ip\n  custom_ip: 0.0.0.0\nlogging:\n  level: debug\n  format: text\ncache:\n  prefetch: yes\n  max_entries: 10\n")
	problems, err := Lint(p)
	if err != nil || len(problems) != 0 {
		t.Fatalf("problems=%v err=%v", problems, err)
	}
}

func TestLintFindsProblems(t *testing.T) {
	cases := map[string]string{
		"server:\n  listen_addr: [\n":                   "flow-style",
		"server:\n  listen_addr: {\n":                   "flow-style {...}",
		"server:\n  listen_addr: \"nope\"\n":            "is not host:port",
		"server:\n  listen_addr: \"127.0.0.1:99999\"\n": "invalid port",
		"server:\n  listen_addr: \":53\n":               "unterminated",
		"server:\n\tlisten_addr: \":53\"\n":             "tab used",
		"cache:\n  max_entries: abc\n":                  "valid integer",
		"cache:\n  min_ttl: -1\n":                       "unsigned 32-bit",
		"cache:\n  prefetch: on\n":                      "read as false",
		"resolver:\n  upstream_timeout: 5xyz\n":         "valid duration",
		"web:\n  alert_error_threshold_pct: x\n":        "valid number",
		"blocklist:\n  blocking_mode: bogus\n":          "blocking_mode",
		"blocklist:\n  blocking_mode: custom_ip\n":      "custom_ip",
		"logging:\n  level: loud\n":                     "logging.level",
		"logging:\n  format: xml\n":                     "logging.format",
	}
	for body, want := range cases {
		problems, err := Lint(writeCfg(t, body))
		if err != nil {
			t.Errorf("%q: unexpected error %v", body, err)
			continue
		}
		if !strings.Contains(strings.Join(problems, "\n"), want) {
			t.Errorf("%q: problems %v do not mention %q", body, problems, want)
		}
	}
}

func TestLintErrors(t *testing.T) {
	if _, err := Lint(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Error("missing file must be an error")
	}
	if _, err := Lint(writeCfg(t, "resolver:\n  max_depth: 0\n")); err == nil {
		t.Error("validation failure must be an error")
	}
	orig := yamlParser
	defer func() { yamlParser = orig }()
	yamlParser = func([]byte) (map[string]string, error) { return nil, os.ErrInvalid }
	if _, err := Lint(writeCfg(t, "x: 1\n")); err == nil {
		t.Error("parser failure must be an error")
	}
}

func TestLoadUnreadableFileFails(t *testing.T) {
	// A directory at the config path is unreadable as a file on every OS.
	if _, err := Load(t.TempDir()); err == nil {
		t.Fatal("Load of a directory must fail rather than fall back to defaults")
	}
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		p := writeCfg(t, "server:\n  listen_addr: \":53\"\n")
		if err := os.Chmod(p, 0); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(p); err == nil {
			t.Fatal("Load of an unreadable file must fail")
		}
	}
	// A missing file still means defaults.
	if _, err := Load(filepath.Join(t.TempDir(), "missing.yaml")); err != nil {
		t.Fatalf("missing file should load defaults: %v", err)
	}
}

func TestLintAcceptsEphemeralAndNamedPorts(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:0", ":domain", "[::1]:53"} {
		if err := checkListenAddr(addr); err != nil {
			t.Errorf("%s: %v", addr, err)
		}
	}
}
