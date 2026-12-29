package config

import (
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
)

// Lint strictly checks the config file at path and returns every problem
// it finds. Load is deliberately lenient — a value that fails to parse
// keeps its default so a typo cannot take a running resolver down — which
// means only Lint can tell the operator their setting was ignored. An
// error is returned when the file cannot be read or fails validation; the
// returned problems are the non-fatal findings.
func Lint(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	return LintContent(data)
}

// LintContent is Lint for a config that is not on disk yet.
func LintContent(data []byte) ([]string, error) {
	var problems []string
	add := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }

	for i, line := range strings.Split(string(data), "\n") {
		body := stripYAMLComment(line)
		if strings.TrimSpace(body) == "" {
			continue
		}
		indent := body[:len(body)-len(strings.TrimLeft(body, " \t"))]
		if strings.Contains(indent, "\t") {
			add("line %d: tab used for indentation (use spaces)", i+1)
		}
		if _, v, ok := strings.Cut(strings.TrimSpace(body), ":"); ok {
			v = strings.TrimSpace(v)
			if v != "" && (v[0] == '"' || v[0] == '\'') && (len(v) < 2 || v[len(v)-1] != v[0]) {
				add("line %d: unterminated quoted value %s", i+1, v)
			}
			if strings.HasPrefix(v, "[") || strings.HasPrefix(v, "{") {
				add("line %d: flow-style %c...%c values are not supported; use one '- item' per line", i+1, v[0], map[byte]byte{'[': ']', '{': '}'}[v[0]])
			}
		}
	}

	values, err := yamlParser(data)
	if err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	cfg := defaultConfig()
	applyYAMLReport(cfg, values, func(key, value, want string) {
		effect := "the default is used"
		if strings.HasPrefix(want, "boolean") {
			effect = "it is read as false"
		}
		add("%s: %q is not a valid %s; %s", key, value, want, effect)
	})
	if err := validate(cfg); err != nil {
		return problems, err
	}

	enum := func(key, got string, allowed ...string) {
		for _, a := range allowed {
			if strings.EqualFold(got, a) {
				return
			}
		}
		add("%s: %q must be one of %s", key, got, strings.Join(allowed, "|"))
	}
	if _, ok := values["blocklist.blocking_mode"]; ok {
		enum("blocklist.blocking_mode", cfg.Blocklist.BlockingMode, "nxdomain", "null_ip", "custom_ip")
	}
	if _, ok := values["logging.level"]; ok {
		enum("logging.level", cfg.Logging.Level, "debug", "info", "warn", "warning", "error")
	}
	if _, ok := values["logging.format"]; ok {
		enum("logging.format", cfg.Logging.Format, "json", "text")
	}
	if strings.EqualFold(cfg.Blocklist.BlockingMode, "custom_ip") && net.ParseIP(cfg.Blocklist.CustomIP) == nil {
		add("blocklist.custom_ip: %q is not an IP address (required by blocking_mode custom_ip)", cfg.Blocklist.CustomIP)
	}

	addrs := map[string]string{"server.listen_addr": cfg.Server.ListenAddr}
	if cfg.Server.DoTEnabled {
		addrs["server.dot_listen_addr"] = cfg.Server.DoTListenAddr
	}
	if cfg.Server.DoQEnabled {
		addrs["server.doq_listen_addr"] = cfg.Server.DoQListenAddr
	}
	if cfg.Web.Enabled {
		addrs["web.addr"] = cfg.Web.Addr
	}
	keys := make([]string, 0, len(addrs))
	for k := range addrs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if err := checkListenAddr(addrs[k]); err != nil {
			add("%s: %q %v", k, addrs[k], err)
		}
	}
	return problems, nil
}

func checkListenAddr(addr string) error {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("is not host:port")
	}
	if _, err := net.LookupPort("tcp", port); err != nil {
		return fmt.Errorf("has an invalid port")
	}
	return nil
}

func isBoolLiteral(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "true", "false", "yes", "no", "1", "0":
		return true
	}
	return false
}
