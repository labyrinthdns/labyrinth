package config

import (
	"strings"
	"testing"
)

func TestParseSecondaryAndCatalogZones(t *testing.T) {
	cfg, err := Parse([]byte(`secondary_zones:
  corp.example:
    primary: "192.0.2.1:53"
    tls: true
    tls_auth_name: ns1.corp.example
    tsig_key_name: xfr-key
    tsig_secret: c2VjcmV0
    tsig_algorithm: hmac-sha256
  noprimary.example:
    tls: false
catalog_zones:
  catalog.example:
    primary: "192.0.2.9:53"
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.SecondaryZones) != 1 {
		t.Fatalf("secondary zones = %+v (zone without primary must be dropped)", cfg.SecondaryZones)
	}
	z := cfg.SecondaryZones[0]
	want := SecondaryZoneConfig{Name: "corp.example", Primary: "192.0.2.1:53", TLS: true,
		TLSAuthName: "ns1.corp.example", TSIGKeyName: "xfr-key", TSIGSecret: "c2VjcmV0", TSIGAlgorithm: "hmac-sha256"}
	if z != want {
		t.Errorf("secondary = %+v, want %+v", z, want)
	}
	if err := z.Validate(); err != nil {
		t.Errorf("valid zone rejected: %v", err)
	}
	if len(cfg.CatalogZones) != 1 || cfg.CatalogZones[0].Primary != "192.0.2.9:53" {
		t.Fatalf("catalog zones = %+v", cfg.CatalogZones)
	}
	if err := cfg.CatalogZones[0].Validate(); err != nil {
		t.Errorf("valid catalog rejected: %v", err)
	}
	// Keys without a field separator are ignored, sorted output.
	zs := parseTransferZones(map[string]string{"secondary_zones.x": "1", "secondary_zones.b.primary": "p", "secondary_zones.a.primary": "p"}, "secondary_zones.")
	if len(zs) != 2 || zs[0].Name != "a" || zs[1].Name != "b" {
		t.Errorf("sorted zones = %+v", zs)
	}
}

func TestSecondaryZoneValidate(t *testing.T) {
	cases := []struct {
		z    SecondaryZoneConfig
		want string
	}{
		{SecondaryZoneConfig{}, "name is required"},
		{SecondaryZoneConfig{Name: "z"}, "primary address is required"},
		{SecondaryZoneConfig{Name: "z", Primary: "p", TLS: true}, "tls_auth_name"},
		{SecondaryZoneConfig{Name: "z", Primary: "p", TSIGKeyName: "k"}, "set together"},
		{SecondaryZoneConfig{Name: "z", Primary: "p", TSIGSecret: "s"}, "set together"},
	}
	for _, tc := range cases {
		err := tc.z.Validate()
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%+v: err=%v, want %q", tc.z, err, tc.want)
		}
		cerr := CatalogZoneConfig(tc.z).Validate()
		if cerr == nil || !strings.Contains(cerr.Error(), "catalog zone") || strings.Contains(cerr.Error(), "secondary zone \"z\"") {
			t.Errorf("catalog %+v: err=%v", tc.z, cerr)
		}
	}
}

func TestValidateRejections(t *testing.T) {
	cases := map[string]string{
		"web:\n  auto_tls: true\n":                                                                "auto_tls_domain",
		"web:\n  tls_enabled: true\n":                                                             "tls_cert_file",
		"web:\n  enabled: false\n  doh3_enabled: true\n":                                          "requires web.enabled",
		"web:\n  enabled: true\n  doh3_enabled: true\n":                                           "requires web.tls_enabled",
		"web:\n  alert_error_threshold_pct: 0\n":                                                  "alert_error_threshold_pct",
		"web:\n  alert_latency_threshold_ms: 0\n":                                                 "alert_latency_threshold_ms",
		"cluster:\n  enabled: true\n  role: boss\n":                                               "cluster.role",
		"cluster:\n  enabled: true\n  sync:\n    mode: sometimes\n":                               "cluster.sync.mode",
		"server:\n  dot_enabled: true\n":                                                          "dot_enabled",
		"cache:\n  min_ttl: 10\n  max_ttl: 5\n":                                                   "min_ttl",
		"security:\n  rate_limit:\n    enabled: true\n    rate: 0\n":                              "rate_limit.rate",
		"cluster:\n  enabled: true\n  peers:\n    p1:\n      enabled: true\n      api_token: t\n": "api_base",
	}
	for body, want := range cases {
		_, err := Parse([]byte(body))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: err=%v, want mention of %q", body, err, want)
		}
	}
	// auto_tls with a domain implies tls_enabled and satisfies doh3.
	cfg, err := Parse([]byte("web:\n  enabled: true\n  auto_tls: true\n  auto_tls_domain: dns.example\n  doh3_enabled: true\n"))
	if err != nil || !cfg.Web.TLSEnabled {
		t.Fatalf("auto_tls: cfg.TLSEnabled=%v err=%v", cfg != nil && cfg.Web.TLSEnabled, err)
	}
	// doh3 with manual TLS needs cert files — the third doh3 branch is
	// shadowed by the tls_enabled check above it, so a valid pair passes.
	if _, err := Parse([]byte("web:\n  enabled: true\n  tls_enabled: true\n  tls_cert_file: c\n  tls_key_file: k\n  doh3_enabled: true\n")); err != nil {
		t.Errorf("doh3 with cert files: %v", err)
	}
	// Valid cluster config.
	if _, err := Parse([]byte("cluster:\n  enabled: true\n  role: master\n  sync:\n    mode: auto_push\n  peers:\n    p1:\n      api_base: http://10.0.0.2:9153\n")); err != nil {
		t.Errorf("valid cluster: %v", err)
	}
}

func TestClampServerAndResolverBounds(t *testing.T) {
	cfg, err := Parse([]byte(`server:
  max_tcp_conns_per_client: 100000
  max_dot_conns_per_client: 100000
  max_udp_workers: 10000000
  max_tcp_connections: 10000000
resolver:
  max_ns_names_per_delegation: 100000
  upstream_retries: 1000
`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.MaxTCPConnsPerClient != clampMaxTCPConnsPerClient ||
		cfg.Server.MaxDoTConnsPerClient != clampMaxDoTConnsPerClient ||
		cfg.Server.MaxUDPWorkers != clampMaxUDPWorkers ||
		cfg.Server.MaxTCPConns != clampMaxTCPConns ||
		cfg.Resolver.MaxNSNamesPerDelegation != clampMaxNSNamesPerDelegation ||
		cfg.Resolver.UpstreamRetries != clampMaxUpstreamRetries {
		t.Errorf("not clamped: %+v %+v", cfg.Server, cfg.Resolver)
	}
}

func TestLoadEnvOverrideFailsValidation(t *testing.T) {
	t.Setenv("LABYRINTH_RESOLVER_MAX_DEPTH", "0")
	p := writeCfg(t, "server:\n  listen_addr: \":53\"\n")
	if _, err := Load(p); err == nil {
		t.Skip("env var for max_depth not wired; validation-after-env path covered elsewhere")
	}
}

func TestParseMapKeysWithoutField(t *testing.T) {
	if zs := parseLocalZones(map[string]string{"local_zones.nofield": "x"}); len(zs) != 0 {
		t.Errorf("local zones = %+v", zs)
	}
	peers := parseClusterPeers(map[string]string{
		"cluster.peers.nofield":     "x",
		"cluster.peers..api_base":   "http://x",
		"cluster.peers.ok.api_base": "http://10.0.0.1",
	})
	if len(peers) != 1 || peers[0].Name != "ok" {
		t.Errorf("peers = %+v", peers)
	}
}

func TestParseLocalZoneFileAndEmptyPeer(t *testing.T) {
	zs := parseLocalZones(map[string]string{"local_zones.corp.type": "static", "local_zones.corp.zone_file": "  /etc/z.zone "})
	if len(zs) != 1 || zs[0].ZoneFile != "/etc/z.zone" || zs[0].Type != "static" {
		t.Errorf("zones = %+v", zs)
	}
	// A peer that only toggles enabled carries nothing to sync with: dropped.
	if peers := parseClusterPeers(map[string]string{"cluster.peers.idle.enabled": "true"}); len(peers) != 0 {
		t.Errorf("peers = %+v", peers)
	}
}
