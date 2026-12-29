package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// yamlParser is the function used to parse YAML data.
// It defaults to parseYAML and can be overridden in tests.
var yamlParser = parseYAML

// Config holds the complete application configuration.
type Config struct {
	Server         ServerConfig
	Resolver       ResolverConfig
	Cache          CacheConfig
	Security       SecurityConfig
	Logging        LoggingConfig
	ACL            ACLConfig
	Web            WebConfig
	Daemon         DaemonConfig
	Zabbix         ZabbixConfig
	Blocklist      BlocklistConfig
	Cluster        ClusterConfig
	LocalZones     []LocalZoneConfig
	ForwardZones   []ForwardZoneConfig
	StubZones      []StubZoneConfig
	SecondaryZones []SecondaryZoneConfig
	CatalogZones   []CatalogZoneConfig
}

// ForwardZoneConfig holds a single forward zone: queries matching the zone
// name are forwarded (RD=1) to the configured upstream addresses.
type ForwardZoneConfig struct {
	Name  string
	Addrs []string

	// TLS enables DNS-over-TLS to this zone's upstreams (RFC 7858). The
	// addresses are then contacted on port 853 unless they carry an
	// explicit port.
	TLS bool
	// TLSAuthName is the RFC 8310 §6.1 authentication domain name — the
	// name the upstream's certificate must be valid for, e.g.
	// "cloudflare-dns.com" or "dns.quad9.net".
	TLSAuthName string
	// TLSPins holds RFC 8310 §8.1 SPKI pins: base64-encoded SHA-256
	// digests of the upstream's SubjectPublicKeyInfo. Useful for an
	// upstream with no publicly-valid certificate, and as belt-and-braces
	// alongside an auth name.
	TLSPins []string
}

// Validate checks that a TLS-enabled forward zone can actually authenticate
// its upstream.
//
// RFC 8310 defines an Opportunistic profile that encrypts without
// authenticating, and Labyrinth deliberately does not offer it. A forward
// zone is a trust statement — the resolver honours the upstream's AD bit for
// that zone on the operator's say-so — and an unauthenticated TLS session
// lets any on-path attacker occupy that position while the config and the
// dashboard both report the zone as encrypted. Failing the config load is
// noisy; silently shipping a security claim we cannot back is worse.
func (z ForwardZoneConfig) Validate() error {
	if !z.TLS {
		return nil
	}
	if z.TLSAuthName == "" && len(z.TLSPins) == 0 {
		return fmt.Errorf("forward zone %q: tls is enabled but neither tls_auth_name "+
			"nor tls_pins is set — RFC 8310 Strict Privacy requires authenticating "+
			"the upstream, and Labyrinth does not implement the Opportunistic profile", z.Name)
	}
	return nil
}

// StubZoneConfig holds a single stub zone: the resolver starts iterative
// resolution (RD=0) from the configured nameserver addresses instead of roots.
type StubZoneConfig struct {
	Name  string
	Addrs []string
}

// SecondaryZoneConfig holds a zone transferred from a primary and served
// locally (RFC 5936 AXFR / RFC 1995 IXFR, optionally over TLS per RFC 9103
// and authenticated with TSIG per RFC 8945).
//
// This does not make Labyrinth authoritative for the zone on the public
// internet — it serves the transferred copy from the local zone table, so
// queries inside the zone are answered here instead of resolved iteratively.
type SecondaryZoneConfig struct {
	Name        string
	Primary     string
	TLS         bool
	TLSAuthName string
	// TSIGKeyName and TSIGSecret authenticate the transfer. The secret is
	// base64 in the config file, matching how every other DNS
	// implementation writes TSIG keys, and is decoded at load time.
	TSIGKeyName   string
	TSIGSecret    string
	TSIGAlgorithm string
}

// Validate rejects a secondary zone that cannot work as configured.
func (z SecondaryZoneConfig) Validate() error {
	if z.Name == "" {
		return fmt.Errorf("secondary zone: name is required")
	}
	if z.Primary == "" {
		return fmt.Errorf("secondary zone %q: primary address is required", z.Name)
	}
	if z.TLS && z.TLSAuthName == "" {
		return fmt.Errorf("secondary zone %q: tls is enabled but tls_auth_name is not set — "+
			"a bare IP address gives the certificate nothing to be verified against", z.Name)
	}
	if (z.TSIGKeyName == "") != (z.TSIGSecret == "") {
		return fmt.Errorf("secondary zone %q: tsig_key_name and tsig_secret must be set together", z.Name)
	}
	return nil
}

// CatalogZoneConfig holds a catalog zone (RFC 9432) whose member zones are
// provisioned automatically as secondaries.
//
// The transfer parameters here apply to the catalog itself AND are inherited
// by every member it lists. RFC 9432 §5.1 leaves the entry-to-configuration
// mapping implementation-defined, and inheritance is the mapping that needs no
// second configuration surface: the catalog says which zones, this block says
// how to fetch them.
type CatalogZoneConfig SecondaryZoneConfig

// Validate applies the same checks as a secondary zone.
func (z CatalogZoneConfig) Validate() error {
	if err := SecondaryZoneConfig(z).Validate(); err != nil {
		// Re-word so the operator is told which block to look at.
		return fmt.Errorf("catalog zone %q: %s", z.Name,
			strings.TrimPrefix(err.Error(), fmt.Sprintf("secondary zone %q: ", z.Name)))
	}
	return nil
}

// LocalZoneConfig holds a local zone's definition from the config file.
//
// A local zone is served from the local zone table rather than resolved
// iteratively. The records may come from one of two places, in this
// order of preference:
//
//  1. ZoneFile: a path to a BIND master-file (RFC 1035 §5). The file
//     is parsed by dns.ParseZone at startup, and the records are
//     added to the local zone table as if they had been typed
//     inline. This is the round-trip partner of the export endpoint:
//     an operator can write a zone file, point Labyrinth at it, and
//     rely on the parser's strict (round-trip-only) grammar to surface
//     mistakes.
//  2. Data: a list of "name TYPE rdata" lines, parsed by
//     resolver.ParseLocalRecord. Used when the zone is small enough
//     that an inline list is more readable than a separate file.
//
// If both are set, ZoneFile wins and Data is ignored. An empty
// ZoneFile is treated as "no file"; the loader does not error on
// an unconfigured field.
type LocalZoneConfig struct {
	Name     string
	Type     string
	Data     []string
	ZoneFile string // path to a BIND master-file; empty when unused
}

// BlocklistConfig holds blocklist filtering settings.
type BlocklistConfig struct {
	Enabled         bool
	Lists           []BlocklistEntry
	RefreshInterval time.Duration
	BlockingMode    string
	CustomIP        string
	Whitelist       []string
}

// BlocklistEntry holds a single blocklist source URL and its format.
type BlocklistEntry struct {
	URL    string
	Format string
}

// WebConfig holds web dashboard settings.
type WebConfig struct {
	Enabled             bool
	Addr                string
	QueryLogBuffer      int
	TopClientsLimit     int
	TopDomainsLimit     int
	AlertErrorThreshold float64
	AlertLatencyMs      int
	AutoUpdate          bool
	UpdateCheckInterval time.Duration
	Dashboard           WebDashboardConfig
	Auth                WebAuthConfig
	DoHEnabled          bool
	DoH3Enabled         bool
	TLSEnabled          bool
	TLSCertFile         string
	TLSKeyFile          string
	AutoTLS             bool
	AutoTLSDomain       string
	AutoTLSEmail        string
	AutoTLSCacheDir     string
	AutoTLSStaging      bool
}

// WebDashboardConfig holds persisted dashboard layout preferences.
type WebDashboardConfig struct {
	PanelOrder   []string
	HiddenPanels []string
}

// WebAuthConfig holds web dashboard authentication settings.
type WebAuthConfig struct {
	Username     string
	PasswordHash string
}

// DaemonConfig holds daemon mode settings.
type DaemonConfig struct {
	Enabled bool
	PIDFile string
}

// ZabbixConfig holds Zabbix integration settings.
type ZabbixConfig struct {
	Enabled bool
	Addr    string
}

// ServerConfig holds server-related settings.
type ServerConfig struct {
	ListenAddr     string
	MetricsAddr    string
	MaxUDPSize     int
	TCPTimeout     time.Duration
	MaxTCPConns    int
	MaxUDPWorkers  int
	GracefulPeriod time.Duration
	TCPPipelineMax int
	TCPIdleTimeout time.Duration
	DoTEnabled     bool
	DoTListenAddr  string
	DoQEnabled     bool
	DoQListenAddr  string
	TLSCertFile    string
	TLSKeyFile     string
	// MaxTCPConnsPerClient caps concurrent TCP connections from a single
	// source IP. Default 16 prevents slow-loris style single-source
	// exhaustion of the global MaxTCPConns pool while leaving headroom
	// for legitimate pipelining (RFC 7766). 0 or negative means unlimited
	// (same as the global cap).
	MaxTCPConnsPerClient int
	// MaxDoTConnsPerClient is the per-source-IP cap for DoT connections.
	// Same default and semantics as MaxTCPConnsPerClient.
	MaxDoTConnsPerClient int
	// NSID is the RFC 5001 Name Server Identifier reported to clients
	// that request it. Empty (the default) disables NSID responses.
	//
	// The default is empty rather than the hostname on purpose: RFC 5001
	// §3.1 notes the identifier is disclosed to any client that asks, and
	// an operator running behind anycast usually wants a deliberate site
	// code ("ams-01") rather than an internal hostname. Values longer
	// than dns.MaxNSIDLength (64) are truncated when emitted.
	NSID string

	// DDRTargetName is the DNS name published in RFC 9462 Discovery of
	// Designated Resolvers answers — the host a client should connect to
	// for encrypted DNS with this resolver.
	//
	// Empty (the default) disables DDR. The name must be one whose TLS
	// certificate covers the IP address clients already use for this
	// resolver: RFC 9462 §4.2 requires the client to check exactly that
	// before trusting the designation, so a mismatched name produces
	// designations every client will reject. There is no safe default to
	// guess here, which is why it is opt-in rather than derived from the
	// listener address.
	DDRTargetName string
	// DDRDoHPath is the RFC 9461 §5 URI template advertised for the DoH
	// designation. Defaults to "/dns-query{?dns}" when empty.
	DDRDoHPath string
	// DDRDoHPort is the port advertised for DoH. 0 means "omit the
	// parameter", which tells the client to use the ALPN default (443).
	DDRDoHPort int
}

// ResolverConfig holds resolver settings.
type ResolverConfig struct {
	MaxDepth        int
	MaxCNAMEDepth   int
	UpstreamTimeout time.Duration
	UpstreamRetries int
	// MaxQueriesPerRequest caps the total number of outbound queries the
	// resolver issues while resolving a single client request — across every
	// CNAME hop, QNAME-minimisation step, and nameserver-address sub-
	// resolution. It is the global backstop against NXNS-style delegation
	// amplification (the CVE-2020-8616 family) and runaway referral trees,
	// which MaxDepth (a per-iteration *depth* limit) does not bound. 0 or
	// negative is floored to the default by clampConfigBounds.
	MaxQueriesPerRequest int
	// RequestTimeout is the wall-clock deadline for resolving a single client
	// request. It bounds pathological delegation/CNAME trees that stay under
	// the query budget but where each hop is slow. 0 or negative is floored
	// to the default by clampConfigBounds.
	RequestTimeout time.Duration
	// FailureCacheMinTTL is how long a resolution failure is cached at
	// first (RFC 9520 §3.2: at least 1 second, operator-configurable);
	// FailureCacheMaxTTL is the backoff ceiling a persistent failure
	// grows to (at most 5 minutes). clampConfigBounds enforces both.
	FailureCacheMinTTL time.Duration
	FailureCacheMaxTTL time.Duration
	QMinEnabled        bool
	Caps0x20Enabled    bool
	PreferIPv4         bool
	DNSSECEnabled      bool
	DNSSECAllowSHA1    bool
	// DNSSECNegativeTrustAnchors is the operator-installed NTA list
	// (RFC 7646). Each entry is "<zone>|<RFC3339 expiry>|<reason>" — the
	// pipe separator keeps the format trivially parseable from a YAML
	// list of strings without inventing a nested schema. Empty list
	// disables NTA enforcement.
	DNSSECNegativeTrustAnchors []string
	HardenBelowNXDomain        bool
	RootHintsRefresh           time.Duration
	ECSEnabled                 bool
	ECSMaxPrefix               int // IPv4 source-prefix ceiling (RFC 7871 §11.1 recommends /24)
	ECSMaxPrefixV6             int // IPv6 source-prefix ceiling (RFC 7871 §11.1 recommends /56)
	DNS64Enabled               bool
	DNS64Prefix                string
	FallbackResolvers          []string
	UpstreamUDPBufferSize      int
	// MaxNSNamesPerDelegation caps how many NS hostnames the resolver will
	// accept from a single delegation response. A legitimate delegation
	// carries 2–13 NS names (RFC 1034 recommends at least 2); an attacker
	// can publish dozens or hundreds to amplify resolution work (NXNS
	// class, CVE-2020-8616). Default 13 matches BIND's effective cap;
	// 0 or negative means unlimited.
	MaxNSNamesPerDelegation int
	// ErrorReporting enables RFC 9567 outbound DNS error reporting. When a
	// zone advertises a Report-Channel agent domain and this resolver
	// rejects one of its answers, a throwaway TXT query naming the failure
	// is sent to that agent domain so the zone operator learns about the
	// breakage from the resolver that saw it.
	//
	// Default false. The mechanism is genuinely useful to zone operators,
	// but it tells a third party that this resolver looked up a particular
	// name and got a particular error (RFC 9567 §8), so enabling it is the
	// operator's call rather than a default.
	ErrorReporting bool
}

// CacheConfig holds cache settings.
type CacheConfig struct {
	MaxEntries    int
	MinTTL        uint32
	MaxTTL        uint32
	NegMaxTTL     uint32
	SweepInterval time.Duration
	ServeStale    bool
	StaleTTL      uint32
	// StaleMaxAge bounds how far past expiry a stale entry may be served
	// (RFC 8767 §3.3: "It is RECOMMENDED that responses no longer than
	// 1-3 days old be considered for stale serve"). An entry whose live
	// expiry is older than this threshold is rejected even when the
	// physical record is still in cache. Default is 86400 seconds (1 day).
	// Setting 0 keeps the prior unbounded behaviour for operators who
	// prefer it, but the strong recommendation is to keep a finite cap so
	// long-tail zones cannot pin obsolete data indefinitely.
	StaleMaxAge    uint32
	NoCacheClients []string
	Prefetch       bool
}

// SecurityConfig holds security settings.
type SecurityConfig struct {
	RateLimit            RateLimitConfig
	RRL                  RRLConfig
	PrivateAddressFilter bool
	DNSCookies           bool
	// DNSCookiesEnforce — RFC 7873 §5.4 strict mode. When true, a UDP
	// query without a client cookie is rejected with BADCOOKIE. Default
	// false; opt-in for hostile-network deployments. Has no effect
	// unless DNSCookies is also true.
	DNSCookiesEnforce bool
}

// RateLimitConfig holds rate limiter settings.
type RateLimitConfig struct {
	Enabled bool
	Rate    float64
	Burst   int
}

// RRLConfig holds response rate limiting settings.
type RRLConfig struct {
	Enabled            bool
	ResponsesPerSecond float64
	SlipRatio          int
	IPv4Prefix         int
	IPv6Prefix         int
}

// LoggingConfig holds logging settings.
type LoggingConfig struct {
	Level       string
	Format      string
	FallbackLog string
	// FallbackDebug enables JSONL writes to FallbackLog for each
	// public-resolver fallback engagement (reason + recovered).
	FallbackDebug bool
}

// ACLConfig holds access control list settings.
type ACLConfig struct {
	Allow []string
	Deny  []string
	Zones []ACLZoneConfig
}

// ACLZoneConfig holds per-zone ACL settings.
type ACLZoneConfig struct {
	Zone  string
	Allow []string
	Deny  []string
}

// ClusterConfig holds optional multi-node cluster settings.
type ClusterConfig struct {
	Enabled      bool
	Role         string
	NodeID       string
	SharedFields []string
	Peers        []ClusterPeerConfig
	Actions      ClusterActionConfig
	Sync         ClusterSyncConfig
}

// ClusterPeerConfig defines a peer node accessible via admin API.
type ClusterPeerConfig struct {
	Name       string
	Enabled    bool
	APIBase    string
	APIToken   string
	SyncFields []string
}

// ClusterActionConfig controls cluster fanout behavior for admin actions.
type ClusterActionConfig struct {
	FanoutCacheFlush       bool
	FanoutBlocklistRefresh bool
}

// ClusterSyncConfig controls configuration synchronization behavior.
type ClusterSyncConfig struct {
	Mode         string
	PushOnSave   bool
	PullInterval time.Duration
}

// Parse builds a config from YAML bytes using defaults and validation.
// Environment variables are not applied in this helper.
func Parse(data []byte) (*Config, error) {
	cfg := defaultConfig()
	values, err := yamlParser(data)
	if err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	applyYAML(cfg, values)
	if err := validate(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

// applyYAML fills cfg from the flat key map. Values that fail to parse are
// skipped so the field keeps its default; Lint reports them.
func applyYAML(cfg *Config, values map[string]string) {
	applyYAMLReport(cfg, values, nil)
}

// Load loads configuration from file, environment, and defaults.
func Load(path string) (*Config, error) {
	cfg := defaultConfig()

	// 1. Try config file. A missing file means "run on defaults + env"
	// (container / zero-config use). Any other read error — permission
	// denied, path is a directory — must fail: silently starting with
	// defaults would bind :53 with none of the operator's restrictions.
	data, err := os.ReadFile(path)
	switch {
	case err == nil:
		fileCfg, err := Parse(data)
		if err != nil {
			return nil, err
		}
		cfg = fileCfg
	case !errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}

	// 2. Override with environment variables
	applyEnv(cfg)

	// 3. Validate
	if err := validate(cfg); err != nil {
		return nil, err
	}

	return cfg, nil
}

func applyYAMLReport(cfg *Config, values map[string]string, report func(key, value, want string)) {
	bad := func(keys []string, v, want string) {
		// An empty value is a section header or an explicitly unset key.
		if report != nil && strings.TrimSpace(v) != "" {
			report(keys[0], v, want)
		}
	}
	setString := func(dst *string, keys ...string) {
		if v, ok := firstConfigValue(values, keys...); ok {
			*dst = v
		}
	}
	setBool := func(dst *bool, keys ...string) {
		if v, ok := firstConfigValue(values, keys...); ok {
			if !isBoolLiteral(v) {
				bad(keys, v, "boolean (true/false)")
			}
			*dst = parseBool(v)
		}
	}
	setInt := func(dst *int, keys ...string) {
		if v, ok := firstConfigValue(values, keys...); ok {
			if n, err := strconv.Atoi(v); err == nil {
				*dst = n
			} else {
				bad(keys, v, "integer")
			}
		}
	}
	setUint32 := func(dst *uint32, keys ...string) {
		if v, ok := firstConfigValue(values, keys...); ok {
			if n, err := strconv.ParseUint(v, 10, 32); err == nil {
				*dst = uint32(n)
			} else {
				bad(keys, v, "unsigned 32-bit integer")
			}
		}
	}
	setFloat64 := func(dst *float64, keys ...string) {
		if v, ok := firstConfigValue(values, keys...); ok {
			if n, err := strconv.ParseFloat(v, 64); err == nil {
				*dst = n
			} else {
				bad(keys, v, "number")
			}
		}
	}
	setDuration := func(dst *time.Duration, keys ...string) {
		if v, ok := firstConfigValue(values, keys...); ok {
			if d, err := time.ParseDuration(v); err == nil {
				*dst = d
			} else {
				bad(keys, v, "duration (e.g. 5s, 2m)")
			}
		}
	}
	setCSV := func(dst *[]string, keys ...string) {
		if v, ok := firstConfigValue(values, keys...); ok && strings.TrimSpace(v) != "" {
			*dst = parseCSVList(v)
		}
	}

	// Server
	setString(&cfg.Server.ListenAddr, "server.listen_addr")
	setString(&cfg.Server.MetricsAddr, "server.metrics_addr")
	setInt(&cfg.Server.MaxUDPSize, "server.max_udp_size")
	setDuration(&cfg.Server.TCPTimeout, "server.tcp_timeout")
	setInt(&cfg.Server.MaxTCPConns, "server.max_tcp_connections", "server.max_tcp_conns")
	setInt(&cfg.Server.MaxUDPWorkers, "server.max_udp_workers")
	setDuration(&cfg.Server.GracefulPeriod, "server.graceful_shutdown", "server.graceful_period")
	setInt(&cfg.Server.TCPPipelineMax, "server.tcp_pipeline_max")
	setDuration(&cfg.Server.TCPIdleTimeout, "server.tcp_idle_timeout")
	setBool(&cfg.Server.DoTEnabled, "server.dot_enabled")
	setString(&cfg.Server.DoTListenAddr, "server.dot_listen_addr")
	setBool(&cfg.Server.DoQEnabled, "server.doq_enabled")
	setString(&cfg.Server.DoQListenAddr, "server.doq_listen_addr")
	setString(&cfg.Server.TLSCertFile, "server.tls_cert_file")
	setString(&cfg.Server.TLSKeyFile, "server.tls_key_file")
	setInt(&cfg.Server.MaxTCPConnsPerClient, "server.max_tcp_conns_per_client", "server.max_tcp_connections_per_client")
	setInt(&cfg.Server.MaxDoTConnsPerClient, "server.max_dot_conns_per_client", "server.max_dot_connections_per_client")
	setString(&cfg.Server.NSID, "server.nsid")
	setString(&cfg.Server.DDRTargetName, "server.ddr_target_name")
	setString(&cfg.Server.DDRDoHPath, "server.ddr_doh_path")
	setInt(&cfg.Server.DDRDoHPort, "server.ddr_doh_port")

	// Resolver
	setInt(&cfg.Resolver.MaxDepth, "resolver.max_depth")
	setInt(&cfg.Resolver.MaxCNAMEDepth, "resolver.max_cname_depth")
	setDuration(&cfg.Resolver.UpstreamTimeout, "resolver.upstream_timeout")
	setInt(&cfg.Resolver.UpstreamRetries, "resolver.upstream_retries")
	setInt(&cfg.Resolver.MaxQueriesPerRequest, "resolver.max_queries_per_request")
	setDuration(&cfg.Resolver.RequestTimeout, "resolver.request_timeout")
	setDuration(&cfg.Resolver.FailureCacheMinTTL, "resolver.failure_cache_min_ttl")
	setDuration(&cfg.Resolver.FailureCacheMaxTTL, "resolver.failure_cache_max_ttl")
	setBool(&cfg.Resolver.QMinEnabled, "resolver.qname_minimization")
	setBool(&cfg.Resolver.Caps0x20Enabled, "resolver.caps_for_id")
	setBool(&cfg.Resolver.PreferIPv4, "resolver.prefer_ipv4")
	setBool(&cfg.Resolver.DNSSECEnabled, "resolver.dnssec_enabled")
	setBool(&cfg.Resolver.DNSSECAllowSHA1, "resolver.dnssec_allow_sha1")
	// RFC 7646 NTAs: comma-separated list of "<zone>|<RFC3339-expiry>|<reason>"
	// entries. The pipe separator inside an entry keeps fields scalar so we can
	// piggy-back on the existing CSV loader without inventing a nested YAML schema.
	setCSV(&cfg.Resolver.DNSSECNegativeTrustAnchors, "resolver.dnssec_negative_trust_anchors")
	setBool(&cfg.Resolver.HardenBelowNXDomain, "resolver.harden_below_nxdomain")
	setDuration(&cfg.Resolver.RootHintsRefresh, "resolver.root_hints_refresh")
	setBool(&cfg.Resolver.ECSEnabled, "resolver.ecs_enabled")
	setInt(&cfg.Resolver.ECSMaxPrefix, "resolver.ecs_max_prefix")
	setInt(&cfg.Resolver.ECSMaxPrefixV6, "resolver.ecs_max_prefix_v6")
	setBool(&cfg.Resolver.DNS64Enabled, "resolver.dns64_enabled")
	setString(&cfg.Resolver.DNS64Prefix, "resolver.dns64_prefix")
	setCSV(&cfg.Resolver.FallbackResolvers, "resolver.fallback_resolvers")
	setInt(&cfg.Resolver.UpstreamUDPBufferSize, "resolver.upstream_udp_buffer_size")
	setInt(&cfg.Resolver.MaxNSNamesPerDelegation, "resolver.max_ns_names_per_delegation")
	setBool(&cfg.Resolver.ErrorReporting, "resolver.error_reporting")

	// Cache
	setInt(&cfg.Cache.MaxEntries, "cache.max_entries")
	setUint32(&cfg.Cache.MinTTL, "cache.min_ttl")
	setUint32(&cfg.Cache.MaxTTL, "cache.max_ttl")
	setUint32(&cfg.Cache.NegMaxTTL, "cache.negative_max_ttl")
	setDuration(&cfg.Cache.SweepInterval, "cache.sweep_interval")
	setBool(&cfg.Cache.ServeStale, "cache.serve_stale")
	setUint32(&cfg.Cache.StaleTTL, "cache.serve_stale_ttl", "cache.stale_ttl")
	setUint32(&cfg.Cache.StaleMaxAge, "cache.stale_max_age", "cache.serve_stale_max_age")
	setCSV(&cfg.Cache.NoCacheClients, "cache.no_cache_clients")
	setBool(&cfg.Cache.Prefetch, "cache.prefetch")

	// Security
	setBool(&cfg.Security.PrivateAddressFilter, "security.private_address_filter")
	setBool(&cfg.Security.DNSCookies, "security.dns_cookies")
	setBool(&cfg.Security.DNSCookiesEnforce, "security.dns_cookies_enforce")
	setBool(&cfg.Security.RateLimit.Enabled, "security.rate_limit.enabled")
	setFloat64(&cfg.Security.RateLimit.Rate, "security.rate_limit.rate")
	setInt(&cfg.Security.RateLimit.Burst, "security.rate_limit.burst")
	setBool(&cfg.Security.RRL.Enabled, "security.rrl.enabled")
	setFloat64(&cfg.Security.RRL.ResponsesPerSecond, "security.rrl.responses_per_second")
	setInt(&cfg.Security.RRL.SlipRatio, "security.rrl.slip_ratio")
	setInt(&cfg.Security.RRL.IPv4Prefix, "security.rrl.ipv4_prefix")
	setInt(&cfg.Security.RRL.IPv6Prefix, "security.rrl.ipv6_prefix")

	// ACL: parse comma-separated or individual entries
	setCSV(&cfg.ACL.Allow, "access_control.allow")
	setCSV(&cfg.ACL.Deny, "access_control.deny")
	cfg.ACL.Zones = parseACLZones(values)

	// Logging
	setString(&cfg.Logging.Level, "logging.level")
	setString(&cfg.Logging.Format, "logging.format")
	setString(&cfg.Logging.FallbackLog, "logging.fallback_log")
	setBool(&cfg.Logging.FallbackDebug, "logging.fallback_debug")

	// Web
	setBool(&cfg.Web.Enabled, "web.enabled")
	setString(&cfg.Web.Addr, "web.addr")
	setInt(&cfg.Web.QueryLogBuffer, "web.query_log_buffer")
	setInt(&cfg.Web.TopClientsLimit, "web.top_clients_limit")
	setInt(&cfg.Web.TopDomainsLimit, "web.top_domains_limit")
	setFloat64(&cfg.Web.AlertErrorThreshold, "web.alert_error_threshold_pct", "web.error_threshold_pct")
	setInt(&cfg.Web.AlertLatencyMs, "web.alert_latency_threshold_ms", "web.latency_threshold_ms")
	setBool(&cfg.Web.AutoUpdate, "web.auto_update")
	setDuration(&cfg.Web.UpdateCheckInterval, "web.update_check_interval")
	setCSV(&cfg.Web.Dashboard.PanelOrder, "web.dashboard.panel_order")
	setCSV(&cfg.Web.Dashboard.HiddenPanels, "web.dashboard.hidden_panels")
	setBool(&cfg.Web.DoHEnabled, "web.doh_enabled")
	setBool(&cfg.Web.DoH3Enabled, "web.doh3_enabled")
	setBool(&cfg.Web.TLSEnabled, "web.tls_enabled")
	setString(&cfg.Web.TLSCertFile, "web.tls_cert_file")
	setString(&cfg.Web.TLSKeyFile, "web.tls_key_file")
	setBool(&cfg.Web.AutoTLS, "web.auto_tls")
	setString(&cfg.Web.AutoTLSDomain, "web.auto_tls_domain")
	setString(&cfg.Web.AutoTLSEmail, "web.auto_tls_email")
	setString(&cfg.Web.AutoTLSCacheDir, "web.auto_tls_cache_dir")
	setBool(&cfg.Web.AutoTLSStaging, "web.auto_tls_staging")
	setString(&cfg.Web.Auth.Username, "web.auth.username")
	setString(&cfg.Web.Auth.PasswordHash, "web.auth.password_hash")

	// Daemon
	setBool(&cfg.Daemon.Enabled, "daemon.enabled")
	setString(&cfg.Daemon.PIDFile, "daemon.pid_file")

	// Zabbix
	setBool(&cfg.Zabbix.Enabled, "zabbix.enabled")
	setString(&cfg.Zabbix.Addr, "zabbix.addr")

	// Blocklist
	setBool(&cfg.Blocklist.Enabled, "blocklist.enabled")
	if v, ok := firstConfigValue(values, "blocklist.lists"); ok && strings.TrimSpace(v) != "" {
		cfg.Blocklist.Lists = parseBlocklistEntries(v)
	}
	setDuration(&cfg.Blocklist.RefreshInterval, "blocklist.refresh_interval")
	setString(&cfg.Blocklist.BlockingMode, "blocklist.blocking_mode")
	setString(&cfg.Blocklist.CustomIP, "blocklist.custom_ip")
	setCSV(&cfg.Blocklist.Whitelist, "blocklist.whitelist")

	// Cluster
	setBool(&cfg.Cluster.Enabled, "cluster.enabled")
	setString(&cfg.Cluster.Role, "cluster.role")
	setString(&cfg.Cluster.NodeID, "cluster.node_id")
	setCSV(&cfg.Cluster.SharedFields, "cluster.shared_fields")
	setBool(&cfg.Cluster.Actions.FanoutCacheFlush, "cluster.actions.fanout_cache_flush")
	setBool(&cfg.Cluster.Actions.FanoutBlocklistRefresh, "cluster.actions.fanout_blocklist_refresh")
	setString(&cfg.Cluster.Sync.Mode, "cluster.sync.mode")
	setBool(&cfg.Cluster.Sync.PushOnSave, "cluster.sync.push_on_save")
	setDuration(&cfg.Cluster.Sync.PullInterval, "cluster.sync.pull_interval")
	cfg.Cluster.Peers = parseClusterPeers(values)

	// Local zones: parsed from "local_zones.<name>.type" and "local_zones.<name>.data"
	cfg.LocalZones = parseLocalZones(values)

	// Forward zones: parsed from "forward_zones.<name>.addrs"
	cfg.ForwardZones = parseForwardZones(values)

	// Stub zones: parsed from "stub_zones.<name>.addrs"
	cfg.StubZones = parseStubZones(values)

	// Secondary zones: parsed from "secondary_zones.<name>.<field>"
	cfg.SecondaryZones = parseSecondaryZones(values)

	// Catalog zones (RFC 9432): parsed from "catalog_zones.<name>.<field>"
	cfg.CatalogZones = parseCatalogZones(values)
}

func firstConfigValue(values map[string]string, keys ...string) (string, bool) {
	for _, key := range keys {
		if v, ok := values[key]; ok {
			return v, true
		}
	}
	return "", false
}
func applyEnv(cfg *Config) {
	if v := os.Getenv("LABYRINTH_SERVER_LISTEN_ADDR"); v != "" {
		cfg.Server.ListenAddr = v
	}
	if v := os.Getenv("LABYRINTH_SERVER_METRICS_ADDR"); v != "" {
		cfg.Server.MetricsAddr = v
	}
	if v := os.Getenv("LABYRINTH_RESOLVER_MAX_DEPTH"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.Resolver.MaxDepth = n
		}
	}
	if v := os.Getenv("LABYRINTH_CACHE_MAX_ENTRIES"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			cfg.Cache.MaxEntries = n
		}
	}
	if v := os.Getenv("LABYRINTH_LOGGING_LEVEL"); v != "" {
		cfg.Logging.Level = v
	}
	if v := os.Getenv("LABYRINTH_LOGGING_FORMAT"); v != "" {
		cfg.Logging.Format = v
	}
}

// Upper-bound clamps on integer config fields. The setup wizard
// already rejects values above these caps (see web/api_setup.go
// validateSetupRequest), but an operator can bypass the wizard by
// editing labyrinth.yaml directly or by hitting /api/config/raw with
// a YAML payload that planted pathological values. Without a clamp
// here, those bypasses can OOM or stall the resolver:
//
//   - resolver.max_depth = 1e9 → a single recursion-failing query
//     iterates the resolver loop 1e9 times, each iteration kicking
//     an upstream query — both time and bandwidth amplification.
//   - cache.max_entries = 1e10 → the LRU eviction threshold lets the
//     cache grow to ~10 GB before any pressure relief.
//   - web.query_log_buffer is already clamped in NewQueryLog (v0.7.69).
//
// Clamps log a warning but DO NOT fail-stop the resolver — an
// over-eager value should boot at the safe ceiling rather than
// refuse to start, so an operator typo doesn't take down service.
const (
	clampMaxResolverDepth   = 1024
	clampMaxCacheEntries    = 10_000_000
	clampMaxRateLimitRate   = 1_000_000.0
	clampMaxRateLimitBurst  = 1_000_000
	clampMaxQueryLogBuffer  = 1_000_000
	clampMaxTopClientsLimit = 1_000_000
	clampMaxTopDomainsLimit = 1_000_000
	// server.max_udp_workers and server.max_tcp_connections are
	// multiplier-on-make() values: the server constructors do
	// `make(chan struct{}, max)` to bound concurrent request goroutines.
	// A typo'd YAML `max_udp_workers: 1000000000` (intended 1k) allocates
	// ~8 GB of channel storage (8 bytes per slot) at server start and
	// instant-OOMs the process before any DNS query is served. 100k is
	// well above any legitimate workload (a single resolver handling
	// 100k concurrent in-flight queries already exceeds the open-file
	// limits on most kernels) and well under the OOM threshold.
	clampMaxUDPWorkers = 100_000
	clampMaxTCPConns   = 100_000
	// resolver.upstream_retries: caps the retry count for upstream
	// queries. Each retry is a bounded-timeout call, so this isn't an
	// OOM gap, but a typo'd YAML `upstream_retries: 1000000` turns a
	// single failing query into a 1M-round amplification attack toward
	// the auth NS (we send a query, get failure, retry... 1M times)
	// — both bandwidth burnout for the operator and DDoS-amplification
	// risk for any auth being probed. 16 is well above the 3 retries
	// the default config picks and well above any RFC guidance.
	clampMaxUpstreamRetries = 16
	// server.tcp_pipeline_max: caps the per-TCP-connection iteration in
	// the handler's `for i := 0; i < pipelineMax; i++` loop. A typo of
	// 1e9 lets a single attacker who holds one TCP connection open
	// keep one worker pinned for 1B sequential queries — a slow-loris
	// amplifier. 10 k is well above any legitimate TCP keep-alive flow
	// (RFC 7828 expects ~100–1000 queries per connection) and well
	// under the worker-starvation threshold.
	clampMaxTCPPipelineMax = 10_000
	// resolver.max_cname_depth: bounds CNAME-chasing recursion. The DNS
	// RFC has no hard cap, but a value above ~32 is operationally
	// unreasonable and a 1M value lets a single carefully-crafted
	// CNAME loop (or a zone that returns long synthetic CNAME chains)
	// consume CPU for seconds-to-minutes per query.
	clampMaxCNAMEDepth = 64
	// resolver.max_queries_per_request: global per-request outbound-query
	// backstop (NXNS / runaway-referral defense). A 1M value would let one
	// crafted delegation tree fan out unbounded; 100k is far above any
	// legitimate resolution (the deepest real CNAME-over-CDN chains issue
	// low hundreds of queries) and well under the amplification threshold.
	clampMaxQueriesPerRequest = 100_000
	// resolver.request_timeout: wall-clock whole-request deadline. Capped so
	// a typo can't pin a worker for hours; 120s is far above any healthy
	// resolution yet bounds the pathological tail.
	clampMaxRequestTimeout = 120 * time.Second
	// resolver.failure_cache_{min,max}_ttl: RFC 9520 §3.2 / RFC 2308
	// ceiling for caching a resolution failure.
	clampMaxFailureCacheTTL = 5 * time.Minute
	// resolver.upstream_timeout: per-upstream-query deadline. A duration
	// not an integer, but the same operator-bypass surface as the
	// integer knobs. A YAML typo of `upstream_timeout: 24h` (intended
	// 2-4s) lets a single failing query pin a worker goroutine for the
	// full timeout before the deadline fires — slow-loris amplifier
	// that bypasses the per-worker semaphore (the goroutine stays
	// held) and the per-server idle eviction (worker IS active,
	// just stuck on upstream). 60s is well above the legitimate upper
	// bound (default 2s; production tuning 5-10s for slow auths) and
	// well under worker-starvation threshold.
	clampMaxUpstreamTimeout = 60 * time.Second
	// server.tcp_idle_timeout: how long an idle TCP DNS connection
	// stays open before the server closes it. Combined with the TCP
	// conn cap (clampMaxTCPConns=100k from v0.8.1), a 24h idle
	// timeout lets an attacker holding 100k idle TCP connections
	// occupy every conn slot for a day — preventing legitimate clients
	// from connecting. RFC 7766 §6.2 recommends ~30s for non-keepalive
	// and 5 minutes for keepalive flows; 1 h is the paranoid upper
	// bound for long-poll observability tools. Anything past 1 h
	// is a slot-exhaustion vector.
	clampMaxTCPIdleTimeout = time.Hour
	// server.tcp_timeout: per-request read/write deadline on a TCP
	// connection. Bounded for the same reason as upstream_timeout —
	// a 24 h value lets a single slow-loris connection pin a worker.
	// 60s matches the upstream timeout cap.
	clampMaxTCPTimeout = 60 * time.Second
	// server.max_tcp_conns_per_client and server.max_dot_conns_per_client:
	// per-source connection caps. A value of 100k would let a single source
	// consume the entire global connection pool; 256 is already twice the
	// default per-client cap (16) squared and well above any legitimate
	// use (even aggressive TCP-pipelining clients rarely hold more than
	// a handful of concurrent TCP connections to one resolver).
	clampMaxTCPConnsPerClient = 256
	clampMaxDoTConnsPerClient = 256
	// resolver.max_ns_names_per_delegation: caps NS name count in a single
	// delegation. A value of 1000 would let an attacker amplify resolution
	// work; 64 is well above the legitimate 2-13 and matches a generous
	// worst-case bound.
	clampMaxNSNamesPerDelegation = 64
)

// clampConfigBounds enforces sane upper bounds on integer fields.
// Called from validate so config-load paths (file, env, /api/config/raw)
// all see the same ceilings.
func clampConfigBounds(cfg *Config) {
	if cfg.Resolver.MaxDepth > clampMaxResolverDepth {
		cfg.Resolver.MaxDepth = clampMaxResolverDepth
	}
	if cfg.Cache.MaxEntries > clampMaxCacheEntries {
		cfg.Cache.MaxEntries = clampMaxCacheEntries
	}
	if cfg.Security.RateLimit.Rate > clampMaxRateLimitRate {
		cfg.Security.RateLimit.Rate = clampMaxRateLimitRate
	}
	if cfg.Security.RateLimit.Burst > clampMaxRateLimitBurst {
		cfg.Security.RateLimit.Burst = clampMaxRateLimitBurst
	}
	if cfg.Web.QueryLogBuffer > clampMaxQueryLogBuffer {
		cfg.Web.QueryLogBuffer = clampMaxQueryLogBuffer
	}
	if cfg.Web.TopClientsLimit > clampMaxTopClientsLimit {
		cfg.Web.TopClientsLimit = clampMaxTopClientsLimit
	}
	if cfg.Web.TopDomainsLimit > clampMaxTopDomainsLimit {
		cfg.Web.TopDomainsLimit = clampMaxTopDomainsLimit
	}
	if cfg.Server.MaxUDPWorkers > clampMaxUDPWorkers {
		cfg.Server.MaxUDPWorkers = clampMaxUDPWorkers
	}
	if cfg.Server.MaxTCPConns > clampMaxTCPConns {
		cfg.Server.MaxTCPConns = clampMaxTCPConns
	}
	if cfg.Server.MaxTCPConnsPerClient > clampMaxTCPConnsPerClient {
		cfg.Server.MaxTCPConnsPerClient = clampMaxTCPConnsPerClient
	}
	if cfg.Server.MaxDoTConnsPerClient > clampMaxDoTConnsPerClient {
		cfg.Server.MaxDoTConnsPerClient = clampMaxDoTConnsPerClient
	}
	if cfg.Resolver.MaxNSNamesPerDelegation > clampMaxNSNamesPerDelegation {
		cfg.Resolver.MaxNSNamesPerDelegation = clampMaxNSNamesPerDelegation
	}
	if cfg.Resolver.UpstreamRetries > clampMaxUpstreamRetries {
		cfg.Resolver.UpstreamRetries = clampMaxUpstreamRetries
	}
	if cfg.Resolver.MaxQueriesPerRequest > clampMaxQueriesPerRequest {
		cfg.Resolver.MaxQueriesPerRequest = clampMaxQueriesPerRequest
	}
	if cfg.Resolver.RequestTimeout > clampMaxRequestTimeout {
		cfg.Resolver.RequestTimeout = clampMaxRequestTimeout
	}
	if cfg.Resolver.MaxCNAMEDepth > clampMaxCNAMEDepth {
		cfg.Resolver.MaxCNAMEDepth = clampMaxCNAMEDepth
	}
	if cfg.Server.TCPPipelineMax > clampMaxTCPPipelineMax {
		cfg.Server.TCPPipelineMax = clampMaxTCPPipelineMax
	}
	if cfg.Resolver.UpstreamTimeout > clampMaxUpstreamTimeout {
		cfg.Resolver.UpstreamTimeout = clampMaxUpstreamTimeout
	}
	if cfg.Server.TCPIdleTimeout > clampMaxTCPIdleTimeout {
		cfg.Server.TCPIdleTimeout = clampMaxTCPIdleTimeout
	}
	if cfg.Server.TCPTimeout > clampMaxTCPTimeout {
		cfg.Server.TCPTimeout = clampMaxTCPTimeout
	}

	// Lower-bound floors. Three integer fields feed directly into
	// `make(chan struct{}, N)` calls inside the UDP/TCP/DoT server
	// constructors: MaxUDPWorkers, MaxTCPConns, TCPPipelineMax.
	//   - N < 0 → make() panics, resolver crashes at boot.
	//   - N == 0 → unbuffered channel; the spawn loop blocks forever
	//     on `sem <- struct{}{}`, so every incoming query stalls.
	// Both states are reachable by YAML typo (`max_udp_workers: -1`
	// is a common operator slip for "disable this") or by a
	// /api/config/raw PUT that planted a zero. Fall back to the
	// stock defaults rather than the lowest legal value — a
	// resolver booting with a 1-worker semaphore is barely usable
	// and the operator would not know why.
	if cfg.Server.MaxUDPWorkers <= 0 {
		cfg.Server.MaxUDPWorkers = defaultMaxUDPWorkers
	}
	if cfg.Server.MaxTCPConns <= 0 {
		cfg.Server.MaxTCPConns = defaultMaxTCPConns
	}
	if cfg.Server.TCPPipelineMax <= 0 {
		cfg.Server.TCPPipelineMax = defaultTCPPipelineMax
	}

	// Rate limiter burst floor. NewRateLimiter accepts any burst value;
	// when called with burst <= 0 the token bucket starts at
	// float64(burst) - 1 = negative tokens, and `tb.tokens >= 1` never
	// holds — every queried client is permanently denied. A YAML
	// `security.rate_limit: { enabled: true, burst: 0 }` (or `-1`)
	// effectively black-holes the resolver while logs say nothing
	// useful. Only floors when the rate limiter is actually enabled —
	// disabled rate limiters don't read burst, so leave the operator's
	// value alone for the record-keeping use case.
	if cfg.Security.RateLimit.Enabled && cfg.Security.RateLimit.Burst <= 0 {
		cfg.Security.RateLimit.Burst = defaultRateLimitBurst
	}

	// CNAME-depth floor. The resolver's CNAME chasing loop checks
	// `if cnameDepth > r.config.MaxCNAMEDepth { ...error "CNAME chain
	// too long" }`. With MaxCNAMEDepth <= 0, every domain that uses
	// CNAMEs — which is most CDN-backed traffic on the modern web
	// (www.* → CDN CNAME, every cloud SaaS, every ESP) — fails on
	// the first chase. The resolver still answers A/AAAA queries for
	// apex records, so monitoring won't show a dead resolver, just
	// "the internet is broken for CNAME-fronted services" with no
	// log line that names the cause. Reachable by YAML typo
	// (`max_cname_depth: 0` is a common slip for "no CNAMEs please")
	// or by a /api/config/raw PUT planting a negative value. Fall
	// back to the stock default rather than 1 — a 1-deep chase
	// can't resolve www.example.com → example.cdn.example.net →
	// example.cdn.example.net.akamai.net (real-world chains run 2-4
	// deep on production CDNs).
	if cfg.Resolver.MaxCNAMEDepth <= 0 {
		cfg.Resolver.MaxCNAMEDepth = defaultMaxCNAMEDepth
	}

	// Per-request query-budget floor. The resolver charges every outbound
	// query against `MaxQueriesPerRequest`; at 0 or negative the very first
	// query of every request exceeds the budget and the resolver SERVFAILs
	// every cache miss while still answering from cache — the same "looks
	// half-alive" black-hole shape as the MaxCNAMEDepth floor. A YAML typo
	// (`max_queries_per_request: 0` read as "no limit") or a hot-reload
	// planting a negative value triggers it. Fall back to the default.
	if cfg.Resolver.MaxQueriesPerRequest <= 0 {
		cfg.Resolver.MaxQueriesPerRequest = defaultMaxQueriesPerRequest
	}
	if cfg.Resolver.MaxNSNamesPerDelegation <= 0 {
		cfg.Resolver.MaxNSNamesPerDelegation = defaultMaxNSNamesPerDelegation
	}

	// Per-request deadline floor. `RequestTimeout` becomes a
	// `time.Now().Add(d)` deadline at the top of resolution; at 0 the
	// deadline is "now" and at <0 it is in the past, so every request
	// times out before its first upstream query — total outage with cache
	// still serving (same inverted-zero footgun as upstream_timeout). Floor
	// to the default rather than disable, matching the clamp family.
	if cfg.Resolver.RequestTimeout <= 0 {
		cfg.Resolver.RequestTimeout = defaultRequestTimeout
	}

	// RFC 9520 §3.2 resolution-failure cache: "Resolvers MUST cache
	// resolution failures for at least 1 second" and "MUST NOT be cached
	// for longer than 5 minutes". Zero/negative means the default.
	if cfg.Resolver.FailureCacheMinTTL <= 0 {
		cfg.Resolver.FailureCacheMinTTL = defaultFailureCacheMinTTL
	}
	if cfg.Resolver.FailureCacheMinTTL < time.Second {
		cfg.Resolver.FailureCacheMinTTL = time.Second
	}
	if cfg.Resolver.FailureCacheMinTTL > clampMaxFailureCacheTTL {
		cfg.Resolver.FailureCacheMinTTL = clampMaxFailureCacheTTL
	}
	if cfg.Resolver.FailureCacheMaxTTL <= 0 {
		cfg.Resolver.FailureCacheMaxTTL = defaultFailureCacheMaxTTL
	}
	if cfg.Resolver.FailureCacheMaxTTL > clampMaxFailureCacheTTL {
		cfg.Resolver.FailureCacheMaxTTL = clampMaxFailureCacheTTL
	}
	if cfg.Resolver.FailureCacheMaxTTL < cfg.Resolver.FailureCacheMinTTL {
		cfg.Resolver.FailureCacheMaxTTL = cfg.Resolver.FailureCacheMinTTL
	}

	// Upstream timeout floor. `r.config.UpstreamTimeout` feeds two call
	// sites: `net.DialTimeout("udp"|"tcp", addr, r.config.UpstreamTimeout)`
	// and `conn.SetDeadline(time.Now().Add(r.config.UpstreamTimeout))`.
	// The SetDeadline path is the killer at zero or negative: a deadline
	// of `time.Now().Add(0)` is "right now", a deadline of
	// `time.Now().Add(-1s)` is in the past, and either way every read/
	// write on every upstream socket returns i/o timeout instantly. The
	// resolver still answers from cache (so monitoring sees a partial
	// pulse) but every cache miss SERVFAILs and every uncached domain
	// is unreachable. Reachable via YAML typo (`upstream_timeout: 0`
	// reads like "no timeout — wait forever" which is the OPPOSITE of
	// what the value does at `SetDeadline`) or by a /api/config/raw PUT
	// that planted a negative duration. The dial path with `timeout: 0`
	// actually behaves "no timeout" per net.Dialer semantics — so the
	// zero value is a footgun precisely because the two call sites
	// interpret it inversely. Fall back to the constructor default
	// rather than 1ns; an operator booting with a 1ns upstream timeout
	// would experience the same outage with no useful pointer.
	if cfg.Resolver.UpstreamTimeout <= 0 {
		cfg.Resolver.UpstreamTimeout = defaultUpstreamTimeout
	}

	// TCP server timeout floor. `cfg.Server.TCPTimeout` is passed
	// directly to `NewTCPServer(..., timeout, ...)` which stashes it
	// in the struct and uses it on the initial `conn.SetDeadline
	// (time.Now().Add(s.timeout))` at server/tcp.go:114 — the deadline
	// applied BEFORE the server reads the 2-byte length prefix. With
	// timeout == 0 the deadline is "now" and every read fails before
	// the prefix arrives; with timeout < 0 the deadline is in the past
	// and the failure is the same. The DoT server uses the same value
	// for its own TLS read deadline. Effect: every TCP DNS query
	// SERVFAILs (or RST-closes, depending on how the client times its
	// reads), DoT is similarly dead, BUT UDP keeps working — so a
	// monitoring smoke test that uses `dig` (defaults to UDP) sees a
	// healthy resolver while DoT clients, large-response clients, and
	// any TCP fallback (RFC 7766) all fail. Notable because TCP DNS is
	// where the recent privacy/RFC traffic lives (RFC 7858 DoT, RFC
	// 8484 DoH falling back to TCP at the underlying layer for very
	// large answers), so an operator running a privacy-focused
	// resolver gets "the new stuff is broken but the classic UDP
	// queries work" with no obvious cause. Reachable via YAML typo or
	// /api/config/raw PUT — `tcp_timeout: 0` reads as "no timeout —
	// allow long-poll clients" but means the opposite. Fall back to
	// constructor default 5s, matching `config/defaults.go`.
	if cfg.Server.TCPTimeout <= 0 {
		cfg.Server.TCPTimeout = defaultTCPTimeout
	}

	// RRL responses-per-second floor. NewRRL stashes the value as
	// `r.responsesPerSecond` and the AllowResponse hot path uses it
	// at two sites: the first-seen-key initialiser at security/rrl.go:98
	// (`tokens: r.responsesPerSecond - 1`) and the refill at line 105
	// (`entry.tokens += elapsed * r.responsesPerSecond`). With the
	// value at 0: first response per key returns RRLAllow (the early
	// return at line 101 bypasses the token check), but every
	// subsequent response on that key has `tokens = -1` and refills
	// at `elapsed * 0 = 0` — the bucket can never recover, every
	// future response is RRLDrop or RRLSlip. The resolver completes
	// resolution but silently drops the answer on the way out, so
	// the client sees a timeout / no response with no error code,
	// the upstream metrics show successful queries, and only the
	// RRL drop counter rises — which an operator who set
	// `responses_per_second: 0` may not realise is the cause. With
	// a negative value the bucket starts even further underwater
	// and the same outcome holds. Same exposure shape as the
	// rate-limit burst floor (v0.8.19) but on the response side.
	// Only floors when the limiter is actually enabled — disabled
	// RRL doesn't construct the limiter so the value is unread.
	if cfg.Security.RRL.Enabled && cfg.Security.RRL.ResponsesPerSecond <= 0 {
		cfg.Security.RRL.ResponsesPerSecond = defaultRRLResponsesPerSecond
	}
}

// Default values used by the lower-bound clamp. Match the constructor
// defaults in config/defaults.go so an operator who omitted the keys
// entirely gets the same behaviour as one who set them to a sentinel
// "fall back" value like -1 or 0.
const (
	defaultMaxUDPWorkers           = 10000
	defaultMaxTCPConns             = 256
	defaultTCPPipelineMax          = 100
	defaultRateLimitBurst          = 100
	defaultMaxCNAMEDepth           = 10
	defaultUpstreamTimeout         = 2 * time.Second
	defaultTCPTimeout              = 10 * time.Second
	defaultRRLResponsesPerSecond   = 5.0
	defaultMaxQueriesPerRequest    = 200
	defaultRequestTimeout          = 20 * time.Second
	defaultFailureCacheMinTTL      = 5 * time.Second
	defaultFailureCacheMaxTTL      = 5 * time.Minute
	defaultMaxNSNamesPerDelegation = 13
)

func validate(cfg *Config) error {
	clampConfigBounds(cfg)
	if cfg.Resolver.MaxDepth <= 0 {
		return fmt.Errorf("resolver.max_depth must be > 0")
	}
	if cfg.Cache.MinTTL > cfg.Cache.MaxTTL {
		return fmt.Errorf("cache.min_ttl (%d) must be <= cache.max_ttl (%d)", cfg.Cache.MinTTL, cfg.Cache.MaxTTL)
	}
	if cfg.Security.RateLimit.Enabled && cfg.Security.RateLimit.Rate <= 0 {
		return fmt.Errorf("security.rate_limit.rate must be > 0")
	}
	if cfg.Server.DoTEnabled && !(cfg.Web.Enabled && cfg.Web.AutoTLS) {
		if cfg.Server.TLSCertFile == "" || cfg.Server.TLSKeyFile == "" {
			return fmt.Errorf("server.dot_enabled=true requires server.tls_cert_file and server.tls_key_file (or web.auto_tls)")
		}
	}
	if cfg.Web.AutoTLS {
		if cfg.Web.AutoTLSDomain == "" {
			return fmt.Errorf("web.auto_tls=true requires web.auto_tls_domain")
		}
		// auto_tls implies tls_enabled
		cfg.Web.TLSEnabled = true
	}
	if cfg.Web.TLSEnabled && !cfg.Web.AutoTLS {
		if cfg.Web.TLSCertFile == "" || cfg.Web.TLSKeyFile == "" {
			return fmt.Errorf("web.tls_enabled=true requires web.tls_cert_file and web.tls_key_file (or use web.auto_tls)")
		}
	}
	if cfg.Web.DoH3Enabled {
		if !cfg.Web.Enabled {
			return fmt.Errorf("web.doh3_enabled=true requires web.enabled=true")
		}
		// Cert/key presence for manual TLS is already enforced by the
		// tls_enabled check above.
		if !cfg.Web.TLSEnabled {
			return fmt.Errorf("web.doh3_enabled=true requires web.tls_enabled=true")
		}
	}
	if cfg.Web.AlertErrorThreshold <= 0 {
		return fmt.Errorf("web.alert_error_threshold_pct must be > 0")
	}
	if cfg.Web.AlertLatencyMs <= 0 {
		return fmt.Errorf("web.alert_latency_threshold_ms must be > 0")
	}
	if cfg.Cluster.Enabled {
		switch cfg.Cluster.Role {
		case "", "standalone", "master", "secondary":
		default:
			return fmt.Errorf("cluster.role must be one of standalone|master|secondary")
		}
		switch cfg.Cluster.Sync.Mode {
		case "", "off", "manual_push", "auto_push":
		default:
			return fmt.Errorf("cluster.sync.mode must be one of off|manual_push|auto_push")
		}
		for _, p := range cfg.Cluster.Peers {
			if p.Enabled && strings.TrimSpace(p.APIBase) == "" {
				return fmt.Errorf("cluster.peers.%s.api_base must be set when peer is enabled", p.Name)
			}
		}
	}
	return nil
}

func parseBool(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	return s == "true" || s == "yes" || s == "1"
}

func parseCSVList(s string) []string {
	var result []string
	for _, item := range strings.Split(s, ",") {
		item = strings.TrimSpace(item)
		if item != "" {
			result = append(result, item)
		}
	}
	return result
}

// parseBlocklistEntries parses a pipe-separated list of "url|format" pairs
// separated by commas: "url1|format1,url2|format2".
func parseBlocklistEntries(s string) []BlocklistEntry {
	var result []BlocklistEntry
	for _, item := range strings.Split(s, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		parts := strings.SplitN(item, "|", 2)
		if len(parts) == 2 {
			result = append(result, BlocklistEntry{
				URL:    strings.TrimSpace(parts[0]),
				Format: strings.TrimSpace(parts[1]),
			})
		}
	}
	return result
}

// parseACLZones extracts per-zone ACL configs from the flat YAML key map.
// Expected keys: "access_control.zones.<zone>.allow" and "access_control.zones.<zone>.deny"
func parseACLZones(values map[string]string) []ACLZoneConfig {
	zones := make(map[string]*ACLZoneConfig)
	const prefix = "access_control.zones."
	for key, val := range values {
		if !strings.HasPrefix(key, prefix) {
			continue
		}
		rest := key[len(prefix):]
		// rest = "<zone>.allow" or "<zone>.deny"
		dotIdx := strings.LastIndex(rest, ".")
		if dotIdx < 0 {
			continue
		}
		zoneName := rest[:dotIdx]
		field := rest[dotIdx+1:]

		zc, ok := zones[zoneName]
		if !ok {
			zc = &ACLZoneConfig{Zone: zoneName}
			zones[zoneName] = zc
		}
		switch field {
		case "allow":
			if val != "" {
				zc.Allow = parseCSVList(val)
			}
		case "deny":
			if val != "" {
				zc.Deny = parseCSVList(val)
			}
		}
	}

	var result []ACLZoneConfig
	for _, zc := range zones {
		if len(zc.Allow) > 0 || len(zc.Deny) > 0 {
			result = append(result, *zc)
		}
	}
	return result
}

// parseLocalZones extracts local zone configs from the flat YAML key map.
// Expected keys: "local_zones.<zonename>.type" and "local_zones.<zonename>.data"
// The data value is a comma-separated list of record strings.
func parseLocalZones(values map[string]string) []LocalZoneConfig {
	// Collect zone names from keys like "local_zones.localhost.type"
	zones := make(map[string]*LocalZoneConfig)
	const prefix = "local_zones."
	for key, val := range values {
		if !strings.HasPrefix(key, prefix) {
			continue
		}
		rest := key[len(prefix):]
		// rest = "<zonename>.type" or "<zonename>.data"
		dotIdx := strings.LastIndex(rest, ".")
		if dotIdx < 0 {
			continue
		}
		zoneName := rest[:dotIdx]
		field := rest[dotIdx+1:]

		zc, ok := zones[zoneName]
		if !ok {
			zc = &LocalZoneConfig{Name: zoneName}
			zones[zoneName] = zc
		}
		switch field {
		case "type":
			zc.Type = val
		case "data":
			if val != "" {
				for _, item := range strings.Split(val, ",") {
					item = strings.TrimSpace(item)
					if item != "" {
						zc.Data = append(zc.Data, item)
					}
				}
			}
		case "zone_file":
			zc.ZoneFile = strings.TrimSpace(val)
		}
	}

	var result []LocalZoneConfig
	for _, zc := range zones {
		if zc.Type != "" {
			result = append(result, *zc)
		}
	}
	return result
}

// parseForwardZones extracts forward zone configs from the flat YAML key map.
// Expected keys: "forward_zones.<zonename>.addrs" (comma-separated IPs).
func parseForwardZones(values map[string]string) []ForwardZoneConfig {
	return parseZoneAddrs(values, "forward_zones.")
}

// parseStubZones extracts stub zone configs from the flat YAML key map.
// Expected keys: "stub_zones.<zonename>.addrs" (comma-separated IPs).
func parseStubZones(values map[string]string) []StubZoneConfig {
	zones := parseZoneAddrs(values, "stub_zones.")
	result := make([]StubZoneConfig, len(zones))
	for i, z := range zones {
		// Field-by-field rather than a conversion: ForwardZoneConfig grew
		// TLS fields that a stub zone has no use for. A stub drives
		// iterative resolution against whatever authoritative servers the
		// delegation names, and those do not speak DoT — there is no single
		// operator-chosen endpoint to authenticate.
		result[i] = StubZoneConfig{Name: z.Name, Addrs: z.Addrs}
	}
	return result
}

// parseZoneAddrs is a helper that extracts zone name + addrs from keys with
// the given prefix (e.g. "forward_zones." or "stub_zones.").
func parseZoneAddrs(values map[string]string, prefix string) []ForwardZoneConfig {
	zones := make(map[string]*ForwardZoneConfig)
	for key, val := range values {
		if !strings.HasPrefix(key, prefix) {
			continue
		}
		rest := key[len(prefix):]
		// rest = "<zonename>.addrs" or just "<zonename>"
		dotIdx := strings.LastIndex(rest, ".")
		if dotIdx < 0 {
			continue
		}
		zoneName := rest[:dotIdx]
		field := rest[dotIdx+1:]

		switch field {
		case "addrs", "tls", "tls_auth_name", "tls_pins":
		default:
			continue
		}

		zc, ok := zones[zoneName]
		if !ok {
			zc = &ForwardZoneConfig{Name: zoneName}
			zones[zoneName] = zc
		}

		switch field {
		case "addrs":
			if val != "" {
				for _, item := range strings.Split(val, ",") {
					item = strings.TrimSpace(item)
					if item != "" {
						zc.Addrs = append(zc.Addrs, item)
					}
				}
			}
		case "tls":
			// RFC 7858 upstream transport. Only meaningful for forward
			// zones; a stub zone drives iterative resolution against
			// arbitrary authoritative servers, which do not speak DoT.
			zc.TLS = parseBool(val)
		case "tls_auth_name":
			zc.TLSAuthName = strings.TrimSpace(val)
		case "tls_pins":
			for _, item := range strings.Split(val, ",") {
				if item = strings.TrimSpace(item); item != "" {
					zc.TLSPins = append(zc.TLSPins, item)
				}
			}
		}
	}

	var result []ForwardZoneConfig
	for _, zc := range zones {
		if len(zc.Addrs) > 0 {
			result = append(result, *zc)
		}
	}
	return result
}

// parseClusterPeers extracts peer configs from keys:
// "cluster.peers.<name>.api_base", ".api_token", ".enabled", ".sync_fields".
func parseClusterPeers(values map[string]string) []ClusterPeerConfig {
	const prefix = "cluster.peers."

	type peerBuild struct {
		cfg ClusterPeerConfig
	}
	peers := make(map[string]*peerBuild)

	for key, val := range values {
		if !strings.HasPrefix(key, prefix) {
			continue
		}
		rest := key[len(prefix):]
		dotIdx := strings.LastIndex(rest, ".")
		if dotIdx < 0 {
			continue
		}
		name := rest[:dotIdx]
		field := rest[dotIdx+1:]
		if name == "" {
			continue
		}

		p, ok := peers[name]
		if !ok {
			p = &peerBuild{
				cfg: ClusterPeerConfig{
					Name:    name,
					Enabled: true,
				},
			}
			peers[name] = p
		}

		switch field {
		case "enabled":
			p.cfg.Enabled = parseBool(val)
		case "api_base":
			p.cfg.APIBase = strings.TrimSpace(val)
		case "api_token":
			p.cfg.APIToken = val
		case "sync_fields":
			if val != "" {
				p.cfg.SyncFields = parseCSVList(val)
			}
		}
	}

	names := make([]string, 0, len(peers))
	for name := range peers {
		names = append(names, name)
	}
	sort.Strings(names)

	result := make([]ClusterPeerConfig, 0, len(names))
	for _, name := range names {
		p := peers[name].cfg
		if p.APIBase == "" && p.APIToken == "" && len(p.SyncFields) == 0 {
			continue
		}
		result = append(result, p)
	}
	return result
}

// parseSecondaryZones extracts secondary zone configs from the flat YAML key
// map. Expected keys: "secondary_zones.<zonename>.<field>" where field is one
// of primary, tls, tls_auth_name, tsig_key_name, tsig_secret, tsig_algorithm.
func parseSecondaryZones(values map[string]string) []SecondaryZoneConfig {
	return parseTransferZones(values, "secondary_zones.")
}

// parseCatalogZones extracts catalog zone configs (RFC 9432). The key shape is
// identical to a secondary zone's — a catalog IS a zone transferred the same
// way; the difference is entirely in what is done with the contents.
func parseCatalogZones(values map[string]string) []CatalogZoneConfig {
	zones := parseTransferZones(values, "catalog_zones.")
	out := make([]CatalogZoneConfig, len(zones))
	for i, z := range zones {
		out[i] = CatalogZoneConfig(z)
	}
	return out
}

func parseTransferZones(values map[string]string, prefix string) []SecondaryZoneConfig {
	zones := make(map[string]*SecondaryZoneConfig)

	for key, val := range values {
		if !strings.HasPrefix(key, prefix) {
			continue
		}
		rest := key[len(prefix):]
		dotIdx := strings.LastIndex(rest, ".")
		if dotIdx < 0 {
			continue
		}
		zoneName, field := rest[:dotIdx], rest[dotIdx+1:]
		val = strings.TrimSpace(val)

		zc, ok := zones[zoneName]
		if !ok {
			zc = &SecondaryZoneConfig{Name: zoneName}
			zones[zoneName] = zc
		}
		switch field {
		case "primary":
			zc.Primary = val
		case "tls":
			zc.TLS = parseBool(val)
		case "tls_auth_name":
			zc.TLSAuthName = val
		case "tsig_key_name":
			zc.TSIGKeyName = val
		case "tsig_secret":
			zc.TSIGSecret = val
		case "tsig_algorithm":
			zc.TSIGAlgorithm = val
		}
	}

	result := make([]SecondaryZoneConfig, 0, len(zones))
	for _, zc := range zones {
		if zc.Primary != "" {
			result = append(result, *zc)
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Name < result[j].Name })
	return result
}
