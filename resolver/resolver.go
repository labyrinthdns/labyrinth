package resolver

import (
	"context"
	cryptorand "crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/rand/v2"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/labyrinthdns/labyrinth/cache"
	"github.com/labyrinthdns/labyrinth/dns"
	"github.com/labyrinthdns/labyrinth/dnssec"
	"github.com/labyrinthdns/labyrinth/metrics"
	"github.com/labyrinthdns/labyrinth/security"
)

// ResolverConfig holds configuration for the recursive resolver.
type ResolverConfig struct {
	MaxDepth        int
	MaxCNAMEDepth   int
	UpstreamTimeout time.Duration
	UpstreamRetries int
	// MaxQueriesPerRequest caps total outbound queries per client request
	// (NXNS / runaway-referral backstop). <= 0 means unlimited.
	MaxQueriesPerRequest int
	// RequestTimeout is the wall-clock deadline for one client request.
	// <= 0 means no deadline.
	RequestTimeout time.Duration
	// FailureCacheMinTTL / FailureCacheMaxTTL bound the RFC 9520 §3.2
	// resolution-failure cache: a failure is held FailureCacheMinTTL at
	// first and twice as long each time it recurs, up to
	// FailureCacheMaxTTL (capped at 5 minutes). <= 0 means 5s / 5m.
	FailureCacheMinTTL time.Duration
	FailureCacheMaxTTL time.Duration
	QMinEnabled        bool
	Caps0x20Enabled    bool // DNS 0x20 case randomization (RFC 5452)
	PreferIPv4         bool
	DNSSECEnabled      bool
	// UpstreamPort overrides the DNS port for upstream queries (default "53").
	// Used for testing with mock DNS servers.
	UpstreamPort string
	// DNS64Enabled enables DNS64 synthesis (RFC 6147).
	DNS64Enabled bool
	// DNS64Prefix is the IPv6 prefix used for DNS64 synthesis (must be /96).
	DNS64Prefix net.IPNet
	// ECSEnabled enables forwarding of EDNS Client Subnet options.
	ECSEnabled bool
	// ECSMaxPrefix is the maximum source prefix length for ECS (default 24).
	ECSMaxPrefix int
	// FallbackResolvers is a list of backup recursive DNS servers (e.g. 8.8.8.8, 1.1.1.1).
	// On primary SERVFAIL (including DNSSEC bogus) or upstream error, the list is
	// shuffled and tried in order until one returns NOERROR or NXDOMAIN.
	FallbackResolvers []string
	// FallbackDebug enables JSONL writes to FallbackLogPath for each
	// public-resolver fallback engagement (reason + recovered).
	FallbackDebug bool
	// FallbackLogPath is the destination for fallback debug JSONL.
	// Used only when FallbackDebug is true; empty disables the file.
	FallbackLogPath string
	// UpstreamUDPBufferSize is the EDNS0 UDP payload size advertised in
	// outgoing OPT records. RFC 9018 / DNS Flag Day 2020 recommends 1232
	// to avoid IP fragmentation, which closes the off-path fragment-
	// injection cache-poisoning vector. 0 means "use the safe default".
	UpstreamUDPBufferSize int
	// MaxNSNamesPerDelegation caps how many NS hostnames the resolver will
	// accept from a single delegation response. Default 13 matches BIND's
	// effective cap; 0 or negative means unlimited.
	MaxNSNamesPerDelegation int
}

// ResolveResult holds the outcome of a recursive resolution.
type ResolveResult struct {
	Answers      []dns.ResourceRecord
	Authority    []dns.ResourceRecord
	Additional   []dns.ResourceRecord
	RCODE        uint8
	DNSSECStatus string // "secure", "insecure", "bogus", ""
	// DNSSECReason carries a stable token classifying the cause when
	// DNSSECStatus is "bogus" or "insecure" due to a specific RFC condition.
	// The server uses it to pick a granular RFC 8914 EDE info code
	// (signature-expired → 7, dnskey-missing → 9, etc.) instead of always
	// emitting the generic EDE 6. Empty string when no specific cause is
	// recorded. See dnssec.FailureReason.
	DNSSECReason string
	// Synthesized marks a result that was locally constructed from cached
	// DNSSEC proofs (DNS64 AAAA synthesis) rather than fetched from an
	// authoritative server. The server uses this flag to attach RFC 8914
	// §4.29 EDE code 29 ("Synthesized") so downstream clients know the
	// answer was materialised locally, not an authoritative response.
	Synthesized bool

	// FailureReason carries a stable token classifying a NON-DNSSEC
	// failure (RCODE=SERVFAIL paths that have nothing to do with crypto).
	// Currently used to surface "no-reachable-authority" when every NS in
	// the delegation refused or was unreachable — the server maps it to
	// EDE info code 22 (RFC 8914 §4.22) so clients and operators can tell
	// "your resolver is broken" from "the auth chain itself is broken
	// upstream of us, retry won't help". Empty when no specific cause.
	FailureReason string
	// FromFailureCache marks this result as a replay from the RFC 9520
	// resolution-failure cache rather than a fresh upstream attempt.
	// The server uses the flag to attach RFC 8914 §4.13 EDE info code
	// 13 ("Cached Error") alongside whatever EDE the original failure
	// reason mapped to, so downstream operators can tell a cache replay
	// from a live fresh failure without having to track query timing.
	FromFailureCache bool
	// Attempts lists the authoritative exchanges that failed while the
	// request was resolved ("zone@ip: outcome", at most maxAttemptLog), so
	// the fallback log says why the primary resolution gave up.
	Attempts []string
	Error    error // underlying error if resolution failed

	// UpstreamECS is the EDNS Client Subnet option that the authoritative
	// (or forward) server included in its response, if any. The SCOPE
	// PREFIX-LENGTH field (RFC 7871 §6) determines the cache key shape: a
	// scope of 0 means the answer is global and can be shared across all
	// clients; a non-zero scope means the answer is subnet-specific and
	// must be cached under the matching ECS-keyed entry. Nil when the
	// upstream did not include ECS in its response.
	UpstreamECS *dns.ECSOption
}

// Resolver implements recursive DNS resolution.
type Resolver struct {
	cache       *cache.Cache
	rootServers []NameServer
	config      ResolverConfig
	metrics     *metrics.Metrics
	logger      *slog.Logger
	ready       atomic.Bool
	inflight    *inflight
	// dnssecValidator is set by EnableDNSSEC, at startup before the DNS
	// servers run, but nothing stops a later call from racing the request
	// handlers. A plain *dnssec.Validator publish would be a data race
	// on every query path that does `r.dnssecValidator != nil` followed
	// by `r.dnssecValidator.X()` — the two reads could observe a torn
	// half-published pointer on weak-ordering architectures. atomic.Pointer
	// publishes the validator atomically; readers Load() once and use
	// the snapshot, never re-reading the field mid-use.
	dnssecValidator atomic.Pointer[dnssec.Validator]
	// localZones is behind an atomic.Pointer because it is no longer set
	// only at startup: the secondary-zone manager republishes the table
	// after every successful transfer, while the query path reads it on
	// every request. A plain field would be a data race, and the value it
	// guards decides whether a query is answered locally at all.
	localZones   atomic.Pointer[LocalZoneTable]
	forwardTable *ForwardTable
	infraCache   *InfraCache
	// outboundClientCookie is the 8-byte stable client cookie this
	// resolver presents to every authoritative we query (RFC 7873 §5.4).
	// Sent in the EDNS COOKIE option; auths that support cookies echo it
	// back as the first 8 bytes of their reply's COOKIE option. We refuse
	// any response whose echoed client cookie does not match — that
	// mismatch is a positive signal of off-path forgery (the spoofer
	// could not have guessed the random cookie). Randomised once at
	// startup so the value is unpredictable to off-path attackers while
	// stable enough across queries for auths to recognise us as the same
	// originator (the SHOULD in §5.4 around RTT- and identity-stable
	// cookies for friendly upstream behaviour). Length 0 disables.
	outboundClientCookie []byte
	// serverCookieCache stores the most recent server cookie observed
	// per upstream IP (RFC 7873 §5.3). Pre-emptively included on
	// subsequent queries so the BADCOOKIE round-trip — already handled
	// by the §5.4 retry path in queryUpstreamOnceECS — is paid at most
	// once per server rather than once per query. nil-safe; callers
	// that have no cache (test paths, RNG-disabled resolver) still
	// behave correctly via the cache's nil receivers.
	serverCookieCache *serverCookieCache
	// failureCache stores recent resolution failures (RFC 9520) so a
	// downstream client retry storm against a broken auth chain is
	// absorbed by the resolver instead of being forwarded to the
	// already-broken upstream. The 5-second default TTL matches the
	// upper bound the RFC sets, balancing "long enough to absorb a
	// retry burst" against "short enough that transient failures
	// recover quickly". Only no-answer outcomes (SERVFAIL with no
	// authority/answer to cache positively) land here; DNSSEC bogus
	// and authoritative NXDOMAIN/NODATA stay in the normal answer
	// cache because they carry their own authenticated denial proof.
	failureCache *failureCache
	// bogusRetries remembers names whose Bogus verdict survived asking other
	// servers, so a zone that is really broken does not cost the retries on
	// every query (see retryBogus).
	bogusRetries *failureCache
	// chainSources remembers which server last answered a DS or DNSKEY query,
	// so that a retry can ask another one (see retryBogus).
	chainSources   map[chainQuery]string
	chainSourcesMu sync.Mutex
	// errorReporter drives RFC 9567 outbound error reporting, or is nil
	// when the operator has not opted in (the default). Behind an
	// atomic.Pointer because SetErrorReporting is reachable from the
	// config hot-reload path while the query path reads it on every
	// validation failure.
	errorReporter atomic.Pointer[errorReporter]
	// tcpPool holds idle upstream TCP connections for reuse (RFC 7766
	// §6.2.1). Nil-safe: a resolver constructed without one falls back to
	// dial-per-query.
	tcpPool     *tcpConnPool
	fallbackLog *fallbackFileLog
	// noEDNSServers remembers upstream IPs whose EDNS FORMERR was
	// confirmed by a second query, so they are queried without OPT
	// instead of paying the confirmation round-trip on every query.
	noEDNSServers *noEDNSCache
	// noCapsServers remembers upstream IPs that rewrite the question case,
	// so they are queried without 0x20 (see sendQuery).
	noCapsServers *noEDNSCache
	// noCookieServers remembers upstream IPs that answer FORMERR to a
	// query carrying a COOKIE option, so they are queried without one
	// (see retryWithoutCookie).
	noCookieServers *noEDNSCache
	// noServerCookieServers remembers upstream IPs that reject their own
	// server cookie when it comes back on a later query (live: the
	// stabletransit.com / hostingmatrix.net NS bind it to the source
	// port), so they get the client cookie only (see queryUpstreamOnceECS).
	noServerCookieServers *noEDNSCache
	// capsTimeoutSuspects remembers upstream IPs whose lowercase retry
	// succeeded once after a 0x20 query timed out; a second time moves
	// them to noCapsServers (see noteCapsTimeoutRecovery).
	capsTimeoutSuspects *noEDNSCache
}

// SetForwardTable configures forward and stub zones for the resolver.
func (r *Resolver) SetForwardTable(ft *ForwardTable) {
	r.forwardTable = ft
}

// NewResolver creates a new recursive resolver.
func NewResolver(c *cache.Cache, cfg ResolverConfig, m *metrics.Metrics, logger *slog.Logger) *Resolver {
	r := &Resolver{
		cache:       c,
		rootServers: RootServers,
		config:      cfg,
		metrics:     m,
		logger:      logger,
		inflight:    newInflight(),
		infraCache:  NewInfraCache(),
		tcpPool:     newTCPConnPool(),
	}
	// Stable per-resolver outbound client cookie (RFC 7873 §5.4). We
	// generate 8 random bytes from the OS RNG, which never returns an error
	// (crypto/rand aborts the program instead, since Go 1.24).
	cookie := make([]byte, 8)
	cryptorand.Read(cookie)
	r.outboundClientCookie = cookie
	// Per-upstream server-cookie cache (RFC 7873 §5.3). Capacity 1024
	// is the typical authoritative-IP footprint a recursive resolver
	// touches in a busy hour; ttl 1h matches the cookie validity window
	// in RFC 9018 §4.3 so cached entries cannot survive a server-secret
	// rotation indefinitely.
	r.serverCookieCache = newServerCookieCache(1024, time.Hour)
	// RFC 9520 resolution-failure cache. Capacity 4096 covers the
	// usual long-tail of broken delegations a busy resolver
	// encounters in a given hour. A failure is held 5s at first and
	// backs off to 5 minutes while it persists (§3.2).
	failMin, failMax := cfg.FailureCacheMinTTL, cfg.FailureCacheMaxTTL
	if failMin <= 0 {
		failMin = 5 * time.Second
	}
	if failMax <= 0 {
		failMax = failureCacheMaxTTL
	}
	r.failureCache = newFailureCacheBackoff(4096, failMin, failMax)
	r.bogusRetries = newFailureCacheBackoff(4096, bogusRetryPause, bogusRetryPause)
	// EDNS-intolerant upstreams. 15 minutes lets a server that fixes its
	// EDNS handling get EDNS (and DNSSEC) back without a restart.
	r.noEDNSServers = newNoEDNSCache(1024, 15*time.Minute)
	// Same shape for servers that do not echo 0x20 case.
	r.noCapsServers = newNoEDNSCache(1024, 15*time.Minute)
	// And for servers that reject the COOKIE option.
	r.noCookieServers = newNoEDNSCache(1024, 15*time.Minute)
	// And for servers that reject their own server cookie on a later query.
	r.noServerCookieServers = newNoEDNSCache(1024, 15*time.Minute)
	r.capsTimeoutSuspects = newNoEDNSCache(1024, 15*time.Minute)
	if cfg.FallbackDebug {
		r.fallbackLog = newFallbackFileLog(cfg.FallbackLogPath)
	}
	return r
}

// InfraCache returns the resolver's infrastructure cache for external use.
func (r *Resolver) InfraCache() *InfraCache {
	return r.infraCache
}

// IsReady returns whether the resolver has completed root hint priming.
func (r *Resolver) IsReady() bool {
	return r.ready.Load()
}

// PrimeRootHints queries a root server for . NS to refresh root data.
func (r *Resolver) PrimeRootHints() error {
	for attempt := 0; attempt < 3; attempt++ {
		idx := rand.IntN(len(r.rootServers))
		ns := r.rootServers[idx]

		response, err := r.queryUpstream(ns.IPv4, ".", dns.TypeNS, dns.ClassIN)
		if err != nil {
			r.logger.Warn("root priming attempt failed", "ns", ns.Name, "error", err, "attempt", attempt+1)
			retryDelay := 5 * time.Second
			if r.config.UpstreamTimeout < time.Second {
				retryDelay = r.config.UpstreamTimeout // use short delay in tests
			}
			time.Sleep(retryDelay)
			continue
		}

		// Cache the root NS records
		if len(response.Answers) > 0 {
			r.cache.Store(".", dns.TypeNS, dns.ClassIN, response.Answers, response.Authority)
		}
		r.ready.Store(true)
		r.logger.Info("root hints primed", "ns", ns.Name)
		return nil
	}

	// Even if priming fails, mark as ready so the resolver can still function
	r.ready.Store(true)
	return errors.New("root hint priming failed after 3 attempts")
}

// MinRootRefreshInterval is the floor StartRootRefresh applies. The
// loop calls time.NewTicker(interval) which panics on a non-positive
// value; a YAML resolver.root_hints_refresh: 0 (or a misconfigured
// /api/config/raw PUT) would crash the resolver at boot. RFC 8109
// recommends ~25 hours (just over a day); 1 minute is well below any
// legitimate operator setting and just above the panic threshold.
const MinRootRefreshInterval = time.Minute

// rootRefreshFloor is MinRootRefreshInterval outside tests.
var rootRefreshFloor = MinRootRefreshInterval

// StartRootRefresh runs a background goroutine that re-primes root hints
// at the given interval (RFC 8109). Call this after the initial PrimeRootHints.
// Floors interval at MinRootRefreshInterval so a bad config never crashes the
// refresher.
func (r *Resolver) StartRootRefresh(ctx context.Context, interval time.Duration) {
	if interval < rootRefreshFloor {
		interval = rootRefreshFloor
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := r.PrimeRootHints(); err != nil {
				r.logger.Warn("root hints refresh failed", "error", err)
			} else {
				r.PrimeCommonTLDs()
				r.logger.Debug("root hints refreshed")
			}
		}
	}
}

// EnableDNSSEC creates the DNSSEC validator, allowing the resolver to
// validate signed responses. Call this before the resolver serves queries:
// what it resolves earlier is cached unvalidated.
func (r *Resolver) EnableDNSSEC(logger *slog.Logger) {
	v := dnssec.NewValidator(r, logger)
	v.SetOperatorZones(func(name string) bool {
		fz := r.forwardTable.Match(name)
		return fz != nil && fz.Name != "" // a root stub is still the public tree
	})
	r.dnssecValidator.Store(v)
}

// SetDNSSECAllowSHA1 toggles acceptance of weak SHA1-based DNSSEC primitives
// (RSASHA1 RRSIGs and SHA1 DS digests) on the active validator. Default is
// false, matching modern resolver behavior. No-op if DNSSEC is not enabled.
func (r *Resolver) SetDNSSECAllowSHA1(allow bool) {
	v := r.dnssecValidator.Load()
	if v == nil {
		return
	}
	v.AllowSHA1(allow)
}

// SetDNSSECNegativeTrustAnchors installs the operator-configured
// RFC 7646 NTA list onto the active validator. Each entry is
// "<zone>|<RFC3339-expiry>|<reason>". Returns the list of entries that
// failed to parse (caller logs them); the validator still receives the
// entries that did parse. No-op if DNSSEC is not enabled.
func (r *Resolver) SetDNSSECNegativeTrustAnchors(entries []string) []string {
	v := r.dnssecValidator.Load()
	if v == nil {
		return nil
	}
	store, failed := dnssec.LoadNTAStoreFromStrings(entries)
	v.SetNTAStore(store)
	return failed
}

// DNSSECValidator exposes the active DNSSEC validator (or nil if DNSSEC
// is disabled). Used by the observability layer to surface validator
// counters (e.g. NTAMatches) through the metrics endpoint.
func (r *Resolver) DNSSECValidator() *dnssec.Validator {
	return r.dnssecValidator.Load()
}

// DNS64Prefix reports the DNS64 synthesis prefix and whether DNS64 is
// enabled. The server's private-address filter uses it to judge synthesised
// AAAA records by the IPv4 address they embed.
func (r *Resolver) DNS64Prefix() (net.IPNet, bool) {
	return r.config.DNS64Prefix, r.config.DNS64Enabled
}

// QueryDNSSEC fetches a DNS record for DNSSEC chain validation. It satisfies
// the dnssec.Querier interface used by the validator to fetch DNSKEY and DS
// records.
//
// The previous implementation only sent a single query to a random root
// server, which works only for ".", root-zone DNSKEY, and TLD DS records.
// For any deeper zone the root server returns a referral, not the requested
// records, so the validator could never assemble a chain past the TLD and
// fell back to Indeterminate for almost every signed zone.
//
// This implementation does proper iterative resolution from the roots,
// reusing the standard resolver pipeline but bypassing the resolver's own
// DNSSEC validator on the result. The validator is bypassed because this
// method is called from within the validator itself — running it again
// would recurse infinitely. The validator performs its own signature
// verification on the records this method returns, which is the only
// correctness guarantee that matters.
func (r *Resolver) QueryDNSSEC(name string, qtype uint16, qclass uint16) (*dns.Message, error) {
	return r.queryDNSSEC(name, qtype, qclass, nil)
}

// queryDNSSEC is QueryDNSSEC that, given a non-nil avoid set, asks none of those
// servers and ignores cached records below the TLD, which may come from them.
func (r *Resolver) queryDNSSEC(name string, qtype uint16, qclass uint16, avoid map[string]struct{}) (*dns.Message, error) {
	normalized := strings.ToLower(strings.TrimSuffix(name, "."))
	useCache := avoid == nil || !strings.Contains(normalized, ".")

	// Cache check first. DNSKEY/DS records are large; chain validation
	// otherwise re-fetches them for every signed answer.
	//
	// TypeDS negatives signed by the child itself are poison: they come from
	// asking the child for its own DS (closest-seed bug / island NODATA) and
	// must not short-circuit the parent-side denial fetch.
	if entry, ok := r.cache.Get(normalized, qtype, qclass); ok && useCache {
		if qtype == dns.TypeDS && len(entry.Records) == 0 && dsDenialSignedByChild(normalized, entry.Authority) {
			r.logger.Debug("ignoring child-signed DS denial in cache", "name", normalized)
		} else {
			return &dns.Message{
				Header: dns.Header{
					Flags: dns.NewFlagBuilder().SetQR(true).SetRA(true).
						SetRCODE(entry.RCODE).Build(),
				},
				Questions: []dns.Question{{Name: normalized, Type: qtype, Class: qclass}},
				Answers:   entry.Records,
				Authority: entry.Authority,
			}, nil
		}
	}

	// Always start DNSSEC meta-fetches from the roots. Seeding at a cached
	// child zone would ask that zone for its own DS (which lives at the
	// parent) and, worse, pull glue resolution into the closest-delegation
	// path — a goroutine amplification hazard under Happy Eyeballs.
	visited := r.newRequestVisited()
	for ip := range avoid {
		visited.MarkFailedIP(ip)
	}
	result, err := r.resolveIterativeFromInner(
		normalized, qtype, qclass, 0, visited,
		toNameServerList(r.rootServers), "",
		true, // skipValidation: validator is calling us, prevent recursion
		nil,  // DNSSEC chain fetches never carry client subnet
	)
	if err != nil {
		return nil, err
	}
	if ip := visited.lastServers[1]; ip != "" {
		r.noteChainSource(chainQuery{normalized, qtype}, ip)
	}

	// Cache positive answers so repeated chain walks reuse them.
	if result.RCODE == dns.RCodeNoError && len(result.Answers) > 0 {
		r.cache.Store(normalized, qtype, qclass, result.Answers, result.Authority)
	}

	return &dns.Message{
		Header: dns.Header{
			Flags: dns.NewFlagBuilder().SetQR(true).SetRA(true).
				SetRCODE(result.RCODE).Build(),
		},
		Questions:  []dns.Question{{Name: normalized, Type: qtype, Class: qclass}},
		Answers:    result.Answers,
		Authority:  result.Authority,
		Additional: result.Additional,
	}, nil
}

// SetLocalZones configures the resolver's local zone table. Queries
// matching a local zone are answered immediately without recursion.
func (r *Resolver) SetLocalZones(lz *LocalZoneTable) {
	r.localZones.Store(lz)
}

// LocalZones returns the current local zone table, or nil when none is
// configured. Used by the secondary-zone manager to merge transferred zones
// with the statically configured ones rather than replacing them.
func (r *Resolver) LocalZones() *LocalZoneTable {
	return r.localZones.Load()
}

// Resolve performs recursive resolution for the given query.
// Concurrent requests for the same name+type are coalesced. This wrapper
// retains the legacy signature for callers (and the broad test suite) that
// do not carry client subnet context.
func (r *Resolver) Resolve(name string, qtype uint16, qclass uint16) (*ResolveResult, error) {
	return r.ResolveWithECS(name, qtype, qclass, nil)
}

// ResolveWithECS performs recursive resolution while carrying the client's
// EDNS Client Subnet option (RFC 7871) end-to-end. clientECS is propagated
// to every authoritative or forward upstream query so the upstream may
// geo-tailor its response, and the upstream's returned scope is surfaced
// in ResolveResult.UpstreamECS so the caller can pick the appropriate
// cache key. Pass nil for clientECS to disable ECS for this resolution
// (equivalent to Resolve).
//
// Note: ECS is intentionally NOT propagated through the in-flight coalescer
// key. A coalescer that mixes subnets would serve client A's geo-tailored
// answer to client B; the coalescer therefore only fires for the no-ECS
// path. ECS-bearing queries always run independently — correctness over
// dedup throughput.
func (r *Resolver) ResolveWithECS(name string, qtype uint16, qclass uint16, clientECS *dns.ECSOption) (*ResolveResult, error) {
	return r.ResolveWithECSAndCD(name, qtype, qclass, clientECS, false)
}

// ResolveWithECSAndCD is the CD-bit-aware entry point used by the
// server when the client's query carried CD=1 (RFC 4035 §3.2.2,
// RFC 6840 §5.9 — "Checking Disabled"). On the iterative path CD is
// irrelevant (authoritative servers ignore it), but on the forward
// path we MUST propagate it so a downstream-validating client does
// not get its verdict silently rewritten by an intermediate cache
// that chose to validate on its own. Existing ResolveWithECS callers
// keep cd=false.
func (r *Resolver) ResolveWithECSAndCD(name string, qtype uint16, qclass uint16, clientECS *dns.ECSOption, cd bool) (*ResolveResult, error) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))

	// RFC 9520 resolution-failure cache hit — short-circuit when a
	// recent attempt already failed for the same (name, type, class).
	// Skipped when ECS is in play because failures are not portable
	// across client subnets: an auth that REFUSED our subnet may
	// happily answer another.
	if clientECS == nil {
		if rcode, reason, hit := r.failureCache.Get(name, qtype, qclass); hit {
			if r.metrics != nil {
				r.metrics.IncFailureCacheHits()
			}
			return &ResolveResult{
				RCODE:            rcode,
				FailureReason:    reason,
				FromFailureCache: true,
			}, nil
		}
		if r.metrics != nil {
			r.metrics.IncFailureCacheMisses()
		}
	}

	// Operator-configured local zones win over the RFC 6761 short-circuit:
	// an admin who configured `myzone.local` or `something.test` knows what
	// they want, and the special-use rule says "if no other local data
	// authoritatively answers." Order matters.
	if lz := r.localZones.Load(); lz != nil {
		if result := lz.Lookup(name, qtype, qclass); result != nil {
			return r.chaseLocalCNAME(lz, result, qtype, qclass, clientECS, cd), nil
		}
	}

	// RFC 6761 / RFC 7686 / RFC 8375 special-use names (.onion, .invalid,
	// .test, .example TLD, .local, home.arpa) must never leave the
	// resolver. .onion in particular is a Tor privacy hazard if leaked.
	if result := specialUseResponse(name, qtype, qclass); result != nil {
		return result, nil
	}

	// RFC 6303 §3 locally-served reverse zones — RFC 1918 private
	// space, link-local, TEST-NET-1/2/3, loopback, IPv6 ULA, IPv6
	// link-local. Returned as NXDOMAIN without leaving the resolver
	// so the public root never sees private-LAN reverse traffic.
	if result := rfc6303LocallyServed(name, qtype, qclass); result != nil {
		return result, nil
	}

	// Check forward/stub zones before normal recursive resolution.
	var result *ResolveResult
	var err error

	fz := r.forwardTable.Match(name)
	configuredZone := fz != nil
	if fz != nil {
		if !fz.IsStub {
			// Forward zone: send directly to configured upstreams with RD=1.
			// RFC 6840 §5.9 — propagate the client's CD bit so the
			// downstream upstream does not validate on behalf of a
			// client that asked us to skip validation.
			r.logger.Debug("forward zone match", "name", name, "zone", fz.Name)
			result, err = r.queryForwardECSCD(fz.Addrs, name, qtype, qclass, clientECS, cd, fz.dotOrNil())
		} else {
			// Stub zone: start iterative resolution using configured addrs as initial NS.
			r.logger.Debug("stub zone match", "name", name, "zone", fz.Name)
			if clientECS != nil {
				// Skip the coalescer when carrying client subnet — see comment above.
				result, err = r.resolveStubECS(name, qtype, qclass, fz, clientECS)
			} else {
				key := name + "|" + strconv.Itoa(int(qtype)) + "|" + strconv.Itoa(int(qclass))
				result, err = r.inflight.do(key, func() (*ResolveResult, error) {
					return r.resolveStub(name, qtype, qclass, fz)
				})
			}
		}
	} else {
		// Closest-delegation seed is applied ONLY at this top-level entry.
		// Nested glue lookups (resolveNSAddr → resolveIterative) must keep
		// starting at the roots; otherwise Happy Eyeballs × cached TLD NS
		// fans out into a goroutine storm (observed: 200k+ goroutines).
		if clientECS != nil {
			result, err = r.resolveFromClosest(name, qtype, qclass, clientECS)
		} else {
			key := name + "|" + strconv.Itoa(int(qtype)) + "|" + strconv.Itoa(int(qclass))
			result, err = r.inflight.do(key, func() (*ResolveResult, error) {
				return r.resolveFromClosest(name, qtype, qclass, nil)
			})
		}
	}

	// DNS64 synthesis (RFC 6147): if an AAAA query returned NODATA (no
	// AAAA records), synthesize AAAA records from A records.
	if err == nil && result != nil &&
		qtype == dns.TypeAAAA &&
		result.RCODE == dns.RCodeNoError &&
		len(result.Answers) == 0 &&
		r.config.DNS64Enabled {
		return r.dns64Synthesize(name, qclass, result, r.config.DNS64Prefix)
	}

	// Fallback: on SERVFAIL (including DNSSEC bogus) or upstream error, walk
	// shuffled public resolvers until NOERROR/NXDOMAIN. Stub zones whose own
	// servers are unreachable stay out of it (internal names). Forward zones
	// remain eligible so a soft upstream outage can still recover.
	fb := shouldFallbackForZone(name, qtype, result, err, configuredZone)
	if fb.triggered {
		r.logger.Info("primary resolver failed, trying fallback",
			"name", name, "qtype", qtype, "reason", fb.reason)
		if fbResult := r.queryFallbackCoalesced(name, qtype, qclass, fb.reason, result, clientECS, cd); fbResult != nil {
			return fbResult, nil
		}
	}

	// RFC 9520 — record the failure so the next identical query within
	// the entry's backoff window is served from cache. Only when we ended up with
	// SERVFAIL AND we are not carrying ECS (subnet-specific failures
	// would poison cross-subnet queries). DNSSEC-bogus outcomes are
	// excluded because the answer cache will keep their SERVFAIL with
	// the bogus marker on its own schedule.
	if clientECS == nil && result != nil && result.RCODE == dns.RCodeServFail && result.DNSSECStatus != "bogus" {
		r.failureCache.Put(name, qtype, qclass, result.RCODE, result.FailureReason)
	} else if clientECS == nil && err == nil && result != nil && result.RCODE != dns.RCodeServFail {
		// Resolved again: the name's next failure starts the backoff over.
		r.failureCache.Forget(name, qtype, qclass)
	}

	return result, err
}

func (r *Resolver) resolveIterative(
	name string,
	qtype uint16,
	qclass uint16,
	cnameDepth int,
	visited *visitedSet,
) (*ResolveResult, error) {
	return r.resolveIterativeFromInner(name, qtype, qclass, cnameDepth, visited, toNameServerList(r.rootServers), "", false, nil)
}

// resolveFromClosest is the client-query entry for iterative resolution.
// It may skip already-cached parent zones (e.g. start at .com for
// deneme.com). Nested callers must use resolveIterative instead.
func (r *Resolver) resolveFromClosest(
	name string,
	qtype uint16,
	qclass uint16,
	clientECS *dns.ECSOption,
) (result *ResolveResult, err error) {
	ns, zone := r.seedIterativeStart(name, qtype)
	visited := r.newRequestVisited()
	// Every return path below shares visited.budget, so the attempt log
	// covers the retry from the root too.
	defer func() {
		if result != nil && result.RCODE == dns.RCodeServFail {
			result.Attempts = visited.budget.attempts()
		}
	}()
	result, err = r.resolveIterativeFromInner(
		name, qtype, qclass, 0, visited, ns, zone, false, clientECS,
	)
	if result != nil && result.DNSSECStatus == "bogus" {
		return r.retryBogus(name, qtype, qclass, clientECS, visited, result), nil
	}
	if zone == "" {
		return result, err
	}
	if result != nil && result.FailureReason == "no-reachable-authority" {
		r.logger.Debug("cached delegation unreachable; retrying from root",
			"name", name, "zone", zone)
		// Same client request: keep its budget and deadline, and the NS
		// addresses and names already proven dead. A fresh request budget let the
		// retry re-ask every dead address and run past RequestTimeout
		// (live: 225.129.203.in-addr.arpa SERVFAIL after 21 s).
		retry := newVisitedSetWithBudget(visited.budget)
		for ip := range visited.failedIPs {
			retry.MarkFailedIP(ip)
		}
		for host := range visited.deadNS {
			retry.MarkDeadNS(host)
		}
		return r.resolveIterativeFromInner(
			name, qtype, qclass, 0, retry,
			toNameServerList(r.rootServers), "", false, clientECS,
		)
	}
	return result, err
}

const (
	// maxBogusRetries bounds how often a Bogus answer is asked for again.
	maxBogusRetries = 2
	// bogusRetryPause is how long a name that stayed Bogus is not retried.
	bogusRetryPause = 60 * time.Second
)

// maxChainSources bounds Resolver.chainSources.
const maxChainSources = 10_000

// chainQuery identifies a DS or DNSKEY query.
type chainQuery struct {
	name  string
	qtype uint16
}

func newChainQuery(name string, qtype uint16) chainQuery {
	return chainQuery{strings.ToLower(strings.TrimSuffix(name, ".")), qtype}
}

func (r *Resolver) noteChainSource(q chainQuery, ip string) {
	r.chainSourcesMu.Lock()
	defer r.chainSourcesMu.Unlock()
	if r.chainSources == nil || len(r.chainSources) >= maxChainSources {
		r.chainSources = make(map[chainQuery]string)
	}
	r.chainSources[q] = ip
}

func (r *Resolver) chainSource(q chainQuery) string {
	r.chainSourcesMu.Lock()
	defer r.chainSourcesMu.Unlock()
	return r.chainSources[q]
}

// isRootServer reports whether ip is one of the configured root servers.
func (r *Resolver) isRootServer(ip string) bool {
	return slices.ContainsFunc(r.rootServers, func(ns NameServer) bool { return ip == ns.IPv4 || ip == ns.IPv6 })
}

// avoidingQuerier fetches the DNSSEC records for one retry. It asks none of the
// servers in avoid and, for each query, none that answered the same query in an
// earlier attempt: the bad link may be a DS or DNSKEY from a server that had no
// part in the answer itself (live: two of the seven .tm servers send expired
// NSEC3 signatures, and being the fastest they were asked again every time).
type avoidingQuerier struct {
	r     *Resolver
	avoid map[string]struct{}
	tried map[chainQuery]map[string]struct{} // shared by the attempts, which run one after another

	mu   sync.Mutex
	seen map[chainQuery]bool // queries already made in this attempt
}

func (q *avoidingQuerier) QueryDNSSEC(name string, qtype, qclass uint16) (*dns.Message, error) {
	key := newChainQuery(name, qtype)
	q.mu.Lock()
	if !q.seen[key] {
		q.seen[key] = true
		if ip := q.r.chainSource(key); ip != "" && !q.r.isRootServer(ip) {
			if q.tried[key] == nil {
				q.tried[key] = make(map[string]struct{})
			}
			q.tried[key][ip] = struct{}{}
		}
	}
	avoid := maps.Clone(q.avoid)
	maps.Copy(avoid, q.tried[key])
	q.mu.Unlock()

	resp, err := q.r.queryDNSSEC(name, qtype, qclass, avoid)
	if len(avoid) > len(q.avoid) && (err != nil || resp.Header.RCODE() == dns.RCodeServFail) {
		// Nobody else has it: a server asked before is better than none.
		return q.r.queryDNSSEC(name, qtype, qclass, q.avoid)
	}
	return resp, err
}

// retryBogus asks again, from the root, after a Bogus answer. One stale or
// tampered-with server is enough to get such an answer while the others are
// fine (live: one of the six 9.in-addr.arpa servers delegates 9.9.9.in-addr.arpa
// to servers with signatures that expired weeks ago), so the server that gave
// the answer and the one that referred to it are left out, for the answer as
// well as for the keys, and so are earlier sources of the same key (see
// avoidingQuerier). Unbound does the same (val-max-restart). The full
// validation applies to every attempt; if none does better, bogus stands.
func (r *Resolver) retryBogus(name string, qtype, qclass uint16, clientECS *dns.ECSOption, visited *visitedSet, bogus *ResolveResult) *ResolveResult {
	main := r.dnssecValidator.Load()
	if _, _, hit := r.bogusRetries.Get(name, qtype, qclass); hit || main == nil {
		return bogus
	}
	avoid := make(map[string]struct{}, 2*(maxBogusRetries+1))
	tried := make(map[chainQuery]map[string]struct{})
	relaxed := false
	for attempt := 0; attempt < maxBogusRetries; attempt++ {
		for _, ip := range visited.lastServers {
			// Every attempt starts at the roots; without them even their own
			// names could not be resolved.
			if !r.isRootServer(ip) {
				avoid[ip] = struct{}{}
			}
		}
		r.logger.Debug("bogus answer; asking other servers", "name", name, "qtype", qtype, "avoiding", len(avoid))
		// Same client request: its query budget and deadline still apply.
		visited = newVisitedSetWithBudget(visited.budget)
		for ip := range avoid {
			visited.MarkFailedIP(ip)
		}
		visited.validator = main.ForRetry(&avoidingQuerier{r: r, avoid: maps.Clone(avoid), tried: tried, seen: make(map[chainQuery]bool)})
		result, err := r.resolveIterativeFromInner(name, qtype, qclass, 0, visited,
			toNameServerList(r.rootServers), "", false, clientECS)
		if err != nil || result.RCODE == dns.RCodeServFail && result.DNSSECStatus != "bogus" {
			// No other server left to ask. Where the fault is in the chain, the
			// servers of the name itself may all be fine (live: yandex.tm has
			// two), so ask them once more, avoiding only the bad DS and DNSKEY
			// sources.
			if relaxed {
				break
			}
			relaxed = true
			clear(avoid)
			visited = newVisitedSetWithBudget(visited.budget)
			attempt--
			continue
		}
		if result.DNSSECStatus != "bogus" {
			main.ForgetKeys(name)
			return result
		}
	}
	r.bogusRetries.Put(name, qtype, qclass, dns.RCodeServFail, "")
	return bogus
}

// resolveIterativeFromInner drives the iterative resolution loop. When
// skipValidation is true the validator call on the terminal answer is bypassed
// — used by QueryDNSSEC to fetch DNSKEY/DS records without recursing back into
// the validator that called it. clientECS, when non-nil, is forwarded as an
// EDNS Client Subnet option to each upstream query and the authoritative
// scope is captured on the terminal result for downstream cache keying.
func (r *Resolver) resolveIterativeFromInner(
	name string,
	qtype uint16,
	qclass uint16,
	cnameDepth int,
	visited *visitedSet,
	initialNS []nsEntry,
	initialZone string,
	skipValidation bool,
	clientECS *dns.ECSOption,
) (*ResolveResult, error) {

	validator := visited.validator
	if validator == nil {
		validator = r.dnssecValidator.Load()
	}
	if skipValidation {
		validator = nil
	}

	if cnameDepth > r.config.MaxCNAMEDepth {
		return nil, errors.New("CNAME chain too long")
	}

	nameservers := initialNS
	currentZone := initialZone
	var lastErr error
	// sawServFail: an NS of the current delegation answered SERVFAIL. When
	// the untried alternates then fail to resolve, that SERVFAIL is still
	// the real reason the delegation is unusable.
	sawServFail := false
	// emptyNoData: an NS of the current delegation answered NOERROR with
	// empty answer and authority sections but without AA. Like Unbound
	// (iter_resptype.c, empty_nodata_found → THROWAWAY, then ANSWER) the
	// other servers are tried first; if none does better, the delegation
	// answered NODATA. Live: the GSLB servers of pims.turktelekom.com.tr
	// answer AAAA that way (flags qr ad), and SERVFAIL sent every AAAA
	// query to the public fallback, where 8.8.8.8 and 1.1.1.1 say NODATA.
	var emptyNoData *dns.Message
	// emptyNoDataResult turns a remembered empty NOERROR into the NODATA
	// result once the delegation is exhausted (nil when there is none).
	// Without an SOA there is no negative TTL, so it is not cached (RFC
	// 2308 §5). It carries no signature, so in a signed zone it is Bogus.
	emptyNoDataResult := func() *ResolveResult {
		if emptyNoData == nil {
			return nil
		}
		return r.denialResult(validator, emptyNoData, name, qtype, &ResolveResult{
			RCODE: dns.RCodeNoError, UpstreamECS: extractResponseECS(emptyNoData),
		})
	}

	for depth := 0; depth < r.config.MaxDepth; depth++ {
		// Pick a nameserver
		_, nsIP, err := r.selectAndResolveNS(nameservers, visited, currentZone)
		if err != nil {
			// selectAndResolveNS exhausted every glue IP and every NS
			// hostname it could recursively resolve — same upstream
			// failure mode as the "all NS REFUSED" path below. Tag the
			// reason so the server emits EDE 22.
			lastErr = err
			if res := emptyNoDataResult(); res != nil {
				return res, nil
			}
			if sawServFail {
				lastErr = errors.New("all nameservers returned SERVFAIL")
			}
			return &ResolveResult{
				RCODE:         dns.RCodeServFail,
				FailureReason: "no-reachable-authority",
				Error:         lastErr,
			}, nil
		}

		// Loop / retry detection: include currentZone so that querying the
		// same NS IP for the same name at different delegation levels
		// (common for TLDs like .tr) is not mistakenly flagged as a loop.
		//
		// A repeated (nsIP|name|zone) usually means the previous attempt
		// timed out and selectAndResolveNS re-resolved the same dead IP
		// from cache/glue. That is not a referral loop — mark the IP
		// failed and try the next nameserver instead of SERVFAIL.
		queryKey := nsIP + "|" + name + "|" + currentZone
		if visited.Has(queryKey) || visited.IsFailedIP(nsIP) {
			r.logger.Debug("skipping already-tried nameserver", "ns", nsIP, "name", name, "zone", currentZone)
			lastErr = errors.New("loop detected")
			visited.MarkFailedIP(nsIP)
			nameservers = excludeNSIP(nameservers, nsIP)
			if len(nameservers) == 0 {
				if res := emptyNoDataResult(); res != nil {
					return res, nil
				}
				return &ResolveResult{RCODE: dns.RCodeServFail, Error: lastErr}, nil
			}
			continue
		}
		visited.Add(queryKey)

		// Determine query name (QNAME minimization)
		queryName := name
		queryType := qtype
		if r.config.QMinEnabled {
			queryName, queryType = r.minimizeQName(name, qtype, currentZone)
		}

		// Charge this outbound query against the per-request budget — the
		// global NXNS / runaway-referral backstop plus the wall-clock
		// deadline. Shared across CNAME hops and NS-address sub-resolutions
		// via the visitedSet's budget pointer.
		if err := visited.budget.charge(); err != nil {
			return &ResolveResult{
				RCODE:         dns.RCodeServFail,
				FailureReason: "query-budget-exceeded",
				Error:         err,
			}, nil
		}

		// Send upstream query
		queryStart := time.Now()
		response, err := r.queryUpstreamECS(nsIP, queryName, queryType, qclass, clientECS)
		if err != nil {
			visited.budget.noteAttempt(currentZone, nsIP, upstreamErrOutcome(err))
			r.infraCache.RecordFailure(nsIP)
			r.logger.Debug("upstream error", "ns", nsIP, "error", err)
			lastErr = err
			visited.MarkFailedIP(nsIP)
			visited.budget.markUnreachable(nsIP)
			nameservers = excludeNSIP(nameservers, nsIP)
			if len(nameservers) == 0 {
				return &ResolveResult{RCODE: dns.RCodeServFail, Error: lastErr}, nil
			}
			continue
		}
		r.infraCache.RecordRTT(nsIP, time.Since(queryStart))
		visited.lastServers = [2]string{visited.lastServers[1], nsIP}

		// Bailiwick filter
		security.SanitizeBailiwick(response, currentZone)

		// Classify response using the actual query parameters (which may
		// differ from the original name/qtype when QMIN is active).
		rtype := classifyResponse(response, queryName, queryType)

		// If using QNAME minimization and the minimized query did not
		// produce a useful referral, retry with the full query name
		// (RFC 9156 §3). A referral means the NS delegated to a child
		// zone — we follow that. Anything else (answer for the minimized
		// name, NXDOMAIN, NODATA, ServFail) means we should ask the
		// full question to get the real delegation or answer. So does a
		// referral that does not descend below currentZone: live, the
		// pool.telefonica.de servers answer "12.pool.telefonica.de NS"
		// with a non-AA referral back to pool.telefonica.de itself, and
		// following it re-asked the same question until max depth.
		//
		// Type change matters too: if qmin rewrote the qtype (e.g. into NS
		// for an intermediate step), an "answer" classified against the
		// rewritten type would carry the wrong RRset back to the caller
		// (root NS records instead of root DNSKEY, breaking DNSSEC).
		minimized := queryName != name || queryType != qtype
		referralQName := queryName
		if r.config.QMinEnabled && minimized && (rtype != responseReferral || !referralDescends(response, queryName, currentZone)) {
			if err := visited.budget.charge(); err != nil {
				return &ResolveResult{
					RCODE:         dns.RCodeServFail,
					FailureReason: "query-budget-exceeded",
					Error:         err,
				}, nil
			}
			response, err = r.queryUpstreamECS(nsIP, name, qtype, qclass, clientECS)
			if err != nil {
				visited.budget.noteAttempt(currentZone, nsIP, upstreamErrOutcome(err))
				r.logger.Debug("qmin fallback upstream error", "ns", nsIP, "error", err)
				lastErr = err
				visited.MarkFailedIP(nsIP)
				visited.budget.markUnreachable(nsIP)
				nameservers = excludeNSIP(nameservers, nsIP)
				if len(nameservers) == 0 {
					return &ResolveResult{RCODE: dns.RCodeServFail, Error: lastErr}, nil
				}
				continue
			}
			security.SanitizeBailiwick(response, currentZone)
			rtype = classifyResponse(response, name, qtype)
			referralQName = name
		}
		// A referral that does not descend below currentZone is a lame
		// server pointing back at its own zone (live: the Comcast NS of
		// 99.236.71.in-addr.arpa); following it re-asks the same question
		// until max depth. Treat it as that server failing — unless it is
		// an authoritative NODATA carrying the zone's own NS RRset.
		if rtype == responseReferral && !referralDescends(response, referralQName, currentZone) {
			rtype = nonDescendingReferralType(response, referralQName, currentZone)
		}

		switch rtype {
		case responseAnswer:
			result := &ResolveResult{
				Answers:    response.Answers,
				Authority:  response.Authority,
				Additional: response.Additional,
				RCODE:      dns.RCodeNoError,
				// Capture the authoritative ECS scope so the caller can pick
				// the correct cache key shape (RFC 7871 §7.3): scope=0 means
				// share globally, scope>0 means store under the truncated
				// client subnet.
				UpstreamECS: extractResponseECS(response),
			}
			if v := validator; v != nil {
				r.metrics.SetDNSSECRolloverValidates(v.RolloverValidates())
				vr, reason := v.ValidateResponseWithReason(response, name, qtype)
				switch vr {
				case dnssec.Secure:
					r.metrics.IncDNSSECSecure()
					result.DNSSECStatus = "secure"
				case dnssec.Insecure:
					r.metrics.IncDNSSECInsecure()
					result.DNSSECStatus = "insecure"
					result.DNSSECReason = reason.String()
				case dnssec.Bogus:
					r.metrics.IncDNSSECBogus()
					r.reportBogus(response, name, qtype, reason.String())
					return &ResolveResult{
						RCODE:        dns.RCodeServFail,
						DNSSECStatus: "bogus",
						DNSSECReason: reason.String(),
					}, nil
				default:
					result.DNSSECStatus = "insecure"
					result.DNSSECReason = reason.String()
				}
			}
			return result, nil

		case responseCNAME:
			target := extractCNAMETarget(response, name)
			if target == "" {
				return &ResolveResult{RCODE: dns.RCodeServFail}, nil
			}

			if visited.HasCNAME(target) {
				return &ResolveResult{RCODE: dns.RCodeServFail}, nil
			}
			visited.AddCNAME(target)

			// Validate the CNAME RRset BEFORE descending so a forged CNAME
			// cannot redirect the chain off-zone undetected. The full chain's
			// verdict is the AND of every hop's verdict (RFC 4035 §3.2.3:
			// AD set only if every RRset in the answer is Authentic).
			cnameVerdict := dnssec.Insecure
			if v := validator; v != nil {
				var cnameReason dnssec.FailureReason
				cnameVerdict, cnameReason = v.ValidateResponseWithReason(response, name, dns.TypeCNAME)
				if cnameVerdict == dnssec.Bogus {
					r.metrics.IncDNSSECBogus()
					r.reportBogus(response, name, dns.TypeCNAME, cnameReason.String())
					return &ResolveResult{
						RCODE:        dns.RCodeServFail,
						DNSSECStatus: "bogus",
						DNSSECReason: cnameReason.String(),
					}, nil
				}
			}

			// Cache the CNAME together with its covering RRSIG so a cache hit
			// later returns a verifiable record set to downstream validators.
			cnameWithSig := extractCNAMERecords(response, name)
			if len(cnameWithSig) > 0 {
				r.cache.Store(name, dns.TypeCNAME, qclass, cnameWithSig, nil)
			}

			result, err := r.resolveIterativeFromInner(
				target, qtype, qclass, cnameDepth+1, visited,
				toNameServerList(r.rootServers), "", skipValidation,
				clientECS, // carry the client's subnet across the CNAME hop
			)
			if err != nil {
				return nil, err
			}

			cnameRRs := extractCNAMERecords(response, name)
			result.Answers = append(cnameRRs, result.Answers...)
			result.DNSSECStatus = combineDNSSECStatus(verdictToStatus(cnameVerdict), result.DNSSECStatus)
			return result, nil

		case responseDNAME:
			// RFC 6672: DNAME redirection — substitute the DNAME owner with target
			target := extractDNAMETarget(response, name)
			if target == "" {
				return &ResolveResult{RCODE: dns.RCodeServFail}, nil
			}

			if visited.HasCNAME(target) {
				return &ResolveResult{RCODE: dns.RCodeServFail}, nil
			}
			visited.AddCNAME(target)

			// Same chain-validation logic as for CNAME: a forged DNAME would
			// redirect the entire subtree below the owner.
			dnameVerdict := dnssec.Insecure
			if v := validator; v != nil {
				var dnameReason dnssec.FailureReason
				dnameVerdict, dnameReason = v.ValidateResponseWithReason(response, name, dns.TypeDNAME)
				if dnameVerdict == dnssec.Bogus {
					r.metrics.IncDNSSECBogus()
					r.reportBogus(response, name, dns.TypeDNAME, dnameReason.String())
					return &ResolveResult{
						RCODE:        dns.RCodeServFail,
						DNSSECStatus: "bogus",
						DNSSECReason: dnameReason.String(),
					}, nil
				}
			}

			result, err := r.resolveIterativeFromInner(
				target, qtype, qclass, cnameDepth+1, visited,
				toNameServerList(r.rootServers), "", skipValidation,
				clientECS, // carry the client's subnet across the DNAME hop
			)
			if err != nil {
				return nil, err
			}
			result.DNSSECStatus = combineDNSSECStatus(verdictToStatus(dnameVerdict), result.DNSSECStatus)

			// Prepend DNAME + synthesized CNAME records together with any
			// RRSIGs covering DNAME or CNAME. RRSIG(DNAME) is required for
			// downstream validators; RRSIG(CNAME) on a synthesized CNAME is
			// not produced by signers (RFC 6672 §5.3) but if the upstream
			// included one we preserve it.
			var dnameRRs []dns.ResourceRecord
			var dnameTTL uint32
			for _, rr := range response.Answers {
				if rr.Type == dns.TypeDNAME {
					dnameRRs = append(dnameRRs, rr)
					if dnameTTL == 0 {
						dnameTTL = rr.TTL
					}
					continue
				}
				if rr.Type == dns.TypeCNAME {
					dnameRRs = append(dnameRRs, rr)
					continue
				}
				if rr.Type == dns.TypeRRSIG {
					parsed, perr := dns.ParseRRSIG(rr.RData, 0)
					if perr == nil && (parsed.TypeCovered == dns.TypeDNAME ||
						parsed.TypeCovered == dns.TypeCNAME) {
						dnameRRs = append(dnameRRs, rr)
					}
				}
			}
			// RFC 6672 §5.3: when the upstream answers with a DNAME but
			// omits the companion synthesized CNAME, the resolver must
			// synthesize one before passing the chain to the client.
			// Without this, stub resolvers and downstream applications that
			// only know how to follow CNAME aliases (the common case) cannot
			// finish the redirection and the lookup fails. The TTL is
			// inherited from the DNAME RR (RFC 6672 §5.3.3); the synthesized
			// CNAME is intentionally NOT signed — RFC 6672 §3.2 forbids
			// signing it because the DNAME RRSIG already authenticates the
			// substitution rule.
			// (An answer that does carry a CNAME at qname never gets here:
			// classifyResponse treats it as responseCNAME.)
			if dnameTTL > 0 {
				if rdata, err := dns.EncodeNameToBytes(target); err == nil {
					dnameRRs = append(dnameRRs, dns.ResourceRecord{
						Name:     name,
						Type:     dns.TypeCNAME,
						Class:    qclass,
						TTL:      dnameTTL,
						RDLength: uint16(len(rdata)),
						RData:    rdata,
					})
				}
			}
			result.Answers = append(dnameRRs, result.Answers...)
			return result, nil

		case responseReferral:
			newNS, zone := extractDelegationForQName(response, referralQName, currentZone, r.config.MaxNSNamesPerDelegation)
			if len(newNS) == 0 {
				return &ResolveResult{RCODE: dns.RCodeServFail}, nil
			}
			// Harden-referral-path: log suspicious NS hostnames
			validateReferralNS(newNS, zone, r.logger)
			nameservers = delegationToNSList(newNS)
			currentZone = zone
			visited.ResetTriedNS()
			sawServFail = false
			emptyNoData = nil

			// Cache NS delegation records
			r.cacheDelegation(response, zone)

			// Cache glue records (A and AAAA) with their wire TTL (RFC 2181 §5.4.1).
			// In-bailiwick glue is already on newNS; parent referrals for
			// out-of-bailiwick NS (com → *.gtld-servers.net) still carry
			// usable A/AAAA in Additional — cache those too so the next
			// lookup can start at the TLD without a nested glue resolve.
			r.cacheDelegationGlue(newNS)
			r.cacheOutOfBailiwickNSGlue(response, newNS)
			continue

		case responseNXDomain:
			result := &ResolveResult{
				Authority:   response.Authority,
				RCODE:       dns.RCodeNXDomain,
				UpstreamECS: extractResponseECS(response),
			}
			result = r.denialResult(validator, response, name, qtype, result)
			if result.DNSSECStatus == "bogus" {
				return result, nil
			}
			// RFC 7871 §7.3: a negative learned while an ECS option is in
			// flight is portable to the global (name,type,class) cache only
			// when the authoritative scoped it to every client (no ECS in
			// the reply, or SCOPE 0 — §7.3.1). The cache has no
			// scoped-negative API, so a subnet-scoped one stays uncached
			// rather than letting one subnet's NXDOMAIN deny every client.
			if ecsGlobalScope(clientECS, result.UpstreamECS) {
				r.cache.StoreNegativeWithStatus(name, qtype, qclass, cache.NegNXDomain, dns.RCodeNXDomain, response.Authority, result.DNSSECStatus)
			}
			// RFC 8198 aggressive NSEC caching: when the denial is Secure
			// the NSEC intervals in the authority section are themselves
			// authenticated proof that every name in the gap is non-
			// existent. Register them so future queries for *other* names
			// covered by the same gap can be answered from cache, dropping
			// the upstream auth-server load for popular signed zones (.com,
			// .org, ccTLDs).
			if ecsGlobalScope(clientECS, result.UpstreamECS) && result.DNSSECStatus == "secure" {
				zone := nsecZoneFromAuthority(response.Authority)
				if zone != "" {
					// RFC 9077 §4: each index gets a TTL clamped by the TTL
					// of the denial records it is actually built from, not
					// by the SOA alone. See aggressiveNegTTL.
					if negTTL := aggressiveNegTTL(response.Authority, dns.TypeNSEC); negTTL > 0 {
						r.cache.RegisterNSECInterval(zone, negTTL, response.Authority)
					}
					// RFC 8198 §5.3 — same idea for NSEC3-signed zones,
					// which is most of the modern signed Internet (.com,
					// .net, the majority of ccTLDs). Opt-out NSEC3s are
					// filtered inside RegisterNSEC3Interval; if there
					// are no usable NSEC3s the call is a no-op.
					if negTTL := aggressiveNegTTL(response.Authority, dns.TypeNSEC3); negTTL > 0 {
						r.cache.RegisterNSEC3Interval(zone, negTTL, response.Authority)
					}
				}
			}
			return result, nil

		case responseNoData:
			result := &ResolveResult{
				Authority:   response.Authority,
				RCODE:       dns.RCodeNoError,
				UpstreamECS: extractResponseECS(response),
			}
			result = r.denialResult(validator, response, name, qtype, result)
			if result.DNSSECStatus == "bogus" {
				return result, nil
			}
			if ecsGlobalScope(clientECS, result.UpstreamECS) {
				r.cache.StoreNegativeWithStatus(name, qtype, qclass, cache.NegNoData, dns.RCodeNoError, response.Authority, result.DNSSECStatus)
			}
			return result, nil

		case responseServFail:
			visited.budget.noteAttempt(currentZone, nsIP, servFailOutcome(response))
			visited.MarkFailedIP(nsIP)
			if response != nil && response.Header.RCODE() == dns.RCodeServFail {
				sawServFail = true
			}
			if isEmptyNoError(response) {
				emptyNoData = response
			}
			nameservers = excludeNSIP(nameservers, nsIP)
			// Do not Happy-Eyeballs-re-resolve a hostname whose only glue
			// just failed — that cannot recover and, before the nsAddrName
			// guard, fanned out into a goroutine storm.
			if !nsListHasAlternateAddress(nameservers, visited, r) {
				// No NS did better than an empty NOERROR: NODATA.
				if res := emptyNoDataResult(); res != nil {
					return res, nil
				}
				// Every authoritative NS in the final delegation returned a
				// hard failure (REFUSED/FORMERR) or soft SERVFAIL. Tag
				// no-reachable-authority so the server emits EDE 22 when the
				// public fallback also fails. Iterative forward types still
				// engage the fallback (live: toksan.com.tr / EDNS-intolerant
				// auth that 1.1.1.1 answers); PTR skips it, and stub zones
				// with this tag stay out via shouldFallbackForZone. Forward-
				// zone soft SERVFAIL uses a different path and remains
				// fallback-eligible.
				if response != nil && response.Header.RCODE() != dns.RCodeServFail {
					return &ResolveResult{
						RCODE:         dns.RCodeServFail,
						FailureReason: "no-reachable-authority",
						Error:         errors.New("no reachable nameserver"),
					}, nil
				}
				return &ResolveResult{
					RCODE:         dns.RCodeServFail,
					FailureReason: "no-reachable-authority",
					Error:         errors.New("all nameservers returned SERVFAIL"),
				}, nil
			}
			continue
		}
	}

	return &ResolveResult{
		RCODE:         dns.RCodeServFail,
		FailureReason: "no-reachable-authority",
		Error:         lastErr,
	}, nil
}

func (r *Resolver) selectAndResolveNS(nameservers []nsEntry, visited *visitedSet, currentZone string) (string, string, error) {
	// Sort by RTT (fastest first) instead of random shuffle
	shuffled := r.infraCache.SortByRTT(nameservers)

	// Prefer NS with IPv4 glue (skip IPs already proven dead this request).
	for _, ns := range shuffled {
		if ns.ipv4 != "" && !visited.IsFailedIP(ns.ipv4) {
			return ns.hostname, ns.ipv4, nil
		}
	}

	// Try IPv6 glue
	if !r.config.PreferIPv4 {
		for _, ns := range shuffled {
			if ns.ipv6 != "" && !visited.IsFailedIP(ns.ipv6) {
				return ns.hostname, ns.ipv6, nil
			}
		}
	}

	// Try cache lookup for NS IP (A first, then AAAA).
	// Scan all cached records — skip corrupt RDATA and failed IPs so a
	// dead glue/cache address does not pin the request on one NS forever.
	for _, ns := range shuffled {
		if entry, ok := r.cache.Get(ns.hostname, dns.TypeA, dns.ClassIN); ok {
			for _, rr := range entry.Records {
				if ip, err := dns.ParseA(rr.RData); err == nil {
					s := ip.String()
					if !visited.IsFailedIP(s) {
						return ns.hostname, s, nil
					}
				}
			}
		}
	}
	for _, ns := range shuffled {
		if entry, ok := r.cache.Get(ns.hostname, dns.TypeAAAA, dns.ClassIN); ok {
			for _, rr := range entry.Records {
				if ip, err := dns.ParseAAAA(rr.RData); err == nil {
					s := ip.String()
					if !visited.IsFailedIP(s) {
						return ns.hostname, s, nil
					}
				}
			}
		}
	}

	// Recursive resolve for NS hostname — Happy Eyeballs v2 (RFC 8305):
	// fire A and AAAA queries concurrently with a 300ms IPv6-first stagger
	// and use whichever responds first. This avoids paying the latency of
	// an A timeout before trying AAAA (or vice-versa).
	// First pass: out-of-bailiwick NS (safe, no loop risk).
	// Second pass: in-bailiwick NS (needed for TLDs like .tr where NS is *.ns.tr).
	//
	// Never Happy-Eyeballs-resolve the hostname we are already inside
	// resolveNSAddr for — that re-enters the same root/NS set, fans out
	// unbounded goroutines under race (live: ServFail-all-NS → 7 GiB RSS).
	happyEyeballsDelay := 300 * time.Millisecond
	for pass := 0; pass < 2; pass++ {
		for _, ns := range shuffled {
			if visited != nil && visited.nsAddrName != "" &&
				strings.EqualFold(ns.hostname, visited.nsAddrName) {
				continue
			}
			inZone := security.InZone(ns.hostname, currentZone)
			if pass == 0 && inZone {
				continue
			}
			if pass == 1 && !inZone {
				continue
			}
			// Each hostname is resolved at most once per delegation:
			// re-resolving one whose resolved address just failed cannot
			// recover, and unbounded re-resolution was the goroutine storm.
			if visited.IsTriedNS(ns.hostname) || visited.IsDeadNS(ns.hostname) {
				continue
			}
			visited.MarkTriedNS(ns.hostname)

			hostname, ip, err := r.resolveNSHappyEyeballs(ns.hostname, happyEyeballsDelay, visited)
			if err == nil {
				return hostname, ip, nil
			}
			visited.MarkDeadNS(ns.hostname)
		}
	}

	return "", "", errors.New("no reachable nameserver")
}

// resolveNSHappyEyeballs resolves an NS hostname using Happy Eyeballs v2
// (RFC 8305): fire A and AAAA queries concurrently with an IPv6-first
// stagger, returning the first successful result. Prefers IPv4 when the
// resolver config sets PreferIPv4.
func (r *Resolver) resolveNSHappyEyeballs(hostname string, delay time.Duration, visited *visitedSet) (string, string, error) {
	type nsResult struct {
		ip  string
		err error
	}

	// Determine which family to start first.
	firstType, secondType := dns.TypeAAAA, dns.TypeA
	firstLabel, secondLabel := "AAAA", "A"
	if r.config.PreferIPv4 {
		firstType, secondType = dns.TypeA, dns.TypeAAAA
		firstLabel, secondLabel = "A", "AAAA"
	}

	results := make(chan nsResult, 2)
	ctx, cancel := context.WithCancel(context.Background())
	var workers sync.WaitGroup
	defer func() {
		// resolveNSAddr is not context-aware, so cancellation can prevent the
		// delayed branch from starting but cannot interrupt a branch already
		// in DNS I/O. Join both workers before returning: otherwise loser work
		// keeps mutating the shared request budget and cache after its request
		// has logically completed.
		cancel()
		workers.Wait()
	}()

	resolveFamily := func(qtype uint16, label string) nsResult {
		result, err := r.resolveNSAddr(hostname, qtype, visited)
		if err == nil && result != nil && !nsHasCNAMERedirect(hostname, result.Answers) {
			for _, rr := range result.Answers {
				if rr.Type == qtype {
					ip, parseErr := dnsParseByType(rr.RData, qtype)
					if parseErr == nil {
						s := ip.String()
						if visited.IsFailedIP(s) {
							continue
						}
						return nsResult{ip: s}
					}
				}
			}
		}
		if err == nil {
			err = errors.New("no usable address record")
		}
		return nsResult{err: fmt.Errorf("%s resolution failed: %w", label, err)}
	}

	// Launch the first address family immediately.
	workers.Add(1)
	go func() {
		defer workers.Done()
		results <- resolveFamily(firstType, firstLabel)
	}()

	// Launch the second address family after the staggered delay, unless the
	// first has already succeeded and canceled it. Always send a result so
	// the collector cannot block forever if the sibling is canceled mid-wait.
	workers.Add(1)
	go func() {
		defer workers.Done()
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
		case <-timer.C:
		}
		// Checked after the select, which picks at random when both fired.
		if ctx.Err() != nil {
			results <- nsResult{err: context.Canceled}
			return
		}
		results <- resolveFamily(secondType, secondLabel)
	}()

	// Collect results — return the first success, or the last error
	// if both families completed unsuccessfully. The deferred join handles
	// any loser still in flight.
	var lastErr error
	for completed := 0; completed < 2; completed++ {
		res := <-results
		if res.err == nil {
			cancel()
			return hostname, res.ip, nil
		}
		lastErr = res.err // never Canceled: only a success cancels the sibling
	}
	return "", "", lastErr
}

// dnsParseByType parses an IP address from RDATA, dispatching on A vs AAAA.
func dnsParseByType(rdata []byte, qtype uint16) (net.IP, error) {
	if qtype == dns.TypeA {
		return dns.ParseA(rdata)
	}
	return dns.ParseAAAA(rdata)
}

// nsHasCNAMERedirect reports whether the answer set for an NS-hostname
// A/AAAA lookup contains a CNAME whose owner matches the NS hostname.
// RFC 2181 §10.3: "The domain name used as the value of a NS resource
// record [...] must not be an alias. Not only is the specification
// clear on this point, but using an alias in one of these positions
// neither works as well as might be hoped, nor well fulfills the ambition
// that may have led to this approach."
//
// An attacker who controls a zone could otherwise publish
// `ns1.example.com CNAME evil.attacker.com` and have us silently follow
// the alias to attacker-controlled glue. We refuse to use any NS whose
// hostname resolves through a CNAME and let the caller try the next NS
// in the delegation set.
func nsHasCNAMERedirect(nsHostname string, answers []dns.ResourceRecord) bool {
	owner := strings.ToLower(strings.TrimSuffix(nsHostname, "."))
	for _, rr := range answers {
		if rr.Type != dns.TypeCNAME {
			continue
		}
		if strings.ToLower(strings.TrimSuffix(rr.Name, ".")) == owner {
			return true
		}
	}
	return false
}

// visitedSet tracks visited nameservers and CNAME targets for loop detection.
// reqBudget is the per-client-request work budget, shared across the entire
// resolution tree — every CNAME hop, QNAME-minimisation step, and nameserver-
// address sub-resolution. It bounds the total outbound queries (the global
// NXNS / runaway-referral backstop that MaxDepth, a per-iteration *depth*
// limit, does not provide) and the wall-clock time. Happy Eyeballs resolves
// A and AAAA in parallel, so its sub-resolutions charge this shared budget
// concurrently; the counter must therefore be atomic.
type reqBudget struct {
	queries    atomic.Int64
	maxQueries int       // <= 0 means unlimited (tests / internal helpers)
	deadline   time.Time // zero means no deadline
	// unreachable holds NS addresses that timed out or could not be dialed
	// during this client request. Unlike visitedSet.failedIPs (per subtree,
	// and also fed by query-specific SERVFAILs) it is shared by every
	// sub-resolution and the retry from the root, so a dead server costs one
	// timeout per request. Concurrent: Happy Eyeballs branches share it.
	unreachable sync.Map

	attemptMu  sync.Mutex
	attemptLog []string
}

// maxAttemptLog bounds the per-request failed-exchange log.
const maxAttemptLog = 16

// noteAttempt records one failed authoritative exchange for the fallback
// log. Concurrent: Happy Eyeballs branches share the budget.
func (b *reqBudget) noteAttempt(zone, ip, outcome string) {
	if b == nil {
		return
	}
	if zone == "" {
		zone = "."
	}
	b.attemptMu.Lock()
	if len(b.attemptLog) < maxAttemptLog {
		b.attemptLog = append(b.attemptLog, zone+"@"+ip+": "+outcome)
	}
	b.attemptMu.Unlock()
}

func (b *reqBudget) attempts() []string {
	if b == nil {
		return nil
	}
	b.attemptMu.Lock()
	defer b.attemptMu.Unlock()
	return append([]string(nil), b.attemptLog...)
}

// upstreamErrOutcome names an upstream error for the attempt log.
func upstreamErrOutcome(err error) string {
	if isTimeoutErr(err) {
		return "timeout"
	}
	msg := err.Error()
	if i := strings.LastIndex(msg, ": "); i >= 0 {
		msg = msg[i+2:]
	}
	return msg
}

func (b *reqBudget) markUnreachable(ip string) {
	if b != nil && ip != "" {
		b.unreachable.Store(ip, struct{}{})
	}
}

func (b *reqBudget) isUnreachable(ip string) bool {
	if b == nil || ip == "" {
		return false
	}
	_, ok := b.unreachable.Load(ip)
	return ok
}

var (
	errQueryBudgetExceeded = errors.New("resolver: per-request query budget exceeded")
	errRequestDeadline     = errors.New("resolver: per-request deadline exceeded")
)

// charge records one outbound query against the budget and reports whether the
// request has exhausted its query allowance or wall-clock deadline. A nil
// budget (or one with maxQueries <= 0 and no deadline) is unlimited.
func (b *reqBudget) charge() error {
	if b == nil {
		return nil
	}
	if !b.deadline.IsZero() && time.Now().After(b.deadline) {
		return errRequestDeadline
	}
	if b.maxQueries > 0 && b.queries.Add(1) > int64(b.maxQueries) {
		return errQueryBudgetExceeded
	}
	return nil
}

type visitedSet struct {
	ns        map[string]struct{}
	cname     map[string]struct{}
	failedIPs map[string]struct{}
	// triedNS holds the NS hostnames of the current delegation that
	// selectAndResolveNS has already Happy-Eyeballs-resolved. Each is
	// resolved at most once per delegation; one not in it is an alternate
	// even when its glue failed, since glue is the parent's copy and can be
	// stale. Reset on each referral.
	triedNS map[string]struct{}
	// deadNS holds NS hostnames whose resolution failed outright this
	// request. Unlike triedNS it survives referrals and the retry from
	// the root, so a dead NS name is not resolved again at every level.
	deadNS map[string]struct{}
	budget *reqBudget
	// nsAddrName is the NS hostname currently being resolved via
	// resolveNSAddr. Copied into child visited sets so selectAndResolveNS
	// will not Happy-Eyeballs that same hostname again (re-entrancy storm
	// under race: ServFail-all-NS → multi-GiB RSS).
	nsAddrName string
	// lastServers holds the last two servers that responded: the one behind
	// the final answer and, before it, the one that referred to it.
	lastServers [2]string
	// validator replaces the resolver's validator for this request (see
	// retryBogus); nil means the normal one.
	validator *dnssec.Validator
}

func newVisitedSet() *visitedSet {
	return &visitedSet{
		ns:        make(map[string]struct{}, 32),
		cname:     make(map[string]struct{}, 10),
		failedIPs: make(map[string]struct{}, 8),
		budget:    &reqBudget{}, // unlimited; top-level entries attach a configured budget
	}
}

// newVisitedSetWithBudget returns a fresh loop-detection set that shares an
// existing request budget. Used to start a nameserver-address sub-resolution:
// its loop-detection state must be independent (a different query subtree) but
// its query/time budget must keep counting against the same client request.
func newVisitedSetWithBudget(b *reqBudget) *visitedSet {
	v := newVisitedSet()
	if b != nil {
		v.budget = b
	}
	return v
}

// newVisitedSetForNSAddr builds the visitedSet for an NS-address sub-resolution.
// Independent loop keys, shared budget, nsAddrName set for re-entrancy guard.
func newVisitedSetForNSAddr(parent *visitedSet, hostname string) *visitedSet {
	var budget *reqBudget
	if parent != nil {
		budget = parent.budget
	}
	v := newVisitedSetWithBudget(budget)
	if hostname != "" {
		v.nsAddrName = hostname
	} else if parent != nil {
		v.nsAddrName = parent.nsAddrName
	}
	return v
}

// newRequestVisited builds the per-request loop-detection + work-budget object
// for a fresh client request, seeding the budget from config (the global
// query-count backstop and the wall-clock deadline).
func (r *Resolver) newRequestVisited() *visitedSet {
	v := newVisitedSet()
	v.budget.maxQueries = r.config.MaxQueriesPerRequest
	if r.config.RequestTimeout > 0 {
		v.budget.deadline = time.Now().Add(r.config.RequestTimeout)
	}
	return v
}

func (v *visitedSet) Has(key string) bool {
	_, ok := v.ns[key]
	return ok
}

func (v *visitedSet) Add(key string) {
	v.ns[key] = struct{}{}
}

// MarkFailedIP records that an NS address timed out or was otherwise
// unusable for this request so selectAndResolveNS will not re-pick it.
func (v *visitedSet) MarkFailedIP(ip string) {
	if v == nil || ip == "" {
		return
	}
	if v.failedIPs == nil {
		v.failedIPs = make(map[string]struct{}, 8)
	}
	v.failedIPs[ip] = struct{}{}
}

// MarkTriedNS records that hostname was resolved for the current delegation,
// so it is not resolved again nor counted as an alternate.
func (v *visitedSet) MarkTriedNS(hostname string) {
	if v == nil || hostname == "" {
		return
	}
	if v.triedNS == nil {
		v.triedNS = make(map[string]struct{}, 8)
	}
	v.triedNS[strings.ToLower(strings.TrimSuffix(hostname, "."))] = struct{}{}
}

// IsTriedNS reports whether hostname was already resolved for the current
// delegation.
func (v *visitedSet) IsTriedNS(hostname string) bool {
	if v == nil || v.triedNS == nil || hostname == "" {
		return false
	}
	_, ok := v.triedNS[strings.ToLower(strings.TrimSuffix(hostname, "."))]
	return ok
}

// MarkDeadNS records that hostname could not be resolved to any usable
// address for the rest of this request.
func (v *visitedSet) MarkDeadNS(hostname string) {
	if v == nil || hostname == "" {
		return
	}
	if v.deadNS == nil {
		v.deadNS = make(map[string]struct{}, 4)
	}
	v.deadNS[strings.ToLower(strings.TrimSuffix(hostname, "."))] = struct{}{}
}

// IsDeadNS reports whether hostname already failed to resolve this request.
func (v *visitedSet) IsDeadNS(hostname string) bool {
	if v == nil || v.deadNS == nil || hostname == "" {
		return false
	}
	_, ok := v.deadNS[strings.ToLower(strings.TrimSuffix(hostname, "."))]
	return ok
}

// ResetTriedNS forgets the tried hostnames when a referral replaces the
// nameserver set: the same host may serve the child zone at another address.
func (v *visitedSet) ResetTriedNS() {
	if v != nil {
		v.triedNS = nil
	}
}

// IsFailedIP reports whether ip was already marked unusable this request:
// failed in this subtree, or unreachable anywhere in the request.
func (v *visitedSet) IsFailedIP(ip string) bool {
	if v == nil || ip == "" {
		return false
	}
	if v.budget.isUnreachable(ip) {
		return true
	}
	if v.failedIPs == nil {
		return false
	}
	_, ok := v.failedIPs[ip]
	return ok
}

func (v *visitedSet) HasCNAME(name string) bool {
	_, ok := v.cname[strings.ToLower(name)]
	return ok
}

func (v *visitedSet) AddCNAME(name string) {
	v.cname[strings.ToLower(name)] = struct{}{}
}

// nsEntry is an internal representation of a nameserver candidate.
type nsEntry struct {
	hostname string
	ipv4     string
	ipv6     string
}

func toNameServerList(servers []NameServer) []nsEntry {
	result := make([]nsEntry, len(servers))
	for i, s := range servers {
		result[i] = nsEntry{hostname: s.Name, ipv4: s.IPv4, ipv6: s.IPv6}
	}
	return result
}

// delegationToNSList yields one candidate per glue address, so every
// address of a multi-homed NS name is RTT-sorted and tried before the
// delegation is declared unreachable.
func delegationToNSList(delegation []DelegationNS) []nsEntry {
	result := make([]nsEntry, 0, len(delegation))
	for _, d := range delegation {
		result = append(result, nsEntry{hostname: d.Hostname, ipv4: d.IPv4, ipv6: d.IPv6})
		for _, ip := range d.IPv4s {
			if ip != d.IPv4 {
				result = append(result, nsEntry{hostname: d.Hostname, ipv4: ip})
			}
		}
		for _, ip := range d.IPv6s {
			if ip != d.IPv6 {
				result = append(result, nsEntry{hostname: d.Hostname, ipv6: ip})
			}
		}
	}
	return result
}

func removeNSByIP(nameservers []nsEntry, ip string) []nsEntry {
	return excludeNSIP(nameservers, ip)
}

// nsListHasAlternateAddress reports whether any candidate still has a
// non-failed glue or cached A/AAAA that selectAndResolveNS could use
// without recursively resolving the NS hostname.
func nsListHasAlternateAddress(nameservers []nsEntry, visited *visitedSet, r *Resolver) bool {
	for _, ns := range nameservers {
		if ns.ipv4 != "" && (visited == nil || !visited.IsFailedIP(ns.ipv4)) {
			return true
		}
		if ns.ipv6 != "" && (visited == nil || !visited.IsFailedIP(ns.ipv6)) {
			return true
		}
		if r == nil || ns.hostname == "" {
			continue
		}
		// An NS this delegation has not resolved yet is a real alternate:
		// selectAndResolveNS resolves it next. That covers a glueless NS and
		// one whose glue failed, since the parent's glue can be stale. Live,
		// 78.181.in-addr.arpa has four glueless NS and only
		// ns1.ifxnetworks.co answers, and .co publishes three A glue records
		// for it of which only the one its own zone serves works.
		if visited != nil && !visited.IsTriedNS(ns.hostname) && !visited.IsDeadNS(ns.hostname) &&
			!strings.EqualFold(ns.hostname, visited.nsAddrName) {
			return true
		}
		if entry, ok := r.cache.Get(ns.hostname, dns.TypeA, dns.ClassIN); ok {
			for _, rr := range entry.Records {
				if ip, err := dns.ParseA(rr.RData); err == nil {
					if visited == nil || !visited.IsFailedIP(ip.String()) {
						return true
					}
				}
			}
		}
		if entry, ok := r.cache.Get(ns.hostname, dns.TypeAAAA, dns.ClassIN); ok {
			for _, rr := range entry.Records {
				if ip, err := dns.ParseAAAA(rr.RData); err == nil {
					if visited == nil || !visited.IsFailedIP(ip.String()) {
						return true
					}
				}
			}
		}
	}
	return false
}

// excludeNSIP drops nameserver candidates whose only glue is ip, and clears
// matching glue on multi-address entries so a later cache lookup can still
// try alternate addresses for the same hostname.
func excludeNSIP(nameservers []nsEntry, ip string) []nsEntry {
	if ip == "" {
		return nameservers
	}
	result := make([]nsEntry, 0, len(nameservers))
	for _, ns := range nameservers {
		if ns.ipv4 == ip {
			ns.ipv4 = ""
		}
		if ns.ipv6 == ip {
			ns.ipv6 = ""
		}
		// Keep the hostname so alternate cached A/AAAA records can be tried;
		// selectAndResolveNS skips MarkFailedIP addresses.
		if ns.ipv4 == "" && ns.ipv6 == "" && ns.hostname == "" {
			continue
		}
		result = append(result, ns)
	}
	return result
}

func parseIPv4Bytes(ipStr string) []byte {
	parts := strings.Split(ipStr, ".")
	if len(parts) != 4 {
		return nil
	}
	result := make([]byte, 4)
	for i, p := range parts {
		var val int
		for _, c := range p {
			val = val*10 + int(c-'0')
		}
		if val > 255 {
			return nil
		}
		result[i] = byte(val)
	}
	return result
}

// resolveNSAddr resolves a nameserver hostname bypassing the inflight
// coalescer. This prevents deadlock when the NS hostname resolution would
// hit the same inflight key as the caller (e.g., ns1.example.tr while
// already resolving something under example.tr).
//
// parent carries the request budget and nsAddrName re-entrancy guard; a nil
// parent is allowed for diagnostic/trace helpers.
//
// DNSSEC validation is skipped here: glue/NS-address lookups are an internal
// transport step. Validating them re-enters the validator (DNSKEY fetches)
// while Happy Eyeballs still holds the parent request — a deadlock under
// race (TestResolveIterativeDNSSECBogus hung 10m).
func (r *Resolver) resolveNSAddr(name string, qtype uint16, parent *visitedSet) (*ResolveResult, error) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	// RFC 9520 §3 covers NS-address lookups too. Now that an untried
	// glueless NS is resolved after its siblings SERVFAIL, a dead NS name
	// (live: stpa.soft.net, ~9 s to fail) would otherwise be re-resolved by
	// every query into its zone within the failure window.
	if rcode, reason, hit := r.failureCache.Get(name, qtype, dns.ClassIN); hit {
		return &ResolveResult{RCODE: rcode, FailureReason: reason, FromFailureCache: true}, nil
	}
	// Fresh loop-detection state (a distinct query subtree) but the SAME
	// request budget, so NXNS-style NS-address fan-out counts against the
	// originating client request's global query/time allowance.
	result, err := r.resolveIterativeFromInner(
		name, qtype, dns.ClassIN, 0, newVisitedSetForNSAddr(parent, name),
		toNameServerList(r.rootServers), "",
		true, // skipValidation — see doc comment
		nil,
	)
	// A spent request budget says nothing about this NS name, so it is
	// not recorded as the name's failure.
	if err == nil && result != nil && result.RCODE == dns.RCodeServFail &&
		result.FailureReason != "query-budget-exceeded" {
		r.failureCache.Put(name, qtype, dns.ClassIN, result.RCODE, result.FailureReason)
	} else if err == nil && result != nil && result.RCODE != dns.RCodeServFail {
		r.failureCache.Forget(name, qtype, dns.ClassIN)
	}
	return result, err
}

func (r *Resolver) dnsPort() string {
	if r.config.UpstreamPort != "" {
		return r.config.UpstreamPort
	}
	return "53"
}

// verdictToStatus maps the validator's enum verdict onto the string
// representation stored on ResolveResult. Indeterminate is collapsed onto
// "insecure" because the resolver-side switch treats it as non-failing but
// non-Authentic — the same semantics as "insecure" for AD-bit decisions.
func verdictToStatus(v dnssec.ValidationResult) string {
	switch v {
	case dnssec.Secure:
		return "secure"
	case dnssec.Bogus:
		return "bogus"
	default:
		return "insecure"
	}
}

// validateDenialIfEnabled runs the DNSSEC validator over an NXDOMAIN or
// NODATA upstream response and returns the corresponding DNSSECStatus
// string ("secure", "insecure", "bogus", or "" when validation is off).
// Empty string keeps the result unsigned, leaving the caller free to
// classify it as "insecure" by default.
func (r *Resolver) validateDenialIfEnabled(v *dnssec.Validator, response *dns.Message, name string, qtype uint16) string {
	if v == nil {
		return ""
	}
	switch v.ValidateResponse(response, name, qtype) {
	case dnssec.Secure:
		r.metrics.IncDNSSECSecure()
		return "secure"
	case dnssec.Insecure:
		r.metrics.IncDNSSECInsecure()
		return "insecure"
	case dnssec.Bogus:
		r.metrics.IncDNSSECBogus()
		// A bogus denial is exactly the failure mode a zone operator most
		// wants told about — a broken NSEC chain makes every non-existent
		// name in the zone fail, and nothing in the zone's own monitoring
		// would show it. This path has no classified reason (the denial
		// validator returns a bare verdict), so the report carries the
		// generic EDE 6.
		r.reportBogus(response, name, qtype, "")
		return "bogus"
	default:
		return "insecure"
	}
}

// denialResult records the validator's verdict on a denial in result, or
// replaces it with SERVFAIL when the verdict is Bogus.
func (r *Resolver) denialResult(v *dnssec.Validator, response *dns.Message, name string, qtype uint16, result *ResolveResult) *ResolveResult {
	result.DNSSECStatus = r.validateDenialIfEnabled(v, response, name, qtype)
	if result.DNSSECStatus == "bogus" {
		return &ResolveResult{RCODE: dns.RCodeServFail, DNSSECStatus: "bogus"}
	}
	return result
}

// reportBogus forwards a DNSSEC validation failure to the zone's RFC 9567
// agent domain, translating the validator's reason token into the same
// RFC 8914 EDE code the server would send downstream for the same failure.
//
// Sharing dns.BogusReasonToEDE with the server matters: an operator reading
// their agent-domain logs and a client reading its EDE must see one code for
// one event, or correlating the two is guesswork.
func (r *Resolver) reportBogus(response *dns.Message, name string, qtype uint16, reason string) {
	if r.errorReporter.Load() == nil {
		return // reporting disabled — skip before doing any work
	}
	edeCode, _ := dns.BogusReasonToEDE(reason)
	r.reportError(response, name, qtype, edeCode)
}

// combineDNSSECStatus returns the AND of two DNSSEC verdicts along a chain.
// Per RFC 4035 §3.2.3 the AD bit may only be set when every RRset in the
// Answer/Authority sections is Authentic; a chain is therefore only Secure
// when each hop is Secure. Any "bogus" link poisons the whole result.
func combineDNSSECStatus(a, b string) string {
	if a == "bogus" || b == "bogus" {
		return "bogus"
	}
	if a == "secure" && b == "secure" {
		return "secure"
	}
	// Either side is "insecure" (or unknown empty); the chain is not
	// fully Authentic, so report Insecure. Empty stays empty only when
	// validator is disabled on both sides — caller treats empty as
	// insecure for AD purposes anyway.
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	return "insecure"
}

// cacheDelegation stores NS records from a referral response, together with
// any RRSIG records that cover the NS RRset at the same owner. The covering
// RRSIG is signed by the parent zone; it lets a downstream validator (or a
// later direct `NS <zone>` query served from cache) confirm the delegation
// without re-querying the parent.
func (r *Resolver) cacheDelegation(response *dns.Message, zone string) {
	zoneLower := strings.ToLower(zone)
	var nsAndSigs []dns.ResourceRecord
	for _, rr := range response.Authority {
		rrNameLower := strings.ToLower(rr.Name)
		if rrNameLower != zoneLower {
			continue
		}
		switch rr.Type {
		case dns.TypeNS:
			nsAndSigs = append(nsAndSigs, rr)
		case dns.TypeRRSIG:
			parsed, err := dns.ParseRRSIG(rr.RData, 0)
			if err == nil && parsed.TypeCovered == dns.TypeNS {
				nsAndSigs = append(nsAndSigs, rr)
			}
		}
	}
	// Only cache if we actually saw NS records (we may have collected only
	// stray RRSIGs otherwise — useless without their covered rrset).
	hasNS := false
	for _, rr := range nsAndSigs {
		if rr.Type == dns.TypeNS {
			hasNS = true
			break
		}
	}
	if hasNS {
		r.cache.Store(zone, dns.TypeNS, dns.ClassIN, nsAndSigs, nil)
	}
}

// chaseLocalCNAME completes a local-data answer that ends in a CNAME whose
// target lies outside every local zone, by resolving the target normally and
// appending its answer (RFC 1034 §3.6.2). Targets inside the local table were
// already chased by LocalZoneTable. If the outside resolution fails, the
// partial CNAME answer is returned so the client can still chase it itself.
func (r *Resolver) chaseLocalCNAME(lz *LocalZoneTable, local *ResolveResult, qtype, qclass uint16, clientECS *dns.ECSOption, cd bool) *ResolveResult {
	n := len(local.Answers)
	if n == 0 || qtype == dns.TypeCNAME || qtype == dns.TypeANY || local.Answers[n-1].Type != dns.TypeCNAME {
		return local
	}
	target, _, err := dns.DecodeName(local.Answers[n-1].RData, 0)
	if err != nil {
		return local
	}
	target = normalizeName(target)
	// Same precedence as a direct query: local data for the target wins. A
	// nil Lookup means no zone covers it, or a transparent zone does but has
	// nothing at that name, and both go to normal resolution.
	if lz.Lookup(target, qtype, qclass) != nil {
		return local // local chain ended (loop, depth cap, or NODATA)
	}
	ext, err := r.ResolveWithECSAndCD(target, qtype, qclass, clientECS, cd)
	if err != nil || ext == nil {
		return local
	}
	out := *ext
	out.Answers = append(append([]dns.ResourceRecord{}, local.Answers...), ext.Answers...)
	// AD may only be set when every RRset is authenticated (RFC 4035
	// §3.2.3), and the local CNAME is unsigned.
	if out.DNSSECStatus == "secure" {
		out.DNSSECStatus = "insecure"
	}
	return &out
}
