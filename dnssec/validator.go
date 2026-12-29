package dnssec

import (
	"bytes"
	"container/heap"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/labyrinthdns/labyrinth/dns"
)

// rrsigClockSkew is the symmetric tolerance applied to RRSIG inception and
// expiration checks. Real-world clocks drift; without this many otherwise
// valid signatures fail near their boundaries.
const rrsigClockSkew = 60 * time.Second

// maxRRSIGVerifyAttempts caps the number of *expensive* cryptographic
// signature checks the validator will perform for a single RRset before
// it gives up. RFC 4035 §5.3.3 mandates "at least one valid RRSIG"
// suffices, but the walk-every-RRSIG strategy is open to a CPU-exhaustion
// attack: a hostile authoritative can attach an arbitrarily long list
// of garbage RRSIGs, each forcing a DNSKEY fetch + asymmetric verify.
// A cap of 16 covers all realistic scenarios — algorithm rollover with
// 2 algorithms × 2 keys × an outgoing+incoming pair = 8 signatures —
// while bounding the worst-case crypto cost an attacker can induce per
// query. Beyond the cap the validator stops the crypto loop and lets
// the trailing logic settle on Bogus/Indeterminate per the failures
// already observed, which is the safe collapse for "we cannot validate".
const maxRRSIGVerifyAttempts = 16

// MaxRRSIGVerifyAttempts exposes the verify-cap value for the
// observability UI. Operators reading the DNSSEC page can confirm the
// safety-net value without having to grep the source.
func MaxRRSIGVerifyAttempts() int { return maxRRSIGVerifyAttempts }

// maxCryptoVerifyPerResponse bounds the TOTAL expensive signature
// verifications across the whole validation of one response — the answer
// RRset, the trust chain, and every NSEC/NSEC3 denial proof combined. The
// per-RRset maxRRSIGVerifyAttempts cap (16) bounds a single RRset, but KeyTrap
// (CVE-2023-50387) showed that an attacker can spread the cost across multiple
// RRsets (and, critically, the uncapped authority-section RRSIG loops of a
// denial/insecure-delegation proof), so the per-RRset cap alone leaks. This
// response-wide counter is the global backstop every patched resolver added
// (PowerDNS max-signature-validations-per-query=30, Unbound 16 global
// suspensions).
//
// The floor is set by legitimate deep reverse zones: seznam.cz IPv6 PTR under
// 0.0.a.8.4.6.0.0.8.9.5.0.2.0.a.2.ip6.arpa walks ~13 NSEC3 ENTs + several
// NSEC-covered intermediates between RIPE and the signed cut, and alone burns
// ~36 verifies before the answer RRSIG. Cap 32 forced Bogus→public fallback
// on names Cloudflare/Google Secure. 64 clears that chain with rollover
// headroom while still bounding KeyTrap amplification to a small constant
// (maxTrustChainDepth already caps how many ENT skips an attacker can force).
const maxCryptoVerifyPerResponse = 64

// MaxCryptoVerifyPerResponse exposes the per-response crypto budget for the
// observability UI.
func MaxCryptoVerifyPerResponse() int { return maxCryptoVerifyPerResponse }

// cryptoBudget is a per-response signature-verification counter, created once
// per top-level ValidateResponse* call and threaded (variadically, so existing
// direct callers stay unlimited) to every VerifyRRSIG site. One validation runs
// in a single goroutine sequentially, so no atomics are needed.
type cryptoBudget struct {
	used int
	max  int
}

// allow charges one verification and reports whether it is within budget. A nil
// budget (or max <= 0) is unlimited.
func (c *cryptoBudget) allow() bool {
	if c == nil || c.max <= 0 {
		return true
	}
	if c.used >= c.max {
		return false
	}
	c.used++
	return true
}

// budgetFrom unpacks the variadic per-response crypto budget, returning nil
// (unlimited) when a direct caller (e.g. a test) passed none.
func budgetFrom(budget []*cryptoBudget) *cryptoBudget {
	if len(budget) > 0 {
		return budget[0]
	}
	return nil
}

// maxTrustChainDepth caps the number of zone hops the trust-chain
// walker will traverse before giving up. The chain length grows with
// the label count of the signer zone, which a hostile authoritative
// can control via the RRSIG SignerName field. Each chain step does a
// DNSKEY fetch + a DS fetch — both potentially network round-trips.
// A 127-label name (the RFC 1034 §3.1 theoretical maximum) would
// cost 128 round-trips per validation; an attacker pointing many
// queries at us could weaponise this. Real DNSSEC-signed zones top
// out around 5-7 labels (e.g. www.api.staging.eu-west.example.com.),
// but proving that an IPv6 PTR name (34 labels, a chain of 35) lies
// in an unsigned zone walks the name itself; 40 covers that and stays
// far below the RFC-1034 maximum. Beyond the cap the walker returns
// Indeterminate — the chain "could not be completed" — rather than
// Bogus (no signature failed) or Insecure (no positive denial).
const maxTrustChainDepth = 40

// MaxTrustChainDepth exposes the chain-depth cap value (see the
// constant above). Surfaced through /api/dnssec so the UI's safety-
// net panel can reflect the value the resolver is actually enforcing.
func MaxTrustChainDepth() int { return maxTrustChainDepth }

// ValidationResult represents the outcome of DNSSEC validation.
type ValidationResult int

const (
	// Secure means all signatures validated and the chain of trust is intact.
	Secure ValidationResult = iota
	// Insecure means the zone does not have DNSSEC (no RRSIG/DS records).
	Insecure
	// Bogus means signature validation failed - the response cannot be trusted.
	Bogus
	// Indeterminate means validation could not be completed (e.g., missing keys).
	Indeterminate
)

// String returns a human-readable name for the validation result.
func (v ValidationResult) String() string {
	switch v {
	case Secure:
		return "Secure"
	case Insecure:
		return "Insecure"
	case Bogus:
		return "Bogus"
	case Indeterminate:
		return "Indeterminate"
	default:
		return fmt.Sprintf("ValidationResult(%d)", int(v))
	}
}

// Querier is the interface the validator uses to fetch DNSKEY and DS records
// needed for DNSSEC chain-of-trust validation.
type Querier interface {
	// QueryDNSSEC sends a DNS query with the DO (DNSSEC OK) bit set
	// and returns the response.
	QueryDNSSEC(name string, qtype uint16, qclass uint16) (*dns.Message, error)
}

// dnskeyCache holds cached DNSKEY records for a zone.
type dnskeyCache struct {
	keys       []dns.ResourceRecord
	signatures []dns.ResourceRecord
	fetchedAt  time.Time
	ttl        time.Duration
	// node is this entry's eviction-heap node. storeDNSKEY replaces the
	// cached pointer on every insert, including a plain refresh of an
	// existing zone, so an index kept on the entry itself would be thrown
	// away with it; a node reached through this field survives for as long
	// as the map and the heap agree about it.
	node *dnskeyHeapNode
}

// dnskeyHeapNode is the eviction-heap node for one keyCache entry. It is a
// separate struct from the *dnskeyCache it indexes precisely because that
// pointer is reallocated on every refresh — this is the same separate-node
// arrangement security/ratelimit.go uses for its tokenBucket/evictHeapEntry
// pair.
type dnskeyHeapNode struct {
	key       string
	fetchedAt time.Time
	index     int
}

// dnskeyHeap is a min-heap of DNSKEY cache nodes ordered by fetchedAt, so the
// capped eviction costs O(log n) instead of scanning the whole attacker-
// inflatable keyCache while holding v.mu. Same rationale as security/rrl.go's
// rrlEntryHeap, security/ratelimit.go's evictHeap and resolver/infracache.go's
// infraHeap.
type dnskeyHeap []*dnskeyHeapNode

func (h dnskeyHeap) Len() int { return len(h) }
func (h dnskeyHeap) Less(i, j int) bool {
	return h[i].fetchedAt.Before(h[j].fetchedAt)
}
func (h dnskeyHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].index = i
	h[j].index = j
}

func (h *dnskeyHeap) Push(x interface{}) {
	// The heap only ever holds *dnskeyHeapNode; comma-ok documents that.
	n, _ := x.(*dnskeyHeapNode)
	n.index = len(*h)
	*h = append(*h, n)
}

func (h *dnskeyHeap) Pop() interface{} {
	old := *h
	last := len(old) - 1
	n := old[last]
	old[last] = nil
	n.index = -1
	*h = old[:last]
	return n
}

// MaxDNSKEYCacheEntries caps the validator's keyCache to bound the
// memory footprint of an attacker who controls many DNSSEC-signed
// zones. Each cache entry stores the full DNSKEY RRset for one zone
// — RSA-2048 keys are 256 bytes of wire format, plus RDATA framing
// and slice headers ~1 KB per entry in practice — so an attacker
// driving the resolver to fetch DNSKEYs for distinct zones can pin
// gigabytes of cache with normal query rates. 50k zones is well
// above any realistic resolver workload (the top of the DNSSEC-
// signed namespace plus active deep zones rarely exceeds 10k) and
// small enough that the worst-case footprint stays bounded. LRU
// eviction on insert past the cap drops the entry with the oldest
// fetchedAt — a zone we haven't refreshed in the longest is the
// right one to lose; if we hit it again it just costs one upstream
// DNSKEY query to re-populate.
const MaxDNSKEYCacheEntries = 50_000

// storeDNSKEY caches a fetched DNSKEY RRset for a zone, enforcing the entry
// cap with LRU eviction on insert past MaxDNSKEYCacheEntries. Existing-zone
// refreshes are exempt from the cap because they replace in place and don't
// grow the map.
func (v *Validator) storeDNSKEY(zone string, keys, signatures []dns.ResourceRecord, ttl time.Duration) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if _, exists := v.keyCache[zone]; !exists && len(v.keyCache) >= MaxDNSKEYCacheEntries {
		v.evictOldestDNSKEYLocked()
	}
	entry := &dnskeyCache{
		keys:       keys,
		signatures: signatures,
		fetchedAt:  time.Now(),
		ttl:        ttl,
	}
	// The cached pointer is replaced on every insert, refresh included, so
	// the heap node is a separate object reached from the entry rather than
	// an index stored on it. The previous node for this zone is left in the
	// heap as a stale one; the identity check in evictOldestDNSKEYLocked
	// skips it.
	node := &dnskeyHeapNode{key: zone, fetchedAt: entry.fetchedAt}
	entry.node = node
	v.keyCache[zone] = entry
	heap.Push(&v.keyHeap, node)
}

// evictOldestDNSKEYLocked drops the keyCache entry with the oldest fetchedAt
// timestamp, in O(log n) through keyHeap rather than by scanning the whole
// attacker-inflatable keyCache while holding v.mu. Caller holds v.mu in write
// mode; only runs on insert after the cap is reached.
func (v *Validator) evictOldestDNSKEYLocked() {
	// A refresh replaces the cached pointer and leaves the previous node in
	// the heap, so the heap legitimately carries more nodes than the map has
	// entries. Compact once stale nodes dominate, which keeps the heap from
	// outgrowing the map across repeated refreshes.
	if len(v.keyHeap) > len(v.keyCache)*2+1 {
		v.rebuildDNSKEYHeapLocked()
	}

	for v.keyHeap.Len() > 0 {
		n, _ := heap.Pop(&v.keyHeap).(*dnskeyHeapNode)
		// Skip stale nodes: one whose entry was already evicted or replaced
		// by a later fetch of the same zone.
		if cur, ok := v.keyCache[n.key]; ok && cur.node == n {
			delete(v.keyCache, n.key)
			return
		}
	}

	// The heap drained without yielding a live node, so it no longer covers
	// the map. Rebuild from the map and evict from that, so the cap always
	// holds even if some caller populated keyCache directly.
	if len(v.keyCache) > 0 {
		v.rebuildDNSKEYHeapLocked()
		n, _ := heap.Pop(&v.keyHeap).(*dnskeyHeapNode)
		delete(v.keyCache, n.key)
	}
}

// rebuildDNSKEYHeapLocked reseeds the eviction heap from the live map, which
// also links each entry to its node. Caller holds v.mu in write mode.
func (v *Validator) rebuildDNSKEYHeapLocked() {
	h := make(dnskeyHeap, 0, len(v.keyCache))
	for zone, e := range v.keyCache {
		n := &dnskeyHeapNode{key: zone, fetchedAt: e.fetchedAt}
		e.node = n
		heap.Push(&h, n)
	}
	v.keyHeap = h
}

// inflightFetch coordinates concurrent fetchers for the same key, so that
// N parallel validations of records signed by the same zone share a single
// outbound DNSKEY/DS query instead of stampeding the upstream. The first
// goroutine to arrive does the work; the rest wait on `done` and then read
// the shared result.
type inflightFetch struct {
	done       chan struct{}
	keys       []dns.ResourceRecord
	signatures []dns.ResourceRecord
	dss        []*dns.DSRecord
	// dsAnswer carries the full answer section so positive DS RRsets can be
	// authenticated with the parent's already-trusted keys.
	dsAnswer []dns.ResourceRecord
	// denialAuth carries the authority section of an empty-DS response so
	// the caller can authenticate the parent's denial of DS per
	// RFC 4035 §5.2 / RFC 5155 §10.4. Without authenticated denial, an
	// off-path attacker spoofing a NOERROR-empty DS answer can downgrade
	// a previously-Secure child zone to Insecure.
	denialAuth []dns.ResourceRecord
	err        error
}

// Validator performs DNSSEC signature verification and trust chain validation.
type Validator struct {
	querier      Querier
	trustAnchors []dns.DSRecord
	logger       *slog.Logger

	// allowSHA1 enables acceptance of weak SHA1-based primitives:
	// RSASHA1 (algorithm 5) RRSIGs and SHA1 (digest type 1) DS records.
	// Default false. Per RFC 8624 / draft-ietf-dnsop-rfc8624-bis these are
	// "MUST NOT" for signing; modern resolvers (Unbound, BIND ≥ 9.18) reject
	// them by default. Set true only for legacy zones that have not migrated.
	//
	// atomic.Bool wrapper publishes the value with the right barrier so
	// the resolver.Resolver startup goroutine's
	// `res.SetDNSSECAllowSHA1(...)` is visible to the DNS handler goroutines
	// that call `isWeakRRSIGAlg` / `isWeakDSDigest` on every signed RR. The
	// writer runs in the same startup goroutine that calls EnableDNSSEC
	// (after PrimeRootHints completes), and DNS handlers are already
	// serving by then — so a plain bool field has a publication race
	// identical to the v0.8.16 dnssecValidator race: queries landing in
	// the gap between EnableDNSSEC and SetDNSSECAllowSHA1 use the default
	// (false), even when the operator opted in to legacy SHA1 acceptance.
	allowSHA1 atomic.Bool

	mu       sync.RWMutex
	keyCache map[string]*dnskeyCache
	// keyHeap is a min-heap over the same entries, ordered by fetchedAt, so
	// a capped eviction costs O(log n) rather than scanning the whole
	// attacker-inflatable keyCache while holding v.mu. A refresh replaces the
	// cached pointer and leaves the previous node behind as a stale one;
	// evictOldestDNSKEYLocked skips those and compacts the heap when they
	// accumulate.
	keyHeap dnskeyHeap

	// inflight coalesces concurrent DNSKEY/DS fetches. Without this, a cold
	// validator cache hit by N parallel queries would launch N identical
	// upstream queries to the same zone; under load that turns a brief
	// cache miss into a thundering herd against the auth server.
	inflightMu     sync.Mutex
	inflightDNSKEY map[string]*inflightFetch
	inflightDS     map[string]*inflightFetch

	// ntaStore is the per-validator Negative Trust Anchor registry
	// (RFC 7646). When non-nil, ValidateResponse consults it before
	// running the trust-chain walk. Any qname covered by an active NTA
	// short-circuits to Insecure with reason ReasonNTAOverride. The
	// store is optional: validators constructed via NewValidator get
	// a nil store and behave exactly as before. Operators wire one in
	// via SetNTAStore. atomic.Pointer makes SetNTAStore / NTAStore /
	// validation-path Load race-free without taking a mutex on the
	// hot validation path; GetOrCreateNTAStore uses CAS for safe
	// lazy-init from concurrent admin POSTs to /api/dnssec/nta.
	ntaStore atomic.Pointer[NTAStore]

	// ntaMatches is incremented every time an NTA hides a validation
	// outcome. Surfaced via NTAMatches() for the observability layer.
	ntaMatches atomic.Int64

	// insecureZones remembers authenticated insecure delegations (zone →
	// expiry) so unsigned answers from the same zone do not each cost a DS
	// lookup. Guarded by mu.
	insecureZones map[string]time.Time

	// operatorZone reports names the operator pointed at specific servers
	// (stub zones). See SetOperatorZones.
	operatorZone func(name string) bool

	// rolloverValidates counts successful validations where at least one
	// prior RRSIG candidate was skipped (expired, not-yet-valid, algorithm
	// mismatch, missing DNSKEY). An active zone algorithm rollover (RFC
	// 4035 §4.6) produces this pattern: the old RRSIG fails but the new
	// one succeeds. Surfaced via RolloverValidates().
	rolloverValidates atomic.Int64
}

// NewValidator creates a new DNSSEC Validator that uses the given Querier to
// fetch DNSKEY/DS records and the root trust anchors for chain validation.
func NewValidator(querier Querier, logger *slog.Logger) *Validator {
	if logger == nil {
		logger = slog.Default()
	}
	return &Validator{
		querier:        querier,
		trustAnchors:   RootDSRecords,
		logger:         logger,
		keyCache:       make(map[string]*dnskeyCache),
		inflightDNSKEY: make(map[string]*inflightFetch),
		inflightDS:     make(map[string]*inflightFetch),
		insecureZones:  make(map[string]time.Time),
	}
}

// SetOperatorZones installs a predicate for names served by servers the
// operator configured by hand. Such zones are often internal names that the
// public tree denies, so missing signatures there are not held against them.
// Must be called before the validator is in use.
func (v *Validator) SetOperatorZones(match func(name string) bool) {
	v.operatorZone = match
}

// maxInsecureZones bounds insecureZones; maxInsecureZoneTTL bounds how long an
// entry may outlive the zone being signed.
const (
	maxInsecureZones   = 50_000
	maxInsecureZoneTTL = time.Hour
)

// ForRetry returns a validator with v's policy but none of its cached keys,
// reading DNSKEY and DS records through q. Use it to judge a second answer after
// a Bogus one: the first verdict may rest on records from the same bad server.
func (v *Validator) ForRetry(q Querier) *Validator {
	n := NewValidator(q, v.logger)
	n.trustAnchors = v.trustAnchors
	n.operatorZone = v.operatorZone
	n.allowSHA1.Store(v.allowSHA1.Load())
	n.ntaStore.Store(v.ntaStore.Load())
	return n
}

// ForgetKeys drops the cached DNSKEY RRsets of name and the zones above it.
func (v *Validator) ForgetKeys(name string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, zone := range buildZoneChain(name) {
		delete(v.keyCache, zone)
	}
}

// storeInsecureZone records an authenticated denial of zone's DS for as long
// as the shortest-lived record of the proof.
func (v *Validator) storeInsecureZone(zone string, proof []dns.ResourceRecord) {
	ttl := maxInsecureZoneTTL
	for _, rr := range proof {
		ttl = min(ttl, time.Duration(rr.TTL)*time.Second)
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if len(v.insecureZones) >= maxInsecureZones {
		clear(v.insecureZones) // costs at most one DS lookup per zone again
	}
	v.insecureZones[strings.ToLower(normalizeName(zone))] = time.Now().Add(ttl)
}

// underInsecureZone reports whether name is at or below a remembered insecure
// delegation.
func (v *Validator) underInsecureZone(name string) bool {
	now := time.Now()
	v.mu.RLock()
	defer v.mu.RUnlock()
	for _, zone := range buildZoneChain(strings.ToLower(name)) {
		if now.Before(v.insecureZones[zone]) {
			return true
		}
	}
	return false
}

// settleUnauthenticated decides about a response that no usable signature
// vouches for: signatures absent, only of kinds we cannot verify, or made by
// keys the zone does not publish. All of that is under the control of whoever
// sent the response, so it is acceptable only where the DS chain does not
// require signatures (RFC 4035 §4.3, §5.2; Unbound's harden-dnssec-stripped).
// verdict and reason are the ones to keep where the check does not apply.
//
// A chain that cannot be determined (DS or DNSKEY lookup failed) does not
// excuse the response either: whoever strips the signatures can drop those
// lookups too. The one exception is a denial the parent did sign, but with more
// NSEC3 iterations than we compute, which RFC 9276 §3.2 treats as insecure.
func (v *Validator) settleUnauthenticated(qname string, qtype uint16, verdict ValidationResult, reason FailureReason) (ValidationResult, FailureReason) {
	if qtype == dns.TypeRRSIG { // signatures are not themselves signed
		return verdict, reason
	}
	if v.operatorZone != nil && v.operatorZone(qname) {
		return verdict, reason
	}
	if v.underInsecureZone(qname) {
		return Insecure, reason
	}
	// Below the depth cap only the ancestors are walked: a longer name must
	// not be a way around the check.
	zones := buildZoneChain(qname)
	zone := zones[min(len(zones), maxTrustChainDepth)-1]
	// A budget of its own, so junk signatures in the response cannot use up
	// what the proof needs.
	chain, chainReason := v.validateTrustChainForKeyReason(zone, nil, nil, nil, &cryptoBudget{max: maxCryptoVerifyPerResponse})
	switch {
	case chain == Insecure, chainReason == ReasonNSEC3Iterations:
		return Insecure, reason
	case chain == Indeterminate:
		v.logger.Debug("unauthenticated response and no way to tell whether the zone is signed", "qname", qname, "qtype", qtype)
		return Bogus, ReasonChainUnavailable
	}
	v.logger.Debug("unauthenticated response in a signed zone", "qname", qname, "qtype", qtype)
	return Bogus, reasonOr(reason, ReasonRRSIGsMissing)
}

// SetNTAStore wires a Negative Trust Anchor (RFC 7646) registry into
// the validator. Pass nil to disable NTA enforcement. Once set, every
// ValidateResponse call consults the store first; matching qnames are
// short-circuited to Insecure with ReasonNTAOverride before any
// chain work runs.
func (v *Validator) SetNTAStore(store *NTAStore) {
	v.ntaStore.Store(store)
}

// NTAStore returns the configured store, or nil if none is wired.
// Operator-facing UI reads from here.
func (v *Validator) NTAStore() *NTAStore {
	return v.ntaStore.Load()
}

// GetOrCreateNTAStore returns the configured NTA store, creating an
// empty one and wiring it in atomically if none is set. Safe to call
// from multiple goroutines: the first caller wins the CAS, losers
// observe the winner's store. This closes the lazy-init TOCTOU on
// the /api/dnssec/nta admin handler where two concurrent POSTs could
// each create a fresh store, the loser's store.Add would write to an
// orphaned store, and the NTA would silently never take effect.
func (v *Validator) GetOrCreateNTAStore() *NTAStore {
	if store := v.ntaStore.Load(); store != nil {
		return store
	}
	// Whichever goroutine wins the CAS, every caller returns the one
	// installed store.
	v.ntaStore.CompareAndSwap(nil, NewNTAStore())
	return v.ntaStore.Load()
}

// NTAMatches reports the cumulative count of validations short-
// circuited by an NTA match. Surfaced via /api/stats so operators can
// see whether an NTA is actually doing anything.
func (v *Validator) NTAMatches() int64 {
	return v.ntaMatches.Load()
}

// RolloverValidates returns the number of validated responses where the
// first RRSIG candidate failed but a subsequent one succeeded — a pattern
// characteristic of zone algorithm rollovers (RFC 4035 §4.6) or multi-signer
// transitions (RFC 8901).
func (v *Validator) RolloverValidates() int64 {
	return v.rolloverValidates.Load()
}

// AllowSHA1 toggles acceptance of RSASHA1 RRSIGs and SHA1 DS digests.
// When false (the default), responses that depend on SHA1 are treated as
// insecure (as if the zone published no signatures we can validate).
func (v *Validator) AllowSHA1(allow bool) {
	v.allowSHA1.Store(allow)
}

// SHA1Allowed reports the current allowSHA1 setting. Used by callers that
// advertise their accepted primitives via RFC 6975 DAU/DHU options — the
// advertised list must match what the validator will actually accept.
func (v *Validator) SHA1Allowed() bool {
	return v.allowSHA1.Load()
}

// isWeakRRSIGAlg reports whether the algorithm is on the weak/deprecated list
// the validator rejects by default. Currently only RSASHA1.
func (v *Validator) isWeakRRSIGAlg(alg uint8) bool {
	if v.allowSHA1.Load() {
		return false
	}
	return alg == dns.AlgRSASHA1
}

// isUnsupportedRRSIGAlg reports whether we lack a signature verifier for
// this algorithm. Per RFC 6840 §5.2 a validator that does not recognize an
// algorithm MUST treat the RRSIG as if it had not been signed, which means
// returning Insecure (not Bogus) when an unsupported-algo signature is the
// only thing offered. ED448 (16) is the common practical example: it is
// well-formed DNSSEC but Go's stdlib has no ed448 verifier and the codebase
// has not pulled in an external crypto dep.
func (v *Validator) isUnsupportedRRSIGAlg(alg uint8) bool {
	switch alg {
	case dns.AlgRSASHA1, dns.AlgRSASHA256, dns.AlgRSASHA512,
		dns.AlgECDSAP256, dns.AlgECDSAP384, dns.AlgED25519:
		return false
	}
	return true
}

// isWeakDSDigest reports whether the DS digest type cannot be used to
// authenticate a DNSKEY:
//
//   - DigestSHA1 (1) — RFC 8624 §3.3 deprecated; honoured only when
//     the operator explicitly opted in via allowSHA1.
//   - DigestReserved (0) — RFC 4509 §2.4 / RFC 8624 §3.3 hard
//     constraint: digest type 0 is IANA-reserved and MUST NOT be used
//     for validation regardless of the allowSHA1 toggle. If the parent
//     publishes ONLY digest-type-0 DS records the delegation has no
//     usable DS and falls to Insecure (RFC 4035 §5.2).
//
// Prefer isSupportedDSDigest when selecting among multiple DS digests:
// GOST R 34.11-94 (type 3) is neither "weak" nor implementable here, and
// treating it as a candidate for RFC 4509 "strongest" selection caused
// SHA-256 DS siblings to be ignored (live: as8758.net → Bogus → fallback).
func (v *Validator) isWeakDSDigest(d uint8) bool {
	if d == dns.DigestReserved {
		return true
	}
	if v.allowSHA1.Load() {
		return false
	}
	return d == dns.DigestSHA1
}

// isSupportedDSDigest reports whether VerifyDS can compute this digest
// type under the current policy. Used by strongest-DS selection so an
// unimplemented digest (GOST type 3, private/experimental numbers) cannot
// outrank SHA-256/SHA-384 and leave the chain with zero usable DS matches.
func (v *Validator) isSupportedDSDigest(d uint8) bool {
	if v.isWeakDSDigest(d) {
		return false
	}
	switch d {
	case dns.DigestSHA1, dns.DigestSHA256, dns.DigestSHA384:
		return true
	default:
		return false
	}
}

// ValidationStep captures one RRSIG-attempt outcome inside a validation pass.
// It is produced by ValidateResponseDetailed and exposed to diagnostic tools
// (the DNS lookup trace UI) so an operator can see exactly which signature
// the validator considered, what it covered, and why it was accepted or
// rejected. Plain ValidateResponse callers do not pay for this — they get the
// same single verdict as before.
type ValidationStep struct {
	Stage       string // "skip-weak", "skip-unsupported", "no-rrset", "expired", "not-yet", "out-of-bailiwick", "no-dnskey", "no-matching-key", "verify-failed", "verify-ok", "trust-chain"
	Signer      string
	Owner       string
	KeyTag      uint16
	Algorithm   uint8
	TypeCovered uint16
	Labels      uint8
	Outcome     string // "ok", "bogus", "insecure", "indeterminate", "skipped"
	Detail      string
}

// ValidateResponse validates DNSSEC signatures in a DNS response.
// It checks RRSIG records in the answer section and validates the
// trust chain from the signer back to the root trust anchors.
// For NXDOMAIN/NODATA responses, it also validates NSEC3 proofs.
func (v *Validator) ValidateResponse(response *dns.Message, qname string, qtype uint16) ValidationResult {
	verdict, _, _ := v.validateResponseImpl(response, qname, qtype, false)
	return verdict
}

// ValidateResponseWithReason returns the same verdict as ValidateResponse
// plus a FailureReason that classifies why a Bogus / Indeterminate verdict
// was reached. Callers can map the reason to an RFC 8914 EDE info code so
// that "RRSIG expired" and "no DNSKEY by key tag" don't collapse into the
// generic EDE 6. For Secure verdicts the reason is ReasonNone.
//
// Like ValidateResponse, this path does not allocate per-RRSIG steps.
func (v *Validator) ValidateResponseWithReason(response *dns.Message, qname string, qtype uint16) (ValidationResult, FailureReason) {
	verdict, _, reason := v.validateResponseImpl(response, qname, qtype, false)
	return verdict, reason
}

// ValidateResponseDetailed returns the same verdict as ValidateResponse plus
// a per-RRSIG step log for diagnostic UIs. Each step records the algorithm,
// key tag, signer, type covered, labels, and outcome so a human can see why
// the validator settled on Secure / Insecure / Bogus / Indeterminate.
//
// Plain ValidateResponse callers do not pay for this — they get the same
// single verdict and no allocated step slice.
func (v *Validator) ValidateResponseDetailed(response *dns.Message, qname string, qtype uint16) (ValidationResult, []ValidationStep) {
	verdict, steps, _ := v.validateResponseImpl(response, qname, qtype, true)
	return verdict, steps
}

// validateResponseImpl is the unified routine behind both public entrypoints.
// When collect is false `steps` is left nil — the hot path stays allocation-free.
// The FailureReason result classifies the cause when verdict is not Secure
// so callers can map it to an RFC 8914 EDE info code.
func (v *Validator) validateResponseImpl(response *dns.Message, qname string, qtype uint16, collect bool) (ValidationResult, []ValidationStep, FailureReason) {
	var steps []ValidationStep
	push := func(s ValidationStep) {
		if collect {
			steps = append(steps, s)
		}
	}
	if response == nil {
		return Insecure, steps, ReasonNone
	}

	// Per-response crypto budget: the global KeyTrap backstop shared across the
	// answer RRset, the trust chain, and every denial proof in this validation.
	budget := &cryptoBudget{max: maxCryptoVerifyPerResponse}

	// Per-response NSEC3 hash budget: bounds SHA-1 hash computation cost from
	// NSEC3 denial proofs (CVE-2023-50868). Separate from the cryptoBudget
	// because hashing is a different (cheaper-per-unit) operation than signature
	// verification; an attacker can trigger many hashes before hitting the
	// signature-verify cap. 600 units at 100 iterations/record = 6 hashes;
	// realistic proofs use 2-4 hashes at < 100 iterations.
	nsec3Budget := &nsec3HashBudget{max: 600}

	// RFC 7646 §1: a Negative Trust Anchor for the queried subtree
	// suppresses validation. The operator installed it precisely
	// because the zone's chain is broken; we honour that decision
	// before doing any signature work. The verdict is Insecure (not
	// Bogus or Secure) — "we deliberately stopped looking", which is
	// what the RFC 8914 EDE consumer should see too.
	if store := v.ntaStore.Load(); store != nil {
		if nta, matched := store.Match(qname); matched {
			v.ntaMatches.Add(1)
			push(ValidationStep{
				Stage:   "nta-override",
				Outcome: "insecure",
				Detail:  fmt.Sprintf("NTA active for %q (expires %s)", nta.Zone, nta.Expiry.Format(time.RFC3339)),
			})
			return Insecure, steps, ReasonNTAOverride
		}
	}

	// Handle NXDOMAIN/NODATA: validate NSEC3 proofs in authority section
	rcode := response.Header.RCODE()
	if rcode == dns.RCodeNXDomain || (rcode == dns.RCodeNoError && len(response.Answers) == 0) {
		verdict := v.validateDenialResponseN(response, qname, qtype, []*cryptoBudget{budget}, []*nsec3HashBudget{nsec3Budget})
		push(ValidationStep{Stage: "denial", Outcome: verdictToOutcome(verdict), Detail: "NSEC/NSEC3 denial proof"})
		reason := ReasonNone
		if verdict == Bogus {
			reason = ReasonOther
			if len(filterRRSet(response.Authority, dns.TypeRRSIG)) == 0 {
				reason = ReasonRRSIGsMissing
			}
		}
		return verdict, steps, reason
	}

	if len(response.Answers) == 0 {
		return Insecure, steps, ReasonNone
	}

	// Collect RRSIG records together with their owner names, plus the
	// non-RRSIG answer RRs. RFC 4034 §3 fixes the RRSIG owner == covered
	// RRset owner — we need the owner to filter the RRset correctly when
	// a response carries records of the same type at multiple owners
	// (e.g. chained CNAMEs returned by an auth that follows the chain
	// in-zone, or multi-owner NSEC3 sets). Filtering only by type would
	// combine RRsets from different owners and break signature verification.
	var rrsigs []rrsigWithOwner
	var answerRRs []dns.ResourceRecord

	for _, rr := range response.Answers {
		if rr.Type == dns.TypeRRSIG {
			parsed, err := dns.ParseRRSIG(rr.RData, 0)
			if err != nil {
				v.logger.Debug("failed to parse RRSIG", "error", err)
				push(ValidationStep{Stage: "parse-rrsig", Outcome: "skipped", Detail: err.Error()})
				continue
			}
			rrsigs = append(rrsigs, rrsigWithOwner{rrsig: parsed, owner: rr.Name, class: rr.Class})
		} else {
			answerRRs = append(answerRRs, rr)
		}
	}

	// No RRSIG at all: fine for an unsigned zone, stripped otherwise.
	if len(rrsigs) == 0 {
		verdict, reason := v.settleUnauthenticated(qname, qtype, Insecure, ReasonNone)
		push(ValidationStep{Stage: "no-rrsigs", Outcome: verdictToOutcome(verdict), Detail: "answer section has no RRSIG"})
		return verdict, steps, reason
	}

	// RFC 4035 §5.3.3: a Secure RRset is one for which AT LEAST ONE valid
	// RRSIG exists. The validator must not give up after the first signature
	// failure — multiple signatures over the same RRset are common during key
	// rollover (old key still publishing, new key already publishing) and a
	// strict short-circuit would convert every rollover into resolver outage.
	//
	// Strategy: walk every usable RRSIG; remember the strongest failure mode
	// (Bogus > Indeterminate > Insecure) so that if none validate we can
	// return the right "why" instead of always saying Indeterminate. Track
	// the specific cause too so callers can pick an RFC 8914 EDE info code.
	usableRRSIGs := 0
	sawBogus := false
	sawIndeterminate := false
	sawUnsupportedAlg := false
	bogusReason := ReasonNone
	indetReason := ReasonNone
	// setBogusReason records the first specific bogus cause we see. Later
	// causes do not overwrite — the first signature failure is usually the
	// most informative for the operator looking at the EDE.
	setBogusReason := func(r FailureReason) {
		if bogusReason == ReasonNone {
			bogusReason = r
		}
	}
	setIndetReason := func(r FailureReason) {
		if indetReason == ReasonNone {
			indetReason = r
		}
	}

	skewI := int64(rrsigClockSkew / time.Second)
	nowI := time.Now().Unix()

	// verifyAttempts counts the number of expensive crypto verifications
	// already performed for this RRset. Beyond maxRRSIGVerifyAttempts we
	// stop walking the RRSIG list — an attacker cannot make us spend
	// unbounded CPU by stuffing the answer with garbage signatures.
	verifyAttempts := 0

	type rrsetKey struct {
		owner string
		typ   uint16
		class uint16
	}
	relevantRRsets := make(map[rrsetKey]bool)
	for _, rr := range answerRRs {
		// Only RRsets that answer this qname/qtype (or redirect it) must be
		// authenticated here. Auths often append out-of-bailiwick follow-on
		// data after a cross-zone CNAME (live: reverse PTR → unsigned
		// mta.norwoodlight.com); those RRs are validated on the chase hop.
		// Requiring them here falsely Bogus'es a Secure CNAME whenever any
		// sibling RRSIG also failed (rollover algs), forcing public-resolver
		// fallback.
		if !answerRRsetRelevant(rr.Name, rr.Type, qname, qtype) {
			continue
		}
		relevantRRsets[rrsetKey{
			owner: strings.ToLower(strings.TrimSuffix(rr.Name, ".")),
			typ:   rr.Type,
			class: rr.Class,
		}] = false
	}
	validatedChains := make(map[string]ValidationResult)
	chainReasons := make(map[string]FailureReason)
	validatedRRsetCount := 0

	for _, rs := range rrsigs {
		rrsig := rs.rrsig
		// Algorithm policy: skip RRSIGs we refuse to validate (e.g. RSASHA1)
		// or that use an algorithm we cannot verify (ED448). Either way the
		// effect on `usableRRSIGs` is the same — without a verifiable
		// signature the validator falls back to Insecure per RFC 6840 §5.2.
		baseStep := ValidationStep{
			Signer:      normalizeName(rrsig.SignerName),
			Owner:       rs.owner,
			KeyTag:      rrsig.KeyTag,
			Algorithm:   rrsig.Algorithm,
			TypeCovered: rrsig.TypeCovered,
			Labels:      rrsig.Labels,
		}
		if v.isWeakRRSIGAlg(rrsig.Algorithm) {
			v.logger.Debug("skipping RRSIG with weak algorithm",
				"algorithm", rrsig.Algorithm,
				"signer", rrsig.SignerName)
			step := baseStep
			step.Stage = "skip-weak"
			step.Outcome = "skipped"
			step.Detail = "algorithm on weak/deprecated list"
			push(step)
			continue
		}
		if v.isUnsupportedRRSIGAlg(rrsig.Algorithm) {
			v.logger.Debug("skipping RRSIG with unsupported algorithm",
				"algorithm", rrsig.Algorithm,
				"signer", rrsig.SignerName)
			step := baseStep
			step.Stage = "skip-unsupported"
			step.Outcome = "skipped"
			step.Detail = "no verifier for this algorithm"
			push(step)
			sawUnsupportedAlg = true
			continue
		}
		usableRRSIGs++

		// Filter the RRset by both type AND owner — per RFC 4034 §3 the
		// covered RRset shares the RRSIG's owner name. Owner-blind filtering
		// would mix in same-type records from other owners and produce a
		// false Bogus.
		rrset := filterRRSetByOwnerAndClass(answerRRs, rrsig.TypeCovered, rs.owner, rs.class)
		if len(rrset) == 0 {
			v.logger.Debug("no RRs matching RRSIG type covered",
				"type_covered", rrsig.TypeCovered,
				"owner", rs.owner,
				"signer", rrsig.SignerName)
			step := baseStep
			step.Stage = "no-rrset"
			step.Outcome = "skipped"
			step.Detail = "no RRs match (type, owner) of this RRSIG"
			push(step)
			continue
		}

		// Check RRSIG time validity (with small clock-skew tolerance).
		// Promote to int64 to avoid uint32 wrap when Expiration is near 0xFFFFFFFF
		// (e.g. test fixtures or signatures with very long lifetimes).
		incI := int64(rrsig.Inception)
		expI := int64(rrsig.Expiration)
		if nowI+skewI < incI {
			v.logger.Debug("RRSIG not yet valid; trying next",
				"inception", rrsig.Inception, "now", nowI)
			sawBogus = true
			setBogusReason(ReasonSignatureNotYetValid)
			step := baseStep
			step.Stage = "not-yet"
			step.Outcome = "bogus"
			step.Detail = fmt.Sprintf("inception=%d > now=%d", rrsig.Inception, nowI)
			push(step)
			continue
		}
		if nowI > expI+skewI {
			v.logger.Debug("RRSIG expired; trying next",
				"expiration", rrsig.Expiration, "now", nowI)
			sawBogus = true
			setBogusReason(ReasonSignatureExpired)
			step := baseStep
			step.Stage = "expired"
			step.Outcome = "bogus"
			step.Detail = fmt.Sprintf("expiration=%d < now=%d", rrsig.Expiration, nowI)
			push(step)
			continue
		}

		// Bailiwick check: the signer must be an ancestor (or equal to) qname.
		// Refuses cross-zone signature attacks where an attacker injects an
		// RRSIG whose SignerName points to an unrelated zone they control.
		signerZone := normalizeName(rrsig.SignerName)
		if !isInBailiwick(qname, signerZone) {
			v.logger.Debug("RRSIG signer not in bailiwick of qname; trying next",
				"signer", signerZone, "qname", qname)
			sawBogus = true
			setBogusReason(ReasonOther)
			step := baseStep
			step.Stage = "out-of-bailiwick"
			step.Outcome = "bogus"
			step.Detail = fmt.Sprintf("signer %q not ancestor of %q", signerZone, qname)
			push(step)
			continue
		}

		// Fetch the complete DNSKEY RRset and its signatures. The answer's
		// signing key is not trusted merely because it appeared beside a KSK.
		dnskeys, dnskeySignatures, err := v.fetchDNSKEYRRSet(signerZone)
		if err != nil {
			v.logger.Debug("failed to fetch DNSKEYs; trying next",
				"zone", signerZone, "error", err)
			sawIndeterminate = true
			setIndetReason(ReasonDNSKEYMissing)
			step := baseStep
			step.Stage = "no-dnskey"
			step.Outcome = "indeterminate"
			step.Detail = fmt.Sprintf("DNSKEY fetch failed: %v", err)
			push(step)
			continue
		}

		// Locate the candidate first so an invalid answer signature remains a
		// hard Bogus result even when the key's chain is temporarily incomplete.
		matchingKey, err := findMatchingDNSKEY(dnskeys, rrsig.KeyTag, rrsig.Algorithm)
		if err != nil {
			v.logger.Debug("no matching DNSKEY found; trying next",
				"key_tag", rrsig.KeyTag, "zone", signerZone)
			sawIndeterminate = true
			setIndetReason(ReasonNoMatchingDNSKEY)
			step := baseStep
			step.Stage = "no-matching-key"
			step.Outcome = "indeterminate"
			step.Detail = fmt.Sprintf("no DNSKEY with key_tag=%d alg=%d at %s", rrsig.KeyTag, rrsig.Algorithm, signerZone)
			push(step)
			continue
		}

		// M5.5 — cap expensive crypto work. Once we've spent
		// maxRRSIGVerifyAttempts cycles on this RRset we stop walking
		// further RRSIGs even if more are present. A hostile auth that
		// attached 1000 garbage RRSIGs cannot make us spend 1000 verifies.
		if verifyAttempts >= maxRRSIGVerifyAttempts || !budget.allow() {
			step := baseStep
			step.Stage = "verify-cap"
			step.Outcome = "skipped"
			step.Detail = fmt.Sprintf("RRSIG verify cap reached (per-RRset %d / per-response %d); refusing further crypto work", maxRRSIGVerifyAttempts, maxCryptoVerifyPerResponse)
			push(step)
			break
		}
		verifyAttempts++

		// Verify the RRSIG signature.
		if err := VerifyRRSIG(rrset, rrsig, matchingKey); err != nil {
			v.logger.Debug("RRSIG verification failed; trying next",
				"key_tag", rrsig.KeyTag, "zone", signerZone, "error", err)
			sawBogus = true
			setBogusReason(ReasonOther)
			step := baseStep
			step.Stage = "verify-failed"
			step.Outcome = "bogus"
			step.Detail = fmt.Sprintf("crypto verify: %v", err)
			push(step)
			continue
		}

		// The cryptographic check succeeded, but the RRset is not authentic
		// until this exact signing DNSKEY is chained to a trust anchor (either
		// directly or through an authenticated complete DNSKEY RRset).
		chainKey := fmt.Sprintf("%s|%d|%d", signerZone, matchingKey.KeyTag(), matchingKey.Algorithm)
		result, checked := validatedChains[chainKey]
		if !checked {
			result, chainReasons[chainKey] = v.validateTrustChainForKeyReason(signerZone, dnskeys, dnskeySignatures, matchingKey, budget)
			validatedChains[chainKey] = result
		}
		if result != Secure {
			step := baseStep
			step.Stage = "trust-chain"
			step.Outcome = verdictToOutcome(result)
			step.Detail = fmt.Sprintf("trust chain from %s to root: %s", signerZone, result)
			push(step)
			if result == Insecure {
				// Cryptographically valid island signature under an
				// insecure delegation — answer is Insecure (no AD).
				return Insecure, steps, ReasonNone
			}
			if result == Bogus {
				sawBogus = true
				setBogusReason(reasonOr(chainReasons[chainKey], ReasonOther))
			} else {
				sawIndeterminate = true
				setIndetReason(ReasonDNSKEYMissing)
			}
			continue
		}

		verifyStep := baseStep
		verifyStep.Stage = "verify-ok"
		verifyStep.Outcome = "ok"
		verifyStep.Detail = "RRSIG cryptographic verification succeeded"
		push(verifyStep)

		key := rrsetKey{
			owner: strings.ToLower(strings.TrimSuffix(rs.owner, ".")),
			typ:   rrsig.TypeCovered,
			class: rs.class,
		}
		if authenticated, relevant := relevantRRsets[key]; relevant && !authenticated {
			relevantRRsets[key] = true
			validatedRRsetCount++
			if sawBogus || sawIndeterminate {
				v.rolloverValidates.Add(1)
			}
			v.logger.Debug("DNSSEC RRset validation successful",
				"zone", signerZone, "owner", rs.owner, "type", rrsig.TypeCovered)
		}
		if validatedRRsetCount == len(relevantRRsets) {
			return Secure, steps, ReasonNone
		}
	}

	// All RRSIGs were skipped because they used weak (rejected) algorithms.
	// Per RFC 8624 §3.1, treat as insecure when the zone itself offers nothing
	// better: it is effectively unsigned from this validator's perspective. The unsupported-algorithm signal is
	// still useful to emit as EDE 1 — clients deciding whether to retry with
	// a different resolver should know the answer is unsigned-by-policy here.
	if usableRRSIGs == 0 {
		v.logger.Debug("all RRSIGs used weak algorithms",
			"qname", qname, "qtype", qtype)
		reason := ReasonNone
		if sawUnsupportedAlg {
			reason = ReasonUnsupportedDNSKEYAlgo
		}
		verdict, reason := v.settleUnauthenticated(qname, qtype, Insecure, reason)
		return verdict, steps, reason
	}

	// Island of security / unsigned delegation: the answer carries local
	// RRSIGs (often expired or otherwise unusable) but the signer zone is
	// not secured by a DS chain from a trust anchor. RFC 4035 §5 requires
	// Secure only when the chain exists; an authenticated insecure
	// delegation must yield Insecure — not Bogus — even when the island's
	// own signatures fail. Without this, public resolvers answer these
	// names while Labyrinth SERVFAILs and leans on fallback.
	if v.signersAuthenticatedInsecure(qname, rrsigs, budget) {
		push(ValidationStep{
			Stage:   "insecure-delegation",
			Outcome: "insecure",
			Detail:  "signer zone(s) have authenticated no-DS; local RRSIG failures ignored",
		})
		return Insecure, steps, ReasonNone
	}

	// No RRSIG fully validated. Prefer Bogus over Indeterminate so a real
	// signature forgery does not get downgraded to a soft-fail.
	if sawBogus {
		return Bogus, steps, bogusReason
	}
	verdict, reason := v.settleUnauthenticated(qname, qtype, Indeterminate, indetReason)
	return verdict, steps, reason
}

func verdictToOutcome(v ValidationResult) string {
	switch v {
	case Secure:
		return "ok"
	case Insecure:
		return "insecure"
	case Bogus:
		return "bogus"
	}
	return "indeterminate"
}

// signersAuthenticatedInsecure reports whether every distinct RRSIG signer
// zone in the list has an authenticated insecure delegation (no DS) from a
// trust anchor. Used to downgrade island-of-security signature failures
// (expired/broken local RRSIGs) to Insecure instead of Bogus — matching
// public recursive resolvers. Returns false when the set is empty or any
// signer cannot be proven Insecure (fail closed).
//
// A signer that is not an ancestor of qname cannot have signed it, so it is
// left out, as Unbound's validator does ("signer name is not a parent of
// lookupname, omitted"). When no signer is left, the response counts as
// unsigned and qname's own chain decides: Insecure only under an
// authenticated no-DS, so an unsigned answer in a signed zone stays Bogus.
// Live: telefonica.com (no DS in com) answers A with an RRSIG whose signer
// is cloudflare.net; Google and Cloudflare return it as insecure.
func (v *Validator) signersAuthenticatedInsecure(qname string, rrsigs []rrsigWithOwner, budget *cryptoBudget) bool {
	if len(rrsigs) == 0 {
		return false
	}
	seen := make(map[string]struct{}, len(rrsigs))
	any := false
	for _, rs := range rrsigs {
		if rs.rrsig == nil {
			continue
		}
		zone := normalizeName(rs.rrsig.SignerName)
		if !isInBailiwick(qname, zone) {
			continue
		}
		if zone == "" || zone == "." {
			// Root is never an "insecure island" relative to itself.
			return false
		}
		if _, ok := seen[zone]; ok {
			continue
		}
		seen[zone] = struct{}{}
		any = true

		dnskeys, dnskeySignatures, err := v.fetchDNSKEYRRSet(zone)
		if err != nil {
			// No keys — still walk the DS chain with an empty set so an
			// authenticated no-DS at the cut can return Insecure.
			dnskeys, dnskeySignatures = nil, nil
		}
		if v.validateTrustChainForKey(zone, dnskeys, dnskeySignatures, nil, budget) != Insecure {
			return false
		}
	}
	if !any {
		zone := normalizeName(qname)
		if zone == "" || zone == "." {
			return false
		}
		return v.validateTrustChainForKey(zone, nil, nil, nil, budget) == Insecure
	}
	return any
}

// validateTrustChain validates the DNSKEY trust chain from the given zone
// back to the root trust anchors.
func (v *Validator) validateTrustChain(zone string, dnskeys []dns.ResourceRecord, budget ...*cryptoBudget) ValidationResult {
	return v.validateTrustChainWithSignatures(zone, dnskeys, nil, budget...)
}

// validateTrustChainWithSignatures validates each DNSKEY RRset before exposing
// any of its sibling keys to answer or denial verification. A matching DS (or
// trust anchor) authenticates one key; that key must then authenticate the
// complete DNSKEY RRset via RRSIG(DNSKEY).
func (v *Validator) validateTrustChainWithSignatures(zone string, dnskeys, dnskeySignatures []dns.ResourceRecord, budget ...*cryptoBudget) ValidationResult {
	return v.validateTrustChainForKey(zone, dnskeys, dnskeySignatures, nil, budget...)
}

// validateTrustChainForKey additionally requires targetKey to be among the
// final zone's authenticated keys. Direct DS/anchor matches remain usable even
// when a DNSKEY RRset signature is absent, but unauthenticated siblings do not.
func (v *Validator) validateTrustChainForKey(zone string, dnskeys, dnskeySignatures []dns.ResourceRecord, targetKey *dns.DNSKEYRecord, budget ...*cryptoBudget) ValidationResult {
	result, _ := v.validateTrustChainForKeyReason(zone, dnskeys, dnskeySignatures, targetKey, budget...)
	return result
}

// validateTrustChainForKeyReason is validateTrustChainForKey plus the cause
// of a Bogus verdict, so the answer path can emit a specific EDE: a positive
// DS that no DNSKEY matches is ReasonNoMatchingDNSKEY (EDE 9, as 1.1.1.1 and
// 8.8.8.8 report it), every other Bogus is ReasonOther. Non-Bogus verdicts
// carry ReasonNone; callers classify Indeterminate themselves.
func (v *Validator) validateTrustChainForKeyReason(zone string, dnskeys, dnskeySignatures []dns.ResourceRecord, targetKey *dns.DNSKEYRecord, budget ...*cryptoBudget) (ValidationResult, FailureReason) {
	cb := budgetFrom(budget)
	// Build the chain of zones from root to the signer zone.
	chain := buildZoneChain(zone)

	// M5.5 — refuse to walk pathologically deep chains. A hostile
	// authoritative could publish an RRSIG whose SignerName is 127
	// labels long; the walker would do 128 DNSKEY + 128 DS fetches
	// per query. The cap collapses such an attempt to Indeterminate
	// before any network round-trip fires.
	if len(chain) > maxTrustChainDepth {
		v.logger.Debug("trust chain exceeds depth cap; refusing to walk",
			"zone", zone, "depth", len(chain), "cap", maxTrustChainDepth)
		return Indeterminate, ReasonNone
	}

	// parentKeys holds the previous *real* zone's verified DNSKEY RRset.
	// lastZone is that zone's name. buildZoneChain enumerates every label
	// between root and the signer, but many labels are empty non-terminals
	// (ENTs) inside a parent zone — not zone cuts. Parent keys/name must
	// stay pinned to the last authenticated zone cut so a deeper DS
	// (e.g. cell.eu.nr-data.net DS published by nr-data.net while
	// eu.nr-data.net is only an ENT) still verifies against the right keys.
	var parentKeys []dns.ResourceRecord
	var lastZone string

	for i, chainZone := range chain {
		var zoneKeys, zoneSignatures []dns.ResourceRecord
		var trustedKeys []dns.ResourceRecord

		if i == 0 {
			var err error
			zoneKeys, zoneSignatures, err = v.fetchDNSKEYRRSet(chainZone)
			if err != nil {
				v.logger.Debug("failed to fetch DNSKEYs for chain zone",
					"zone", chainZone,
					"error", err)
				return Indeterminate, ReasonNone
			}
			// Root zone: select the DNSKEYs that match configured trust anchors.
			trustedKeys = v.dnskeysMatchingTrustAnchors(chainZone, zoneKeys)
			if len(trustedKeys) == 0 {
				v.logger.Debug("root DNSKEY does not match trust anchors")
				return Bogus, ReasonOther
			}
		} else {
			// Non-root label: ask the last real parent whether this name is a
			// signed cut (positive DS), an unsigned cut (authenticated DS
			// denial with NS), or just an ENT inside the parent (skip).
			parentZone := lastZone
			dsRecords, dsAnswer, denialAuth, err := v.fetchDSRRSet(chainZone, parentZone)
			if err != nil {
				v.logger.Debug("failed to fetch DS records",
					"zone", chainZone,
					"parent", parentZone,
					"error", err)
				return Indeterminate, ReasonNone
			}
			if len(dsRecords) == 0 {
				// Empty non-terminal: name exists in the parent with no NS/DS
				// (typical NSEC bitmap = NSEC+RRSIG only). Not a zone cut —
				// skip and keep walking toward a deeper label that may carry
				// the real DS. Live trigger: eu.nr-data.net under nr-data.net
				// while cell.eu.nr-data.net holds the signed delegation.
				// Treating ENT as Bogus (old verifyDSDenial NS-required path)
				// or Insecure (wrong downgrade) both break public validators'
				// Secure answer for the child zone.
				if v.isAuthenticatedEmptyNonTerminal(chainZone, parentZone, parentKeys, denialAuth, cb) {
					if i == len(chain)-1 {
						v.logger.Debug("signer zone DS denied as empty non-terminal — treating as Bogus",
							"zone", chainZone, "parent", parentZone)
						return Bogus, ReasonOther
					}
					v.logger.Debug("skipping empty non-terminal in trust chain",
						"name", chainZone, "parent", parentZone)
					continue
				}
				// RFC 4035 §5.2 / RFC 5155 §10.4: a NOERROR-empty DS
				// response must be authenticated as denial-of-DS before
				// it can downgrade the chain to Insecure. Without this
				// check, a spoofed empty DS reply downgrades any secure
				// child to Insecure for the cache lifetime.
				ok, tooManyIterations := v.dsDenial(chainZone, parentZone, parentKeys, denialAuth, cb)
				if ok {
					v.storeInsecureZone(chainZone, denialAuth)
					v.logger.Debug("authenticated insecure delegation",
						"zone", chainZone, "parent", parentZone)
					return Insecure, ReasonNone
				}
				// Multi-label reverse delegations (e.g. 8.222.154.in-addr.arpa
				// cut published by 154.in-addr.arpa) leave intermediate names
				// such as 222.154.in-addr.arpa inside an NSEC gap — proven
				// nonexistent, not a zone cut. Skip toward the deeper label
				// that carries the real NS/DS. Without this, island-of-
				// security child signatures (larus.net PTR NXDOMAIN) collapse
				// the whole chain to Bogus and force public-resolver fallback.
				if i < len(chain)-1 && v.isAuthenticatedCoveredName(chainZone, parentZone, parentKeys, denialAuth, cb) {
					v.logger.Debug("skipping covered intermediate in trust chain",
						"name", chainZone, "parent", parentZone)
					continue
				}
				v.logger.Debug("empty DS response without authenticated denial — treating as Bogus",
					"zone", chainZone, "parent", parentZone)
				if tooManyIterations {
					return Bogus, ReasonNSEC3Iterations
				}
				return Bogus, ReasonOther
			}

			// Positive DS — this label is a real zone cut. Fetch its DNSKEY.
			zoneKeys, zoneSignatures, err = v.fetchDNSKEYRRSet(chainZone)
			if err != nil {
				v.logger.Debug("failed to fetch DNSKEYs for chain zone",
					"zone", chainZone,
					"error", err)
				return Indeterminate, ReasonNone
			}

			// A positive DS RRset is data from the parent zone. Authenticate the
			// complete RRset with the already-trusted parent keys before allowing
			// any DS record to elevate a child DNSKEY.
			dsRRset := filterRRSetByOwner(dsAnswer, dns.TypeDS, chainZone)
			if !v.verifyRRSetWithKeys(dsRRset, filterRRSet(dsAnswer, dns.TypeRRSIG), parentKeys, parentZone, dns.TypeDS, cb) {
				v.logger.Debug("positive DS RRset lacks parent authentication",
					"zone", chainZone, "parent", parentZone)
				return Bogus, ReasonOther
			}

			// If every published DS uses a digest type we reject (e.g. SHA1)
			// or cannot compute (e.g. GOST type 3), treat the chain as
			// insecure rather than bogus: the parent has authorized the
			// child but only with primitives we don't trust/implement.
			usableDS := false
			for _, ds := range dsRecords {
				if v.isSupportedDSDigest(ds.DigestType) {
					usableDS = true
					break
				}
			}
			if !usableDS {
				v.logger.Debug("all DS records use unsupported/weak digest types; treating as insecure",
					"zone", chainZone, "parent", parentZone)
				return Insecure, ReasonNone
			}

			trustedKeys = v.dnskeysMatchingDS(zoneKeys, dsRecords, chainZone)
			if len(trustedKeys) == 0 {
				// Orphan supported-digest DS (e.g. leftover SHA-256 for a
				// retired keytag) keeps usableDS=true above, while the live
				// KSK may only be published with a weak digest (SHA-1). With
				// allow_sha1=false that used to be Bogus→SERVFAIL→fallback
				// even though public resolvers Secure the zone via SHA-1 DS.
				// Live: access.net.id (DS 2771 SHA-256 orphan + DS 28914
				// SHA-1 for the current KSK) → svrmail.access.net.id.
				// If a published DNSKEY would authenticate under weak-digest
				// policy alone, treat as Insecure (unsupported primitive),
				// not Bogus — same posture as alg-7 / GOST-only paths.
				if len(v.dnskeysMatchingDSAllowingWeak(zoneKeys, dsRecords, chainZone)) > 0 {
					v.logger.Debug("DNSKEY matches only weak/unsupported DS digests; treating as insecure",
						"zone", chainZone)
					return Insecure, ReasonNone
				}
				v.logger.Debug("DNSKEY does not match DS",
					"zone", chainZone)
				return Bogus, ReasonNoMatchingDNSKEY
			}
		}

		// The DS/anchor authenticates only trustedKeys. A valid RRSIG(DNSKEY)
		// made by one of them authenticates every sibling in the complete set.
		authenticatedKeys := trustedKeys
		if len(zoneSignatures) > 0 {
			if !v.verifyRRSetWithKeys(zoneKeys, zoneSignatures, trustedKeys, chainZone, dns.TypeDNSKEY, cb) {
				// RFC 6840 §5.2: when the only signatures from DS-matched
				// keys use algorithms we cannot (or will not) verify —
				// live: 123.59.199.in-addr.arpa DS→alg-7 KSK, RRSIG(DNSKEY)
				// alg 7 — treat the zone as unsigned, not Bogus. Public
				// resolvers that support alg 7 Secure it; those that don't
				// answer Insecure. Bogus here forced SERVFAIL→fallback.
				if v.trustedKeySignaturesUnusable(zoneSignatures, trustedKeys, chainZone, dns.TypeDNSKEY) {
					v.logger.Debug("DNSKEY RRset only signed with unsupported/weak algorithms; treating as insecure",
						"zone", chainZone)
					return Insecure, ReasonNone
				}
				v.logger.Debug("DNSKEY RRset RRSIG did not validate",
					"zone", chainZone)
				return Bogus, ReasonOther
			}
			authenticatedKeys = zoneKeys
		}
		if i == len(chain)-1 && targetKey != nil && !containsDNSKEY(authenticatedKeys, targetKey) {
			v.logger.Debug("answer signing key is not authenticated by DNSKEY RRset",
				"zone", chainZone, "key_tag", targetKey.KeyTag())
			return Bogus, ReasonOther
		}

		// Carry only authenticated keys forward. This prevents an injected
		// sibling from signing a denial proof at the next delegation hop.
		parentKeys = authenticatedKeys
		lastZone = chainZone
	}

	return Secure, ReasonNone
}

// isAuthenticatedEmptyNonTerminal reports whether authority carries a
// parent-signed NSEC proving childZone is an empty non-terminal inside
// the parent zone: the name exists, but owns neither NS nor DS (typical
// bitmap is only NSEC+RRSIG). Such a label is NOT a zone cut — the trust
// chain walker must skip it and keep looking for a deeper DS under the
// same parent keys (RFC 4034 §4.1 / RFC 4035 §5.2 empty-non-terminal).
//
// Distinct from verifyDSDenial: that helper accepts NS-present DS-absent
// NSEC as an insecure *delegation*. Accepting ENT there would wrongly
// downgrade a still-signed deeper child to Insecure.
func (v *Validator) isAuthenticatedEmptyNonTerminal(childZone, parentZone string, parentKeys []dns.ResourceRecord, authority []dns.ResourceRecord, budget ...*cryptoBudget) bool {
	cb := budgetFrom(budget)
	if len(parentKeys) == 0 || len(authority) == 0 {
		return false
	}

	var rrsigs []rrsigWithOwner
	var nsecWithOwners []NSECRecordWithOwner
	var nsec3WithOwners []NSEC3RecordWithOwner
	var nsec3RRNames []string
	for _, rr := range authority {
		switch rr.Type {
		case dns.TypeRRSIG:
			parsed, err := dns.ParseRRSIG(rr.RData, 0)
			if err != nil {
				continue
			}
			rrsigs = append(rrsigs, rrsigWithOwner{rrsig: parsed, owner: rr.Name, class: rr.Class})
		case dns.TypeNSEC:
			parsed, err := dns.ParseNSEC(rr.RData, 0)
			if err != nil {
				continue
			}
			nsecWithOwners = append(nsecWithOwners, NSECRecordWithOwner{
				NSECRecord: *parsed,
				OwnerName:  rr.Name,
			})
		case dns.TypeNSEC3:
			parsed, err := dns.ParseNSEC3(rr.RData)
			if err != nil {
				continue
			}
			ownerHash, err := nsec3OwnerHashFromName(rr.Name)
			if err != nil {
				continue
			}
			nsec3WithOwners = append(nsec3WithOwners, NSEC3RecordWithOwner{
				NSEC3Record: *parsed,
				OwnerHash:   ownerHash,
			})
			nsec3RRNames = append(nsec3RRNames, rr.Name)
		}
	}
	if len(rrsigs) == 0 || (len(nsecWithOwners) == 0 && len(nsec3WithOwners) == 0) {
		return false
	}

	type ownerTypeKey struct {
		owner string
		typ   uint16
	}
	authenticated := make(map[ownerTypeKey]bool)
	skewI := int64(rrsigClockSkew / time.Second)
	parent := strings.ToLower(strings.TrimSuffix(parentZone, "."))
	for _, rs := range rrsigs {
		rrsig := rs.rrsig
		if rrsig.TypeCovered != dns.TypeNSEC && rrsig.TypeCovered != dns.TypeNSEC3 {
			continue
		}
		if v.isWeakRRSIGAlg(rrsig.Algorithm) || v.isUnsupportedRRSIGAlg(rrsig.Algorithm) {
			continue
		}
		signer := strings.ToLower(strings.TrimSuffix(rrsig.SignerName, "."))
		if signer != parent {
			continue
		}
		rrset := filterRRSetByOwnerAndClass(authority, rrsig.TypeCovered, rs.owner, rs.class)
		if len(rrset) == 0 {
			continue
		}
		nowI := time.Now().Unix()
		if nowI+skewI < int64(rrsig.Inception) || nowI > int64(rrsig.Expiration)+skewI {
			continue
		}
		dnskey, err := findMatchingDNSKEY(parentKeys, rrsig.KeyTag, rrsig.Algorithm)
		if err != nil {
			continue
		}
		if !cb.allow() {
			break
		}
		if err := VerifyRRSIG(rrset, rrsig, dnskey); err == nil {
			authenticated[ownerTypeKey{
				owner: strings.ToLower(strings.TrimSuffix(rs.owner, ".")),
				typ:   rrsig.TypeCovered,
			}] = true
		}
	}

	want := strings.ToLower(strings.TrimSuffix(childZone, "."))
	for _, n := range nsecWithOwners {
		owner := strings.ToLower(strings.TrimSuffix(n.OwnerName, "."))
		if owner != want {
			continue
		}
		if !authenticated[ownerTypeKey{owner: owner, typ: dns.TypeNSEC}] {
			continue
		}
		// ENT: name exists, no delegation (NS), no DS, no CNAME/SOA apex.
		if nsecHasType(&n.NSECRecord, dns.TypeDS) ||
			nsecHasType(&n.NSECRecord, dns.TypeNS) ||
			nsecHasType(&n.NSECRecord, dns.TypeCNAME) ||
			nsecHasType(&n.NSECRecord, dns.TypeSOA) {
			continue
		}
		return true
	}

	// NSEC3 ENT (live: as8758.net reverse-style FTTH labels under
	// ftth.as8758.net). Matching NSEC3 with an empty / NS-less bitmap
	// proves the label exists inside the parent but is not a zone cut.
	// Without this branch, buildZoneChain intermediates fall through to
	// Bogus and force public-resolver fallback on island-of-security
	// children (e.g. 43.43.150.83.ftth.as8758.net).
	if len(nsec3WithOwners) == 0 {
		return false
	}
	verified := make([]NSEC3RecordWithOwner, 0, len(nsec3WithOwners))
	for i, n := range nsec3WithOwners {
		if authenticated[ownerTypeKey{
			owner: strings.ToLower(strings.TrimSuffix(nsec3RRNames[i], ".")),
			typ:   dns.TypeNSEC3,
		}] {
			verified = append(verified, n)
		}
	}
	if len(verified) == 0 {
		return false
	}
	h, err := ComputeNSEC3Hash(want+".", verified[0].HashAlgorithm, verified[0].Iterations, verified[0].Salt)
	if err != nil {
		return false
	}
	m := findNSEC3Match(verified, h)
	if m == nil {
		return false
	}
	if HasType(&m.NSEC3Record, dns.TypeDS) ||
		HasType(&m.NSEC3Record, dns.TypeNS) ||
		HasType(&m.NSEC3Record, dns.TypeCNAME) ||
		HasType(&m.NSEC3Record, dns.TypeSOA) {
		return false
	}
	return true
}

// isAuthenticatedCoveredName reports whether authority carries a parent-
// signed NSEC/NSEC3 that COVERS childZone (name proven nonexistent at this
// label). Used to skip intermediate labels in buildZoneChain that are not
// zone cuts — common under in-addr.arpa reverse delegations where the
// parent publishes NS for a multi-label child (8.222.154.in-addr.arpa)
// while the single-label intermediate (222.154.in-addr.arpa) sits in an
// NSEC gap.
func (v *Validator) isAuthenticatedCoveredName(childZone, parentZone string, parentKeys []dns.ResourceRecord, authority []dns.ResourceRecord, budget ...*cryptoBudget) bool {
	cb := budgetFrom(budget)
	if len(parentKeys) == 0 || len(authority) == 0 {
		return false
	}
	var rrsigs []rrsigWithOwner
	var nsecWithOwners []NSECRecordWithOwner
	var nsec3WithOwners []NSEC3RecordWithOwner
	var nsec3RRNames []string
	for _, rr := range authority {
		switch rr.Type {
		case dns.TypeRRSIG:
			parsed, err := dns.ParseRRSIG(rr.RData, 0)
			if err != nil {
				continue
			}
			rrsigs = append(rrsigs, rrsigWithOwner{rrsig: parsed, owner: rr.Name, class: rr.Class})
		case dns.TypeNSEC:
			parsed, err := dns.ParseNSEC(rr.RData, 0)
			if err != nil {
				continue
			}
			nsecWithOwners = append(nsecWithOwners, NSECRecordWithOwner{NSECRecord: *parsed, OwnerName: rr.Name})
		case dns.TypeNSEC3:
			parsed, err := dns.ParseNSEC3(rr.RData)
			if err != nil {
				continue
			}
			ownerHash, err := nsec3OwnerHashFromName(rr.Name)
			if err != nil {
				continue
			}
			nsec3WithOwners = append(nsec3WithOwners, NSEC3RecordWithOwner{NSEC3Record: *parsed, OwnerHash: ownerHash})
			nsec3RRNames = append(nsec3RRNames, rr.Name)
		}
	}
	if len(rrsigs) == 0 {
		return false
	}

	type ownerTypeKey struct {
		owner string
		typ   uint16
	}
	authenticated := make(map[ownerTypeKey]bool)
	skewI := int64(rrsigClockSkew / time.Second)
	parent := strings.ToLower(strings.TrimSuffix(parentZone, "."))
	for _, rs := range rrsigs {
		rrsig := rs.rrsig
		if rrsig.TypeCovered != dns.TypeNSEC && rrsig.TypeCovered != dns.TypeNSEC3 {
			continue
		}
		if v.isWeakRRSIGAlg(rrsig.Algorithm) || v.isUnsupportedRRSIGAlg(rrsig.Algorithm) {
			continue
		}
		signer := strings.ToLower(strings.TrimSuffix(rrsig.SignerName, "."))
		if signer != parent {
			continue
		}
		rrset := filterRRSetByOwnerAndClass(authority, rrsig.TypeCovered, rs.owner, rs.class)
		if len(rrset) == 0 {
			continue
		}
		nowI := time.Now().Unix()
		if nowI+skewI < int64(rrsig.Inception) || nowI > int64(rrsig.Expiration)+skewI {
			continue
		}
		dnskey, err := findMatchingDNSKEY(parentKeys, rrsig.KeyTag, rrsig.Algorithm)
		if err != nil {
			continue
		}
		if !cb.allow() {
			break
		}
		if err := VerifyRRSIG(rrset, rrsig, dnskey); err == nil {
			authenticated[ownerTypeKey{
				owner: strings.ToLower(strings.TrimSuffix(rs.owner, ".")),
				typ:   rrsig.TypeCovered,
			}] = true
		}
	}
	if len(authenticated) == 0 {
		return false
	}

	want := canonicalName(childZone)
	for _, n := range nsecWithOwners {
		owner := canonicalName(n.OwnerName)
		if !authenticated[ownerTypeKey{owner: owner, typ: dns.TypeNSEC}] {
			continue
		}
		next := canonicalName(n.NextDomainName)
		if nsecCoversName(owner, next, want) {
			return true
		}
	}
	if len(nsec3WithOwners) == 0 {
		return false
	}
	verified := make([]NSEC3RecordWithOwner, 0, len(nsec3WithOwners))
	for i, n := range nsec3WithOwners {
		if authenticated[ownerTypeKey{
			owner: strings.ToLower(strings.TrimSuffix(nsec3RRNames[i], ".")),
			typ:   dns.TypeNSEC3,
		}] {
			verified = append(verified, n)
		}
	}
	if len(verified) == 0 {
		return false
	}
	h, err := ComputeNSEC3Hash(want+".", verified[0].HashAlgorithm, verified[0].Iterations, verified[0].Salt)
	if err != nil {
		return false
	}
	return findNSEC3Cover(verified, h) != nil
}

// verifyDSDenial authenticates a NOERROR-empty DS response from the parent
// zone. Without this check, an off-path attacker who wins the TXID/0x20
// race for a single forged packet can inject an empty DS answer and
// downgrade any previously-Secure child to Insecure for the lifetime of
// the cache miss (RFC 4035 §5.2 / RFC 5155 §10.4 / RFC 6840 §5.9).
//
// The proof must be served from the parent's authority section and signed
// by a key in parentKeys. Accepted forms:
//
//   - NSEC at the child's owner name whose type bitmap omits DS (and CNAME,
//     and either includes NS or — for a same-zone NSEC — includes SOA).
//   - NSEC3 at H(childZone) with DS absent from the bitmap.
//   - NSEC3 covering H(childZone) with the opt-out flag set, asserting that
//     the child is an unsigned delegation that the parent did not enumerate.
//
// Returns true only when at least one such proof is present AND signed by
// parentKeys. A false return must be treated as Bogus by the caller (signed
// chain with a forged/missing parent denial).
func (v *Validator) verifyDSDenial(childZone, parentZone string, parentKeys []dns.ResourceRecord, authority []dns.ResourceRecord, budget ...*cryptoBudget) bool {
	ok, _ := v.dsDenial(childZone, parentZone, parentKeys, authority, budget...)
	return ok
}

// dsDenial is verifyDSDenial that also reports when the parent did sign an
// NSEC3 proof but with an iteration count we refuse to compute (RFC 9276 §3.2),
// so the delegation could be neither proven nor disproven.
func (v *Validator) dsDenial(childZone, parentZone string, parentKeys []dns.ResourceRecord, authority []dns.ResourceRecord, budget ...*cryptoBudget) (proven, tooManyIterations bool) {
	cb := budgetFrom(budget)
	// Defense in depth: if we have no parent keys (e.g. trust-anchor
	// fast-path issue), refuse the denial — an unverified Insecure
	// downgrade is what we are trying to prevent.
	if len(parentKeys) == 0 {
		return false, false
	}

	// Collect RRSIGs, NSEC, NSEC3 from the authority section, alongside the
	// raw RR owner names needed for owner-aware RRset reconstruction.
	var rrsigs []rrsigWithOwner
	var nsec3WithOwners []NSEC3RecordWithOwner
	var nsec3RRNames []string
	var nsecWithOwners []NSECRecordWithOwner

	for _, rr := range authority {
		switch rr.Type {
		case dns.TypeRRSIG:
			parsed, err := dns.ParseRRSIG(rr.RData, 0)
			if err != nil {
				continue
			}
			rrsigs = append(rrsigs, rrsigWithOwner{rrsig: parsed, owner: rr.Name, class: rr.Class})
		case dns.TypeNSEC:
			parsed, err := dns.ParseNSEC(rr.RData, 0)
			if err != nil {
				continue
			}
			nsecWithOwners = append(nsecWithOwners, NSECRecordWithOwner{
				NSECRecord: *parsed,
				OwnerName:  rr.Name,
			})
		case dns.TypeNSEC3:
			parsed, err := dns.ParseNSEC3(rr.RData)
			if err != nil {
				continue
			}
			ownerHash, err := nsec3OwnerHashFromName(rr.Name)
			if err != nil {
				continue
			}
			nsec3WithOwners = append(nsec3WithOwners, NSEC3RecordWithOwner{
				NSEC3Record: *parsed,
				OwnerHash:   ownerHash,
			})
			nsec3RRNames = append(nsec3RRNames, rr.Name)
		}
	}

	if len(rrsigs) == 0 {
		// An unsigned empty DS reply cannot prove anything; this is the
		// classic downgrade-attempt shape.
		return false, false
	}

	// Validate each RRSIG against parentKeys, recording which (owner, type)
	// rrsets have a verified signature. We refuse to use unauthenticated
	// NSEC/NSEC3 records even if the math of their bitmap/coverage looks
	// fine — the whole point of denial-of-DS authentication is that the
	// signature is what blocks substitution.
	type ownerTypeKey struct {
		owner string
		typ   uint16
	}
	authenticated := make(map[ownerTypeKey]bool)
	skewI := int64(rrsigClockSkew / time.Second)
	for _, rs := range rrsigs {
		rrsig := rs.rrsig
		if rrsig.TypeCovered != dns.TypeNSEC && rrsig.TypeCovered != dns.TypeNSEC3 {
			continue
		}
		if v.isWeakRRSIGAlg(rrsig.Algorithm) || v.isUnsupportedRRSIGAlg(rrsig.Algorithm) {
			continue
		}
		// Bailiwick — the RRSIG signer must be the parent zone (or root)
		// to authenticate a denial-of-DS at the delegation point.
		signer := strings.ToLower(strings.TrimSuffix(rrsig.SignerName, "."))
		parent := strings.ToLower(strings.TrimSuffix(parentZone, "."))
		if signer != parent {
			continue
		}
		rrset := filterRRSetByOwnerAndClass(authority, rrsig.TypeCovered, rs.owner, rs.class)
		if len(rrset) == 0 {
			continue
		}
		nowI := time.Now().Unix()
		incI := int64(rrsig.Inception)
		expI := int64(rrsig.Expiration)
		if nowI+skewI < incI || nowI > expI+skewI {
			continue
		}
		dnskey, err := findMatchingDNSKEY(parentKeys, rrsig.KeyTag, rrsig.Algorithm)
		if err != nil {
			continue
		}
		if !cb.allow() {
			// Per-response crypto budget exhausted — stop verifying the
			// attacker-supplied authority RRSIGs (KeyTrap backstop).
			break
		}
		if err := VerifyRRSIG(rrset, rrsig, dnskey); err == nil {
			authenticated[ownerTypeKey{
				owner: strings.ToLower(strings.TrimSuffix(rs.owner, ".")),
				typ:   rrsig.TypeCovered,
			}] = true
		}
	}

	if len(authenticated) == 0 {
		return false, false
	}

	// Path 1: NSEC at childZone with DS absent.
	for _, n := range nsecWithOwners {
		owner := strings.ToLower(strings.TrimSuffix(n.OwnerName, "."))
		want := strings.ToLower(strings.TrimSuffix(childZone, "."))
		if owner != want {
			continue
		}
		if !authenticated[ownerTypeKey{owner: owner, typ: dns.TypeNSEC}] {
			continue
		}
		if nsecHasType(&n.NSECRecord, dns.TypeDS) {
			continue
		}
		if nsecHasType(&n.NSECRecord, dns.TypeCNAME) {
			continue
		}
		// Must be a parent-side delegation NSEC (NS without SOA) OR an
		// apex NSEC at the child (NS+SOA). Either way the DS bitmap
		// absence is the load-bearing fact; we just want a sanity check
		// that we aren't looking at an unrelated NSEC.
		if nsecHasType(&n.NSECRecord, dns.TypeNS) {
			return true, false
		}
	}

	// Path 2 & 3: NSEC3 forms.
	if len(nsec3WithOwners) == 0 {
		return false, false
	}
	// Restrict to authenticated NSEC3 records.
	verified := make([]NSEC3RecordWithOwner, 0, len(nsec3WithOwners))
	for i, n := range nsec3WithOwners {
		if authenticated[ownerTypeKey{
			owner: strings.ToLower(strings.TrimSuffix(nsec3RRNames[i], ".")),
			typ:   dns.TypeNSEC3,
		}] {
			verified = append(verified, n)
		}
	}
	if len(verified) == 0 {
		return false, false
	}
	ok, err := VerifyNSEC3DenialDSAbsent(childZone, verified)
	if err != nil {
		v.logger.Debug("NSEC3 DS-denial verification error",
			"zone", childZone, "error", err)
		return false, errors.Is(err, errTooManyIterations)
	}
	return ok, false
}

// verifyAgainstTrustAnchors checks if any DNSKEY for the root zone matches
// one of the configured trust anchors.
func (v *Validator) verifyAgainstTrustAnchors(zone string, dnskeys []dns.ResourceRecord) bool {
	return len(v.dnskeysMatchingTrustAnchors(zone, dnskeys)) > 0
}

// dnskeysMatchingTrustAnchors returns only the DNSKEY records directly
// authenticated by configured trust anchors. Keeping this subset is what lets
// the caller authenticate the complete DNSKEY RRset before trusting siblings.
func (v *Validator) dnskeysMatchingTrustAnchors(zone string, dnskeys []dns.ResourceRecord) []dns.ResourceRecord {
	anchorPtrs := make([]*dns.DSRecord, 0, len(v.trustAnchors))
	for i := range v.trustAnchors {
		anchorPtrs = append(anchorPtrs, &v.trustAnchors[i])
	}
	var matches []dns.ResourceRecord
	for _, rr := range dnskeys {
		dnskey, err := dns.ParseDNSKEY(rr.RData)
		// SEP is advisory (RFC 4034 §2.1.2); require Zone Key only.
		if err != nil || !dnskey.IsZoneKey() || dnskey.IsRevoked() {
			continue
		}
		strongest := strongestDSDigestForKey(anchorPtrs, dnskey.KeyTag(), dnskey.Algorithm, v)
		for _, anchor := range v.trustAnchors {
			if !v.isSupportedDSDigest(anchor.DigestType) {
				continue
			}
			if anchor.KeyTag == dnskey.KeyTag() && anchor.Algorithm == dnskey.Algorithm &&
				strongest != 0 && anchor.DigestType != strongest {
				continue
			}
			if VerifyDS(dnskey, &anchor, zone) {
				matches = append(matches, rr)
				break
			}
		}
	}
	return matches
}

// strongestDSDigestForKey returns the most-trusted supported DS digest
// type present among `dsRecords` for the given (keyTag, algorithm) pair.
// RFC 4509 §3 mandates the "highest value among the supported ones" rule;
// the digest-type numbers were assigned in ascending strength, so a
// simple max over the supported subset is the correct selection. Returns
// 0 when no DS for this key has a supported digest — caller should leave
// the (now empty) supported set alone and the verify loop falls through.
func strongestDSDigestForKey(dsRecords []*dns.DSRecord, keyTag uint16, algorithm uint8, v *Validator) uint8 {
	return strongestDSDigestForKeyWith(dsRecords, keyTag, algorithm, v, false)
}

func strongestDSDigestForKeyWith(dsRecords []*dns.DSRecord, keyTag uint16, algorithm uint8, v *Validator, allowWeak bool) uint8 {
	var best uint8
	for _, ds := range dsRecords {
		if ds == nil {
			continue
		}
		if ds.KeyTag != keyTag || ds.Algorithm != algorithm {
			continue
		}
		// Only digests VerifyDS can actually compute. Max over raw
		// DigestType numbers would pick GOST (3) over SHA-256 (2) even
		// though GOST is unimplemented — leaving the key with no match.
		if !v.dsDigestAccepted(ds.DigestType, allowWeak) {
			continue
		}
		if ds.DigestType > best {
			best = ds.DigestType
		}
	}
	return best
}

// verifyDNSKEYWithDS checks if any DNSKEY (specifically KSK) matches any
// of the provided DS records. DS records with digest types rejected by
// policy (e.g. SHA1) are skipped to prevent algorithm-downgrade attacks.
// RFC 4509 §3 / RFC 6840 §5.2: when the parent publishes multiple DS RRs
// for the same key tag + algorithm with different digest types, the
// validator MUST use the strongest supported digest and ignore weaker
// siblings — otherwise an attacker who can break SHA-1 (collision attack)
// can craft a key matching the SHA-1 DS even though a SHA-256 DS exists.
// strongestDSDigestForKey computes the per-(keytag,algorithm) ceiling.
func (v *Validator) verifyDNSKEYWithDS(dnskeys []dns.ResourceRecord, dsRecords []*dns.DSRecord, ownerName string) bool {
	return len(v.dnskeysMatchingDS(dnskeys, dsRecords, ownerName)) > 0
}

// dnskeysMatchingDS returns the exact DNSKEY records authenticated by the
// parent's DS RRset. Other keys in the fetched DNSKEY RRset are not trusted
// until an RRSIG(DNSKEY) made by one of these records verifies the full set.
func (v *Validator) dnskeysMatchingDS(dnskeys []dns.ResourceRecord, dsRecords []*dns.DSRecord, ownerName string) []dns.ResourceRecord {
	return v.dnskeysMatchingDSWith(dnskeys, dsRecords, ownerName, false)
}

// dnskeysMatchingDSAllowingWeak is the diagnostic twin of dnskeysMatchingDS
// that treats SHA-1 DS digests as usable even when allowSHA1 is false. Used
// solely to distinguish true Bogus (no DS digests a published key) from
// policy-Insecure (chain only via digests we refuse).
func (v *Validator) dnskeysMatchingDSAllowingWeak(dnskeys []dns.ResourceRecord, dsRecords []*dns.DSRecord, ownerName string) []dns.ResourceRecord {
	return v.dnskeysMatchingDSWith(dnskeys, dsRecords, ownerName, true)
}

func (v *Validator) dnskeysMatchingDSWith(dnskeys []dns.ResourceRecord, dsRecords []*dns.DSRecord, ownerName string, allowWeak bool) []dns.ResourceRecord {
	var matches []dns.ResourceRecord
	for _, rr := range dnskeys {
		dnskey, err := dns.ParseDNSKEY(rr.RData)
		if err != nil {
			continue
		}
		// RFC 4034 §2.1.1: the SEP bit is only a signing-tool hint.
		// Validators MUST NOT refuse a chain because SEP is clear — CSK
		// deployments publish a single Zone Key (flags=256) that the
		// parent DS points at (live: phpmyadmin.net). Require Zone Key
		// so SIG(0)/other non-zone keys never enter the DS match set.
		if !dnskey.IsZoneKey() {
			continue
		}
		// RFC 5011 §3: revoked KSKs MUST NOT chain to a DS record.
		// A revoked-yet-DS-published key is exactly the rollover hold-
		// down period when the parent has not yet retracted the DS;
		// during that window only the unrevoked successor key is the
		// legitimate authority.
		if dnskey.IsRevoked() {
			continue
		}
		strongest := strongestDSDigestForKeyWith(dsRecords, dnskey.KeyTag(), dnskey.Algorithm, v, allowWeak)
		for _, ds := range dsRecords {
			if !v.dsDigestAccepted(ds.DigestType, allowWeak) {
				continue
			}
			// RFC 4509 §3: among the DS RRs that target this key, only
			// the strongest supported digest type may be used. Lower
			// digest types for the SAME key are now downgrade chaff.
			if ds.KeyTag == dnskey.KeyTag() && ds.Algorithm == dnskey.Algorithm &&
				strongest != 0 && ds.DigestType != strongest {
				continue
			}
			if VerifyDS(dnskey, ds, ownerName) {
				matches = append(matches, rr)
				break
			}
		}
	}
	return matches
}

// dsDigestAccepted reports whether a DS digest type may be used for matching
// under the current policy. allowWeak=true temporarily admits SHA-1 so the
// caller can detect "would match if we accepted weak digests".
func (v *Validator) dsDigestAccepted(d uint8, allowWeak bool) bool {
	if allowWeak {
		switch d {
		case dns.DigestSHA1, dns.DigestSHA256, dns.DigestSHA384:
			return true
		default:
			return false
		}
	}
	return v.isSupportedDSDigest(d)
}

// negativeDNSKEYCacheTTL bounds how long an empty DNSKEY fetch result stays
// in the in-memory key cache. A short TTL is required because an empty
// result can mean either of two very different things:
//
//  1. The zone is genuinely unsigned (correct verdict, long cache is fine).
//  2. The upstream answer was SERVFAIL/REFUSED/transient timeout (a wrong
//     verdict, and caching it for an hour pins the zone into Indeterminate
//     across the validator until the cache entry expires).
//
// Because the two cases are indistinguishable from the response alone, we
// pessimistically use a short TTL for empty results. The cost of re-querying
// an unsigned zone after 60s is negligible compared to the cost of hiding a
// signed zone behind a stale failure cache.
const negativeDNSKEYCacheTTL = 60 * time.Second

// fetchDNSKEYs retrieves (possibly cached) DNSKEY records for a zone.
func (v *Validator) fetchDNSKEYs(zone string) ([]dns.ResourceRecord, error) {
	keys, _, err := v.fetchDNSKEYRRSet(zone)
	return keys, err
}

// fetchDNSKEYRRSet retrieves the complete DNSKEY RRset together with the
// RRSIGs that cover it. Keeping the signatures beside the cached keys is
// essential: a DS authenticates only the matching DNSKEY, not arbitrary
// sibling keys returned in the same packet. The sibling keys become usable
// only after a matching, already-trusted key authenticates the complete set.
//
// Concurrent callers for the same zone share one inflight upstream query
// instead of stampeding the auth server. The first goroutine to arrive
// becomes the leader and performs the fetch; followers wait on the leader's
// done channel and read its result.
func (v *Validator) fetchDNSKEYRRSet(zone string) ([]dns.ResourceRecord, []dns.ResourceRecord, error) {
	normalized := normalizeName(zone)

	// Check cache.
	v.mu.RLock()
	cached, ok := v.keyCache[normalized]
	v.mu.RUnlock()

	if ok && time.Since(cached.fetchedAt) < cached.ttl {
		return cached.keys, cached.signatures, nil
	}

	// Singleflight: if another goroutine is already fetching, wait for it.
	v.inflightMu.Lock()
	if inf, ok := v.inflightDNSKEY[normalized]; ok {
		v.inflightMu.Unlock()
		<-inf.done
		return inf.keys, inf.signatures, inf.err
	}
	inf := &inflightFetch{done: make(chan struct{})}
	v.inflightDNSKEY[normalized] = inf
	v.inflightMu.Unlock()
	if afterDNSKEYSlotReserved != nil {
		afterDNSKEYSlotReserved(normalized)
	}

	// Always close the done channel and clear inflight slot on exit so
	// followers unblock and a future cache miss starts a fresh fetch.
	defer func() {
		v.inflightMu.Lock()
		delete(v.inflightDNSKEY, normalized)
		v.inflightMu.Unlock()
		close(inf.done)
	}()

	// Double-check cache after acquiring inflight slot — another goroutine
	// may have populated it between our cache-miss and our slot reservation.
	v.mu.RLock()
	cached, ok = v.keyCache[normalized]
	v.mu.RUnlock()
	if ok && time.Since(cached.fetchedAt) < cached.ttl {
		inf.keys = cached.keys
		inf.signatures = cached.signatures
		return cached.keys, cached.signatures, nil
	}

	// Fetch from querier.
	resp, err := v.querier.QueryDNSSEC(normalized, dns.TypeDNSKEY, dns.ClassIN)
	if err != nil {
		inf.err = fmt.Errorf("DNSKEY query for %s: %w", normalized, err)
		return nil, nil, inf.err
	}

	// Refuse to cache transient upstream failures. A short-lived SERVFAIL
	// must not be promoted into a long-lived empty result that would pin
	// downstream validation into Indeterminate.
	rcode := resp.Header.RCODE()
	if rcode == dns.RCodeServFail || rcode == dns.RCodeRefused {
		inf.err = fmt.Errorf("DNSKEY query for %s returned rcode %d", normalized, rcode)
		return nil, nil, inf.err
	}

	var keys []dns.ResourceRecord
	var signatures []dns.ResourceRecord
	var minTTL uint32 = 3600 // default TTL if no records
	for _, rr := range resp.Answers {
		switch rr.Type {
		case dns.TypeDNSKEY:
			keys = append(keys, rr)
			if rr.TTL > 0 && rr.TTL < minTTL {
				minTTL = rr.TTL
			}
		case dns.TypeRRSIG:
			parsed, err := dns.ParseRRSIG(rr.RData, 0)
			if err == nil && parsed.TypeCovered == dns.TypeDNSKEY {
				signatures = append(signatures, rr)
			}
		}
	}

	ttl := time.Duration(minTTL) * time.Second
	// Empty result: cap cache TTL — see negativeDNSKEYCacheTTL doc.
	if len(keys) == 0 && ttl > negativeDNSKEYCacheTTL {
		ttl = negativeDNSKEYCacheTTL
	}

	// Cache the result.
	v.storeDNSKEY(normalized, keys, signatures, ttl)

	inf.keys = keys
	inf.signatures = signatures
	return keys, signatures, nil
}

// fetchDS retrieves DS records for a zone from its parent zone.
//
// SERVFAIL/REFUSED responses are surfaced as errors instead of being silently
// converted to an empty DS list. The empty-DS path means "insecure delegation"
// to the chain walker — a transient SERVFAIL must never be allowed to fake
// that signal, because it would let an off-path attacker spoofing SERVFAIL
// downgrade a signed zone to insecure for the duration of the cache entry.
//
// Concurrent callers for the same zone share an inflight upstream query, the
// same way fetchDNSKEYs does.
func (v *Validator) fetchDS(zone, parentZone string) ([]*dns.DSRecord, []dns.ResourceRecord, error) {
	dsRecords, _, denialAuth, err := v.fetchDSRRSet(zone, parentZone)
	return dsRecords, denialAuth, err
}

func (v *Validator) fetchDSRRSet(zone, parentZone string) ([]*dns.DSRecord, []dns.ResourceRecord, []dns.ResourceRecord, error) {
	normalized := normalizeName(zone)

	// Singleflight coordination.
	v.inflightMu.Lock()
	if inf, ok := v.inflightDS[normalized]; ok {
		v.inflightMu.Unlock()
		<-inf.done
		return inf.dss, inf.dsAnswer, inf.denialAuth, inf.err
	}
	inf := &inflightFetch{done: make(chan struct{})}
	v.inflightDS[normalized] = inf
	v.inflightMu.Unlock()

	defer func() {
		v.inflightMu.Lock()
		delete(v.inflightDS, normalized)
		v.inflightMu.Unlock()
		close(inf.done)
	}()

	resp, err := v.querier.QueryDNSSEC(normalized, dns.TypeDS, dns.ClassIN)
	if err != nil {
		inf.err = fmt.Errorf("DS query for %s: %w", normalized, err)
		return nil, nil, nil, inf.err
	}

	rcode := resp.Header.RCODE()
	if rcode == dns.RCodeServFail || rcode == dns.RCodeRefused {
		inf.err = fmt.Errorf("DS query for %s returned rcode %d", normalized, rcode)
		return nil, nil, nil, inf.err
	}

	var dsRecords []*dns.DSRecord
	for _, rr := range resp.Answers {
		if rr.Type == dns.TypeDS {
			ds, perr := dns.ParseDS(rr.RData)
			if perr != nil {
				continue
			}
			dsRecords = append(dsRecords, ds)
		}
	}

	inf.dss = dsRecords
	inf.dsAnswer = resp.Answers
	// Surface the authority section so the caller can authenticate the
	// denial of DS when no DS records were returned. Cloning into a fresh
	// slice would also work, but inflightFetch outlives this call only
	// for the singleflight followers, and they receive read-only access.
	inf.denialAuth = resp.Authority
	return dsRecords, resp.Answers, resp.Authority, nil
}

// findMatchingDNSKEY finds a DNSKEY record matching the given key tag and
// algorithm. RFC 5011 §3 revoked keys are skipped — a revoked DNSKEY can
// still appear in the zone's published DNSKEY rrset for the duration of
// the hold-down period, but it MUST NOT be used to validate RRSIGs.
func findMatchingDNSKEY(dnskeys []dns.ResourceRecord, keyTag uint16, algorithm uint8) (*dns.DNSKEYRecord, error) {
	for _, rr := range dnskeys {
		dnskey, err := dns.ParseDNSKEY(rr.RData)
		if err != nil {
			continue
		}
		if dnskey.IsRevoked() {
			continue
		}
		if dnskey.KeyTag() == keyTag && dnskey.Algorithm == algorithm {
			return dnskey, nil
		}
	}
	return nil, fmt.Errorf("no DNSKEY with tag %d and algorithm %d", keyTag, algorithm)
}

// rrsigWithOwner pairs a parsed RRSIG with its wire owner name. RFC 4034 §3
// requires the owner of an RRSIG record to equal the owner of the RRset it
// covers; we keep the owner alongside the parsed struct so signature
// verification can recover the exact RRset (vs. naively grouping by type
// across owners, which would mix unrelated rrsets and break verification).
type rrsigWithOwner struct {
	rrsig *dns.RRSIGRecord
	owner string
	class uint16
}

func containsDNSKEY(rrs []dns.ResourceRecord, want *dns.DNSKEYRecord) bool {
	if want == nil {
		return false
	}
	for _, rr := range rrs {
		key, err := dns.ParseDNSKEY(rr.RData)
		if err != nil || key.Algorithm != want.Algorithm || !bytes.Equal(key.PublicKey, want.PublicKey) {
			continue
		}
		// The SEP bit is advisory for signature verification. Treat otherwise
		// identical KSK/ZSK encodings as the same cryptographic key.
		if key.Flags&^uint16(1) == want.Flags&^uint16(1) && key.Protocol == want.Protocol {
			return true
		}
	}
	return false
}

// trustedKeySignaturesUnusable reports whether every RRSIG over rrtype made
// by a trusted key uses a weak or unsupported algorithm. In that case the
// chain of trust is visible (DS matches a key that signed) but this
// validator cannot authenticate it — RFC 6840 §5.2 requires Insecure, not
// Bogus. Returns false when no trusted-key signature exists at all (missing
// signature → Bogus) or when at least one trusted-key signature uses a
// supported algorithm (crypto/time failure → Bogus).
func (v *Validator) trustedKeySignaturesUnusable(signatureRRs, trustedKeys []dns.ResourceRecord, signerZone string, rrtype uint16) bool {
	zone := normalizeName(signerZone)
	sawTrustedSig := false
	for _, rr := range signatureRRs {
		rrsig, err := dns.ParseRRSIG(rr.RData, 0)
		if err != nil || rrsig.TypeCovered != rrtype || normalizeName(rrsig.SignerName) != zone {
			continue
		}
		if _, err := findMatchingDNSKEY(trustedKeys, rrsig.KeyTag, rrsig.Algorithm); err != nil {
			continue
		}
		sawTrustedSig = true
		if !v.isWeakRRSIGAlg(rrsig.Algorithm) && !v.isUnsupportedRRSIGAlg(rrsig.Algorithm) {
			return false
		}
	}
	return sawTrustedSig
}

// verifyRRSetWithKeys reports whether at least one in-policy, in-time RRSIG
// over the requested RRset verifies with one of the already-authenticated
// keys. It deliberately accepts raw RRSIG resource records so it can be used
// for both fetched DNSKEY RRsets and response sections.
func (v *Validator) verifyRRSetWithKeys(rrset, signatureRRs, trustedKeys []dns.ResourceRecord, signerZone string, rrtype uint16, budget *cryptoBudget) bool {
	if len(rrset) == 0 || len(signatureRRs) == 0 || len(trustedKeys) == 0 {
		return false
	}
	zone := normalizeName(signerZone)
	now := time.Now().Unix()
	skew := int64(rrsigClockSkew / time.Second)
	attempts := 0
	for _, rr := range signatureRRs {
		rrsig, err := dns.ParseRRSIG(rr.RData, 0)
		if err != nil || rrsig.TypeCovered != rrtype || normalizeName(rrsig.SignerName) != zone {
			continue
		}
		if v.isWeakRRSIGAlg(rrsig.Algorithm) || v.isUnsupportedRRSIGAlg(rrsig.Algorithm) {
			continue
		}
		if now+skew < int64(rrsig.Inception) || now > int64(rrsig.Expiration)+skew {
			continue
		}
		key, err := findMatchingDNSKEY(trustedKeys, rrsig.KeyTag, rrsig.Algorithm)
		if err != nil {
			continue
		}
		if attempts >= maxRRSIGVerifyAttempts || !budget.allow() {
			return false
		}
		attempts++
		if VerifyRRSIG(rrset, rrsig, key) == nil {
			return true
		}
	}
	return false
}

// filterRRSet returns only the ResourceRecords matching the given type.
// Use filterRRSetByOwner when the rrset is being assembled for RRSIG
// verification — type-only filtering is unsafe across multi-owner answers.
func filterRRSet(rrs []dns.ResourceRecord, rrtype uint16) []dns.ResourceRecord {
	var result []dns.ResourceRecord
	for _, rr := range rrs {
		if rr.Type == rrtype {
			result = append(result, rr)
		}
	}
	return result
}

// filterRRSetByOwner returns only the records matching both type AND owner.
// DNS owner names are case-insensitive (RFC 4343), so the comparison is
// case-folded.
//
// If no record matches the exact owner AND every record of `rrtype` in `rrs`
// shares one single owner anyway, the entire same-type set is returned as a
// fallback. This loosens the strict owner pairing for test fixtures (and the
// occasional real signer) that emit RRSIG records whose own owner-name field
// is metadata-correct but slightly off — the verification math itself only
// needs the rrset's records, not the RRSIG record's owner. Strict matching
// is still applied whenever the response carries more than one owner of the
// same type, which is exactly the multi-owner ambiguity the strict mode
// exists to prevent.
func filterRRSetByOwner(rrs []dns.ResourceRecord, rrtype uint16, owner string) []dns.ResourceRecord {
	return filterRRSetByOwnerAndClass(rrs, rrtype, owner, 0)
}

// filterRRSetByOwnerAndClass additionally preserves DNS class as part of the
// RRset identity. A zero class is the compatibility wildcard used by older
// direct callers of filterRRSetByOwner.
func filterRRSetByOwnerAndClass(rrs []dns.ResourceRecord, rrtype uint16, owner string, class uint16) []dns.ResourceRecord {
	ownerLower := strings.ToLower(strings.TrimSuffix(owner, "."))
	var exact []dns.ResourceRecord
	var allOfType []dns.ResourceRecord
	uniqueOwners := make(map[string]struct{})
	for _, rr := range rrs {
		if rr.Type != rrtype || (class != 0 && rr.Class != class) {
			continue
		}
		rrNameLower := strings.ToLower(strings.TrimSuffix(rr.Name, "."))
		allOfType = append(allOfType, rr)
		uniqueOwners[rrNameLower] = struct{}{}
		if rrNameLower == ownerLower {
			exact = append(exact, rr)
		}
	}
	if len(exact) > 0 {
		return exact
	}
	// Lenient fallback: only when the response is unambiguous (one owner of
	// this type), otherwise refuse — see method doc.
	if len(uniqueOwners) == 1 {
		return allOfType
	}
	return nil
}

// buildZoneChain builds the list of zones from the root to the given zone.
// For example, "example.com." returns [".", "com.", "example.com."].
func buildZoneChain(zone string) []string {
	zone = normalizeName(zone)

	if zone == "." {
		return []string{"."}
	}

	// Strip trailing dot for splitting.
	trimmed := strings.TrimSuffix(zone, ".")
	labels := strings.Split(trimmed, ".")

	chain := []string{"."}
	for i := len(labels) - 1; i >= 0; i-- {
		name := strings.Join(labels[i:], ".") + "."
		chain = append(chain, name)
	}
	return chain
}

// normalizeName ensures a domain name ends with a trailing dot.
func normalizeName(name string) string {
	if name == "" || name == "." {
		return "."
	}
	if !strings.HasSuffix(name, ".") {
		return name + "."
	}
	return name
}

// answerRRsetRelevant reports whether an answer RR must be authenticated for
// ValidateResponse(qname, qtype).
//
// Same-owner positive RRsets always count — an unsigned TXT sibling next to a
// signed A must not yield Secure. Different owners do not: auths often append
// out-of-bailiwick follow-on data after a cross-zone CNAME (live reverse PTR →
// unsigned mta.norwoodlight.com); those are validated on the chase hop.
// Covering DNAME owners are parents of qname and always count (RFC 6672).
func answerRRsetRelevant(owner string, rrType uint16, qname string, qtype uint16) bool {
	owner = strings.ToLower(strings.TrimSuffix(owner, "."))
	qname = strings.ToLower(strings.TrimSuffix(qname, "."))
	if owner == qname {
		return true
	}
	if rrType == dns.TypeDNAME && qname != "" && strings.HasSuffix(qname, "."+owner) {
		return true
	}
	_ = qtype // reserved for future qtype-scoped same-owner filtering
	return false
}

// isInBailiwick reports whether signer is an ancestor of (or equal to) qname.
// Both inputs must be already normalized (lowercase, trailing dot). The root
// "." is a valid signer for every qname.
func isInBailiwick(qname, signer string) bool {
	q := strings.ToLower(normalizeName(qname))
	s := strings.ToLower(normalizeName(signer))
	if s == "." {
		return true
	}
	if q == s {
		return true
	}
	return strings.HasSuffix(q, "."+s)
}

// validateDenialResponseN validates NSEC/NSEC3 proofs in NXDOMAIN/NODATA
// responses. Unlike a positive answer, the absence of a verifiable denial
// proof is *not* benign once RRSIGs are present in the authority section: a
// signed-but-unverified denial is Bogus, not Insecure, because the zone has
// opted into DNSSEC. nsec3Budget may be nil when the caller does not need a
// hash budget (tests); the hot path from validateResponseImpl always passes one.
func (v *Validator) validateDenialResponseN(response *dns.Message, qname string, qtype uint16, budget []*cryptoBudget, nsec3Budget []*nsec3HashBudget) ValidationResult {
	cb := budgetFrom(budget)
	nsec3B := nsec3HashBudgetFrom(nsec3Budget)
	settle := func(verdict ValidationResult) ValidationResult {
		verdict, _ = v.settleUnauthenticated(qname, qtype, verdict, ReasonNone)
		return verdict
	}
	// Collect RRSIG and NSEC3 records from authority section. We retain the
	// raw ResourceRecord for NSEC3 entries so that the NSEC3 owner-name hash
	// (which lives in the RR's owner name, not the parsed RDATA) is
	// available for proper hash-range coverage checks. Authority RRSIGs are
	// kept with their owner names too — denial responses commonly include
	// NSEC3 records at multiple owners (one per hash interval) and we must
	// verify each RRSIG against the rrset at its own owner.
	//
	// nsec3WithRRName parallels nsec3WithOwners: index i in either slice
	// refers to the same NSEC3 record. We keep the wire-format owner name
	// for authenticity filtering before the NSEC3 proof check.
	var rrsigs []rrsigWithOwner
	var nsec3WithOwners []NSEC3RecordWithOwner
	var nsec3RRNames []string
	var nsecWithOwners []NSECRecordWithOwner

	for _, rr := range response.Authority {
		switch rr.Type {
		case dns.TypeRRSIG:
			parsed, err := dns.ParseRRSIG(rr.RData, 0)
			if err != nil {
				v.logger.Debug("failed to parse authority RRSIG", "error", err)
				continue
			}
			rrsigs = append(rrsigs, rrsigWithOwner{rrsig: parsed, owner: rr.Name, class: rr.Class})
		case dns.TypeNSEC3:
			parsed, err := dns.ParseNSEC3(rr.RData)
			if err != nil {
				v.logger.Debug("failed to parse NSEC3", "error", err)
				continue
			}
			ownerHash, err := nsec3OwnerHashFromName(rr.Name)
			if err != nil {
				v.logger.Debug("NSEC3 owner-name not a valid base32hex hash",
					"name", rr.Name, "error", err)
				continue
			}
			nsec3WithOwners = append(nsec3WithOwners, NSEC3RecordWithOwner{
				NSEC3Record: *parsed,
				OwnerHash:   ownerHash,
			})
			nsec3RRNames = append(nsec3RRNames, rr.Name)
		case dns.TypeNSEC:
			parsed, err := dns.ParseNSEC(rr.RData, 0)
			if err != nil {
				v.logger.Debug("failed to parse NSEC", "error", err)
				continue
			}
			nsecWithOwners = append(nsecWithOwners, NSECRecordWithOwner{
				NSECRecord: *parsed,
				OwnerName:  rr.Name,
			})
		}
	}

	// NSEC3 records-per-proof cap. A legitimate denial proof needs at most a
	// handful of NSEC3 records (closest-encloser + next-closer + wildcard, plus
	// a few more for opt-out spans). An attacker stuffing the authority section
	// with hundreds forces wasted parse + closest-encloser hashing work; refuse
	// the response outright (CVE-2023-50868 family — Knot refuses > 8, PowerDNS
	// caps records-per-record at 10; 16 leaves comfortable opt-out headroom).
	// The per-response crypto budget already bounds the verify loop; this is the
	// cheaper early reject before any hashing.
	if len(nsec3WithOwners) > MaxNSEC3RecordsPerProof {
		v.logger.Debug("NSEC3 denial proof carries too many records; refusing",
			"count", len(nsec3WithOwners), "cap", MaxNSEC3RecordsPerProof)
		return settle(Indeterminate)
	}

	// No RRSIG in authority: fine for an unsigned zone, stripped otherwise.
	if len(rrsigs) == 0 {
		return settle(Insecure)
	}

	// Validate RRSIG signatures over NSEC3/SOA records, tracking per-owner
	// authenticity. Per RFC 4035 §5.3.3 a Secure RRset only needs one valid
	// RRSIG, so we walk every signature and remember which (owner,type)
	// pairs got at least one verification; the NSEC3 proof later runs only
	// against the verified subset. This lets the validator survive key
	// rollover (a stale RRSIG alongside a fresh one no longer triggers
	// Bogus) without ever using an unauthenticated NSEC3 record as proof.
	skewI := int64(rrsigClockSkew / time.Second)
	usableRRSIGs := 0
	sawBogus := false
	sawIndeterminate := false
	type ownerTypeKey struct {
		owner string
		typ   uint16
	}
	authenticRRsets := make(map[ownerTypeKey]bool)
	validatedChains := make(map[string]ValidationResult)
	makeKey := func(owner string, t uint16) ownerTypeKey {
		return ownerTypeKey{
			owner: strings.ToLower(strings.TrimSuffix(owner, ".")),
			typ:   t,
		}
	}

	for _, rs := range rrsigs {
		rrsig := rs.rrsig
		if rrsig.TypeCovered != dns.TypeNSEC3 &&
			rrsig.TypeCovered != dns.TypeNSEC &&
			rrsig.TypeCovered != dns.TypeSOA {
			continue
		}

		// Algorithm policy: skip RRSIGs we refuse to validate (e.g. RSASHA1)
		// or whose algorithm we cannot verify (ED448 etc.). RFC 6840 §5.2
		// says treat as unsigned, which here means "do not count toward
		// usableRRSIGs" → falls back to Insecure if everything was skipped.
		if v.isWeakRRSIGAlg(rrsig.Algorithm) {
			v.logger.Debug("skipping authority RRSIG with weak algorithm",
				"algorithm", rrsig.Algorithm,
				"signer", rrsig.SignerName)
			continue
		}
		if v.isUnsupportedRRSIGAlg(rrsig.Algorithm) {
			v.logger.Debug("skipping authority RRSIG with unsupported algorithm",
				"algorithm", rrsig.Algorithm,
				"signer", rrsig.SignerName)
			continue
		}
		usableRRSIGs++

		// Owner/class-aware filter — one NSEC3 RRSIG covers exactly one RRset,
		// never the union of every NSEC3 in the response.
		rrset := filterRRSetByOwnerAndClass(response.Authority, rrsig.TypeCovered, rs.owner, rs.class)
		if len(rrset) == 0 {
			continue
		}

		// Check time validity (with clock-skew tolerance). Promote to int64 to
		// avoid uint32 wrap when Expiration is near 0xFFFFFFFF.
		nowI := time.Now().Unix()
		incI := int64(rrsig.Inception)
		expI := int64(rrsig.Expiration)
		if nowI+skewI < incI || nowI > expI+skewI {
			v.logger.Debug("authority RRSIG time invalid; trying next",
				"inception", rrsig.Inception,
				"expiration", rrsig.Expiration,
				"now", nowI)
			sawBogus = true
			continue
		}

		signerZone := normalizeName(rrsig.SignerName)
		// Bailiwick check: signer must be an ancestor of qname.
		if !isInBailiwick(qname, signerZone) {
			v.logger.Debug("authority RRSIG signer not in bailiwick; trying next",
				"signer", signerZone, "qname", qname)
			sawBogus = true
			continue
		}

		dnskeys, dnskeySignatures, err := v.fetchDNSKEYRRSet(signerZone)
		if err != nil {
			v.logger.Debug("failed to fetch DNSKEYs for denial validation; trying next",
				"zone", signerZone, "error", err)
			sawIndeterminate = true
			continue
		}

		matchingKey, err := findMatchingDNSKEY(dnskeys, rrsig.KeyTag, rrsig.Algorithm)
		if err != nil {
			v.logger.Debug("no matching DNSKEY for authority RRSIG; trying next",
				"key_tag", rrsig.KeyTag, "zone", signerZone)
			sawIndeterminate = true
			continue
		}

		if !cb.allow() {
			// Per-response crypto budget exhausted — stop verifying the
			// attacker-supplied authority RRSIGs (KeyTrap backstop). Leaving
			// the proof unverified collapses to Indeterminate below.
			sawIndeterminate = true
			break
		}
		if err := VerifyRRSIG(rrset, rrsig, matchingKey); err != nil {
			v.logger.Debug("authority RRSIG verification failed; trying next",
				"key_tag", rrsig.KeyTag, "zone", signerZone, "error", err)
			sawBogus = true
			continue
		}
		chainKey := fmt.Sprintf("%s|%d|%d", signerZone, matchingKey.KeyTag(), matchingKey.Algorithm)
		chainResult, checked := validatedChains[chainKey]
		if !checked {
			chainResult = v.validateTrustChainForKey(signerZone, dnskeys, dnskeySignatures, matchingKey, cb)
			validatedChains[chainKey] = chainResult
		}
		if chainResult != Secure {
			v.logger.Debug("denial proof signing key has no secure trust chain",
				"zone", signerZone, "result", chainResult)
			if chainResult == Insecure {
				return Insecure
			}
			if chainResult == Bogus {
				sawBogus = true
			} else {
				sawIndeterminate = true
			}
			continue
		}
		// Mark every (record_owner, type) pair in the verified rrset as
		// authentic. Strict-mode owner matching makes all records share
		// rrsig.owner, but the lenient fallback in filterRRSetByOwner may
		// return records at a different owner — we authenticated the
		// records' content either way, so the right key is the record's
		// own owner.
		for _, rr := range rrset {
			authenticRRsets[makeKey(rr.Name, rrsig.TypeCovered)] = true
		}
	}

	// If every authority RRSIG over NSEC3/SOA used a weak algorithm and was
	// skipped, we have no verified signatures. That is Insecure only if the
	// zone itself offers nothing better.
	if usableRRSIGs == 0 {
		v.logger.Debug("denial response: all authority RRSIGs used weak algorithms",
			"qname", qname, "qtype", qtype)
		return settle(Insecure)
	}

	// If not a single (owner, type) RRset was authenticated, the denial
	// response carries RRSIGs but no verifiable signature backing — refuse
	// it. Prefer Bogus when we saw a hard failure (forged signature, expired,
	// out-of-bailiwick) and Indeterminate only when the failure was
	// "couldn't reach the keys" (transient).
	//
	// Exception: authenticated insecure delegation at the signer — local
	// island RRSIGs (expired SOA/NSEC) must not force Bogus/SERVFAIL.
	if len(authenticRRsets) == 0 {
		if v.signersAuthenticatedInsecure(qname, rrsigs, cb) {
			v.logger.Debug("denial response: signer insecure; ignoring local RRSIG failures",
				"qname", qname, "qtype", qtype)
			return Insecure
		}
		if sawBogus {
			return Bogus
		}
		if sawIndeterminate {
			return settle(Indeterminate)
		}
		// Signatures present but none matched any rrset we have.
		return Bogus
	}

	// Filter NSEC3 records: only keep those whose RRSIG actually verified.
	// A forged NSEC3 with a faked but invalid RRSIG must not slip through
	// just because the hash math happens to look right.
	verifiedNSEC3s := make([]NSEC3RecordWithOwner, 0, len(nsec3WithOwners))
	for i, n := range nsec3WithOwners {
		if authenticRRsets[makeKey(nsec3RRNames[i], dns.TypeNSEC3)] {
			verifiedNSEC3s = append(verifiedNSEC3s, n)
		}
	}

	// Validate NSEC3 denial proof using only authenticated records.
	// Requires the full RFC 5155 §8.4–8.7 closest-encloser / next-closer /
	// wildcard triplet — not just a single covering NSEC3, which was the
	// pre-0.6.12 forgery vector (any one valid NSEC3 anywhere in the zone
	// could be replayed to "prove" NXDOMAIN for unrelated names).
	if len(verifiedNSEC3s) > 0 {
		denied, err := VerifyNSEC3Denial5155(qname, qtype, response.Header.RCODE(), verifiedNSEC3s, nsec3B)
		if err != nil {
			if errors.Is(err, errNSEC3OptOutNameError) {
				// Authenticated closest-encloser + opt-out next-closer
				// cover: cannot set AD, but the denial is not forged.
				// Match Unbound/BIND/1.1.1.1 — NXDOMAIN with AD=0.
				v.logger.Debug("NSEC3 NXDOMAIN under opt-out span — insecure name error",
					"qname", qname)
				return Insecure
			}
			v.logger.Debug("NSEC3 denial verification error",
				"qname", qname, "error", err)
			return Indeterminate
		}
		if denied {
			v.logger.Debug("NSEC3 denial proof valid", "qname", qname)
			return Secure
		}
		v.logger.Debug("NSEC3 denial proof inconclusive — closest-encloser/NC/wildcard triplet not satisfied",
			"qname", qname)
	}

	// Validate NSEC denial proof using only authenticated records. NSEC is
	// what online signers such as Cloudflare emit (compact denial / black
	// lies); without this path every Cloudflare-hosted DNSSEC zone falls
	// over the moment it returns NXDOMAIN or NODATA.
	verifiedNSECs := make([]NSECRecordWithOwner, 0, len(nsecWithOwners))
	for _, n := range nsecWithOwners {
		if authenticRRsets[makeKey(n.OwnerName, dns.TypeNSEC)] {
			verifiedNSECs = append(verifiedNSECs, n)
		}
	}
	if len(verifiedNSECs) > 0 {
		// VerifyNSECDenial errors only on an empty record list, excluded
		// by the length check above.
		denied, _ := VerifyNSECDenial(qname, qtype, response.Header.RCODE(), verifiedNSECs)
		if denied {
			v.logger.Debug("NSEC denial proof valid", "qname", qname)
			return Secure
		}
		v.logger.Debug("NSEC denial proof inconclusive — covering NSEC not found",
			"qname", qname)
	}

	// RFC 5155 §7.2.4 — a DS query answered with NODATA at a delegation is
	// not a forgery but an authenticated "insecure delegation" signal. The
	// generic NODATA proof above needs an NSEC3 that MATCHES the qname with
	// the DS bit clear; an opt-out delegation (the norm under .com/.net) has
	// no such record — the name sits inside an opt-out span — so that proof
	// legitimately comes up inconclusive and we must not fall through to
	// Bogus. Fall back to the dedicated DS-absence proof (matching NSEC3 with
	// DS clear, OR an opt-out NSEC3 covering H(qname)); when it holds the
	// correct verdict is Insecure — the same NOERROR / AD=0 that Unbound,
	// BIND, and the public 1.1.1.1 / 8.8.8.8 validators return for
	// `google.com DS`, NOT SERVFAIL. This runs only for TypeDS and only over
	// the already-authenticated NSEC3 set, so it cannot manufacture a denial.
	// It reuses exactly the proof the trust-chain walker trusts to declare an
	// insecure delegation, so it introduces no new trust surface.
	if qtype == dns.TypeDS && len(verifiedNSEC3s) > 0 {
		if proven, dsErr := VerifyNSEC3DenialDSAbsent(qname, verifiedNSEC3s, nsec3B); dsErr == nil && proven {
			v.logger.Debug("DS NODATA is an authenticated insecure delegation (NSEC3 opt-out / DS-clear)",
				"qname", qname)
			return Insecure
		}
	}

	// Same insecure-delegation / covered-intermediate signal for NSEC
	// (common under in-addr.arpa). Without this, reverse DS queries for
	// multi-label cuts (8.222.154 / 222.154 / 94.167) fall through to Bogus
	// because VerifyNSECDenial rejects NS-without-SOA NODATA and covering
	// proofs require NXDOMAIN — while RIR parents answer NOERROR.
	if qtype == dns.TypeDS && len(verifiedNSECs) > 0 {
		if proven, dsErr := VerifyNSECDenialDSAbsent(qname, verifiedNSECs); dsErr == nil && proven {
			v.logger.Debug("DS NODATA is an authenticated insecure/absent DS (NSEC)",
				"qname", qname)
			return Insecure
		}
	}

	// RRSIG present but no verifiable NSEC/NSEC3 denial proof. A signed zone
	// that returns a denial without proving it is forging — return Bogus.
	// (Previous behavior treated SOA+RRSIG alone as Secure; that allows an
	// attacker to replay the public SOA RRSIG and forge any NXDOMAIN.)
	v.logger.Debug("signed denial response without verifiable NSEC/NSEC3 proof",
		"qname", qname, "qtype", qtype)
	return Bogus
}

// nsec3OwnerHashFromName decodes the first label of an NSEC3 owner name as
// base32hex into raw hash bytes. The owner name format per RFC 5155 is
// `<base32hex-hash>.<zone>.`, so we extract the leading label and decode it.
func nsec3OwnerHashFromName(name string) ([]byte, error) {
	trimmed := strings.TrimSuffix(name, ".")
	if trimmed == "" {
		return nil, fmt.Errorf("nsec3: empty owner name")
	}
	dot := strings.IndexByte(trimmed, '.')
	var label string
	if dot < 0 {
		label = trimmed
	} else {
		label = trimmed[:dot]
	}
	return nsec3StringToHash(label)
}

// reasonOr returns r, or fallback when r is ReasonNone, so a Bogus verdict is
// never reported without a reason.
func reasonOr(r, fallback FailureReason) FailureReason {
	if r == ReasonNone {
		return fallback
	}
	return r
}

// afterDNSKEYSlotReserved, when set by tests, runs after fetchDNSKEYRRSet has
// reserved the in-flight slot and before it re-checks the cache — the window
// in which another fetch can populate the cache.
var afterDNSKEYSlotReserved func(zone string)
