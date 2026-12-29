package security

import (
	"container/heap"
	"net"
	"strings"
	"sync"
	"time"
)

// RRLAction represents the action to take for a rate-limited response.
type RRLAction int

const (
	RRLAllow RRLAction = iota
	RRLDrop
	RRLSlip // send TC=1 truncated response
)

// RRL implements Response Rate Limiting to prevent DNS amplification attacks.
type RRL struct {
	mu      sync.Mutex
	entries map[rrlKey]*rrlEntry
	// maxEntries overrides MaxRRLEntries for tests. Zero means the default.
	maxEntries         int
	evictionHeap       rrlEntryHeap
	responsesPerSecond float64
	slipRatio          int
	ipv4Prefix         int
	ipv6Prefix         int
	cleanupInterval    time.Duration
}

const defaultRRLCleanupInterval = 5 * time.Minute

// MaxRRLEntries caps the per-(prefix, qname, response_type) entries
// map. RRL is a remote-attacker-reachable surface: each entry is keyed
// on the requester's source-IP /prefix, the query name (up to 255
// bytes), and a response-type tag. A UDP-source-spoofing attacker
// sending queries for distinct names from distinct spoofed sources
// can grow this map without bound — between the 5-minute cleanup
// ticks, the entries map can reach gigabytes of resident memory
// before any eviction happens. 1 M is the same ceiling used on
// RateLimiter.clients (v0.7.65) and AdminServer.clientQueryNum
// (v0.7.66) — well above any legitimate workload and bounded under
// the OOM threshold. When the cap fires the oldest entry by
// `lastTime` is evicted to make room. RRL semantics survive
// eviction: the spoofed attacker already gets a fresh per-key budget
// on every distinct (prefix, qname, responseType) tuple by design,
// so eviction-then-recreate preserves the rate-limit contract.
const MaxRRLEntries = 1_000_000

const (
	maxRRLPrefixLen       = 64
	maxRRLQNameLen        = 255
	maxRRLResponseTypeLen = 32
)

type rrlKey struct {
	prefix       string
	qname        string
	responseType string
}

type rrlEntry struct {
	key       rrlKey
	tokens    float64
	lastTime  time.Time
	slipCount int
	heapIndex int
}

// rrlEntryHeap keeps the least-recently-used RRL entry at index zero. Entries
// carry their heap index so every request can refresh its position in O(log n)
// and a cap-triggered eviction never scans the attacker-controlled map while
// holding r.mu.
type rrlEntryHeap []*rrlEntry

func (h rrlEntryHeap) Len() int           { return len(h) }
func (h rrlEntryHeap) Less(i, j int) bool { return h[i].lastTime.Before(h[j].lastTime) }
func (h rrlEntryHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].heapIndex = i
	h[j].heapIndex = j
}

func (h *rrlEntryHeap) Push(value any) {
	// The heap only ever holds *rrlEntry; comma-ok documents that.
	entry, _ := value.(*rrlEntry)
	entry.heapIndex = len(*h)
	*h = append(*h, entry)
}

func (h *rrlEntryHeap) Pop() any {
	old := *h
	last := len(old) - 1
	entry := old[last]
	old[last] = nil
	entry.heapIndex = -1
	*h = old[:last]
	return entry
}

// NewRRL creates a new Response Rate Limiter.
func NewRRL(responsesPerSecond float64, slipRatio, ipv4Prefix, ipv6Prefix int) *RRL {
	return &RRL{
		entries:            make(map[rrlKey]*rrlEntry),
		responsesPerSecond: responsesPerSecond,
		slipRatio:          slipRatio,
		ipv4Prefix:         ipv4Prefix,
		ipv6Prefix:         ipv6Prefix,
		cleanupInterval:    defaultRRLCleanupInterval,
	}
}

// AllowResponse checks if a response should be allowed, dropped, or slipped.
func (r *RRL) AllowResponse(sourceIP string, qname string, responseType string) RRLAction {
	r.mu.Lock()
	defer r.mu.Unlock()

	prefix := normalizeRRLKeyPart(r.sourcePrefix(sourceIP), maxRRLPrefixLen, false)
	key := rrlKey{
		prefix:       prefix,
		qname:        normalizeRRLKeyPart(qname, maxRRLQNameLen, true),
		responseType: strings.ToUpper(normalizeRRLKeyPart(responseType, maxRRLResponseTypeLen, false)),
	}
	now := time.Now()

	entry, ok := r.entries[key]
	if !ok {
		limit := r.maxEntries
		if limit == 0 {
			limit = MaxRRLEntries
		}
		if len(r.entries) >= limit {
			r.evictOldestLocked()
		}
		entry = &rrlEntry{
			key:       key,
			tokens:    r.responsesPerSecond - 1,
			lastTime:  now,
			heapIndex: -1,
		}
		r.addEntryLocked(key, entry)
		return RRLAllow
	}

	elapsed := now.Sub(entry.lastTime).Seconds()
	entry.tokens += elapsed * r.responsesPerSecond
	if entry.tokens > r.responsesPerSecond {
		entry.tokens = r.responsesPerSecond
	}
	entry.lastTime = now
	heap.Fix(&r.evictionHeap, entry.heapIndex)

	if entry.tokens >= 1 {
		entry.tokens--
		return RRLAllow
	}

	// Rate limited
	entry.slipCount++
	if r.slipRatio > 0 && entry.slipCount%r.slipRatio == 0 {
		return RRLSlip
	}
	return RRLDrop
}

func (r *RRL) sourcePrefix(ipStr string) string {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return ipStr
	}

	if ip4 := ip.To4(); ip4 != nil {
		mask := rrlCIDRMask(r.ipv4Prefix, 32)
		return ip4.Mask(mask).String()
	}

	mask := rrlCIDRMask(r.ipv6Prefix, 128)
	return ip.Mask(mask).String()
}

// rrlCIDRMask builds the source-prefix mask, keeping ones inside [0, bits].
//
// A prefix length outside that range — reachable straight from YAML
// (`security.rrl.ipv4_prefix: 33`) or a raw config PUT, neither of which
// validates the field — makes net.CIDRMask return nil. ip.Mask(nil) then
// returns nil, and nil.String() is the literal "<nil>", so every source
// of that address family keys onto the SAME rrlKey: RRL degenerates from
// a per-prefix budget into one global budget per (qname, responseType)
// and a single abusive client silently drops every other client's
// answers. Clamping to the nearest representable prefix keeps the key a
// real subnet: wider than asked (/0 for a negative length, which is what
// "group the whole family" means) or narrower than asked (/32 for a
// length past the family width, which no address can split further).
func rrlCIDRMask(ones, bits int) net.IPMask {
	if ones < 0 {
		ones = 0
	}
	if ones > bits {
		ones = bits
	}
	return net.CIDRMask(ones, bits)
}

func normalizeRRLKeyPart(value string, maxLen int, lower bool) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "-"
	}
	if len(value) > maxLen {
		value = value[:maxLen]
	}
	if lower {
		return strings.ToLower(value)
	}
	return value
}

func (r *RRL) addEntryLocked(key rrlKey, entry *rrlEntry) {
	entry.key = key
	r.entries[key] = entry
	heap.Push(&r.evictionHeap, entry)
}

// evictOldestLocked drops the entry with the oldest lastTime in O(log n).
// Caller holds r.mu.
func (r *RRL) evictOldestLocked() {
	if len(r.evictionHeap) == 0 {
		return
	}
	oldest, _ := heap.Pop(&r.evictionHeap).(*rrlEntry)
	delete(r.entries, oldest.key)
}

// StartCleanup removes stale RRL entries periodically.
func (r *RRL) StartCleanup(ctx interface{ Done() <-chan struct{} }) {
	interval := r.cleanupInterval
	if interval <= 0 {
		interval = defaultRRLCleanupInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.mu.Lock()
			cutoff := time.Now().Add(-interval)
			for len(r.evictionHeap) > 0 && r.evictionHeap[0].lastTime.Before(cutoff) {
				stale, _ := heap.Pop(&r.evictionHeap).(*rrlEntry)
				delete(r.entries, stale.key)
			}
			r.mu.Unlock()
		}
	}
}
