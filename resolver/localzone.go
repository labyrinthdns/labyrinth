package resolver

import (
	"encoding/binary"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/labyrinthdns/labyrinth/dns"
)

// LocalZoneType controls how a local zone behaves.
type LocalZoneType int

const (
	// LocalStatic returns configured records or NXDOMAIN.
	LocalStatic LocalZoneType = iota
	// LocalDeny silently drops the query (returns nil response).
	LocalDeny
	// LocalRefuse returns REFUSED rcode.
	LocalRefuse
	// LocalRedirect returns configured records for any name in the zone.
	LocalRedirect
	// LocalTransparent returns configured records if found, otherwise
	// falls through to recursive resolution.
	LocalTransparent
)

// localZoneTypeNames maps type name strings to LocalZoneType values.
var localZoneTypeNames = map[string]LocalZoneType{
	"static":      LocalStatic,
	"deny":        LocalDeny,
	"refuse":      LocalRefuse,
	"redirect":    LocalRedirect,
	"transparent": LocalTransparent,
}

// ParseLocalZoneType converts a string to a LocalZoneType.
func ParseLocalZoneType(s string) (LocalZoneType, bool) {
	t, ok := localZoneTypeNames[strings.ToLower(s)]
	return t, ok
}

// LocalRecord holds a single record within a local zone.
type LocalRecord struct {
	Name  string
	Type  uint16
	RData []byte
	TTL   uint32
}

// LocalZone represents a locally-served DNS zone.
type LocalZone struct {
	Name    string
	Type    LocalZoneType
	Records []LocalRecord
}

// LocalZoneTable stores local zones sorted by specificity (longest name first)
// for efficient longest-suffix matching.
type LocalZoneTable struct {
	zones []LocalZone
}

// NewLocalZoneTable creates a LocalZoneTable from the given zones, sorting them
// so the most specific (longest name) zone comes first.
func NewLocalZoneTable(zones []LocalZone) *LocalZoneTable {
	// Normalize zone names to lowercase, no trailing dot.
	for i := range zones {
		zones[i].Name = normalizeName(zones[i].Name)
		for j := range zones[i].Records {
			zones[i].Records[j].Name = normalizeName(zones[i].Records[j].Name)
		}
	}

	// Sort by label count descending (longest/most specific first).
	sort.Slice(zones, func(i, j int) bool {
		return strings.Count(zones[i].Name, ".") > strings.Count(zones[j].Name, ".")
	})

	return &LocalZoneTable{zones: zones}
}

// Lookup checks whether the query matches a local zone and returns the
// appropriate result. Returns nil if no local zone matches or if the zone
// type allows fall-through (e.g. LocalTransparent with no matching record).
func (t *LocalZoneTable) Lookup(name string, qtype uint16, qclass uint16) *ResolveResult {
	if qclass != dns.ClassIN {
		return nil
	}

	name = normalizeName(name)

	zone := t.findZone(name)
	if zone == nil {
		return nil
	}

	switch zone.Type {
	case LocalStatic:
		return t.lookupStatic(zone, name, qtype)
	case LocalDeny:
		// Return a sentinel "drop" result — the caller should silently discard.
		return &ResolveResult{RCODE: dns.RCodeRefused, DNSSECStatus: "local-deny"}
	case LocalRefuse:
		return &ResolveResult{RCODE: dns.RCodeRefused}
	case LocalRedirect:
		return t.lookupRedirect(zone, name, qtype)
	case LocalTransparent:
		return t.lookupTransparent(zone, name, qtype)
	}

	return nil
}

// findZone returns the most specific zone whose name is a suffix of (or equal
// to) the query name. Because zones are sorted longest-first, the first match
// is the best.
func (t *LocalZoneTable) findZone(name string) *LocalZone {
	for i := range t.zones {
		zn := t.zones[i].Name
		if name == zn || strings.HasSuffix(name, "."+zn) {
			return &t.zones[i]
		}
	}
	return nil
}

// FindZone returns the local zone whose apex name matches the argument,
// or nil if no such zone exists. The lookup is exact and case-insensitive
// (zone names are normalised to lowercase at construction time). The
// returned pointer shares storage with the table; callers must not
// mutate it.
//
// This is the public counterpart to findZone: it powers the
// `/api/zones/:name/export` endpoint, which needs to materialise the
// records of one specific zone in BIND master-file form.
func (t *LocalZoneTable) FindZone(name string) *LocalZone {
	if t == nil {
		return nil
	}
	name = normalizeName(name)
	for i := range t.zones {
		if t.zones[i].Name == name {
			return &t.zones[i]
		}
	}
	return nil
}

// Zones returns a snapshot of the local zones in the table. The slice
// is freshly allocated and the caller may modify it without affecting
// the table. The order matches the table's internal longest-suffix-first
// order; the slice is stable for the lifetime of the table because
// Go map and slice memory is not shared with the table's internal
// storage once the copy is made.
func (t *LocalZoneTable) Zones() []LocalZone {
	if t == nil {
		return nil
	}
	out := make([]LocalZone, len(t.zones))
	copy(out, t.zones)
	return out
}

// maxLocalCNAMEChain bounds CNAME chasing inside the local table so a loop
// (a -> b -> a) configured by mistake terminates.
const maxLocalCNAMEChain = 8

// cnameAnswer implements RFC 1034 §3.6.2 for local data: when name owns a
// CNAME and the query is for some other type, the answer is the CNAME,
// followed by whatever the target resolves to when the target is itself
// local data. A target outside the local table is left for the resolver
// to chase (see Resolver.chaseLocalCNAME). Returns nil when name owns no
// CNAME or the query is for CNAME/ANY itself.
func (t *LocalZoneTable) cnameAnswer(zone *LocalZone, name string, qtype uint16, depth int) *ResolveResult {
	if qtype == dns.TypeCNAME || qtype == dns.TypeANY {
		return nil
	}
	cname := matchRecords(zone.Records, name, dns.TypeCNAME)
	if len(cname) == 0 {
		return nil
	}
	res := &ResolveResult{Answers: cname[:1], RCODE: dns.RCodeNoError}
	target, _, err := dns.DecodeName(cname[0].RData, 0)
	if err != nil || depth >= maxLocalCNAMEChain {
		return res
	}
	target = normalizeName(target)
	tz := t.findZone(target)
	if tz == nil || (tz.Type != LocalStatic && tz.Type != LocalTransparent) {
		return res
	}
	next := matchRecords(tz.Records, target, qtype)
	if len(next) == 0 {
		if sub := t.cnameAnswer(tz, target, qtype, depth+1); sub != nil {
			next = sub.Answers
		}
	}
	res.Answers = append(res.Answers, next...)
	return res
}

// lookupStatic returns matching records or NXDOMAIN.
func (t *LocalZoneTable) lookupStatic(zone *LocalZone, name string, qtype uint16) *ResolveResult {
	records := matchRecords(zone.Records, name, qtype)
	if len(records) > 0 {
		return &ResolveResult{
			Answers: records,
			RCODE:   dns.RCodeNoError,
		}
	}
	if res := t.cnameAnswer(zone, name, qtype, 0); res != nil {
		return res
	}
	// Check if the name exists at all (any type).
	for _, r := range zone.Records {
		if r.Name == name {
			// Name exists but no matching type → NODATA (NoError + empty answer).
			return &ResolveResult{RCODE: dns.RCodeNoError}
		}
	}
	return &ResolveResult{RCODE: dns.RCodeNXDomain}
}

// lookupRedirect returns zone records rewritten to the query name.
func (t *LocalZoneTable) lookupRedirect(zone *LocalZone, name string, qtype uint16) *ResolveResult {
	// Match records by type only (ignore record name), rewrite to query name.
	var answers []dns.ResourceRecord
	for _, r := range zone.Records {
		if r.Type == qtype {
			answers = append(answers, dns.ResourceRecord{
				Name:     name,
				Type:     r.Type,
				Class:    dns.ClassIN,
				TTL:      r.TTL,
				RDLength: uint16(len(r.RData)),
				RData:    r.RData,
			})
		}
	}
	if len(answers) > 0 {
		return &ResolveResult{
			Answers: answers,
			RCODE:   dns.RCodeNoError,
		}
	}
	return &ResolveResult{RCODE: dns.RCodeNoError}
}

// lookupTransparent returns matching records if found, nil otherwise to allow
// fall-through to recursive resolution.
func (t *LocalZoneTable) lookupTransparent(zone *LocalZone, name string, qtype uint16) *ResolveResult {
	records := matchRecords(zone.Records, name, qtype)
	if len(records) > 0 {
		return &ResolveResult{
			Answers: records,
			RCODE:   dns.RCodeNoError,
		}
	}
	return t.cnameAnswer(zone, name, qtype, 0)
}

// matchRecords finds records matching both name and type, returning them as
// ResourceRecords suitable for a response.
func matchRecords(records []LocalRecord, name string, qtype uint16) []dns.ResourceRecord {
	var result []dns.ResourceRecord
	for _, r := range records {
		if r.Name == name && r.Type == qtype {
			result = append(result, dns.ResourceRecord{
				Name:     name,
				Type:     r.Type,
				Class:    dns.ClassIN,
				TTL:      r.TTL,
				RDLength: uint16(len(r.RData)),
				RData:    r.RData,
			})
		}
	}
	return result
}

// normalizeName lowercases a name and strips any trailing dot.
func normalizeName(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

// --- Record parsing ---

// localZoneTypes are the record types a local zone can express in
// presentation format.
//
// This is intentionally a small allowlist rather than dns.ParseType. The
// resolver knows a great many types; the local-zone *encoder* can only build
// RDATA for these, so accepting a name here that encodeRData will then reject
// would turn a clear "unsupported type" into a confusing per-record parse
// failure further down.
//
// The set covers what an operator actually overrides locally: addresses and
// aliases, mail and service discovery, and CAA — where a wrong record blocks
// certificate issuance for the whole name.
var localZoneTypes = map[string]uint16{
	"A":     dns.TypeA,
	"AAAA":  dns.TypeAAAA,
	"CNAME": dns.TypeCNAME,
	"TXT":   dns.TypeTXT,
	"PTR":   dns.TypePTR,
	"MX":    dns.TypeMX,
	"NS":    dns.TypeNS,
	"SRV":   dns.TypeSRV,
	"CAA":   dns.TypeCAA,
}

// ParseLocalRecord parses a string in "name [TTL] [IN] TYPE rdata" format into
// a LocalRecord. TTL defaults to 3600.
// Examples:
//
//	"localhost. A 127.0.0.1"
//	"localhost. AAAA ::1"
//	"example.com. CNAME www.example.com."
//	"example.com. TXT \"hello world\""
//	"example.com. MX 10 mail.example.com."
//	"1.0.0.127.in-addr.arpa. PTR localhost."
//	"www.example.com. 300 IN A 192.0.2.1"
func ParseLocalRecord(s string) (*LocalRecord, error) {
	s = strings.TrimSpace(s)
	parts := strings.Fields(s)
	if len(parts) < 3 {
		return nil, fmt.Errorf("local record: expected at least 3 fields, got %d: %q", len(parts), s)
	}

	name := normalizeName(parts[0])

	// Optional TTL and class between owner and type, in either order, as in
	// Unbound local-data and BIND master files: "name [TTL] [IN] TYPE rdata".
	ttl := uint32(3600) // default TTL for local records
	i := 1
	for seenTTL, seenClass := false, false; i < len(parts)-2; i++ {
		if n, err := strconv.ParseUint(parts[i], 10, 32); err == nil && !seenTTL {
			ttl, seenTTL = uint32(n), true
			continue
		}
		if strings.EqualFold(parts[i], "IN") && !seenClass {
			seenClass = true
			continue
		}
		break
	}
	typeName := strings.ToUpper(parts[i])

	qtype, ok := localZoneTypes[typeName]
	if !ok {
		return nil, fmt.Errorf("local record: unsupported type %q", typeName)
	}

	rdataStr := strings.Join(parts[i+1:], " ")

	rdata, err := encodeRData(qtype, rdataStr)
	if err != nil {
		return nil, fmt.Errorf("local record: %w", err)
	}

	return &LocalRecord{
		Name:  name,
		Type:  qtype,
		RData: rdata,
		TTL:   ttl,
	}, nil
}

// encodeRData converts the textual RDATA into wire-format bytes.
func encodeRData(qtype uint16, s string) ([]byte, error) {
	switch qtype {
	case dns.TypeA:
		ip := net.ParseIP(s)
		if ip == nil {
			return nil, fmt.Errorf("invalid IPv4 address: %q", s)
		}
		ip4 := ip.To4()
		if ip4 == nil {
			return nil, fmt.Errorf("not an IPv4 address: %q", s)
		}
		return []byte(ip4), nil

	case dns.TypeAAAA:
		// A dotted-quad also parses, and would be published as ::ffff:a.b.c.d.
		ip := net.ParseIP(s)
		if ip == nil || !strings.Contains(s, ":") {
			return nil, fmt.Errorf("invalid IPv6 address: %q", s)
		}
		return []byte(ip.To16()), nil

	case dns.TypeCNAME, dns.TypePTR:
		// Encode as uncompressed wire-format domain name.
		return encodeNameWire(s), nil

	case dns.TypeTXT:
		// Strip surrounding quotes if present.
		text := strings.Trim(s, "\"")
		return encodeTXT(text), nil

	case dns.TypeMX:
		// Format: "preference exchange"
		fields := strings.Fields(s)
		if len(fields) != 2 {
			return nil, fmt.Errorf("MX record: expected \"preference exchange\", got %q", s)
		}
		pref, err := strconv.Atoi(fields[0])
		if err != nil || pref < 0 || pref > 65535 {
			return nil, fmt.Errorf("MX record: invalid preference %q", fields[0])
		}
		nameBytes := encodeNameWire(fields[1])
		buf := make([]byte, 2+len(nameBytes))
		binary.BigEndian.PutUint16(buf[0:2], uint16(pref))
		copy(buf[2:], nameBytes)
		return buf, nil

	case dns.TypeNS:
		// Same wire shape as CNAME/PTR: a single uncompressed name.
		return encodeNameWire(s), nil

	case dns.TypeSRV:
		// RFC 2782: "priority weight port target".
		fields := strings.Fields(s)
		if len(fields) != 4 {
			return nil, fmt.Errorf("SRV record: expected \"priority weight port target\", got %q", s)
		}
		nums := make([]uint16, 3)
		for i, label := range []string{"priority", "weight", "port"} {
			n, err := strconv.Atoi(fields[i])
			if err != nil || n < 0 || n > 65535 {
				return nil, fmt.Errorf("SRV record: invalid %s %q", label, fields[i])
			}
			nums[i] = uint16(n)
		}
		nameBytes := encodeNameWire(fields[3])
		buf := make([]byte, 6+len(nameBytes))
		binary.BigEndian.PutUint16(buf[0:2], nums[0])
		binary.BigEndian.PutUint16(buf[2:4], nums[1])
		binary.BigEndian.PutUint16(buf[4:6], nums[2])
		copy(buf[6:], nameBytes)
		return buf, nil

	case dns.TypeCAA:
		// RFC 8659 §4.1: flags (1 octet), tag length (1 octet), tag, value.
		// The value is NOT length-prefixed — it runs to the end of the
		// RDATA — and the tag is lowercase ASCII.
		//
		// Worth supporting locally because a wrong CAA record blocks
		// certificate issuance for the whole name, and an operator
		// overriding one internally needs to be able to express it.
		fields := strings.SplitN(strings.TrimSpace(s), " ", 3)
		if len(fields) != 3 {
			return nil, fmt.Errorf("CAA record: expected \"flags tag value\", got %q", s)
		}
		flags, err := strconv.Atoi(fields[0])
		if err != nil || flags < 0 || flags > 255 {
			return nil, fmt.Errorf("CAA record: invalid flags %q", fields[0])
		}
		tag := strings.ToLower(fields[1])
		if tag == "" || len(tag) > 255 {
			return nil, fmt.Errorf("CAA record: tag must be 1-255 octets, got %d", len(tag))
		}
		value := strings.Trim(fields[2], "\"")
		buf := make([]byte, 0, 2+len(tag)+len(value))
		buf = append(buf, byte(flags), byte(len(tag)))
		buf = append(buf, tag...)
		buf = append(buf, value...)
		return buf, nil

	default:
		return nil, fmt.Errorf("unsupported record type %d", qtype)
	}
}

// encodeNameWire encodes a domain name into uncompressed wire format.
func encodeNameWire(name string) []byte {
	name = strings.TrimSuffix(name, ".")
	if name == "" {
		return []byte{0}
	}
	labels := strings.Split(name, ".")
	var buf []byte
	for _, label := range labels {
		buf = append(buf, byte(len(label)))
		buf = append(buf, []byte(label)...)
	}
	buf = append(buf, 0)
	return buf
}

// encodeTXT encodes a TXT string into wire format (length-prefixed chunks of
// up to 255 bytes each).
func encodeTXT(s string) []byte {
	var buf []byte
	data := []byte(s)
	for len(data) > 0 {
		chunk := data
		if len(chunk) > 255 {
			chunk = chunk[:255]
		}
		buf = append(buf, byte(len(chunk)))
		buf = append(buf, chunk...)
		data = data[len(chunk):]
	}
	if len(buf) == 0 {
		// Empty TXT record: single zero-length string.
		buf = []byte{0}
	}
	return buf
}
