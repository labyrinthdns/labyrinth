package xfr

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/labyrinthdns/labyrinth/dns"
)

// wireMsg packs one response message for the stream helpers.
func wireMsg(t *testing.T, id uint16, rcode uint8, q []dns.Question, answers []dns.ResourceRecord) []byte {
	t.Helper()
	msg := &dns.Message{
		Header:    dns.Header{ID: id, Flags: dns.NewFlagBuilder().SetQR(true).SetAA(true).SetRCODE(rcode).Build()},
		Questions: q,
		Answers:   answers,
	}
	wire, err := dns.Pack(msg, make([]byte, 8192))
	if err != nil {
		t.Fatal(err)
	}
	return append([]byte(nil), wire...)
}

func frame(wires ...[]byte) []byte {
	var b bytes.Buffer
	for _, w := range wires {
		binary.Write(&b, binary.BigEndian, uint16(len(w)))
		b.Write(w)
	}
	return b.Bytes()
}

func zoneQ(qtype uint16) []dns.Question {
	return []dns.Question{{Name: "example.com", Type: qtype, Class: dns.ClassIN}}
}

func badSOA() dns.ResourceRecord {
	return dns.ResourceRecord{Name: "example.com", Type: dns.TypeSOA, Class: dns.ClassIN, TTL: 1, RData: []byte{0x3f}, RDLength: 1}
}

func runStream(t *testing.T, qtype uint16, asked uint32, cfg ClientConfig, wires ...[]byte) (*Result, error) {
	t.Helper()
	if cfg.Zone == "" {
		cfg.Zone = "example.com"
	}
	return readStream(&ixfrMemoryConn{bytes.NewReader(frame(wires...))}, cfg, 9, qtype, asked, nil)
}

func TestReadStreamRejections(t *testing.T) {
	soa := testSOA(t, "example.com", 5)
	cases := []struct {
		name  string
		qtype uint16
		wires [][]byte
		want  string
		is    error
	}{
		{"rcode", dns.TypeAXFR, [][]byte{wireMsg(t, 9, dns.RCodeRefused, zoneQ(dns.TypeAXFR), nil)}, "rcode 5", ErrRcode},
		{"txid", dns.TypeAXFR, [][]byte{wireMsg(t, 10, 0, zoneQ(dns.TypeAXFR), []dns.ResourceRecord{soa, soa})}, "", ErrTXIDMismatch},
		{"question type", dns.TypeAXFR, [][]byte{wireMsg(t, 9, 0, zoneQ(dns.TypeIXFR), []dns.ResourceRecord{soa, soa})}, "", ErrQuestionMatch},
		{"question count", dns.TypeAXFR, [][]byte{wireMsg(t, 9, 0, nil, []dns.ResourceRecord{soa, soa})}, "", ErrQuestionMatch},
		{"unpack", dns.TypeAXFR, [][]byte{{0, 9, 0x84, 0, 0, 5, 0, 0, 0, 0, 0, 0}}, "unpack message 0", nil},
		{"short", dns.TypeAXFR, [][]byte{{0, 9, 0}}, "message too short", nil},
		{"eof", dns.TypeAXFR, [][]byte{wireMsg(t, 9, 0, zoneQ(dns.TypeAXFR), []dns.ResourceRecord{soa})}, "read message 1", nil},
		{"axfr first not soa", dns.TypeAXFR, [][]byte{wireMsg(t, 9, 0, zoneQ(dns.TypeAXFR), []dns.ResourceRecord{testA("example.com", 1), soa, soa})}, "", ErrNoSOA},
		{"axfr bad soa", dns.TypeAXFR, [][]byte{wireMsg(t, 9, 0, zoneQ(dns.TypeAXFR), []dns.ResourceRecord{badSOA(), badSOA()})}, "parse SOA", nil},
		{"ixfr bad first soa", dns.TypeIXFR, [][]byte{wireMsg(t, 9, 0, zoneQ(dns.TypeIXFR), []dns.ResourceRecord{badSOA(), soa})}, "parse SOA", nil},
		{"ixfr bad second soa", dns.TypeIXFR, [][]byte{wireMsg(t, 9, 0, zoneQ(dns.TypeIXFR), []dns.ResourceRecord{testSOA(t, "example.com", 9), badSOA()})}, "parse SOA", nil},
		{"ixfr first not soa", dns.TypeIXFR, [][]byte{wireMsg(t, 9, 0, zoneQ(dns.TypeIXFR), []dns.ResourceRecord{testA("example.com", 1), soa, soa})}, "", ErrNoSOA},
	}
	for _, tc := range cases {
		_, err := runStream(t, tc.qtype, 1, ClientConfig{}, tc.wires...)
		if err == nil || (tc.is != nil && !errors.Is(err, tc.is)) || (tc.want != "" && !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: err=%v", tc.name, err)
		}
	}
}

func TestReadStreamIXFRClosingSerialChecks(t *testing.T) {
	newS, oldS := testSOA(t, "example.com", 9), testSOA(t, "example.com", 7)
	// Delta whose closing SOA cannot be parsed.
	_, err := runStream(t, dns.TypeIXFR, 7, ClientConfig{}, wireMsg(t, 9, 0, zoneQ(dns.TypeIXFR),
		[]dns.ResourceRecord{newS, oldS, testA("example.com", 1), newS, testA("example.com", 2), badSOA()}))
	if err == nil || !strings.Contains(err.Error(), "parse SOA") {
		t.Fatalf("bad closing SOA: %v", err)
	}
	// Delta whose mid-stream SOA cannot be parsed reaches parseIXFR.
	_, err = runStream(t, dns.TypeIXFR, 7, ClientConfig{}, wireMsg(t, 9, 0, zoneQ(dns.TypeIXFR),
		[]dns.ResourceRecord{newS, oldS, testA("example.com", 1), badSOA(), testA("example.com", 2), newS}))
	if err == nil || !strings.Contains(err.Error(), "parse SOA") {
		t.Fatalf("bad step SOA: %v", err)
	}
	// Full-zone fallback with only an apex SOA pair whose closing SOA is bad.
	if _, err := parseIXFR([]dns.ResourceRecord{newS, badSOA()}); err == nil {
		t.Fatal("bad closing SOA in 2-record fallback must fail")
	}
	if _, err := parseIXFR(nil); !errors.Is(err, ErrNoSOA) {
		t.Fatalf("empty IXFR: %v", err)
	}
	if _, err := parseIXFR([]dns.ResourceRecord{badSOA()}); err == nil {
		t.Fatal("bad lone SOA must fail")
	}
	if _, err := parseAXFR([]dns.ResourceRecord{newS}); !errors.Is(err, ErrNoSOA) {
		t.Fatalf("single-record AXFR: %v", err)
	}
}

func TestReadStreamLimits(t *testing.T) {
	origMsgs, origRecs := maxXFRMessages, maxXFRRecords
	defer func() { maxXFRMessages, maxXFRRecords = origMsgs, origRecs }()

	soa := testSOA(t, "example.com", 5)
	first := wireMsg(t, 9, 0, zoneQ(dns.TypeAXFR), []dns.ResourceRecord{soa})
	body := wireMsg(t, 9, 0, nil, []dns.ResourceRecord{testA("example.com", 1)})
	noSOA := wireMsg(t, 9, 0, zoneQ(dns.TypeAXFR), []dns.ResourceRecord{testA("example.com", 1)})

	maxXFRMessages = 3
	if _, err := runStream(t, dns.TypeAXFR, 0, ClientConfig{}, first, body, body); err == nil || !strings.Contains(err.Error(), "message limit") {
		t.Fatalf("message limit: %v", err)
	}
	if _, err := runStream(t, dns.TypeAXFR, 0, ClientConfig{}, noSOA, body, body); !errors.Is(err, ErrNoSOA) {
		t.Fatalf("no SOA within limit: %v", err)
	}
	maxXFRMessages = origMsgs
	maxXFRRecords = 2
	if _, err := runStream(t, dns.TypeAXFR, 0, ClientConfig{}, first, body, body); !errors.Is(err, ErrTooManyRecs) {
		t.Fatalf("record limit: %v", err)
	}
}

func TestReadStreamTSIGKeyNameMismatch(t *testing.T) {
	key := xfrTestKey()
	other := key
	other.Name = "someone-else.example"
	query, err := buildQuery(9, "example.com", dns.TypeAXFR, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, mac, err := dns.TSIGSign(query, key, time.Now(), 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	soa := testSOA(t, "example.com", 5)
	// Signed by a key the client does not hold: the keyring misses.
	wire := signedAXFRStream(t, other, mac, [][]dns.ResourceRecord{{soa, soa}}, []bool{true})
	_, err = readStream(&ixfrMemoryConn{bytes.NewReader(wire)}, ClientConfig{Zone: "EXAMPLE.com.", TSIGKey: key}, 77, dns.TypeAXFR, 0, mac)
	if err == nil || !strings.Contains(err.Error(), "message 0") {
		t.Fatalf("foreign key: %v", err)
	}
}

func TestRunTransferErrors(t *testing.T) {
	conn := &ixfrMemoryConn{bytes.NewReader(nil)}
	if _, err := runTransfer(conn, ClientConfig{Zone: strings.Repeat("a", 64) + ".example"}, dns.TypeAXFR, 0); err == nil || !strings.Contains(err.Error(), "pack query") {
		t.Fatalf("oversized label: %v", err)
	}
	bad := ClientConfig{Zone: "example.com", TSIGKey: dns.TSIGKey{Name: "k", Algorithm: "hmac-md5", Secret: []byte("s")}}
	if _, err := runTransfer(conn, bad, dns.TypeAXFR, 0); err == nil || !strings.Contains(err.Error(), "sign query") {
		t.Fatalf("unsupported TSIG algorithm: %v", err)
	}
	if _, err := runTransfer(&failConn{writeErr: errors.New("boom")}, ClientConfig{Zone: "example.com"}, dns.TypeAXFR, 0); err == nil || !strings.Contains(err.Error(), "write query") {
		t.Fatalf("write failure: %v", err)
	}
	if _, err := runTransfer(&failConn{deadlineErr: errors.New("dl")}, ClientConfig{Zone: "example.com"}, dns.TypeAXFR, 0); err == nil || err.Error() != "dl" {
		t.Fatalf("deadline failure on write: %v", err)
	}
}

func TestReadMessageErrors(t *testing.T) {
	if _, err := readMessage(&failConn{deadlineErr: errors.New("dl")}, time.Second); err == nil {
		t.Fatal("deadline error must surface")
	}
	// Length prefix says 20 octets, only 12 follow.
	short := append([]byte{0, 20}, make([]byte, 12)...)
	if _, err := readMessage(&ixfrMemoryConn{bytes.NewReader(short)}, time.Second); err == nil {
		t.Fatal("truncated body must fail")
	}
}

func TestTransferAppliesDefaultPorts(t *testing.T) {
	// A cancelled context fails the dial before any packet leaves, so the
	// default-port rewrite is observable from the error without touching a
	// real port 53/853.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		tls  bool
		want string
	}{{false, "192.0.2.1:53"}, {true, "192.0.2.1:853"}} {
		_, err := transfer(ctx, ClientConfig{PrimaryAddr: "192.0.2.1", Zone: "example.com", UseTLS: tc.tls}, dns.TypeAXFR, 0)
		if err == nil || !strings.Contains(err.Error(), "dial "+tc.want) {
			t.Errorf("tls=%v: err=%v, want dial %s", tc.tls, err, tc.want)
		}
	}
}

func TestEqualNameCaseInsensitive(t *testing.T) {
	if !equalName("Example.COM.", "example.com") || equalName("a.example", "b.example") {
		t.Fatal("equalName must compare names per RFC 4343")
	}
}

type failConn struct {
	net.Conn
	writeErr    error
	deadlineErr error
}

func (c *failConn) SetDeadline(time.Time) error { return c.deadlineErr }
func (c *failConn) Write(p []byte) (int, error) { return 0, c.writeErr }
func (c *failConn) Read(p []byte) (int, error)  { return 0, errors.New("no data") }
func (c *failConn) Close() error                { return nil }
