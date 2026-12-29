package server

import (
	"testing"

	"github.com/labyrinthdns/labyrinth/cache"
	"github.com/labyrinthdns/labyrinth/dns"
	"github.com/labyrinthdns/labyrinth/metrics"
)

// Issue #97: RFC 6891 §6.1.1 wants one OPT in every response to a query that
// carried one, errors included.
func TestHandle_ErrorResponsesCarryOneOPT(t *testing.T) {
	m := metrics.NewMetrics()
	c := cache.NewCache(100, 5, 86400, 3600, m)
	h := NewMainHandler(newTestResolver(c, m), c, nil, nil, nil, m, discardLogger())
	opt, optDO := dns.BuildOPT(1232, false), dns.BuildOPT(1232, true)
	named := opt
	named.Name = "x.test"
	question := dns.Question{Name: "a.lab", Type: dns.TypeA, Class: dns.ClassIN}

	for name, tc := range map[string]struct {
		opcode uint16
		qs     int
		add    []dns.ResourceRecord
		rcode  uint8
		opts   int
		do     bool
	}{
		"two OPTs":           {0, 1, []dns.ResourceRecord{opt, opt}, dns.RCodeFormErr, 1, false},
		"two OPTs, DO":       {0, 1, []dns.ResourceRecord{optDO, opt}, dns.RCodeFormErr, 1, true},
		"OPT not at root":    {0, 1, []dns.ResourceRecord{named}, dns.RCodeFormErr, 1, false},
		"no question":        {0, 0, []dns.ResourceRecord{opt}, dns.RCodeFormErr, 1, false},
		"unsupported opcode": {2, 1, []dns.ResourceRecord{opt}, dns.RCodeNotImp, 1, false},
		"no EDNS":            {2, 1, nil, dns.RCodeNotImp, 0, false},
	} {
		for _, network := range []string{"udp", "tcp"} {
			q := &dns.Message{Header: dns.Header{ID: 7, Flags: tc.opcode<<11 | 1<<8}, Additional: tc.add}
			for range tc.qs {
				q.Questions = append(q.Questions, question)
			}
			packed, err := dns.Pack(q, make([]byte, 512))
			if err != nil {
				t.Fatal(err)
			}
			raw, err := h.Handle(packed, &mockAddr{network: network, addr: "192.0.2.1:5353"})
			if err != nil {
				t.Fatalf("%s/%s: %v", name, network, err)
			}
			resp, err := dns.Unpack(raw)
			if err != nil {
				t.Fatalf("%s/%s: %v", name, network, err)
			}
			if got := resp.Header.RCODE(); got != tc.rcode {
				t.Errorf("%s/%s: rcode %d, want %d", name, network, got, tc.rcode)
			}
			if len(resp.Additional) != tc.opts {
				t.Fatalf("%s/%s: %d additional records, want %d", name, network, len(resp.Additional), tc.opts)
			}
			if tc.opts == 1 && (resp.EDNS0 == nil || resp.EDNS0.Version != 0 || resp.EDNS0.DOFlag != tc.do || resp.EDNS0.UDPSize != h.advertisedUDPBufferSize()) {
				t.Errorf("%s/%s: OPT = %+v", name, network, resp.EDNS0)
			}
		}
	}
}

func TestHandle_TruncatedResponseCarriesOPT(t *testing.T) {
	m := metrics.NewMetrics()
	c := cache.NewCache(100, 5, 86400, 3600, m)
	var rrs []dns.ResourceRecord
	for i := range 60 {
		rrs = append(rrs, dns.ResourceRecord{Name: "big.test", Type: dns.TypeA, Class: dns.ClassIN, TTL: 60, RDLength: 4, RData: []byte{192, 0, 2, byte(i)}})
	}
	c.Store("big.test", dns.TypeA, dns.ClassIN, rrs, nil)
	h := NewMainHandler(newTestResolver(c, m), c, nil, nil, nil, m, discardLogger())
	q := &dns.Message{
		Header:     dns.Header{ID: 7, Flags: 1 << 8},
		Questions:  []dns.Question{{Name: "big.test", Type: dns.TypeA, Class: dns.ClassIN}},
		Additional: []dns.ResourceRecord{dns.BuildOPT(512, true)},
	}
	packed, err := dns.Pack(q, make([]byte, 512))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := h.Handle(packed, &mockAddr{network: "udp", addr: "192.0.2.1:5353"})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := dns.Unpack(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !resp.Header.TC() || len(resp.Answers) != 0 || len(resp.Additional) != 1 || resp.EDNS0 == nil || !resp.EDNS0.DOFlag {
		t.Errorf("truncated response: %+v", resp)
	}
}
