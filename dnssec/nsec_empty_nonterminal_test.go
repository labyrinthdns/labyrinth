package dnssec

import (
	"testing"

	"github.com/labyrinthdns/labyrinth/dns"
)

func TestVerifyNSECDenial_EmptyNonTerminal(t *testing.T) {
	nsec := func(owner, next string, types ...uint16) []NSECRecordWithOwner {
		return []NSECRecordWithOwner{{OwnerName: owner, NSECRecord: dns.NSECRecord{NextDomainName: next, TypeBitMaps: types}}}
	}
	for name, tc := range map[string]struct {
		records []NSECRecordWithOwner
		want    bool
	}{
		"next name below qname (live)": {nsec("datadikdasmen.id.", "Dua.DataDiri.id.", dns.TypeNS), true},
		"zone apex owner":              {nsec("id.", "dua.datadiri.id.", dns.TypeNS, dns.TypeSOA), true},
		"next name elsewhere":          {nsec("datadikdasmen.id.", "datadirj.id."), false},
		"suffix without label border":  {nsec("datadikdasmen.id.", "xdatadiri.id."), false},
		"next is qname":                {nsec("datadikdasmen.id.", "datadiri.id."), false},
		"owner after qname":            {nsec("a.datadiri.id.", "dua.datadiri.id."), false},
		"below a delegation":           {nsec("id.", "dua.datadiri.id.", dns.TypeNS), false},
		"below a DNAME":                {nsec("id.", "dua.datadiri.id.", dns.TypeSOA, dns.TypeNS, dns.TypeDNAME), false},
	} {
		if got, err := VerifyNSECDenial("datadiri.id.", dns.TypeA, dns.RCodeNoError, tc.records); err != nil || got != tc.want {
			t.Errorf("%s: %v %v, want %v", name, got, err, tc.want)
		}
	}
}
