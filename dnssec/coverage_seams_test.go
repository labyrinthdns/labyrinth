package dnssec

import (
	"testing"
	"time"

	"github.com/labyrinthdns/labyrinth/dns"
)

// TestFetchDNSKEYRechecksCacheAfterSlot drives the window the double-check
// exists for: the cache is populated after this fetch missed it but before
// it queried. The cached keys must be returned and the querier left alone.
func TestFetchDNSKEYRechecksCacheAfterSlot(t *testing.T) {
	v := NewValidator(&mockQuerier{responses: map[string]*dns.Message{}}, nil)
	want := []dns.ResourceRecord{{Name: "race.example.", Type: dns.TypeDNSKEY, RData: []byte{1, 2, 3, 4}}}
	afterDNSKEYSlotReserved = func(zone string) {
		v.storeDNSKEY(zone, want, nil, time.Hour)
	}
	defer func() { afterDNSKEYSlotReserved = nil }()
	keys, _, err := v.fetchDNSKEYRRSet("race.example.")
	if err != nil || len(keys) != 1 || string(keys[0].RData) != string(want[0].RData) {
		t.Fatalf("keys=%v err=%v (the querier has no answer, so a query would have failed)", keys, err)
	}
}

func TestReasonOr(t *testing.T) {
	if reasonOr(ReasonNone, ReasonOther) != ReasonOther {
		t.Fatal("ReasonNone must fall back")
	}
	if r := ReasonOther + 1; reasonOr(r, ReasonOther) != r {
		t.Fatal("a recorded reason must be kept")
	}
}

func TestGetOrCreateNTAStoreIsStable(t *testing.T) {
	v := NewValidator(&mockQuerier{}, nil)
	a := v.GetOrCreateNTAStore()
	if b := v.GetOrCreateNTAStore(); a == nil || a != b {
		t.Fatal("GetOrCreateNTAStore must return one store")
	}
}
