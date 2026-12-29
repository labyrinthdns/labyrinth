//go:build !windows

package main

import (
	"os"
	"syscall"
	"testing"

	"github.com/labyrinthdns/labyrinth/dns"
)

func TestUnixSignals_FlushStatsReload(t *testing.T) {
	p := newRuntimeParts()
	p.c.Store("x.test", dns.TypeA, dns.ClassIN, []dns.ResourceRecord{
		{Name: "x.test", Type: dns.TypeA, Class: dns.ClassIN, TTL: 60, RDLength: 4, RData: []byte{192, 0, 2, 1}},
	}, nil)
	setupUnixSignals(t.Context(), p.log.logger(), p.c)
	for _, step := range []struct {
		sig syscall.Signal
		log string
	}{
		{syscall.SIGUSR2, "cache stats (SIGUSR2)"},
		{syscall.SIGUSR1, "cache flushed"},
		{syscall.SIGHUP, "restart to apply config changes"},
	} {
		if err := syscall.Kill(os.Getpid(), step.sig); err != nil {
			t.Fatal(err)
		}
		eventually(t, step.log, func() bool { return p.log.has(step.log) })
	}
	if n := p.c.Stats().Entries; n != 0 {
		t.Errorf("%d entries after SIGUSR1", n)
	}
}
