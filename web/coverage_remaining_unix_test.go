//go:build linux

package web

import (
	"errors"
	"testing"
)

func TestParseNetDev(t *testing.T) {
	rxB, txB, rxP, txP := parseNetDev(`Inter-|   Receive
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs
    lo: 9 9 0 0 0 0 0 0 9 9 0 0 0 0 0 0
  eth0: 100 10 0 0 0 0 0 0 200 20 0 0 0 0 0 0
  eth1:1 2 0 0 0 0 0 0 3 4 0 0 0 0 0 0
  bad0: x 1 0 0 0 0 0 0 1 1 0 0 0 0 0 0
  cut0: 1 2
`)
	if rxB != 101 || txB != 203 || rxP != 12 || txP != 24 {
		t.Fatalf("rx %d/%d tx %d/%d", rxB, rxP, txB, txP)
	}
}

func TestRestartSelf_ExecsTheResolvedBinary(t *testing.T) {
	withUpdateHooksReset(t)
	saved := updateExec
	defer func() { updateExec = saved }()
	var got string
	updateExec = func(path string, argv, env []string) error {
		if len(argv) == 0 || len(env) == 0 {
			t.Error("arguments or environment not passed on")
		}
		got = path
		return nil
	}
	fail := errors.New("gone")
	updateExecutable = func() (string, error) { return "", fail }
	if err := restartSelf(); !errors.Is(err, fail) {
		t.Errorf("executable lookup: %v", err)
	}
	updateExecutable = func() (string, error) { return "/link", nil }
	updateEvalSymlinks = func(string) (string, error) { return "", fail }
	if err := restartSelf(); !errors.Is(err, fail) || got != "" {
		t.Errorf("symlink: %v, exec of %q", err, got)
	}
	updateEvalSymlinks = func(string) (string, error) { return "/real", nil }
	if err := restartSelf(); err != nil || got != "/real" {
		t.Errorf("restart: %v, exec of %q", err, got)
	}
}
