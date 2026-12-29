//go:build linux

package daemon

import (
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestDaemonizeParentStartsChild(t *testing.T) {
	t.Setenv(daemonEnvKey, "")
	origExe, origCmd := osExecutable, execCommand
	defer func() { osExecutable, execCommand = origExe, origCmd }()

	var gotName string
	osExecutable = func() (string, error) { return "/bin/true", nil }
	execCommand = func(name string, args ...string) *exec.Cmd {
		gotName = name
		return exec.Command("/bin/true")
	}
	isChild, err := Daemonize("")
	if err != nil || isChild || gotName != "/bin/true" {
		t.Fatalf("parent: isChild=%v err=%v exe=%q", isChild, err, gotName)
	}

	execCommand = func(string, ...string) *exec.Cmd { return exec.Command(filepath.Join(t.TempDir(), "missing")) }
	if _, err := Daemonize(""); err == nil || !strings.Contains(err.Error(), "start daemon") {
		t.Fatalf("start failure: %v", err)
	}

	osExecutable = func() (string, error) { return "", errors.New("no exe") }
	if _, err := Daemonize(""); err == nil || !strings.Contains(err.Error(), "get executable") {
		t.Fatalf("executable failure: %v", err)
	}
}

// startNamedSleeper runs `sleep` under a name whose /proc comm contains
// "labyrinth", so StopDaemon's identity check accepts it.
func startNamedSleeper(t *testing.T) *exec.Cmd {
	t.Helper()
	sleepPath, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("sleep not available")
	}
	data, err := os.ReadFile(sleepPath)
	if err != nil {
		t.Skip(err)
	}
	bin := filepath.Join(t.TempDir(), "labyrinth-test")
	if err := os.WriteFile(bin, data, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "30")
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot exec copied sleep (noexec tmp?): %v", err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	return cmd
}

func TestStopDaemonSignalsLabyrinthProcess(t *testing.T) {
	cmd := startNamedSleeper(t)
	pidFile := filepath.Join(t.TempDir(), "l.pid")
	os.WriteFile(pidFile, []byte(strconv.Itoa(cmd.Process.Pid)), 0o600)
	if err := StopDaemon(pidFile); err != nil {
		t.Fatalf("StopDaemon: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.Sys().(syscall.WaitStatus).Signal() != syscall.SIGTERM {
			t.Fatalf("child exit = %v, want SIGTERM", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("child did not receive SIGTERM")
	}
}

func TestStopDaemonSignalFailure(t *testing.T) {
	// The identity check passes (comm file says labyrinth) but the process
	// is gone by the time it is signalled.
	cmd := exec.Command("/bin/true")
	if err := cmd.Run(); err != nil {
		t.Skip(err)
	}
	pid := cmd.Process.Pid
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, strconv.Itoa(pid)), []byte("labyrinth\n"), 0o600)
	orig := procCommFormat
	defer func() { procCommFormat = orig }()
	procCommFormat = filepath.Join(dir, "%d")
	pidFile := filepath.Join(dir, "l.pid")
	os.WriteFile(pidFile, []byte(strconv.Itoa(pid)), 0o600)
	if err := StopDaemon(pidFile); err == nil || !strings.Contains(err.Error(), "send SIGTERM") {
		t.Fatalf("err = %v", err)
	}
}

func TestVerifyPIDWithoutProc(t *testing.T) {
	orig := procCommFormat
	defer func() { procCommFormat = orig }()
	procCommFormat = filepath.Join(t.TempDir(), "none-%d")
	if err := verifyPIDIsLabyrinth(os.Getpid()); err != nil {
		t.Fatalf("live PID without /proc must pass the liveness fallback: %v", err)
	}
	cmd := exec.Command("/bin/true")
	cmd.Run()
	if err := verifyPIDIsLabyrinth(cmd.Process.Pid); err == nil {
		t.Fatal("dead PID must be refused")
	}
	if err := verifyPIDIsLabyrinth(0); err == nil || !strings.Contains(err.Error(), "invalid PID") {
		t.Fatalf("pid 0: %v", err)
	}
}

func TestWritePIDWriteError(t *testing.T) {
	// RLIMIT_FSIZE=0 makes any write that grows a file fail with EFBIG
	// (SIGXFSZ ignored so the test process survives).
	signal.Ignore(syscall.SIGXFSZ)
	defer signal.Reset(syscall.SIGXFSZ)
	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
		t.Skip(err)
	}
	lim := old
	lim.Cur = 0
	if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &lim); err != nil {
		t.Skip(err)
	}
	err := WritePID(filepath.Join(t.TempDir(), "l.pid"))
	syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old)
	if err == nil {
		t.Fatal("WritePID must report the failed write")
	}
}

func TestRemovePIDUnreadableContent(t *testing.T) {
	p := filepath.Join(t.TempDir(), "l.pid")
	os.WriteFile(p, []byte("garbage"), 0o600)
	if err := RemovePID(p); err == nil || !strings.Contains(err.Error(), "left in place") {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatal("invalid PID file must be kept")
	}
}
