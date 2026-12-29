//go:build !windows

package daemon

import (
	"os"
	"syscall"
)

// platformPIDOpenFlags returns extra OpenFile flags used to harden the PID
// file write against symlink-redirect attacks (H-9).
func platformPIDOpenFlags() int {
	return syscall.O_NOFOLLOW
}

// pidBelongsToLabyrinth reports whether pid is a running labyrinth process
// (by /proc/<pid>/comm on Linux, liveness elsewhere — see
// verifyPIDIsLabyrinth).
func pidBelongsToLabyrinth(pid int) bool {
	return verifyPIDIsLabyrinth(pid) == nil
}

// IsRunning checks if a process with the given PID is still running, by
// sending it signal 0. (On Unix os.FindProcess never fails.)
func IsRunning(pid int) bool {
	process, _ := os.FindProcess(pid)
	return process.Signal(syscall.Signal(0)) == nil
}
