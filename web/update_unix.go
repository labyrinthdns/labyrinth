//go:build !windows

package web

import (
	"os"
	"syscall"
)

// updateExec replaces the process image; tests cannot let it.
var updateExec = syscall.Exec

func restartSelf() error {
	exe, err := updateExecutable()
	if err != nil {
		return err
	}
	exe, err = updateEvalSymlinks(exe)
	if err != nil {
		return err
	}
	return updateExec(exe, os.Args, os.Environ())
}
