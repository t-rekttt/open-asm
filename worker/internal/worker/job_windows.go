//go:build windows

package worker

import (
	"os/exec"
	"syscall"
)

func newSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{
		CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP,
	}
}

// killProcessGroupOnCancel keeps the default kill on cancel and bounds the
// wait for output pipes a child may still hold.
func killProcessGroupOnCancel(cmd *exec.Cmd) {
	cmd.WaitDelay = commandWaitDelay
}
