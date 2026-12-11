//go:build !windows

package worker

import (
	"errors"
	"os/exec"
	"syscall"
)

func newSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true}
}

// killProcessGroupOnCancel makes cancelling cmd's context kill the whole
// process group (cmd runs with Setpgid), not just the shell: children the
// shell started, including background ones, would otherwise keep running
// with the worker's privileges. WaitDelay stops Wait from hanging on a
// grandchild that still holds the output pipe.
func killProcessGroupOnCancel(cmd *exec.Cmd) {
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			return nil
		}
		return err
	}
	cmd.WaitDelay = commandWaitDelay
}
