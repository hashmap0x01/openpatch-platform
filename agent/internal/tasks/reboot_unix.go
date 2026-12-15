//go:build !windows

package tasks

import (
	"fmt"
	"os/exec"
	"runtime"
	"syscall"
)

func rebootCommand(delay int, reason string) (string, []string) {
	_ = reason // Unix reboot commands get the delay only; the reason is in the task output.
	var script string
	if runtime.GOOS == "darwin" {
		script = fmt.Sprintf("sleep %d; shutdown -r now", delay)
	} else {
		script = fmt.Sprintf("sleep %d; (systemctl reboot || shutdown -r now)", delay)
	}
	return "sh", []string{"-c", script}
}

func scheduleReboot(delay int, reason string) error {
	name, args := rebootCommand(delay, reason)
	cmd := exec.Command(name, args...)
	// New session so the sleep/reboot command survives the agent service
	// stopping and any process-group signals sent during shutdown.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}
