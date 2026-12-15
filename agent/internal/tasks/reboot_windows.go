//go:build windows

package tasks

import (
	"os/exec"
	"strconv"
	"syscall"
)

func detectContainer() string { return "" }

func rebootCommand(delay int, reason string) (string, []string) {
	args := []string{"/r", "/t", strconv.Itoa(delay)}
	if comment := sanitizeRebootComment(reason); comment != "" {
		args = append(args, "/c", comment)
	}
	return "shutdown.exe", args
}

func scheduleReboot(delay int, reason string) error {
	name, args := rebootCommand(delay, reason)
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.Run()
}
