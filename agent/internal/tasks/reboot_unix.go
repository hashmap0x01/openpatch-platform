//go:build !windows

package tasks

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"time"
)

// detectContainer returns the container type when the agent runs inside a
// Linux container (lxc, docker, podman, systemd-nspawn, ...) and "" otherwise.
func detectContainer() string {
	if runtime.GOOS != "linux" {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "systemd-detect-virt", "--container").Output(); err == nil {
		value := strings.ToLower(strings.TrimSpace(string(out)))
		if value != "" && value != "none" {
			return value
		}
	}
	if raw, err := os.ReadFile("/proc/1/environ"); err == nil {
		for _, entry := range strings.Split(string(raw), "\x00") {
			if key, value, found := strings.Cut(entry, "="); found && key == "container" {
				value = strings.ToLower(strings.TrimSpace(value))
				if value != "" && value != "none" {
					return value
				}
			}
		}
	}
	return ""
}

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
