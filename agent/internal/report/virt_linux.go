//go:build linux

package report

import (
	"context"
	"os"
	"strings"
	"time"
)

// detectVirtualization reports the Linux virtualization or container type via
// systemd-detect-virt, falling back to the container marker in PID 1's
// environment for minimal containers where systemd tools are missing. Returns
// "" for bare metal (or "none"). Examples: kvm, qemu, lxc, systemd-nspawn,
// docker, podman, openvz.
func detectVirtualization(ctx context.Context) string {
	if out, _ := commandOutput(ctx, 2*time.Second, "systemd-detect-virt"); true {
		value := strings.ToLower(strings.TrimSpace(out))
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
