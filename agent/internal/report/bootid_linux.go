//go:build linux

package report

import (
	"os"
	"strings"
)

// bootID returns a stable identity for the current OS boot. Linux exposes a
// random UUID per boot in /proc; fall back to the kernel btime value for very
// old or restricted kernels where that file is unavailable.
func bootID() string {
	if raw, err := os.ReadFile("/proc/sys/kernel/random/boot_id"); err == nil {
		if value := strings.TrimSpace(string(raw)); value != "" {
			return value
		}
	}
	if raw, err := os.ReadFile("/proc/stat"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "btime ") {
				if fields := strings.Fields(line); len(fields) == 2 && fields[1] != "" {
					return "btime-" + fields[1]
				}
			}
		}
	}
	return ""
}
