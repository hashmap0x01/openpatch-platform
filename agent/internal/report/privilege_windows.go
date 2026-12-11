//go:build windows

package report

import "os/exec"

// agentPrivilege reports whether the process has administrator rights. The
// Windows service runs as LocalSystem; a console launch usually does not.
func agentPrivilege() string {
	if err := exec.Command("net", "session").Run(); err == nil {
		return "admin"
	}
	return "user"
}
