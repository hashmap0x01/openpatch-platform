//go:build !windows

package report

import "os"

// agentPrivilege reports whether the process can apply system packages. The
// console uses it to explain why a user-mode install cannot patch the OS.
func agentPrivilege() string {
	if os.Geteuid() == 0 {
		return "root"
	}
	return "user"
}
