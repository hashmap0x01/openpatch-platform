// Package service installs the agent as a native service. The installer
// scripts already do this; the commands here let an operator repair or remove
// an installation without re-enrolling.
package service

import "os"

func executable() (string, error) {
	return os.Executable()
}

func Install() error {
	return install()
}

func Uninstall() error {
	return uninstall()
}
