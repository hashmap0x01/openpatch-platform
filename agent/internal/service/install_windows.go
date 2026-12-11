//go:build windows

package service

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
)

const serviceName = "OpenPatchAgent"

func run(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, string(out))
	}
	return string(out), nil
}

func install() error {
	if _, err := run("net", "session"); err != nil {
		return fmt.Errorf("installing the Windows service needs an elevated PowerShell (Run as Administrator)")
	}
	exe, err := executable()
	if err != nil {
		return err
	}
	configFile := os.Getenv("OPENPATCH_CONFIG_FILE")
	if configFile == "" {
		configFile = `C:\ProgramData\OpenPatch\agent.env`
	}
	if err := os.Setenv("OPENPATCH_CONFIG_FILE", configFile); err != nil {
		return err
	}
	if _, err := run("sc.exe", "query", serviceName); err == nil {
		_, _ = run("sc.exe", "stop", serviceName)
		_, _ = run("sc.exe", "delete", serviceName)
	}
	if _, err := run("sc.exe", "create", serviceName, "DisplayName=", "OpenPatch Agent",
		"binPath=", exe, "start=", "auto"); err != nil {
		return err
	}
	if _, err := run("sc.exe", "description", serviceName, "OpenPatch outbound patch agent"); err != nil {
		return err
	}
	if _, err := run("sc.exe", "start", serviceName); err != nil {
		return err
	}
	return nil
}

func uninstall() error {
	_, _ = run("sc.exe", "stop", serviceName)
	if _, err := run("sc.exe", "delete", serviceName); err != nil {
		return err
	}
	return nil
}
