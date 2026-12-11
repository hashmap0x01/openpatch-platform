//go:build linux

package service

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const unitPath = "/etc/systemd/system/openpatch-agent.service"

func install() error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("installing the system service needs root; run: sudo openpatch-agent install-service")
	}
	exe, err := executable()
	if err != nil {
		return err
	}
	configFile := os.Getenv("OPENPATCH_CONFIG_FILE")
	if configFile == "" {
		configFile = "/etc/openpatch/agent.env"
	}
	unit := fmt.Sprintf(`[Unit]
Description=OpenPatch outbound patch agent (root service)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
Group=root
EnvironmentFile=%s
Environment=OPENPATCH_CONFIG_FILE=%s
ExecStart=%s
Restart=always
RestartSec=5
UMask=0022
# Package installs must be able to write /usr, /etc, /var and /boot, so this
# unit intentionally does not use ProtectSystem=strict.
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
`, configFile, configFile, exe)
	if err := os.WriteFile(unitPath, []byte(unit), 0o644); err != nil {
		return err
	}
	if _, err := exec.Command("systemctl", "daemon-reload").CombinedOutput(); err != nil {
		return err
	}
	if _, err := exec.Command("systemctl", "enable", "--now", "openpatch-agent").CombinedOutput(); err != nil {
		return err
	}
	return nil
}

func uninstall() error {
	_, _ = exec.Command("systemctl", "disable", "--now", "openpatch-agent").CombinedOutput()
	if err := os.Remove(unitPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	_, _ = exec.Command("systemctl", "daemon-reload").CombinedOutput()
	_ = filepath.Walk("/var/lib/openpatch/downloads", func(path string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			_ = os.Remove(path)
		}
		return nil
	})
	if strings.TrimSpace(os.Getenv("OPENPATCH_KEEP_STATE")) == "" {
		_ = os.Remove("/etc/openpatch/agent.env")
	}
	return nil
}
