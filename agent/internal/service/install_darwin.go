//go:build darwin

package service

import (
	"fmt"
	"os"
	"os/exec"
)

const plistPath = "/Library/LaunchDaemons/com.openpatch.agent.plist"

func install() error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("installing the LaunchDaemon needs root; run: sudo openpatch-agent install-service")
	}
	exe, err := executable()
	if err != nil {
		return err
	}
	configFile := os.Getenv("OPENPATCH_CONFIG_FILE")
	if configFile == "" {
		configFile = "/etc/openpatch/agent.env"
	}
	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.openpatch.agent</string>
  <key>ProgramArguments</key><array><string>%s</string></array>
  <key>EnvironmentVariables</key><dict><key>OPENPATCH_CONFIG_FILE</key><string>%s</string></dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>/var/log/openpatch-agent.log</string>
  <key>StandardErrorPath</key><string>/var/log/openpatch-agent.log</string>
</dict>
</plist>
`, exe, configFile)
	if err := os.WriteFile(plistPath, []byte(plist), 0o644); err != nil {
		return err
	}
	_, _ = exec.Command("launchctl", "bootout", "system", plistPath).CombinedOutput()
	out, err := exec.Command("launchctl", "bootstrap", "system", plistPath).CombinedOutput()
	if err != nil {
		return fmt.Errorf("launchctl bootstrap: %w: %s", err, string(out))
	}
	return nil
}

func uninstall() error {
	_, _ = exec.Command("launchctl", "bootout", "system", plistPath).CombinedOutput()
	if err := os.Remove(plistPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
