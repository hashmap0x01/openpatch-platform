//go:build darwin

package report

import (
	"context"
	"encoding/json"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/openpatch/agent/internal/client"
)

func osDetails(ctx context.Context) (version, build, kernel, ecosystem string) {
	version, _ = commandOutput(ctx, 4*time.Second, "sw_vers", "-productVersion")
	build, _ = commandOutput(ctx, 4*time.Second, "sw_vers", "-buildVersion")
	kernel, _ = commandOutput(ctx, 3*time.Second, "uname", "-r")
	return strings.TrimSpace(version), strings.TrimSpace(build), strings.TrimSpace(kernel), "macOS"
}

type profilerApp struct {
	Name    string `json:"_name"`
	Version string `json:"version"`
	Path    string `json:"path"`
	Info    string `json:"info"`
	Source  string `json:"obtained_from"`
}

// collectUpdates reads Apple's own update list. It does not install anything.
func collectUpdates(ctx context.Context) ([]client.Update, error) {
	out, err := commandOutput(ctx, 90*time.Second, "softwareupdate", "-l")
	if err != nil && strings.TrimSpace(out) == "" {
		return []client.Update{}, err
	}
	lines := strings.Split(out, "\n")
	updates := []client.Update{}
	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if !strings.HasPrefix(line, "* Label:") {
			continue
		}
		label := strings.TrimSpace(strings.TrimPrefix(line, "* Label:"))
		if label == "" {
			continue
		}
		target := label
		if i+1 < len(lines) {
			title := lines[i+1]
			if idx := strings.Index(title, "Version:"); idx >= 0 {
				rest := strings.TrimSpace(title[idx+len("Version:"):])
				if end := strings.Index(rest, ","); end >= 0 {
					rest = rest[:end]
				}
				if rest != "" {
					target = strings.TrimSpace(rest)
				}
			}
		}
		name := label
		if idx := strings.LastIndex(name, "-"); idx > 0 {
			name = name[:idx]
		}
		updates = append(updates, client.Update{
			PackageName: strings.TrimSpace(name), TargetVersion: target, Severity: "medium",
			AdvisoryID: "OS-UPDATE:softwareupdate", IsSecurity: true, SourceManager: "softwareupdate",
		})
	}
	return updates, nil
}

func collectApps(ctx context.Context) ([]client.App, error) {
	out, err := commandOutput(ctx, 45*time.Second, "system_profiler", "SPApplicationsDataType", "-json")
	if err != nil {
		return brewApps(ctx), nil
	}
	var payload struct {
		Applications []profilerApp `json:"SPApplicationsDataType"`
	}
	if json.Unmarshal([]byte(out), &payload) != nil {
		return brewApps(ctx), nil
	}
	apps := make([]client.App, 0, len(payload.Applications))
	seen := map[string]bool{}
	for _, entry := range payload.Applications {
		name := strings.TrimSpace(entry.Name)
		version := strings.TrimSpace(entry.Version)
		if name == "" || version == "" {
			continue
		}
		key := strings.ToLower(name) + "\x00" + version
		if seen[key] {
			continue
		}
		seen[key] = true
		product := darwinProduct(name)
		publisher := ""
		if strings.HasPrefix(entry.Path, "/Applications") && strings.Contains(entry.Info, "Apple") {
			publisher = "Apple"
		}
		apps = append(apps, client.App{
			Name: name, Version: version, Publisher: publisher, SourceManager: "applications",
			Ecosystem: "macOS",
			CPE:       "cpe:2.3:a:" + product + ":" + product + ":" + version + ":*:*:*:*:*:*:*",
		})
	}
	for _, app := range brewApps(ctx) {
		key := strings.ToLower(app.Name) + "\x00" + app.Version
		if !seen[key] {
			seen[key] = true
			apps = append(apps, app)
		}
	}
	return apps, nil
}

func brewApps(ctx context.Context) []client.App {
	if _, err := exec.LookPath("brew"); err != nil {
		return nil
	}
	out, err := commandOutput(ctx, 30*time.Second, "brew", "list", "--versions")
	if err != nil {
		return nil
	}
	apps := []client.App{}
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 {
			continue
		}
		name := fields[0]
		version := fields[len(fields)-1]
		product := darwinProduct(name)
		apps = append(apps, client.App{
			Name: name, Version: version, SourceManager: "brew", Ecosystem: "Homebrew",
			CPE: "cpe:2.3:a:" + product + ":" + product + ":" + version + ":*:*:*:*:*:*:*",
		})
	}
	return apps
}

var darwinNoise = regexp.MustCompile(`[^a-z0-9]+`)

func darwinProduct(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	value = strings.TrimSuffix(value, ".app")
	return strings.Trim(darwinNoise.ReplaceAllString(value, "_"), "_")
}

func collectChecks(ctx context.Context) ([]client.Check, error) {
	checks := []client.Check{}
	checks = append(checks, check("filevault_enabled", "data", "FileVault disk encryption is on", fileVault(ctx),
		fileVaultEvidence(ctx), "Enable FileVault and escrow the recovery key."))
	checks = append(checks, check("firewall_enabled", "network", "Application firewall is enabled", firewall(ctx),
		firewallEvidence(ctx), "Enable the macOS Application Firewall."))
	checks = append(checks, check("sip_enabled", "integrity", "System Integrity Protection is enabled", sip(ctx),
		sipEvidence(ctx), "Boot to Recovery and run csrutil enable."))
	checks = append(checks, check("gatekeeper_enabled", "malware", "Gatekeeper assessments are enabled", gatekeeper(ctx),
		gatekeeperEvidence(ctx), "Run spctl --master-enable."))
	checks = append(checks, check("automatic_updates", "patching", "Automatic update checks are enabled", automaticUpdates(ctx),
		automaticUpdatesEvidence(ctx), "Enable automatic update checks in Software Update."))
	checks = append(checks, check("pending_updates", "patching", "No updates require a restart", pendingUpdatesClear(ctx),
		pendingUpdatesEvidence(ctx), "Apply pending updates at the next maintenance window."))
	return checks, nil
}

func fileVault(ctx context.Context) bool {
	out, err := commandOutput(ctx, 8*time.Second, "fdesetup", "status")
	return err == nil && strings.Contains(strings.ToLower(out), "filevault is on")
}

func fileVaultEvidence(ctx context.Context) string {
	out, err := commandOutput(ctx, 8*time.Second, "fdesetup", "status")
	if err != nil {
		return "fdesetup status failed"
	}
	return out
}

func firewall(ctx context.Context) bool {
	out, err := commandOutput(ctx, 5*time.Second,
		"/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate")
	return err == nil && strings.Contains(strings.ToLower(out), "enabled")
}

func firewallEvidence(ctx context.Context) string {
	out, err := commandOutput(ctx, 5*time.Second,
		"/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate")
	if err != nil {
		return "socketfilterfw query failed"
	}
	return out
}

func sip(ctx context.Context) bool {
	out, err := commandOutput(ctx, 5*time.Second, "csrutil", "status")
	return err == nil && strings.Contains(strings.ToLower(out), "enabled")
}

func sipEvidence(ctx context.Context) string {
	out, err := commandOutput(ctx, 5*time.Second, "csrutil", "status")
	if err != nil {
		return "csrutil status failed"
	}
	return out
}

func gatekeeper(ctx context.Context) bool {
	out, err := commandOutput(ctx, 5*time.Second, "spctl", "--status")
	return err == nil && strings.Contains(strings.ToLower(out), "enabled")
}

func gatekeeperEvidence(ctx context.Context) string {
	out, err := commandOutput(ctx, 5*time.Second, "spctl", "--status")
	if err != nil {
		return "spctl --status failed"
	}
	return out
}

func automaticUpdates(ctx context.Context) bool {
	out, err := commandOutput(ctx, 5*time.Second, "defaults", "read",
		"/Library/Preferences/com.apple.SoftwareUpdate", "AutomaticCheckEnabled")
	if err != nil {
		return false
	}
	return strings.TrimSpace(out) == "1"
}

func automaticUpdatesEvidence(ctx context.Context) string {
	out, err := commandOutput(ctx, 5*time.Second, "defaults", "read",
		"/Library/Preferences/com.apple.SoftwareUpdate", "AutomaticCheckEnabled")
	if err != nil {
		return "AutomaticCheckEnabled is not set"
	}
	return "AutomaticCheckEnabled=" + strings.TrimSpace(out)
}

func pendingUpdatesClear(ctx context.Context) bool {
	out, err := commandOutput(ctx, 25*time.Second, "softwareupdate", "-l")
	if err != nil {
		return true
	}
	lower := strings.ToLower(out)
	return !strings.Contains(lower, "restart") && !strings.Contains(lower, "restart required")
}

func pendingUpdatesEvidence(ctx context.Context) string {
	out, err := commandOutput(ctx, 25*time.Second, "softwareupdate", "-l")
	if err != nil {
		return "softwareupdate -l failed"
	}
	return out
}

func pendingReboot(ctx context.Context) (bool, error) {
	out, err := commandOutput(ctx, 25*time.Second, "softwareupdate", "-l")
	if err != nil {
		return false, nil
	}
	lower := strings.ToLower(out)
	return strings.Contains(lower, "restart") || strings.Contains(lower, "restart required"), nil
}
