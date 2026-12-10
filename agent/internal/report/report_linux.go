//go:build linux

package report

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/openpatch/agent/internal/client"
)

func osDetails(ctx context.Context) (version, build, kernel, ecosystem string) {
	values := parseKeyValues("/etc/os-release")
	version = values["PRETTY_NAME"]
	if version == "" {
		version = values["NAME"]
	}
	build = values["VERSION_ID"]
	if raw, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		kernel = strings.TrimSpace(string(raw))
	}
	if kernel == "" {
		kernel, _ = commandOutput(ctx, 2*time.Second, "uname", "-r")
		kernel = strings.TrimSpace(kernel)
	}
	switch strings.ToLower(values["ID"]) {
	case "ubuntu":
		ecosystem = "Ubuntu"
	case "debian", "raspbian":
		ecosystem = "Debian"
	case "alpine":
		ecosystem = "Alpine"
	case "rhel", "centos", "rocky", "almalinux":
		ecosystem = "Red Hat"
	}
	return version, build, kernel, ecosystem
}

func parseKeyValues(path string) map[string]string {
	values := map[string]string{}
	raw, err := os.ReadFile(path)
	if err != nil {
		return values
	}
	for _, line := range strings.Split(string(raw), "\n") {
		key, value, found := strings.Cut(strings.TrimSpace(line), "=")
		if !found {
			continue
		}
		values[key] = strings.Trim(value, `"'`)
	}
	return values
}

func collectApps(ctx context.Context) ([]client.App, error) {
	if _, err := exec.LookPath("dpkg-query"); err == nil {
		out, err := commandOutput(ctx, 25*time.Second, "dpkg-query", "-W",
			`-f=${binary:Package}\t${Version}\t${Status}\t${Maintainer}\n`)
		if err == nil {
			return parseTabbed(out, "dpkg", true), nil
		}
	}
	if _, err := exec.LookPath("rpm"); err == nil {
		out, err := commandOutput(ctx, 25*time.Second, "rpm", "-qa",
			`--qf`, `%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\n`)
		if err == nil {
			return parseTabbed(out, "rpm", false), nil
		}
	}
	if _, err := exec.LookPath("apk"); err == nil {
		out, err := commandOutput(ctx, 15*time.Second, "apk", "info", "-v")
		if err == nil {
			apps := []client.App{}
			for _, line := range strings.Split(out, "\n") {
				name, version := splitPackageVersion(strings.TrimSpace(line))
				if name == "" {
					continue
				}
				apps = append(apps, packageApp(name, version, "", "apk"))
			}
			return apps, nil
		}
	}
	if _, err := exec.LookPath("pacman"); err == nil {
		out, err := commandOutput(ctx, 15*time.Second, "pacman", "-Q")
		if err == nil {
			apps := []client.App{}
			for _, line := range strings.Split(out, "\n") {
				fields := strings.Fields(line)
				if len(fields) < 2 {
					continue
				}
				apps = append(apps, packageApp(fields[0], fields[1], "", "pacman"))
			}
			return apps, nil
		}
	}
	return []client.App{}, nil
}

func parseTabbed(out, manager string, dpkg bool) []client.App {
	apps := make([]client.App, 0, 256)
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) < 2 {
			continue
		}
		name := strings.TrimSpace(fields[0])
		version := strings.TrimSpace(fields[1])
		if name == "" || version == "" {
			continue
		}
		if dpkg && len(fields) > 2 && !strings.Contains(fields[2], "installed") {
			continue
		}
		publisher := ""
		if dpkg {
			if len(fields) > 3 {
				publisher = strings.TrimSpace(fields[3])
			}
		} else if len(fields) > 2 {
			publisher = strings.TrimSpace(fields[2])
		}
		apps = append(apps, packageApp(name, version, publisher, manager))
	}
	return apps
}

func packageApp(name, version, publisher, manager string) client.App {
	product := normalisedProduct(name)
	return client.App{
		Name: name, Version: version, Publisher: publisher, SourceManager: manager,
		Ecosystem: osEcosystem(), CPE: "cpe:2.3:a:" + product + ":" + product + ":" + version + ":*:*:*:*:*:*:*",
	}
}

var (
	linuxOS        = parseKeyValues("/etc/os-release")
	nonProductChar = regexp.MustCompile(`[^a-z0-9]+`)
)

func osEcosystem() string {
	switch strings.ToLower(linuxOS["ID"]) {
	case "ubuntu":
		return "Ubuntu"
	case "debian", "raspbian":
		return "Debian"
	case "alpine":
		return "Alpine"
	case "rhel", "centos", "rocky", "almalinux":
		return "Red Hat"
	}
	return ""
}

func normalisedProduct(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	return strings.Trim(nonProductChar.ReplaceAllString(value, "_"), "_")
}

func splitPackageVersion(value string) (string, string) {
	idx := -1
	for i := len(value) - 2; i >= 0; i-- {
		if value[i] == '-' && value[i+1] >= '0' && value[i+1] <= '9' {
			idx = i
			break
		}
	}
	if idx <= 0 {
		return "", ""
	}
	return value[:idx], value[idx+1:]
}

func collectChecks(ctx context.Context) ([]client.Check, error) {
	checks := []client.Check{}
	checks = append(checks, check("firewall_enabled", "network", "Host firewall is enabled", firewallEnabled(ctx),
		firewallEvidence(ctx), "Enable ufw, firewalld or an equivalent host firewall."))
	checks = append(checks, check("disk_encryption", "data", "Disk encryption is configured", diskEncrypted(), diskEvidence(),
		"Encrypt the data volume with LUKS or the platform equivalent."))
	checks = append(checks, check("secure_boot", "boot", "UEFI Secure Boot is enabled", secureBoot(), secureBootEvidence(),
		"Enable Secure Boot in firmware and keep the distribution keys enrolled."))
	checks = append(checks, check("auditd_running", "logging", "Kernel audit logging is active", serviceActive(ctx, "auditd"),
		serviceEvidence(ctx, "auditd"), "Install and enable auditd with a tuned rule set."))
	checks = append(checks, check("ssh_root_login", "access", "SSH root login is disabled", sshRootDisabled(),
		sshEvidence(), "Set PermitRootLogin no in /etc/ssh/sshd_config."))
	checks = append(checks, check("password_max_age", "access", "Password maximum age is 90 days or less", passwordAgeOK(),
		passwordAgeEvidence(), "Set PASS_MAX_DAYS 90 in /etc/login.defs."))
	checks = append(checks, check("aslr_enabled", "memory", "Address space layout randomisation is enabled", aslr(),
		aslrEvidence(), "Set kernel.randomize_va_space=2."))
	checks = append(checks, check("automatic_updates", "patching", "Automatic security updates are configured", automaticUpdates(),
		automaticUpdatesEvidence(), "Enable unattended-upgrades or dnf-automatic."))
	checks = append(checks, check("time_synchronised", "integrity", "System clock is synchronised", timeSynced(ctx),
		timeSyncEvidence(ctx), "Enable systemd-timesyncd or chronyd."))
	checks = append(checks, check("pending_updates", "patching", "No security updates are pending", pendingUpdatesClear(ctx),
		pendingUpdatesEvidence(ctx), "Install pending security updates at the next maintenance window."))
	return checks, nil
}

func firewallEnabled(ctx context.Context) bool {
	if _, err := exec.LookPath("ufw"); err == nil {
		out, _ := commandOutput(ctx, 4*time.Second, "ufw", "status")
		if strings.Contains(strings.ToLower(out), "status: active") {
			return true
		}
	}
	if _, err := exec.LookPath("firewall-cmd"); err == nil {
		out, err := commandOutput(ctx, 4*time.Second, "firewall-cmd", "--state")
		if err == nil && strings.Contains(strings.ToLower(out), "running") {
			return true
		}
	}
	if out, err := os.ReadFile("/proc/sys/net/ipv4/ip_forward"); err == nil {
		_ = out
	}
	if _, err := exec.LookPath("nft"); err == nil {
		out, err := commandOutput(ctx, 4*time.Second, "nft", "list", "ruleset")
		if err == nil && strings.Contains(out, "chain") {
			return true
		}
	}
	return false
}

func firewallEvidence(ctx context.Context) string {
	if _, err := exec.LookPath("ufw"); err == nil {
		out, _ := commandOutput(ctx, 4*time.Second, "ufw", "status")
		return out
	}
	if _, err := exec.LookPath("firewall-cmd"); err == nil {
		out, _ := commandOutput(ctx, 4*time.Second, "firewall-cmd", "--state")
		return out
	}
	return "No active ufw/firewalld profile detected"
}

func diskEncrypted() bool {
	out, err := commandOutput(context.Background(), 4*time.Second, "lsblk", "-o", "TYPE")
	if err == nil && strings.Contains(out, "crypt") {
		return true
	}
	raw, err := os.ReadFile("/etc/crypttab")
	if err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if line != "" && !strings.HasPrefix(line, "#") {
				return true
			}
		}
	}
	return false
}

func diskEvidence() string {
	out, err := commandOutput(context.Background(), 4*time.Second, "lsblk", "-o", "NAME,TYPE,FSTYPE")
	if err == nil {
		return out
	}
	return "crypttab and lsblk show no encrypted volume"
}

func secureBoot() bool {
	entries, err := filepath.Glob("/sys/firmware/efi/efivars/SecureBoot-*")
	if err != nil || len(entries) == 0 {
		return false
	}
	raw, err := os.ReadFile(entries[0])
	if err != nil || len(raw) < 5 {
		return false
	}
	return raw[4] == 1
}

func secureBootEvidence() string {
	entries, err := filepath.Glob("/sys/firmware/efi/efivars/SecureBoot-*")
	if err != nil || len(entries) == 0 {
		return "EFI SecureBoot variable is unavailable"
	}
	raw, err := os.ReadFile(entries[0])
	if err != nil || len(raw) < 5 {
		return "EFI SecureBoot variable is unreadable"
	}
	if raw[4] == 1 {
		return "EFI SecureBoot is enabled"
	}
	return "EFI SecureBoot is disabled"
}

func serviceActive(ctx context.Context, name string) bool {
	out, err := commandOutput(ctx, 4*time.Second, "systemctl", "is-active", name)
	return err == nil && strings.TrimSpace(out) == "active"
}

func serviceEvidence(ctx context.Context, name string) string {
	out, err := commandOutput(ctx, 4*time.Second, "systemctl", "is-active", name)
	if err != nil {
		return "systemctl is-active " + name + " failed"
	}
	return "systemctl is-active " + name + ": " + strings.TrimSpace(out)
}

func sshRootDisabled() bool {
	raw, err := os.ReadFile("/etc/ssh/sshd_config")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToLower(line), "permitrootlogin") {
			fields := strings.Fields(line)
			if len(fields) >= 2 && strings.EqualFold(fields[1], "no") {
				return true
			}
		}
	}
	return false
}

func sshEvidence() string {
	raw, err := os.ReadFile("/etc/ssh/sshd_config")
	if err != nil {
		return "sshd_config not readable"
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "permitrootlogin") {
			return strings.TrimSpace(line)
		}
	}
	return "PermitRootLogin is not explicitly disabled"
}

func passwordAgeOK() bool {
	values := parseLoginDefs()
	value, err := strconv.Atoi(values["PASS_MAX_DAYS"])
	return err == nil && value > 0 && value <= 90
}

func passwordAgeEvidence() string {
	values := parseLoginDefs()
	return "PASS_MAX_DAYS=" + values["PASS_MAX_DAYS"]
}

func parseLoginDefs() map[string]string {
	values := map[string]string{}
	raw, err := os.ReadFile("/etc/login.defs")
	if err != nil {
		return values
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			values[fields[0]] = fields[1]
		}
	}
	return values
}

func aslr() bool {
	raw, err := os.ReadFile("/proc/sys/kernel/randomize_va_space")
	return err == nil && strings.TrimSpace(string(raw)) == "2"
}

func aslrEvidence() string {
	raw, _ := os.ReadFile("/proc/sys/kernel/randomize_va_space")
	return "kernel.randomize_va_space=" + strings.TrimSpace(string(raw))
}

func automaticUpdates() bool {
	if raw, err := os.ReadFile("/etc/apt/apt.conf.d/20auto-upgrades"); err == nil {
		text := string(raw)
		if strings.Contains(text, `Update-Package-Lists "1"`) && strings.Contains(text, `Unattended-Upgrade "1"`) {
			return true
		}
	}
	if _, err := os.Stat("/etc/systemd/system/timers.target.wants/dnf-automatic.timer"); err == nil {
		return true
	}
	if raw, err := os.ReadFile("/etc/dnf/automatic.conf"); err == nil && strings.Contains(string(raw), "upgrade_type") {
		return true
	}
	return false
}

func automaticUpdatesEvidence() string {
	if raw, err := os.ReadFile("/etc/apt/apt.conf.d/20auto-upgrades"); err == nil {
		return string(raw)
	}
	if _, err := os.Stat("/etc/systemd/system/timers.target.wants/dnf-automatic.timer"); err == nil {
		return "dnf-automatic.timer is enabled"
	}
	return "No unattended upgrade configuration detected"
}

func timeSynced(ctx context.Context) bool {
	out, err := commandOutput(ctx, 3*time.Second, "timedatectl", "show", "-p", "NTPSynchronized", "--value")
	return err == nil && strings.TrimSpace(out) == "yes"
}

func timeSyncEvidence(ctx context.Context) string {
	out, err := commandOutput(ctx, 3*time.Second, "timedatectl", "show", "-p", "NTPSynchronized", "--value")
	if err != nil {
		return "timedatectl unavailable"
	}
	return "NTPSynchronized=" + strings.TrimSpace(out)
}

func pendingUpdatesClear(ctx context.Context) bool {
	if _, err := exec.LookPath("apt-get"); err == nil {
		out, err := commandOutput(ctx, 12*time.Second, "apt-get", "-s", "-o", "Debug::NoLocking=1", "upgrade")
		if err == nil {
			return !strings.Contains(out, "\nInst ")
		}
	}
	if _, err := exec.LookPath("dnf"); err == nil {
		_, err := commandOutput(ctx, 20*time.Second, "dnf", "-q", "check-update")
		return err == nil
	}
	if _, err := exec.LookPath("apk"); err == nil {
		out, err := commandOutput(ctx, 12*time.Second, "apk", "version", "-l", "<")
		return err == nil && strings.TrimSpace(out) == ""
	}
	if _, err := exec.LookPath("pacman"); err == nil {
		out, err := commandOutput(ctx, 12*time.Second, "pacman", "-Qu")
		return err == nil && strings.TrimSpace(out) == ""
	}
	return true
}

func pendingUpdatesEvidence(ctx context.Context) string {
	if _, err := exec.LookPath("apt-get"); err == nil {
		out, _ := commandOutput(ctx, 12*time.Second, "apt-get", "-s", "-o", "Debug::NoLocking=1", "upgrade")
		count := strings.Count(out, "\nInst ")
		return strconv.Itoa(count) + " upgradable package(s) reported by apt"
	}
	if _, err := exec.LookPath("dnf"); err == nil {
		out, _ := commandOutput(ctx, 20*time.Second, "dnf", "-q", "check-update")
		return truncate(out, 1200)
	}
	return "Package manager update check completed"
}

func pendingReboot(ctx context.Context) (bool, error) {
	for _, file := range []string{"/var/run/reboot-required", "/run/reboot-required"} {
		if _, err := os.Stat(file); err == nil {
			return true, nil
		}
	}
	if _, err := exec.LookPath("needs-restarting"); err == nil {
		cmd := commandContext(ctx, "needs-restarting", "-r")
		err := cmd.Run()
		if exit, ok := err.(*exec.ExitError); ok && exit.ExitCode() == 1 {
			return true, nil
		}
	}
	return false, nil
}
