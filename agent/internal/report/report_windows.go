//go:build windows

package report

import (
	"context"
	"encoding/json"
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
	out, err := powershell(ctx, 15*time.Second, `
$os = Get-CimInstance Win32_OperatingSystem
[pscustomobject]@{Caption=$os.Caption;Version=$os.Version;Build=$os.BuildNumber} | ConvertTo-Json -Compress`)
	if err == nil {
		var info struct {
			Caption string `json:"Caption"`
			Version string `json:"Version"`
			Build   string `json:"Build"`
		}
		if json.Unmarshal([]byte(out), &info) == nil {
			version = strings.TrimSpace(info.Caption)
			build = strings.TrimSpace(info.Build)
			kernel = strings.TrimSpace(info.Version)
		}
	}
	return version, build, kernel, "Windows"
}

func powershell(ctx context.Context, timeout time.Duration, script string) (string, error) {
	return commandOutput(ctx, timeout, "powershell.exe", "-NoProfile", "-NonInteractive",
		"-ExecutionPolicy", "Bypass", "-Command", script)
}

type registryApp struct {
	DisplayName    string `json:"DisplayName"`
	DisplayVersion string `json:"DisplayVersion"`
	Publisher      string `json:"Publisher"`
	InstallDate    string `json:"InstallDate"`
}

func collectApps(ctx context.Context) ([]client.App, error) {
	out, err := powershell(ctx, 30*time.Second, `
$paths = @(
  'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
  'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
  'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
@(Get-ItemProperty $paths -ErrorAction SilentlyContinue |
  Where-Object { $_.DisplayName -and $_.DisplayVersion } |
  Select-Object DisplayName,DisplayVersion,Publisher,InstallDate) | ConvertTo-Json -Compress -Depth 3`)
	if err != nil {
		return nil, err
	}
	var entries []registryApp
	if err := json.Unmarshal([]byte(out), &entries); err != nil {
		var single registryApp
		if singleErr := json.Unmarshal([]byte(out), &single); singleErr != nil {
			return nil, err
		}
		entries = []registryApp{single}
	}
	seen := map[string]bool{}
	apps := make([]client.App, 0, len(entries))
	for _, entry := range entries {
		name := strings.TrimSpace(entry.DisplayName)
		version := strings.TrimSpace(entry.DisplayVersion)
		if name == "" || version == "" {
			continue
		}
		key := strings.ToLower(name) + "\x00" + version
		if seen[key] {
			continue
		}
		seen[key] = true
		apps = append(apps, client.App{
			Name: name, Version: version, Publisher: strings.TrimSpace(entry.Publisher),
			SourceManager: "registry", Ecosystem: "Windows",
			CPE: "cpe:2.3:a:" + windowsProduct(name) + ":" + windowsProduct(name) + ":" + version + ":*:*:*:*:*:*:*",
		})
	}
	apps = append(apps, wingetApps(ctx, seen)...)
	return apps, nil
}

// collectUpdates asks Windows Update for missing software. It only searches;
// the install task performs the download and install through the same COM API.
func collectUpdates(ctx context.Context) ([]client.Update, error) {
	out, err := powershell(ctx, 90*time.Second, `
$session = New-Object -ComObject Microsoft.Update.Session
$searcher = $session.CreateUpdateSearcher()
$result = $searcher.Search("IsInstalled=0 and IsHidden=0")
@($result.Updates | ForEach-Object {
  [pscustomobject]@{
    Title = $_.Title
    KB = (($_.KBArticleIDs | ForEach-Object { "KB$_" }) -join ',')
    Severity = [string]$_.MsrcSeverity
    IsSecurity = [bool]$_.MsrcSeverity
  }
}) | ConvertTo-Json -Compress -Depth 3`)
	if err != nil {
		return []client.Update{}, err
	}
	type windowsUpdateEntry struct {
		Title      string `json:"Title"`
		KB         string `json:"KB"`
		Severity   string `json:"Severity"`
		IsSecurity bool   `json:"IsSecurity"`
	}
	var entries []windowsUpdateEntry
	if json.Unmarshal([]byte(out), &entries) != nil {
		var single windowsUpdateEntry
		if json.Unmarshal([]byte(out), &single) != nil {
			return []client.Update{}, nil
		}
		entries = append(entries, single)
	}
	updates := []client.Update{}
	for _, entry := range entries {
		title := strings.TrimSpace(entry.Title)
		if title == "" {
			continue
		}
		target := strings.TrimSpace(entry.KB)
		if target == "" {
			target = "latest"
		}
		severity := strings.ToLower(strings.TrimSpace(entry.Severity))
		switch severity {
		case "critical", "important":
			severity = "critical"
		case "moderate":
			severity = "high"
		default:
			severity = "medium"
		}
		updates = append(updates, client.Update{
			PackageName: title, TargetVersion: target, Severity: severity,
			AdvisoryID: "OS-UPDATE:windows", IsSecurity: entry.IsSecurity,
			SourceManager: "windows-update",
		})
	}
	return updates, nil
}

var windowsNoise = regexp.MustCompile(`[^a-z0-9]+`)

func windowsProduct(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	return strings.Trim(windowsNoise.ReplaceAllString(value, "_"), "_")
}

func wingetApps(ctx context.Context, seen map[string]bool) []client.App {
	if _, err := exec.LookPath("winget.exe"); err != nil {
		return nil
	}
	dir, err := os.MkdirTemp("", "openpatch-winget-*")
	if err != nil {
		return nil
	}
	defer os.RemoveAll(dir)
	exportPath := filepath.Join(dir, "winget.json")
	_, err = commandOutput(ctx, 40*time.Second, "winget.exe", "export",
		"--output", exportPath, "--include-versions", "--accept-source-agreements")
	if err != nil {
		return nil
	}
	raw, err := os.ReadFile(exportPath)
	if err != nil {
		return nil
	}
	var exported struct {
		Sources []struct {
			Packages []struct {
				PackageIdentifier string `json:"PackageIdentifier"`
				Version           string `json:"Version"`
			} `json:"Packages"`
		} `json:"Sources"`
	}
	if json.Unmarshal(raw, &exported) != nil {
		return nil
	}
	apps := []client.App{}
	for _, source := range exported.Sources {
		for _, pkg := range source.Packages {
			name := strings.TrimSpace(pkg.PackageIdentifier)
			version := strings.TrimSpace(pkg.Version)
			if name == "" || version == "" {
				continue
			}
			key := strings.ToLower(name) + "\x00" + version
			if seen[key] {
				continue
			}
			seen[key] = true
			apps = append(apps, client.App{
				Name: name, Version: version, SourceManager: "winget", Ecosystem: "Windows",
				CPE: "cpe:2.3:a:" + windowsProduct(name) + ":" + windowsProduct(name) + ":" + version + ":*:*:*:*:*:*:*",
			})
		}
	}
	return apps
}

func collectChecks(ctx context.Context) ([]client.Check, error) {
	checks := []client.Check{}
	checks = append(checks, check("defender_enabled", "malware", "Microsoft Defender real-time protection is on", defenderEnabled(ctx),
		defenderEvidence(ctx), "Enable Defender real-time protection and cloud-delivered protection."))
	checks = append(checks, check("firewall_enabled", "network", "Windows Firewall is enabled on every profile", firewallEnabled(ctx),
		firewallEvidence(ctx), "Enable Windows Firewall for Domain, Private and Public profiles."))
	checks = append(checks, check("bitlocker_enabled", "data", "BitLocker protects the system volume", bitlockerEnabled(ctx),
		bitlockerEvidence(ctx), "Enable BitLocker and escrow the recovery key in AD or Intune."))
	checks = append(checks, check("secure_boot", "boot", "UEFI Secure Boot is enabled", secureBoot(ctx),
		secureBootEvidence(ctx), "Enable Secure Boot in firmware."))
	checks = append(checks, check("smb1_disabled", "network", "SMBv1 is disabled", !smb1Enabled(ctx),
		smb1Evidence(ctx), "Disable SMBv1 through Windows Features or Group Policy."))
	checks = append(checks, check("rdp_nla", "access", "RDP requires Network Level Authentication", rdpNLA(ctx),
		rdpEvidence(ctx), "Set UserAuthentication to 1 under the Terminal Server RDP-Tcp policy."))
	checks = append(checks, check("password_max_age", "access", "Password maximum age is 90 days or less", passwordAgeOK(ctx),
		passwordAgeEvidence(ctx), "Set the domain or local password policy to 90 days or less."))
	checks = append(checks, check("windows_update_service", "patching", "Windows Update service is running", updateServiceRunning(ctx),
		updateServiceEvidence(ctx), "Start wuauserv and let the patching product manage approvals."))
	return checks, nil
}

func defenderEnabled(ctx context.Context) bool {
	out, err := powershell(ctx, 10*time.Second,
		`$s = Get-MpComputerStatus; [pscustomobject]@{AntivirusEnabled=$s.AntivirusEnabled;RealTimeProtectionEnabled=$s.RealTimeProtectionEnabled} | ConvertTo-Json -Compress`)
	if err != nil {
		return false
	}
	var status struct {
		AntivirusEnabled          bool `json:"AntivirusEnabled"`
		RealTimeProtectionEnabled bool `json:"RealTimeProtectionEnabled"`
	}
	if json.Unmarshal([]byte(out), &status) != nil {
		return false
	}
	return status.AntivirusEnabled && status.RealTimeProtectionEnabled
}

func defenderEvidence(ctx context.Context) string {
	out, err := powershell(ctx, 10*time.Second, `Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled | ConvertTo-Json -Compress`)
	if err != nil {
		return "Get-MpComputerStatus failed: " + err.Error()
	}
	return out
}

func firewallEnabled(ctx context.Context) bool {
	out, err := powershell(ctx, 10*time.Second,
		`@(Get-NetFirewallProfile | Select-Object Name,Enabled) | ConvertTo-Json -Compress`)
	if err != nil {
		return false
	}
	var profiles []struct {
		Name    string `json:"Name"`
		Enabled bool   `json:"Enabled"`
	}
	if json.Unmarshal([]byte(out), &profiles) != nil || len(profiles) == 0 {
		return false
	}
	for _, profile := range profiles {
		if !profile.Enabled {
			return false
		}
	}
	return true
}

func firewallEvidence(ctx context.Context) string {
	out, err := powershell(ctx, 10*time.Second, `Get-NetFirewallProfile | Select-Object Name,Enabled | ConvertTo-Json -Compress`)
	if err != nil {
		return "Get-NetFirewallProfile failed"
	}
	return out
}

func bitlockerEnabled(ctx context.Context) bool {
	out, err := powershell(ctx, 10*time.Second,
		`$v = Get-BitLockerVolume -MountPoint $env:SystemDrive; [pscustomobject]@{VolumeStatus=[string]$v.VolumeStatus;ProtectionStatus=[string]$v.ProtectionStatus} | ConvertTo-Json -Compress`)
	if err != nil {
		return false
	}
	var status struct {
		VolumeStatus     string `json:"VolumeStatus"`
		ProtectionStatus string `json:"ProtectionStatus"`
	}
	if json.Unmarshal([]byte(out), &status) != nil {
		return false
	}
	return strings.EqualFold(status.ProtectionStatus, "On") || strings.EqualFold(status.VolumeStatus, "FullyEncrypted")
}

func bitlockerEvidence(ctx context.Context) string {
	out, err := powershell(ctx, 10*time.Second, `Get-BitLockerVolume -MountPoint $env:SystemDrive | Select-Object VolumeStatus,ProtectionStatus | ConvertTo-Json -Compress`)
	if err != nil {
		return "BitLocker is unavailable or not provisioned"
	}
	return out
}

func secureBoot(ctx context.Context) bool {
	out, err := powershell(ctx, 5*time.Second, `try { Confirm-SecureBootUEFI } catch { $false }`)
	return err == nil && strings.EqualFold(strings.TrimSpace(out), "true")
}

func secureBootEvidence(ctx context.Context) string {
	out, err := powershell(ctx, 5*time.Second, `try { Confirm-SecureBootUEFI } catch { "unavailable: $($_.Exception.Message)" }`)
	if err != nil {
		return "Secure Boot query failed"
	}
	return "Confirm-SecureBootUEFI: " + strings.TrimSpace(out)
}

func smb1Enabled(ctx context.Context) bool {
	out, err := powershell(ctx, 8*time.Second, `(Get-SmbServerConfiguration).EnableSMB1Protocol`)
	if err != nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(out), "true")
}

func smb1Evidence(ctx context.Context) string {
	out, err := powershell(ctx, 8*time.Second, `(Get-SmbServerConfiguration).EnableSMB1Protocol`)
	if err != nil {
		return "Get-SmbServerConfiguration failed"
	}
	return "EnableSMB1Protocol=" + strings.TrimSpace(out)
}

func rdpNLA(ctx context.Context) bool {
	out, err := powershell(ctx, 8*time.Second,
		`(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name UserAuthentication -ErrorAction SilentlyContinue).UserAuthentication`)
	return err == nil && strings.TrimSpace(out) == "1"
}

func rdpEvidence(ctx context.Context) string {
	out, err := powershell(ctx, 8*time.Second,
		`(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name UserAuthentication -ErrorAction SilentlyContinue).UserAuthentication`)
	if err != nil {
		return "RDP policy is unreadable"
	}
	return "UserAuthentication=" + strings.TrimSpace(out)
}

func passwordAgeOK(ctx context.Context) bool {
	out, err := commandOutput(ctx, 8*time.Second, "net", "accounts")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(strings.ToLower(line), "maximum password age") {
			fields := strings.Fields(line)
			if len(fields) > 0 {
				value, err := strconv.Atoi(fields[len(fields)-1])
				return err == nil && value > 0 && value <= 90
			}
		}
	}
	return false
}

func passwordAgeEvidence(ctx context.Context) string {
	out, err := commandOutput(ctx, 8*time.Second, "net", "accounts")
	if err != nil {
		return "net accounts failed"
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(strings.ToLower(line), "maximum password age") {
			return strings.TrimSpace(line)
		}
	}
	return "Maximum password age was not reported"
}

func updateServiceRunning(ctx context.Context) bool {
	out, err := powershell(ctx, 8*time.Second, `(Get-Service wuauserv -ErrorAction SilentlyContinue).Status`)
	return err == nil && strings.EqualFold(strings.TrimSpace(out), "Running")
}

func updateServiceEvidence(ctx context.Context) string {
	out, err := powershell(ctx, 8*time.Second, `Get-Service wuauserv -ErrorAction SilentlyContinue | Select-Object Name,Status,StartType | ConvertTo-Json -Compress`)
	if err != nil {
		return "Windows Update service query failed"
	}
	return out
}

func pendingReboot(ctx context.Context) (bool, error) {
	out, err := powershell(ctx, 10*time.Second, `
$pending = $false
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $pending = $true }
if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $pending = $true }
$pfro = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations
if ($pfro) { $pending = $true }
$pending`)
	if err != nil {
		return false, err
	}
	return strings.EqualFold(strings.TrimSpace(out), "true"), nil
}
