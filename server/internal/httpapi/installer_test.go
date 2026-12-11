package httpapi

import (
	"strings"
	"testing"
)

func TestInstallerKeepsServerURL(t *testing.T) {
	const server = "https://patch.example.internal"
	shell := shellInstaller(server)
	if !strings.Contains(shell, `SERVER_URL="https://patch.example.internal"`) {
		t.Fatalf("shell installer has the wrong server URL:\n%s", firstLines(shell, 8))
	}
	if strings.Contains(shell, "OPENPATCH_AGENT_DIR") {
		t.Fatal("shell installer should not embed the server's agent directory")
	}
	powershell := powershellInstaller(server)
	if !strings.Contains(powershell, `$ServerUrl = "https://patch.example.internal"`) {
		t.Fatalf("PowerShell installer has the wrong server URL:\n%s", firstLines(powershell, 8))
	}
}

func TestShellInstallerRequiresRootService(t *testing.T) {
	shell := shellInstaller("https://patch.example.internal")
	for _, want := range []string{
		`id -u`,
		`sudo env`,
		`--check`,
		`User=root`,
		`OPENPATCH_INSTALL_ROOT`,
		`systemctl enable --now openpatch-agent`,
		`running as a root LaunchDaemon`,
	} {
		if !strings.Contains(shell, want) {
			t.Fatalf("shell installer is missing %q", want)
		}
	}
	if strings.Contains(shell, "\nProtectSystem=strict\n") {
		t.Fatal("the root service must not make /usr and /etc read-only; package installs would fail")
	}
}

func TestPowerShellInstallerChecksAdministrator(t *testing.T) {
	powershell := powershellInstaller("https://patch.example.internal")
	for _, want := range []string{
		`WindowsBuiltInRole]::Administrator`,
		`LocalSystem`,
		`Get-Service -Name "OpenPatchAgent"`,
		`icacls $configFile`,
		`OPENPATCH_CONFIG_FILE`,
	} {
		if !strings.Contains(powershell, want) {
			t.Fatalf("PowerShell installer is missing %q", want)
		}
	}
	if strings.Contains(powershell, `SetEnvironmentVariable("OPENPATCH_AGENT_SECRET"`) {
		t.Fatal("the agent secret must not be written to a machine-wide environment variable")
	}
}

func firstLines(value string, count int) string {
	lines := strings.Split(value, "\n")
	if len(lines) > count {
		lines = lines[:count]
	}
	return strings.Join(lines, "\n")
}
