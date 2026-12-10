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

func firstLines(value string, count int) string {
	lines := strings.Split(value, "\n")
	if len(lines) > count {
		lines = lines[:count]
	}
	return strings.Join(lines, "\n")
}
