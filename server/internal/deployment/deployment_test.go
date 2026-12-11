package deployment

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"
	"time"
)

func targets(names ...string) []Target {
	out := make([]Target, 0, len(names))
	for _, name := range names {
		out = append(out, Target{Hostname: name, OU: "OU=Workstations,DC=corp,DC=test", OS: "Windows 11"})
	}
	return out
}

func TestNormaliseTargetsRejectsUnsafeNames(t *testing.T) {
	for _, name := range []string{
		"host; rm -rf /",
		"host`whoami`",
		"host name",
		"-leading-dash",
		"host$(id)",
		"",
	} {
		if _, err := NormaliseTargets([]Target{{Hostname: name}}); err == nil {
			t.Fatalf("expected %q to be rejected", name)
		}
	}
}

func TestNormaliseTargetsDeduplicatesAndSorts(t *testing.T) {
	out, err := NormaliseTargets(targets("zeta", "Alpha", "alpha"))
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 2 {
		t.Fatalf("expected 2 targets, got %d", len(out))
	}
	if out[0].Hostname != "Alpha" || out[1].Hostname != "zeta" {
		t.Fatalf("unexpected order: %#v", out)
	}
}

func TestBuildEachMethod(t *testing.T) {
	base := Options{
		Method:          MethodSSH,
		Ring:            "Pilot",
		ServerURL:       "https://patch.internal.lan/",
		EnrollmentToken: "op_enroll_abcdefghijklmnop",
		Targets:         targets("web-01", "web-02"),
		CreatedAt:       time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC),
	}
	for _, method := range []Method{MethodGPO, MethodWinRM, MethodSSH, MethodAnsible} {
		opts := base
		opts.Method = method
		plan, err := Build(opts)
		if err != nil {
			t.Fatalf("%s: %v", method, err)
		}
		if plan.ServerURL != "https://patch.internal.lan" {
			t.Fatalf("%s: URL not normalised: %q", method, plan.ServerURL)
		}
		if len(plan.Commands) == 0 {
			t.Fatalf("%s: no commands generated", method)
		}
		joined := ""
		for _, command := range plan.Commands {
			joined += command.Body
		}
		if method != MethodGPO && !strings.Contains(joined, "web-01") {
			t.Fatalf("%s: host list missing from commands", method)
		}
		if strings.Contains(joined, "CHANGE_ME") && method != MethodAnsible {
			t.Fatalf("%s: placeholder leaked into a non-Ansible command", method)
		}
		if method == MethodSSH && !strings.Contains(joined, "OPENPATCH_RING") {
			t.Fatalf("ssh: ring not passed to the installer")
		}
		if method == MethodSSH && (!strings.Contains(joined, "sudo -n true") || !strings.Contains(joined, "sudo -n OPENPATCH_TOKEN")) {
			t.Fatalf("ssh: deployment must require passwordless sudo for the root service")
		}
		if method == MethodWinRM && !strings.Contains(joined, "-Ring $Ring") {
			t.Fatalf("winrm: ring not passed to the installer")
		}
	}
}

func TestBuildRejectsBadInputs(t *testing.T) {
	base := Options{
		Method:          MethodSSH,
		Ring:            "Pilot",
		ServerURL:       "https://patch.internal.lan",
		EnrollmentToken: "op_enroll_abcdefghijklmnop",
		Targets:         targets("web-01"),
	}
	cases := []Options{
		{Method: "telnet"},
		{ServerURL: "file:///etc/passwd"},
		{ServerURL: "https://patch.internal.lan'; whoami"},
		{Ring: "pilot; rm -rf /"},
		{EnrollmentToken: "bad token"},
		{Targets: nil},
	}
	for i, patch := range cases {
		opts := base
		if patch.Method != "" {
			opts.Method = patch.Method
		}
		if patch.ServerURL != "" {
			opts.ServerURL = patch.ServerURL
		}
		if patch.Ring != "" {
			opts.Ring = patch.Ring
		}
		if patch.EnrollmentToken != "" {
			opts.EnrollmentToken = patch.EnrollmentToken
		}
		if patch.Targets == nil {
			opts.Targets = nil
		}
		if _, err := Build(opts); err == nil {
			t.Fatalf("case %d: expected an error", i)
		}
	}
}

func TestArchiveIsSafeAndComplete(t *testing.T) {
	plan, err := Build(Options{
		Method:          MethodWinRM,
		Ring:            "Canary",
		ServerURL:       "https://patch.internal.lan",
		EnrollmentToken: "op_enroll_abcdefghijklmnop",
		Targets:         targets("web-01"),
		CreatedAt:       time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Archive(plan, map[string][]byte{"../escape.ps1": []byte("echo nope")}); err == nil {
		t.Fatal("expected an unsafe extra path to be refused")
	}
	body, err := Archive(plan, map[string][]byte{
		"nested/install.ps1": []byte("Write-Host install"),
	})
	if err != nil {
		t.Fatal(err)
	}
	reader, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, file := range reader.File {
		if strings.Contains(file.Name, "..") || strings.Contains(file.Name, "escape") {
			t.Fatalf("unsafe archive member %q", file.Name)
		}
		found[file.Name] = true
	}
	for _, name := range []string{"manifest.json", "install.ps1", "deploy-winrm.ps1", "README.txt", "targets.csv"} {
		if !found[name] {
			t.Fatalf("archive missing %q", name)
		}
	}
}
