package httpapi

import (
	"strings"
	"testing"
)

func TestPipelineTestScriptIsPlatformSpecificAndSafe(t *testing.T) {
	for _, osType := range []string{"linux", "macos"} {
		ext, script := pipelineTestScript(osType, "node-1", "20261211T050000Z")
		if ext != ".sh" {
			t.Fatalf("%s extension = %q, want .sh", osType, ext)
		}
		for _, want := range []string{"#!/bin/sh", "node-1", "20261211T050000Z", "rollback", "marker"} {
			if !strings.Contains(script, want) {
				t.Fatalf("%s script is missing %q", osType, want)
			}
		}
		if strings.Contains(script, "pacman") || strings.Contains(script, "apt-get") {
			t.Fatalf("%s self-test must not invoke a system package manager", osType)
		}
	}

	ext, script := pipelineTestScript("windows", "node-2", "20261211T050000Z")
	if ext != ".ps1" {
		t.Fatalf("windows extension = %q, want .ps1", ext)
	}
	for _, want := range []string{"param(", "node-2", "rollback", "$env:TEMP"} {
		if !strings.Contains(script, want) {
			t.Fatalf("windows script is missing %q", want)
		}
	}

	if ext, script := pipelineTestScript("unknown", "node-3", "v1"); ext != "" || script != "" {
		t.Fatalf("unknown OS should have no script, got %q and %q", ext, script)
	}
}

func TestCacheArtifactExtensionKeepsInstallerTypes(t *testing.T) {
	cases := map[string]string{
		"update.MSU":        ".msu",
		"setup.msi":         ".msi",
		"bootstrap.ps1":     ".ps1",
		"pkg_1.2_amd64.deb": ".deb",
		"pkg-1.2.rpm":       ".rpm",
		"tool.pkg":          ".pkg",
		"install.sh":        ".sh",
		"notes.txt":         "",
		"no-extension":      "",
	}
	for name, want := range cases {
		if got := cacheArtifactExtension(name); got != want {
			t.Errorf("cacheArtifactExtension(%q) = %q, want %q", name, got, want)
		}
	}
}
