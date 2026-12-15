//go:build !windows

package tasks

import (
	"runtime"
	"strings"
	"testing"
)

func TestRebootCommandUsesDetachedShell(t *testing.T) {
	name, args := rebootCommand(10, "kernel update")
	if name != "sh" || len(args) != 2 || args[0] != "-c" {
		t.Fatalf("command = %q %#v", name, args)
	}
	if !strings.HasPrefix(args[1], "sleep 10; ") {
		t.Fatalf("script = %q", args[1])
	}
	if runtime.GOOS == "darwin" {
		if !strings.Contains(args[1], "shutdown -r now") {
			t.Fatalf("darwin script = %q", args[1])
		}
	} else if !strings.Contains(args[1], "systemctl reboot || shutdown -r now") {
		t.Fatalf("linux script = %q", args[1])
	}
	if strings.Contains(args[1], "kernel update") {
		t.Fatalf("reason must not be interpolated into the shell script: %q", args[1])
	}
}
