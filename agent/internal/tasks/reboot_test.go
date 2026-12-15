package tasks

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/openpatch/agent/internal/client"
)

func skipContainerRebootGuard(t *testing.T) {
	t.Helper()
	previous := detectContainerForReboot
	detectContainerForReboot = func() string { return "" }
	t.Cleanup(func() { detectContainerForReboot = previous })
}

func TestRebootTaskReturnsDeferredPlan(t *testing.T) {
	skipContainerRebootGuard(t)
	runner := &Runner{}
	result := runner.Run(context.Background(), client.Task{
		ID: "task-1", Kind: "REBOOT",
		Payload: json.RawMessage(`{"delay_seconds":2,"reason":" kernel update ","run_now":true}`),
	})
	if result.Status != "succeeded" {
		t.Fatalf("status = %q, output = %q", result.Status, result.Output)
	}
	if result.RebootDelaySeconds != 5 {
		t.Fatalf("delay = %d, want clamped 5", result.RebootDelaySeconds)
	}
	if result.RebootReason != "kernel update" {
		t.Fatalf("reason = %q", result.RebootReason)
	}
	if !strings.Contains(result.Output, "after this result is reported") {
		t.Fatalf("output does not describe deferral: %q", result.Output)
	}
}

func TestRebootTaskDefaultsAndClampsDelay(t *testing.T) {
	cases := []struct {
		payload string
		want    int
	}{
		{"", 10},
		{"{}", 10},
		{`{"delay_seconds":1}`, 5},
		{`{"delay_seconds":50}`, 50},
		{`{"delay_seconds":999}`, 120},
	}
	for _, tc := range cases {
		plan, err := parseRebootTask(client.Task{Kind: "REBOOT", Payload: json.RawMessage(tc.payload)})
		if err != nil {
			t.Fatalf("payload %q: %v", tc.payload, err)
		}
		if plan.DelaySeconds != tc.want {
			t.Fatalf("payload %q: delay = %d, want %d", tc.payload, plan.DelaySeconds, tc.want)
		}
	}
}

func TestRebootTaskRejectsBadPayload(t *testing.T) {
	skipContainerRebootGuard(t)
	for _, payload := range []string{`not-json`, `{"delay_seconds":10,"unexpected":true}`} {
		result := (&Runner{}).Run(context.Background(), client.Task{
			ID: "task-bad", Kind: "REBOOT", Payload: json.RawMessage(payload),
		})
		if result.Status != "failed" || result.RebootDelaySeconds != 0 {
			t.Fatalf("payload %q: status=%q delay=%d", payload, result.Status, result.RebootDelaySeconds)
		}
	}
}

func TestContainerRebootBlock(t *testing.T) {
	if got := containerRebootBlock("linux", "lxc"); !strings.Contains(got, "pct reboot") {
		t.Fatalf("lxc should be blocked with host restart hint, got %q", got)
	}
	for _, container := range []string{"docker", "podman", "systemd-nspawn"} {
		if got := containerRebootBlock("linux", container); got == "" {
			t.Fatalf("%s should be blocked", container)
		}
	}
	for _, container := range []string{"", "none", "kvm", "qemu"} {
		if got := containerRebootBlock("linux", container); got != "" {
			t.Fatalf("%q should not be blocked, got %q", container, got)
		}
	}
	if got := containerRebootBlock("windows", "lxc"); got != "" {
		t.Fatalf("non-linux should not use the linux container guard, got %q", got)
	}
	previous := detectContainerForReboot
	detectContainerForReboot = func() string { return "lxc" }
	defer func() { detectContainerForReboot = previous }()
	result := (&Runner{}).Run(context.Background(), client.Task{
		ID: "task-container", Kind: "REBOOT", Payload: json.RawMessage(`{"delay_seconds":10}`),
	})
	if result.Status != "failed" || result.RebootDelaySeconds != 0 || !strings.Contains(result.Output, "pct reboot") {
		t.Fatalf("container reboot result = %+v", result)
	}
}

func TestSupportedRebootOS(t *testing.T) {
	for _, goos := range []string{"linux", "darwin", "windows"} {
		if !supportedRebootOS(goos) {
			t.Fatalf("%s should be supported", goos)
		}
	}
	for _, goos := range []string{"android", "freebsd", ""} {
		if supportedRebootOS(goos) {
			t.Fatalf("%s should not be supported", goos)
		}
	}
}

func TestSanitizeRebootComment(t *testing.T) {
	got := sanitizeRebootComment("  kernel\nupdate\x00 done\t ")
	if got != "kernel update done" {
		t.Fatalf("comment = %q", got)
	}
	long := strings.Repeat("a", 300)
	if len(sanitizeRebootComment(long)) != 200 {
		t.Fatalf("long comment was not truncated")
	}
}
