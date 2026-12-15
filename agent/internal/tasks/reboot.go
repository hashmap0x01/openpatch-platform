package tasks

import (
	"bytes"
	"encoding/json"
	"fmt"
	"runtime"
	"strings"

	"github.com/openpatch/agent/internal/client"
)

// RebootPlan is produced by a REBOOT task and applied by the agent main loop
// only after the task result has been reported to the server. That ordering
// keeps the task ledger accurate even though the host is about to restart.
type RebootPlan struct {
	DelaySeconds int
	Reason       string
}

const (
	defaultRebootDelaySeconds = 10
	minRebootDelaySeconds     = 5
	maxRebootDelaySeconds     = 120
)

func clampRebootDelay(seconds int) int {
	if seconds == 0 {
		return defaultRebootDelaySeconds
	}
	if seconds < minRebootDelaySeconds {
		return minRebootDelaySeconds
	}
	if seconds > maxRebootDelaySeconds {
		return maxRebootDelaySeconds
	}
	return seconds
}

func supportedRebootOS(goos string) bool {
	switch goos {
	case "linux", "darwin", "windows":
		return true
	default:
		return false
	}
}

// reboot validates the REBOOT task payload and returns a deferred plan. It
// deliberately does not touch the host; main schedules the restart after the
// result is reported.
func (r *Runner) reboot(task client.Task) Result {
	plan, err := parseRebootTask(task)
	if err != nil {
		return Result{Status: "failed", ExitCode: intPtr(2), Output: err.Error()}
	}
	return Result{
		Status:             "succeeded",
		ExitCode:           intPtr(0),
		Output:             fmt.Sprintf("reboot scheduled to run %d seconds after this result is reported", plan.DelaySeconds),
		RebootDelaySeconds: plan.DelaySeconds,
		RebootReason:       plan.Reason,
	}
}

func parseRebootTask(task client.Task) (RebootPlan, error) {
	if !supportedRebootOS(runtime.GOOS) {
		return RebootPlan{}, fmt.Errorf("reboot is not supported on %s", runtime.GOOS)
	}
	plan := RebootPlan{DelaySeconds: defaultRebootDelaySeconds}
	if len(bytes.TrimSpace(task.Payload)) > 0 {
		var payload struct {
			DelaySeconds int    `json:"delay_seconds"`
			Reason       string `json:"reason"`
			RunNow       bool   `json:"run_now"`
		}
		decoder := json.NewDecoder(bytes.NewReader(task.Payload))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&payload); err != nil {
			return RebootPlan{}, fmt.Errorf("invalid REBOOT task payload: %w", err)
		}
		plan.DelaySeconds = payload.DelaySeconds
		plan.Reason = strings.TrimSpace(payload.Reason)
	}
	plan.DelaySeconds = clampRebootDelay(plan.DelaySeconds)
	if len(plan.Reason) > 200 {
		plan.Reason = plan.Reason[:200]
	}
	return plan, nil
}

// ScheduleReboot starts the platform restart command. Unix agents spawn a
// detached shell that sleeps briefly and then reboots; Windows uses
// shutdown.exe /r /t so the command returns immediately and the OS schedules
// the restart. Callers must report the task result before calling this.
func ScheduleReboot(plan RebootPlan) error {
	return scheduleReboot(clampRebootDelay(plan.DelaySeconds), plan.Reason)
}

func sanitizeRebootComment(reason string) string {
	var b strings.Builder
	for _, r := range reason {
		switch {
		case r == '\r' || r == '\n' || r == '\t':
			b.WriteRune(' ')
		case r < 32 || r == 127:
			continue
		default:
			b.WriteRune(r)
		}
	}
	out := strings.TrimSpace(b.String())
	if len(out) > 200 {
		out = out[:200]
	}
	return out
}
