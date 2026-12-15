//go:build linux

package selfupdate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

func restartService(ctx context.Context, marker *Marker) error {
	if command := strings.TrimSpace(os.Getenv("OPENPATCH_SELFUPDATE_RESTART_COMMAND")); command != "" {
		output, err := exec.CommandContext(ctx, "/bin/sh", "-c", command).CombinedOutput()
		if err != nil {
			if ctx.Err() != nil || terminatedBySignal(err) {
				return nil
			}
			return fmt.Errorf("configured restart command failed: %w: %s", err, strings.TrimSpace(string(output)))
		}
		return nil
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		return errors.New("systemctl not found; restart the agent service manually to activate the new binary")
	}
	output, err := exec.CommandContext(ctx, "systemctl", "--no-block", "restart", "openpatch-agent").CombinedOutput()
	if err != nil {
		if ctx.Err() != nil || terminatedBySignal(err) {
			return nil
		}
		return fmt.Errorf("systemctl restart openpatch-agent: %w: %s", err, strings.TrimSpace(string(output)))
	}
	return nil
}
