//go:build darwin

package selfupdate

import (
	"context"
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
	output, err := exec.CommandContext(ctx, "launchctl", "kickstart", "-k", "system/com.openpatch.agent").CombinedOutput()
	if err != nil {
		if ctx.Err() != nil || terminatedBySignal(err) {
			return nil
		}
		return fmt.Errorf("launchctl kickstart com.openpatch.agent: %w: %s", err, strings.TrimSpace(string(output)))
	}
	return nil
}
