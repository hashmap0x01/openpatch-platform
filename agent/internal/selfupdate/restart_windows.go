//go:build windows

package selfupdate

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// restartService launches a detached cmd helper that stops the service, swaps
// the staged binary over the running executable (keeping .bak), and starts the
// service again. The current process is stopped by sc.exe.
func restartService(ctx context.Context, marker *Marker) error {
	if command := strings.TrimSpace(os.Getenv("OPENPATCH_SELFUPDATE_RESTART_COMMAND")); command != "" {
		output, err := exec.CommandContext(ctx, "cmd", "/C", command).CombinedOutput()
		if err != nil {
			return fmt.Errorf("configured restart command failed: %w: %s", err, strings.TrimSpace(string(output)))
		}
		return nil
	}
	newPath := marker.NewPath
	if newPath == "" {
		newPath = marker.Executable + ".new"
	}
	if _, err := os.Stat(newPath); err != nil {
		return fmt.Errorf("staged agent binary is missing: %w", err)
	}
	dir := filepath.Dir(marker.Executable)
	helper, err := os.CreateTemp(dir, "openpatch-agent-restart-*.cmd")
	if err != nil {
		return fmt.Errorf("create restart helper: %w", err)
	}
	helperPath := helper.Name()
	script := fmt.Sprintf(`@echo off
sc stop OpenPatchAgent >nul 2>&1
ping -n 3 127.0.0.1 >nul
if not exist "%s" exit /b 1
move /Y "%s" "%s" >nul
move /Y "%s" "%s"
sc start OpenPatchAgent >nul 2>&1
del "%%~f0"
`, newPath, marker.Executable, marker.BackupPath, newPath, marker.Executable)
	if _, err := helper.WriteString(script); err != nil {
		helper.Close()
		_ = os.Remove(helperPath)
		return err
	}
	if err := helper.Close(); err != nil {
		return err
	}
	launch := exec.Command("cmd", "/C", "start", "", "/B", helperPath)
	if err := launch.Start(); err != nil {
		_ = os.Remove(helperPath)
		return fmt.Errorf("launch restart helper: %w", err)
	}
	return nil
}
