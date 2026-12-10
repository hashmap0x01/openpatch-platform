// Package tasks executes the work the control plane queues for one node.
// Every task is idempotent: a retried download resumes, and an install reports
// the package manager's real exit code instead of guessing.
package tasks

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/openpatch/agent/internal/client"
)

type Runner struct {
	Client *client.Client
}

type Result struct {
	Status   string
	ExitCode *int
	Output   string
}

func (r *Runner) Run(ctx context.Context, task client.Task) Result {
	switch task.Kind {
	case "DOWNLOAD_PATCH":
		return r.download(ctx, task)
	case "INSTALL_PATCH":
		return r.install(ctx, task)
	case "ROLLBACK_PATCH":
		return r.rollback(ctx, task)
	default:
		return Result{Status: "failed", ExitCode: intPtr(2), Output: "Unknown task kind " + task.Kind}
	}
}

func (r *Runner) download(ctx context.Context, task client.Task) Result {
	path, err := r.Client.Download(ctx, task)
	if err != nil {
		return Result{Status: "failed", ExitCode: intPtr(1), Output: err.Error()}
	}
	return Result{Status: "downloaded", ExitCode: intPtr(0), Output: "Cached at " + path}
}

func (r *Runner) install(ctx context.Context, task client.Task) Result {
	var artifact string
	if task.CacheID != "" {
		path, err := r.Client.Download(ctx, task)
		if err != nil {
			return Result{Status: "failed", ExitCode: intPtr(1), Output: "Download failed: " + err.Error()}
		}
		artifact = path
	} else if task.PackageName == "" {
		return Result{Status: "failed", ExitCode: intPtr(2), Output: "Task has neither a cached artifact nor a package name"}
	}

	ctx, cancel := context.WithTimeout(ctx, 20*time.Minute)
	defer cancel()

	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "linux":
		cmd = linuxInstall(ctx, task, artifact)
	case "darwin":
		cmd = darwinInstall(ctx, task, artifact)
	case "windows":
		cmd = windowsInstall(ctx, task, artifact)
	default:
		return Result{Status: "failed", ExitCode: intPtr(2), Output: "Unsupported operating system: " + runtime.GOOS}
	}
	if cmd == nil {
		return Result{Status: "failed", ExitCode: intPtr(2), Output: "No installer knows how to handle " + filepath.Base(artifact)}
	}
	output, err := cmd.CombinedOutput()
	exitCode := 0
	if err != nil {
		if exit, ok := err.(*exec.ExitError); ok {
			exitCode = exit.ExitCode()
		} else {
			exitCode = 1
		}
	}
	status := "succeeded"
	if exitCode != 0 {
		status = "failed"
	}
	return Result{Status: status, ExitCode: intPtr(exitCode), Output: truncate(string(output), 8000)}
}

// rollback uses the uninstall or downgrade path the host platform actually
// supports. The server only marks a patch rolled_back after this command
// reports exit 0, so a failed uninstall stays visible as failed.
func (r *Runner) rollback(ctx context.Context, task client.Task) Result {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Minute)
	defer cancel()

	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "linux":
		cmd = linuxRollback(ctx, task)
	case "windows":
		cmd = windowsRollback(ctx, task)
	case "darwin":
		cmd = darwinRollback(ctx, task)
	default:
		return Result{Status: "failed", ExitCode: intPtr(2), Output: "Unsupported operating system: " + runtime.GOOS}
	}
	if cmd == nil {
		return Result{
			Status:   "failed",
			ExitCode: intPtr(2),
			Output:   rollbackHint(task),
		}
	}
	output, err := cmd.CombinedOutput()
	exitCode := 0
	if err != nil {
		if exit, ok := err.(*exec.ExitError); ok {
			exitCode = exit.ExitCode()
		} else {
			exitCode = 1
		}
	}
	status := "succeeded"
	if exitCode != 0 {
		status = "failed"
	}
	return Result{Status: status, ExitCode: intPtr(exitCode), Output: truncate(string(output), 8000)}
}

func linuxRollback(ctx context.Context, task client.Task) *exec.Cmd {
	previous := strings.TrimSpace(task.CurrentVersion)
	if previous == "" {
		return nil
	}
	switch {
	case exists("apt-get"):
		return exec.CommandContext(ctx, "apt-get", "install", "-y", "--allow-downgrades",
			task.PackageName+"="+previous)
	case exists("dnf"):
		return exec.CommandContext(ctx, "dnf", "downgrade", "-y", task.PackageName+"-"+previous)
	case exists("apk"):
		return exec.CommandContext(ctx, "apk", "add", task.PackageName+"="+previous)
	case exists("pacman"):
		return nil // pacman needs a retained package file; report the hint below.
	}
	return nil
}

func windowsRollback(ctx context.Context, task client.Task) *exec.Cmd {
	kb := parseKB(task.AdvisoryID)
	if kb == "" {
		kb = parseKB(task.TargetVersion)
	}
	if kb == "" {
		return nil
	}
	return exec.CommandContext(ctx, "wusa.exe", "/uninstall", "/kb:"+kb, "/quiet", "/norestart")
}

func darwinRollback(ctx context.Context, task client.Task) *exec.Cmd {
	if exists("brew") && strings.HasPrefix(strings.ToLower(task.PackageName), "homebrew") {
		return nil // no safe version pin without a retained formula/cask artifact.
	}
	return nil
}

func rollbackHint(task client.Task) string {
	switch runtime.GOOS {
	case "windows":
		return "No KB number was recorded for " + task.PackageName + "; rollback needs an advisory KB id or a retained previous installer."
	case "linux":
		if exists("pacman") {
			return "pacman rollback needs the previous package file in /var/cache/pacman/pkg; no safe downgrade was attempted."
		}
		return "No previous version was recorded for " + task.PackageName + "; re-approve the prior version to restore this package."
	case "darwin":
		return "macOS rollback needs a retained previous .pkg or an MDM policy; the agent does not remove applications blindly."
	default:
		return "This platform has no safe rollback command for " + task.PackageName + "."
	}
}

func parseKB(value string) string {
	upper := strings.ToUpper(strings.TrimSpace(value))
	idx := strings.Index(upper, "KB")
	if idx < 0 {
		return ""
	}
	digits := strings.Builder{}
	for _, r := range upper[idx+2:] {
		if r < '0' || r > '9' {
			break
		}
		digits.WriteRune(r)
	}
	if digits.Len() < 4 {
		return ""
	}
	return digits.String()
}

func linuxInstall(ctx context.Context, task client.Task, artifact string) *exec.Cmd {
	if artifact == "" {
		switch {
		case exists("apt-get"):
			return exec.CommandContext(ctx, "apt-get", "install", "-y", task.PackageName)
		case exists("dnf"):
			return exec.CommandContext(ctx, "dnf", "install", "-y", task.PackageName)
		case exists("apk"):
			return exec.CommandContext(ctx, "apk", "add", task.PackageName)
		case exists("pacman"):
			return exec.CommandContext(ctx, "pacman", "-S", "--noconfirm", task.PackageName)
		}
		return nil
	}
	switch strings.ToLower(filepath.Ext(artifact)) {
	case ".deb":
		if exists("apt-get") {
			return exec.CommandContext(ctx, "apt-get", "install", "-y", artifact)
		}
		return exec.CommandContext(ctx, "dpkg", "-i", artifact)
	case ".rpm":
		if exists("dnf") {
			return exec.CommandContext(ctx, "dnf", "install", "-y", artifact)
		}
		return exec.CommandContext(ctx, "rpm", "-Uvh", artifact)
	case ".apk":
		return exec.CommandContext(ctx, "apk", "add", "--allow-untrusted", artifact)
	case ".sh":
		return exec.CommandContext(ctx, "/bin/sh", artifact)
	default:
		return nil
	}
}

func darwinInstall(ctx context.Context, task client.Task, artifact string) *exec.Cmd {
	if artifact == "" {
		if exists("brew") {
			return exec.CommandContext(ctx, "brew", "install", task.PackageName)
		}
		return nil
	}
	switch strings.ToLower(filepath.Ext(artifact)) {
	case ".pkg", ".mpkg":
		return exec.CommandContext(ctx, "installer", "-pkg", artifact, "-target", "/")
	case ".sh":
		return exec.CommandContext(ctx, "/bin/sh", artifact)
	default:
		return nil
	}
}

func windowsInstall(ctx context.Context, task client.Task, artifact string) *exec.Cmd {
	if artifact == "" {
		if exists("winget.exe") {
			return exec.CommandContext(ctx, "winget.exe", "install", "--id", task.PackageName,
				"--silent", "--accept-package-agreements", "--accept-source-agreements")
		}
		return nil
	}
	switch strings.ToLower(filepath.Ext(artifact)) {
	case ".msi":
		return exec.CommandContext(ctx, "msiexec.exe", "/i", artifact, "/qn", "/norestart")
	case ".msp":
		return exec.CommandContext(ctx, "msiexec.exe", "/p", artifact, "/qn", "/norestart")
	case ".ps1":
		return exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive",
			"-ExecutionPolicy", "Bypass", "-File", artifact)
	case ".exe":
		args := strings.Fields(os.Getenv("OPENPATCH_SILENT_INSTALL_ARGS"))
		return exec.CommandContext(ctx, artifact, args...)
	default:
		return nil
	}
}

func exists(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

func intPtr(value int) *int {
	return &value
}

func truncate(value string, max int) string {
	if len(value) <= max {
		return value
	}
	return value[:max] + fmt.Sprintf("\n… truncated %d bytes", len(value)-max)
}
