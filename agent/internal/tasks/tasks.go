// Package tasks executes the work the control plane queues for one node.
// Every task is idempotent: a retried download resumes, and an install reports
// the package manager's real exit code instead of guessing.
package tasks

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/openpatch/agent/internal/client"
	"github.com/openpatch/agent/internal/probe"
	"github.com/openpatch/agent/internal/selfupdate"
)

type Runner struct {
	Client  *client.Client
	DataDir string
}

type Result struct {
	Status   string
	ExitCode *int
	Output   string
	// RebootDelaySeconds is set by a REBOOT task. The main loop applies it
	// only after the result has been reported to the server.
	RebootDelaySeconds int
	RebootReason       string
}

func (r *Runner) Run(ctx context.Context, task client.Task) Result {
	switch task.Kind {
	case "DOWNLOAD_PATCH":
		return r.download(ctx, task)
	case "INSTALL_PATCH":
		return r.install(ctx, task)
	case "ROLLBACK_PATCH":
		return r.rollback(ctx, task)
	case "UPDATE_AGENT":
		return r.updateAgent(ctx, task)
	case "REBOOT":
		return r.reboot(task)
	default:
		return Result{Status: "failed", ExitCode: intPtr(2), Output: "Unknown task kind " + task.Kind}
	}
}

// updateAgent verifies the signed manifest entry in the task payload, swaps in
// the new binary and writes a restart marker. The caller reports the result to
// the server and then invokes selfupdate.RestartIfPending so the task ledger
// records the outcome before the process stops.
func (r *Runner) updateAgent(ctx context.Context, task client.Task) Result {
	if len(task.Payload) == 0 {
		return Result{Status: "failed", ExitCode: intPtr(2), Output: "UPDATE_AGENT task has no manifest payload"}
	}
	var entry selfupdate.Entry
	if err := json.Unmarshal(task.Payload, &entry); err != nil {
		return Result{Status: "failed", ExitCode: intPtr(2), Output: "invalid UPDATE_AGENT manifest payload: " + err.Error()}
	}
	applied, err := selfupdate.Apply(ctx, entry, selfupdate.Options{
		DataDir: r.DataDir,
		Fetch:   r.Client.FetchAsset,
	})
	if err != nil {
		return Result{Status: "failed", ExitCode: intPtr(1), Output: "agent update refused: " + err.Error()}
	}
	return Result{
		Status:   "succeeded",
		ExitCode: intPtr(0),
		Output: fmt.Sprintf("agent updated to %s; previous binary kept at %s; restart pending",
			applied.Version, applied.BackupPath),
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

	recipe := parseAppRecipe(task)
	var cmd *exec.Cmd
	if recipe.AppKey != "" {
		if artifact == "" {
			return Result{Status: "failed", ExitCode: intPtr(2), Output: "third-party app task has no cached artifact"}
		}
		cmd = thirdPartyInstallCommand(ctx, artifact, recipe)
		if cmd == nil {
			return Result{Status: "failed", ExitCode: intPtr(2), Output: "third-party recipe cannot install " + filepath.Base(artifact)}
		}
	} else {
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
	text := string(output)
	// A package manager can exit 0 while its mirror still serves the old
	// version ("is up to date -- reinstalling"). Treat that as a failed patch
	// instead of reporting a success that did not change the endpoint.
	if status == "succeeded" && artifact == "" && isSystemUpdate(task) && task.TargetVersion != "" {
		if actual, verifyErr := installedSystemVersion(ctx, task.PackageName); verifyErr == nil && actual != "" {
			if satisfied, newer := versionSatisfies(ctx, actual, task.TargetVersion); !satisfied {
				status = "failed"
				text += fmt.Sprintf("\n\nOpenPatch verification failed: installed version is %s, target was %s. "+
					"The package source did not provide the target version; retry after the mirror syncs.", actual, task.TargetVersion)
			} else if newer {
				// The package source already served a newer version than the
				// target recorded in the server's older inventory. The upgrade
				// is complete; do not report a false failure for "already
				// newest" output from apt/pacman.
				text += fmt.Sprintf("\n\nOpenPatch note: installed version %s is newer than the target %s; "+
					"the package source already provided the latest version, so this patch is complete.", actual, task.TargetVersion)
			}
		}
	}
	res := Result{Status: status, ExitCode: intPtr(exitCode), Output: truncate(text, 8000)}
	if status == "succeeded" {
		res = applyProbes(ctx, task, res)
	}
	return res
}

// applyProbes runs the ring's health probes (T1.3) after a successful install
// and records every outcome in the task output. A failing probe marks the task
// failed so the ledger and the ring's failure budget see it. The install is not
// reverted here; automatic rollback is T1.4.
func applyProbes(ctx context.Context, task client.Task, res Result) Result {
	probes := parseProbes(task)
	if len(probes) == 0 {
		return res
	}
	exec := &probe.Executor{Exec: probe.ExecRunner}
	var lines []string
	results := make([]probe.Result, 0, len(probes))
	for _, p := range probes {
		r := exec.Run(ctx, p)
		results = append(results, r)
		state := "PASS"
		if !r.Passed {
			state = "FAIL"
		}
		lines = append(lines, fmt.Sprintf("probe %s [%s %s] %s attempts=%d latency=%dms %s",
			r.Name, r.Kind, r.Target, state, r.Attempts, r.LatencyMS, r.Output))
	}
	res.Output = truncate(res.Output+"\n\nOpenPatch health probes:\n"+strings.Join(lines, "\n"), 8000)
	if !probe.Summarise(results) {
		res.Status = "failed"
		res.Output += "\nOpenPatch: one or more health probes failed after the install."
	}
	return res
}

// parseProbes reads the probe definitions the server embedded at queue time.
// Unknown or malformed entries are dropped; the probe package validates the rest.
func parseProbes(task client.Task) []probe.Probe {
	if len(task.Payload) == 0 {
		return nil
	}
	var body struct {
		Probes []probe.Probe `json:"probes"`
	}
	if err := json.Unmarshal(task.Payload, &body); err != nil {
		return nil
	}
	return body.Probes
}

func isSystemUpdate(task client.Task) bool {
	return strings.HasPrefix(strings.ToUpper(strings.TrimSpace(task.AdvisoryID)), "OS-UPDATE:")
}

// installedSystemVersion asks the host's own package database what version is
// installed now. It is deliberately read-only and bounded by its own timeout.
func installedSystemVersion(ctx context.Context, packageName string) (string, error) {
	queryCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	run := func(binary string, args ...string) (string, error) {
		raw, err := exec.CommandContext(queryCtx, binary, args...).Output()
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(raw)), nil
	}

	switch {
	case exists("pacman"):
		raw, err := run("pacman", "-Q", packageName)
		if err != nil {
			return "", err
		}
		fields := strings.Fields(raw)
		if len(fields) >= 2 {
			return fields[len(fields)-1], nil
		}
		return "", fmt.Errorf("unexpected pacman -Q output")
	case exists("dpkg-query"):
		return run("dpkg-query", "-W", "-f=${Version}", packageName)
	case exists("rpm"):
		raw, err := run("rpm", "-q", "--qf", "%{EPOCH}:%{VERSION}-%{RELEASE}", packageName)
		if err != nil {
			return "", err
		}
		return strings.TrimPrefix(raw, "(none):"), nil
	case exists("apk"):
		raw, err := run("apk", "info", "-v", packageName)
		if err != nil {
			return "", err
		}
		return strings.TrimPrefix(raw, packageName+"-"), nil
	}
	return "", fmt.Errorf("no package database found")
}

// versionsEqual compares the installed and target strings without inventing a
// match. Epoch prefixes are normalised, but a real version difference stays
// different.
func versionsEqual(installed, target string) bool {
	clean := func(value string) string {
		value = strings.TrimSpace(value)
		value = strings.TrimPrefix(value, "(none):")
		value = strings.TrimPrefix(value, "0:")
		return value
	}
	return clean(installed) == clean(target)
}

// versionSatisfies reports whether installed is equal to or newer than target,
// using the host's own package manager comparator (dpkg, vercmp/apk, or pacman).
// When no comparator is available it falls back to strict equality. This lets a
// package source that moved ahead of the server's recorded target count as a
// successful upgrade instead of a "mirror served old version" failure.
func versionSatisfies(ctx context.Context, installed, target string) (satisfied, newer bool) {
	if versionsEqual(installed, target) {
		return true, false
	}
	cmpCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	switch {
	case exists("dpkg"):
		// dpkg --compare-versions A ge B exits 0 when A >= B.
		if err := exec.CommandContext(cmpCtx, "dpkg", "--compare-versions", installed, "ge", target).Run(); err == nil {
			return true, true
		}
	case exists("vercmp"):
		if out, err := exec.CommandContext(cmpCtx, "vercmp", installed, target).Output(); err == nil {
			if n, convErr := strconv.Atoi(strings.TrimSpace(string(out))); convErr == nil {
				return n >= 0, n > 0
			}
		}
	case exists("apk"):
		if out, err := exec.CommandContext(cmpCtx, "apk", "version", "-t", installed, target).Output(); err == nil {
			result := strings.TrimSpace(string(out))
			return result == ">" || result == "=", result == ">"
		}
	}
	return false, false
}

// rollback uses the uninstall or downgrade path the host platform actually
// supports. The server only marks a patch rolled_back after this command
// reports exit 0, so a failed uninstall stays visible as failed.
func (r *Runner) rollback(ctx context.Context, task client.Task) Result {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Minute)
	defer cancel()

	var cmd *exec.Cmd
	recipe := parseAppRecipe(task)
	if recipe.AppKey != "" {
		if recipe.RollbackMode == "" || recipe.RollbackMode == "none" {
			return Result{Status: "failed", ExitCode: intPtr(2),
				Output: "third-party recipe for " + recipe.AppKey + " does not support automated rollback"}
		}
		if task.CacheID == "" {
			return Result{Status: "failed", ExitCode: intPtr(2), Output: "third-party rollback task has no cached artifact"}
		}
		path, err := r.Client.Download(ctx, task)
		if err != nil {
			return Result{Status: "failed", ExitCode: intPtr(1), Output: "Download failed: " + err.Error()}
		}
		cmd = thirdPartyRollbackCommand(ctx, path, recipe)
		if cmd == nil {
			return Result{Status: "failed", ExitCode: intPtr(2), Output: "third-party recipe cannot roll back " + filepath.Base(path)}
		}
	} else if strings.EqualFold(task.AdvisoryID, "OPENPATCH-SELFTEST") && task.CacheID != "" {
		path, err := r.Client.Download(ctx, task)
		if err != nil {
			return Result{Status: "failed", ExitCode: intPtr(1), Output: "Download failed: " + err.Error()}
		}
		if runtime.GOOS == "windows" {
			cmd = exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive",
				"-ExecutionPolicy", "Bypass", "-File", path, "rollback")
		} else {
			cmd = exec.CommandContext(ctx, "/bin/sh", path, "rollback")
		}
	} else {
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
			return exec.CommandContext(ctx, "sh", "-c",
				"apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y --only-upgrade "+shellQuote(task.PackageName))
		case exists("dnf"):
			return exec.CommandContext(ctx, "dnf", "upgrade", "-y", task.PackageName)
		case exists("zypper"):
			return exec.CommandContext(ctx, "zypper", "--non-interactive", "update", task.PackageName)
		case exists("apk"):
			return exec.CommandContext(ctx, "apk", "add", task.PackageName)
		case exists("pacman"):
			// The system sync database may be older than the update list, so
			// refresh only the databases before installing the selected package.
			return exec.CommandContext(ctx, "pacman", "-Sy", "--noconfirm", task.PackageName)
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
		if strings.HasPrefix(strings.ToUpper(task.AdvisoryID), "OS-UPDATE:") {
			return exec.CommandContext(ctx, "softwareupdate", "--install", task.PackageName, "--no-restart")
		}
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
		if strings.HasPrefix(strings.ToUpper(task.AdvisoryID), "OS-UPDATE:WINDOWS") {
			script := `
$ErrorActionPreference = 'Stop'
$title = $env:OPENPATCH_UPDATE_TITLE
$session = New-Object -ComObject Microsoft.Update.Session
$searcher = $session.CreateUpdateSearcher()
$result = $searcher.Search("IsInstalled=0 and IsHidden=0")
$update = @($result.Updates) | Where-Object { $_.Title -eq $title } | Select-Object -First 1
if (-not $update) { throw "Windows update not found: $title" }
$collection = New-Object -ComObject Microsoft.Update.UpdateColl
$collection.Add($update) | Out-Null
if (-not $update.EulaAccepted) { $update.AcceptEula() }
$downloader = $session.CreateUpdateDownloader()
$downloader.Updates = $collection
$null = $downloader.Download()
$installer = $session.CreateUpdateInstaller()
$installer.Updates = $collection
$outcome = $installer.Install()
Write-Output ("result code " + $outcome.ResultCode + ", reboot required " + $outcome.RebootRequired)
if ($outcome.ResultCode -ne 2) { exit 1 }
`
			cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive",
				"-ExecutionPolicy", "Bypass", "-Command", script)
			cmd.Env = append(os.Environ(), "OPENPATCH_UPDATE_TITLE="+task.PackageName)
			return cmd
		}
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

// AppRecipe travels in the third-party task payload (available_patches.recipe).
// It is operator-published catalogue metadata bound to the checksum-verified
// cached artifact; no shell string is built by concatenating user input.
type AppRecipe struct {
	AppKey        string   `json:"app_key"`
	FileName      string   `json:"file_name"`
	SilentArgs    []string `json:"silent_args"`
	UninstallArgs []string `json:"uninstall_args"`
	RollbackMode  string   `json:"rollback_mode"`
}

func parseAppRecipe(task client.Task) AppRecipe {
	var recipe AppRecipe
	if len(task.Payload) == 0 {
		return recipe
	}
	_ = json.Unmarshal(task.Payload, &recipe)
	return recipe
}

type commandSpec struct {
	name string
	args []string
}

func thirdPartySpec(goos, artifact string, recipe AppRecipe, rollback bool) (commandSpec, bool) {
	ext := strings.ToLower(filepath.Ext(artifact))
	appendArgs := func(base []string, extra []string) []string {
		return append(append([]string{}, base...), extra...)
	}
	switch goos {
	case "linux":
		if ext != ".sh" && !rollback {
			// Linux package artifacts reuse the host package manager only for install.
			switch ext {
			case ".deb":
				if exists("apt-get") {
					return commandSpec{"apt-get", appendArgs([]string{"install", "-y"}, append([]string{artifact}, recipe.SilentArgs...))}, true
				}
				return commandSpec{"dpkg", appendArgs([]string{"-i", artifact}, recipe.SilentArgs)}, true
			case ".rpm":
				if exists("dnf") {
					return commandSpec{"dnf", appendArgs([]string{"install", "-y"}, append([]string{artifact}, recipe.SilentArgs...))}, true
				}
				return commandSpec{"rpm", appendArgs([]string{"-Uvh", artifact}, recipe.SilentArgs)}, true
			case ".apk":
				return commandSpec{"apk", appendArgs([]string{"add", "--allow-untrusted", artifact}, recipe.SilentArgs)}, true
			}
		}
		if ext != ".sh" {
			return commandSpec{}, false
		}
		if rollback {
			return commandSpec{"/bin/sh", append([]string{artifact, "rollback"}, recipe.UninstallArgs...)}, true
		}
		return commandSpec{"/bin/sh", append([]string{artifact}, recipe.SilentArgs...)}, true
	case "windows":
		switch ext {
		case ".msi":
			if rollback {
				return commandSpec{"msiexec.exe", append([]string{"/x", artifact, "/qn", "/norestart"}, recipe.UninstallArgs...)}, true
			}
			return commandSpec{"msiexec.exe", append([]string{"/i", artifact, "/qn", "/norestart"}, recipe.SilentArgs...)}, true
		case ".ps1":
			if rollback {
				return commandSpec{}, false
			}
			args := append([]string{"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", artifact}, recipe.SilentArgs...)
			return commandSpec{"powershell.exe", args}, true
		case ".exe":
			if rollback {
				return commandSpec{}, false
			}
			return commandSpec{artifact, append([]string{}, recipe.SilentArgs...)}, true
		}
		return commandSpec{}, false
	case "darwin":
		switch ext {
		case ".pkg":
			if rollback {
				return commandSpec{}, false
			}
			return commandSpec{"installer", append([]string{"-pkg", artifact, "-target", "/"}, recipe.SilentArgs...)}, true
		case ".sh":
			if rollback {
				return commandSpec{"/bin/sh", append([]string{artifact, "rollback"}, recipe.UninstallArgs...)}, true
			}
			return commandSpec{"/bin/sh", append([]string{artifact}, recipe.SilentArgs...)}, true
		}
		return commandSpec{}, false
	}
	return commandSpec{}, false
}

func thirdPartyInstallCommand(ctx context.Context, artifact string, recipe AppRecipe) *exec.Cmd {
	spec, ok := thirdPartySpec(runtime.GOOS, artifact, recipe, false)
	if !ok {
		return nil
	}
	return exec.CommandContext(ctx, spec.name, spec.args...)
}

func thirdPartyRollbackCommand(ctx context.Context, artifact string, recipe AppRecipe) *exec.Cmd {
	if recipe.RollbackMode == "msi" && runtime.GOOS != "windows" {
		return nil
	}
	if recipe.RollbackMode == "script" && runtime.GOOS == "windows" {
		return nil
	}
	spec, ok := thirdPartySpec(runtime.GOOS, artifact, recipe, true)
	if !ok {
		return nil
	}
	return exec.CommandContext(ctx, spec.name, spec.args...)
}

func exists(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", `'"'"'`) + "'"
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
